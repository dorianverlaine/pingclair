// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! ☁️ S3-compatible implementation of [`StorageBackend`].

use super::{
    DEFAULT_LOCK_ACQUIRE_TIMEOUT, ListPage, LockRecord, LockReleaser, MAX_LIST_PAGE_SIZE,
    MAX_VALUE_BYTES, StorageBackend, StorageError, StorageFuture, StorageLock, lock_retry_delay,
    now_unix_ms, random_token_hex, sha256_hex, validate_key, validate_lock_name, validate_prefix,
};
use bytes::Bytes;
use pingclair_s3::{MaskedSecret, PutCondition, S3Client, S3ClientConfig, S3Credentials, S3Error};
use std::sync::Arc;
use std::time::Duration;

/// 🧾 Options used to build an [`S3Storage`] backend without depending on `pingclair-core`.
#[derive(Debug, Clone)]
pub struct S3BackendOptions {
    pub bucket: String,
    pub region: Option<String>,
    pub endpoint: Option<String>,
    pub prefix: Option<String>,
    pub access_key: Option<MaskedSecret>,
    pub secret_key: Option<MaskedSecret>,
    pub session_token: Option<MaskedSecret>,
    pub use_path_style: Option<bool>,
    pub insecure: bool,
    pub ca_root: Option<String>,
    pub timeout_secs: Option<u64>,
}

/// ☁️ S3-compatible shared TLS storage backend.
#[derive(Debug, Clone)]
pub struct S3Storage {
    client: Arc<S3Client>,
    prefix: String,
}

impl S3Storage {
    /// Builds an S3 storage backend from options (never falls back locally).
    pub fn from_options(opts: &S3BackendOptions) -> Result<Self, StorageError> {
        let credentials = S3Credentials::resolve(
            opts.access_key.as_ref().map(MaskedSecret::expose),
            opts.secret_key.as_ref().map(MaskedSecret::expose),
            opts.session_token.as_ref().map(MaskedSecret::expose),
        )
        .map_err(|err| StorageError::Config(err.to_string()))?;

        let region = opts
            .region
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                std::env::var("AWS_REGION")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            })
            .or_else(|| {
                std::env::var("AWS_DEFAULT_REGION")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            })
            .unwrap_or_else(|| "us-east-1".to_string());

        let ca_root_pem = match opts.ca_root.as_deref() {
            Some(path) => Some(std::fs::read(path).map_err(|err| {
                StorageError::Config(format!("failed to read S3 ca_root {path:?}: {err}"))
            })?),
            None => None,
        };

        let timeout = Duration::from_secs(opts.timeout_secs.unwrap_or(30));
        let client = S3Client::new(S3ClientConfig {
            bucket: opts.bucket.clone(),
            region,
            endpoint: opts.endpoint.clone(),
            use_path_style: opts.use_path_style,
            insecure: opts.insecure,
            ca_root_pem,
            timeout,
            credentials,
        })
        .map_err(|err| StorageError::Config(err.to_string()))?;

        let prefix = normalize_prefix(opts.prefix.as_deref().unwrap_or(""));
        if !prefix.is_empty() {
            validate_prefix(&prefix)?;
        }
        Ok(Self {
            client: Arc::new(client),
            prefix,
        })
    }

    /// Wraps an already constructed [`S3Client`].
    pub fn with_client(client: S3Client, prefix: impl Into<String>) -> Self {
        Self {
            client: Arc::new(client),
            prefix: normalize_prefix(&prefix.into()),
        }
    }

    fn full_key(&self, key: &str) -> String {
        if self.prefix.is_empty() {
            key.to_string()
        } else {
            format!("{}/{key}", self.prefix)
        }
    }

    fn lock_object_key(&self, name: &str) -> String {
        let hashed = format!("locks/{}.lock", sha256_hex(name.as_bytes()));
        self.full_key(&hashed)
    }

    fn strip_prefix(&self, raw: &str) -> Option<String> {
        let stripped = if self.prefix.is_empty() {
            raw
        } else {
            raw.strip_prefix(&format!("{}/", self.prefix))?
        };
        if stripped.is_empty() || stripped == "locks" || stripped.starts_with("locks/") {
            return None;
        }
        Some(stripped.to_string())
    }
}

impl LockReleaser for S3Storage {
    fn release<'a>(
        &'a self,
        name: &'a str,
        token: &'a str,
    ) -> StorageFuture<'a, Result<(), StorageError>> {
        let name = name.to_string();
        let token = token.to_string();
        let this = self.clone();
        Box::pin(async move {
            let key = this.lock_object_key(&name);
            let existing = this
                .client
                .get_object(&key, 64 * 1024)
                .await
                .map_err(map_s3_err)?;
            let Some(obj) = existing else {
                return Ok(());
            };
            let record = match serde_json::from_slice::<LockRecord>(&obj.body) {
                Ok(r) => r,
                Err(_) => return Ok(()),
            };
            if record.owner != token {
                return Ok(());
            }
            match this.client.delete_object(&key, obj.etag.as_deref()).await {
                Ok(()) | Err(S3Error::PreconditionFailed) => Ok(()),
                Err(err) => Err(map_s3_err(err)),
            }
        })
    }

    fn refresh<'a>(
        &'a self,
        name: &'a str,
        token: &'a str,
        ttl: Duration,
    ) -> StorageFuture<'a, Result<bool, StorageError>> {
        let name = name.to_string();
        let token = token.to_string();
        let this = self.clone();
        Box::pin(async move {
            let key = this.lock_object_key(&name);
            let Some(existing) = this
                .client
                .get_object(&key, 64 * 1024)
                .await
                .map_err(map_s3_err)?
            else {
                return Ok(false);
            };
            let Ok(record) = serde_json::from_slice::<LockRecord>(&existing.body) else {
                return Ok(false);
            };
            if record.owner != token {
                return Ok(false);
            }
            let updated = LockRecord {
                owner: token,
                expires_at_ms: now_unix_ms().saturating_add(ttl.as_millis() as u64),
            };
            let body =
                Bytes::from(
                    serde_json::to_vec(&updated).map_err(|err| StorageError::Backend {
                        backend: "s3",
                        message: format!("failed to serialize refreshed lock record: {err}"),
                    })?,
                );
            let cond = match existing.etag {
                Some(etag) => PutCondition::IfMatch(etag),
                None => PutCondition::Unconditional,
            };
            match this
                .client
                .put_object(&key, body, "application/json", cond)
                .await
            {
                Ok(_) => Ok(true),
                Err(S3Error::PreconditionFailed) => Ok(false),
                Err(err) => Err(map_s3_err(err)),
            }
        })
    }
}

impl StorageBackend for S3Storage {
    fn is_remote(&self) -> bool {
        true
    }

    fn backend_name(&self) -> &'static str {
        "s3"
    }

    fn get<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Result<Option<Vec<u8>>, StorageError>> {
        let key = key.to_string();
        let this = self.clone();
        Box::pin(async move {
            validate_key(&key)?;
            let obj_key = this.full_key(&key);
            let out = this
                .client
                .get_object(&obj_key, MAX_VALUE_BYTES)
                .await
                .map_err(map_s3_err)?;
            Ok(out.map(|o| o.body))
        })
    }

    fn put<'a>(
        &'a self,
        key: &'a str,
        value: Vec<u8>,
    ) -> StorageFuture<'a, Result<(), StorageError>> {
        let key = key.to_string();
        let this = self.clone();
        Box::pin(async move {
            validate_key(&key)?;
            if value.len() > MAX_VALUE_BYTES {
                return Err(StorageError::TooLarge {
                    max_bytes: MAX_VALUE_BYTES,
                });
            }
            let obj_key = this.full_key(&key);
            let _ = this
                .client
                .put_object(
                    &obj_key,
                    Bytes::from(value),
                    "application/octet-stream",
                    PutCondition::Unconditional,
                )
                .await
                .map_err(map_s3_err)?;
            Ok(())
        })
    }

    fn delete<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Result<(), StorageError>> {
        let key = key.to_string();
        let this = self.clone();
        Box::pin(async move {
            validate_key(&key)?;
            let obj_key = this.full_key(&key);
            this.client
                .delete_object(&obj_key, None)
                .await
                .map_err(map_s3_err)
        })
    }

    fn list<'a>(
        &'a self,
        prefix: &'a str,
        page_size: usize,
        cursor: Option<&'a str>,
    ) -> StorageFuture<'a, Result<ListPage, StorageError>> {
        let prefix = prefix.to_string();
        let cursor = cursor.map(ToOwned::to_owned);
        let this = self.clone();
        Box::pin(async move {
            validate_prefix(&prefix)?;
            let clamped = page_size.clamp(1, MAX_LIST_PAGE_SIZE) as u16;
            let trimmed = prefix.trim_end_matches('/');
            let s3_prefix = if trimmed.is_empty() {
                if this.prefix.is_empty() {
                    String::new()
                } else {
                    format!("{}/", this.prefix)
                }
            } else {
                format!("{}/", this.full_key(trimmed))
            };
            let page = this
                .client
                .list_objects_v2(&s3_prefix, clamped, cursor.as_deref())
                .await
                .map_err(map_s3_err)?;
            let dir_prefix = if trimmed.is_empty() {
                None
            } else {
                Some(format!("{trimmed}/"))
            };
            let keys = page
                .keys
                .into_iter()
                .filter_map(|raw| this.strip_prefix(&raw))
                .filter(|key| match dir_prefix.as_deref() {
                    None => true,
                    Some(dir) => key == trimmed || key.starts_with(dir),
                })
                .collect();
            Ok(ListPage {
                keys,
                next_cursor: page.next_continuation_token,
            })
        })
    }

    fn lock<'a>(
        &'a self,
        name: &'a str,
        ttl: Duration,
    ) -> StorageFuture<'a, Result<StorageLock, StorageError>> {
        let name = name.to_string();
        let this = self.clone();
        Box::pin(async move {
            validate_lock_name(&name)?;
            let obj_key = this.lock_object_key(&name);
            let token = random_token_hex();
            let deadline = tokio::time::Instant::now() + DEFAULT_LOCK_ACQUIRE_TIMEOUT;
            let mut attempt = 0u32;

            loop {
                let record = LockRecord {
                    owner: token.clone(),
                    expires_at_ms: now_unix_ms().saturating_add(ttl.as_millis() as u64),
                };
                let body = Bytes::from(serde_json::to_vec(&record).map_err(|err| {
                    StorageError::Backend {
                        backend: "s3",
                        message: format!("failed to serialize lock record: {err}"),
                    }
                })?);

                match this
                    .client
                    .put_object(
                        &obj_key,
                        body.clone(),
                        "application/json",
                        PutCondition::IfNoneMatchStar,
                    )
                    .await
                {
                    Ok(_) => return Ok(StorageLock::new(Arc::new(this), name, token, ttl)),
                    Err(S3Error::PreconditionFailed) => {
                        if let Some(existing) = this
                            .client
                            .get_object(&obj_key, 64 * 1024)
                            .await
                            .map_err(map_s3_err)?
                            && let Ok(parsed) = serde_json::from_slice::<LockRecord>(&existing.body)
                            && now_unix_ms() >= parsed.expires_at_ms
                        {
                            // Attempt conditional takeover via If-Match when an ETag is present.
                            if let Some(ref etag) = existing.etag {
                                match this
                                    .client
                                    .put_object(
                                        &obj_key,
                                        body.clone(),
                                        "application/json",
                                        PutCondition::IfMatch(etag.clone()),
                                    )
                                    .await
                                {
                                    Ok(_) => {
                                        return Ok(StorageLock::new(
                                            Arc::new(this),
                                            name,
                                            token,
                                            ttl,
                                        ));
                                    }
                                    Err(S3Error::PreconditionFailed) => {}
                                    Err(S3Error::Http {
                                        status: 400 | 501, ..
                                    }) => {
                                        // Fallback for S3 stores that only support conditional DELETE.
                                        let _ = this
                                            .client
                                            .delete_object(&obj_key, Some(etag.as_str()))
                                            .await;
                                        if this
                                            .client
                                            .put_object(
                                                &obj_key,
                                                body,
                                                "application/json",
                                                PutCondition::IfNoneMatchStar,
                                            )
                                            .await
                                            .is_ok()
                                        {
                                            return Ok(StorageLock::new(
                                                Arc::new(this),
                                                name,
                                                token,
                                                ttl,
                                            ));
                                        }
                                    }
                                    Err(err) => return Err(map_s3_err(err)),
                                }
                            } else if now_unix_ms() >= parsed.expires_at_ms.saturating_add(2_000) {
                                // Fallback for S3 stores that omit ETags on GET: require a
                                // 2-second expiry grace window and re-read ownership before returning.
                                let _ = this.client.delete_object(&obj_key, None).await;
                                if this
                                    .client
                                    .put_object(
                                        &obj_key,
                                        body,
                                        "application/json",
                                        PutCondition::IfNoneMatchStar,
                                    )
                                    .await
                                    .is_ok()
                                    && let Ok(Some(verify)) =
                                        this.client.get_object(&obj_key, 64 * 1024).await
                                    && let Ok(check) =
                                        serde_json::from_slice::<LockRecord>(&verify.body)
                                    && check.owner == token
                                {
                                    return Ok(StorageLock::new(Arc::new(this), name, token, ttl));
                                }
                            }
                        }
                    }
                    Err(err) => return Err(map_s3_err(err)),
                }

                if tokio::time::Instant::now() >= deadline {
                    return Err(StorageError::LockTimeout { name });
                }
                tokio::time::sleep(lock_retry_delay(attempt)).await;
                attempt = attempt.saturating_add(1);
            }
        })
    }
}

fn normalize_prefix(raw: &str) -> String {
    raw.trim().trim_matches('/').to_string()
}

fn map_s3_err(err: S3Error) -> StorageError {
    match err {
        S3Error::TooLarge { max_bytes } => StorageError::TooLarge { max_bytes },
        other => StorageError::Backend {
            backend: "s3",
            message: other.to_string(),
        },
    }
}
