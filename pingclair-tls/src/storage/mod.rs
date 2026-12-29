// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🗄️ Shared TLS storage abstraction for ACME accounts, HTTP-01 challenges,
//! certificates, and internal CA state.
//!
//! Backends implement one small KV + bounded paginated `list` + TTL `lock`
//! interface without `#[async_trait]`. Remote backends never fall back to the
//! local filesystem: unreachable or unauthorized stores fail closed.

pub mod filesystem;
pub mod redis;
pub mod s3;

pub use filesystem::FilesystemStorage;
pub use pingclair_s3::MaskedSecret;
pub use redis::{RedisBackendOptions, RedisStorage};
pub use s3::{S3BackendOptions, S3Storage};

use ring::rand::{SecureRandom, SystemRandom};
use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// 📄 Hard ceiling on keys returned by a single [`StorageBackend::list`] call.
pub const MAX_LIST_PAGE_SIZE: usize = 256;

/// 📄 Hard ceiling on total keys collected by [`list_all_bounded`].
pub const MAX_LIST_TOTAL_KEYS: usize = 65_536;

/// 📦 Hard ceiling on a single stored value (16 MiB).
pub const MAX_VALUE_BYTES: usize = 16 << 20;

/// ⏱️ Default TTL for storage locks protecting certificate/account mutations.
pub const DEFAULT_LOCK_TTL: Duration = Duration::from_secs(30);

/// ⏱️ Maximum wait when acquiring a contended storage lock.
pub const DEFAULT_LOCK_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(30);

/// 🔮 Boxed async result returned by [`StorageBackend`] methods.
pub type StorageFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// ❌ Errors returned by [`StorageBackend`] operations.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("invalid storage configuration: {0}")]
    Config(String),
    #[error("invalid storage key {key:?}: {reason}")]
    InvalidKey { key: String, reason: String },
    #[error("storage value exceeded {max_bytes} bytes")]
    TooLarge { max_bytes: usize },
    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("storage backend error ({backend}): {message}")]
    Backend {
        backend: &'static str,
        message: String,
    },
    #[error("timed out acquiring storage lock {name:?}")]
    LockTimeout { name: String },
    #[error("storage list pagination cursor did not advance")]
    PaginationStuck,
    #[error("storage list exceeded {max_keys} total keys")]
    ListLimitExceeded { max_keys: usize },
}

/// 📄 One bounded page returned by [`StorageBackend::list`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListPage {
    pub keys: Vec<String>,
    pub next_cursor: Option<String>,
}

/// Internal lock-release and lease-renewal hook invoked by [`StorageLock`].
pub trait LockReleaser: Send + Sync {
    fn release<'a>(
        &'a self,
        name: &'a str,
        token: &'a str,
    ) -> StorageFuture<'a, Result<(), StorageError>>;

    /// Extends the lease TTL if `token` still owns `name`. Returns `Ok(false)`
    /// when ownership has already been lost.
    fn refresh<'a>(
        &'a self,
        name: &'a str,
        token: &'a str,
        ttl: Duration,
    ) -> StorageFuture<'a, Result<bool, StorageError>>;
}

/// 🔒 Active TTL lock lease held against a [`StorageBackend`].
///
/// Call [`Self::unlock`] explicitly so errors are observed; `Drop` aborts any
/// active renewal heartbeat and triggers a best-effort asynchronous release if
/// a Tokio runtime handle is available.
pub struct StorageLock {
    releaser: Arc<dyn LockReleaser>,
    name: String,
    token: String,
    released: Arc<AtomicBool>,
    heartbeat: Option<tokio::task::JoinHandle<()>>,
}

impl StorageLock {
    pub(crate) fn new(
        releaser: Arc<dyn LockReleaser>,
        name: String,
        token: String,
        ttl: Duration,
    ) -> Self {
        let mut lock = Self {
            releaser,
            name,
            token,
            released: Arc::new(AtomicBool::new(false)),
            heartbeat: None,
        };
        if ttl >= Duration::from_secs(6) {
            lock.enable_heartbeat(ttl);
        }
        lock
    }

    /// 💓 Starts a background lease-renewal task refreshing at `ttl / 3`.
    pub fn enable_heartbeat(&mut self, ttl: Duration) {
        if let Some(prev) = self.heartbeat.take() {
            prev.abort();
        }
        let interval = (ttl / 3).max(Duration::from_millis(20));
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let releaser = Arc::clone(&self.releaser);
            let name = self.name.clone();
            let token = self.token.clone();
            let released = Arc::clone(&self.released);
            self.heartbeat = Some(handle.spawn(async move {
                loop {
                    tokio::time::sleep(interval).await;
                    if released.load(Ordering::SeqCst) {
                        break;
                    }
                    match releaser.refresh(&name, &token, ttl).await {
                        Ok(true) => {}
                        Ok(false) => {
                            tracing::warn!(lock = %name, "⚠️ Lost storage lock ownership during heartbeat");
                            break;
                        }
                        Err(err) => {
                            tracing::warn!(lock = %name, error = %err, "⚠️ Storage lock heartbeat refresh failed");
                        }
                    }
                }
            }));
        }
    }

    /// 🔓 Releases the lock if this lease still owns it.
    pub async fn unlock(mut self) -> Result<(), StorageError> {
        if let Some(task) = self.heartbeat.take() {
            task.abort();
        }
        if self.released.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        self.releaser.release(&self.name, &self.token).await
    }
}

impl Drop for StorageLock {
    fn drop(&mut self) {
        if let Some(task) = self.heartbeat.take() {
            task.abort();
        }
        if self.released.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let releaser = Arc::clone(&self.releaser);
            let name = self.name.clone();
            let token = self.token.clone();
            handle.spawn(async move {
                if let Err(err) = releaser.release(&name, &token).await {
                    tracing::warn!(lock = %name, error = %err, "⚠️ Best-effort storage lock release failed");
                }
            });
        }
    }
}

impl fmt::Debug for StorageLock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageLock")
            .field("name", &self.name)
            .field("released", &self.released.load(Ordering::Relaxed))
            .finish()
    }
}

/// 🗄️ Shared KV + bounded paginated `list` + TTL `lock` contract.
pub trait StorageBackend: Send + Sync + fmt::Debug {
    /// Returns `true` for remote backends (S3, Redis) that must never fall back
    /// to local disk.
    fn is_remote(&self) -> bool;

    /// Short backend identifier for logs and error messages.
    fn backend_name(&self) -> &'static str;

    /// Reads the value at `key`, or `Ok(None)` when absent.
    fn get<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Result<Option<Vec<u8>>, StorageError>>;

    /// Stores `value` at `key`, enforcing [`MAX_VALUE_BYTES`].
    fn put<'a>(
        &'a self,
        key: &'a str,
        value: Vec<u8>,
    ) -> StorageFuture<'a, Result<(), StorageError>>;

    /// Deletes `key` if present (missing key is `Ok(())`).
    fn delete<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Result<(), StorageError>>;

    /// Lists up to `page_size.clamp(1, MAX_LIST_PAGE_SIZE)` keys under `prefix`.
    /// Keys belonging to the internal `locks/` namespace are always excluded.
    fn list<'a>(
        &'a self,
        prefix: &'a str,
        page_size: usize,
        cursor: Option<&'a str>,
    ) -> StorageFuture<'a, Result<ListPage, StorageError>>;

    /// Acquires a TTL-bounded lock named `name`.
    fn lock<'a>(
        &'a self,
        name: &'a str,
        ttl: Duration,
    ) -> StorageFuture<'a, Result<StorageLock, StorageError>>;

    /// Verifies basic reachability and authorization at startup.
    fn probe<'a>(&'a self) -> StorageFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let _ = self.list("", 1, None).await?;
            Ok(())
        })
    }
}

/// 🔎 Lists all keys under `prefix` using bounded pagination and cycle detection.
pub async fn list_all_bounded(
    backend: &dyn StorageBackend,
    prefix: &str,
) -> Result<Vec<String>, StorageError> {
    validate_prefix(prefix)?;
    let mut keys = Vec::new();
    let mut seen_cursors = HashSet::new();
    let mut cursor: Option<String> = None;

    loop {
        let page = backend
            .list(prefix, MAX_LIST_PAGE_SIZE, cursor.as_deref())
            .await?;
        if keys.len().saturating_add(page.keys.len()) > MAX_LIST_TOTAL_KEYS {
            return Err(StorageError::ListLimitExceeded {
                max_keys: MAX_LIST_TOTAL_KEYS,
            });
        }
        keys.extend(page.keys);

        match page.next_cursor {
            Some(next) if !next.is_empty() => {
                if !seen_cursors.insert(next.clone()) {
                    return Err(StorageError::PaginationStuck);
                }
                cursor = Some(next);
            }
            _ => return Ok(keys),
        }
    }
}

/// 🛡️ Validates a logical storage key (slash-delimited, relative, non-empty).
pub fn validate_key(key: &str) -> Result<(), StorageError> {
    if key.is_empty() {
        return Err(StorageError::InvalidKey {
            key: key.to_string(),
            reason: "key must not be empty".into(),
        });
    }
    if key.starts_with('/') || key.ends_with('/') {
        return Err(StorageError::InvalidKey {
            key: key.to_string(),
            reason: "key must not start or end with `/`".into(),
        });
    }
    if key.contains('\0') || key.contains('\\') {
        return Err(StorageError::InvalidKey {
            key: key.to_string(),
            reason: "key must not contain NUL bytes or backslashes".into(),
        });
    }
    if key == "locks" || key.starts_with("locks/") {
        return Err(StorageError::InvalidKey {
            key: key.to_string(),
            reason: "keys under `locks/` are reserved for lock leases".into(),
        });
    }
    for segment in key.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(StorageError::InvalidKey {
                key: key.to_string(),
                reason: "key must not contain empty, `.`, or `..` segments".into(),
            });
        }
    }
    Ok(())
}

/// 🛡️ Validates a list prefix (`""` allowed; otherwise normalized segments).
pub fn validate_prefix(prefix: &str) -> Result<(), StorageError> {
    if prefix.is_empty() {
        return Ok(());
    }
    let trimmed = prefix.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(StorageError::InvalidKey {
            key: prefix.to_string(),
            reason: "prefix must not start with `/`".into(),
        });
    }
    validate_key(trimmed)
}

/// 🛡️ Validates a logical lock name.
pub fn validate_lock_name(name: &str) -> Result<(), StorageError> {
    if name.is_empty() || name.contains('\0') || name.contains('\\') || name.contains("..") {
        return Err(StorageError::InvalidKey {
            key: name.to_string(),
            reason: "invalid lock name".into(),
        });
    }
    Ok(())
}

/// 🎲 Generates a 128-bit cryptographic random hex lock ownership token.
pub(crate) fn random_token_hex() -> String {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 16];
    if rng.fill(&mut bytes).is_err() {
        // Fallback only if OS CSPRNG fails unexpectedly; mix monotonic time + address.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = ((nanos >> ((i % 16) * 8)) & 0xff) as u8;
        }
    }
    hex_lower(&bytes)
}

/// 🕰️ Current Unix timestamp in milliseconds.
pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 🔑 Computes SHA-256 hex digest for mapping arbitrary lock names to safe keys.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    let hash = ring::digest::digest(&ring::digest::SHA256, data);
    hex_lower(hash.as_ref())
}

/// ⏱️ Computes a small jittered retry delay between 25 ms and 200 ms.
pub(crate) fn lock_retry_delay(attempt: u32) -> Duration {
    let base_ms = (25u64.saturating_mul(1u64 << attempt.min(3))).min(200);
    let jitter_byte = {
        let rng = SystemRandom::new();
        let mut buf = [0u8; 1];
        let _ = rng.fill(&mut buf);
        u64::from(buf[0])
    };
    Duration::from_millis(base_ms + (jitter_byte % 50))
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// 📦 Shared JSON payload stored inside filesystem and S3 TTL lock objects.
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct LockRecord {
    pub(crate) owner: String,
    pub(crate) expires_at_ms: u64,
}
