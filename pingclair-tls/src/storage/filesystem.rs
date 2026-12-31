// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 📂 Local filesystem implementation of [`StorageBackend`].

use super::{
    DEFAULT_LOCK_ACQUIRE_TIMEOUT, ListPage, LockRecord, LockReleaser, MAX_LIST_PAGE_SIZE,
    MAX_VALUE_BYTES, StorageBackend, StorageError, StorageFuture, StorageLock, lock_retry_delay,
    now_unix_ms, random_token_hex, sha256_hex, validate_key, validate_lock_name, validate_prefix,
};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// 📂 Local directory TLS storage backend.
#[derive(Debug, Clone)]
pub struct FilesystemStorage {
    root: PathBuf,
}

impl FilesystemStorage {
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
        }
    }

    /// Returns the filesystem root path.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn key_path(&self, key: &str) -> Result<PathBuf, StorageError> {
        validate_key(key)?;
        Ok(self.root.join(key))
    }

    fn lock_path(&self, name: &str) -> Result<PathBuf, StorageError> {
        validate_lock_name(name)?;
        Ok(self
            .root
            .join("locks")
            .join(format!("{}.lock", sha256_hex(name.as_bytes()))))
    }

    fn try_create_lock(
        root: &Path,
        path: &Path,
        owner: &str,
        ttl: Duration,
    ) -> Result<bool, StorageError> {
        if let Some(parent) = path.parent() {
            crate::secure_file::ensure_private_dir_under(root, parent)?;
        }
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(path) {
            Ok(mut file) => {
                let record = LockRecord {
                    owner: owner.to_string(),
                    expires_at_ms: now_unix_ms().saturating_add(ttl.as_millis() as u64),
                };
                let bytes = serde_json::to_vec(&record).map_err(|err| StorageError::Backend {
                    backend: "file_system",
                    message: format!("failed to serialize lock record: {err}"),
                })?;
                file.write_all(&bytes)?;
                file.sync_all()?;
                Ok(true)
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    fn reap_if_expired(root: &Path, path: &Path) -> Result<(), StorageError> {
        let Some(_guard) = try_acquire_lock_guard(root, path)? else {
            return Ok(());
        };
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        if meta.file_type().is_symlink() {
            return Err(StorageError::Backend {
                backend: "file_system",
                message: "refusing to follow symlink lockfile".into(),
            });
        }
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        let expired = match serde_json::from_slice::<LockRecord>(&bytes) {
            Ok(record) => now_unix_ms() >= record.expires_at_ms,
            Err(_) => {
                // Unparseable lockfile older than grace period can be reaped.
                meta.modified()
                    .ok()
                    .and_then(|m| m.elapsed().ok())
                    .is_some_and(|age| age > Duration::from_secs(60))
            }
        };
        if expired {
            match std::fs::remove_file(path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }
        Ok(())
    }
}

impl LockReleaser for FilesystemStorage {
    fn release<'a>(
        &'a self,
        name: &'a str,
        token: &'a str,
    ) -> StorageFuture<'a, Result<(), StorageError>> {
        let name = name.to_string();
        let token = token.to_string();
        let this = self.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let path = this.lock_path(&name)?;
                let _guard = acquire_lock_guard_blocking(&this.root, &path)?;
                let meta = match std::fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                    Err(err) => return Err(err.into()),
                };
                if meta.file_type().is_symlink() {
                    return Ok(());
                }
                let bytes = match std::fs::read(&path) {
                    Ok(b) => b,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                    Err(err) => return Err(err.into()),
                };
                if let Ok(record) = serde_json::from_slice::<LockRecord>(&bytes)
                    && record.owner == token
                {
                    match std::fs::remove_file(&path) {
                        Ok(()) => {}
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                        Err(err) => return Err(err.into()),
                    }
                }
                Ok(())
            })
            .await
            .map_err(|err| StorageError::Backend {
                backend: "file_system",
                message: format!("unlock task failed: {err}"),
            })?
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
            tokio::task::spawn_blocking(move || {
                let path = this.lock_path(&name)?;
                let _guard = acquire_lock_guard_blocking(&this.root, &path)?;
                let meta = match std::fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                    Err(err) => return Err(err.into()),
                };
                if meta.file_type().is_symlink() {
                    return Ok(false);
                }
                let bytes = match std::fs::read(&path) {
                    Ok(b) => b,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                    Err(err) => return Err(err.into()),
                };
                let Ok(record) = serde_json::from_slice::<LockRecord>(&bytes) else {
                    return Ok(false);
                };
                if record.owner != token {
                    return Ok(false);
                }
                let updated = LockRecord {
                    owner: token,
                    expires_at_ms: now_unix_ms().saturating_add(ttl.as_millis() as u64),
                };
                let encoded =
                    serde_json::to_vec(&updated).map_err(|err| StorageError::Backend {
                        backend: "file_system",
                        message: format!("failed to serialize lock record: {err}"),
                    })?;
                crate::secure_file::write_private_file(&path, &encoded)?;
                Ok(true)
            })
            .await
            .map_err(|err| StorageError::Backend {
                backend: "file_system",
                message: format!("lock refresh task failed: {err}"),
            })?
        })
    }
}

impl StorageBackend for FilesystemStorage {
    fn is_remote(&self) -> bool {
        false
    }

    fn backend_name(&self) -> &'static str {
        "file_system"
    }

    fn get<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Result<Option<Vec<u8>>, StorageError>> {
        let key = key.to_string();
        let this = self.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let path = this.key_path(&key)?;
                let meta = match std::fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(err) => return Err(err.into()),
                };
                if meta.file_type().is_symlink() {
                    return Err(StorageError::Backend {
                        backend: "file_system",
                        message: format!("refusing to read symlink at key {key:?}"),
                    });
                }
                if meta.len() > MAX_VALUE_BYTES as u64 {
                    return Err(StorageError::TooLarge {
                        max_bytes: MAX_VALUE_BYTES,
                    });
                }
                let bytes = std::fs::read(&path)?;
                if bytes.len() > MAX_VALUE_BYTES {
                    return Err(StorageError::TooLarge {
                        max_bytes: MAX_VALUE_BYTES,
                    });
                }
                Ok(Some(bytes))
            })
            .await
            .map_err(|err| StorageError::Backend {
                backend: "file_system",
                message: format!("get task failed: {err}"),
            })?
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
            if value.len() > MAX_VALUE_BYTES {
                return Err(StorageError::TooLarge {
                    max_bytes: MAX_VALUE_BYTES,
                });
            }
            tokio::task::spawn_blocking(move || {
                let path = this.key_path(&key)?;
                if let Some(parent) = path.parent() {
                    crate::secure_file::ensure_private_dir_under(&this.root, parent)?;
                }
                crate::secure_file::write_private_file(&path, &value)?;
                Ok(())
            })
            .await
            .map_err(|err| StorageError::Backend {
                backend: "file_system",
                message: format!("put task failed: {err}"),
            })?
        })
    }

    fn delete<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Result<(), StorageError>> {
        let key = key.to_string();
        let this = self.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let path = this.key_path(&key)?;
                match std::fs::remove_file(&path) {
                    Ok(()) => Ok(()),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(err) => Err(err.into()),
                }
            })
            .await
            .map_err(|err| StorageError::Backend {
                backend: "file_system",
                message: format!("delete task failed: {err}"),
            })?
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
            let limit = page_size.clamp(1, MAX_LIST_PAGE_SIZE);
            tokio::task::spawn_blocking(move || {
                let start = match cursor {
                    Some(raw) => raw.parse::<usize>().map_err(|_| StorageError::Backend {
                        backend: "file_system",
                        message: format!("invalid list cursor {raw:?}"),
                    })?,
                    None => 0,
                };
                if !this.root.exists() {
                    return Ok(ListPage {
                        keys: Vec::new(),
                        next_cursor: None,
                    });
                }
                let mut all = Vec::new();
                collect_keys(&this.root, &this.root, &mut all)?;
                all.sort();
                let trimmed = prefix.trim_end_matches('/');
                let dir_prefix = if trimmed.is_empty() {
                    None
                } else {
                    Some(format!("{trimmed}/"))
                };
                let filtered: Vec<String> = all
                    .into_iter()
                    .filter(|key| match dir_prefix.as_deref() {
                        None => true,
                        Some(dir) => key.starts_with(dir),
                    })
                    .collect();
                if start >= filtered.len() {
                    return Ok(ListPage {
                        keys: Vec::new(),
                        next_cursor: None,
                    });
                }
                let end = start.saturating_add(limit).min(filtered.len());
                let keys = filtered[start..end].to_vec();
                let next_cursor = if end < filtered.len() {
                    Some(end.to_string())
                } else {
                    None
                };
                Ok(ListPage { keys, next_cursor })
            })
            .await
            .map_err(|err| StorageError::Backend {
                backend: "file_system",
                message: format!("list task failed: {err}"),
            })?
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
            let path = this.lock_path(&name)?;
            let token = random_token_hex();
            let deadline = tokio::time::Instant::now() + DEFAULT_LOCK_ACQUIRE_TIMEOUT;
            let mut attempt = 0u32;
            loop {
                let p = path.clone();
                let root = this.root.clone();
                let tok = token.clone();
                let acquired = tokio::task::spawn_blocking(move || {
                    if Self::try_create_lock(&root, &p, &tok, ttl)? {
                        return Ok::<bool, StorageError>(true);
                    }
                    Self::reap_if_expired(&root, &p)?;
                    Self::try_create_lock(&root, &p, &tok, ttl)
                })
                .await
                .map_err(|err| StorageError::Backend {
                    backend: "file_system",
                    message: format!("lock task failed: {err}"),
                })??;
                if acquired {
                    return Ok(StorageLock::new(Arc::new(this), name, token, ttl));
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

/// 🔒 RAII guard backed by an atomic sibling directory (`<lock>.guard`).
struct LockDirGuard {
    dir: PathBuf,
}

impl Drop for LockDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.dir);
    }
}

fn guard_dir_for(lock_path: &Path) -> PathBuf {
    let mut os = lock_path.as_os_str().to_os_string();
    os.push(".guard");
    PathBuf::from(os)
}

fn try_acquire_lock_guard(
    root: &Path,
    lock_path: &Path,
) -> Result<Option<LockDirGuard>, StorageError> {
    if let Some(parent) = lock_path.parent() {
        crate::secure_file::ensure_private_dir_under(root, parent)?;
    }
    let dir = guard_dir_for(lock_path);
    match crate::secure_file::create_private_dir(&dir) {
        Ok(()) => Ok(Some(LockDirGuard { dir })),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            // Reap orphaned guard directories older than 10s; refuse symlinks.
            if let Ok(meta) = std::fs::symlink_metadata(&dir) {
                if meta.file_type().is_symlink() {
                    return Err(StorageError::Backend {
                        backend: "file_system",
                        message: "refusing to follow symlink lock guard directory".into(),
                    });
                }
                if meta
                    .modified()
                    .ok()
                    .and_then(|m| m.elapsed().ok())
                    .is_some_and(|age| age > Duration::from_secs(10))
                {
                    let _ = std::fs::remove_dir(&dir);
                    if crate::secure_file::create_private_dir(&dir).is_ok() {
                        return Ok(Some(LockDirGuard { dir }));
                    }
                }
            }
            Ok(None)
        }
        Err(err) => Err(err.into()),
    }
}

fn acquire_lock_guard_blocking(
    root: &Path,
    lock_path: &Path,
) -> Result<Option<LockDirGuard>, StorageError> {
    for _ in 0..50 {
        if let Some(guard) = try_acquire_lock_guard(root, lock_path)? {
            return Ok(Some(guard));
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    Ok(None)
}

fn collect_keys(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), StorageError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .map_err(|err| StorageError::Backend {
                backend: "file_system",
                message: err.to_string(),
            })?;
        let key = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        if key == "locks" || key.starts_with("locks/") {
            continue;
        }
        if meta.is_dir() {
            collect_keys(root, &path, out)?;
        } else if meta.is_file() {
            out.push(key);
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    }

    #[tokio::test]
    async fn put_and_lock_create_owner_only_directories_within_root() {
        let outer = tempfile::tempdir().unwrap();
        std::fs::set_permissions(outer.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let store_root = outer.path().join("storage");
        let storage = FilesystemStorage::new(&store_root);

        storage
            .put(
                "certificates/local/example.test/example.test.key",
                b"k".to_vec(),
            )
            .await
            .unwrap();
        let lock = storage
            .lock("cert/example.test", Duration::from_secs(30))
            .await
            .unwrap();

        assert_eq!(mode(outer.path()), 0o755);
        assert_eq!(mode(&store_root), 0o700);
        assert_eq!(mode(&store_root.join("certificates")), 0o700);
        assert_eq!(mode(&store_root.join("certificates/local")), 0o700);
        assert_eq!(
            mode(&store_root.join("certificates/local/example.test")),
            0o700
        );
        assert_eq!(mode(&store_root.join("locks")), 0o700);

        lock.unlock().await.unwrap();
    }

    #[tokio::test]
    async fn lock_fails_closed_when_locks_dir_is_a_symlink() {
        let outer = tempfile::tempdir().unwrap();
        let victim = tempfile::tempdir().unwrap();
        std::fs::set_permissions(victim.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let store_root = outer.path().join("storage");
        std::fs::create_dir(&store_root).unwrap();
        std::os::unix::fs::symlink(victim.path(), store_root.join("locks")).unwrap();

        let storage = FilesystemStorage::new(&store_root);
        let err = storage
            .lock("cert/example.test", Duration::from_secs(30))
            .await
            .expect_err("symlinked locks directory must fail closed");
        assert!(err.to_string().contains("symlink"), "{err}");
        assert_eq!(mode(victim.path()), 0o755);
        assert!(std::fs::read_dir(victim.path()).unwrap().next().is_none());
    }
}
