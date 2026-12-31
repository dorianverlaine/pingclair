// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Persistent Challenge Handler
//!
//! 💾 ACME Challenge Handler that persists tokens to disk.
//!
//! **Purpose:**
//! Ensures that pending HTTP-01 challenge tokens survive service restarts.
//! This is critical for reliable certificate issuance in production environments.

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

// MARK: - internal Types

/// A stored ACME challenge token entry.
#[derive(Clone, Serialize, Deserialize)]
struct TokenEntry {
    /// The authorization key content expected by the ACME server.
    key_authorization: String,

    /// Timestamp of creation, used for garbage collection.
    created_at: u64,
}

/// The on-disk serialization format.
#[derive(Serialize, Deserialize)]
struct TokenStorage {
    tokens: std::collections::HashMap<String, TokenEntry>,
}

// MARK: - Challenge Handler

/// A thread-safe handler that persists HTTP-01 tokens to a JSON file.
pub struct PersistentChallengeHandler {
    /// In-memory cache of active tokens.
    tokens: Arc<RwLock<std::collections::HashMap<String, TokenEntry>>>,

    /// Path to the persistence file (e.g., `acme-challenges.json`).
    storage_path: PathBuf,

    /// 🔒 Serializes mutations with their durable snapshot publication.
    persist_lock: Arc<Mutex<()>>,
}

impl PersistentChallengeHandler {
    /// Creates a new persistent handler backed by the specified file path.
    ///
    /// Automatically loads existing tokens from disk if the file exists.
    pub async fn new(
        storage_path: PathBuf,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let mut tokens = std::collections::HashMap::new();

        // 1. Load existing state
        if storage_path.exists() {
            match tokio::fs::read_to_string(&storage_path).await {
                Ok(content) => {
                    if let Ok(stored) = serde_json::from_str::<TokenStorage>(&content) {
                        tokens = stored.tokens;
                        tracing::info!("💾 Loaded {} persisted ACME tokens", tokens.len());
                    } else {
                        tracing::warn!("⚠️ Corrupt challenge file found, starting fresh");
                    }
                }
                Err(e) => {
                    tracing::warn!("⚠️ Failed to read challenge file: {}", e);
                }
            }
        }

        // 2. Ensure directory structure (new dirs are owner-only on Unix;
        // existing parent directories keep their mode).
        if let Some(parent) = storage_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            let parent = parent.to_path_buf();
            tokio::task::spawn_blocking(move || {
                crate::secure_file::create_private_dir_all(&parent)
            })
            .await??;
        }

        let handler = Self {
            tokens: Arc::new(RwLock::new(tokens)),
            storage_path,
            persist_lock: Arc::new(Mutex::new(())),
        };

        // 3. Initial save (verify write permissions)
        handler.save_tokens().await?;

        Ok(handler)
    }

    // MARK: - Internal Helpers

    /// Gets current Unix timestamp.
    fn current_time() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(std::time::Duration::from_secs(0))
            .as_secs()
    }

    /// Stores a token to memory and flushes to disk.
    async fn store_token(
        &self,
        token: String,
        key_auth: String,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let _persist_guard = self.persist_lock.lock().await;
        let entry = TokenEntry {
            key_authorization: key_auth,
            created_at: Self::current_time(),
        };
        let previous = self.tokens.write().insert(token.clone(), entry);

        if let Err(error) = self.persist_current().await {
            let mut tokens = self.tokens.write();
            if let Some(previous) = previous {
                tokens.insert(token, previous);
            } else {
                tokens.remove(&token);
            }
            return Err(error);
        }
        tracing::debug!("💾 Persisted ACME token");
        Ok(())
    }

    /// Removes a token and updates disk state.
    async fn remove_token(
        &self,
        token: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let _persist_guard = self.persist_lock.lock().await;
        let previous = self.tokens.write().remove(token);

        if let Err(error) = self.persist_current().await {
            if let Some(previous) = previous {
                self.tokens.write().insert(token.to_string(), previous);
            }
            return Err(error);
        }
        tracing::debug!("🗑️ Removed ACME token");
        Ok(())
    }

    /// Serializes current state to JSON file.
    async fn save_tokens(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let _persist_guard = self.persist_lock.lock().await;
        self.persist_current().await
    }

    /// 🔐 Publishes the current token snapshot through an atomic private file.
    async fn persist_current(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let storage = TokenStorage {
            tokens: self.tokens.read().clone(),
        };
        let json = serde_json::to_string(&storage)?;
        let storage_path = self.storage_path.clone();
        tokio::task::spawn_blocking(move || {
            crate::secure_file::write_private_file(&storage_path, json.as_bytes())
        })
        .await
        .map_err(|error| std::io::Error::other(format!("challenge writer failed: {error}")))??;
        Ok(())
    }

    /// Garbage Collects expired tokens (Older than 24h).
    pub async fn cleanup_expired(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        const TOKEN_TTL_SECS: u64 = 24 * 3600; // 24 hours
        let current_time = Self::current_time();

        let _persist_guard = self.persist_lock.lock().await;
        let original = self.tokens.read().clone();
        let removed_count = {
            let mut tokens = self.tokens.write();
            let before = tokens.len();
            tokens.retain(|_, entry| current_time - entry.created_at < TOKEN_TTL_SECS);
            before - tokens.len()
        };

        if removed_count > 0 {
            if let Err(error) = self.persist_current().await {
                *self.tokens.write() = original;
                return Err(error);
            }
            tracing::info!("🧹 GC: Cleaned {} expired challenge tokens", removed_count);
        }

        Ok(())
    }
}

// MARK: - Trait Implementation

#[async_trait::async_trait]
impl crate::acme::ChallengeHandler for PersistentChallengeHandler {
    async fn deploy(
        &self,
        challenge: &crate::acme::ChallengeResponse,
    ) -> Result<(), crate::acme::AcmeError> {
        self.store_token(challenge.token.clone(), challenge.key_authorization.clone())
            .await
            .map_err(|error| {
                crate::acme::AcmeError::ChallengeFailed(format!(
                    "Failed to persist HTTP-01 token: {error}"
                ))
            })
    }

    async fn cleanup(
        &self,
        challenge: &crate::acme::ChallengeResponse,
    ) -> Result<(), crate::acme::AcmeError> {
        self.remove_token(&challenge.token).await.map_err(|error| {
            crate::acme::AcmeError::ChallengeFailed(format!(
                "Failed to remove HTTP-01 token: {error}"
            ))
        })
    }

    fn get_token(&self, token: &str) -> Option<String> {
        self.tokens
            .read()
            .get(token)
            .map(|entry| entry.key_authorization.clone())
    }
}

// MARK: - Clone

impl Clone for PersistentChallengeHandler {
    fn clone(&self) -> Self {
        Self {
            tokens: Arc::clone(&self.tokens),
            storage_path: self.storage_path.clone(),
            persist_lock: Arc::clone(&self.persist_lock),
        }
    }
}

// MARK: - Shared Storage Challenge Handler

const CHALLENGE_TOKEN_TTL_SECS: u64 = 24 * 3600;
const MAX_CACHE_ENTRIES: usize = 1024;
const REMOTE_POSITIVE_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(15);
const REMOTE_NEGATIVE_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(1);
const LOCAL_DEPLOY_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(3600);
const MAX_CONCURRENT_LOOKUPS: usize = 16;

#[derive(Clone)]
struct CachedChallenge {
    entry: Option<TokenEntry>,
    expires_at: std::time::Instant,
}

/// 🌐 HTTP-01 challenge handler backed by a shared [`crate::storage::StorageBackend`].
///
/// Each token lives at its own key (`acme/challenges/<sha256>.json`) so peer
/// nodes deploy and clean up concurrent validations without clobbering one
/// another, and a node that did not start the order still answers the probe.
/// Remote lookups validate RFC 8555 token syntax, cache hits briefly (15s)
/// and misses for 1s, and cap concurrent backend reads to blunt random-token
/// amplification.
pub struct StorageChallengeHandler {
    backend: Arc<dyn crate::storage::StorageBackend>,
    cache: Arc<RwLock<std::collections::HashMap<String, CachedChallenge>>>,
    lookup_slots: Arc<tokio::sync::Semaphore>,
}

impl StorageChallengeHandler {
    pub fn new(backend: Arc<dyn crate::storage::StorageBackend>) -> Self {
        Self {
            backend,
            cache: Arc::new(RwLock::new(std::collections::HashMap::new())),
            lookup_slots: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_LOOKUPS)),
        }
    }

    fn is_valid_token(token: &str) -> bool {
        !token.is_empty()
            && token.len() <= 256
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }

    fn challenge_key(token: &str) -> String {
        format!(
            "acme/challenges/{}.json",
            crate::storage::sha256_hex(token.as_bytes())
        )
    }

    fn is_fresh(entry: &TokenEntry) -> bool {
        let now = PersistentChallengeHandler::current_time();
        now.saturating_sub(entry.created_at) < CHALLENGE_TOKEN_TTL_SECS
    }

    fn insert_cache(&self, token: String, entry: Option<TokenEntry>, ttl: std::time::Duration) {
        let now = std::time::Instant::now();
        let mut cache = self.cache.write();
        if cache.len() >= MAX_CACHE_ENTRIES {
            cache.retain(|_, v| v.expires_at > now);
            if cache.len() >= MAX_CACHE_ENTRIES {
                // Evict one arbitrary stale/old entry to stay strictly bounded.
                if let Some(first_key) = cache.keys().next().cloned() {
                    cache.remove(&first_key);
                }
            }
        }
        cache.insert(
            token,
            CachedChallenge {
                entry,
                expires_at: now + ttl,
            },
        );
    }

    fn lookup_cache(&self, token: &str) -> Option<Option<String>> {
        let now = std::time::Instant::now();
        let cached = self.cache.read().get(token).cloned()?;
        if now >= cached.expires_at {
            self.cache.write().remove(token);
            return None;
        }
        match cached.entry {
            Some(entry) if Self::is_fresh(&entry) => Some(Some(entry.key_authorization)),
            Some(_) => {
                self.cache.write().remove(token);
                Some(None)
            }
            None => Some(None),
        }
    }
}

impl Clone for StorageChallengeHandler {
    fn clone(&self) -> Self {
        Self {
            backend: Arc::clone(&self.backend),
            cache: Arc::clone(&self.cache),
            lookup_slots: Arc::clone(&self.lookup_slots),
        }
    }
}

#[async_trait::async_trait]
impl crate::acme::ChallengeHandler for StorageChallengeHandler {
    async fn deploy(
        &self,
        challenge: &crate::acme::ChallengeResponse,
    ) -> Result<(), crate::acme::AcmeError> {
        let key = Self::challenge_key(&challenge.token);
        let entry = TokenEntry {
            key_authorization: challenge.key_authorization.clone(),
            created_at: PersistentChallengeHandler::current_time(),
        };
        let payload = serde_json::to_vec(&entry).map_err(|error| {
            crate::acme::AcmeError::ChallengeFailed(format!(
                "Failed to serialize HTTP-01 token: {error}"
            ))
        })?;
        self.backend.put(&key, payload).await.map_err(|error| {
            crate::acme::AcmeError::ChallengeFailed(format!(
                "Failed to store HTTP-01 token in {}: {error}",
                self.backend.backend_name()
            ))
        })?;
        self.insert_cache(challenge.token.clone(), Some(entry), LOCAL_DEPLOY_CACHE_TTL);
        Ok(())
    }

    async fn cleanup(
        &self,
        challenge: &crate::acme::ChallengeResponse,
    ) -> Result<(), crate::acme::AcmeError> {
        let key = Self::challenge_key(&challenge.token);
        self.cache.write().remove(&challenge.token);
        self.backend.delete(&key).await.map_err(|error| {
            crate::acme::AcmeError::ChallengeFailed(format!(
                "Failed to remove HTTP-01 token from {}: {error}",
                self.backend.backend_name()
            ))
        })
    }

    fn get_token(&self, token: &str) -> Option<String> {
        if !Self::is_valid_token(token) {
            return None;
        }
        self.lookup_cache(token).flatten()
    }

    async fn resolve_token(&self, token: &str) -> Option<String> {
        if !Self::is_valid_token(token) {
            return None;
        }
        if let Some(hit) = self.lookup_cache(token) {
            return hit;
        }
        let Ok(_permit) = self.lookup_slots.try_acquire() else {
            return None;
        };
        let key = Self::challenge_key(token);
        match self.backend.get(&key).await {
            Ok(Some(bytes)) => match serde_json::from_slice::<TokenEntry>(&bytes) {
                Ok(entry) if Self::is_fresh(&entry) => {
                    let value = entry.key_authorization.clone();
                    self.insert_cache(token.to_string(), Some(entry), REMOTE_POSITIVE_CACHE_TTL);
                    Some(value)
                }
                Ok(_) => {
                    let _ = self.backend.delete(&key).await;
                    self.insert_cache(token.to_string(), None, REMOTE_NEGATIVE_CACHE_TTL);
                    None
                }
                Err(error) => {
                    tracing::warn!(
                        backend = self.backend.backend_name(),
                        error = %error,
                        "⚠️ Ignoring corrupt ACME challenge entry in shared storage"
                    );
                    self.insert_cache(token.to_string(), None, REMOTE_NEGATIVE_CACHE_TTL);
                    None
                }
            },
            Ok(None) => {
                self.insert_cache(token.to_string(), None, REMOTE_NEGATIVE_CACHE_TTL);
                None
            }
            Err(error) => {
                tracing::warn!(
                    backend = self.backend.backend_name(),
                    error = %error,
                    "⚠️ Failed to fetch ACME challenge token from shared storage"
                );
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acme::ChallengeHandler;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_persistent_storage() {
        let temp_dir = tempdir().unwrap();
        let storage_path = temp_dir.path().join("tokens.json");

        let handler = PersistentChallengeHandler::new(storage_path.clone())
            .await
            .unwrap();

        let challenge = crate::acme::ChallengeResponse {
            domain: "example.com".into(),
            challenge_type: crate::acme::ChallengeType::Http01,
            token: "token1".into(),
            key_authorization: "auth1".into(),
        };

        handler.deploy(&challenge).await.unwrap();

        assert_eq!(handler.get_token("token1"), Some("auth1".into()));

        // 💾 A successful deploy is already durable when the future returns.
        let handler2 = PersistentChallengeHandler::new(storage_path.clone())
            .await
            .unwrap();
        assert_eq!(handler2.get_token("token1"), Some("auth1".into()));

        handler.cleanup(&challenge).await.unwrap();
        assert_eq!(handler.get_token("token1"), None);
        let handler3 = PersistentChallengeHandler::new(storage_path.clone())
            .await
            .unwrap();
        assert_eq!(handler3.get_token("token1"), None);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let mode = std::fs::metadata(storage_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[tokio::test]
    async fn failed_persistence_rolls_back_the_visible_token() {
        let temp_dir = tempdir().unwrap();
        let storage_path = temp_dir.path().join("tokens.json");
        let handler = PersistentChallengeHandler::new(storage_path.clone())
            .await
            .unwrap();
        std::fs::remove_file(&storage_path).unwrap();
        std::fs::create_dir(&storage_path).unwrap();

        let challenge = crate::acme::ChallengeResponse {
            domain: "example.com".into(),
            challenge_type: crate::acme::ChallengeType::Http01,
            token: "token1".into(),
            key_authorization: "auth1".into(),
        };

        assert!(handler.deploy(&challenge).await.is_err());
        assert_eq!(handler.get_token("token1"), None);
    }
}
