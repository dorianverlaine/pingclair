// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! 🔒 ACME TLS-ALPN-01 challenge certificate generator and store (RFC 8737).
//!
//! When an ACME server validates control over a domain with `tls-alpn-01`, it
//! opens a TLS connection carrying ALPN `acme-tls/1` and SNI set to the domain
//! under validation. The server must respond with a self-signed certificate
//! whose only DNS SAN matches that domain and which carries the critical
//! `id-pe-acmeIdentifier` extension (`1.3.6.1.5.5.7.1.31`) containing the DER
//! `OCTET STRING` of `SHA-256(keyAuthorization)`.
//!
//! RFC 8737 applies only to TCP TLS listeners (port 443 or `alt_tlsalpn_port`),
//! never to QUIC/HTTP/3.

use crate::acme::{AcmeError, ChallengeHandler, ChallengeResponse, ChallengeType};
use crate::storage::StorageBackend;
use parking_lot::RwLock;
use rcgen::{CertificateParams, CustomExtension, DistinguishedName, DnType, KeyPair, SanType};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;

/// 🏷️ ALPN protocol token mandated by RFC 8737 §3.
pub const ACME_TLS_ALPN_PROTO: &[u8] = b"acme-tls/1";

/// 🏷️ `id-pe-acmeIdentifier` extension OID (`1.3.6.1.5.5.7.1.31`).
pub const ACME_IDENTIFIER_OID: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 1, 31];

/// ⏱️ Maximum lifetime for an active TLS-ALPN-01 challenge entry.
const CHALLENGE_TTL_SECS: u64 = 15 * 60;

/// 🧱 Hard ceiling on in-memory active challenge entries.
const MAX_ACTIVE_ENTRIES: usize = 1024;

/// 🧱 Hard ceiling on cached remote lookup results.
const MAX_CACHE_ENTRIES: usize = 1024;

/// ⏱️ Positive cache TTL for challenges fetched from shared storage.
const REMOTE_POSITIVE_CACHE_TTL: Duration = Duration::from_secs(15);

/// ⏱️ Negative cache TTL to dampen repeated lookups for inactive SNIs.
const REMOTE_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(1);

/// 🚦 Maximum concurrent shared-storage lookups for `acme-tls/1` handshakes.
const MAX_CONCURRENT_LOOKUPS: usize = 16;

/// 🔤 Normalizes a challenge identifier (lowercase ASCII, no trailing dot).
pub fn normalize_challenge_domain(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

/// 🃏 Returns whether `domain` is a wildcard identifier.
///
/// RFC 8737 §3 forbids `tls-alpn-01` validation for wildcard names; callers
/// must use `dns-01` instead.
pub fn is_wildcard_domain(domain: &str) -> bool {
    domain.starts_with("*.") || domain.contains('*')
}

/// 🔎 Finds `target` inside a raw RFC 7301 length-prefixed ALPN protocol list.
///
/// Returns `None` on malformed framing (zero-length or truncated entry).
pub fn find_alpn_protocol<'a>(alpn_wire: &'a [u8], target: &[u8]) -> Option<&'a [u8]> {
    let mut rest = alpn_wire;
    while !rest.is_empty() {
        let len = rest[0] as usize;
        if len == 0 || rest.len() < 1 + len {
            return None;
        }
        let proto = &rest[1..1 + len];
        if proto == target {
            return Some(proto);
        }
        rest = &rest[1 + len..];
    }
    None
}

/// 🔎 Returns whether a raw RFC 7301 ALPN protocol list offers `acme-tls/1`.
pub fn alpn_list_offers_acme_tls(alpn_wire: &[u8]) -> bool {
    find_alpn_protocol(alpn_wire, ACME_TLS_ALPN_PROTO).is_some()
}

/// 🔎 Returns whether a TLS ClientHello ALPN extension payload offers `acme-tls/1`.
///
/// The extension body carries a 2-byte big-endian length prefix followed by
/// one or more 1-byte length-prefixed protocol names (RFC 7301 §3.1).
pub fn alpn_extension_offers_acme_tls(ext_bytes: &[u8]) -> bool {
    if ext_bytes.len() < 3 {
        return false;
    }
    let list_len = u16::from_be_bytes([ext_bytes[0], ext_bytes[1]]) as usize;
    if ext_bytes.len() != 2 + list_len {
        return false;
    }
    let list = &ext_bytes[2..];
    // Validate the whole list framing first so a trailing truncated entry is rejected.
    let mut rest = list;
    let mut found = false;
    while !rest.is_empty() {
        let len = rest[0] as usize;
        if len == 0 || rest.len() < 1 + len {
            return false;
        }
        if &rest[1..1 + len] == ACME_TLS_ALPN_PROTO {
            found = true;
        }
        rest = &rest[1 + len..];
    }
    found
}

/// 🔐 Generates an ephemeral self-signed RFC 8737 validation certificate and
/// private key PEM pair.
///
/// Rejects empty and wildcard identifiers. Never logs `key_authorization` or
/// the generated private key.
pub fn generate_tls_alpn_cert(
    domain: &str,
    key_authorization: &str,
) -> Result<(String, String), AcmeError> {
    let normalized = normalize_challenge_domain(domain);
    if normalized.is_empty() {
        return Err(AcmeError::ChallengeFailed(
            "TLS-ALPN-01 identifier must not be empty".to_string(),
        ));
    }
    if is_wildcard_domain(&normalized) {
        return Err(AcmeError::ChallengeFailed(format!(
            "TLS-ALPN-01 cannot validate wildcard identifier `{normalized}`; use DNS-01"
        )));
    }
    if key_authorization.is_empty() {
        return Err(AcmeError::ChallengeFailed(
            "TLS-ALPN-01 key authorization must not be empty".to_string(),
        ));
    }

    let dns_name = normalized.clone().try_into().map_err(|error| {
        AcmeError::ChallengeFailed(format!(
            "TLS-ALPN-01 identifier `{normalized}` is not a valid DNS name: {error}"
        ))
    })?;

    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, normalized.clone());
    params.subject_alt_names = vec![SanType::DnsName(dns_name)];

    // 🕰️ Allow modest clock skew between the ACME validator and this host.
    let now = SystemTime::now();
    params.not_before = (now - Duration::from_secs(3600)).into();
    params.not_after = (now + Duration::from_secs(24 * 3600)).into();

    let key_auth_digest = digest(&SHA256, key_authorization.as_bytes());
    params
        .custom_extensions
        .push(CustomExtension::new_acme_identifier(
            key_auth_digest.as_ref(),
        ));

    let key_pair = KeyPair::generate().map_err(|error| {
        AcmeError::CertGeneration(format!(
            "Failed to generate ephemeral TLS-ALPN-01 key: {error}"
        ))
    })?;
    let cert = params.self_signed(&key_pair).map_err(|error| {
        AcmeError::CertGeneration(format!(
            "Failed to self-sign TLS-ALPN-01 certificate for `{normalized}`: {error}"
        ))
    })?;

    Ok((cert.pem(), key_pair.serialize_pem()))
}

// MARK: - Storage & Lookup Handler

/// 🗄️ Serializable TLS-ALPN-01 challenge record stored in shared backends.
///
/// Custom `Debug` omits `key_pem` so formatting never leaks ephemeral private keys.
#[derive(Clone, Serialize, Deserialize)]
struct StoredChallengeCert {
    cert_pem: String,
    key_pem: String,
    created_at: u64,
}

impl std::fmt::Debug for StoredChallengeCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredChallengeCert")
            .field("created_at", &self.created_at)
            .field("key_pem", &"[redacted]")
            .finish()
    }
}

#[derive(Clone)]
struct LocalChallengeEntry {
    cert: StoredChallengeCert,
    key_auth_digest: [u8; 32],
}

#[derive(Clone)]
struct CachedRemoteEntry {
    cert: Option<StoredChallengeCert>,
    expires_at: Instant,
}

/// 🔐 Serves and manages active TLS-ALPN-01 validation certificates.
///
/// Supports both local in-memory storage and a shared [`StorageBackend`] so
/// peer nodes can answer `acme-tls/1` handshakes asynchronously without
/// blocking a synchronous BoringSSL callback.
pub struct TlsAlpnChallengeHandler {
    active: Arc<RwLock<HashMap<String, LocalChallengeEntry>>>,
    remote_cache: Arc<RwLock<HashMap<String, CachedRemoteEntry>>>,
    backend: Option<Arc<dyn StorageBackend>>,
    lookup_slots: Arc<Semaphore>,
}

impl std::fmt::Debug for TlsAlpnChallengeHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsAlpnChallengeHandler")
            .field("active_count", &self.active.read().len())
            .field("has_remote_backend", &self.backend.is_some())
            .finish()
    }
}

impl TlsAlpnChallengeHandler {
    /// 🧠 Creates an in-memory TLS-ALPN-01 challenge handler.
    pub fn new_memory() -> Self {
        Self {
            active: Arc::new(RwLock::new(HashMap::new())),
            remote_cache: Arc::new(RwLock::new(HashMap::new())),
            backend: None,
            lookup_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_LOOKUPS)),
        }
    }

    /// 🗄️ Creates a TLS-ALPN-01 challenge handler backed by shared storage.
    pub fn new_with_storage(backend: Arc<dyn StorageBackend>) -> Self {
        Self {
            active: Arc::new(RwLock::new(HashMap::new())),
            remote_cache: Arc::new(RwLock::new(HashMap::new())),
            backend: Some(backend),
            lookup_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_LOOKUPS)),
        }
    }

    fn current_epoch() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn is_fresh(created_at: u64, now: u64) -> bool {
        now.saturating_sub(created_at) < CHALLENGE_TTL_SECS
    }

    fn storage_key(normalized_domain: &str) -> String {
        format!(
            "acme/tls-alpn/{}.json",
            crate::storage::sha256_hex(normalized_domain.as_bytes())
        )
    }

    fn insert_active(&self, domain: String, cert: StoredChallengeCert, key_auth_digest: [u8; 32]) {
        let now = Self::current_epoch();
        let mut active = self.active.write();
        if active.len() >= MAX_ACTIVE_ENTRIES {
            active.retain(|_, entry| Self::is_fresh(entry.cert.created_at, now));
            if !active.contains_key(&domain)
                && active.len() >= MAX_ACTIVE_ENTRIES
                && let Some(victim) = active.keys().next().cloned()
            {
                active.remove(&victim);
            }
        }
        active.insert(
            domain,
            LocalChallengeEntry {
                cert,
                key_auth_digest,
            },
        );
    }

    fn insert_remote_cache(
        &self,
        domain: String,
        cert: Option<StoredChallengeCert>,
        ttl: Duration,
    ) {
        let now = Instant::now();
        let mut cache = self.remote_cache.write();
        if cache.len() >= MAX_CACHE_ENTRIES {
            cache.retain(|_, entry| entry.expires_at > now);
            if !cache.contains_key(&domain)
                && cache.len() >= MAX_CACHE_ENTRIES
                && let Some(victim) = cache.keys().next().cloned()
            {
                cache.remove(&victim);
            }
        }
        cache.insert(
            domain,
            CachedRemoteEntry {
                cert,
                expires_at: now + ttl,
            },
        );
    }

    fn lookup_remote_cache(&self, domain: &str) -> Option<Option<(String, String)>> {
        let now_instant = Instant::now();
        let now_epoch = Self::current_epoch();
        let cached = self.remote_cache.read().get(domain).cloned()?;
        if now_instant >= cached.expires_at {
            self.remote_cache.write().remove(domain);
            return None;
        }
        match cached.cert {
            Some(cert) if Self::is_fresh(cert.created_at, now_epoch) => {
                Some(Some((cert.cert_pem, cert.key_pem)))
            }
            Some(_) => {
                self.remote_cache.write().remove(domain);
                Some(None)
            }
            None => Some(None),
        }
    }

    /// 🔎 Looks up the active validation `(cert_pem, key_pem)` for `domain`.
    ///
    /// Runs asynchronously so remote shared-storage backends (Redis, S3) never
    /// block a synchronous C callback. Returns `None` when no fresh challenge
    /// exists for the normalized domain or when `domain` is empty/wildcard.
    pub async fn resolve_cert(&self, domain: &str) -> Option<(String, String)> {
        let normalized = normalize_challenge_domain(domain);
        if normalized.is_empty() || is_wildcard_domain(&normalized) {
            return None;
        }

        let now = Self::current_epoch();
        if let Some(entry) = self.active.read().get(&normalized).cloned() {
            if Self::is_fresh(entry.cert.created_at, now) {
                return Some((entry.cert.cert_pem, entry.cert.key_pem));
            }
            self.active.write().remove(&normalized);
        }

        let backend = self.backend.as_ref()?;
        if let Some(cached) = self.lookup_remote_cache(&normalized) {
            return cached;
        }

        // 🚦 Fail closed under remote lookup saturation instead of queueing unboundedly.
        let Ok(_permit) = self.lookup_slots.try_acquire() else {
            tracing::debug!(
                domain = %normalized,
                "🚦 Skipping remote TLS-ALPN-01 lookup because concurrent limit is reached"
            );
            return None;
        };

        let key = Self::storage_key(&normalized);
        let bytes = match backend.get(&key).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                self.insert_remote_cache(normalized, None, REMOTE_NEGATIVE_CACHE_TTL);
                return None;
            }
            Err(error) => {
                tracing::debug!(
                    domain = %normalized,
                    %error,
                    "⚠️ Failed to read TLS-ALPN-01 challenge from shared storage"
                );
                return None;
            }
        };

        let parsed: StoredChallengeCert = match serde_json::from_slice(&bytes) {
            Ok(entry) => entry,
            Err(error) => {
                tracing::warn!(
                    domain = %normalized,
                    %error,
                    "⚠️ Corrupt TLS-ALPN-01 challenge entry in shared storage"
                );
                self.insert_remote_cache(normalized, None, REMOTE_NEGATIVE_CACHE_TTL);
                return None;
            }
        };

        if !Self::is_fresh(parsed.created_at, Self::current_epoch()) {
            self.insert_remote_cache(normalized, None, REMOTE_NEGATIVE_CACHE_TTL);
            return None;
        }

        let result = (parsed.cert_pem.clone(), parsed.key_pem.clone());
        self.insert_remote_cache(normalized, Some(parsed), REMOTE_POSITIVE_CACHE_TTL);
        Some(result)
    }

    /// 🧹 Removes expired entries from the local active map and remote cache.
    pub fn cleanup_expired(&self) {
        let now_epoch = Self::current_epoch();
        let now_instant = Instant::now();
        self.active
            .write()
            .retain(|_, entry| Self::is_fresh(entry.cert.created_at, now_epoch));
        self.remote_cache
            .write()
            .retain(|_, entry| entry.expires_at > now_instant);
    }

    /// 🧾 Returns the number of active local challenge entries (for diagnostics/tests).
    pub fn active_count(&self) -> usize {
        self.cleanup_expired();
        self.active.read().len()
    }
}

impl Default for TlsAlpnChallengeHandler {
    fn default() -> Self {
        Self::new_memory()
    }
}

#[async_trait::async_trait]
impl ChallengeHandler for TlsAlpnChallengeHandler {
    async fn deploy(&self, challenge: &ChallengeResponse) -> Result<(), AcmeError> {
        if challenge.challenge_type != ChallengeType::TlsAlpn01 {
            return Err(AcmeError::ChallengeFailed(format!(
                "TLS-ALPN-01 handler cannot deploy {:?} challenge",
                challenge.challenge_type
            )));
        }

        let normalized = normalize_challenge_domain(&challenge.domain);
        let (cert_pem, key_pem) =
            generate_tls_alpn_cert(&normalized, &challenge.key_authorization)?;
        let entry = StoredChallengeCert {
            cert_pem,
            key_pem,
            created_at: Self::current_epoch(),
        };

        // Store remotely BEFORE exposing locally or returning so every peer node
        // can validate the handshake as soon as the ACME server is notified.
        if let Some(backend) = &self.backend {
            let key = Self::storage_key(&normalized);
            let payload = serde_json::to_vec(&entry).map_err(|error| {
                AcmeError::ChallengeFailed(format!(
                    "Failed to serialize TLS-ALPN-01 challenge certificate: {error}"
                ))
            })?;
            backend.put(&key, payload).await.map_err(|error| {
                AcmeError::ChallengeFailed(format!(
                    "Failed to store TLS-ALPN-01 challenge in {}: {error}",
                    backend.backend_name()
                ))
            })?;
        }

        let key_auth_digest: [u8; 32] = digest(&SHA256, challenge.key_authorization.as_bytes())
            .as_ref()
            .try_into()
            .expect("SHA-256 digest is 32 bytes");
        self.insert_active(normalized.clone(), entry, key_auth_digest);
        self.remote_cache.write().remove(&normalized);
        tracing::debug!(domain = %normalized, "🔐 Deployed TLS-ALPN-01 challenge certificate");
        Ok(())
    }

    async fn cleanup(&self, challenge: &ChallengeResponse) -> Result<(), AcmeError> {
        let normalized = normalize_challenge_domain(&challenge.domain);
        let key_auth_digest: [u8; 32] = digest(&SHA256, challenge.key_authorization.as_bytes())
            .as_ref()
            .try_into()
            .expect("SHA-256 digest is 32 bytes");
        let removed_current = {
            let mut active = self.active.write();
            if active
                .get(&normalized)
                .is_some_and(|entry| entry.key_auth_digest == key_auth_digest)
            {
                active.remove(&normalized);
                true
            } else {
                false
            }
        };
        if !removed_current && self.active.read().contains_key(&normalized) {
            return Ok(());
        }
        self.remote_cache.write().remove(&normalized);

        if let Some(backend) = &self.backend {
            let key = Self::storage_key(&normalized);
            backend.delete(&key).await.map_err(|error| {
                AcmeError::ChallengeFailed(format!(
                    "Failed to remove TLS-ALPN-01 challenge from {}: {error}",
                    backend.backend_name()
                ))
            })?;
        }

        tracing::debug!(domain = %normalized, "🧹 Removed TLS-ALPN-01 challenge certificate");
        Ok(())
    }

    fn get_token(&self, _token: &str) -> Option<String> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::prelude::*;

    #[test]
    fn generated_cert_matches_rfc8737_requirements() {
        let domain = "Example.COM.";
        let key_auth = "token-value.thumbprint-value";
        let (cert_pem, key_pem) =
            generate_tls_alpn_cert(domain, key_auth).expect("cert generation succeeds");

        assert!(key_pem.contains("PRIVATE KEY"));

        let (_, pem) = parse_x509_pem(cert_pem.as_bytes()).expect("valid PEM");
        let (_, cert) = parse_x509_certificate(&pem.contents).expect("valid X.509");

        // Self-signed: subject == issuer.
        assert_eq!(cert.subject(), cert.issuer());

        // Exactly one DNS SAN matching the normalized lowercase identifier.
        let san = cert
            .subject_alternative_name()
            .expect("SAN parse")
            .expect("SAN extension present");
        assert_eq!(san.value.general_names.len(), 1);
        match &san.value.general_names[0] {
            GeneralName::DNSName(name) => assert_eq!(*name, "example.com"),
            other => panic!("expected DNSName SAN, got {other:?}"),
        }

        // Critical id-pe-acmeIdentifier (1.3.6.1.5.5.7.1.31) with DER OCTET STRING SHA-256.
        let acme_oid = oid_registry::Oid::from(ACME_IDENTIFIER_OID).expect("valid OID");
        let ext = cert
            .get_extension_unique(&acme_oid)
            .expect("extension lookup")
            .expect("acmeIdentifier extension must exist");
        assert!(ext.critical, "id-pe-acmeIdentifier must be critical");

        let expected_digest = digest(&SHA256, key_auth.as_bytes());
        assert_eq!(ext.value.len(), 34, "DER OCTET STRING(32) must be 34 bytes");
        assert_eq!(ext.value[0], 0x04, "DER tag must be OCTET STRING");
        assert_eq!(ext.value[1], 0x20, "DER length must be 32 bytes");
        assert_eq!(&ext.value[2..], expected_digest.as_ref());
    }

    #[test]
    fn wildcard_identifier_is_refused() {
        let err = generate_tls_alpn_cert("*.example.com", "tok.thumb")
            .expect_err("wildcards must be refused for tls-alpn-01");
        assert!(
            err.to_string().contains("wildcard"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn alpn_extension_and_list_matching_handles_valid_and_malformed_inputs() {
        // Exact single protocol "acme-tls/1" (len 10 = 0x0a).
        let exact_list = b"\x0aacme-tls/1";
        assert!(alpn_list_offers_acme_tls(exact_list));
        assert_eq!(
            find_alpn_protocol(exact_list, ACME_TLS_ALPN_PROTO),
            Some(ACME_TLS_ALPN_PROTO)
        );

        // Mixed list.
        let mixed_list = b"\x02h2\x0aacme-tls/1\x08http/1.1";
        assert!(alpn_list_offers_acme_tls(mixed_list));

        // Non-matching list.
        assert!(!alpn_list_offers_acme_tls(b"\x02h2\x08http/1.1"));

        // Extension framing (2-byte big-endian total length).
        let mut ext = Vec::new();
        ext.extend_from_slice(&(exact_list.len() as u16).to_be_bytes());
        ext.extend_from_slice(exact_list);
        assert!(alpn_extension_offers_acme_tls(&ext));

        // Malformed lengths rejected.
        assert!(!alpn_extension_offers_acme_tls(&[0x00, 0x05, b'a']));
        assert!(!alpn_extension_offers_acme_tls(&[0x00, 0x01, 0x00]));
        assert!(!alpn_list_offers_acme_tls(&[0x00]));
        assert!(!alpn_list_offers_acme_tls(&[0x0a, b'a', b'b']));
    }

    #[tokio::test]
    async fn memory_handler_deploy_resolve_and_cleanup() {
        let handler = TlsAlpnChallengeHandler::new_memory();
        let challenge = ChallengeResponse {
            domain: "Challenge.Example.Test.".to_string(),
            challenge_type: ChallengeType::TlsAlpn01,
            token: "unused-for-alpn".to_string(),
            key_authorization: "tok.thumb".to_string(),
        };

        assert!(
            handler
                .resolve_cert("challenge.example.test")
                .await
                .is_none()
        );
        handler.deploy(&challenge).await.expect("deploy succeeds");
        let resolved = handler
            .resolve_cert("CHALLENGE.example.test")
            .await
            .expect("active cert resolved case-insensitively");
        assert!(resolved.0.contains("BEGIN CERTIFICATE"));
        assert!(resolved.1.contains("PRIVATE KEY"));
        assert_eq!(handler.active_count(), 1);

        handler.cleanup(&challenge).await.expect("cleanup succeeds");
        assert!(
            handler
                .resolve_cert("challenge.example.test")
                .await
                .is_none()
        );
        assert_eq!(handler.active_count(), 0);
    }

    #[tokio::test]
    async fn shared_storage_handler_serves_challenge_on_peer_node() {
        let dir = tempfile::tempdir().expect("tempdir");
        let backend: Arc<dyn StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(dir.path()),
        );

        let initiator = TlsAlpnChallengeHandler::new_with_storage(Arc::clone(&backend));
        let peer = TlsAlpnChallengeHandler::new_with_storage(backend);

        let challenge = ChallengeResponse {
            domain: "peer.example.test".to_string(),
            challenge_type: ChallengeType::TlsAlpn01,
            token: "tok".to_string(),
            key_authorization: "tok.thumb".to_string(),
        };

        initiator.deploy(&challenge).await.expect("deploy succeeds");

        // Peer node has empty local map and must resolve via shared backend.
        assert_eq!(peer.active_count(), 0);
        let peer_cert = peer
            .resolve_cert("peer.example.test")
            .await
            .expect("peer serves challenge stored in shared backend");
        assert!(peer_cert.0.contains("BEGIN CERTIFICATE"));

        initiator
            .cleanup(&challenge)
            .await
            .expect("cleanup succeeds");
    }

    #[test]
    fn debug_output_redacts_private_key() {
        let stored = StoredChallengeCert {
            cert_pem: "CERT".to_string(),
            key_pem: "SUPER-SECRET-PRIVATE-KEY".to_string(),
            created_at: 42,
        };
        let rendered = format!("{stored:?}");
        assert!(!rendered.contains("SUPER-SECRET-PRIVATE-KEY"));
        assert!(rendered.contains("redacted"));
    }
}
