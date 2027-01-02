// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! TLS Manager
//!
//! 🛡️ Coordinates certificate management, ACME challenges, and TLS handshakes.

use crate::acme::{ChallengeHandler, ChallengePolicy, ChallengeSolver, MemoryChallengeHandler};
use crate::auto_https::{AutoHttps, AutoHttpsConfig};
use crate::cert_store::CertStore;
use crate::internal_ca::{InternalCa, InternalCaError};
use crate::persistent_challenge_handler::PersistentChallengeHandler;
use arc_swap::ArcSwap;
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_rustls::rustls;

/// 🗃️ Tracks a parsed certificate and its cache expiration.
#[derive(Clone)]
struct CachedCert {
    certified_key: Arc<rustls::sign::CertifiedKey>,
    /// ⏰ Records the Unix timestamp when this cache entry expires.
    expires_at: u64,
}

/// 🔢 Hard ceiling on parsed rustls keys held by one manager.
///
/// The key is the requested server name, which a wildcard certificate lets a
/// client vary freely. The resolver has its own cache; both are bounded so the
/// handshake path cannot grow one map per random SNI until OOM.
const CERT_CACHE_MAX_ENTRIES: usize = 1024;

/// 📜 A complete manual-certificate table validated but not yet published.
pub struct PreparedManualCerts {
    entries: HashMap<String, (String, String)>,
}

impl PreparedManualCerts {
    /// 📜 Borrows the validated PEM set for another transport's preparation.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &str, &str)> {
        self.entries
            .iter()
            .map(|(name, (cert, key))| (name.as_str(), cert.as_str(), key.as_str()))
    }
}

/// 🛡️ TLS Manager for Pingclair
pub struct TlsManager {
    /// 🌐 Manages automatic public certificates.
    auto_https: Option<Arc<AutoHttps>>,
    /// 🚦 Publishes HTTP-01 challenges through memory or persistent storage.
    challenge_handler: Arc<dyn ChallengeHandler>,
    /// 🔒 Publishes TLS-ALPN-01 challenge certificates through memory or shared storage.
    tls_alpn_handler: Arc<crate::acme::TlsAlpnChallengeHandler>,
    /// 📜 Stores explicitly configured PEM pairs with the highest precedence.
    /// 🔤 Keyed on the canonical spelling (lowercase, no trailing dot), the
    /// same one a handshake looks up. Every writer normalizes on the way in,
    /// so a configured `Example.test` is found by an SNI of `example.test`.
    manual_pem_certs: RwLock<HashMap<String, (String, String)>>,
    /// 🏛️ Issues and persists certificates for explicitly enabled internal domains.
    internal_ca: Arc<InternalCa>,
    /// 🧭 Limits local issuance to domains selected by configuration.
    internal_domains: RwLock<HashSet<String>>,
    /// 🌐 Limits *public* issuance to domains selected by configuration.
    ///
    /// The exact counterpart of [`Self::internal_domains`], and it exists for
    /// a sharper reason. A TLS handshake carries a server name chosen by
    /// whoever dialled the socket, and this resolver used to hand any
    /// unrecognised name straight to a public CA — so a stranger could pick
    /// the name and the process would go and do outbound ACME work about it.
    /// Names get here from the configuration only, normalized once at
    /// publication, and a name that is not covered never reaches a CA.
    ///
    /// 🚫 Empty means "issue for nothing", which is the right answer for a
    /// process that was never told what it serves. This is not the same as
    /// automatic HTTPS being off — that is a separate switch, checked further
    /// in — and both have to say yes.
    public_issuance_domains: RwLock<HashSet<String>>,
    /// ⚡ Avoids repeated PEM parsing for generated certificates.
    cached_certs: RwLock<HashMap<String, CachedCert>>,
    /// ⏳ Limits parsed certificate lifetime so rotations become visible.
    cache_ttl: Duration,
    /// 🗺️ Which challenge proves which name.
    ///
    /// Published through `ArcSwap` rather than held directly because the
    /// DNS-01 half is built after the manager exists — `run.rs` has to read the
    /// configuration to know which names need a provider — and a second
    /// constructor taking a policy would leave the first one silently meaning
    /// "HTTP-01 for everything".
    challenge_policy: ArcSwap<ChallengePolicy>,
}

impl TlsManager {
    /// 🏗️ Creates a TLS manager with a persistent challenge handler.
    pub async fn new(
        config: Option<AutoHttpsConfig>,
        store_path: &std::path::Path,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        // 💾 Persistent challenges survive process restarts during validation.
        let challenge_storage_path = store_path.join("acme-challenges.json");
        let challenge_handler =
            Arc::new(PersistentChallengeHandler::new(challenge_storage_path).await?);
        let tls_alpn_handler = Arc::new(crate::acme::TlsAlpnChallengeHandler::new_memory());

        let export_path = config.as_ref().and_then(|c| c.export_path.clone());
        let auto_https = if let Some(config) = config {
            let store = Arc::new(CertStore::from_auto_https(&config, store_path));
            // 📁 A fresh process must see certificates persisted by earlier
            // runs; without this the in-memory cache stays empty, eager
            // issuance re-requests every domain, and the first TLS handshakes
            // fail with NO_CERTIFICATE_SET until a new issuance completes.
            store.init().await?;
            Some(Arc::new(AutoHttps::try_new(config, store)?))
        } else {
            None
        };

        Ok(Self {
            auto_https,
            challenge_handler: Arc::clone(&challenge_handler) as Arc<dyn ChallengeHandler>,
            tls_alpn_handler,
            manual_pem_certs: RwLock::new(HashMap::new()),
            internal_ca: Arc::new(InternalCa::with_export_path(store_path, export_path)),
            internal_domains: RwLock::new(HashSet::new()),
            public_issuance_domains: RwLock::new(HashSet::new()),
            cached_certs: RwLock::new(HashMap::new()),
            cache_ttl: Duration::from_secs(3600),
            challenge_policy: ArcSwap::from_pointee(ChallengePolicy::uniform(
                ChallengeSolver::http01(challenge_handler as Arc<dyn ChallengeHandler>),
            )),
        })
    }

    /// 🗄️ Creates a TLS manager backed by a shared [`crate::storage::StorageBackend`].
    ///
    /// Local backends delegate straight to [`Self::new`]. Remote backends
    /// (S3, Redis) are probed immediately so an unreachable or unauthorized
    /// store fails startup instead of falling back to local disk.
    pub async fn new_with_storage(
        config: Option<AutoHttpsConfig>,
        store_path: &std::path::Path,
        backend: Arc<dyn crate::storage::StorageBackend>,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        if !backend.is_remote() {
            return Self::new(config, store_path).await;
        }

        backend.probe().await?;
        let challenge_handler = Arc::new(
            crate::persistent_challenge_handler::StorageChallengeHandler::new(Arc::clone(&backend)),
        );
        let tls_alpn_handler = Arc::new(crate::acme::TlsAlpnChallengeHandler::new_with_storage(
            Arc::clone(&backend),
        ));
        let export_path = config.as_ref().and_then(|c| c.export_path.clone());
        let auto_https = if let Some(config) = config {
            let store = Arc::new(
                CertStore::from_auto_https(&config, store_path)
                    .with_remote_storage(Arc::clone(&backend), "certificates"),
            );
            store.init().await?;
            Some(Arc::new(AutoHttps::try_new(config, store)?))
        } else {
            None
        };

        Ok(Self {
            auto_https,
            challenge_handler: Arc::clone(&challenge_handler) as Arc<dyn ChallengeHandler>,
            tls_alpn_handler,
            manual_pem_certs: RwLock::new(HashMap::new()),
            internal_ca: Arc::new(InternalCa::with_remote_storage(
                store_path,
                export_path,
                backend,
            )),
            internal_domains: RwLock::new(HashSet::new()),
            public_issuance_domains: RwLock::new(HashSet::new()),
            cached_certs: RwLock::new(HashMap::new()),
            cache_ttl: Duration::from_secs(3600),
            challenge_policy: ArcSwap::from_pointee(ChallengePolicy::uniform(
                ChallengeSolver::http01(challenge_handler as Arc<dyn ChallengeHandler>),
            )),
        })
    }

    /// 🧪 Creates a TLS manager with an in-memory challenge handler.
    pub fn new_with_memory_challenges(
        config: Option<AutoHttpsConfig>,
        store_path: &std::path::Path,
    ) -> Self {
        let challenge_handler = Arc::new(MemoryChallengeHandler::new());
        let tls_alpn_handler = Arc::new(crate::acme::TlsAlpnChallengeHandler::new_memory());

        let export_path = config.as_ref().and_then(|c| c.export_path.clone());
        let auto_https = if let Some(config) = config {
            let store = Arc::new(CertStore::from_auto_https(&config, store_path));
            Some(Arc::new(AutoHttps::new(config, store)))
        } else {
            None
        };

        Self {
            auto_https,
            challenge_handler: Arc::clone(&challenge_handler) as Arc<dyn ChallengeHandler>,
            tls_alpn_handler,
            manual_pem_certs: RwLock::new(HashMap::new()),
            internal_ca: Arc::new(InternalCa::with_export_path(store_path, export_path)),
            internal_domains: RwLock::new(HashSet::new()),
            public_issuance_domains: RwLock::new(HashSet::new()),
            cached_certs: RwLock::new(HashMap::new()),
            cache_ttl: Duration::from_secs(3600),
            challenge_policy: ArcSwap::from_pointee(ChallengePolicy::uniform(
                ChallengeSolver::http01(challenge_handler as Arc<dyn ChallengeHandler>),
            )),
        }
    }

    /// 🧯 Creates a manager for a process that terminates no TLS.
    ///
    /// No certificate store is opened, no ACME manager is constructed, and the
    /// challenge journal stays in memory, so startup touches no data
    /// directory. A pure L4 relay or a plaintext-only HTTP site has nothing to
    /// resolve a certificate for; constructing the persistent manager there
    /// turned a read-only root filesystem into a startup failure for a feature
    /// the operator never asked to use.
    ///
    /// The path is retained for the internal authority, which only a handshake
    /// reaches — impossible while no listener terminates TLS. A process that
    /// needs certificates must build the persistent manager instead, which is
    /// why a reload cannot introduce the first TLS listener.
    pub fn new_without_certificates(store_path: impl AsRef<std::path::Path>) -> Self {
        Self::new_with_memory_challenges(None, store_path.as_ref())
    }

    /// 🧪 Creates a TLS manager whose public issuance goes to a given issuer.
    ///
    /// The same shape as [`Self::new_with_memory_challenges`] and for the same
    /// reason: it lets a test drive the real resolver — allowlist, precedence
    /// between manual, internal and public certificates, the lot — without a
    /// single packet leaving the machine.
    pub fn new_with_issuer(
        config: AutoHttpsConfig,
        store_path: &std::path::Path,
        issuer: Arc<dyn crate::acme::CertificateIssuer>,
    ) -> Self {
        let export_path = config.export_path.clone();
        let store = Arc::new(CertStore::from_auto_https(&config, store_path));
        let mut manager = Self::new_with_memory_challenges(None, store_path);
        manager.internal_ca = Arc::new(InternalCa::with_export_path(store_path, export_path));
        manager.auto_https = Some(Arc::new(AutoHttps::with_issuer(config, store, issuer)));
        manager
    }

    /// Initializes the manager (async steps)
    pub async fn init(&self) -> Result<(), crate::AutoHttpsError> {
        if let Some(auto) = &self.auto_https {
            // 📁 The constructors already hydrate the store; this entry point
            // keeps the manager usable when it is built step by step.
            auto.init_store().await?;
        }
        Ok(())
    }

    /// 📜 Adds an explicitly configured PEM pair with the highest precedence.
    pub fn add_manual_cert(&self, domain: &str, cert_pem: String, key_pem: String) {
        self.manual_pem_certs
            .write()
            .insert(normalize_internal_domain(domain), (cert_pem, key_pem));
    }

    /// 📜 Replaces the whole manual certificate table, or leaves it untouched.
    ///
    /// **Why the whole table and not one domain at a time.** Certificates are
    /// rotated by writing files, and writing is not atomic: a cert can land
    /// before its key, or a copy can be interrupted halfway. Loading them
    /// one at a time means a partial rotation gets partially applied — some
    /// domains on the new certificate, some on the old, and one domain on a
    /// cert whose key has not arrived yet. That last one is the bad case,
    /// because it does not fail here; it fails at handshake time, to a real
    /// client, on a site that was working a second ago.
    ///
    /// So every pair is read and parsed first. If any of them is unusable the
    /// table is not touched at all and the errors are returned together, naming
    /// each file — an operator mid-rotation gets told what is wrong while the
    /// previous certificates keep serving.
    ///
    /// 🔐 Validation is deliberately more than "the file exists": the PEM has
    /// to contain at least one certificate, the key has to parse, and the key
    /// has to be one the TLS provider can actually sign with. A half-written
    /// file usually fails exactly one of those.
    pub fn refresh_manual_certs(
        &self,
        entries: &[(String, String, String)],
    ) -> Result<usize, Vec<String>> {
        let prepared = self.prepare_manual_certs(entries)?;
        Ok(self.publish_manual_certs(prepared))
    }

    /// 🧪 Reads and validates every manual pair without changing active TLS.
    pub fn prepare_manual_certs(
        &self,
        entries: &[(String, String, String)],
    ) -> Result<PreparedManualCerts, Vec<String>> {
        let mut prepared: HashMap<String, (String, String)> = HashMap::new();
        let mut problems = Vec::new();

        for (domain, cert_path, key_path) in entries {
            let (cert_pem, key_pem) = match load_manual_certificate(cert_path, key_path) {
                Ok(pair) => pair,
                Err(reason) => {
                    problems.push(format!("{domain}: {reason}"));
                    continue;
                }
            };
            prepared.insert(normalize_internal_domain(domain), (cert_pem, key_pem));
        }

        if !problems.is_empty() {
            return Err(problems);
        }

        Ok(PreparedManualCerts { entries: prepared })
    }

    /// 📣 Publishes a table whose files and key pairs already passed validation.
    pub fn publish_manual_certs(&self, prepared: PreparedManualCerts) -> usize {
        let count = prepared.entries.len();
        *self.manual_pem_certs.write() = prepared.entries;
        count
    }

    /// 📜 Whether a manual certificate is installed for `domain`.
    pub fn has_manual_cert(&self, domain: &str) -> bool {
        self.manual_pem_certs
            .read()
            .contains_key(canonical_domain(domain).as_ref())
    }

    /// 🏷️ Whether a handshake naming `domain` has any certificate to be given.
    ///
    /// This is the question the TLS layer needs answered before it picks an
    /// alert: a name nobody configured deserves `unrecognized_name`, while a
    /// configured name whose certificate could not be produced is our fault
    /// and deserves `internal_error`. It mirrors the three doors of
    /// [`Self::resolve_pem`] — manual, internal, then the public allowlist —
    /// without walking through any of them.
    ///
    /// 🏎️ It runs once per handshake, including every handshake a stranger
    /// sends with a made-up name, so the usual lowercase spelling is compared
    /// in place and nothing is allocated.
    pub fn serves_name(&self, domain: &str) -> bool {
        let domain = canonical_domain(domain);
        let domain = domain.as_ref();
        self.manual_covers(domain)
            || covered_by_any(&self.internal_domains.read(), domain)
            || (self.auto_https.is_some()
                && covered_by_any(&self.public_issuance_domains.read(), domain))
    }

    /// 📜 The manual pair for `name`: the exact entry first, then a wildcard
    /// whose one label it fills.
    ///
    /// A manual certificate filed under `*.example.com` describes the same set
    /// of names as an issued wildcard, so a client asking for
    /// `a.example.com` has to be answered with it — the table used to be read
    /// by exact spelling only, so the handshake was refused with
    /// `unrecognized_name` instead (#285).
    fn manual_pem(&self, name: &str) -> Option<(String, String)> {
        let table = self.manual_pem_certs.read();
        if let Some(pair) = table.get(name) {
            return Some(pair.clone());
        }
        // 🃏 The one-label wildcard rule is the one issuance and the internal
        // authority already answer by, so the three cannot disagree.
        table
            .iter()
            .find(|(pattern, _)| crate::acme::pattern_covers(pattern, name))
            .map(|(_, pair)| pair.clone())
    }

    /// 🃏 Whether the manual table names `name`, wildcards included.
    ///
    /// 🏎️ No clone: this runs once per handshake, including the ones a
    /// stranger sends with a made-up name.
    fn manual_covers(&self, name: &str) -> bool {
        let table = self.manual_pem_certs.read();
        table.contains_key(name)
            || table
                .keys()
                .any(|pattern| crate::acme::pattern_covers(pattern, name))
    }

    /// 🏛️ Enables local issuance for one configured domain and eagerly prepares its leaf.
    pub async fn enable_internal_domain(
        &self,
        domain: &str,
    ) -> Result<(String, String), InternalCaError> {
        let domain = normalize_internal_domain(domain);
        let certificate = self.internal_ca.get_or_issue(&domain).await?;
        self.internal_domains.write().insert(domain);
        Ok((certificate.cert_pem, certificate.key_pem))
    }

    /// 🏗️ Picks the configured internal pattern that issues for `domain`: an
    /// exact name first, then a wildcard (`*.example.com`) whose suffix covers
    /// the concrete SNI. `None` means the name has no local issuer.
    fn internal_issuance_domain(&self, domain: &str) -> Option<String> {
        let normalized = normalize_internal_domain(domain);
        matching_pattern(&self.internal_domains.read(), &normalized)
    }

    /// 🌐 Names this process may ask a public CA about.
    ///
    /// Published once from the configuration, before any listener accepts a
    /// handshake. Wildcards are kept as written (`*.example.com`) so a DNS-01
    /// site still covers the names underneath it; the catch-all spellings are
    /// the caller's job to exclude, because "this site answers to anything" is
    /// not a statement about which names are worth a certificate.
    pub fn set_public_issuance_domains<I, S>(&self, domains: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        // 🔤 Normalized here rather than per handshake: the comparison happens
        // inside a TLS handshake and the answer cannot change between them.
        *self.public_issuance_domains.write() = domains
            .into_iter()
            .map(|domain| normalize_internal_domain(domain.as_ref()))
            .filter(|domain| !domain.is_empty())
            .collect();
    }

    /// 🃏 The name to obtain a certificate for when a client asks for `domain`.
    ///
    /// The configuration's spelling wins over the client's: a site declared as
    /// `*.example.com` orders `*.example.com`, one leaf for every name under it,
    /// while a name the configuration lists explicitly orders exactly that name.
    /// A wildcard site that also lists its apex covers both, because an exact
    /// entry beats the wildcard — which is how a TLS client reads the two names
    /// as well.
    fn public_issuance_name(&self, domain: &str) -> Option<String> {
        matching_pattern(
            &self.public_issuance_domains.read(),
            &normalize_internal_domain(domain),
        )
    }

    /// 🌐 The single door to a public certificate authority.
    ///
    /// Both resolvers go through here so the allowlist cannot hold on one and
    /// not the other — the two used to call `get_certificate` directly, side
    /// by side, and a check added to one of them would have looked complete.
    async fn issue_public_certificate(&self, domain: &str) -> Option<crate::Certificate> {
        let auto = self.auto_https.as_ref()?;
        // 🔤 Normalized before anything downstream sees it, not just for the
        // allowlist comparison. The certificate store, the in-flight claim and
        // the renewal daemon all key on this string, so `Example.com`,
        // `example.com.` and `EXAMPLE.COM` reaching them as three different
        // names means three cache misses, three claims and three ACME orders
        // for one site — and the spelling is the client's to choose. DNS is
        // case-insensitive and the CA normalizes anyway, so the only thing
        // varied capitalisation could ever buy is repeated work here.
        let domain = normalize_internal_domain(domain);
        let Some(issuance_name) = self.public_issuance_name(&domain) else {
            // 📉 `debug`, not `warn`: on a public listener this fires once per
            // stranger scanning the address, and a log line an unauthenticated
            // client can emit at will is its own denial of service.
            tracing::debug!(
                "🚫 {} is not a name this configuration serves; no certificate was requested",
                domain
            );
            return None;
        };
        match auto
            .get_certificate(
                &issuance_name,
                self.challenge_policy.load().solver_for(&issuance_name),
            )
            .await
        {
            Ok(cert) => Some(cert),
            Err(error) => {
                tracing::warn!(
                    "❌ Failed to obtain cert for {} (asked for by {}): {}",
                    issuance_name,
                    domain,
                    error
                );
                None
            }
        }
    }

    /// 🌳 Returns the public root certificate for trust-store installation.
    pub async fn internal_root_certificate_pem(&self) -> Result<String, InternalCaError> {
        self.internal_ca.root_certificate_pem().await
    }

    /// 🔍 Resolves existing or locally renewable PEM without starting public ACME issuance.
    ///
    /// 🧭 This path may renew a configured internal leaf, but it never starts
    /// public ACME issuance. HTTP/3 uses it to refresh the SNI certificate table.
    pub async fn peek_pem(&self, domain: &str) -> Option<(String, String)> {
        // 📜 Explicit PEM pairs always take precedence.
        let manual = self.manual_pem(canonical_domain(domain).as_ref());
        if let Some(pems) = manual {
            return Some(pems);
        }

        // 🏛️ Configured internal leaves can renew without contacting a public issuer.
        if let Some(internal_domain) = self.internal_issuance_domain(domain) {
            return match self.internal_ca.get_or_issue(&internal_domain).await {
                Ok(cert) => Some((cert.cert_pem, cert.key_pem)),
                Err(error) => {
                    tracing::error!(
                        "❌ Failed to resolve internal certificate for {}: {}",
                        domain,
                        error
                    );
                    None
                }
            };
        }

        // 🗃️ Public certificates are read only from the existing ACME cache.
        if let Some(auto) = &self.auto_https
            && let Some(cert) = auto.cached_certificate(domain).await
        {
            return Some((cert.cert_pem, cert.key_pem));
        }
        None
    }

    /// 🔍 Resolves a PEM pair for a client hello.
    pub async fn resolve_pem(&self, domain: &str) -> Option<(String, String)> {
        // 📜 Explicit PEM pairs always take precedence.
        let manual = self.manual_pem(canonical_domain(domain).as_ref());
        if let Some(pems) = manual {
            return Some(pems);
        }

        // 🏛️ Internal domains must never fall through to public ACME issuance.
        if let Some(internal_domain) = self.internal_issuance_domain(domain) {
            return match self.internal_ca.get_or_issue(&internal_domain).await {
                Ok(cert) => Some((cert.cert_pem, cert.key_pem)),
                Err(error) => {
                    tracing::error!(
                        "❌ Failed to resolve internal certificate for {}: {}",
                        domain,
                        error
                    );
                    None
                }
            };
        }

        // 🌐 Remaining names may use automatic public HTTPS — if the
        // configuration named them.
        let cert = self.issue_public_certificate(domain).await?;
        Some((cert.cert_pem, cert.key_pem))
    }

    /// 🔍 Resolves a parsed rustls certificate for a client hello.
    pub async fn resolve_cert(&self, domain: &str) -> Option<Arc<rustls::sign::CertifiedKey>> {
        // 📜 Explicit PEM pairs always take precedence.
        let manual = self.manual_pem(canonical_domain(domain).as_ref());
        if let Some((cert_pem, key_pem)) = manual {
            let cert = crate::Certificate {
                cert_pem,
                key_pem,
                domains: vec![domain.to_string()],
                expires_at: 0,
                issuer_data: None,
            };
            match self.convert_to_rustls(&cert) {
                Ok(key) => return Some(Arc::new(key)),
                Err(e) => {
                    tracing::error!(
                        "❌ Failed to parse manual certificate for {}: {}",
                        domain,
                        e
                    );
                    return None;
                }
            }
        }

        // ⚡ Parsed certificates avoid repeated PEM work until the bounded TTL expires.
        let current_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::from_secs(0))
            .as_secs();

        {
            let cache_guard = self.cached_certs.read();
            if let Some(cached) = cache_guard.get(domain) {
                if current_time < cached.expires_at {
                    tracing::debug!("🔐 Using cached CertifiedKey for {}", domain);
                    return Some(Arc::clone(&cached.certified_key));
                } else {
                    tracing::debug!(
                        "⏰ Cached certificate expired for {}, removing from cache",
                        domain
                    );
                }
            }
        }

        // 🏛️ Internal domains must never fall through to public ACME issuance.
        if let Some(internal_domain) = self.internal_issuance_domain(domain) {
            return match self.internal_ca.get_or_issue(&internal_domain).await {
                Ok(cert) => self.cache_rustls_certificate(domain, &cert),
                Err(error) => {
                    tracing::error!(
                        "❌ Failed to resolve internal certificate for {}: {}",
                        domain,
                        error
                    );
                    None
                }
            };
        }

        // 🌐 Remaining names may use automatic public HTTPS — if the
        // configuration named them.
        let cert = self.issue_public_certificate(domain).await?;
        self.cache_rustls_certificate(domain, &cert)
    }

    /// ⚡ Parses and caches one generated certificate for rustls consumers.
    fn cache_rustls_certificate(
        &self,
        domain: &str,
        cert: &crate::Certificate,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let key = match self.convert_to_rustls(cert) {
            Ok(key) => key,
            Err(error) => {
                tracing::error!("❌ Failed to parse certificate for {}: {}", domain, error);
                return None;
            }
        };
        let key = Arc::new(key);
        let current_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::from_secs(0))
            .as_secs();
        if self.cached_certs.read().len() >= CERT_CACHE_MAX_ENTRIES {
            self.cleanup_expired_cache();
        }
        {
            let mut cache = self.cached_certs.write();
            if !cache.contains_key(domain)
                && cache.len() >= CERT_CACHE_MAX_ENTRIES
                && let Some(victim) = cache.keys().next().cloned()
            {
                cache.remove(&victim);
            }
            cache.insert(
                domain.to_string(),
                CachedCert {
                    certified_key: Arc::clone(&key),
                    expires_at: current_time + self.cache_ttl.as_secs(),
                },
            );
        }
        // 📉 DEBUG, not INFO: the key is the requested SNI, and a wildcard
        // certificate lets a client generate a new one per handshake.
        tracing::debug!(
            "🔐 Cached a parsed certificate for {} for {}s",
            domain,
            self.cache_ttl.as_secs()
        );
        Some(key)
    }

    /// 🔧 Converts one PEM certificate bundle into a rustls signing key.
    fn convert_to_rustls(
        &self,
        cert: &crate::Certificate,
    ) -> Result<rustls::sign::CertifiedKey, String> {
        use rustls::pki_types::CertificateDer;

        // 🔗 Parse the complete certificate chain in leaf-first order.
        let mut reader = std::io::Cursor::new(&cert.cert_pem);
        let certs: Vec<CertificateDer<'_>> = rustls_pemfile::certs(&mut reader)
            .filter_map(|r| r.ok())
            .collect();

        if certs.is_empty() {
            return Err("No certificates found".to_string());
        }

        // 🔑 Parse the private key corresponding to the leaf certificate.
        let mut reader = std::io::Cursor::new(&cert.key_pem);
        let key = rustls_pemfile::private_key(&mut reader)
            .map_err(|e| e.to_string())?
            .ok_or("No private key found")?;

        // 🛡️ Reject key types that the configured rustls provider cannot sign with.
        let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
            .map_err(|_| "Unsupported key type".to_string())?;

        Ok(rustls::sign::CertifiedKey::new(certs, signing_key))
    }

    /// 🔐 Checks that a PEM pair is usable before it is allowed to serve.
    ///
    /// Kept next to the code that later builds a `CertifiedKey` from the same
    /// bytes, so the two cannot drift into accepting different things.
    fn validate_pem_pair_impl(cert_pem: &str, key_pem: &str) -> Result<(), String> {
        let mut reader = std::io::Cursor::new(cert_pem.as_bytes());
        let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("certificate PEM is malformed: {error}"))?;
        if certs.is_empty() {
            return Err("certificate PEM contains no certificate".to_string());
        }

        let mut reader = std::io::Cursor::new(key_pem.as_bytes());
        let key = rustls_pemfile::private_key(&mut reader)
            .map_err(|error| format!("private key PEM is malformed: {error}"))?
            .ok_or_else(|| "private key PEM contains no key".to_string())?;

        rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
            .map_err(|_| "private key type is not supported".to_string())?;

        // 🔑 …and that the two actually belong together.
        //
        // 🤡 Everything above this proves the files are well formed, and that is
        // all this used to check. So `tls site.crt other.key` passed validation,
        // the reload reported success, and every handshake for that site failed
        // afterwards with an error far from the configuration that caused it.
        // Validation that says yes to something which cannot serve one request
        // moves the failure away from the person able to fix it.
        //
        // The comparison is on the SubjectPublicKeyInfo: the public key the
        // certificate carries, against the public key derived from the private
        // one. Equal bytes mean the key can sign what the certificate claims.
        use rcgen::PublicKeyData as _;
        let key_spki = rcgen::KeyPair::from_pem(key_pem)
            .map_err(|error| format!("private key cannot be read: {error}"))?
            .subject_public_key_info();
        let (_, parsed) = x509_parser::parse_x509_certificate(&certs[0])
            .map_err(|error| format!("certificate cannot be parsed: {error}"))?;
        if parsed.tbs_certificate.subject_pki.raw != key_spki.as_slice() {
            return Err("the private key does not match the certificate's public key".to_string());
        }
        Ok(())
    }

    /// 🚦 Returns the configured HTTP-01 challenge handler.
    pub fn challenge_handler(&self) -> Arc<dyn ChallengeHandler> {
        Arc::clone(&self.challenge_handler)
    }

    /// 🔒 Returns the configured TLS-ALPN-01 challenge handler.
    pub fn tls_alpn_handler(&self) -> Arc<crate::acme::TlsAlpnChallengeHandler> {
        Arc::clone(&self.tls_alpn_handler)
    }

    /// 🔎 Looks up an active TLS-ALPN-01 validation certificate asynchronously.
    pub async fn resolve_tls_alpn_cert(&self, domain: &str) -> Option<(String, String)> {
        self.tls_alpn_handler.resolve_cert(domain).await
    }

    /// 🗺️ Publishes which challenge proves which name.
    ///
    /// Called once at startup, after the configuration has said which sites
    /// need DNS-01 and a provider has been built for them. Anything not named
    /// keeps the HTTP-01 default.
    pub fn set_challenge_policy(&self, policy: ChallengePolicy) {
        self.challenge_policy.store(Arc::new(policy));
    }

    /// 🚀 Starts the background certificate machinery: the renewal daemon
    /// (once) plus eager issuance for every `tls auto` hostname, so the first
    /// handshake never blocks on ACME.
    pub fn start_background_issuance(&self, domains: Vec<String>) {
        use std::sync::OnceLock;

        // 🔁 The renewal daemon is process-wide; guard against duplicate
        // spawns if a future reload path calls this again.
        static RENEWAL_STARTED: OnceLock<()> = OnceLock::new();
        let Some(auto) = &self.auto_https else {
            return;
        };
        let policy = self.challenge_policy.load_full();
        if RENEWAL_STARTED.set(()).is_ok() {
            let renewal = Arc::clone(auto);
            renewal.start_renewal_task(Arc::clone(&policy));
        }
        Arc::clone(auto).start_eager_issuance(domains, policy);
    }

    /// 🛑 Clears in-flight ACME markers so a reloaded configuration can begin
    /// issuing immediately.
    pub async fn cancel_pending_issuance(&self) {
        if let Some(auto) = &self.auto_https {
            auto.cancel_pending_issuance().await;
        }
    }

    /// 🧹 Removes expired parsed certificate cache entries.
    pub fn cleanup_expired_cache(&self) {
        let current_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::from_secs(0))
            .as_secs();

        let mut cache_guard = self.cached_certs.write();
        cache_guard.retain(|_domain, cached| current_time < cached.expires_at);

        tracing::debug!("🧹 Cleaned expired certificate cache entries");
    }
}

/// 🔤 Normalizes DNS case and a trailing absolute-name dot for SNI comparison.
fn normalize_internal_domain(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

/// 🔤 The same spelling as [`normalize_internal_domain`], borrowed when the
/// name is already canonical.
///
/// 🏎️ Lookups run inside handshakes, and the name a handshake passes in is
/// almost always lowercase already; only a mixed-case one pays for a copy.
fn canonical_domain(domain: &str) -> std::borrow::Cow<'_, str> {
    let trimmed = domain.trim_end_matches('.');
    if trimmed.bytes().any(|byte| byte.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(trimmed)
    }
}

/// 🧭 Finds the configured pattern that covers `normalized`: an exact name
/// first, then a wildcard whose one label it fills.
///
/// `*.example.com` answers for `a.example.com` and not for `a.b.example.com`
/// or for `example.com` itself, which is how a TLS wildcard has always worked
/// and how upstream matches an SNI. The remainder is checked for a dot rather
/// than the suffix being rebuilt with `format!`, because this runs inside a
/// handshake — including the handshakes that turn out not to match, which is
/// exactly the traffic a stranger can generate.
fn matching_pattern(patterns: &HashSet<String>, normalized: &str) -> Option<String> {
    if patterns.contains(normalized) {
        return Some(normalized.to_string());
    }
    // 🃏 The one-label rule lives in `acme::pattern_covers`, shared with the
    // challenge policy — the two used to answer this question separately, and the
    // other copy got it wrong.
    patterns.iter().find_map(|pattern| {
        crate::acme::pattern_covers(pattern, normalized).then(|| pattern.clone())
    })
}

/// 🧭 Whether any pattern covers `normalized`, by the same rule as
/// [`matching_pattern`] but without copying out the pattern that matched.
fn covered_by_any(patterns: &HashSet<String>, normalized: &str) -> bool {
    patterns.contains(normalized)
        || patterns
            .iter()
            .any(|pattern| crate::acme::pattern_covers(pattern, normalized))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::acme::{AcmeError, Certificate, CertificateIssuer, ChallengeSolver};
    use parking_lot::Mutex;

    fn test_manager() -> TlsManager {
        let dir =
            std::env::temp_dir().join(format!("pingclair-tls-manager-test-{}", std::process::id()));
        TlsManager::new_with_memory_challenges(None, &dir)
    }

    // MARK: - Public issuance allowlist

    /// 🧪 An issuer that never contacts anyone and remembers who asked.
    #[derive(Default)]
    struct RecordingIssuer {
        calls: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl CertificateIssuer for RecordingIssuer {
        async fn obtain_certificate(
            &self,
            domains: &[String],
            _solver: &ChallengeSolver,
        ) -> Result<Certificate, AcmeError> {
            let domain = domains.first().cloned().unwrap_or_default();
            self.calls.lock().push(domain.clone());
            Ok(Certificate {
                cert_pem: format!("CERT for {domain}"),
                key_pem: format!("KEY for {domain}"),
                domains: domains.to_vec(),
                // ⏳ Far enough out that the store never calls it renewable.
                expires_at: 4_102_444_800,
                issuer_data: None,
            })
        }
    }

    fn issuing_manager(directory: &std::path::Path) -> (TlsManager, Arc<RecordingIssuer>) {
        let issuer = Arc::new(RecordingIssuer::default());
        let manager = TlsManager::new_with_issuer(
            AutoHttpsConfig::default(),
            directory,
            Arc::clone(&issuer) as Arc<dyn CertificateIssuer>,
        );
        (manager, issuer)
    }

    /// 🚫 A name the configuration never mentioned must not reach a CA.
    ///
    /// This is the finding in one test. The server name in a ClientHello is
    /// chosen by whoever dialled the socket, and this resolver used to hand an
    /// unrecognised one straight to a public certificate authority — outbound
    /// work, account quota, and rate-limit pressure, all triggered by a
    /// stranger picking a hostname. The recording issuer below is how "no
    /// certificate was returned" is separated from "nobody was contacted":
    /// only the second one is the fix.
    #[tokio::test]
    async fn an_unconfigured_name_never_reaches_the_certificate_authority() {
        let directory = tempfile::tempdir().unwrap();
        let (manager, issuer) = issuing_manager(directory.path());
        manager.set_public_issuance_domains(["configured.example"]);

        assert!(manager.resolve_pem("stranger.example").await.is_none());
        assert!(manager.resolve_cert("stranger.example").await.is_none());
        assert!(
            issuer.calls.lock().is_empty(),
            "an unconfigured name reached the issuer: {:?}",
            issuer.calls.lock()
        );

        // 🧭 The configured name still works, so the gate refuses strangers
        // rather than refusing everyone.
        let resolved = manager.resolve_pem("configured.example").await;
        assert_eq!(
            resolved,
            Some((
                "CERT for configured.example".to_string(),
                "KEY for configured.example".to_string()
            ))
        );
        assert_eq!(issuer.calls.lock().as_slice(), ["configured.example"]);
    }

    /// 🏷️ `serves_name` agrees with `resolve_pem` about which names exist.
    ///
    /// The TLS layer sends `unrecognized_name` on the strength of this answer,
    /// so a disagreement is a wrong alert in one direction and a refused
    /// customer in the other. Spelling does not matter, a wildcard covers one
    /// label, and a name nobody configured is not served.
    #[test]
    fn serves_name_covers_manual_and_allowlisted_names_only() {
        let directory = tempfile::tempdir().unwrap();
        let (manager, _issuer) = issuing_manager(directory.path());
        manager.set_public_issuance_domains(["*.public.example"]);
        manager.add_manual_cert("manual.example", "CERT".to_string(), "KEY".to_string());

        let served: Vec<bool> = [
            "manual.example",
            "MANUAL.example.",
            "a.public.example",
            "a.b.public.example",
            "public.example",
            "stranger.example",
        ]
        .iter()
        .map(|name| manager.serves_name(name))
        .collect();
        assert_eq!(served, [true, true, true, false, false, false]);
    }

    /// 🃏 A manual wildcard certificate covers one label underneath it.
    ///
    /// A site that files `tls cert.pem key.pem` under `*.sandbox.test`
    /// describes the same names as an issued wildcard, so a client asking for
    /// `other.sandbox.test` has to be served — reading the manual table by
    /// exact spelling refused that handshake with `unrecognized_name`, while
    /// the same site with `tls internal` answered (#285).
    #[tokio::test]
    async fn a_manual_wildcard_covers_one_label_underneath_it() {
        let directory = tempfile::tempdir().unwrap();
        let (manager, _issuer) = issuing_manager(directory.path());
        manager.add_manual_cert(
            "*.sandbox.test",
            "CERT for *.sandbox.test".to_string(),
            "KEY for *.sandbox.test".to_string(),
        );

        // 🎯 One label underneath, and nothing else: not the apex, not a
        // second level, exactly as a TLS wildcard has always worked.
        let served: Vec<bool> = ["other.sandbox.test", "sandbox.test", "a.b.sandbox.test"]
            .iter()
            .map(|name| manager.serves_name(name))
            .collect();
        assert_eq!(served, [true, false, false]);

        let pair = Some((
            "CERT for *.sandbox.test".to_string(),
            "KEY for *.sandbox.test".to_string(),
        ));
        assert_eq!(manager.resolve_pem("other.sandbox.test").await, pair);
        assert_eq!(manager.peek_pem("other.sandbox.test").await, pair);

        // 📌 The wildcard's own spelling still resolves unchanged, which is
        // how the HTTP/3 certificate table seeds the pattern it matches with.
        assert_eq!(manager.peek_pem("*.sandbox.test").await, pair);
    }

    /// 🕳️ An empty allowlist authorises nothing.
    ///
    /// The state a process is in before it has read its configuration, and the
    /// state it stays in if a future change forgets to publish the list. Both
    /// have to mean "ask nobody", because the alternative — an unset list
    /// meaning "anything" — is the defect this replaced.
    #[tokio::test]
    async fn an_empty_allowlist_authorises_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let (manager, issuer) = issuing_manager(directory.path());

        assert!(manager.resolve_pem("anything.example").await.is_none());
        assert!(issuer.calls.lock().is_empty());
    }

    /// 🔄 A rotated manual certificate is used by the very next handshake.
    ///
    /// 📌 The review expected this to be broken — the parsed-certificate cache has
    /// a one-hour TTL and nothing invalidates it on publish. It is not, and the
    /// reason is worth pinning: `resolve_cert` reads the manual table *before* the
    /// cache and converts the PEM fresh each time, so a manual pair never enters
    /// that cache at all. The TTL only ever holds internally-issued and ACME
    /// certificates, which the issuing paths overwrite as they renew.
    ///
    /// This test exists to keep that ordering. Moving the cache lookup above the
    /// manual table would be an easy tidy-up, and it would silently reintroduce an
    /// hour of serving a key the operator believes they have retired.
    #[tokio::test]
    async fn a_rotated_manual_certificate_is_served_immediately() {
        let directory = tempfile::tempdir().unwrap();
        let manager = TlsManager::new(None, directory.path()).await.unwrap();

        let (first_pem, first_key) = self_signed("rotate.example");
        let (second_pem, second_key) = self_signed("rotate.example");
        assert_ne!(first_pem, second_pem, "the fixture must be two real keys");

        let write = |name: &str, contents: &str| {
            let path = directory.path().join(name);
            std::fs::write(&path, contents).unwrap();
            path.to_string_lossy().into_owned()
        };

        manager
            .refresh_manual_certs(&[(
                "rotate.example".to_string(),
                write("a.crt", &first_pem),
                write("a.key", &first_key),
            )])
            .unwrap();
        let before = manager
            .resolve_cert("rotate.example")
            .await
            .expect("the first certificate must serve");

        manager
            .refresh_manual_certs(&[(
                "rotate.example".to_string(),
                write("b.crt", &second_pem),
                write("b.key", &second_key),
            )])
            .unwrap();
        let after = manager
            .resolve_cert("rotate.example")
            .await
            .expect("the second certificate must serve");

        assert_ne!(
            before.cert, after.cert,
            "a handshake is still using the retired certificate"
        );
    }

    /// 🔑 A certificate and a key that do not belong together must not pass
    /// validation.
    ///
    /// 🤡 `validate_pem_pair` checked that the certificate parsed, that the key
    /// parsed, and that the key's type was supported — never that the two match.
    /// So `tls site.crt other.key` was accepted, the reload reported success, and
    /// every handshake for that site failed afterwards. Validation that says yes
    /// to a configuration which cannot serve a single request is worse than no
    /// validation: it moves the failure away from the person who can fix it.
    #[test]
    fn a_certificate_and_a_stranger_key_are_refused() {
        let (cert_pem, key_pem) = self_signed("match.example");
        let (_, other_key_pem) = self_signed("other.example");

        TlsManager::validate_pem_pair_impl(&cert_pem, &key_pem)
            .expect("a matching pair must still be accepted");

        let error = TlsManager::validate_pem_pair_impl(&cert_pem, &other_key_pem)
            .expect_err("a key that does not belong to the certificate must be refused");
        assert!(
            error.contains("does not match"),
            "the message must say what is wrong; got {error}"
        );
    }

    /// 🧪 A self-signed certificate and its own key, as PEM.
    fn self_signed(name: &str) -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    /// 🃏 A wildcard site orders the wildcard, and one leaf serves every name
    /// under it.
    ///
    /// The configuration's spelling is what gets ordered, the way Caddy takes
    /// site names literally: `*.example.com` orders `*.example.com`. The
    /// alternative — ordering the name the client happened to send — spends one
    /// order per subdomain against the CA's rate limit and publishes every
    /// subdomain in Certificate Transparency logs, which is the trade a
    /// wildcard exists to make in the other direction.
    ///
    /// The one-label rule is unchanged. `a.b.example.com` and `example.com` are
    /// not covered by `*.example.com`, so nothing is ordered for them — no TLS
    /// client would accept that leaf for either name.
    #[tokio::test]
    async fn a_wildcard_site_orders_the_wildcard_for_every_name_under_it() {
        let directory = tempfile::tempdir().unwrap();
        let (manager, issuer) = issuing_manager(directory.path());
        manager.set_public_issuance_domains(["*.example.com"]);

        assert!(manager.resolve_pem("a.example.com").await.is_some());
        assert!(
            manager.resolve_pem("b.example.com").await.is_some(),
            "the second name under the wildcard must be served by the same leaf"
        );
        assert!(manager.resolve_pem("a.b.example.com").await.is_none());
        assert!(manager.resolve_pem("example.com").await.is_none());
        assert!(manager.resolve_pem("notexample.com").await.is_none());
        assert_eq!(
            issuer.calls.lock().as_slice(),
            ["*.example.com"],
            "one order for the wildcard, not one per name the client asked for"
        );
    }

    /// 🧭 An explicitly listed name still gets its own certificate.
    ///
    /// A site that lists both its apex and the wildcard covers both, and the
    /// apex is not served by the wildcard — no client would accept it there, so
    /// the exact entry wins and orders its own leaf.
    #[tokio::test]
    async fn a_listed_apex_orders_its_own_certificate_beside_the_wildcard() {
        let directory = tempfile::tempdir().unwrap();
        let (manager, issuer) = issuing_manager(directory.path());
        manager.set_public_issuance_domains(["*.example.com", "example.com"]);

        assert!(manager.resolve_pem("example.com").await.is_some());
        assert!(manager.resolve_pem("a.example.com").await.is_some());
        assert_eq!(
            issuer.calls.lock().as_slice(),
            ["example.com", "*.example.com"],
            "the apex and the wildcard are two subjects, each ordered as written"
        );
    }

    /// 🔤 A name is compared after normalisation, not as it arrived.
    ///
    /// SNI is case-insensitive and may carry the trailing dot of an absolute
    /// name. Comparing raw bytes would let `EXAMPLE.COM.` slip past a list
    /// that says `example.com` — refusing a legitimate client — and, worse,
    /// would make the allowlist depend on how the client spelled it.
    #[tokio::test]
    async fn names_are_compared_after_normalisation() {
        let directory = tempfile::tempdir().unwrap();
        let (manager, issuer) = issuing_manager(directory.path());
        manager.set_public_issuance_domains(["Configured.Example."]);

        assert!(manager.resolve_pem("configured.example").await.is_some());
        assert!(manager.resolve_pem("CONFIGURED.EXAMPLE.").await.is_some());
        assert_eq!(issuer.calls.lock().len(), 1, "the second call was cached");
    }

    #[tokio::test]
    async fn resolve_pem_returns_manual_cert() {
        let manager = test_manager();
        manager.add_manual_cert("example.com", "CERT_PEM".to_string(), "KEY_PEM".to_string());

        let resolved = manager.resolve_pem("example.com").await;
        assert_eq!(
            resolved,
            Some(("CERT_PEM".to_string(), "KEY_PEM".to_string()))
        );

        // Unknown domains fall through to ACME (disabled here) and return None.
        assert!(manager.resolve_pem("other.example.com").await.is_none());
    }

    #[tokio::test]
    async fn startup_hydrates_persisted_certificates_into_the_cache() {
        let directory = tempfile::tempdir().unwrap();
        let (cert_pem, key_pem) = self_signed("example.com");
        let data = serde_json::json!({
            "cert_pem": cert_pem,
            "key_pem": key_pem,
            "domains": ["example.com"],
            "expires_at": 4_102_444_800_i64,
        });
        std::fs::write(
            directory.path().join("example_com.json"),
            serde_json::to_vec(&data).unwrap(),
        )
        .unwrap();

        let manager = TlsManager::new(Some(AutoHttpsConfig::default()), directory.path())
            .await
            .unwrap();

        // 🗃️ A cold start must see the persisted bundle immediately, so the
        // first handshake does not trigger a pointless ACME re-issuance.
        assert_eq!(
            manager.peek_pem("example.com").await,
            Some((cert_pem, key_pem))
        );
        assert!(
            !directory.path().join("example_com.json").exists(),
            "legacy flat bundle should be renamed after migration"
        );
        assert!(
            directory.path().join("example_com.json.migrated").is_file(),
            "legacy flat bundle must be kept as .migrated"
        );
        let issuer_key =
            crate::cert_store::acme_issuer_key("https://acme-v02.api.letsencrypt.org/directory")
                .unwrap();
        assert!(
            directory
                .path()
                .join(format!(
                    "certificates/{issuer_key}/example.com/example.com.crt"
                ))
                .is_file(),
            "migrated certificate must live in the three-file issuer directory"
        );
    }

    #[tokio::test]
    async fn resolve_pem_prefers_manual_over_acme() {
        // Even with auto_https disabled the manual lookup must happen first;
        // the key property is that a manual entry is returned verbatim.
        let manager = test_manager();
        manager.add_manual_cert("a.example.com", "A_CERT".to_string(), "A_KEY".to_string());
        manager.add_manual_cert("b.example.com", "B_CERT".to_string(), "B_KEY".to_string());

        assert_eq!(
            manager.resolve_pem("b.example.com").await,
            Some(("B_CERT".to_string(), "B_KEY".to_string()))
        );
    }

    #[tokio::test]
    async fn peek_pem_returns_manual_cert_without_issuance() {
        let manager = test_manager();
        manager.add_manual_cert("example.com", "CERT_PEM".to_string(), "KEY_PEM".to_string());

        assert_eq!(
            manager.peek_pem("example.com").await,
            Some(("CERT_PEM".to_string(), "KEY_PEM".to_string()))
        );

        // Unknown domains return None without triggering any issuance flow.
        assert!(manager.peek_pem("other.example.com").await.is_none());
    }

    #[tokio::test]
    async fn internal_certificate_is_persistent_and_visible_to_h3() {
        let directory = tempfile::tempdir().unwrap();
        let manager = TlsManager::new_with_memory_challenges(None, directory.path());
        let first = manager
            .enable_internal_domain("Origin.Example.Test.")
            .await
            .unwrap();

        assert_eq!(
            manager.peek_pem("origin.example.test").await,
            Some(first.clone())
        );
        assert_eq!(
            manager.resolve_pem("origin.example.test").await,
            Some(first.clone())
        );
        assert!(
            manager
                .resolve_pem("unconfigured.example.test")
                .await
                .is_none()
        );

        let restarted = TlsManager::new_with_memory_challenges(None, directory.path());
        let second = restarted
            .enable_internal_domain("origin.example.test")
            .await
            .unwrap();
        assert_eq!(first, second);
    }

    #[tokio::test]
    async fn wildcard_internal_domains_cover_concrete_snis() {
        let directory = tempfile::tempdir().unwrap();
        let manager = TlsManager::new_with_memory_challenges(None, directory.path());
        manager
            .enable_internal_domain("*.sandbox.localhost")
            .await
            .unwrap();

        let (cert, key) = manager
            .resolve_pem("123.sandbox.localhost")
            .await
            .expect("a wildcard internal domain must cover a subdomain SNI");
        assert!(cert.contains("BEGIN CERTIFICATE"));
        assert!(key.contains("PRIVATE KEY"));
        assert_eq!(
            manager.peek_pem("456.sandbox.localhost").await,
            Some((cert, key)),
            "peek_pem must resolve the same wildcard leaf without ACME"
        );

        // 🧭 A bare suffix is not covered by `*.suffix`, matching DNS
        // wildcard semantics; it must not fall through to public issuance.
        assert!(manager.resolve_pem("sandbox.localhost").await.is_none());
    }

    #[tokio::test]
    async fn manual_certificate_precedes_internal_issuance() {
        let directory = tempfile::tempdir().unwrap();
        let manager = TlsManager::new_with_memory_challenges(None, directory.path());
        manager
            .enable_internal_domain("origin.example.test")
            .await
            .unwrap();
        manager.add_manual_cert(
            "origin.example.test",
            "MANUAL_CERT".to_string(),
            "MANUAL_KEY".to_string(),
        );

        assert_eq!(
            manager.resolve_pem("origin.example.test").await,
            Some(("MANUAL_CERT".to_string(), "MANUAL_KEY".to_string()))
        );
    }
}

/// 🔐 Loads the same manual PEM material for startup and offline validation.
pub fn load_manual_certificate(
    cert_path: &str,
    key_path: &str,
) -> Result<(String, String), String> {
    let cert_pem = std::fs::read_to_string(cert_path)
        .map_err(|error| format!("cannot read {cert_path}: {error}"))?;
    let key_pem = std::fs::read_to_string(key_path)
        .map_err(|error| format!("cannot read {key_path}: {error}"))?;
    validate_pem_pair(&cert_pem, &key_pem)
        .map_err(|reason| format!("{reason} ({cert_path}, {key_path})"))?;
    Ok((cert_pem, key_pem))
}

/// 🔐 Free-function wrapper so the validator can be unit-tested directly.
fn validate_pem_pair(cert_pem: &str, key_pem: &str) -> Result<(), String> {
    TlsManager::validate_pem_pair_impl(cert_pem, key_pem)
}

#[cfg(test)]
mod manual_cert_refresh_tests {
    use super::*;

    fn real_pair() -> (String, String) {
        let cert =
            rcgen::generate_simple_self_signed(vec!["example.com".to_string()]).expect("generate");
        (cert.cert.pem(), cert.signing_key.serialize_pem())
    }

    /// 🔐 A usable pair passes.
    #[test]
    fn a_well_formed_pair_validates() {
        let (cert, key) = real_pair();
        assert!(validate_pem_pair(&cert, &key).is_ok());
    }

    /// ✂️ **The half-written file.** A copy interrupted partway leaves a cert
    /// whose PEM never closes, and the naive check — "the file exists" — is
    /// perfectly happy with it. The failure then arrives at handshake time, to
    /// a real client, on a site that worked a second ago.
    #[test]
    fn a_truncated_certificate_is_rejected() {
        let (cert, key) = real_pair();
        let truncated = &cert[..cert.len() / 2];
        let error = validate_pem_pair(truncated, &key)
            .expect_err("a truncated certificate must not be accepted");
        assert!(
            error.contains("certificate"),
            "the diagnosis must name the certificate, not the key: {error}"
        );
    }

    /// ✂️ The mirror case: the cert landed and the key is still arriving.
    #[test]
    fn a_missing_key_is_rejected_by_name() {
        let (cert, _) = real_pair();
        let error = validate_pem_pair(&cert, "").expect_err("an empty key must not be accepted");
        assert!(
            error.contains("key"),
            "the diagnosis must name the key: {error}"
        );
    }

    /// 🧱 **The atomicity property.** One bad pair must leave the table
    /// untouched, not install the good ones and skip the bad one — a partial
    /// rotation is how some domains end up on the new certificate and one ends
    /// up on a cert whose key has not arrived.
    #[test]
    fn one_bad_pair_leaves_the_previous_table_intact() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (cert, key) = real_pair();
        let good_cert = dir.path().join("good.crt");
        let good_key = dir.path().join("good.key");
        std::fs::write(&good_cert, &cert).unwrap();
        std::fs::write(&good_key, &key).unwrap();

        let manager = TlsManager::new_with_memory_challenges(None, dir.path());
        let good = vec![(
            "a.example".to_string(),
            good_cert.to_string_lossy().into_owned(),
            good_key.to_string_lossy().into_owned(),
        )];
        assert_eq!(manager.refresh_manual_certs(&good).unwrap(), 1);

        // 🩹 Now attempt a rotation where one domain's certificate is truncated.
        let bad_cert = dir.path().join("bad.crt");
        std::fs::write(&bad_cert, &cert[..cert.len() / 2]).unwrap();
        let mixed = vec![
            good[0].clone(),
            (
                "b.example".to_string(),
                bad_cert.to_string_lossy().into_owned(),
                good_key.to_string_lossy().into_owned(),
            ),
        ];
        let problems = manager
            .refresh_manual_certs(&mixed)
            .expect_err("a bad pair must reject the whole refresh");
        assert_eq!(problems.len(), 1);
        assert!(
            problems[0].contains("b.example"),
            "the failing domain must be named: {:?}",
            problems
        );

        // 🎯 The domain that was already serving must be untouched — and
        // crucially `b.example` must NOT have been installed.
        assert!(
            manager.has_manual_cert("a.example"),
            "the working certificate was dropped by a failed refresh"
        );
        assert!(
            !manager.has_manual_cert("b.example"),
            "a certificate that failed validation was installed anyway"
        );
    }

    /// 🔤 A certificate configured under a mixed-case name answers the
    /// lowercase SNI a client sends.
    ///
    /// The table used to be keyed on the operator's spelling and read with the
    /// normalized one, so `Example.test` with `tls <cert> <key>` served no
    /// certificate at all while validation and startup both reported success.
    #[tokio::test]
    async fn a_mixed_case_site_name_finds_its_manual_certificate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (cert, key) = real_pair();
        let cert_path = dir.path().join("site.crt");
        let key_path = dir.path().join("site.key");
        std::fs::write(&cert_path, &cert).unwrap();
        std::fs::write(&key_path, &key).unwrap();

        let manager = TlsManager::new_with_memory_challenges(None, dir.path());
        let entries = vec![(
            "Example.test.".to_string(),
            cert_path.to_string_lossy().into_owned(),
            key_path.to_string_lossy().into_owned(),
        )];
        assert_eq!(manager.refresh_manual_certs(&entries).unwrap(), 1);

        let expected = Some((cert.clone(), key.clone()));
        assert_eq!(manager.resolve_pem("example.test").await, expected);
        assert_eq!(manager.peek_pem("Example.test").await, expected);
        assert!(manager.has_manual_cert("EXAMPLE.TEST"));
    }
}
