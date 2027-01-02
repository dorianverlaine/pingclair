// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔐 Everything the binary itself knows about certificates.
//!
//! Three jobs that look unrelated until you notice they answer the same
//! question — *which certificate does this name get, and when* — for the three
//! moments the process has to answer it:
//!
//! - **At an H1/H2 handshake.** [`DynamicCertResolver`] is BoringSSL's SNI
//!   callback. It runs inside the handshake, so it caches the parsed
//!   `X509`/`PKey` objects rather than re-parsing PEM for every connection.
//! - **At an H3 handshake.** QUIC does not go through that callback at all, so
//!   [`refresh_h3_cert_table`] pushes certificates into the table `quiche`
//!   reads instead. It uses `peek_pem`, which never triggers issuance.
//! - **Before any handshake.** [`eager_issuance_domains`] picks the names worth
//!   asking a CA about at startup, so the first visitor is not the one who pays
//!   for the ACME round trip.
//!
//! The recurring bug this module guards against is handing out a leaf with no
//! intermediates. It completes a handshake against any client that already
//! holds the intermediate — browsers cache them, and will even fetch a missing
//! one over AIA — so it looks fine in a browser and fails hard in `curl`, Go,
//! and Java. Hence a whole chain everywhere, never a single certificate.

use boring::pkey::{PKey, Private};
use boring::ssl::{NameType, SslContextBuilder};
use boring::x509::X509;
use parking_lot::RwLock;
use pingclair_proxy::client_auth::{
    PublishedListenerPolicy, listener_security_revision, record_listener_security_revision,
};
use pingclair_proxy::tls_identity::DownstreamTlsIdentity;
use pingclair_proxy::tls_name_alert::install_name_alert_with_fallback_guard;
use pingclair_tls::manager::TlsManager;
use pingora_core::listeners::TlsAccept;
use pingora_core::protocols::tls::TlsRef;
use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Cached BoringSSL certificate with expiration tracking
struct CachedSslCert {
    /// 🔗 The leaf first, then every intermediate the CA issued alongside it.
    ///
    /// This is a whole chain rather than a single certificate because a TLS
    /// server has to hand the client everything between its leaf and a trusted
    /// root. Keeping only the leaf here is exactly the bug this field replaced.
    chain: Vec<X509>,
    pkey: PKey<Private>,
    /// Unix timestamp when this cache entry expires
    expires_at: u64,
    /// 🔢 Tracks reloads even when client authentication remains unchanged.
    certificate_revision: u64,
}

/// Cache TTL for parsed certificates (1 hour)
const CERT_CACHE_TTL_SECS: u64 = 3600;

/// 🔢 Hard ceiling on parsed certificates held per listener.
///
/// The key is the client's SNI, and a wildcard certificate answers every name
/// under it, so without a ceiling a stranger can make the map grow one entry
/// per handshake until the process runs out of memory. 1,024 entries is far
/// more than a real deployment's active names, and the eviction is FIFO: the
/// oldest key is dropped when a new name arrives at the ceiling.
const SSL_CACHE_MAX_ENTRIES: usize = 1024;

/// Resolves certificates dynamically using TlsManager with BoringSSL caching
pub(crate) struct DynamicCertResolver {
    tls_manager: Arc<TlsManager>,
    /// Cache for parsed BoringSSL objects to avoid PEM parsing on every TLS handshake
    ssl_cache: Arc<RwLock<HashMap<String, CachedSslCert>>>,
    /// 🏷️ The name to resolve when a client sends no SNI.
    ///
    /// Resolved once when the listener is built, because this callback runs on
    /// every single handshake and the answer cannot change between them. An
    /// `Arc<str>` rather than a `String` so the no-SNI path borrows instead of
    /// allocating — the branch that reaches it is already the slow one for the
    /// client, and there is no reason to make it slower for the server.
    default_sni: Option<Arc<str>>,
    /// 🔌 Matching IP-literal certificate name on this listener, used only
    /// when a client omits SNI (RFC 6066 §3 forbids IP literals in SNI).
    listener_ip_cert: Option<Arc<str>>,
    /// 🔐 The versioned handshake policy shared with routing and HTTP/3.
    ///
    /// `None` only for standalone resolver tests. Production listeners all
    /// carry the handle so a handshake records the same generation its
    /// requests will route by; an ordinary generation has an empty auth table.
    listener_policy: Option<Arc<PublishedListenerPolicy>>,
    /// 🔒 When `true` (dedicated `alt_tlsalpn_port` responders), reject any
    /// handshake that did not offer ALPN `acme-tls/1` without ever calling
    /// `resolve_pem`.
    challenge_only: bool,
}

// Manual Debug because TlsManager might not implement it
impl std::fmt::Debug for DynamicCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicCertResolver")
            .field("cache_size", &self.ssl_cache.read().len())
            .finish()
    }
}

impl DynamicCertResolver {
    /// Create a new resolver with caching
    pub(crate) fn new(tls_manager: Arc<TlsManager>) -> Self {
        Self {
            tls_manager,
            ssl_cache: Arc::new(RwLock::new(HashMap::new())),
            default_sni: None,
            listener_ip_cert: None,
            listener_policy: None,
            challenge_only: false,
        }
    }

    /// 🔒 Creates a defense-in-depth resolver that serves active TLS-ALPN-01
    /// challenge certificates only and never falls back to `resolve_pem`.
    pub(crate) fn new_acme_tls_alpn_only(tls_manager: Arc<TlsManager>) -> Self {
        Self {
            tls_manager,
            ssl_cache: Arc::new(RwLock::new(HashMap::new())),
            default_sni: None,
            listener_ip_cert: None,
            listener_policy: None,
            challenge_only: true,
        }
    }

    /// 🏷️ Names the certificate to serve when a client sends no SNI.
    ///
    /// Without one, such a client gets no certificate and the handshake fails —
    /// which is correct, because there is nothing to choose by, but it is also
    /// why the option exists: TLS 1.2 made SNI optional and health checkers,
    /// older tooling and anything dialling a bare IP still omit it.
    pub(crate) fn with_default_sni(mut self, default_sni: Option<&str>) -> Self {
        self.default_sni = default_sni.filter(|name| !name.is_empty()).map(Arc::from);
        self
    }

    /// 🔌 Names this listener's own IP-literal certificate for SNI-less clients
    /// when `default_sni` is unset (RFC 6066 §3).
    pub(crate) fn with_listener_ip_cert(mut self, ip_cert: Option<&str>) -> Self {
        self.listener_ip_cert = ip_cert.filter(|name| !name.is_empty()).map(Arc::from);
        self
    }

    /// 🔐 Installs the policy snapshot shared by both TLS transports.
    ///
    /// The table is built once at startup — trust stores parsed, files read —
    /// so a handshake only looks a name up and hands BoringSSL a pointer.
    pub(crate) fn with_listener_policy(
        mut self,
        listener_policy: Arc<PublishedListenerPolicy>,
    ) -> Self {
        self.listener_policy = Some(listener_policy);
        self
    }

    /// 🚫 Returns the step that makes this listener refuse an unservable name
    /// with the alert that names it, for the caller to apply to the TLS
    /// context once the resolver itself has been handed to Pingora.
    ///
    /// Without it, an unknown name reached `certificate_callback` below,
    /// found nothing, and left BoringSSL with an empty credential list, which
    /// it reports as `internal_error` — a server fault, for what was a
    /// client asking for the wrong host. The question is asked of the
    /// certificate manager's configuration rather than its certificates,
    /// because the callback that can choose the alert runs before the
    /// asynchronous one that fetches or issues a certificate.
    pub(crate) fn name_alert_installer(&self) -> impl FnOnce(&mut SslContextBuilder) + use<> {
        let tls_manager = Arc::clone(&self.tls_manager);
        let default_sni = self.default_sni.clone();
        let listener_ip_cert = self.listener_ip_cert.clone();
        move |builder| {
            install_name_alert_with_fallback_guard(
                builder,
                default_sni,
                listener_ip_cert,
                crate::acme_tls_alpn::is_acme_tls_alpn,
                move |_ssl, name| tls_manager.serves_name(name),
            );
        }
    }

    /// Get current unix timestamp
    fn current_time() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::from_secs(0))
            .as_secs()
    }

    /// 🧹 Removes entries whose TTL has passed. Called before eviction, not on
    /// every handshake: the map is bounded either way.
    fn cleanup_expired(&self) {
        let current = Self::current_time();
        let mut cache = self.ssl_cache.write();
        let before = cache.len();
        cache.retain(|_, entry| entry.expires_at > current);
        let removed = before - cache.len();
        if removed > 0 {
            tracing::debug!("🧹 Cleaned {} expired certificate cache entries", removed);
        }
    }
}

/// 🔗 Parses a PEM bundle into the leaf plus every intermediate that follows it.
///
/// The distinction that matters: `X509::from_pem` stops at the first
/// `-----END CERTIFICATE-----` and silently discards the rest, while
/// `stack_from_pem` returns all of them. A CA-issued bundle is leaf-then-
/// intermediates, so the first parser quietly produces a certificate that no
/// strict client can build a trust path from.
fn parse_certificate_chain(cert_pem: &str) -> Result<Vec<X509>, String> {
    let chain = X509::stack_from_pem(cert_pem.as_bytes()).map_err(|e| e.to_string())?;
    if chain.is_empty() {
        // 🚫 An empty bundle must fail closed: handing BoringSSL no leaf at all
        // would otherwise surface as a confusing handshake error much later.
        return Err("the PEM bundle contained no certificate".to_string());
    }
    Ok(chain)
}

/// 🔗 Installs one leaf, its intermediates, and the matching key on a handshake.
///
/// Sending only the leaf still completes a handshake against any client that
/// already happens to hold the intermediate — browsers cache them and will even
/// fetch a missing one over AIA. That is precisely why a missing chain hides so
/// well: it looks fine in a browser and fails hard in `curl`, Go, and Java.
fn install_certificate_chain(
    ssl: &mut TlsRef,
    chain: &[X509],
    pkey: &PKey<Private>,
) -> Result<(), boring::error::ErrorStack> {
    let (leaf, intermediates) = chain.split_first().expect("chain is never empty");
    ssl.set_certificate(leaf)?;
    for intermediate in intermediates {
        ssl.add_chain_cert(intermediate)?;
    }
    ssl.set_private_key(pkey)?;
    Ok(())
}

#[async_trait::async_trait]
impl TlsAccept for DynamicCertResolver {
    async fn certificate_callback(&self, ssl: &mut TlsRef) {
        // 🏷️ The borrow of `ssl` has to end before the chain is installed
        // through `&mut ssl`, which is why the name is copied out. Only the
        // path that has an SNI allocates; the no-SNI path borrows the
        // configured default, so the fix below costs nothing on the hot path.
        // 🔤 Normalized here, once, because everything downstream keys on it.
        // DNS names are case-insensitive and may carry the trailing dot of an
        // absolute name, so `Example.com` and `example.com.` are the same site
        // — but a `HashMap` keyed on the raw bytes disagrees, and the bytes
        // are the client's to choose. Left raw, one configured hostname could
        // be spelled a thousand ways and fill the cache below with a thousand
        // entries, none of them wrong and all of them the same certificate.
        let offered = {
            let sni = ssl.servername(NameType::HOST_NAME).unwrap_or("");
            let sni = sni.strip_suffix('.').unwrap_or(sni);
            (!sni.is_empty()).then(|| sni.to_ascii_lowercase())
        };

        // 🔒 RFC 8737 TLS-ALPN-01: handle `acme-tls/1` BEFORE installing
        // `client_auth` (so mTLS listeners never send `CertificateRequest`),
        // without consulting `ssl_cache`, and without falling back to
        // `default_sni` or `listener_ip_cert`. Fail closed if no active
        // challenge exists for the offered SNI — never serve a normal site
        // certificate under `acme-tls/1`.
        if crate::acme_tls_alpn::is_acme_tls_alpn(ssl) {
            ssl.set_options(boring::ssl::SslOptions::NO_TICKET);
            let Some(sni) = offered.as_deref() else {
                tracing::debug!("🚫 Refused SNI-less acme-tls/1 handshake");
                return;
            };
            let Some((cert_pem, key_pem)) = self.tls_manager.resolve_tls_alpn_cert(sni).await
            else {
                tracing::debug!(
                    sni = %sni,
                    "🚫 Refused acme-tls/1 handshake with no active challenge"
                );
                return;
            };
            let chain = match parse_certificate_chain(&cert_pem) {
                Ok(c) => c,
                Err(error) => {
                    tracing::error!(sni = %sni, %error, "🔐 Failed to parse TLS-ALPN-01 cert PEM");
                    return;
                }
            };
            let pkey = match PKey::private_key_from_pem(key_pem.as_bytes()) {
                Ok(k) => k,
                Err(error) => {
                    tracing::error!(sni = %sni, %error, "🔐 Failed to parse TLS-ALPN-01 key PEM");
                    return;
                }
            };
            if let Err(error) = install_certificate_chain(ssl, &chain, &pkey) {
                tracing::error!(sni = %sni, %error, "🔐 Failed to install TLS-ALPN-01 certificate");
            }
            return;
        }

        // 🛡️ Defense in depth for dedicated `alt_tlsalpn_port` listeners:
        // never resolve or install a site certificate if `acme-tls/1` was absent.
        if self.challenge_only {
            tracing::debug!("🚫 Refused non-acme-tls/1 handshake on challenge-only resolver");
            return;
        }
        // 🪪 Mutual TLS is decided from the name the client actually sent, not
        // from `default_sni`. A client that named nothing has authorised
        // nothing, so it falls to the catch-all policy — and the SNI-against-
        // Host check at the HTTP layer refuses it any named site afterwards.
        let certificate_revision = if let Some(listener_policy) = &self.listener_policy {
            // 📦 One complete generation, published atomically, so a reload
            // never leaves a handshake without a policy to admit it under.
            let snapshot = listener_policy.handshake_snapshot();
            if let Err(error) = record_listener_security_revision(ssl, snapshot.revision()) {
                tracing::error!(%error, "❌ Failed to record the listener-security generation");
                return;
            }
            if let Some(policy) = snapshot
                .client_auth()
                .policy_for(offered.as_deref().unwrap_or(""))
            {
                policy.install(ssl);
            }
            snapshot.certificate_revision()
        } else {
            0
        };

        let sni: &str = match (
            &offered,
            self.default_sni.as_deref(),
            self.listener_ip_cert.as_deref(),
        ) {
            (Some(sni), _, _) => sni,
            // 🔐 A client that sent no SNI used to get no certificate at all,
            // so the handshake failed with nothing to explain it. With a
            // configured name there is something to select by.
            (None, Some(default), _) => default,
            // 🔌 RFC 6066 §3 forbids literal IP addresses in SNI `HostName`;
            // serve this listener's own configured IP certificate when present.
            (None, None, Some(ip_cert)) => ip_cert,
            // 🚫 Unreachable in a listener built by `run.rs`: the servername
            // callback from `name_alert_installer` has already refused this
            // handshake with `missing_extension`. Kept as a quiet return for
            // resolvers built without that callback, such as unit tests.
            (None, None, None) => return,
        };

        tracing::debug!("🔐 Resolving cert for SNI: {}", sni);

        // Step 1: Check cache first (fast path)
        let current_time = Self::current_time();
        {
            let cache = self.ssl_cache.read();
            if let Some(cached) = cache.get(sni)
                && cached.expires_at > current_time
                && cached.certificate_revision == certificate_revision
            {
                // Cache hit - use cached BoringSSL objects
                tracing::debug!("🚀 Using cached cert for {}", sni);
                if let Err(e) = install_certificate_chain(ssl, &cached.chain, &cached.pkey) {
                    tracing::error!("🔐 Failed to install cached certificate chain: {}", e);
                }
                return;
            }
        }

        // Step 2: Cache miss or expired - fetch and parse PEM
        if let Some((cert_pem, key_pem)) = self.tls_manager.resolve_pem(sni).await {
            let chain = match parse_certificate_chain(&cert_pem) {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!("🔐 Failed to parse cert PEM: {}", e);
                    return;
                }
            };

            let pkey = match PKey::private_key_from_pem(key_pem.as_bytes()) {
                Ok(k) => k,
                Err(e) => {
                    tracing::error!("🔐 Failed to parse key PEM: {}", e);
                    return;
                }
            };

            // Step 3: Set the leaf, its intermediates, and the key
            if let Err(e) = install_certificate_chain(ssl, &chain, &pkey) {
                tracing::error!("🔐 Failed to install certificate chain: {}", e);
                return;
            }

            // Step 4: Cache the parsed BoringSSL objects for future handshakes
            let expires_at = current_time + CERT_CACHE_TTL_SECS;
            let cached_entry = CachedSslCert {
                chain,
                pkey,
                expires_at,
                certificate_revision,
            };

            // 🧹 Keep the cache bounded before inserting. A wildcard
            // certificate is selected for every name under it, so the key is
            // client-controlled; the ceiling and the expired-entry sweep are
            // what stop that from becoming unbounded memory.
            if self.ssl_cache.read().len() >= SSL_CACHE_MAX_ENTRIES {
                self.cleanup_expired();
            }
            {
                let mut cache = self.ssl_cache.write();
                if !cache.contains_key(sni) && cache.len() >= SSL_CACHE_MAX_ENTRIES {
                    // FIFO-ish eviction: `HashMap` has no order, so drop one
                    // existing key. The exact victim does not matter for a
                    // bounded memory guarantee; a hot name simply gets parsed
                    // again on its next handshake.
                    if let Some(victim) = cache.keys().next().cloned() {
                        cache.remove(&victim);
                    }
                }
                cache.insert(sni.to_string(), cached_entry);
            }
            // 📉 Per-SNI INFO was a log amplifier: every handshake with a new
            // name produced a line, exactly the traffic an attacker controls.
            tracing::debug!(
                "🔐 Cached cert for {} (expires in {}s)",
                sni,
                CERT_CACHE_TTL_SECS
            );
        }
    }

    /// 🪪 Carries the handshake's server name into the request lifecycle.
    ///
    /// Only listeners that ask something of a client certificate pay for this.
    /// Everywhere else the answer is `None` and no allocation happens, because
    /// the only consumer is the SNI-against-Host check, and that check only
    /// runs where being admitted is not the same as being authorised.
    async fn handshake_complete_callback(
        &self,
        ssl: &TlsRef,
    ) -> Option<Arc<dyn Any + Send + Sync>> {
        if crate::acme_tls_alpn::is_acme_tls_alpn(ssl) {
            return None;
        }
        let listener_policy = self.listener_policy.as_ref()?;
        if !listener_policy.requires_client_auth() {
            return None;
        }
        let security_revision = listener_security_revision(ssl)?;
        let server_name = ssl.servername(NameType::HOST_NAME).unwrap_or("");
        Some(Arc::new(DownstreamTlsIdentity::new(
            server_name,
            security_revision,
        )))
    }
}

/// 🌐 Every hostname this configuration authorises a public CA to be asked
/// about: `tls auto` sites not covered by the internal authority or a manual
/// certificate.
///
/// This is the allowlist the resolver checks before any ACME work, and the
/// reason it exists is that the name in a handshake is chosen by whoever
/// dialled the socket. Without a list, an unrecognised name went straight to a
/// public CA — so a stranger picked the name and the server did the work.
///
/// 🃏 Wildcards stay in, spelled as written, because a `*.example.com` site
/// proved by DNS-01 legitimately covers the names underneath it. The catch-all
/// spellings — `_`, `*`, and a bare `:port` label — stay out: "this site
/// answers to anything" says which requests to route, not which names are
/// worth asking a certificate authority about, and reading it as the latter is
/// the whole defect.
pub(crate) fn public_issuance_domains(
    config: &pingclair_core::config::PingclairConfig,
) -> Vec<String> {
    // 🔐 `auto_https ignore_loaded_certs` changes which names are *candidates*
    // for automation, which is why this reads as two questions rather than one
    // loosened clause. Caddy asks them separately (v2.11.4,
    // `modules/caddyhttp/autohttps.go:199-214`): every hostname of the server
    // is a candidate, and a name with a certificate already loaded is skipped
    // unless this flag is set. The two halves matter apart, because a site that
    // names its own certificate file is exactly the site Caddy would skip — so
    // "relax the skip but still require `tls.auto`" would describe a
    // configuration nobody can write, and the flag would do nothing for an
    // operator migrating a Caddyfile.
    //
    // 🛡️ The consequence is real and intended: with the flag, a site that
    // loaded its own certificate does talk to a certificate authority. That is
    // what the option is for — a placeholder certificate that is about to be
    // replaced by a real one — and it is why the flag is opt-in and explicit
    // rather than inferred.
    //
    // 📌 Read once, here, rather than per site: the answer is the same for
    // every site and cannot change while this function runs.
    let ignore_loaded =
        config.global.auto_https == pingclair_core::config::AutoHttpsMode::IgnoreLoadedCerts;
    config
        .servers
        .iter()
        .filter(|server| {
            server.tls.as_ref().is_some_and(|tls| {
                if tls.internal {
                    return false;
                }
                if ignore_loaded {
                    tls.auto || tls.cert.is_some()
                } else {
                    tls.auto && tls.cert.is_none()
                }
            })
        })
        .flat_map(|server| {
            // 🧭 JSON documents may carry hostnames in `names` while `name`
            // stays the listener label; issuance must honor both shapes.
            server.site_names().iter().cloned()
        })
        .filter(|name| pingclair_core::config::is_valid_public_issuance_name(name))
        .collect()
}

/// 🔐 Refuses any TLS-terminating site that has no usable certificate source.
///
/// A TLS listener with neither an internal authority, a manual cert/key pair,
/// nor automatic ACME issuance on a concrete hostname would otherwise pass
/// startup and drop every TLS handshake with no certificate (#348).
pub(crate) fn validate_tls_certificate_sources(
    config: &pingclair_core::config::PingclairConfig,
) -> anyhow::Result<()> {
    let http_port = config.global.http_port;
    let https_port = config.global.https_port;

    for server in &config.servers {
        let tls_addresses: Vec<String> = server
            .listen_addresses(http_port, https_port)
            .into_iter()
            .filter(|address| server.requires_tls_on(address, http_port, https_port))
            .collect();
        if tls_addresses.is_empty() {
            continue;
        }

        let label = server
            .name
            .as_deref()
            .or_else(|| server.names.first().map(String::as_str))
            .filter(|name| !name.is_empty() && *name != "_")
            .unwrap_or_else(|| tls_addresses[0].as_str());

        let Some(tls) = &server.tls else {
            anyhow::bail!(
                "site `{label}` terminates TLS on {} but has no certificate source \
                 (`tls auto`, `tls internal`, or `tls <cert> <key>`)",
                tls_addresses.join(", ")
            );
        };

        let has_manual = tls.cert.is_some() && tls.key.is_some();
        if tls.internal || has_manual {
            continue;
        }

        if tls.auto {
            // 🚫 `auto_https off` turns off `AutoHttps` acquisition globally,
            // so `tls.auto` cannot obtain a certificate under that mode.
            if config.global.auto_https == pingclair_core::config::AutoHttpsMode::Off {
                anyhow::bail!(
                    "site `{label}` requests automatic ACME certificate issuance, which cannot be \
                     used while global `auto_https off` disables certificate acquisition; remove \
                     `auto_https off` or configure `tls internal` or `tls <cert> <key>`"
                );
            }
            match pingclair_core::config::validate_public_issuance_names(site_names(server)) {
                Ok(()) => continue,
                Err(Some(invalid)) => anyhow::bail!(
                    "site `{label}` enables automatic public TLS, but subject `{invalid}` is not \
                     a valid public DNS hostname; provide public domain names or configure \
                     `tls internal` / a manual certificate"
                ),
                Err(None) => anyhow::bail!(
                    "site `{label}` enables automatic public TLS but has no valid public DNS \
                     hostname to issue a certificate for; provide a public domain name or \
                     configure `tls internal` / a manual certificate"
                ),
            }
        }
        anyhow::bail!(
            "site `{label}` terminates TLS on {} without a certificate source \
             (`tls auto`, `tls internal`, or `tls <cert> <key>`); configure a certificate \
             source or serve plaintext on a non-HTTPS port",
            tls_addresses.join(", ")
        );
    }

    Ok(())
}

/// 🔐 Validates the global and per-site ACME CA root PEM bundles on disk before
/// listeners start.
pub(crate) fn validate_acme_ca_roots(
    config: &pingclair_core::config::PingclairConfig,
) -> anyhow::Result<()> {
    if let Some(root) = config.global.acme_ca_root.as_deref() {
        let paths = [std::path::PathBuf::from(root)];
        pingclair_tls::acme::load_trust_roots(&paths).map_err(|error| {
            anyhow::anyhow!("🔐 global `acme_ca_root` {root} could not be loaded: {error}")
        })?;
    }
    for server in &config.servers {
        let Some(tls) = &server.tls else {
            continue;
        };
        if tls.ca_roots.is_empty() {
            continue;
        }
        let label = server
            .name
            .as_deref()
            .or_else(|| server.names.first().map(String::as_str))
            .unwrap_or("_");
        let paths: Vec<std::path::PathBuf> =
            tls.ca_roots.iter().map(std::path::PathBuf::from).collect();
        pingclair_tls::acme::load_trust_roots(&paths).map_err(|error| {
            anyhow::anyhow!("🔐 site `{label}` `tls.ca_root` bundle could not be loaded: {error}")
        })?;
    }
    Ok(())
}

/// 🚫 Collects the site names that asked to stay off HTTP/3.
///
/// A QUIC listener belongs to a port, not to a site, and it keeps serving every
/// other name on that port — so the refusal has to be per name. The names land
/// in the HTTP/3 certificate table, where a handshake for one of them finds no
/// certificate: the client falls back to TCP instead of reaching a site that
/// never asked to be served over QUIC.
///
/// Reads the same name fields as every other listener list, because a JSON
/// document may carry hostnames in `names` while `name` stays the label.
pub(crate) fn h3_excluded_domains(config: &pingclair_core::config::PingclairConfig) -> Vec<String> {
    config
        .servers
        .iter()
        .filter(|server| server.tls.as_ref().is_some_and(|tls| !tls.http3))
        .flat_map(|server| {
            let mut names = server.names.clone();
            names.extend(server.name.clone());
            names
        })
        .filter(|name| !name.is_empty() && name != "_" && name != "*" && !name.starts_with(':'))
        .collect()
}

/// 🚀 Collects the hostnames that need eager ACME issuance at startup.
///
/// 🃏 Wildcards are included, because a wildcard site now orders the wildcard
/// itself: `*.example.com` is one order and one leaf for every name the site
/// serves, and obtaining it at startup is what keeps the first visitor from
/// paying for it. A wildcard that needs DNS-01 therefore does its propagation
/// wait during startup rather than inside somebody's handshake.
pub(crate) fn eager_issuance_domains(
    config: &pingclair_core::config::PingclairConfig,
) -> Vec<String> {
    public_issuance_domains(config)
}

/// 🔄 Collects the per-site renewal windows this configuration asked for.
///
/// The keys are names a certificate can actually carry — the site's hostnames,
/// not its listener label — because that is what the store matches a
/// certificate against when it decides which policy is whose. A site with no
/// names of its own falls back to `name`, the same way issuance does, and a
/// site that wrote no ratio contributes nothing and keeps the global default.
pub(crate) fn site_renewal_windows(
    config: &pingclair_core::config::PingclairConfig,
) -> HashMap<String, f64> {
    let mut windows = HashMap::new();
    for server in &config.servers {
        let Some(ratio) = server.tls.as_ref().and_then(|tls| tls.renewal_window_ratio) else {
            continue;
        };
        let names = if server.names.is_empty() {
            server.name.iter().cloned().collect::<Vec<_>>()
        } else {
            server.names.clone()
        };
        for name in names {
            if !name.is_empty() {
                windows.insert(name, ratio);
            }
        }
    }
    windows
}

/// 🏠 Every name one site answers to, which is every name it needs a
/// certificate for.
///
/// A site written `*.example.com, example.com` keeps its first address in
/// `name` and all of its addresses in `names`; a JSON document may instead
/// carry a listener label in `name` and the hostnames in `names`. Reading
/// `name` alone is how the second address of a two-name site went without a
/// certificate: no internal leaf, no manual pair, and no entry in the HTTP/3
/// table, so its handshakes were refused (#202).
pub(crate) fn site_names(server: &pingclair_core::config::ServerConfig) -> &[String] {
    if server.names.is_empty() {
        server.name.as_slice()
    } else {
        &server.names
    }
}

/// 🌐 The names whose certificates seed the HTTP/3 table: every hostname of
/// every site, without the catch-all spellings, which name no certificate.
pub(crate) fn h3_certificate_domains(
    config: &pingclair_core::config::PingclairConfig,
) -> Vec<String> {
    config
        .servers
        .iter()
        .flat_map(site_names)
        .filter(|name| !name.is_empty() && *name != "_" && *name != "*" && !name.starts_with(':'))
        .cloned()
        .collect()
}

/// Populate the HTTP/3 SNI certificate table from the TLS manager.
///
/// Uses `peek_pem`, which only returns certificates that already exist
/// (manual certs and previously issued ACME certs) and never triggers an
/// ACME issuance — issuance stays on the lazy HTTP/1.1 handshake path.
/// Called once at startup and then periodically, so renewed certificates
/// reach new QUIC handshakes without a restart.
pub(crate) async fn refresh_h3_cert_table(
    table: &pingclair_proxy::quic::CertTable,
    tls_manager: &TlsManager,
    domains: &[String],
) {
    for domain in domains {
        if let Some((cert_pem, key_pem)) = tls_manager.peek_pem(domain).await
            && let Err(e) = table.upsert_pem(domain, &cert_pem, &key_pem)
        {
            tracing::warn!("⚠️ H3: skipping certificate for {}: {}", domain, e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 🚫 Only a site that said `http3 off` is excluded, and the catch-all
    /// spellings are not names at all.
    ///
    /// The default is the point: while the per-site flag defaulted to false,
    /// "did not say" and "turned it off" were the same value, which is why the
    /// option did nothing. A site that says nothing keeps HTTP/3.
    #[test]
    fn h3_exclusions_name_only_the_sites_that_opted_out() {
        use pingclair_core::config::{ServerConfig, TlsConfig};

        let site = |name: &str, tls: Option<TlsConfig>| ServerConfig {
            name: Some(name.to_string()),
            tls,
            ..Default::default()
        };

        let config = pingclair_core::config::PingclairConfig {
            servers: vec![
                // 🌐 Said nothing: keeps HTTP/3.
                site("kept.example", Some(TlsConfig::default())),
                // 🚫 Turned it off.
                site(
                    "opted-out.example",
                    Some(TlsConfig {
                        http3: false,
                        ..Default::default()
                    }),
                ),
                // ✅ Turned it on explicitly.
                site(
                    "explicit.example",
                    Some(TlsConfig {
                        http3: true,
                        ..Default::default()
                    }),
                ),
                // 🕳️ No TLS block at all: nothing to exclude.
                site("plain.example", None),
                // 🚫 A catch-all is routing, not a name.
                site(
                    "_",
                    Some(TlsConfig {
                        http3: false,
                        ..Default::default()
                    }),
                ),
            ],
            ..Default::default()
        };

        assert_eq!(h3_excluded_domains(&config), vec!["opted-out.example"]);
        assert!(
            TlsConfig::default().http3,
            "the per-site default has to be on, or an unmentioned site is indistinguishable from one that opted out"
        );
    }

    /// 🏠 The HTTP/3 table is seeded with every address of a site, not the
    /// first one only. `*.wild.test, wild.test` used to seed the wildcard
    /// alone, so a QUIC handshake for `wild.test` found no certificate (#202).
    #[test]
    fn h3_certificate_domains_name_every_address_of_a_site() {
        let config = pingclair_config::compile(
            "*.wild.test, wild.test {\n\ttls internal\n\trespond \"ok\"\n}\n\
             single.test {\n\ttls internal\n\trespond \"ok\"\n}\n",
        )
        .unwrap();

        assert_eq!(
            h3_certificate_domains(&config),
            ["*.wild.test", "wild.test", "single.test"]
        );
    }

    /// 🚀 Only `tls auto` hostnames qualify for eager issuance; internal and
    /// manual sites are excluded, and a wildcard site is included as itself.
    #[test]
    fn eager_issuance_domains_excludes_internal_and_manual_only() {
        use pingclair_core::config::{ServerConfig, TlsConfig};

        let auto = ServerConfig {
            name: Some("auto.example".to_string()),
            tls: Some(TlsConfig {
                auto: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let internal = ServerConfig {
            name: Some("internal.example".to_string()),
            tls: Some(TlsConfig {
                auto: true,
                internal: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let manual = ServerConfig {
            name: Some("manual.example".to_string()),
            tls: Some(TlsConfig {
                auto: true,
                cert: Some("/certs/fullchain.pem".to_string()),
                key: Some("/certs/key.pem".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let wildcard = ServerConfig {
            name: Some("*.example.com".to_string()),
            tls: Some(TlsConfig {
                auto: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let plain = ServerConfig {
            name: Some("plain.example".to_string()),
            tls: None,
            ..Default::default()
        };
        let json_shape = ServerConfig {
            name: Some("default".to_string()),
            names: vec!["json.example".to_string()],
            tls: Some(TlsConfig {
                auto: true,
                ..Default::default()
            }),
            ..Default::default()
        };

        let config = pingclair_core::config::PingclairConfig {
            servers: vec![auto, internal, manual, wildcard, plain, json_shape],
            ..Default::default()
        };
        assert_eq!(
            eager_issuance_domains(&config),
            vec!["auto.example", "*.example.com", "json.example"],
            "a wildcard site is issued at startup as one leaf for the names under it"
        );

        // 🃏 The allowlist and the eager list now agree about the wildcard: it
        // is a name the configuration asked for, not a pattern that only
        // authorises others.
        assert_eq!(
            public_issuance_domains(&config),
            vec!["auto.example", "*.example.com", "json.example"]
        );
    }

    /// 🔐 `ignore_loaded_certs` un-skips the site Caddy would have skipped.
    ///
    /// The site under test spells its certificate the way both Caddy and this
    /// build accept it — `tls <cert> <key>`, which leaves `auto` alone. That
    /// detail is the test: an implementation that merely stopped checking
    /// `tls.cert` would still require `tls.auto`, and no such site can be
    /// written in the DSL, so the flag would look implemented while doing
    /// nothing for the configurations it exists for.
    ///
    /// 🛡️ The last case pins the other half. `internal` names come from the
    /// local authority and must never reach a public one, flag or no flag —
    /// that is an authority boundary, not an automation preference.
    #[test]
    fn ignore_loaded_certs_automates_a_site_that_loaded_its_own_certificate() {
        use pingclair_core::config::{AutoHttpsMode, PingclairConfig, ServerConfig, TlsConfig};

        let loaded = || ServerConfig {
            name: Some("loaded.example".to_string()),
            tls: Some(TlsConfig {
                auto: false,
                cert: Some("/certs/fullchain.pem".to_string()),
                key: Some("/certs/key.pem".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let plain_auto = || ServerConfig {
            name: Some("auto.example".to_string()),
            tls: Some(TlsConfig {
                auto: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let internal = || ServerConfig {
            name: Some("internal.example".to_string()),
            tls: Some(TlsConfig {
                internal: true,
                cert: Some("/certs/fullchain.pem".to_string()),
                key: Some("/certs/key.pem".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };

        let config = |mode| PingclairConfig {
            global: pingclair_core::config::GlobalConfig {
                auto_https: mode,
                ..Default::default()
            },
            servers: vec![loaded(), plain_auto(), internal()],
            ..Default::default()
        };

        assert_eq!(
            public_issuance_domains(&config(AutoHttpsMode::On)),
            vec!["auto.example"],
            "by default a loaded certificate is the operator's answer, and the \
             certificate authority is not consulted about that name"
        );
        assert_eq!(
            public_issuance_domains(&config(AutoHttpsMode::IgnoreLoadedCerts)),
            vec!["loaded.example", "auto.example"],
            "with the flag the loaded certificate no longer excuses the name, \
             and the internal site is still out — its authority is local, so \
             un-skipping it can never mean asking a public CA"
        );
    }

    /// 🔄 Per-site renewal windows are keyed by hostname, not by listener label.
    ///
    /// 🚩 The key is the whole test. A site's `name` is a listener label — `_`
    /// for a port-only site, or a JSON document's arbitrary label — and the
    /// store matches a policy against a *certificate's* names. Keying by the
    /// label would produce a map that always misses, so the option would look
    /// implemented and change nothing, which is the failure mode this whole
    /// batch exists to remove.
    #[test]
    fn site_renewal_windows_are_keyed_by_hostname() {
        use pingclair_core::config::{PingclairConfig, ServerConfig, TlsConfig};

        let with_window = |names: Vec<&str>, name: &str, ratio: f64| ServerConfig {
            name: Some(name.to_string()),
            names: names.into_iter().map(|n| n.to_string()).collect(),
            tls: Some(TlsConfig {
                renewal_window_ratio: Some(ratio),
                ..Default::default()
            }),
            ..Default::default()
        };

        let config = PingclairConfig {
            servers: vec![
                // 🧭 A JSON-shaped site: a label in `name`, hostnames in `names`.
                with_window(vec!["a.example", "b.example"], "srv0", 0.25),
                // 🧭 A DSL site: the hostname is both.
                with_window(Vec::new(), "c.example", 0.5),
                // 🚫 No ratio: contributes nothing, so it keeps the default.
                ServerConfig {
                    name: Some("d.example".to_string()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let windows = site_renewal_windows(&config);
        assert_eq!(windows.get("a.example"), Some(&0.25));
        assert_eq!(windows.get("b.example"), Some(&0.25));
        assert_eq!(
            windows.get("c.example"),
            Some(&0.5),
            "a site with no names of its own falls back to its name, as issuance does"
        );
        assert_eq!(
            windows.len(),
            3,
            "only the sites that asked for a window: {windows:?}"
        );
    }

    /// 🕳️ A catch-all site authorises no public issuance.
    ///
    /// This is the difference between routing and issuance, and conflating the
    /// two is the whole defect. `_` means "answer for whatever arrives", which
    /// is a statement about which requests this site handles. Read as a
    /// certificate policy it says "ask a public CA about any name a stranger
    /// cares to put in a ClientHello" — which is not something any operator
    /// ever asked for.
    #[test]
    fn catch_all_sites_authorise_no_public_issuance() {
        use pingclair_core::config::{ServerConfig, TlsConfig};

        let auto_tls = || {
            Some(TlsConfig {
                auto: true,
                ..Default::default()
            })
        };
        let named = |name: &str| ServerConfig {
            name: Some(name.to_string()),
            tls: auto_tls(),
            ..Default::default()
        };

        let config = pingclair_core::config::PingclairConfig {
            servers: vec![
                named("_"),
                named("*"),
                named(":8443"),
                named(""),
                // 🚫 A wildcard that is not `*.suffix` cannot be issued for and
                // must not widen the list either.
                named("a.*.example.com"),
                named("real.example"),
            ],
            ..Default::default()
        };

        assert_eq!(public_issuance_domains(&config), vec!["real.example"]);
    }

    /// 🔗 A CA bundle carries the leaf and its intermediates; keep all of them.
    #[test]
    fn parsing_a_bundle_keeps_every_certificate_after_the_leaf() {
        let leaf = certificate_pem("leaf.test");
        let intermediate = certificate_pem("intermediate.test");

        let single = parse_certificate_chain(&leaf).expect("a lone leaf parses");
        assert_eq!(single.len(), 1);

        let bundle = format!("{leaf}{intermediate}");
        let chain = parse_certificate_chain(&bundle).expect("a bundle parses");
        assert_eq!(
            chain.len(),
            2,
            "the intermediate was dropped; clients cannot build a trust path without it"
        );

        // 🚫 An empty bundle fails closed rather than reaching BoringSSL with
        // no leaf and surfacing as a confusing handshake error much later.
        assert!(parse_certificate_chain("").is_err());
    }

    /// 🔐 A TLS-terminating site without any certificate source is refused,
    /// while a DNS-01 site without an explicit `auto` keyword is accepted.
    #[test]
    fn validate_tls_certificate_sources_refuses_tls_listener_without_issuer() {
        let no_issuer_dsl = pingclair_config::compile(
            "{\n auto_https off\n}\napp.example.test {\n tls {\n http3 off\n }\n respond \"x\"\n}\n",
        )
        .expect("compiles");
        let error = validate_tls_certificate_sources(&no_issuer_dsl)
            .expect_err("TLS listener with no certificate source must be refused");
        assert!(
            error.to_string().contains("no certificate source")
                || error.to_string().contains("without a certificate source"),
            "{error}"
        );

        let no_issuer_json: pingclair_core::config::PingclairConfig =
            serde_json::from_value(serde_json::json!({
                "servers": [{
                    "name": "app.example.test",
                    "listen": [":443"],
                    "tls": {}
                }]
            }))
            .expect("json parses");
        assert!(validate_tls_certificate_sources(&no_issuer_json).is_err());

        // 🚫 `auto_https off` + `tls { dns ... }` must be refused even when
        // adapted directly without `validate_config`.
        let auto_off_dns = pingclair_config::adapt(
            "{\n auto_https off\n}\napp.example.test {\n tls {\n dns cloudflare dummy\n }\n respond \"ok\"\n}\n",
        )
        .expect("adapts");
        let auto_off_err = validate_tls_certificate_sources(&auto_off_dns)
            .expect_err("`auto_https off` disables ACME acquisition");
        assert!(
            auto_off_err.to_string().contains("auto_https off"),
            "{auto_off_err}"
        );

        // 🚫 Invalid public DNS names (`127.0.0.1`, `localhost`, `example.com..`,
        // spaces) must not pass as valid `tls.auto` sources.
        for bad in ["127.0.0.1", "localhost", "example.com..", "not a hostname"] {
            let bad_json: pingclair_core::config::PingclairConfig =
                serde_json::from_value(serde_json::json!({
                    "servers": [{
                        "name": bad,
                        "listen": [":443"],
                        "tls": { "auto": true }
                    }]
                }))
                .expect("json parses");
            assert!(
                validate_tls_certificate_sources(&bad_json).is_err(),
                "`{bad}` must be refused"
            );
        }

        // 🎭 A valid primary name must not mask an invalid sibling subject.
        let mixed_json: pingclair_core::config::PingclairConfig =
            serde_json::from_value(serde_json::json!({
                "servers": [{
                    "name": "example.com",
                    "names": ["example.com", "localhost"],
                    "listen": [":443"],
                    "tls": { "auto": true }
                }]
            }))
            .expect("json parses");
        let mixed_err = validate_tls_certificate_sources(&mixed_json)
            .expect_err("mixed valid + invalid subjects must be refused");
        assert!(
            mixed_err.to_string().contains("localhost"),
            "refusal must name the invalid sibling: {mixed_err}"
        );

        let dns_site = pingclair_config::compile(
            "app.example.test {\n tls {\n dns cloudflare token\n }\n respond \"ok\"\n}\n",
        )
        .expect("compiles");
        validate_tls_certificate_sources(&dns_site)
            .expect("DNS-01 site enables automatic issuance and passes");
    }

    /// 🎫 Generates one throwaway self-signed certificate in PEM form.
    #[cfg(test)]
    fn certificate_pem(common_name: &str) -> String {
        let mut params =
            rcgen::CertificateParams::new(vec![common_name.to_string()]).expect("parameters");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, common_name);
        let key = rcgen::KeyPair::generate().expect("key pair");
        params.self_signed(&key).expect("certificate").pem()
    }
}
