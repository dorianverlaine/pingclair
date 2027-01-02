// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Automatic HTTPS Management
//!
//! 🔐 Orchestra component that combines `AcmeClient` and `CertStore` to provide
//! "Zero Configuration" HTTPS. Handles the certificate lifecycle: issuance, storage, and renewal.

use crate::acme::{
    AcmeClient, AcmeError, Certificate, CertificateIssuer, ChallengePolicy, ChallengeSolver,
};
use crate::cert_store::{CertStore, CertStoreError};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::Notify;
use tokio::sync::Semaphore;
use tokio::sync::futures::OwnedNotified;

// MARK: - Errors

/// Errors specific to the AutoHTTPS subsystem.
#[derive(Debug, Error)]
pub enum AutoHttpsError {
    #[error("🔐 ACME Protocol Error: {0}")]
    Acme(#[from] AcmeError),

    #[error("💾 Certificate Storage Error: {0}")]
    CertStore(#[from] CertStoreError),

    #[error("⚙️ Configuration Error: {0}")]
    Config(String),
}

// MARK: - Configuration

/// 🏛️ Per-site ACME issuer settings overriding the process-wide defaults.
#[derive(Debug, Clone)]
pub struct SiteAcmeIssuerConfig {
    /// ACME directory URL for this site.
    pub directory_url: String,
    /// Optional ACME contact email for this site.
    pub email: Option<String>,
    /// Optional External Account Binding credentials for this site.
    pub eab: Option<crate::acme::AcmeEabCredentials>,
    /// Optional PEM root bundle paths replacing WebPKI roots for this site's CA.
    pub ca_roots: Vec<std::path::PathBuf>,
    /// Optional alternate-chain selection preference for this site.
    pub preferred_chains: Option<crate::acme::ChainPreference>,
}

/// Configuration for the Automatic HTTPS system.
#[derive(Debug, Clone)]
pub struct AutoHttpsConfig {
    /// If false, AutoHTTPS logic is bypassed entirely.
    pub enabled: bool,

    /// If true, uses the Let's Encrypt Staging environment (Unstrusted roots).
    pub staging: bool,

    /// 🏛️ Custom ACME directory URL (`acme_ca <directory_url>`).
    /// When `None`, `staging` selects Let's Encrypt staging or production.
    pub acme_ca: Option<String>,

    /// 🔐 PEM root bundle file paths trusted when connecting to the default ACME CA.
    pub ca_roots: Vec<std::path::PathBuf>,

    /// 🔗 Preferred alternate certificate chain for the default ACME issuer.
    pub preferred_chains: Option<crate::acme::ChainPreference>,

    /// 🏛️ Per-site ACME issuer overrides keyed by configured site hostname or wildcard.
    pub site_issuers: HashMap<String, SiteAcmeIssuerConfig>,

    /// Email used for ACME account registration and expiry notices.
    pub email: Option<String>,

    /// 🔑 Optional External Account Binding credentials for the default ACME issuer.
    pub eab: Option<crate::acme::AcmeEabCredentials>,

    /// How often to scan for certificates needing renewal.
    pub renewal_interval: Duration,

    /// 🔄 Fraction of a certificate's lifetime that must remain before it is
    /// renewed. How *early* to renew, where `renewal_interval` is how often to
    /// look — two different questions that are easy to confuse.
    pub renewal_window_ratio: f64,

    /// 🔄 Renewal windows written per site, keyed by the name each one is for.
    ///
    /// 🚫 Not an override of the field above: a site that asked for its own
    /// window gets its own policy, and `renewal_window_ratio` stays the answer
    /// for every other name. That is Caddy's model, where a site-level
    /// `renewal_window_ratio` becomes an automation policy for that site's
    /// subjects and leaves the global policy in place for everything else.
    pub renewal_windows: std::collections::HashMap<String, f64>,

    /// Whether to enforce HTTP Strict Transport Security (HSTS).
    pub hsts: bool,

    /// HSTS `max-age` directive in seconds.
    pub hsts_max_age: u64,

    /// HSTS `includeSubDomains` directive.
    pub hsts_include_subdomains: bool,

    /// HSTS `preload` directive.
    pub hsts_preload: bool,

    /// 📤 Optional directory where durable certificates are also published as
    /// plain `<path>/<domain>/{fullchain,privkey}.pem` pairs.
    pub export_path: Option<std::path::PathBuf>,
}

impl Default for AutoHttpsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            staging: false,
            acme_ca: None,
            ca_roots: Vec::new(),
            preferred_chains: None,
            site_issuers: HashMap::new(),
            email: None,
            eab: None,
            renewal_interval: Duration::from_secs(12 * 60 * 60), // Check every 12 hours
            renewal_window_ratio: crate::acme::DEFAULT_RENEWAL_WINDOW_RATIO,
            renewal_windows: std::collections::HashMap::new(),
            hsts: true,
            hsts_max_age: 31536000, // 1 year recommendation
            hsts_include_subdomains: true,
            hsts_preload: false,
            export_path: None,
        }
    }
}

impl AutoHttpsConfig {
    /// 🌐 Returns the default ACME directory URL selected by this configuration.
    pub fn directory_url(&self) -> &str {
        if let Some(url) = self.acme_ca.as_deref() {
            url
        } else if self.staging {
            crate::acme::directory::LETS_ENCRYPT_STAGING
        } else {
            crate::acme::directory::LETS_ENCRYPT_PRODUCTION
        }
    }

    /// Generates the HSTS header value based on configuration.
    ///
    /// - Returns: The value string for the `Strict-Transport-Security` header, or `None`.
    pub fn hsts_header(&self) -> Option<String> {
        if !self.hsts {
            return None;
        }

        let mut value = format!("max-age={}", self.hsts_max_age);
        if self.hsts_include_subdomains {
            value.push_str("; includeSubDomains");
        }
        if self.hsts_preload {
            value.push_str("; preload");
        }

        Some(value)
    }
}

// MARK: - Auto HTTPS Manager

/// 🚦 How many ACME transactions this process will run at once.
///
/// Issuance is slow, remote, and rate-limited at the other end, so the useful
/// question is not "how fast can we go" but "how much can one process have in
/// flight before it is hurting itself". Four is enough that a fresh
/// configuration with a handful of sites comes up promptly, and small enough
/// that a configuration with three hundred names walks through them instead of
/// opening three hundred orders and being throttled for it.
///
/// 🛡️ It is also the last line of defence behind the allowlist: if a future
/// change ever lets an unconfigured name reach here again, the damage is
/// bounded by this number rather than by how fast a client can open sockets.
const MAX_CONCURRENT_ISSUANCES: usize = 4;

/// ⏳ How long a second caller waits for an issuance that is already running.
///
/// The wait is bounded because a TLS handshake is what waits, and a client that
/// gives up first simply closes the connection. It is generous because the work
/// being waited on is an ACME order: DNS-01 spends most of its time in the
/// propagation poll, whose default budget alone is two minutes.
const IN_FLIGHT_WAIT: Duration = Duration::from_secs(150);

/// The high-level manager that automates the acquisition and renewal of TLS
/// certificates.
///
/// It coordinates:
/// 1. Checking the `CertStore` for existing valid certificates.
/// 2. Requesting new certificates via the issuer if missing or expired.
/// 3. Running a background task to renew certificates automatically.
///
/// 🚦 Between steps 1 and 2 sit the gates that decide whether a certificate
/// authority is contacted at all: the configuration's on/off switch, a
/// per-name claim so two callers cannot open two orders for one site — the
/// second caller waits for the first rather than being told the name is
/// broken — and a process-wide ceiling on how many orders run at once. The
/// allowlist that
/// decides *which names* may get this far lives one layer up, in
/// [`TlsManager`](crate::manager::TlsManager), because it is the layer that
/// knows what the configuration serves.
pub struct AutoHttps {
    config: AutoHttpsConfig,
    /// 🏛️ The certificate authority, behind a trait so a test can stand in for
    /// it. In production this is always the real `AcmeClient`.
    issuer: Arc<dyn CertificateIssuer>,
    store: Arc<CertStore>,

    /// 🔁 Domains with an ACME transaction in flight, with the handle a second
    /// caller for the same name waits on instead of opening a second order —
    /// or being refused.
    ///
    /// A plain `Mutex` rather than an async lock on purpose: it is held for one
    /// set insertion and never across an `await`, and [`IssuanceSlot`] has to
    /// be able to release it from `Drop`, where awaiting is not possible.
    processing: Arc<Mutex<HashMap<String, Arc<Notify>>>>,

    /// 🚦 Bounds concurrent ACME work across the whole process.
    issuance_slots: Arc<Semaphore>,

    /// 🔔 Wakes the renewal daemon immediately after eager or lazy issuance
    /// stores a certificate, so initial ARI polling never waits for the 12h tick.
    renewal_notify: Arc<Notify>,
}

/// 🧭 Identifies who initiated certificate acquisition so renewal-daemon
/// passes preserve failure backoff and avoid self-waking loops.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IssuanceOrigin {
    /// 🚀 Eager startup or lazy TLS-handshake path: falls back to an unexpired
    /// certificate on transient errors and wakes the renewal daemon to fetch
    /// ARI promptly for the newly stored certificate.
    ClientOrEager,
    /// 🔄 Background renewal daemon pass: surfaces renewal errors for backoff
    /// and does not immediately re-wake itself on completion.
    RenewalDaemon,
}

/// 🎟️ One claim on the right to issue for a domain, released however the
/// caller leaves.
///
/// The claim has to be an RAII guard rather than a pair of statements around
/// the ACME call, because the ACME call is awaited inside a TLS handshake: if
/// the client hangs up, the future is dropped and the code after it never
/// runs. A hand-written "remove the marker afterwards" leaves the domain
/// marked as in-flight forever, and every later attempt to issue for that name
/// is refused for the lifetime of the process.
struct IssuanceSlot {
    processing: Arc<Mutex<HashMap<String, Arc<Notify>>>>,
    domain: String,
}

impl IssuanceSlot {
    /// 🔒 Claims `domain` if nothing else holds it, in one locked step — and
    /// hands back a woken-on-release handle to a caller that arrives second.
    ///
    /// Answering both questions under one lock is what keeps two handshakes for
    /// the same new name from opening two orders: the CA counts both against
    /// the account's rate limit, and doing it often enough is how an account
    /// gets locked out of issuing anything at all.
    fn claim(
        processing: &Arc<Mutex<HashMap<String, Arc<Notify>>>>,
        domain: &str,
    ) -> Result<Self, InFlightIssuance> {
        let mut guard = processing.lock();

        if let Some(notify) = guard.get(domain) {
            let mut armed = Box::pin(Arc::clone(notify).notified_owned());
            // 🔔 Armed here, under the lock the holder also needs to release
            // the claim. Registering after letting go would leave a gap: the
            // holder could finish inside it, and `notify_waiters` wakes only
            // the waiters that exist at that instant — the missed wakeup would
            // look like an issuance that never ends.
            armed.as_mut().enable();
            return Err(InFlightIssuance {
                armed,
                domain: domain.to_string(),
            });
        }

        guard.insert(domain.to_string(), Arc::new(Notify::new()));
        Ok(Self {
            processing: Arc::clone(processing),
            domain: domain.to_string(),
        })
    }
}

impl Drop for IssuanceSlot {
    fn drop(&mut self) {
        // 🔔 Removal and wakeup happen under one lock, because that is the same
        // lock a waiter arms itself under: it either sees this claim (and is
        // woken here) or never sees it and claims the name itself.
        let mut guard = self.processing.lock();
        if let Some(notify) = guard.remove(&self.domain) {
            notify.notify_waiters();
        }
    }
}

/// ⏳ A caller that arrived while another one was already issuing for the name.
///
/// Being turned away used to be the whole answer, and what the client saw was a
/// TLS alert for a name whose certificate was already on its way — a window of
/// seconds with DNS-01, not microseconds. Waiting instead means the second
/// caller either returns the certificate the first one stored, or, if that
/// issuance failed, tries for itself.
struct InFlightIssuance {
    armed: Pin<Box<OwnedNotified>>,
    domain: String,
}

impl std::fmt::Debug for InFlightIssuance {
    /// 🙈 The armed future has nothing useful to print — only the name does.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InFlightIssuance")
            .field("domain", &self.domain)
            .field("armed", &"<pending wakeup>")
            .finish()
    }
}

impl InFlightIssuance {
    /// ⏳ Waits for the holder to release the claim, or for `deadline`.
    ///
    /// `true` means the holder finished — not that it succeeded; the caller
    /// looks in the store to tell those apart.
    async fn wait(self, deadline: tokio::time::Instant) -> bool {
        tokio::time::timeout_at(deadline, self.armed).await.is_ok()
    }
}

impl AutoHttps {
    /// Create a new AutoHttps manager.
    ///
    /// - Parameters:
    ///   - config: The configuration struct.
    ///   - store: The backing `CertStore` for persistence.
    pub fn new(config: AutoHttpsConfig, store: Arc<CertStore>) -> Self {
        tracing::info!("🔐 Initializing AutoHTTPS Manager");
        let issuer =
            Self::build_issuer_policy(&config, store.path(), store.remote_storage(), false)
                .expect("fallback fail-closed issuer construction never errors");
        Self::with_issuer(config, store, issuer)
    }

    /// 🏗️ Creates a new AutoHttps manager, failing closed if any configured
    /// `acme_ca_root` or per-site `ca_root` PEM bundle cannot be loaded.
    pub fn try_new(config: AutoHttpsConfig, store: Arc<CertStore>) -> Result<Self, AutoHttpsError> {
        tracing::info!("🔐 Initializing AutoHTTPS Manager");
        let issuer =
            Self::build_issuer_policy(&config, store.path(), store.remote_storage(), true)?;
        Ok(Self::with_issuer(config, store, issuer))
    }

    /// 🏛️ Builds the deduplicated `IssuerPolicy` covering the global default
    /// ACME client and all per-site overrides, sharing one account-lock table.
    fn build_issuer_policy(
        config: &AutoHttpsConfig,
        store_root: &std::path::Path,
        remote_storage: Option<&Arc<dyn crate::storage::StorageBackend>>,
        fail_on_bad_roots: bool,
    ) -> Result<Arc<dyn CertificateIssuer>, AutoHttpsError> {
        let account_locks: crate::acme::AccountLockTable =
            Arc::new(parking_lot::Mutex::new(HashMap::new()));
        let mut root_cache: HashMap<Vec<std::path::PathBuf>, Arc<rustls::RootCertStore>> =
            HashMap::new();

        let load_roots = |paths: &[std::path::PathBuf],
                          cache: &mut HashMap<
            Vec<std::path::PathBuf>,
            Arc<rustls::RootCertStore>,
        >|
         -> Result<Option<Arc<rustls::RootCertStore>>, AutoHttpsError> {
            if paths.is_empty() {
                return Ok(None);
            }
            if let Some(existing) = cache.get(paths) {
                return Ok(Some(Arc::clone(existing)));
            }
            match crate::acme::load_trust_roots(paths) {
                Ok(store) => {
                    let arc = Arc::new(store);
                    cache.insert(paths.to_vec(), Arc::clone(&arc));
                    Ok(Some(arc))
                }
                Err(error) if fail_on_bad_roots => Err(AutoHttpsError::Acme(error)),
                Err(error) => {
                    // 🔐 Fail closed with an empty trust store when invoked via
                    // the infallible constructor so TLS verification never widens.
                    tracing::error!(
                        %error,
                        "🔐 Failed to load ACME CA root bundle; failing closed with empty trust store"
                    );
                    let empty = Arc::new(rustls::RootCertStore::empty());
                    cache.insert(paths.to_vec(), Arc::clone(&empty));
                    Ok(Some(empty))
                }
            }
        };

        let make_client =
            |directory_url: &str,
             email: Option<&str>,
             eab: Option<&crate::acme::AcmeEabCredentials>,
             roots: Option<Arc<rustls::RootCertStore>>,
             preferred: Option<&crate::acme::ChainPreference>| {
                let mut client = AcmeClient::with_directory_url(directory_url)
                    .with_account_locks(Arc::clone(&account_locks));
                if let Some(backend) = remote_storage {
                    client = client.with_storage_backend(Arc::clone(backend));
                } else {
                    client = client.with_account_store(store_root.to_path_buf());
                }
                if let Some(email) = email {
                    client = client.with_email(email);
                }
                if let Some(eab) = eab {
                    client = client.with_eab(eab.clone());
                }
                if let Some(roots) = roots {
                    client = client.with_trust_roots(roots);
                }
                if let Some(pref) = preferred {
                    client = client.with_preferred_chains(pref.clone());
                }
                Arc::new(client) as Arc<dyn CertificateIssuer>
            };

        let default_url = config.directory_url();
        if let Some(email) = &config.email {
            tracing::info!("📧 ACME Account Email: {}", email);
        }
        tracing::info!(directory = %default_url, "🏛️ Default ACME directory");
        let default_roots = load_roots(&config.ca_roots, &mut root_cache)?;
        let default_client = make_client(
            default_url,
            config.email.as_deref(),
            config.eab.as_ref(),
            default_roots,
            config.preferred_chains.as_ref(),
        );

        let mut policy = crate::acme::IssuerPolicy::uniform(default_client);
        for (domain, site) in &config.site_issuers {
            let roots = load_roots(&site.ca_roots, &mut root_cache)?;
            let client = make_client(
                &site.directory_url,
                site.email.as_deref(),
                site.eab.as_ref(),
                roots,
                site.preferred_chains.as_ref(),
            );
            tracing::info!(
                domain = %domain,
                directory = %site.directory_url,
                "🏛️ Per-site ACME issuer override"
            );
            policy = policy.with_override(domain.clone(), client);
        }
        Ok(Arc::new(policy))
    }

    /// 🧪 Builds the manager around a given issuer.
    ///
    /// The one seam this subsystem has. Everything else here — the allowlist
    /// above it, the disabled switch, the per-domain claim, the concurrency
    /// bound — decides *whether* to call a certificate authority, and none of
    /// it can be checked against a real one. Tests pass an issuer that counts
    /// its calls; production goes through [`Self::new`].
    pub fn with_issuer(
        config: AutoHttpsConfig,
        store: Arc<CertStore>,
        issuer: Arc<dyn CertificateIssuer>,
    ) -> Self {
        Self {
            config,
            issuer,
            store,
            processing: Arc::new(Mutex::new(HashMap::new())),
            issuance_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_ISSUANCES)),
            renewal_notify: Arc::new(Notify::new()),
        }
    }

    /// 📁 Hydrates the persistent certificate cache before any handshake.
    pub(crate) async fn init_store(&self) -> Result<(), CertStoreError> {
        self.store.init().await
    }

    /// Retrieves a valid certificate for the given domain.
    ///
    /// **Logic Flow:**
    /// 1. Check Store (Cache/Disk). Return if valid.
    /// 2. If missing or nearing expiry, verify no other task is processing this domain.
    /// 3. Trigger ACME flow via `obtain_certificate`.
    /// 4. Save result to Store.
    ///
    /// - Parameters:
    ///   - domain: The fully qualified domain name.
    ///   - solver: The challenge type this domain uses and the handler that
    ///     answers it. Chosen per domain by the caller, because a wildcard
    ///     needs DNS-01 while its neighbours are happy with HTTP-01.
    pub async fn get_certificate(
        &self,
        domain: &str,
        solver: &ChallengeSolver,
    ) -> Result<Certificate, AutoHttpsError> {
        self.get_certificate_inner(domain, solver, IssuanceOrigin::ClientOrEager)
            .await
    }

    /// 🔔 Wakes the renewal daemon so freshly issued certificates receive a
    /// prompt best-effort ARI poll and wake-deadline recomputation.
    fn notify_renewal_daemon(&self) {
        if self.config.enabled {
            self.renewal_notify.notify_one();
        }
    }

    /// Internal certificate acquisition/renewal helper.
    ///
    /// Handshake and eager callers pass [`IssuanceOrigin::ClientOrEager`] so a
    /// transient CA outage or remote lock error during renewal keeps serving
    /// the existing unexpired certificate and a freshly stored certificate
    /// wakes the renewal daemon for an immediate ARI poll. The background
    /// renewal daemon passes [`IssuanceOrigin::RenewalDaemon`] so real renewal
    /// failures still drive exponential backoff without self-waking loops.
    async fn get_certificate_inner(
        &self,
        domain: &str,
        solver: &ChallengeSolver,
        origin: IssuanceOrigin,
    ) -> Result<Certificate, AutoHttpsError> {
        let (allow_unexpired_fallback, notify_renewal) = match origin {
            IssuanceOrigin::ClientOrEager => (true, true),
            IssuanceOrigin::RenewalDaemon => (false, false),
        };
        let now_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let mut fallback_cert: Option<Certificate> = None;

        // 1. Fast Path: Check Store
        let mut replaces_cert_pem: Option<String> = None;
        if let Some(cert) = self.store.get(domain).await {
            if !self.store.needs_renewal(domain, &cert) {
                tracing::debug!("✅ Cache Hit: Valid certificate found for {}", domain);
                return Ok(cert);
            }
            tracing::info!(
                "⏰ Expiry Warning: Certificate for {} needs renewal",
                domain
            );
            replaces_cert_pem = Some(cert.cert_pem.clone());
            if cert.expires_at > now_epoch {
                fallback_cert = Some(cert);
            }
        }

        // 2. 🚫 The disabled policy stops here.
        //
        // Reading a certificate that already exists is left alone above: it
        // makes no outbound call and spends none of the account's quota, so
        // turning automatic HTTPS off does not have to take a working site
        // down. What it must stop is *acquiring* one, which is everything
        // below this line.
        if !self.config.enabled {
            return Err(AutoHttpsError::Config(format!(
                "🚫 Automatic HTTPS is off, so no certificate will be requested for {domain}"
            )));
        }

        // 3. 🎟️ Claim the domain for as long as this call lives — or, if
        // another caller already holds it, wait for that issuance instead of
        // failing the handshake that is asking.
        //
        // 🔄 The wait is what a client sees as "the certificate takes a moment
        // to appear" rather than as a broken name: with DNS-01 the order spends
        // seconds in propagation polling, and every handshake arriving in that
        // window used to be answered with a TLS alert.
        let deadline = tokio::time::Instant::now() + IN_FLIGHT_WAIT;
        let _slot = loop {
            let in_flight = match IssuanceSlot::claim(&self.processing, domain) {
                Ok(slot) => break slot,
                Err(in_flight) => in_flight,
            };
            let waiting_for = in_flight.domain.clone();

            if !in_flight.wait(deadline).await {
                return Err(AutoHttpsError::Config(format!(
                    "⏳ {waiting_for} has had an issuance in flight for more than {}s; \
                     this handshake will not wait any longer",
                    IN_FLIGHT_WAIT.as_secs()
                )));
            }

            // 🎉 The other caller is done. If it succeeded, its certificate is
            // in the store — and that is this caller's answer, without a second
            // order. If it failed, the name is free again and the loop below
            // tries for itself.
            if let Some(cert) = self.store.get(domain).await {
                if !self.store.needs_renewal(domain, &cert) {
                    tracing::info!(
                        "🎉 Joined an in-flight issuance and reused its certificate for {domain}"
                    );
                    return Ok(cert);
                }
                replaces_cert_pem = Some(cert.cert_pem.clone());
                if cert.expires_at > now_epoch {
                    fallback_cert = Some(cert);
                }
            }

            if tokio::time::Instant::now() >= deadline {
                return Err(AutoHttpsError::Config(format!(
                    "⏳ Certificate for {waiting_for} is still not available after {}s; \
                     the issuance it was waiting on did not produce one",
                    IN_FLIGHT_WAIT.as_secs()
                )));
            }
        };

        // 4. 🚦 Take a process-wide slot, or decline now rather than queue.
        //
        // Waiting would be the friendlier answer for a legitimate caller and
        // the wrong one here: a queue is unbounded memory and unbounded
        // latency held open by whoever is asking. Declining costs one failed
        // handshake, and the renewal daemon and the next handshake both retry.
        let Ok(_permit) = self.issuance_slots.try_acquire() else {
            return Err(AutoHttpsError::Config(format!(
                "🚦 {MAX_CONCURRENT_ISSUANCES} certificate issuances are already in flight; \
                 {domain} was not started"
            )));
        };

        tracing::info!("🚀 Starting issuance workflow for {}", domain);

        // 5. Perform ACME Operation. The slot and the permit both release when
        // this function returns, including on the early `?` below and
        // including when the awaiting handshake is dropped.
        if let Some(backend) = self.store.remote_storage().cloned() {
            let lock_name = format!("cert/{domain}");
            let lock = match backend
                .lock(&lock_name, crate::storage::DEFAULT_LOCK_TTL)
                .await
            {
                Ok(lock) => lock,
                Err(error) => {
                    if allow_unexpired_fallback && let Some(fallback) = fallback_cert {
                        tracing::warn!(
                            domain = %domain,
                            %error,
                            "⚠️ Failed to acquire shared renewal lock; continuing to serve unexpired certificate"
                        );
                        return Ok(fallback);
                    }
                    return Err(AutoHttpsError::Config(format!(
                        "failed to acquire shared issuance lock for {domain}: {error}"
                    )));
                }
            };
            let result = async {
                if let Some(existing) = self.store.try_refresh_remote(domain).await? {
                    if !self.store.needs_renewal(domain, &existing) {
                        tracing::info!(
                            "🎉 Reused valid certificate written to shared storage for {domain}"
                        );
                        return Ok((existing, false));
                    }
                    replaces_cert_pem = Some(existing.cert_pem.clone());
                    if existing.expires_at > now_epoch {
                        fallback_cert = Some(existing);
                    }
                }
                let mut cert = match self
                    .issuer
                    .obtain_replacement_certificate(
                        &[domain.to_string()],
                        solver,
                        replaces_cert_pem.as_deref(),
                    )
                    .await
                {
                    Ok(cert) => cert,
                    Err(error) => {
                        if allow_unexpired_fallback && let Some(fallback) = fallback_cert {
                            tracing::warn!(
                                domain = %domain,
                                %error,
                                "⚠️ Renewal failed; continuing to serve unexpired certificate"
                            );
                            return Ok((fallback, false));
                        }
                        return Err(AutoHttpsError::Acme(error));
                    }
                };
                // 🧹 Clear stale ARI metadata whenever a replacement cert is stored.
                if let Some(data) = cert.issuer_data.as_mut() {
                    data.renewal_info = None;
                }
                self.store.store(&cert).await?;
                tracing::info!("🎉 Certificate issuance complete for {}", domain);
                Ok((cert, true))
            }
            .await;
            if let Err(err) = lock.unlock().await {
                tracing::warn!(lock = %lock_name, error = %err, "⚠️ Failed to release shared cert lock");
            }
            let (cert, stored_fresh) = result?;
            if stored_fresh && notify_renewal {
                self.notify_renewal_daemon();
            }
            return Ok(cert);
        }

        let mut cert = match self
            .issuer
            .obtain_replacement_certificate(
                &[domain.to_string()],
                solver,
                replaces_cert_pem.as_deref(),
            )
            .await
        {
            Ok(cert) => cert,
            Err(error) => {
                if allow_unexpired_fallback && let Some(fallback) = fallback_cert {
                    tracing::warn!(
                        domain = %domain,
                        %error,
                        "⚠️ Renewal failed; continuing to serve unexpired certificate"
                    );
                    return Ok(fallback);
                }
                return Err(AutoHttpsError::Acme(error));
            }
        };
        // 🧹 Clear stale ARI metadata whenever a replacement cert is stored.
        if let Some(data) = cert.issuer_data.as_mut() {
            data.renewal_info = None;
        }

        // 6. Persistence
        self.store.store(&cert).await?;

        if notify_renewal {
            self.notify_renewal_daemon();
        }

        tracing::info!("🎉 Certificate issuance complete for {}", domain);

        Ok(cert)
    }

    /// Starts the background renewal task.
    ///
    /// Scans the certificate store periodically, polls ACME Renewal Information
    /// (RFC 9773) respecting per-cert `Retry-After` bounds, and proactively
    /// renews certificates due under ARI or `renewal_window_ratio`.
    ///
    /// Returns immediately without spawning a task when `auto_https off`
    /// (`!self.config.enabled`), guaranteeing zero outbound ARI or ACME traffic.
    pub fn start_renewal_task(self: Arc<Self>, policy: Arc<ChallengePolicy>) {
        if !self.config.enabled {
            tracing::debug!("🚫 Automatic HTTPS is off; renewal and ARI polling daemon disabled");
            return;
        }

        let interval = self.config.renewal_interval;
        tracing::info!("🔄 Starting Renewal Daemon (Interval: {:?})", interval);

        tokio::spawn(async move {
            // 🕰️ Consecutive failures back off exponentially so a down CA or a
            // broken DNS record does not hammer the ACME endpoint every
            // interval. Each domain records the earliest instant it may be
            // retried; success removes the entry.
            let mut next_attempt: HashMap<String, (u32, Instant)> = HashMap::new();
            let mut ari_next_poll: HashMap<String, Instant> = HashMap::new();
            let mut ari_failures: HashMap<String, u32> = HashMap::new();
            loop {
                self.run_renewal_cycle(
                    &policy,
                    &mut next_attempt,
                    &mut ari_next_poll,
                    &mut ari_failures,
                )
                .await;

                let sleep_for = self
                    .next_renewal_sleep(interval, &next_attempt, &ari_next_poll)
                    .await;
                // 🔔 Wake immediately when eager or lazy issuance stores a new
                // certificate so initial ARI polling never waits for the 12h tick.
                tokio::select! {
                    () = tokio::time::sleep(sleep_for) => {}
                    () = self.renewal_notify.notified() => {
                        tracing::debug!("🔔 Renewal Daemon woken after certificate issuance");
                    }
                }
            }
        });
    }

    /// 🔄 Executes one ARI-polling and certificate-renewal pass.
    ///
    /// Extracted for deterministic unit testing without background sleeps.
    pub(crate) async fn run_renewal_cycle(
        &self,
        policy: &ChallengePolicy,
        next_attempt: &mut HashMap<String, (u32, Instant)>,
        ari_next_poll: &mut HashMap<String, Instant>,
        ari_failures: &mut HashMap<String, u32>,
    ) {
        if !self.config.enabled {
            return;
        }

        tracing::debug!("🔍 Renewal Daemon: Scanning certificates...");
        let now_instant = Instant::now();
        let now_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        // 1. Poll ARI (RFC 9773) for public ACME certificates whose Retry-After elapsed.
        for cert in self.store.list_certificates().await {
            let Some(issuer_data) = cert.issuer_data.as_ref() else {
                continue;
            };
            let Some(domain) = cert.domains.first() else {
                continue;
            };
            if let Some(until) = ari_next_poll.get(domain)
                && now_instant < *until
            {
                continue;
            }
            if !ari_next_poll.contains_key(domain)
                && let Some(retry_epoch) =
                    crate::acme::ari::retry_after_from_json(issuer_data.renewal_info.as_ref())
                && retry_epoch > now_epoch
            {
                let remaining = Duration::from_secs((retry_epoch - now_epoch) as u64);
                let clamped = remaining.min(crate::acme::MAX_RETRY_AFTER);
                ari_next_poll.insert(domain.clone(), now_instant + clamped);
                continue;
            }

            match self
                .issuer
                .fetch_renewal_info(&cert.domains, &cert.cert_pem)
                .await
            {
                Ok(Some(mut ari_json)) => {
                    ari_failures.remove(domain);
                    preserve_selected_time_if_window_unchanged(
                        issuer_data.renewal_info.as_ref(),
                        &mut ari_json,
                    );
                    if let Some(explanation) = ari_json
                        .get("explanationURL")
                        .and_then(serde_json::Value::as_str)
                        .and_then(crate::acme::sanitize_explanation_url)
                    {
                        tracing::info!(
                            domain = %domain,
                            explanation_url = %explanation,
                            "🔄 ACME ARI explanation URL"
                        );
                    }
                    let delay = crate::acme::ari::retry_after_from_json(Some(&ari_json))
                        .map(|retry_epoch| {
                            let secs = retry_epoch.saturating_sub(now_epoch).max(0) as u64;
                            crate::acme::clamp_retry_after(Duration::from_secs(secs))
                        })
                        .unwrap_or(crate::acme::DEFAULT_RETRY_AFTER);
                    match self
                        .store
                        .update_renewal_info(domain, &cert.cert_pem, Some(ari_json))
                        .await
                    {
                        Ok(true) => {
                            ari_next_poll.insert(domain.clone(), Instant::now() + delay);
                        }
                        Ok(false) => {
                            // ⏭️ The certificate was removed or replaced while
                            // this ARI request was in flight; drop any cached
                            // poll deadline so the replacement is polled next.
                            ari_next_poll.remove(domain);
                        }
                        Err(error) => {
                            tracing::warn!(
                                domain = %domain,
                                %error,
                                "⚠️ Failed to persist ARI renewal_info metadata"
                            );
                            ari_next_poll.insert(domain.clone(), Instant::now() + delay);
                        }
                    }
                }
                Ok(None) => {
                    // Directory does not advertise `renewalInfo`; re-check daily.
                    ari_failures.remove(domain);
                    ari_next_poll.insert(
                        domain.clone(),
                        Instant::now() + crate::acme::MAX_RETRY_AFTER,
                    );
                }
                Err(error) => {
                    let failures = ari_failures
                        .get(domain)
                        .map_or(0, |count| count.saturating_add(1));
                    ari_failures.insert(domain.clone(), failures);
                    let backoff = crate::acme::MIN_RETRY_AFTER
                        .saturating_mul(2u32.saturating_pow(failures.min(10)))
                        .min(crate::acme::MAX_RETRY_AFTER);
                    ari_next_poll.insert(domain.clone(), Instant::now() + backoff);
                    tracing::warn!(
                        domain = %domain,
                        %error,
                        backoff = ?backoff,
                        "⚠️ ARI poll failed; falling back to stored schedule or renewal_window_ratio"
                    );
                }
            }
        }

        // 2. Renew certificates due under ARI or `renewal_window_ratio`.
        let renewal_candidates = self.store.get_needing_renewal().await;

        if renewal_candidates.is_empty() {
            tracing::debug!("✅ Renewal Daemon: All certificates healthy");
            return;
        }

        tracing::info!(
            "⏰ Renewal Daemon: found {} cert(s) needing attention",
            renewal_candidates.len()
        );

        let interval = self.config.renewal_interval;
        for cert in renewal_candidates {
            if let Some(domain) = cert.domains.first() {
                if next_attempt
                    .get(domain)
                    .is_some_and(|(_, until)| Instant::now() < *until)
                {
                    tracing::debug!("⏳ {} is in backoff; skipping this scan", domain);
                    continue;
                }
                tracing::info!("🔄 Renewing {}...", domain);

                match self
                    .get_certificate_inner(
                        domain,
                        policy.solver_for(domain),
                        IssuanceOrigin::RenewalDaemon,
                    )
                    .await
                {
                    Ok(_) => {
                        tracing::info!("✅ Renewed successfully: {}", domain);
                        next_attempt.remove(domain);
                        ari_next_poll.remove(domain);
                        ari_failures.remove(domain);
                    }
                    Err(e) => {
                        tracing::error!("❌ Renew failed for {}: {}", domain, e);
                        let failures = next_attempt
                            .get(domain)
                            .map_or(0, |(failures, _)| *failures + 1);
                        let backoff = interval
                            .saturating_mul(2u32.saturating_pow(failures.min(10)))
                            .min(Duration::from_secs(24 * 60 * 60));
                        next_attempt.insert(domain.clone(), (failures, Instant::now() + backoff));
                        tracing::warn!("⏳ Backing off {} for {:?}", domain, backoff);
                    }
                }
            }
        }
    }

    /// ⏳ Computes the next sleep duration for the renewal daemon, waking early
    /// for due ARI polls or `_selectedTime` timestamps without busy-spinning.
    async fn next_renewal_sleep(
        &self,
        max_interval: Duration,
        next_attempt: &HashMap<String, (u32, Instant)>,
        ari_next_poll: &HashMap<String, Instant>,
    ) -> Duration {
        let now_instant = Instant::now();
        let now_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let mut sleep_for = max_interval;

        for until in ari_next_poll.values() {
            if *until > now_instant {
                sleep_for = sleep_for.min(*until - now_instant);
            }
        }
        for cert in self.store.list_certificates().await {
            let Some(domain) = cert.domains.first() else {
                continue;
            };
            if next_attempt
                .get(domain)
                .is_some_and(|(_, until)| *until > now_instant)
            {
                continue;
            }
            if let Some(schedule) = cert
                .issuer_data
                .as_ref()
                .and_then(|d| d.renewal_info.as_ref())
                .and_then(crate::acme::ari::StoredAriSchedule::from_json)
                && let Some(selected) = schedule.selected_time_epoch
                && selected > now_epoch
            {
                sleep_for = sleep_for.min(Duration::from_secs((selected - now_epoch) as u64));
            }
        }

        let floor = max_interval.min(Duration::from_secs(60));
        sleep_for.max(floor)
    }

    /// 🚀 Eagerly obtains certificates for every configured `tls auto`
    /// hostname at startup, so the first TLS handshake never blocks on ACME.
    /// Domains that already have a valid certificate are skipped.
    pub fn start_eager_issuance(
        self: Arc<Self>,
        domains: Vec<String>,
        policy: Arc<ChallengePolicy>,
    ) {
        if domains.is_empty() {
            return;
        }
        tracing::info!("🚀 Eager issuance for {} hostname(s)", domains.len());
        tokio::spawn(async move {
            for domain in domains {
                if self.has_certificate(&domain).await {
                    tracing::debug!("✅ {} already has a valid certificate", domain);
                    continue;
                }
                match self
                    .get_certificate(&domain, policy.solver_for(&domain))
                    .await
                {
                    Ok(_) => tracing::info!("🎉 Eager issuance complete for {}", domain),
                    Err(e) => {
                        // ⚠️ Failure is not fatal: the lazy handshake path will
                        // retry, and the renewal daemon keeps trying with
                        // backoff.
                        tracing::warn!("⚠️ Eager issuance failed for {}: {}", domain, e);
                    }
                }
            }
        });
    }

    /// Checks if a valid certificate currently exists for a domain.
    pub async fn has_certificate(&self, domain: &str) -> bool {
        self.store.has_valid(domain).await
    }

    /// 🛑 Drops every in-flight issuance marker. Called on configuration
    /// reload so a new config can immediately start its own issuance instead
    /// of waiting for the previous config's ACME transaction to finish. The
    /// abandoned task still completes and stores its certificate, which is
    /// harmless.
    pub async fn cancel_pending_issuance(&self) {
        // 🔔 Waking the waiters matters as much as dropping the markers: a
        // waiter that nobody wakes sits on a name no task is issuing for any
        // more, until its own ceiling expires.
        let waiters: Vec<Arc<Notify>> = self
            .processing
            .lock()
            .drain()
            .map(|(_, notify)| notify)
            .collect();
        for notify in waiters {
            notify.notify_waiters();
        }
    }

    /// Returns an already-issued certificate from the store's cache, if any.
    ///
    /// Unlike [`AutoHttps::get_certificate`] this never triggers an ACME
    /// issuance flow — it only surfaces certificates that already exist.
    /// Used by the HTTP/3 SNI certificate table, which cannot await an
    /// issuance inside a handshake callback.
    pub async fn cached_certificate(&self, domain: &str) -> Option<Certificate> {
        self.store.get(domain).await
    }
}

/// 🕰️ Preserves the existing `_selectedTime` when an ARI refresh returns the
/// exact same `suggestedWindow` and the previous selection still lies inside it.
fn preserve_selected_time_if_window_unchanged(
    existing: Option<&serde_json::Value>,
    updated: &mut serde_json::Value,
) {
    let Some(old) = existing.and_then(crate::acme::ari::StoredAriSchedule::from_json) else {
        return;
    };
    let Some(new) = crate::acme::ari::StoredAriSchedule::from_json(updated) else {
        return;
    };
    if old.unique_identifier == new.unique_identifier
        && old.suggested_window == new.suggested_window
        && let Some(selected) = old.selected_time_epoch
        && selected >= new.suggested_window.start_epoch
        && selected <= new.suggested_window.end_epoch
        && let Some(obj) = updated.as_object_mut()
    {
        obj.insert(
            "_selectedTime".to_string(),
            serde_json::Value::String(crate::acme::ari::format_rfc3339_utc(selected)),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hsts_header_generation() {
        let config = AutoHttpsConfig::default();
        let header = config.hsts_header().unwrap();
        assert!(header.contains("max-age=31536000"));
        assert!(header.contains("includeSubDomains"));
        assert!(!header.contains("preload"));
    }

    #[test]
    fn test_hsts_disabled() {
        let config = AutoHttpsConfig {
            hsts: false,
            ..Default::default()
        };
        assert!(config.hsts_header().is_none());
    }

    #[test]
    fn test_hsts_preload() {
        let config = AutoHttpsConfig {
            hsts_preload: true,
            ..Default::default()
        };
        let header = config.hsts_header().unwrap();
        assert!(header.contains("preload"));
    }

    // MARK: - Issuance gates

    use crate::acme::MemoryChallengeHandler;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::{Notify, mpsc};

    /// 🧪 An issuer that reports when it is entered and waits to be released.
    ///
    /// Blocking on a `Notify` rather than sleeping is what makes these tests
    /// answer the question asked. "Sleep 50ms and hope both calls overlap"
    /// passes on an idle laptop and fails on a loaded CI box, and when it
    /// fails it says nothing about the code — this repository has paid for
    /// that lesson already. Here the test knows a call is inside the issuer
    /// because the issuer said so.
    struct GatedIssuer {
        entered: mpsc::UnboundedSender<String>,
        release: Arc<Notify>,
        calls: AtomicUsize,
        /// 🧪 How many calls fail before the issuer starts succeeding.
        failures_before_success: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl CertificateIssuer for GatedIssuer {
        async fn obtain_certificate(
            &self,
            domains: &[String],
            _solver: &ChallengeSolver,
        ) -> Result<Certificate, AcmeError> {
            let domain = domains.first().cloned().unwrap_or_default();
            self.calls.fetch_add(1, Ordering::SeqCst);
            let _ = self.entered.send(domain.clone());
            self.release.notified().await;
            if self.failures_before_success.load(Ordering::SeqCst) > 0 {
                self.failures_before_success.fetch_sub(1, Ordering::SeqCst);
                return Err(AcmeError::OrderFailed(
                    "🧪 the gate refused the order".to_string(),
                ));
            }
            Ok(Certificate {
                cert_pem: "CERT".to_string(),
                key_pem: "KEY".to_string(),
                domains: domains.to_vec(),
                expires_at: 4_102_444_800,
                issuer_data: None,
            })
        }
    }

    struct Harness {
        auto: Arc<AutoHttps>,
        issuer: Arc<GatedIssuer>,
        entered: mpsc::UnboundedReceiver<String>,
        release: Arc<Notify>,
        _directory: tempfile::TempDir,
    }

    fn harness(enabled: bool) -> Harness {
        let directory = tempfile::tempdir().unwrap();
        let (entered_tx, entered) = mpsc::unbounded_channel();
        let release = Arc::new(Notify::new());
        let issuer = Arc::new(GatedIssuer {
            entered: entered_tx,
            release: Arc::clone(&release),
            calls: AtomicUsize::new(0),
            failures_before_success: AtomicUsize::new(0),
        });
        let store = Arc::new(CertStore::new(directory.path()));
        let auto = Arc::new(AutoHttps::with_issuer(
            AutoHttpsConfig {
                enabled,
                ..Default::default()
            },
            store,
            Arc::clone(&issuer) as Arc<dyn CertificateIssuer>,
        ));
        Harness {
            auto,
            issuer,
            entered,
            release,
            _directory: directory,
        }
    }

    fn solver() -> ChallengeSolver {
        ChallengeSolver::http01(Arc::new(MemoryChallengeHandler::new()))
    }

    /// ⏳ Waits for the issuer to report entry, and fails rather than hangs.
    ///
    /// The signal is what makes these tests deterministic, but a bare
    /// `recv().await` turns "the gate under test is broken" into a run that
    /// never finishes — which is the least useful way for a test to say no. A
    /// generous ceiling keeps the deterministic behaviour on a loaded machine
    /// while still reporting a real failure as one.
    async fn expect_entered(entered: &mut mpsc::UnboundedReceiver<String>, what: &str) -> String {
        tokio::time::timeout(Duration::from_secs(10), entered.recv())
            .await
            .unwrap_or_else(|_| panic!("the issuer was never entered: {what}"))
            .expect("the issuer channel closed")
    }

    /// 🚫 Asserts a call is turned away *before* it reaches the issuer.
    ///
    /// The same reasoning as [`expect_entered`], pointed the other way. These
    /// tests assert that a gate refuses a caller, and the mock issuer blocks
    /// until released — so a removed gate does not make the assertion fail, it
    /// makes the call never return. Bounding it turns "the gate is gone" back
    /// into a failing test instead of a run that sits there.
    async fn expect_refused(
        call: impl std::future::Future<Output = Result<Certificate, AutoHttpsError>>,
        what: &str,
    ) {
        match tokio::time::timeout(Duration::from_secs(10), call).await {
            Ok(Err(_)) => {}
            Ok(Ok(_)) => panic!("the call was allowed through: {what}"),
            Err(_) => panic!("the call reached the issuer instead of being refused: {what}"),
        }
    }

    /// 🎟️ Claiming a name answers "was it free" and "it is mine now" in one
    /// locked step.
    ///
    /// Worth its own test because the interesting property is not visible from
    /// the outside. The version this replaced read the set under one lock and
    /// inserted under another, and between those two locks a second caller
    /// could read the same empty set — a race no single-threaded test can
    /// reproduce and no assertion on `get_certificate` can distinguish. What
    /// can be pinned is the contract the fix rests on: one call, one answer,
    /// released on drop.
    #[test]
    fn a_claim_is_exclusive_until_it_is_dropped() {
        let processing = Arc::new(Mutex::new(HashMap::new()));

        let first = IssuanceSlot::claim(&processing, "example.com").expect("a free name claims");
        assert!(
            IssuanceSlot::claim(&processing, "example.com").is_err(),
            "the same name was claimed twice at once, so two orders would run"
        );
        // 🧭 A different name is unaffected; the claim is per-name, and the
        // process-wide bound is a separate mechanism.
        let other = IssuanceSlot::claim(&processing, "other.example").expect("a second name");

        drop(first);
        // 🎉 A released name is claimable again, which is what lets the caller
        // woken by that release start an order of its own when the first one
        // produced nothing.
        let again =
            IssuanceSlot::claim(&processing, "example.com").expect("a released name claims again");

        drop(other);
        drop(again);
        assert!(
            processing.lock().is_empty(),
            "a claim outlived its guard: {:?}",
            processing.lock()
        );
    }

    /// 🚫 `auto_https off` must mean nobody is contacted.
    ///
    /// The switch existed and was written into the configuration, and nothing
    /// at runtime ever read it — so an operator who turned automatic HTTPS off
    /// still had a server that would go and talk to a certificate authority.
    /// A setting that is accepted and ignored is worse than one that is
    /// refused, because the operator believes the thing they asked for.
    #[tokio::test]
    async fn a_disabled_policy_contacts_nobody() {
        let harness = harness(false);

        expect_refused(
            harness.auto.get_certificate("example.com", &solver()),
            "issuance ran with automatic HTTPS off",
        )
        .await;
        assert_eq!(harness.issuer.calls.load(Ordering::SeqCst), 0);
    }

    /// 🔁 Two callers for the same name produce one order, not two — and both
    /// get a certificate.
    ///
    /// The in-flight check and the insertion used to happen under two separate
    /// locks, so two handshakes arriving together for a name with no
    /// certificate both saw an empty set and both opened an order. The CA
    /// counts both against the account, and doing it often enough is how an
    /// account gets rate-limited out of issuing anything at all.
    ///
    /// The second caller then had a second problem: it was *refused*, which the
    /// client saw as a failed handshake for a name whose certificate was being
    /// obtained at that moment. It waits now, and returns the certificate the
    /// first caller stored.
    #[tokio::test]
    async fn the_same_name_is_only_ever_issued_once_at_a_time() {
        let mut harness = harness(true);

        let first = tokio::spawn({
            let auto = Arc::clone(&harness.auto);
            async move { auto.get_certificate("example.com", &solver()).await }
        });
        // ⏳ Deterministic: the issuer itself says when it has been entered.
        assert_eq!(
            expect_entered(&mut harness.entered, "the first caller").await,
            "example.com"
        );

        let second = tokio::spawn({
            let auto = Arc::clone(&harness.auto);
            async move { auto.get_certificate("example.com", &solver()).await }
        });

        // ⏳ The second caller is inside the wait, not inside the issuer: if it
        // had opened its own order, the issuer would have reported a second
        // entry before the first was released.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            harness.entered.try_recv().is_err(),
            "a second order was opened for a name already being issued"
        );

        harness.release.notify_waiters();
        let issued = first
            .await
            .expect("the first caller finished")
            .expect("the first caller gets a certificate");
        let joined = second
            .await
            .expect("the waiting caller finished")
            .expect("the waiting caller gets a certificate");

        assert_eq!(
            joined.domains, issued.domains,
            "the waiter must be given the certificate that was stored, not one of its own"
        );
        assert_eq!(
            harness.issuer.calls.load(Ordering::SeqCst),
            1,
            "the second caller opened its own order"
        );
    }

    /// 🧹 A failed issuance does not leave the name dead for the next caller.
    ///
    /// The waiter wakes when the claim is released whatever the outcome was. If
    /// the first order failed there is nothing in the store, so the waiter
    /// claims the name and tries for itself — otherwise the site would stay
    /// without a certificate until some later handshake happened to ask again.
    #[tokio::test]
    async fn a_waiter_tries_for_itself_when_the_first_issuance_fails() {
        let mut harness = harness(true);
        harness
            .issuer
            .failures_before_success
            .store(1, Ordering::SeqCst);

        let first = tokio::spawn({
            let auto = Arc::clone(&harness.auto);
            async move { auto.get_certificate("example.com", &solver()).await }
        });
        assert_eq!(
            expect_entered(&mut harness.entered, "the first caller").await,
            "example.com"
        );

        let second = tokio::spawn({
            let auto = Arc::clone(&harness.auto);
            async move { auto.get_certificate("example.com", &solver()).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            harness.entered.try_recv().is_err(),
            "the waiting caller opened an order of its own while one was in flight"
        );

        // 🧪 The first order fails, which is the case this test is about.
        harness.release.notify_waiters();
        assert!(
            first.await.expect("the first caller finished").is_err(),
            "the gated issuer was told to fail the first call"
        );

        // ⏳ The waiter is now issuing for itself; it needs its release too.
        assert_eq!(
            expect_entered(&mut harness.entered, "the retry").await,
            "example.com"
        );
        harness.release.notify_waiters();
        let retried = second
            .await
            .expect("the second caller finished")
            .expect("the retry must be allowed to obtain the certificate");
        assert_eq!(retried.domains, vec!["example.com".to_string()]);
        assert_eq!(
            harness.issuer.calls.load(Ordering::SeqCst),
            2,
            "the waiter neither gave up nor opened more than one order"
        );
    }

    /// 🧹 An abandoned handshake releases its claim.
    ///
    /// The claim is taken inside a TLS handshake, and a client that hangs up
    /// mid-issuance drops that future — so any "remove the marker afterwards"
    /// written as a statement after the await simply never runs. The name
    /// stays marked in flight for the life of the process and every later
    /// attempt to issue for it is refused, which turns a client disconnect
    /// into a permanently broken site.
    #[tokio::test]
    async fn a_dropped_issuance_does_not_wedge_the_name_forever() {
        let mut harness = harness(true);

        let abandoned = tokio::spawn({
            let auto = Arc::clone(&harness.auto);
            async move { auto.get_certificate("example.com", &solver()).await }
        });
        assert_eq!(
            expect_entered(&mut harness.entered, "the abandoned caller").await,
            "example.com"
        );
        abandoned.abort();
        // 🧭 Awaiting the aborted handle is what guarantees the future has been
        // dropped, and therefore that the guard has run.
        assert!(abandoned.await.unwrap_err().is_cancelled());

        let retry = tokio::spawn({
            let auto = Arc::clone(&harness.auto);
            async move { auto.get_certificate("example.com", &solver()).await }
        });
        assert_eq!(
            expect_entered(
                &mut harness.entered,
                "the name stayed marked as in flight after its handshake went away"
            )
            .await,
            "example.com"
        );
        harness.release.notify_waiters();
        assert!(retry.await.unwrap().is_ok());
        assert_eq!(harness.issuer.calls.load(Ordering::SeqCst), 2);
    }

    /// 🚦 Distinct names are bounded too, not just repeats of one.
    ///
    /// The per-name claim says nothing about how many *different* names may be
    /// in flight, and a process that opens one ACME order per simultaneous
    /// handshake has no ceiling at all. The cap declines rather than queues:
    /// a queue is memory and latency held open by whoever is asking, while a
    /// refusal costs one handshake that the next attempt retries.
    #[tokio::test]
    async fn concurrent_issuance_for_different_names_is_capped() {
        let mut harness = harness(true);

        let attempts: Vec<_> = (0..MAX_CONCURRENT_ISSUANCES * 2)
            .map(|index| {
                let auto = Arc::clone(&harness.auto);
                tokio::spawn(async move {
                    auto.get_certificate(&format!("site{index}.example"), &solver())
                        .await
                })
            })
            .collect();

        // ⏳ Wait until exactly the cap is inside the issuer. This cannot
        // over-count: nothing is released until the line after it.
        for _ in 0..MAX_CONCURRENT_ISSUANCES {
            expect_entered(&mut harness.entered, "one of the capped attempts").await;
        }
        harness.release.notify_waiters();

        let mut issued = 0;
        let mut refused = 0;
        for attempt in attempts {
            match attempt.await.unwrap() {
                Ok(_) => issued += 1,
                Err(_) => refused += 1,
            }
        }
        assert_eq!(issued, MAX_CONCURRENT_ISSUANCES, "the cap did not hold");
        assert_eq!(refused, MAX_CONCURRENT_ISSUANCES);
        assert_eq!(
            harness.issuer.calls.load(Ordering::SeqCst),
            MAX_CONCURRENT_ISSUANCES,
            "more orders reached the issuer than the cap allows"
        );
    }

    // MARK: - ARI renewal cycle tests

    struct AriMockIssuer {
        ari_calls: AtomicUsize,
        ari_response: Mutex<Option<Result<Option<serde_json::Value>, AcmeError>>>,
        replaced_pems: Mutex<Vec<Option<String>>>,
        fresh_cert_pem: String,
        fresh_key_pem: String,
        fresh_expires_at: i64,
    }

    #[async_trait::async_trait]
    impl CertificateIssuer for AriMockIssuer {
        async fn obtain_certificate(
            &self,
            domains: &[String],
            _solver: &ChallengeSolver,
        ) -> Result<Certificate, AcmeError> {
            self.replaced_pems.lock().push(None);
            Ok(Certificate {
                cert_pem: self.fresh_cert_pem.clone(),
                key_pem: self.fresh_key_pem.clone(),
                domains: domains.to_vec(),
                expires_at: self.fresh_expires_at,
                issuer_data: Some(crate::acme::AcmeIssuerData {
                    url: "https://acme.example.test/cert/2".to_string(),
                    ca: Some("https://acme.example.test/directory".to_string()),
                    account: Some("https://acme.example.test/acct/1".to_string()),
                    // Intentionally populate stale ARI metadata to verify
                    // AutoHttps clears it before persisting the replacement.
                    renewal_info: Some(serde_json::json!({ "stale": true })),
                }),
            })
        }

        async fn obtain_replacement_certificate(
            &self,
            domains: &[String],
            _solver: &ChallengeSolver,
            replaces_cert_pem: Option<&str>,
        ) -> Result<Certificate, AcmeError> {
            self.replaced_pems
                .lock()
                .push(replaces_cert_pem.map(str::to_owned));
            Ok(Certificate {
                cert_pem: self.fresh_cert_pem.clone(),
                key_pem: self.fresh_key_pem.clone(),
                domains: domains.to_vec(),
                expires_at: self.fresh_expires_at,
                issuer_data: Some(crate::acme::AcmeIssuerData {
                    url: "https://acme.example.test/cert/2".to_string(),
                    ca: Some("https://acme.example.test/directory".to_string()),
                    account: Some("https://acme.example.test/acct/1".to_string()),
                    renewal_info: Some(serde_json::json!({ "stale": true })),
                }),
            })
        }

        async fn fetch_renewal_info(
            &self,
            _domains: &[String],
            _cert_pem: &str,
        ) -> Result<Option<serde_json::Value>, AcmeError> {
            self.ari_calls.fetch_add(1, Ordering::SeqCst);
            let mut slot = self.ari_response.lock();
            match slot.take() {
                Some(result) => result,
                None => Ok(None),
            }
        }
    }

    fn make_fresh_self_signed(domain: &str) -> Certificate {
        let now = std::time::SystemTime::now();
        let now_epoch = now.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let mut params = rcgen::CertificateParams::new(vec![domain.to_string()]).unwrap();
        params.not_before = now.into();
        params.not_after = (now + Duration::from_secs(90 * 86_400)).into();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        Certificate {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            domains: vec![domain.to_string()],
            expires_at: now_epoch + 90 * 86_400,
            issuer_data: Some(crate::acme::AcmeIssuerData {
                url: "https://acme.example.test/cert/1".to_string(),
                ca: Some("https://acme.example.test/directory".to_string()),
                account: Some("https://acme.example.test/acct/1".to_string()),
                renewal_info: None,
            }),
        }
    }

    #[tokio::test]
    async fn ari_renewal_cycle_zero_outbound_when_auto_https_off() {
        let dir = tempfile::tempdir().unwrap();
        let existing = make_fresh_self_signed("off.example");
        let replacement = make_fresh_self_signed("off.example");
        let issuer = Arc::new(AriMockIssuer {
            ari_calls: AtomicUsize::new(0),
            ari_response: Mutex::new(Some(Ok(None))),
            replaced_pems: Mutex::new(Vec::new()),
            fresh_cert_pem: replacement.cert_pem,
            fresh_key_pem: replacement.key_pem,
            fresh_expires_at: replacement.expires_at,
        });
        let config = AutoHttpsConfig {
            enabled: false,
            acme_ca: Some("https://acme.example.test/directory".to_string()),
            ..Default::default()
        };
        let store = Arc::new(CertStore::from_auto_https(&config, dir.path()));
        store.init().await.unwrap();
        store.store(&existing).await.unwrap();

        let auto = Arc::new(AutoHttps::with_issuer(
            config,
            Arc::clone(&store),
            Arc::clone(&issuer) as Arc<dyn CertificateIssuer>,
        ));
        let policy = Arc::new(ChallengePolicy::uniform(solver()));

        // Neither start_renewal_task nor run_renewal_cycle may contact ARI.
        Arc::clone(&auto).start_renewal_task(Arc::clone(&policy));
        let mut next_attempt = HashMap::new();
        let mut ari_next_poll = HashMap::new();
        let mut ari_failures = HashMap::new();
        auto.run_renewal_cycle(
            &policy,
            &mut next_attempt,
            &mut ari_next_poll,
            &mut ari_failures,
        )
        .await;

        assert_eq!(issuer.ari_calls.load(Ordering::SeqCst), 0);
        assert!(issuer.replaced_pems.lock().is_empty());
    }

    #[tokio::test]
    async fn ari_renewal_cycle_triggers_early_revocation_replaces_and_resets_metadata() {
        use std::sync::Mutex as StdMutex;
        struct Sink(Arc<StdMutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let existing = make_fresh_self_signed("revoke.example");
        let replacement = make_fresh_self_signed("revoke.example");
        let now_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let urgent_ari = serde_json::json!({
            "suggestedWindow": {
                "start": crate::acme::ari::format_rfc3339_utc(now_epoch - 3600),
                "end": crate::acme::ari::format_rfc3339_utc(now_epoch + 3600),
            },
            "explanationURL": "https://ca.example.test/incidents/42\r\ninjected-log",
            "_uniqueIdentifier": "aki.serial",
            "_selectedTime": crate::acme::ari::format_rfc3339_utc(now_epoch),
            "_retryAfter": crate::acme::ari::format_rfc3339_utc(now_epoch + 6 * 3600),
        });

        let issuer = Arc::new(AriMockIssuer {
            ari_calls: AtomicUsize::new(0),
            ari_response: Mutex::new(Some(Ok(Some(urgent_ari)))),
            replaced_pems: Mutex::new(Vec::new()),
            fresh_cert_pem: replacement.cert_pem.clone(),
            fresh_key_pem: replacement.key_pem,
            fresh_expires_at: replacement.expires_at,
        });
        let config = AutoHttpsConfig {
            enabled: true,
            acme_ca: Some("https://acme.example.test/directory".to_string()),
            ..Default::default()
        };
        let store = Arc::new(CertStore::from_auto_https(&config, dir.path()));
        store.init().await.unwrap();
        store.store(&existing).await.unwrap();

        let auto = AutoHttps::with_issuer(
            config,
            Arc::clone(&store),
            Arc::clone(&issuer) as Arc<dyn CertificateIssuer>,
        );
        let policy = ChallengePolicy::uniform(solver());
        let mut next_attempt = HashMap::new();
        let mut ari_next_poll = HashMap::new();
        let mut ari_failures = HashMap::new();

        let captured = Arc::new(StdMutex::new(Vec::new()));
        let sink = Arc::clone(&captured);
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || Sink(Arc::clone(&sink)))
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        auto.run_renewal_cycle(
            &policy,
            &mut next_attempt,
            &mut ari_next_poll,
            &mut ari_failures,
        )
        .await;

        assert_eq!(issuer.ari_calls.load(Ordering::SeqCst), 1);
        let replaced = issuer.replaced_pems.lock().clone();
        assert_eq!(replaced, vec![Some(existing.cert_pem)]);

        // Stored replacement certificate must have cleared `renewal_info`.
        let stored = store.get("revoke.example").await.expect("stored cert");
        assert_eq!(stored.cert_pem, replacement.cert_pem);
        assert!(
            stored
                .issuer_data
                .as_ref()
                .and_then(|d| d.renewal_info.as_ref())
                .is_none(),
            "renewal_info must reset to None after storing replacement cert"
        );

        let logs = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
        assert!(
            logs.contains("https://ca.example.test/incidents/42injected-log"),
            "sanitized explanationURL must be logged without CR/LF: {logs}"
        );
        assert!(!logs.contains("42\r\ninjected-log"), "{logs}");
    }

    #[tokio::test]
    async fn ari_renewal_cycle_honors_retry_after_and_preserves_state_on_error() {
        let dir = tempfile::tempdir().unwrap();
        let existing = make_fresh_self_signed("poll.example");
        let replacement = make_fresh_self_signed("poll.example");
        let now_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let future_ari = serde_json::json!({
            "suggestedWindow": {
                "start": crate::acme::ari::format_rfc3339_utc(now_epoch + 30 * 86_400),
                "end": crate::acme::ari::format_rfc3339_utc(now_epoch + 32 * 86_400),
            },
            "_uniqueIdentifier": "aki.serial",
            "_selectedTime": crate::acme::ari::format_rfc3339_utc(now_epoch + 31 * 86_400),
            "_retryAfter": crate::acme::ari::format_rfc3339_utc(now_epoch + 6 * 3600),
        });

        let issuer = Arc::new(AriMockIssuer {
            ari_calls: AtomicUsize::new(0),
            ari_response: Mutex::new(Some(Ok(Some(future_ari.clone())))),
            replaced_pems: Mutex::new(Vec::new()),
            fresh_cert_pem: replacement.cert_pem,
            fresh_key_pem: replacement.key_pem,
            fresh_expires_at: replacement.expires_at,
        });
        let config = AutoHttpsConfig {
            enabled: true,
            acme_ca: Some("https://acme.example.test/directory".to_string()),
            ..Default::default()
        };
        let store = Arc::new(CertStore::from_auto_https(&config, dir.path()));
        store.init().await.unwrap();
        store.store(&existing).await.unwrap();

        let auto = AutoHttps::with_issuer(
            config,
            Arc::clone(&store),
            Arc::clone(&issuer) as Arc<dyn CertificateIssuer>,
        );
        let policy = ChallengePolicy::uniform(solver());
        let mut next_attempt = HashMap::new();
        let mut ari_next_poll = HashMap::new();
        let mut ari_failures = HashMap::new();

        // First cycle fetches ARI and persists it.
        auto.run_renewal_cycle(
            &policy,
            &mut next_attempt,
            &mut ari_next_poll,
            &mut ari_failures,
        )
        .await;
        assert_eq!(issuer.ari_calls.load(Ordering::SeqCst), 1);
        assert!(issuer.replaced_pems.lock().is_empty());

        // Second cycle skips polling because Retry-After is still in the future.
        auto.run_renewal_cycle(
            &policy,
            &mut next_attempt,
            &mut ari_next_poll,
            &mut ari_failures,
        )
        .await;
        assert_eq!(issuer.ari_calls.load(Ordering::SeqCst), 1);

        // Simulated restart with empty in-memory map still honors persisted `_retryAfter`.
        let mut fresh_poll_map = HashMap::new();
        auto.run_renewal_cycle(
            &policy,
            &mut next_attempt,
            &mut fresh_poll_map,
            &mut ari_failures,
        )
        .await;
        assert_eq!(issuer.ari_calls.load(Ordering::SeqCst), 1);

        // Even when an ARI poll fails, previously stored renewal_info is preserved.
        *issuer.ari_response.lock() = Some(Err(AcmeError::CertGeneration("boom".to_string())));
        store
            .update_renewal_info(
                "poll.example",
                &existing.cert_pem,
                Some(serde_json::json!({
                    "suggestedWindow": future_ari["suggestedWindow"],
                    "_selectedTime": future_ari["_selectedTime"],
                    "_retryAfter": crate::acme::ari::format_rfc3339_utc(now_epoch - 60),
                })),
            )
            .await
            .unwrap();
        let mut due_map = HashMap::new();
        auto.run_renewal_cycle(&policy, &mut next_attempt, &mut due_map, &mut ari_failures)
            .await;
        assert_eq!(issuer.ari_calls.load(Ordering::SeqCst), 2);
        let kept = store
            .get("poll.example")
            .await
            .unwrap()
            .issuer_data
            .unwrap()
            .renewal_info
            .expect("stored renewal_info must remain after transient ARI failure");
        assert_eq!(kept["suggestedWindow"], future_ari["suggestedWindow"]);
    }

    #[tokio::test]
    async fn ari_get_certificate_falls_back_to_unexpired_cert_on_issuer_error() {
        struct FailingIssuer {
            attempts: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl CertificateIssuer for FailingIssuer {
            async fn obtain_certificate(
                &self,
                _domains: &[String],
                _solver: &ChallengeSolver,
            ) -> Result<Certificate, AcmeError> {
                self.attempts.fetch_add(1, Ordering::SeqCst);
                Err(AcmeError::OrderFailed("transient CA outage".to_string()))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let now_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let mut existing = make_fresh_self_signed("fallback.example");
        if let Some(data) = existing.issuer_data.as_mut() {
            data.renewal_info = Some(serde_json::json!({
                "suggestedWindow": {
                    "start": crate::acme::ari::format_rfc3339_utc(now_epoch - 600),
                    "end": crate::acme::ari::format_rfc3339_utc(now_epoch + 600),
                },
                "_uniqueIdentifier": "aki.serial",
                "_selectedTime": crate::acme::ari::format_rfc3339_utc(now_epoch),
                "_retryAfter": crate::acme::ari::format_rfc3339_utc(now_epoch + 3600),
            }));
        }

        let issuer = Arc::new(FailingIssuer {
            attempts: AtomicUsize::new(0),
        });
        let config = AutoHttpsConfig {
            enabled: true,
            acme_ca: Some("https://acme.example.test/directory".to_string()),
            ..Default::default()
        };
        let store = Arc::new(CertStore::from_auto_https(&config, dir.path()));
        store.init().await.unwrap();
        store.store(&existing).await.unwrap();
        assert!(!store.has_valid("fallback.example").await);

        let auto = AutoHttps::with_issuer(
            config,
            Arc::clone(&store),
            Arc::clone(&issuer) as Arc<dyn CertificateIssuer>,
        );

        // Handshake path serves the unexpired certificate when renewal fails.
        let served = auto
            .get_certificate("fallback.example", &solver())
            .await
            .expect("unexpired cert must be served during CA outage");
        assert_eq!(served.cert_pem, existing.cert_pem);
        assert_eq!(issuer.attempts.load(Ordering::SeqCst), 1);

        // Renewal daemon still treats the failure as a failure and applies backoff.
        let policy = ChallengePolicy::uniform(solver());
        let mut next_attempt = HashMap::new();
        let mut ari_next_poll = HashMap::new();
        let mut ari_failures = HashMap::new();
        auto.run_renewal_cycle(
            &policy,
            &mut next_attempt,
            &mut ari_next_poll,
            &mut ari_failures,
        )
        .await;
        assert_eq!(issuer.attempts.load(Ordering::SeqCst), 2);
        assert!(
            next_attempt.contains_key("fallback.example"),
            "renewal cycle must record failure backoff instead of treating fallback as success"
        );
    }

    // MARK: - Post-issuance ARI wakeup tests

    /// 🔔 Eager issuance wakes the sleeping 12h renewal daemon so ARI
    /// metadata is persisted promptly and the next sleep deadline shrinks.
    #[tokio::test]
    async fn ari_post_issuance_wakes_renewal_daemon_and_recomputes_sleep() {
        let dir = tempfile::tempdir().unwrap();
        let issued = make_fresh_self_signed("fresh.example");
        let now_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let selected_epoch = now_epoch + 180;
        let ari_json = serde_json::json!({
            "suggestedWindow": {
                "start": crate::acme::ari::format_rfc3339_utc(now_epoch + 120),
                "end": crate::acme::ari::format_rfc3339_utc(now_epoch + 600),
            },
            "explanationURL": "https://ca.example.test/ari/fresh",
            "_uniqueIdentifier": "aki.fresh",
            "_selectedTime": crate::acme::ari::format_rfc3339_utc(selected_epoch),
            "_retryAfter": crate::acme::ari::format_rfc3339_utc(now_epoch + 6 * 3600),
        });

        let issuer = Arc::new(AriMockIssuer {
            ari_calls: AtomicUsize::new(0),
            ari_response: Mutex::new(Some(Ok(Some(ari_json.clone())))),
            replaced_pems: Mutex::new(Vec::new()),
            fresh_cert_pem: issued.cert_pem,
            fresh_key_pem: issued.key_pem,
            fresh_expires_at: issued.expires_at,
        });
        let config = AutoHttpsConfig {
            enabled: true,
            renewal_interval: Duration::from_secs(12 * 60 * 60),
            acme_ca: Some("https://acme.example.test/directory".to_string()),
            ..Default::default()
        };
        let store = Arc::new(CertStore::from_auto_https(&config, dir.path()));
        store.init().await.unwrap();

        let auto = Arc::new(AutoHttps::with_issuer(
            config,
            Arc::clone(&store),
            Arc::clone(&issuer) as Arc<dyn CertificateIssuer>,
        ));
        let policy = Arc::new(ChallengePolicy::uniform(solver()));

        // Start the daemon against an empty store so it parks on its 12h sleep.
        Arc::clone(&auto).start_renewal_task(Arc::clone(&policy));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(issuer.ari_calls.load(Ordering::SeqCst), 0);

        Arc::clone(&auto)
            .start_eager_issuance(vec!["fresh.example".to_string()], Arc::clone(&policy));

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let stored = store.get("fresh.example").await;
            if let Some(meta) = stored
                .and_then(|cert| cert.issuer_data)
                .and_then(|data| data.renewal_info)
            {
                assert_eq!(meta, ari_json);
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!("renewal_info was not populated promptly after eager issuance");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(issuer.ari_calls.load(Ordering::SeqCst), 1);

        // Next wake deadline must follow `_selectedTime` (~180s) / `_retryAfter`
        // (6h) rather than remaining at the 12h default interval.
        let sleep_for = auto
            .next_renewal_sleep(
                Duration::from_secs(12 * 60 * 60),
                &HashMap::new(),
                &HashMap::new(),
            )
            .await;
        assert!(
            sleep_for <= Duration::from_secs(180) && sleep_for >= Duration::from_secs(60),
            "expected sleep deadline near _selectedTime, got {sleep_for:?}"
        );
    }

    /// ⚠️ Transient ARI errors during post-issuance polling must leave the
    /// newly issued certificate intact and apply backoff so later issuances
    /// do not re-poll the failing domain immediately.
    #[tokio::test]
    async fn ari_post_issuance_transient_error_keeps_cert_and_backs_off() {
        let dir = tempfile::tempdir().unwrap();
        let issued = make_fresh_self_signed("transient.example");
        struct CountingErrorIssuer {
            ari_calls_by_domain: Mutex<HashMap<String, usize>>,
            fresh_cert_pem: String,
            fresh_key_pem: String,
            fresh_expires_at: i64,
        }
        #[async_trait::async_trait]
        impl CertificateIssuer for CountingErrorIssuer {
            async fn obtain_certificate(
                &self,
                domains: &[String],
                _solver: &ChallengeSolver,
            ) -> Result<Certificate, AcmeError> {
                Ok(Certificate {
                    cert_pem: self.fresh_cert_pem.clone(),
                    key_pem: self.fresh_key_pem.clone(),
                    domains: domains.to_vec(),
                    expires_at: self.fresh_expires_at,
                    issuer_data: Some(crate::acme::AcmeIssuerData {
                        url: "https://acme.example.test/cert/transient".to_string(),
                        ca: Some("https://acme.example.test/directory".to_string()),
                        account: Some("https://acme.example.test/acct/1".to_string()),
                        renewal_info: None,
                    }),
                })
            }

            async fn fetch_renewal_info(
                &self,
                domains: &[String],
                _cert_pem: &str,
            ) -> Result<Option<serde_json::Value>, AcmeError> {
                let domain = domains.first().cloned().unwrap_or_default();
                let mut counts = self.ari_calls_by_domain.lock();
                *counts.entry(domain).or_insert(0) += 1;
                Err(AcmeError::CertGeneration("ARI 503".to_string()))
            }
        }

        let issuer = Arc::new(CountingErrorIssuer {
            ari_calls_by_domain: Mutex::new(HashMap::new()),
            fresh_cert_pem: issued.cert_pem.clone(),
            fresh_key_pem: issued.key_pem,
            fresh_expires_at: issued.expires_at,
        });
        let config = AutoHttpsConfig {
            enabled: true,
            renewal_interval: Duration::from_secs(12 * 60 * 60),
            acme_ca: Some("https://acme.example.test/directory".to_string()),
            ..Default::default()
        };
        let store = Arc::new(CertStore::from_auto_https(&config, dir.path()));
        store.init().await.unwrap();

        let auto = Arc::new(AutoHttps::with_issuer(
            config,
            Arc::clone(&store),
            Arc::clone(&issuer) as Arc<dyn CertificateIssuer>,
        ));
        let policy = Arc::new(ChallengePolicy::uniform(solver()));
        Arc::clone(&auto).start_renewal_task(Arc::clone(&policy));
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Lazy issuance succeeds immediately even though ARI returns 503.
        let cert = auto
            .get_certificate("transient.example", &solver())
            .await
            .expect("transient ARI error must not fail issuance");
        assert_eq!(cert.cert_pem, issued.cert_pem);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if issuer
                .ari_calls_by_domain
                .lock()
                .get("transient.example")
                .copied()
                .unwrap_or(0)
                >= 1
            {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!("renewal daemon was not woken after lazy issuance");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // The issued certificate remains stored with no renewal_info.
        let stored = store
            .get("transient.example")
            .await
            .expect("certificate must remain in store after ARI failure");
        assert_eq!(stored.cert_pem, issued.cert_pem);
        assert!(
            stored
                .issuer_data
                .as_ref()
                .and_then(|d| d.renewal_info.as_ref())
                .is_none()
        );

        // Issuing a second domain wakes the daemon again without immediately
        // re-polling the domain that just entered ARI backoff.
        auto.get_certificate("second.example", &solver())
            .await
            .expect("second issuance succeeds");
        let second_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if issuer
                .ari_calls_by_domain
                .lock()
                .get("second.example")
                .copied()
                .unwrap_or(0)
                >= 1
            {
                break;
            }
            if tokio::time::Instant::now() >= second_deadline {
                panic!("renewal daemon was not woken after second issuance");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            issuer
                .ari_calls_by_domain
                .lock()
                .get("transient.example")
                .copied(),
            Some(1),
            "failing domain must stay in backoff when another domain wakes the daemon"
        );
    }

    /// 🛡️ When a replacement certificate is stored while an ARI poll is in
    /// flight, `update_renewal_info` returns `Ok(false)` and the renewal cycle
    /// drops the stale poll deadline so the newer certificate is polled cleanly.
    #[tokio::test]
    async fn ari_stale_poll_returning_false_clears_next_poll_deadline() {
        struct RacingIssuer {
            store: Arc<CertStore>,
            replacement: Certificate,
        }
        #[async_trait::async_trait]
        impl CertificateIssuer for RacingIssuer {
            async fn obtain_certificate(
                &self,
                _domains: &[String],
                _solver: &ChallengeSolver,
            ) -> Result<Certificate, AcmeError> {
                unreachable!("unexpected issuance")
            }

            async fn fetch_renewal_info(
                &self,
                _domains: &[String],
                _cert_pem: &str,
            ) -> Result<Option<serde_json::Value>, AcmeError> {
                // Swap in a newer certificate before returning ARI for the old one.
                self.store.store(&self.replacement).await.unwrap();
                let now_epoch = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64;
                Ok(Some(serde_json::json!({
                    "suggestedWindow": {
                        "start": crate::acme::ari::format_rfc3339_utc(now_epoch + 30 * 86_400),
                        "end": crate::acme::ari::format_rfc3339_utc(now_epoch + 31 * 86_400),
                    },
                    "_uniqueIdentifier": "aki.old",
                    "_selectedTime": crate::acme::ari::format_rfc3339_utc(now_epoch + 30 * 86_400),
                    "_retryAfter": crate::acme::ari::format_rfc3339_utc(now_epoch + 6 * 3600),
                })))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let old_cert = make_fresh_self_signed("race.example");
        let new_cert = make_fresh_self_signed("race.example");
        let config = AutoHttpsConfig {
            enabled: true,
            acme_ca: Some("https://acme.example.test/directory".to_string()),
            ..Default::default()
        };
        let store = Arc::new(CertStore::from_auto_https(&config, dir.path()));
        store.init().await.unwrap();
        store.store(&old_cert).await.unwrap();

        let issuer = Arc::new(RacingIssuer {
            store: Arc::clone(&store),
            replacement: new_cert.clone(),
        });
        let auto = AutoHttps::with_issuer(
            config,
            Arc::clone(&store),
            Arc::clone(&issuer) as Arc<dyn CertificateIssuer>,
        );
        let policy = ChallengePolicy::uniform(solver());
        let mut next_attempt = HashMap::new();
        let mut ari_next_poll = HashMap::new();
        let mut ari_failures = HashMap::new();

        auto.run_renewal_cycle(
            &policy,
            &mut next_attempt,
            &mut ari_next_poll,
            &mut ari_failures,
        )
        .await;

        let kept = store.get("race.example").await.unwrap();
        assert_eq!(kept.cert_pem, new_cert.cert_pem);
        assert!(
            kept.issuer_data
                .as_ref()
                .and_then(|d| d.renewal_info.as_ref())
                .is_none(),
            "stale ARI response must not overwrite the newer certificate metadata"
        );
        assert!(
            !ari_next_poll.contains_key("race.example"),
            "stale ARI response must clear cached poll deadline for the replacement cert"
        );
    }
}
