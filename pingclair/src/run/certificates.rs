// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔐 Certificate sources, prepared before any listener can accept a handshake.
//!
//! Everything a TLS handshake may need is decided here, once, at startup: the
//! persistent store (proved writable before anything is issued into it), the
//! TLS manager, the names a public CA may be asked about, internal
//! certificates, the manual pairs to load as one set, and which ACME challenge
//! proves which name. Configurations this build cannot honour as a certificate
//! source — an `acme_server` site, a DNS provider it does not ship — are
//! refused here rather than discovered at the first renewal.

use crate::certs::{
    public_issuance_domains, site_names, site_renewal_windows, validate_tls_certificate_sources,
};
use crate::paths::tls_store_dir_with;
use std::sync::Arc;

/// 🔐 What certificate preparation hands back to the rest of startup.
pub(super) struct PreparedCertificates {
    /// 🧰 The temporary runtime the manager was built on, reused for the
    /// synchronous HTTP/3 certificate-table seed.
    pub(super) runtime: tokio::runtime::Runtime,
    pub(super) manager: Arc<pingclair_tls::manager::TlsManager>,
    /// 🔐 `(name, cert path, key path)` for every manual pair, loaded later as
    /// one set by `refresh_manual_certs`.
    pub(super) manual: Vec<(String, String, String)>,
}

/// 🧹 Strips trailing `/` separators (preserving root `"/"`) on Unix so POSIX
/// `symlink_metadata` inspects a symlink itself rather than following it.
fn trim_trailing_slashes(path: &std::path::Path) -> std::path::PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let raw = path.as_os_str().as_bytes();
        let trimmed = raw
            .iter()
            .rposition(|byte| *byte != b'/')
            .map_or(if raw.is_empty() { raw } else { &raw[..1] }, |idx| {
                &raw[..=idx]
            });
        std::path::PathBuf::from(std::ffi::OsStr::from_bytes(trimmed))
    }
    #[cfg(not(unix))]
    {
        path.to_path_buf()
    }
}

/// 🧭 Canonicalizes the deepest existing ancestor of `path` and appends any
/// non-existent tail so overlap checks run before `create_dir_all`.
fn resolve_with_missing_tail(path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    use std::path::Component;
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut normalized = std::path::PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(
                    normalized.components().next_back(),
                    Some(Component::Normal(_))
                ) {
                    normalized.pop();
                }
            }
            other => normalized.push(other),
        }
    }
    let mut cursor = normalized.as_path();
    let mut tail = Vec::new();
    while !cursor.exists() {
        let Some(name) = cursor.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            break;
        };
        cursor = parent;
    }
    let mut resolved = std::fs::canonicalize(cursor)?;
    for segment in tail.into_iter().rev() {
        resolved.push(segment);
    }
    Ok(resolved)
}

/// 🔗 Converts the core configuration's `PreferredChains` into the TLS crate's
/// ACME chain-selection preference.
fn convert_preferred_chains(
    preference: &pingclair_core::config::PreferredChains,
) -> pingclair_tls::acme::ChainPreference {
    use pingclair_core::config::PreferredChains;
    use pingclair_tls::acme::ChainPreference;
    match preference {
        PreferredChains::Smallest => ChainPreference::Smallest,
        PreferredChains::AnyCommonName(names) => ChainPreference::AnyCommonName(names.clone()),
        PreferredChains::RootCommonName(names) => ChainPreference::RootCommonName(names.clone()),
    }
}

/// 🔑 Converts the core configuration's `AcmeEabConfig` into validated TLS EAB
/// credentials without echoing `mac_key` in errors.
fn convert_acme_eab(
    eab: &pingclair_core::config::AcmeEabConfig,
) -> anyhow::Result<pingclair_tls::acme::AcmeEabCredentials> {
    let decoded = eab
        .decode_mac_key()
        .map_err(|reason| anyhow::anyhow!("ACME EAB `mac_key` {reason}"))?;
    pingclair_tls::acme::AcmeEabCredentials::new(&eab.key_id, decoded)
        .map_err(|error| anyhow::anyhow!("invalid ACME EAB configuration: {error}"))
}

/// 🏛️ Collects per-site ACME issuer configurations resolved against the global
/// defaults.
///
/// Exact entries are emitted for every concrete publicly-issuable site, even
/// when it inherits the global defaults, so a sibling wildcard override
/// (`*.example.test`) cannot shadow that site at runtime.
fn site_acme_issuers(
    config: &pingclair_core::config::PingclairConfig,
) -> anyhow::Result<
    std::collections::HashMap<String, pingclair_tls::auto_https::SiteAcmeIssuerConfig>,
> {
    let ignore_loaded =
        config.global.auto_https == pingclair_core::config::AutoHttpsMode::IgnoreLoadedCerts;
    let default_directory = config
        .global
        .acme_ca
        .as_deref()
        .unwrap_or(pingclair_tls::acme::directory::LETS_ENCRYPT_PRODUCTION);
    let mut issuers = std::collections::HashMap::new();

    for server in &config.servers {
        let Some(tls) = &server.tls else {
            continue;
        };
        let uses_public_acme = if tls.internal {
            false
        } else if ignore_loaded {
            tls.auto || tls.cert.is_some()
        } else {
            tls.auto && tls.cert.is_none()
        };
        if !uses_public_acme {
            continue;
        }
        let has_override = tls.ca.is_some()
            || tls.eab.is_some()
            || !tls.ca_roots.is_empty()
            || tls.acme_email.is_some()
            || tls.preferred_chains.is_some();
        let directory_url = tls.ca.as_deref().unwrap_or(default_directory).to_string();
        let email = tls
            .acme_email
            .clone()
            .or_else(|| config.global.email.clone());
        // 🔐 Only inherit `global.acme_ca_root` and `global.acme_eab` when the
        // site stays on the global ACME directory; switching `tls.ca` to
        // another CA without `ca_root`/`eab` uses WebPKI roots and no EAB.
        let overrides_global_ca =
            tls.ca.is_some() && tls.ca.as_deref() != config.global.acme_ca.as_deref();
        let eab = if let Some(site_eab) = &tls.eab {
            Some(convert_acme_eab(site_eab)?)
        } else if overrides_global_ca {
            None
        } else {
            config
                .global
                .acme_eab
                .as_ref()
                .map(convert_acme_eab)
                .transpose()?
        };
        let ca_roots = if !tls.ca_roots.is_empty() {
            tls.ca_roots.iter().map(std::path::PathBuf::from).collect()
        } else if overrides_global_ca {
            Vec::new()
        } else {
            config
                .global
                .acme_ca_root
                .iter()
                .map(std::path::PathBuf::from)
                .collect()
        };
        let preferred_chains = tls
            .preferred_chains
            .as_ref()
            .or(config.global.preferred_chains.as_ref())
            .map(convert_preferred_chains);
        let site_config = pingclair_tls::auto_https::SiteAcmeIssuerConfig {
            directory_url,
            email,
            eab,
            ca_roots,
            preferred_chains,
        };
        for name in site_names(server) {
            if !pingclair_core::config::is_valid_public_issuance_name(name) {
                continue;
            }
            let normalized = name.trim_end_matches('.').to_ascii_lowercase();
            // 🛡️ Concrete sites always get an exact entry so wildcard overrides
            // cannot hijack them during issuer lookup or cert-store hydration.
            if has_override || !normalized.starts_with("*.") {
                issuers.insert(normalized, site_config.clone());
            }
        }
    }
    Ok(issuers)
}

/// 💾 Verifies `dir` is writable using an unpredictable, exclusively created
/// probe file (`O_CREAT | O_EXCL` plus `O_NOFOLLOW` on Unix) that is removed
/// on drop.
fn probe_dir_writable(dir: &std::path::Path) -> std::io::Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct ProbeGuard(std::path::PathBuf);
    impl Drop for ProbeGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    static PROBE_COUNTER: AtomicU64 = AtomicU64::new(0);
    const MAX_ATTEMPTS: usize = 8;

    let pid = std::process::id();
    for _ in 0..MAX_ATTEMPTS {
        let mut nonce = [0u8; 8];
        boring::rand::rand_bytes(&mut nonce)
            .map_err(|error| std::io::Error::other(format!("random probe name failed: {error}")))?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let probe_path = dir.join(format!(
            ".write-probe-{pid}-{nanos}-{seq}-{:016x}",
            u64::from_le_bytes(nonce)
        ));

        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }

        match options.open(&probe_path) {
            Ok(mut file) => {
                let _guard = ProbeGuard(probe_path);
                file.write_all(b"ok")?;
                return Ok(());
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate a unique write-probe file",
    ))
}

/// 🔐 Whether any configured site terminates TLS on any of its listeners.
///
/// This asks the runtime's own rule, `ServerConfig::requires_tls_on`, for
/// every derived address, because "the site has a `tls` block" is not the
/// question: a `tls` block on a site whose only listener is the plaintext port
/// terminates nothing, and a site with no `tls` block still terminates TLS on
/// the HTTPS port. Validation and the listener phase use the same call, so
/// this answer cannot disagree with whether a TLS context is installed.
fn terminates_tls(config: &pingclair_core::config::PingclairConfig) -> bool {
    let http_port = config.global.http_port;
    let https_port = config.global.https_port;
    config.servers.iter().any(|server| {
        server
            .listen_addresses(http_port, https_port)
            .iter()
            .any(|address| server.requires_tls_on(address, http_port, https_port))
    })
}

/// 🔐 Prepares every certificate source the configuration names, or refuses
/// the configuration with a message naming what cannot be served.
///
/// A process whose listeners all speak plaintext has no certificate source to
/// prepare. That case returns an inert manager before any store path is
/// created or probed, so a read-only root filesystem is not a startup failure
/// for a relay that never terminates TLS.
pub(super) fn prepare(
    config: &pingclair_core::config::PingclairConfig,
) -> anyhow::Result<PreparedCertificates> {
    // 🏛️ `pki` and `acme_server` parse, validate and serialise; this build
    // never acts as a certificate authority. A site carrying an ACME server
    // would answer other clients' RFC 8555 requests and issue nothing, which
    // is a worse answer than saying so — those clients would retry against a
    // server that looks alive.
    //
    // 📌 Checked before the no-TLS early return too: an `acme_server` handler
    // on a plaintext site is just as unservable, and skipping certificate
    // preparation must not turn that refusal into a 500 at request time.
    // 🚫 Refused here rather than in `validate_config` for the same reason as
    // `client_auth` and DNS-01: `adapt` translating a configuration is honest,
    // serving one it cannot honour is not.
    let acme_server_sites = acme_server_sites(config);
    if !acme_server_sites.is_empty() {
        anyhow::bail!(
            "site(s) {} configure `acme_server`, and Pingclair does not act as a certificate \
             authority issuing to other clients; refusing to start rather than answer ACME \
             requests that can never produce a certificate. The `pki` block itself is accepted \
             and unused",
            acme_server_sites.join(", ")
        );
    }

    // 📴 `ocsp_stapling off` is the one spelling this build accepts, and it
    // names the behaviour already in force rather than changing it: no OCSP
    // response is stapled onto a handshake here. That is worth one startup line
    // because it is otherwise only discoverable by inspecting a handshake with
    // an external tool, and because the operator asked for something — silence
    // would leave them thinking the setting had taken effect on a stapler that
    // exists.
    //
    // 📌 Announced before the no-TLS early return: the option describes the
    // whole process, and its line was promised even when no listener happens
    // to terminate TLS.
    if config.global.ocsp_stapling_off {
        tracing::info!(
            "📴 OCSP stapling: off — this build staples no OCSP response onto a handshake, \
             so the option describes what the server already does"
        );
    }

    // 🔐 Initialize every certificate source below one configurable persistent store.
    // 🗄️ Resolve either a local filesystem store or a shared remote backend
    // (S3 / Redis). Remote backends never create or probe the local store path
    // and never fall back to local disk.
    let local_store_override = match (
        config.global.storage_path.as_deref(),
        config.global.storage.as_ref(),
    ) {
        (Some(path), None) => Some(path),
        (None, Some(pingclair_core::config::TlsStorageConfig::FileSystem(fs))) => {
            Some(fs.root.as_str())
        }
        (None, Some(pingclair_core::config::TlsStorageConfig::S3(_)))
        | (None, Some(pingclair_core::config::TlsStorageConfig::Redis(_)))
        | (None, None) => None,
        (Some(_), Some(_)) => {
            anyhow::bail!("`storage_path` and `storage` cannot both be set");
        }
    };
    let tls_store_path_str = tls_store_dir_with(local_store_override)
        .to_string_lossy()
        .to_string();
    let tls_store_path = std::path::Path::new(&tls_store_path_str);

    // 🧯 No TLS listener means nothing will ever ask for a certificate: no
    // store to open, no ACME manager to build, no renewal daemon to start.
    // Skipping all three is what makes a pure L4 relay work on a read-only
    // root filesystem without naming a store it never uses.
    if !terminates_tls(config) {
        tracing::info!(
            "🔐 No listener terminates TLS; certificate store, ACME, and renewal are not \
             initialized"
        );
        let tls_runtime = tokio::runtime::Runtime::new()
            .expect("Failed to create runtime for TLS manager initialization");
        let tls_manager = std::sync::Arc::new(
            pingclair_tls::manager::TlsManager::new_without_certificates(tls_store_path),
        );
        return Ok(PreparedCertificates {
            runtime: tls_runtime,
            manager: tls_manager,
            manual: Vec::new(),
        });
    }

    // 🔐 Refuse any TLS-terminating site with no certificate source before
    // opening the TLS store or starting listeners that would drop handshakes.
    validate_tls_certificate_sources(config)?;

    let remote_storage: Option<std::sync::Arc<dyn pingclair_tls::storage::StorageBackend>> =
        match config.global.storage.as_ref() {
            Some(pingclair_core::config::TlsStorageConfig::S3(s3)) => {
                let opts = pingclair_tls::storage::S3BackendOptions {
                    bucket: s3.bucket.clone(),
                    region: s3.region.clone(),
                    endpoint: s3.endpoint.clone(),
                    prefix: s3.prefix.clone(),
                    access_key: s3
                        .access_key
                        .as_ref()
                        .map(|s| pingclair_tls::storage::MaskedSecret::new(s.expose())),
                    secret_key: s3
                        .secret_key
                        .as_ref()
                        .map(|s| pingclair_tls::storage::MaskedSecret::new(s.expose())),
                    session_token: s3
                        .session_token
                        .as_ref()
                        .map(|s| pingclair_tls::storage::MaskedSecret::new(s.expose())),
                    use_path_style: s3.use_path_style,
                    insecure: s3.insecure,
                    ca_root: s3.ca_root.clone(),
                    timeout_secs: s3.timeout_secs,
                };
                let backend =
                    pingclair_tls::storage::S3Storage::from_options(&opts).map_err(|error| {
                        anyhow::anyhow!("🗄️ Failed to configure S3 storage: {error}")
                    })?;
                tracing::info!(
                    bucket = %s3.bucket,
                    "🗄️ TLS store: shared S3 backend (local fallback disabled)"
                );
                Some(std::sync::Arc::new(backend))
            }
            Some(pingclair_core::config::TlsStorageConfig::Redis(redis)) => {
                let opts = pingclair_tls::storage::RedisBackendOptions {
                    address: redis.address.clone(),
                    host: redis.host.clone(),
                    port: redis.port,
                    username: redis.username.clone(),
                    password: redis
                        .password
                        .as_ref()
                        .map(|s| pingclair_tls::storage::MaskedSecret::new(s.expose())),
                    db: redis.db,
                    prefix: redis.prefix.clone(),
                    tls_enabled: redis.tls_enabled,
                    tls_ca_root: redis.tls_ca_root.clone(),
                    timeout_secs: redis.timeout_secs,
                };
                let backend =
                    pingclair_tls::storage::RedisStorage::from_options(&opts).map_err(|error| {
                        anyhow::anyhow!("🗄️ Failed to configure Redis storage: {error}")
                    })?;
                tracing::info!(
                    db = redis.db,
                    "🗄️ TLS store: shared Redis backend (local fallback disabled)"
                );
                Some(std::sync::Arc::new(backend))
            }
            Some(pingclair_core::config::TlsStorageConfig::FileSystem(_)) | None => None,
        };

    // 🗄️ Said out loud because it is the one setting whose effect is invisible
    // from the outside: two deployments that name the same store share a trust
    // root, and two that do not mint their own with no visible difference
    // until a client refuses one of them.
    if remote_storage.is_none() {
        tracing::info!("🗄️ TLS store: {tls_store_path_str}");
        pingclair_tls::secure_file::ensure_private_dir(tls_store_path).map_err(|error| {
            anyhow::anyhow!(
                "🔐 TLS store {tls_store_path_str} cannot be created or secured: {error} \
                 (set PINGCLAIR_TLS_STORE to a writable, persistent directory)"
            )
        })?;
        // 💾 Probe writeability before any ACME or internal-CA work: a store that
        // cannot persist certificates must fail startup with a clear message, not
        // a confusing mid-flight error later.
        probe_dir_writable(tls_store_path).map_err(|error| {
            anyhow::anyhow!(
                "🔐 TLS store {tls_store_path_str} is not writable: {error} \
                 (set PINGCLAIR_TLS_STORE to a writable, persistent directory)"
            )
        })?;
    }

    let mut auto_https_config = pingclair_tls::auto_https::AutoHttpsConfig::default();
    if let Some(raw_export_dir) = &config.global.cert_export_dir {
        let export_path = std::path::Path::new(raw_export_dir);
        let trimmed_export = trim_trailing_slashes(export_path);
        tracing::info!("📤 TLS certificate export directory: {raw_export_dir}");
        if let Ok(meta) = std::fs::symlink_metadata(&trimmed_export)
            && meta.file_type().is_symlink()
        {
            anyhow::bail!("📤 `cert_export_dir` {raw_export_dir} must not be a symlink");
        }
        if remote_storage.is_none() {
            // 🛡️ Check overlap using the deepest existing ancestor BEFORE calling
            // `create_dir_all`, so a symlinked ancestor cannot create a directory
            // inside the TLS store prior to rejecting startup.
            let canonical_store = std::fs::canonicalize(tls_store_path).map_err(|error| {
                anyhow::anyhow!("🔐 TLS store {tls_store_path_str} cannot be resolved: {error}")
            })?;
            let resolved_export = resolve_with_missing_tail(&trimmed_export).map_err(|error| {
                anyhow::anyhow!("📤 `cert_export_dir` {raw_export_dir} cannot be resolved: {error}")
            })?;
            let overlaps_store = resolved_export == canonical_store
                || canonical_store.starts_with(&resolved_export)
                || ["certificates", "pki", "acme"]
                    .into_iter()
                    .any(|subdir| resolved_export.starts_with(canonical_store.join(subdir)));
            if overlaps_store {
                anyhow::bail!(
                    "📤 `cert_export_dir` {raw_export_dir} must be separate from the TLS store \
                     {tls_store_path_str} and its internal `certificates`, `pki`, and `acme` directories"
                );
            }
        }
        if !export_path.exists() {
            std::fs::create_dir_all(export_path).map_err(|error| {
                anyhow::anyhow!("📤 `cert_export_dir` {raw_export_dir} cannot be created: {error}")
            })?;
        }
        // 💾 Probe writeability before issuance so a read-only mount fails loudly at startup.
        probe_dir_writable(export_path).map_err(|error| {
            anyhow::anyhow!("📤 `cert_export_dir` {raw_export_dir} is not writable: {error}")
        })?;
        auto_https_config.export_path = Some(trimmed_export);
    }
    if let Some(email) = &config.global.email {
        auto_https_config.email = Some(email.clone());
    }
    // 🏛️ Wire global ACME directory, custom trust roots, chain preference, and
    // per-site overrides. Trust-root PEM bundles are validated upfront so a
    // missing or malformed root fails startup before any listener binds.
    crate::certs::validate_acme_ca_roots(config)?;
    if let Some(ca) = &config.global.acme_ca {
        auto_https_config.acme_ca = Some(ca.clone());
        tracing::info!(directory = %ca, "🏛️ Custom ACME directory configured");
    }
    if let Some(eab) = &config.global.acme_eab {
        auto_https_config.eab = Some(convert_acme_eab(eab)?);
        tracing::info!("🔑 ACME External Account Binding configured");
    }
    if let Some(root) = &config.global.acme_ca_root {
        auto_https_config.ca_roots = vec![std::path::PathBuf::from(root)];
        tracing::info!(root = %root, "🔐 Custom ACME CA trust root configured");
    }
    if let Some(preference) = &config.global.preferred_chains {
        auto_https_config.preferred_chains = Some(convert_preferred_chains(preference));
        tracing::info!(preference = ?preference, "🔗 ACME preferred certificate chain configured");
    }
    auto_https_config.site_issuers = site_acme_issuers(config)?;
    if config.global.auto_https == pingclair_core::config::AutoHttpsMode::Off {
        auto_https_config.enabled = false;
    }
    // 🔄 How early to renew, as a fraction of each certificate's own lifetime.
    // The global value is the default; a site that named its own keeps it as a
    // policy for that site's names, which is why the two are separate fields
    // rather than one value that gets overwritten.
    if let Some(ratio) = config.global.renewal_window_ratio {
        auto_https_config.renewal_window_ratio = ratio;
    }
    auto_https_config.renewal_windows = site_renewal_windows(config);
    if !auto_https_config.renewal_windows.is_empty() {
        // 📌 Named at startup because a renewal window is invisible until it
        // fires, and "why did this certificate renew on Tuesday" is otherwise
        // answered by reading a configuration that has since changed.
        tracing::info!(
            "🔄 Per-site renewal windows: {}",
            auto_https_config
                .renewal_windows
                .iter()
                .map(|(name, ratio)| format!("{name}={ratio}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    // 🧰 Reuse one temporary runtime for manager initialization and eager local issuance.
    let tls_runtime = tokio::runtime::Runtime::new()
        .expect("Failed to create runtime for TLS manager initialization");
    let tls_manager = std::sync::Arc::new(match remote_storage {
        Some(backend) => tls_runtime
            .block_on(pingclair_tls::manager::TlsManager::new_with_storage(
                Some(auto_https_config),
                tls_store_path,
                backend,
            ))
            .map_err(|error| anyhow::anyhow!("failed to initialize TLS manager: {error}"))?,
        None => tls_runtime
            .block_on(pingclair_tls::manager::TlsManager::new(
                Some(auto_https_config),
                tls_store_path,
            ))
            .map_err(|error| anyhow::anyhow!("failed to initialize TLS manager: {error}"))?,
    });

    // 🌐 Publish the names a public CA may be asked about, before anything can
    // accept a handshake.
    //
    // The server name in a ClientHello is chosen by whoever dialled the
    // socket, and the resolver used to hand an unrecognised one straight to a
    // public CA. Setting this first means the window where that is possible is
    // not "until the configuration is read" but "never".
    let authorised_issuance = public_issuance_domains(config);
    tls_manager.set_public_issuance_domains(&authorised_issuance);
    tracing::info!(
        "🌐 Automatic public certificates authorised for {} hostname(s)",
        authorised_issuance.len()
    );

    // 🔐 Prepare configured certificate sources before any listener can accept a handshake.
    let mut manual_certs: Vec<(String, String, String)> = Vec::new();
    for server_config in &config.servers {
        let Some(tls) = &server_config.tls else {
            continue;
        };

        // 🏠 One leaf per name the site answers to, as Caddy manages one
        // certificate per hostname; issuing for the first address only left
        // the second without a certificate on every transport (#202).
        if tls.internal {
            for name in site_names(server_config) {
                match tls_runtime.block_on(tls_manager.enable_internal_domain(name)) {
                    Ok(_) => {
                        tracing::info!("🏛️ Prepared an internal TLS certificate for {}", name);
                    }
                    Err(error) => {
                        anyhow::bail!(
                            "failed to prepare the internal TLS certificate for {name}: {error}"
                        );
                    }
                }
            }
        }

        let (Some(cert_path), Some(key_path)) = (&tls.cert, &tls.key) else {
            continue;
        };

        let names = site_names(server_config);
        if names.is_empty() {
            tracing::warn!(
                "⚠️ TLS cert/key configured on an unnamed server, skipping manual certificate load"
            );
            continue;
        }
        for name in names {
            if name.is_empty() || name == "_" {
                tracing::warn!(
                    "⚠️ Skipping manual TLS certificate for wildcard/unnamed server '{}'",
                    name
                );
                continue;
            }

            // 🔐 Collected rather than loaded here. Reading them one at a time
            // meant a half-written pair could be installed on its own, and the
            // failure would surface at handshake time to a real client rather
            // than at load time to the operator. `refresh_manual_certs` reads
            // and validates the whole set, then publishes it or nothing. 🏠 The
            // one pair is filed under every name the site answers to.
            manual_certs.push((name.clone(), cert_path.clone(), key_path.clone()));
        }
    }

    // 🏛️ `pki` and `acme_server` were checked before certificate preparation,
    // because the refusal does not depend on a TLS listener existing.

    // 📡 DNS-01: build one provider per site that asked for it, and publish
    // which challenge proves which name. Everything expensive — the API client,
    // the token, the propagation policy — is resolved here so an issuance or a
    // renewal never has to read the configuration again.
    //
    // 🚫 A provider name we do not implement is refused by name rather than
    // ignored. Ignoring it would leave the site on HTTP-01, which cannot prove
    // control of a wildcard, and the operator would find out at renewal from
    // an error that never mentions the option they set.
    {
        let http_handler = tls_manager.challenge_handler();
        let tls_alpn_handler: Arc<dyn pingclair_tls::acme::ChallengeHandler> =
            tls_manager.tls_alpn_handler();
        let default_solver =
            pingclair_tls::acme::ChallengeSolver::http01(Arc::clone(&http_handler)).with_fallback(
                pingclair_tls::acme::ChallengeType::TlsAlpn01,
                Arc::clone(&tls_alpn_handler),
            );
        let mut policy = pingclair_tls::acme::ChallengePolicy::uniform(default_solver);
        for server_config in &config.servers {
            let Some(tls) = server_config.tls.as_ref() else {
                continue;
            };
            let names: Vec<&str> = if server_config.names.is_empty() {
                server_config.name.as_deref().into_iter().collect()
            } else {
                server_config.names.iter().map(String::as_str).collect()
            };

            if let Some(challenge) = tls.dns_challenge.as_ref() {
                let provider_config = challenge
                    .provider
                    .as_ref()
                    .expect("validate_config refuses a DNS challenge with no provider");

                let provider =
                    build_dns_provider(provider_config, challenge).map_err(|problem| {
                        anyhow::anyhow!(
                            "site {} asks for the DNS-01 challenge, and its provider cannot be used: \
                             {problem}",
                            names.first().copied().unwrap_or("_")
                        )
                    })?;

                let propagation = pingclair_tls::dns01::PropagationPolicy::from_options(
                    challenge.propagation_delay_secs,
                    challenge.propagation_timeout_secs,
                    &challenge.resolvers,
                    challenge.ttl_secs,
                );
                let handler: Arc<dyn pingclair_tls::acme::ChallengeHandler> = Arc::new(
                    pingclair_tls::dns01::Dns01Handler::new(provider, propagation)
                        .with_override_domain(challenge.challenge_override_domain.clone()),
                );
                for name in names {
                    policy = policy.with_override(
                        name,
                        pingclair_tls::acme::ChallengeSolver::dns01(Arc::clone(&handler)),
                    );
                    tracing::info!(
                        "📡 {} will be proved with DNS-01 through `{}`",
                        name,
                        provider_config.name
                    );
                }
                continue;
            }

            if tls.disable_http_challenge && tls.disable_tlsalpn_challenge {
                anyhow::bail!(
                    "site {} disables both HTTP-01 and TLS-ALPN-01 without configuring DNS-01",
                    names.first().copied().unwrap_or("_")
                );
            }

            if tls.disable_http_challenge {
                for name in names {
                    policy = policy.with_override(
                        name,
                        pingclair_tls::acme::ChallengeSolver::tls_alpn01(Arc::clone(
                            &tls_alpn_handler,
                        )),
                    );
                    tracing::info!("🔒 {} will be proved with TLS-ALPN-01 only", name);
                }
            } else if tls.disable_tlsalpn_challenge {
                for name in names {
                    policy = policy.with_override(
                        name,
                        pingclair_tls::acme::ChallengeSolver::http01(Arc::clone(&http_handler)),
                    );
                    tracing::info!("🌐 {} will be proved with HTTP-01 only", name);
                }
            }
        }
        tls_manager.set_challenge_policy(policy);
    }

    Ok(PreparedCertificates {
        runtime: tls_runtime,
        manager: tls_manager,
        manual: manual_certs,
    })
}

/// 🏛️ The sites that configure an ACME server, however deeply it is wrapped.
///
/// 📌 The scan used to look only at a route's top-level handler, so a
/// middleware-wrapped `acme_server` — a Caddyfile
/// `route { templates; acme_server }` — started cleanly and then
/// answered 500 per request. It has to see the same tree the request path will.
fn acme_server_sites(config: &pingclair_core::config::PingclairConfig) -> Vec<&str> {
    config
        .servers
        .iter()
        .filter(|server| {
            server
                .routes
                .iter()
                .any(|route| configures_acme_server(&route.handler))
                || server.error_routes.iter().any(|route| {
                    route
                        .handlers
                        .iter()
                        .any(|element| configures_acme_server(&element.handler))
                })
        })
        .map(|server| server.name.as_deref().unwrap_or("_"))
        .collect()
}

/// 🏛️ Whether a handler tree contains an ACME server, at any depth.
fn configures_acme_server(handler: &pingclair_core::config::HandlerConfig) -> bool {
    use pingclair_core::config::HandlerConfig;
    match handler {
        HandlerConfig::AcmeServer(_) => true,
        HandlerConfig::Pipeline { handlers } | HandlerConfig::FirstMatch { handlers } => handlers
            .iter()
            .any(|element| configures_acme_server(&element.handler)),
        HandlerConfig::HandlePath { handlers, .. } => handlers
            .iter()
            .any(|element| configures_acme_server(&element.handler)),
        HandlerConfig::HandleErrors { errors } => {
            errors.values().flatten().any(configures_acme_server)
        }
        _ => false,
    }
}

/// 📡 Builds the DNS provider a site named, or says why it cannot be used.
///
/// 🚫 Unimplemented provider names fail closed while naming every provider this
/// build ships.
///
/// 🏢 The optional zone and request deadline belong to the challenge, not to
/// one provider, so they are applied uniformly here. A provider that ignores
/// them would be a configuration knob that does nothing, which is the failure
/// this repository refuses everywhere else.
fn build_dns_provider(
    config: &pingclair_core::config::DnsProviderConfig,
    challenge: &pingclair_core::config::DnsChallengeConfig,
) -> anyhow::Result<Arc<dyn pingclair_tls::dns01::DnsProvider>> {
    let zone = challenge.zone.clone();
    let timeout = challenge
        .request_timeout_secs
        .map(std::time::Duration::from_secs);

    match config.name.as_str() {
        "cloudflare" => {
            let creds = pingclair_config::dns_providers::resolve_provider_credentials(
                config,
                &[&["api_token", "token"]],
            )
            .map_err(|error| anyhow::anyhow!("{error}"))?;
            let token = creds.into_iter().next().ok_or_else(|| {
                anyhow::anyhow!(
                    "the cloudflare provider needs an API token: `dns cloudflare <token>`"
                )
            })?;
            let provider = pingclair_tls::dns01::cloudflare::CloudflareProvider::new(token)?
                .with_zone(zone)
                .with_request_timeout(timeout);
            Ok(Arc::new(provider))
        }
        "alidns" => {
            let mut creds = pingclair_config::dns_providers::resolve_provider_credentials(
                config,
                &[&["access_key_id"], &["access_key_secret"]],
            )
            .map_err(|error| anyhow::anyhow!("{error}"))?
            .into_iter();
            let id = creds.next().ok_or_else(|| {
                anyhow::anyhow!("the alidns provider needs AccessKey credentials")
            })?;
            let secret = creds.next().ok_or_else(|| {
                anyhow::anyhow!("the alidns provider needs AccessKey credentials")
            })?;
            let options = pingclair_tls::dns01::alidns::AliDnsOptions::default()
                .with_zone(zone)
                .with_request_timeout(timeout);
            let provider =
                pingclair_tls::dns01::alidns::AliDnsProvider::with_options(id, secret, options)?;
            Ok(Arc::new(provider))
        }
        "dnspod" => {
            let mut creds = pingclair_config::dns_providers::resolve_provider_credentials(
                config,
                &[&["secret_id"], &["secret_key"]],
            )
            .map_err(|error| anyhow::anyhow!("{error}"))?
            .into_iter();
            let id = creds
                .next()
                .ok_or_else(|| anyhow::anyhow!("the dnspod provider needs SecretId credentials"))?;
            let secret = creds.next().ok_or_else(|| {
                anyhow::anyhow!("the dnspod provider needs SecretKey credentials")
            })?;
            let options = pingclair_tls::dns01::dnspod::DnspodOptions::default()
                .with_zone(zone)
                .with_request_timeout(timeout);
            let provider =
                pingclair_tls::dns01::dnspod::DnspodProvider::with_options(id, secret, options)?;
            Ok(Arc::new(provider))
        }
        "exec" => {
            let command =
                pingclair_config::dns_providers::exec_command_path(config).ok_or_else(|| {
                    anyhow::anyhow!("the exec provider needs a hook path: `dns exec <command>`")
                })?;
            let cleanup = config
                .settings
                .get("cleanup")
                .map(|value| value.expose().to_string());
            let env_entries = config
                .env
                .iter()
                .map(|(key, value)| (key.clone(), value.expose().to_string()));
            let options = pingclair_tls::dns01::exec::ExecOptions::default()
                .with_cleanup_program(cleanup)
                .with_zone(zone)
                .with_request_timeout(timeout)
                .with_env(env_entries)?;
            let provider =
                pingclair_tls::dns01::exec::ExecProvider::with_options(command, options)?;
            Ok(Arc::new(provider))
        }
        "rfc2136" => {
            let mut creds = pingclair_config::dns_providers::resolve_provider_credentials(
                config,
                &[&["server"], &["key_name"], &["key_alg"], &["key"]],
            )
            .map_err(|error| anyhow::anyhow!("{error}"))?
            .into_iter();
            let server = creds.next().ok_or_else(|| {
                anyhow::anyhow!("the rfc2136 provider needs `server`, `key_name`, `key_alg`, `key`")
            })?;
            let key_name = creds.next().ok_or_else(|| {
                anyhow::anyhow!("the rfc2136 provider needs `server`, `key_name`, `key_alg`, `key`")
            })?;
            let key_alg = creds.next().ok_or_else(|| {
                anyhow::anyhow!("the rfc2136 provider needs `server`, `key_name`, `key_alg`, `key`")
            })?;
            let key = creds.next().ok_or_else(|| {
                anyhow::anyhow!("the rfc2136 provider needs `server`, `key_name`, `key_alg`, `key`")
            })?;
            let transport = config
                .settings
                .get("transport")
                .map(|raw| pingclair_tls::dns01::rfc2136::Rfc2136Transport::parse(raw.expose()))
                .transpose()?
                .unwrap_or_default();
            let options = pingclair_tls::dns01::rfc2136::Rfc2136Options::default()
                .with_transport(transport)
                .with_zone(zone)
                .with_request_timeout(timeout);
            let provider = pingclair_tls::dns01::rfc2136::Rfc2136Provider::with_options(
                &server, &key_name, &key_alg, &key, options,
            )?;
            Ok(Arc::new(provider))
        }
        "route53" => {
            let mut creds = pingclair_config::dns_providers::resolve_provider_credentials(
                config,
                &[&["access_key_id"], &["secret_access_key"]],
            )
            .map_err(|error| anyhow::anyhow!("{error}"))?
            .into_iter();
            let id = creds.next().ok_or_else(|| {
                anyhow::anyhow!("the route53 provider needs AWS AccessKey credentials")
            })?;
            let secret = creds.next().ok_or_else(|| {
                anyhow::anyhow!("the route53 provider needs AWS AccessKey credentials")
            })?;
            let region = config
                .settings
                .get("region")
                .map(|v| v.expose().to_string());
            let session_token = config
                .settings
                .get("session_token")
                .map(|v| v.expose().to_string());
            let hosted_zone_id = config
                .settings
                .get("hosted_zone_id")
                .map(|v| v.expose().to_string());
            let options = pingclair_tls::dns01::route53::Route53Options::default()
                .with_region(region)
                .with_session_token(session_token)?
                .with_hosted_zone_id(hosted_zone_id)
                .with_zone(zone)
                .with_request_timeout(timeout);
            let provider =
                pingclair_tls::dns01::route53::Route53Provider::with_options(id, secret, options)?;
            Ok(Arc::new(provider))
        }
        "digitalocean" => {
            let token = pingclair_config::dns_providers::resolve_provider_credentials(
                config,
                &[&["api_token", "auth_token", "token"]],
            )
            .map_err(|error| anyhow::anyhow!("{error}"))?
            .into_iter()
            .next()
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "the digitalocean provider needs an API token: `dns digitalocean <token>`"
                )
            })?;
            let options = pingclair_tls::dns01::digitalocean::DigitalOceanOptions::default()
                .with_zone(zone)
                .with_request_timeout(timeout);
            let provider = pingclair_tls::dns01::digitalocean::DigitalOceanProvider::with_options(
                token, options,
            )?;
            Ok(Arc::new(provider))
        }
        "hetzner" => {
            let token = pingclair_config::dns_providers::resolve_provider_credentials(
                config,
                &[&["api_token", "token"]],
            )
            .map_err(|error| anyhow::anyhow!("{error}"))?
            .into_iter()
            .next()
            .ok_or_else(|| {
                anyhow::anyhow!("the hetzner provider needs an API token: `dns hetzner <token>`")
            })?;
            let options = pingclair_tls::dns01::hetzner::HetznerOptions::default()
                .with_zone(zone)
                .with_request_timeout(timeout);
            let provider =
                pingclair_tls::dns01::hetzner::HetznerProvider::with_options(token, options)?;
            Ok(Arc::new(provider))
        }
        "desec" => {
            let token = pingclair_config::dns_providers::resolve_provider_credentials(
                config,
                &[&["token", "api_token"]],
            )
            .map_err(|error| anyhow::anyhow!("{error}"))?
            .into_iter()
            .next()
            .ok_or_else(|| {
                anyhow::anyhow!("the desec provider needs an API token: `dns desec <token>`")
            })?;
            let options = pingclair_tls::dns01::desec::DesecOptions::default()
                .with_zone(zone)
                .with_request_timeout(timeout);
            let provider =
                pingclair_tls::dns01::desec::DesecProvider::with_options(token, options)?;
            Ok(Arc::new(provider))
        }
        "duckdns" => {
            let token = pingclair_config::dns_providers::resolve_provider_credentials(
                config,
                &[&["api_token", "token"]],
            )
            .map_err(|error| anyhow::anyhow!("{error}"))?
            .into_iter()
            .next()
            .ok_or_else(|| {
                anyhow::anyhow!("the duckdns provider needs an API token: `dns duckdns <token>`")
            })?;
            let options = pingclair_tls::dns01::duckdns::DuckDnsOptions::default()
                .with_zone(zone)
                .with_request_timeout(timeout);
            let provider =
                pingclair_tls::dns01::duckdns::DuckDnsProvider::with_options(token, options)?;
            Ok(Arc::new(provider))
        }
        other => anyhow::bail!(
            "DNS provider `{other}` is not built into Pingclair; built-in providers are \
             `cloudflare`, `alidns`, `dnspod`, `route53`, `digitalocean`, `hetzner`, \
             `desec`, `duckdns`, `rfc2136`, and `exec`"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 🏛️ A wrapped ACME server is still refused at startup.
    ///
    /// 📌 The scan used to see only a route's top-level handler, so the shapes
    /// below validated, started, and then answered 500 per request — a server
    /// that looks alive to every ACME client retrying against it.
    #[test]
    fn a_wrapped_acme_server_is_still_refused_at_startup() {
        let cases = [
            // 🧩 A middleware wraps the ACME server in one route block.
            "https://ca.example.test:8443 {\n\ttls internal\n\troute {\n\t\ttemplates\n\t\tacme_server\n\t}\n}\n",
        ];
        for source in cases {
            let config = pingclair_config::compile(source)
                .expect("the shape is valid configuration; only serving it is refused");
            assert_eq!(acme_server_sites(&config), ["ca.example.test"], "{source}");
        }
    }

    /// 🏛️ And a configuration without one reports nothing to refuse.
    #[test]
    fn an_ordinary_site_names_no_acme_server() {
        let config =
            pingclair_config::compile("http://www.example.test:8080 {\n\trespond \"hi\"\n}\n")
                .expect("compiles");
        assert!(acme_server_sites(&config).is_empty());
    }

    /// 🏛️ A concrete site inheriting the global ACME CA must keep an exact
    /// entry so a sibling wildcard override cannot hijack its issuer lookup.
    #[test]
    fn wildcard_override_does_not_shadow_concrete_site_using_global_ca() {
        let source = r#"
{
    acme_ca https://global-ca.example.test/directory
    email ops@example.test
}
*.example.test {
    tls {
        ca https://override-ca.example.test/directory
    }
    respond "wildcard"
}
foo.example.test {
    respond "concrete-global"
}
baz.example.test {
    tls {
        ca https://custom-ca.example.test/directory
    }
    respond "concrete-custom"
}
*.other.test {
    respond "wildcard-global"
}
"#;
        let config = pingclair_config::compile(source).expect("compiles");
        let issuers = site_acme_issuers(&config).expect("site issuers");

        assert_eq!(
            issuers
                .get("*.example.test")
                .map(|s| s.directory_url.as_str()),
            Some("https://override-ca.example.test/directory")
        );
        assert_eq!(
            issuers
                .get("foo.example.test")
                .map(|s| s.directory_url.as_str()),
            Some("https://global-ca.example.test/directory")
        );
        assert_eq!(
            issuers
                .get("foo.example.test")
                .and_then(|s| s.email.as_deref()),
            Some("ops@example.test")
        );
        assert_eq!(
            issuers
                .get("baz.example.test")
                .map(|s| s.directory_url.as_str()),
            Some("https://custom-ca.example.test/directory")
        );
        assert!(
            !issuers.contains_key("*.other.test"),
            "wildcard site without an override should not emit an override entry"
        );
    }

    #[test]
    fn site_acme_issuers_do_not_inherit_global_eab_when_overriding_ca() {
        let source = r#"
{
    acme_ca https://global-ca.example.test/directory
    acme_eab {
        key_id global-kid
        mac_key dGVzdC1nbG9iYWwtbWFjLWtleQ
    }
}
inherit.example.test {
    respond "inherit"
}
override-ca.example.test {
    tls {
        ca https://other-ca.example.test/directory
    }
    respond "override-ca"
}
override-both.example.test {
    tls {
        ca https://other-ca.example.test/directory
        eab site-kid dGVzdC1zaXRlLW1hYy1rZXk
    }
    respond "override-both"
}
"#;
        let config = pingclair_config::compile(source).expect("compiles");
        let issuers = site_acme_issuers(&config).expect("site issuers");

        assert_eq!(
            issuers
                .get("inherit.example.test")
                .and_then(|s| s.eab.as_ref())
                .map(|eab| eab.key_id.as_str()),
            Some("global-kid"),
            "site staying on global CA must inherit global.acme_eab"
        );
        assert!(
            issuers
                .get("override-ca.example.test")
                .and_then(|s| s.eab.as_ref())
                .is_none(),
            "site overriding tls.ca must not inherit global.acme_eab"
        );
        assert_eq!(
            issuers
                .get("override-both.example.test")
                .and_then(|s| s.eab.as_ref())
                .map(|eab| eab.key_id.as_str()),
            Some("site-kid"),
            "site setting its own tls.eab on an overridden CA must keep it"
        );
    }

    #[test]
    fn probe_dir_writable_succeeds_and_cleans_up_probe_file() {
        let dir = tempfile::tempdir().unwrap();
        probe_dir_writable(dir.path()).expect("writable tempdir probe should succeed");
        let remaining: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(
            remaining.is_empty(),
            "probe file was left behind: {remaining:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn probe_dir_writable_does_not_follow_predictable_pid_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.txt");
        std::fs::write(&target, b"keep").unwrap();
        let legacy_probe = dir
            .path()
            .join(format!(".write-probe-{}", std::process::id()));
        std::os::unix::fs::symlink(&target, &legacy_probe).unwrap();

        probe_dir_writable(dir.path()).expect("probe should use a unique file");
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
    }

    #[test]
    fn probe_dir_writable_rejects_missing_or_file_path() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist");
        assert!(probe_dir_writable(&missing).is_err());

        let file = dir.path().join("not-a-dir");
        std::fs::write(&file, b"x").unwrap();
        assert!(probe_dir_writable(&file).is_err());
    }
}
