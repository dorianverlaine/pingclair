// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Certificate Storage Management
//!
//! 💾 Handles the persistent storage and lifecycle of TLS certificates.
//! Supports disk-based persistence with an in-memory readout cache for high performance.
//!
//! **One on-disk shape matching Caddy / certmagic v0.25.6.**
//!
//! 🏠 Local authority leaves live under
//! `<store_root>/certificates/local/<site>/<site>.{crt,key,json}` with
//! `"issuer_data": null`.
//!
//! 🌐 Public ACME leaves live under
//! `<store_root>/certificates/<issuer_key>/<site>/<site>.{crt,key,json}` with
//! `issuer_data` recording the ACME resource URL, issuing directory URL, and
//! account URL. The chain lives in `.crt`, the private key lives in `.key`,
//! and `.json` holds no secret material so backup, expiry, and audit tooling
//! can inspect metadata without touching private keys.
//!
//! 📦 Legacy flat `<site_underscored>.json` bundles in `<store_root>` are
//! migrated automatically on startup and renamed to `<name>.json.migrated`
//! (see [`migration`]).

mod migration;

use crate::acme::Certificate;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::RwLock;

// MARK: - Errors

#[derive(Debug, Error)]
pub enum CertStoreError {
    #[error("💥 IO Error: {0}")]
    Io(#[from] std::io::Error),

    #[error("🗄️ Storage Error: {0}")]
    Storage(#[from] crate::storage::StorageError),

    #[error("🔍 Not Found: Certificate for {0} does not exist")]
    NotFound(String),

    #[error("⚠️ Invalid Format: {0}")]
    Invalid(String),

    /// 🚫 Two different sites must never be filed in one place.
    ///
    /// Caddy spells a wildcard's directory `wildcard_.example.com`, and a host
    /// name may legally contain an underscore, so a site configured as
    /// `*.example.com` and one configured as `wildcard_.example.com` both map to
    /// that directory. Writing both leaves one site presenting the other's
    /// certificate, which is a data-loss shape rather than a naming preference —
    /// so the second one is refused and the operator is told which two names
    /// collided.
    #[error(
        "🚫 Certificate storage collision: {requested} would be filed where {held_by} already \
         is ({directory})"
    )]
    Collision {
        directory: String,
        held_by: String,
        requested: String,
    },
}

// MARK: - Caddy/certmagic naming rules

/// 🌐 Sanitizes a single storage-key component using certmagic v0.25.6's
/// `KeyBuilder.Safe` rule.
///
/// The input is trimmed and lowercased, then processed in one left-to-right
/// pass (`" "` -> `"_"`, `"+"` -> `"_plus_"`, `"*"` -> `"wildcard_"`,
/// `":"` -> `"-"`, `".."` -> `""`), keeping only `[A-Za-z0-9_@.-]`. Keeping
/// dots ensures `example.com` and `example_com` map to distinct directories.
pub(crate) fn storage_safe_key(input: &str) -> String {
    let lowered = input.trim().to_lowercase();
    let bytes = lowered.as_bytes();
    let mut output = String::with_capacity(lowered.len());
    let mut index = 0;

    while index < bytes.len() {
        let rest = &lowered[index..];
        if rest.starts_with("..") {
            index += 2;
        } else if rest.starts_with(' ') {
            output.push('_');
            index += 1;
        } else if rest.starts_with('+') {
            output.push_str("_plus_");
            index += 1;
        } else if rest.starts_with('*') {
            output.push_str("wildcard_");
            index += 1;
        } else if rest.starts_with(':') {
            output.push('-');
            index += 1;
        } else {
            let ch = rest.chars().next().expect("index is on a UTF-8 boundary");
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '@' | '.' | '-') {
                output.push(ch);
            }
            index += ch.len_utf8();
        }
    }

    output
}

/// 🛡️ Validates that a sanitized domain key cannot escape its parent directory.
///
/// Removing disallowed characters between dots (such as `".!."`) can produce a
/// `".."` segment after the replacement pass, so the final key is checked
/// before joining it onto a filesystem path.
fn validated_safe_key(domain: &str) -> Result<String, CertStoreError> {
    let key = storage_safe_key(domain);
    if key.is_empty() || key == "." || key == ".." || key.contains("..") {
        return Err(CertStoreError::Invalid(format!(
            "domain {domain:?} produces unsafe storage key {key:?}"
        )));
    }
    Ok(key)
}

/// 🏛️ Computes an injective issuer directory segment from an ACME directory URL
/// (`<sanitized_prefix>-<first_16_hex_chars_of_sha256>`), stripping any userinfo
/// credentials and refusing empty or traversal keys.
///
/// The readable prefix follows certmagic v0.25.6's `<host>-<path-with-hyphens>`
/// rule, while the SHA-256 suffix (computed over scheme lowercased + host/port
/// lowercased without userinfo + raw path/query) prevents collisions between
/// distinct URLs such as `/a/b` and `/a-b`.
///
/// Existing on-disk directories written without the hash suffix will not match
/// the new key automatically; operators must migrate or re-issue after upgrade.
pub fn acme_issuer_key(directory_url: &str) -> Result<String, CertStoreError> {
    let (raw_prefix, canonical) = match directory_url.parse::<hyper::Uri>() {
        Ok(uri) => match uri.authority() {
            Some(authority) => {
                let authority_str = authority.as_str();
                // 🔐 Never carry userinfo credentials into a directory name or hash.
                let host_port = authority_str
                    .rsplit_once('@')
                    .map_or(authority_str, |(_, host_port)| host_port)
                    .to_ascii_lowercase();
                let scheme = uri.scheme_str().unwrap_or("").to_ascii_lowercase();
                let path_and_query = uri.path_and_query().map_or("", |pq| pq.as_str());
                let replaced_path = uri.path().replace(['/', '\\'], "-");
                let trimmed_path = replaced_path.trim_matches('-');
                let prefix = if trimmed_path.is_empty() {
                    host_port.clone()
                } else {
                    format!("{host_port}-{trimmed_path}")
                };
                let canonical = if scheme.is_empty() {
                    format!("{host_port}{path_and_query}")
                } else {
                    format!("{scheme}://{host_port}{path_and_query}")
                };
                (prefix, canonical)
            }
            None => canonicalize_raw_url(directory_url),
        },
        Err(_) => canonicalize_raw_url(directory_url),
    };
    let prefix = validated_safe_key(&raw_prefix)?;
    Ok(format!("{prefix}-{}", short_sha256_hex(&canonical)))
}

/// 🔐 Canonicalizes unparseable URL strings while stripping any `userinfo@`
/// prefix so credentials never leak into directory names or hash inputs.
fn canonicalize_raw_url(raw: &str) -> (String, String) {
    let trimmed = raw.trim();
    let (scheme, remainder) = match trimmed.split_once("://") {
        Some((scheme, rest)) => (Some(scheme.to_ascii_lowercase()), rest),
        None => (None, trimmed),
    };
    let (authority, path_and_query) = match remainder.find(['/', '\\', '?']) {
        Some(idx) => (&remainder[..idx], &remainder[idx..]),
        None => (remainder, ""),
    };
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host_port)| host_port)
        .to_ascii_lowercase();
    let path_only = path_and_query
        .split_once('?')
        .map_or(path_and_query, |(path, _)| path);
    let replaced_path = path_only.replace(['/', '\\'], "-");
    let trimmed_path = replaced_path.trim_matches('-');
    let prefix = if trimmed_path.is_empty() {
        host_port.clone()
    } else {
        format!("{host_port}-{trimmed_path}")
    };
    let canonical = match scheme {
        Some(scheme) => format!("{scheme}://{host_port}{path_and_query}"),
        None => format!("{host_port}{path_and_query}"),
    };
    (prefix, canonical)
}

/// 🔑 Returns the first 16 lowercase hex characters (64 bits) of SHA-256.
fn short_sha256_hex(input: &str) -> String {
    use std::fmt::Write as _;
    let hash = ring::digest::digest(&ring::digest::SHA256, input.as_bytes());
    let mut suffix = String::with_capacity(16);
    for byte in &hash.as_ref()[..8] {
        let _ = write!(suffix, "{byte:02x}");
    }
    suffix
}

// MARK: - Record format

/// 🏷️ What `<site>/<site>.json` holds.
///
/// 🔐 Nothing secret. The chain lives in the sibling `.crt` and the key in the
/// sibling `.key`, so an operator or backup tool can inspect this file without
/// handling the private key.
///
/// 🌐 Field names match Caddy 2.11.9 / certmagic v0.25.6. Local authority
/// leaves serialize `"issuer_data": null` because they have no ACME account;
/// public ACME leaves populate `url`, `ca`, and `account` (and `renewal_info`
/// when present).
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct SiteMetadata {
    /// 🌐 Every name the chain covers; the first is the one the directory is
    /// named after.
    pub(super) sans: Vec<String>,

    /// 🔗 ACME provenance for public leaves, or `null` for a local authority.
    #[serde(default)]
    pub(super) issuer_data: Option<crate::acme::AcmeIssuerData>,
}

// MARK: - Certificate Store

/// A thread-safe, persistent store for TLS certificates.
pub struct CertStore {
    /// Root directory for this store (`<store_root>` for public ACME stores,
    /// where `acme/account.json` and `acme-challenges.json` also live;
    /// `<store_root>/certificates/local` for local authority leaves).
    path: PathBuf,

    /// Directory containing `<safe_site>/<safe_site>.{crt,key,json}` children.
    certificates_path: PathBuf,

    /// Active default ACME directory URL for public stores, or `None` for local stores.
    issuer_directory_url: Option<String>,

    /// 🏛️ Per-domain ACME directory URL overrides for public stores.
    per_domain_issuer_directory_url: HashMap<String, String>,

    /// Write-through cache of loaded certificates.
    /// Key: Domain name (each SAN entry points to the cert).
    cache: Arc<RwLock<HashMap<String, Certificate>>>,

    /// 🔄 Fraction of a certificate's lifetime that must remain before it is
    /// renewed.
    renewal_window_ratio: f64,

    /// 🔄 Per-name renewal windows, each written for the site that asked for it.
    ///
    /// ⚡ Empty is the overwhelmingly common case and is checked first before
    /// hashing during handshakes.
    per_domain_renewal_window: HashMap<String, f64>,

    /// 📤 Optional directory where durable certificates are also published as
    /// plain `<path>/<safe_site>/{fullchain,privkey}.pem` copies.
    export_path: Option<PathBuf>,

    /// 🚦 Whether `init()` exports already-stored leaves immediately. Public
    /// stores keep this on so hydrated/migrated certs publish at startup;
    /// `InternalCa` turns it off so stale local leaves cannot overwrite an
    /// active public export for a site that migrated off `tls internal`.
    export_on_init: bool,

    /// 🔒 Serializes disk mutations (`store`, `remove`, export) so overlapping
    /// renewals never interleave a new key with an old chain or resurrect a
    /// deleted certificate.
    mutation_lock: Arc<tokio::sync::Mutex<()>>,

    /// 🗄️ Optional shared storage backend (disables local filesystem reads/writes).
    remote_storage: Option<Arc<dyn crate::storage::StorageBackend>>,

    /// 🧭 Logical key prefix used when `remote_storage` is set.
    remote_prefix: String,
}

impl CertStore {
    /// Creates a new public ACME `CertStore` backed by the specified store root.
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self::with_issuer_directory(
            path,
            crate::acme::DEFAULT_RENEWAL_WINDOW_RATIO,
            crate::acme::directory::LETS_ENCRYPT_PRODUCTION,
        )
    }

    /// 🔄 As [`Self::new`], with an explicit renewal window.
    pub fn with_renewal_window(path: impl AsRef<Path>, renewal_window_ratio: f64) -> Self {
        Self::with_issuer_directory(
            path,
            renewal_window_ratio,
            crate::acme::directory::LETS_ENCRYPT_PRODUCTION,
        )
    }

    /// 🏠 A store that files local authority leaves directly under `path` as
    /// `<site>/<site>.{crt,key,json}` with `"issuer_data": null`.
    pub fn site_directories(path: impl AsRef<Path>) -> Self {
        let root = path.as_ref().to_path_buf();
        Self {
            certificates_path: root.clone(),
            path: root,
            issuer_directory_url: None,
            per_domain_issuer_directory_url: HashMap::new(),
            cache: Arc::new(RwLock::new(HashMap::new())),
            renewal_window_ratio: crate::acme::DEFAULT_RENEWAL_WINDOW_RATIO,
            per_domain_renewal_window: HashMap::new(),
            export_path: None,
            export_on_init: true,
            mutation_lock: Arc::new(tokio::sync::Mutex::new(())),
            remote_storage: None,
            remote_prefix: "certificates/local".to_string(),
        }
    }

    /// 🌐 Constructs a public ACME store rooted at `path` whose leaves live
    /// under `<path>/certificates/<acme_issuer_key(directory_url)>/`.
    fn with_issuer_directory(
        path: impl AsRef<Path>,
        renewal_window_ratio: f64,
        directory_url: &str,
    ) -> Self {
        let root = path.as_ref().to_path_buf();
        let issuer_key = acme_issuer_key(directory_url)
            .expect("ACME directory URL must produce a valid issuer storage key");
        let certificates_path = root.join("certificates").join(issuer_key);
        Self {
            path: root,
            certificates_path,
            issuer_directory_url: Some(directory_url.to_string()),
            per_domain_issuer_directory_url: HashMap::new(),
            cache: Arc::new(RwLock::new(HashMap::new())),
            renewal_window_ratio,
            per_domain_renewal_window: HashMap::new(),
            export_path: None,
            export_on_init: true,
            mutation_lock: Arc::new(tokio::sync::Mutex::new(())),
            remote_storage: None,
            remote_prefix: "certificates".to_string(),
        }
    }

    /// 🔄 A store configured with the renewal windows, export path, and ACME
    /// directory URL(s) selected by `config`.
    pub fn from_auto_https(
        config: &crate::auto_https::AutoHttpsConfig,
        path: impl AsRef<Path>,
    ) -> Self {
        let mut store =
            Self::with_issuer_directory(path, config.renewal_window_ratio, config.directory_url());
        store.per_domain_renewal_window = config.renewal_windows.clone();
        store.export_path = config.export_path.clone();
        store.per_domain_issuer_directory_url = config
            .site_issuers
            .iter()
            .map(|(domain, site)| (domain.clone(), site.directory_url.clone()))
            .collect();
        store
    }

    /// 🏛️ Returns the effective ACME directory URL for `domain` on public stores
    /// (normalized for ASCII case and trailing root dot).
    fn issuer_directory_for(&self, domain: &str) -> Option<&str> {
        let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
        if !self.per_domain_issuer_directory_url.is_empty() {
            if let Some(url) = self.per_domain_issuer_directory_url.get(&normalized) {
                return Some(url.as_str());
            }
            if let Some(url) =
                self.per_domain_issuer_directory_url
                    .iter()
                    .find_map(|(pattern, url)| {
                        crate::acme::pattern_covers(pattern, &normalized).then_some(url.as_str())
                    })
            {
                return Some(url);
            }
        }
        self.issuer_directory_url.as_deref()
    }

    /// 📁 Computes `<store_root>/certificates/<acme_issuer_key(url)>/` for a public issuer URL.
    fn issuer_certificates_dir(&self, directory_url: &str) -> Result<PathBuf, CertStoreError> {
        let key = acme_issuer_key(directory_url)?;
        Ok(self.path.join("certificates").join(key))
    }

    /// 📤 Configures an optional directory where durable certificates are also
    /// published as plain `<dir>/<safe_site>/{fullchain,privkey}.pem` pairs.
    pub fn with_export_path(mut self, export_path: Option<PathBuf>) -> Self {
        self.export_path = export_path;
        self
    }

    /// 🗄️ Backs this store with a shared [`crate::storage::StorageBackend`].
    pub fn with_remote_storage(
        mut self,
        backend: Arc<dyn crate::storage::StorageBackend>,
        remote_prefix: impl Into<String>,
    ) -> Self {
        self.remote_storage = Some(backend);
        self.remote_prefix = remote_prefix.into().trim_matches('/').to_string();
        self
    }

    /// Returns the attached shared storage backend, if any.
    pub fn remote_storage(&self) -> Option<&Arc<dyn crate::storage::StorageBackend>> {
        self.remote_storage.as_ref()
    }

    /// 🚦 Controls whether `init()` exports already-stored leaves immediately.
    pub(crate) fn with_export_on_init(mut self, export_on_init: bool) -> Self {
        self.export_on_init = export_on_init;
        self
    }

    /// 📤 Exports an active certificate when `export_path` is enabled, without
    /// rewriting the primary store files.
    pub(crate) async fn ensure_exported(&self, cert: &Certificate) -> Result<(), CertStoreError> {
        let Some(export_root) = &self.export_path else {
            return Ok(());
        };
        let Some(primary) = cert.domains.first() else {
            return Ok(());
        };
        let _guard = self.mutation_lock.lock().await;
        let stem = validated_safe_key(primary)?;
        publish_exported_pair(export_root, &stem, cert).await
    }

    /// 🔄 The renewal window this store applies by default.
    pub fn renewal_window_ratio(&self) -> f64 {
        self.renewal_window_ratio
    }

    /// 🔄 The renewal window that applies to one name.
    pub fn renewal_window_ratio_for(&self, domain: &str) -> f64 {
        self.window_covering(domain)
            .unwrap_or(self.renewal_window_ratio)
    }

    /// 🔄 The window covering one name, if the configuration named one.
    fn window_covering(&self, domain: &str) -> Option<f64> {
        if self.per_domain_renewal_window.is_empty() {
            return None;
        }
        if let Some(ratio) = self.per_domain_renewal_window.get(domain) {
            return Some(*ratio);
        }
        self.per_domain_renewal_window
            .iter()
            .find_map(|(pattern, ratio)| {
                crate::acme::pattern_covers(pattern, domain).then_some(*ratio)
            })
    }

    /// 🔄 The window that applies to one certificate.
    fn window_for_certificate(&self, certificate: &Certificate) -> f64 {
        if self.per_domain_renewal_window.is_empty() {
            return self.renewal_window_ratio;
        }
        certificate
            .domains
            .iter()
            .find_map(|domain| self.window_covering(domain))
            .unwrap_or(self.renewal_window_ratio)
    }

    /// Returns the root directory backing this store (preserved as
    /// `<store_root>` for public stores so `account_store` keeps finding
    /// `<store_root>/acme/account.json`).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Resolves the default system path for certificate storage.
    /// Typically `~/.local/share/pingclair/certs` on Linux/macOS.
    pub fn default_path() -> PathBuf {
        dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("pingclair")
            .join("certs")
    }

    /// Initializes the store by creating the root directory, migrating any
    /// legacy flat public bundles, and hydrating the in-memory cache.
    pub async fn init(&self) -> Result<(), CertStoreError> {
        if let Some(backend) = &self.remote_storage {
            tracing::info!(
                backend = backend.backend_name(),
                prefix = %self.remote_prefix,
                "🗄️ Initializing CertStore from shared storage"
            );
            self.load_all_remote(Arc::clone(backend)).await?;
            tracing::info!("📁 CertStore ready");
            return Ok(());
        }

        tracing::info!("📁 Initializing CertStore at {:?}", self.path);

        // 📁 Ensure the store root exists with owner-only permissions on Unix
        // without eagerly creating an empty issuer directory when no public
        // certificates have been written.
        let root_path = self.path.clone();
        tokio::task::spawn_blocking(move || crate::secure_file::ensure_private_dir(&root_path))
            .await
            .map_err(|error| {
                CertStoreError::Io(std::io::Error::other(format!(
                    "certificate store directory setup failed: {error}"
                )))
            })??;

        self.load_all().await?;

        tracing::info!("📁 CertStore ready");
        Ok(())
    }

    /// 📚 Hydrates certificates from shared storage using bounded pagination.
    async fn load_all_remote(
        &self,
        backend: Arc<dyn crate::storage::StorageBackend>,
    ) -> Result<(), CertStoreError> {
        let all_keys =
            crate::storage::list_all_bounded(backend.as_ref(), &self.remote_prefix).await?;
        let prefix_with_slash = format!("{}/", self.remote_prefix);
        let mut loaded = Vec::new();

        if let Some(default_url) = &self.issuer_directory_url {
            let mut active_by_key: HashMap<String, String> = HashMap::new();
            for url in
                std::iter::once(default_url).chain(self.per_domain_issuer_directory_url.values())
            {
                let key = acme_issuer_key(url)?;
                active_by_key.entry(key).or_insert_with(|| url.clone());
            }

            for key in all_keys {
                let Some(rel) = key.strip_prefix(&prefix_with_slash) else {
                    continue;
                };
                let parts: Vec<&str> = rel.split('/').collect();
                if parts.len() != 3 {
                    continue;
                }
                let (dir_key, stem, file) = (parts[0], parts[1], parts[2]);
                if file != format!("{stem}.json") {
                    continue;
                }
                let Some(url) = active_by_key.get(dir_key) else {
                    continue;
                };
                let base_key = format!("{}/{dir_key}/{stem}", self.remote_prefix);
                match read_remote_site_certificate(backend.as_ref(), &base_key, stem).await {
                    Ok(Some(certificate)) => {
                        let belongs_here = certificate.domains.first().is_some_and(|primary| {
                            self.issuer_directory_for(primary) == Some(url.as_str())
                        });
                        let sidecar_matches = certificate
                            .issuer_data
                            .as_ref()
                            .and_then(|data| data.ca.as_deref())
                            .is_none_or(|ca| acme_issuer_key(ca).ok().as_deref() == Some(dir_key));
                        if belongs_here && sidecar_matches {
                            loaded.push(certificate);
                        }
                    }
                    Ok(None) => {}
                    Err(err @ CertStoreError::Storage(_)) => return Err(err),
                    Err(error) => {
                        tracing::warn!(
                            key = %base_key,
                            error = %error,
                            "⚠️ Skipping unusable certificate in shared storage"
                        );
                    }
                }
            }
        } else {
            for key in all_keys {
                let Some(rel) = key.strip_prefix(&prefix_with_slash) else {
                    continue;
                };
                let parts: Vec<&str> = rel.split('/').collect();
                if parts.len() != 2 {
                    continue;
                }
                let (stem, file) = (parts[0], parts[1]);
                if file != format!("{stem}.json") {
                    continue;
                }
                let base_key = format!("{}/{stem}", self.remote_prefix);
                match read_remote_site_certificate(backend.as_ref(), &base_key, stem).await {
                    Ok(Some(certificate)) => loaded.push(certificate),
                    Ok(None) => {}
                    Err(err @ CertStoreError::Storage(_)) => return Err(err),
                    Err(error) => {
                        tracing::warn!(
                            key = %base_key,
                            error = %error,
                            "⚠️ Skipping unusable certificate in shared storage"
                        );
                    }
                }
            }
        }

        let count = loaded.len();
        if self.export_on_init
            && let Some(export_root) = &self.export_path
        {
            let _guard = self.mutation_lock.lock().await;
            for certificate in &loaded {
                if let Some(primary) = certificate.domains.first() {
                    let stem = validated_safe_key(primary)?;
                    publish_exported_pair(export_root, &stem, certificate).await?;
                }
            }
        }
        let mut cache = self.cache.write().await;
        for certificate in loaded {
            for domain in &certificate.domains {
                cache.insert(domain.clone(), certificate.clone());
            }
        }
        if count > 0 {
            tracing::info!(
                backend = backend.backend_name(),
                "📜 Hydrated {} certificate(s) from shared storage",
                count
            );
        }
        Ok(())
    }

    /// Loads every three-file certificate across active issuer directories and
    /// migrates legacy flat bundles.
    async fn load_all(&self) -> Result<(), CertStoreError> {
        let loaded = if let Some(default_url) = &self.issuer_directory_url {
            let mut active_by_key: Vec<(String, String)> = Vec::new();
            let mut seen_keys = std::collections::HashSet::new();
            for url in
                std::iter::once(default_url).chain(self.per_domain_issuer_directory_url.values())
            {
                let key = acme_issuer_key(url)?;
                if seen_keys.insert(key.clone()) {
                    active_by_key.push((key, url.clone()));
                }
            }
            let mut collected = Vec::new();
            for (dir_key, url) in &active_by_key {
                let dir = self.path.join("certificates").join(dir_key);
                for certificate in load_site_directories(&self.path, &dir).await? {
                    let belongs_here = certificate.domains.first().is_some_and(|primary| {
                        self.issuer_directory_for(primary) == Some(url.as_str())
                    });
                    let sidecar_matches = certificate
                        .issuer_data
                        .as_ref()
                        .and_then(|data| data.ca.as_deref())
                        .is_none_or(|ca| {
                            acme_issuer_key(ca).ok().as_deref() == Some(dir_key.as_str())
                        });
                    if belongs_here && sidecar_matches {
                        collected.push(certificate);
                    }
                }
            }
            // 🔒 Tighten existing non-symlink `acme/` and issuer subdirs on
            // upgraded stores without creating `acme/` eagerly.
            tighten_acme_directories(&self.path).await?;
            let before_migration = collected.len();
            migration::migrate_flat_certificates(
                &self.path,
                &self.certificates_path,
                default_url,
                &mut collected,
            )
            .await?;
            let mut idx = before_migration;
            while idx < collected.len() {
                let belongs_here = collected[idx].domains.first().is_some_and(|primary| {
                    self.issuer_directory_for(primary) == Some(default_url.as_str())
                });
                if belongs_here {
                    idx += 1;
                } else {
                    collected.remove(idx);
                }
            }
            collected
        } else {
            load_site_directories(&self.path, &self.certificates_path).await?
        };

        let count = loaded.len();
        if self.export_on_init
            && let Some(export_root) = &self.export_path
        {
            let _guard = self.mutation_lock.lock().await;
            for certificate in &loaded {
                if let Some(primary) = certificate.domains.first() {
                    let stem = validated_safe_key(primary)?;
                    publish_exported_pair(export_root, &stem, certificate).await?;
                }
            }
        }
        let mut cache = self.cache.write().await;
        for certificate in loaded {
            for domain in &certificate.domains {
                cache.insert(domain.clone(), certificate.clone());
            }
        }

        if count > 0 {
            tracing::info!("📜 Hydrated {} certificate(s) from disk", count);
        }
        Ok(())
    }

    /// Persists a certificate to disk as `<site>/<site>.{crt,key,json}` and
    /// updates the cache.
    ///
    /// The directory name is derived from the primary (first) domain in the list.
    pub async fn store(&self, cert: &Certificate) -> Result<(), CertStoreError> {
        let primary_domain = cert
            .domains
            .first()
            .ok_or_else(|| CertStoreError::Invalid("Certificate has no domains".to_string()))?
            .clone();

        let _guard = self.mutation_lock.lock().await;
        let stem = validated_safe_key(&primary_domain)?;
        tracing::debug!("💾 Persisting certificate for {}", primary_domain);
        self.refuse_collision(&primary_domain, &stem).await?;

        // 🔗 Attach issuer provenance for public ACME leaves when the caller
        // did not already provide one (such as test issuers).
        let target_issuer_url = cert
            .issuer_data
            .as_ref()
            .and_then(|data| data.ca.as_deref())
            .or_else(|| self.issuer_directory_for(&primary_domain));
        let issuer_data = match (&cert.issuer_data, target_issuer_url) {
            (Some(data), _) => Some(data.clone()),
            (None, Some(ca_url)) => Some(crate::acme::AcmeIssuerData::for_authority(ca_url)),
            (None, None) => None,
        };
        let stored_cert = Certificate {
            cert_pem: cert.cert_pem.clone(),
            key_pem: cert.key_pem.clone(),
            domains: cert.domains.clone(),
            expires_at: cert.expires_at,
            issuer_data,
        };
        if let Some(backend) = &self.remote_storage {
            let base_key = if self.issuer_directory_url.is_some() {
                let url = target_issuer_url.expect("public store always has an issuer URL");
                format!("{}/{}/{}", self.remote_prefix, acme_issuer_key(url)?, stem)
            } else {
                format!("{}/{}", self.remote_prefix, stem)
            };
            let metadata = SiteMetadata {
                sans: stored_cert.domains.clone(),
                issuer_data: stored_cert.issuer_data.clone(),
            };
            let json = serde_json::to_string_pretty(&metadata)
                .map_err(|error| CertStoreError::Invalid(error.to_string()))?;
            backend
                .put(
                    &format!("{base_key}/{stem}.key"),
                    stored_cert.key_pem.clone().into_bytes(),
                )
                .await?;
            backend
                .put(
                    &format!("{base_key}/{stem}.crt"),
                    stored_cert.cert_pem.clone().into_bytes(),
                )
                .await?;
            backend
                .put(&format!("{base_key}/{stem}.json"), json.into_bytes())
                .await?;
        } else {
            let target_dir = if self.issuer_directory_url.is_some() {
                let url = target_issuer_url.expect("public store always has an issuer URL");
                self.issuer_certificates_dir(url)?
            } else {
                self.certificates_path.clone()
            };

            write_site_directory(&self.path, &target_dir, &stem, &stored_cert).await?;
        }

        // 💾 Commit the primary store update to the in-memory cache before
        // publishing the secondary export pair so an export I/O error never
        // leaves the cache out of step with the durable store.
        {
            let mut cache = self.cache.write().await;
            for domain in &stored_cert.domains {
                cache.insert(domain.clone(), stored_cert.clone());
            }
        }

        if let Some(export_root) = &self.export_path {
            publish_exported_pair(export_root, &stem, &stored_cert).await?;
        }

        tracing::info!("💾 Certificate stored successfully: {}", primary_domain);
        Ok(())
    }

    /// 🚫 Refuses a certificate whose on-disk directory another site already holds.
    async fn refuse_collision(
        &self,
        primary_domain: &str,
        key: &str,
    ) -> Result<(), CertStoreError> {
        let cache = self.cache.read().await;

        let held_by = cache
            .values()
            .filter_map(|certificate| certificate.domains.first())
            .find(|other| other.as_str() != primary_domain && storage_safe_key(other) == key);

        match held_by {
            Some(other) => Err(CertStoreError::Collision {
                directory: key.to_string(),
                held_by: other.clone(),
                requested: primary_domain.to_string(),
            }),
            None => Ok(()),
        }
    }

    /// Retrieves a certificate from the in-memory cache, falling back to a
    /// targeted remote storage lookup on cache miss.
    pub async fn get(&self, domain: &str) -> Option<Certificate> {
        {
            let cache = self.cache.read().await;
            if let Some(cert) = cache.get(domain) {
                return Some(cert.clone());
            }
            if let Some(wildcard) = wildcard_covering(domain)
                && let Some(cert) = cache.get(&wildcard)
            {
                return Some(cert.clone());
            }
        }
        self.refresh_remote(domain).await
    }

    /// 🔎 Fetches the latest copy of `domain` (or its covering wildcard) from
    /// shared storage and refreshes the in-memory cache.
    pub async fn refresh_remote(&self, domain: &str) -> Option<Certificate> {
        self.try_refresh_remote(domain).await.unwrap_or(None)
    }

    /// 🔎 Like [`Self::refresh_remote`], but propagates backend storage errors
    /// so callers holding an issuance lock fail closed instead of issuing a
    /// duplicate certificate during a transient outage.
    pub async fn try_refresh_remote(
        &self,
        domain: &str,
    ) -> Result<Option<Certificate>, CertStoreError> {
        let Some(backend) = self.remote_storage.as_ref() else {
            return Ok(None);
        };
        let mut candidates = vec![domain.to_string()];
        if let Some(wildcard) = wildcard_covering(domain) {
            candidates.push(wildcard);
        }

        for candidate in candidates {
            let Ok(stem) = validated_safe_key(&candidate) else {
                continue;
            };
            let base_key = if self.issuer_directory_url.is_some() {
                let Some(url) = self.issuer_directory_for(&candidate) else {
                    continue;
                };
                let Ok(dir_key) = acme_issuer_key(url) else {
                    continue;
                };
                format!("{}/{dir_key}/{stem}", self.remote_prefix)
            } else {
                format!("{}/{stem}", self.remote_prefix)
            };

            match read_remote_site_certificate(backend.as_ref(), &base_key, &stem).await {
                Ok(Some(cert)) => {
                    {
                        let mut cache = self.cache.write().await;
                        for san in &cert.domains {
                            cache.insert(san.clone(), cert.clone());
                        }
                    }
                    if let Some(export_root) = &self.export_path
                        && let Some(primary) = cert.domains.first()
                        && let Ok(export_stem) = validated_safe_key(primary)
                        && let Err(err) =
                            publish_exported_pair(export_root, &export_stem, &cert).await
                    {
                        tracing::warn!(error = %err, "⚠️ Failed to export refreshed certificate");
                    }
                    return Ok(Some(cert));
                }
                Ok(None) => {}
                Err(err @ CertStoreError::Storage(_)) => return Err(err),
                Err(error) => {
                    tracing::warn!(
                        key = %base_key,
                        error = %error,
                        "⚠️ Failed to refresh certificate from shared storage"
                    );
                }
            }
        }
        Ok(None)
    }

    /// Checks if a non-expired certificate exists for the domain.
    pub async fn has_valid(&self, domain: &str) -> bool {
        if let Some(cert) = self.get(domain).await {
            !self.needs_renewal(domain, &cert)
        } else {
            false
        }
    }

    /// 🔄 Whether `cert` needs renewal for `domain`, consulting stored ARI
    /// metadata first and falling back to the configured `renewal_window_ratio`.
    pub fn needs_renewal(&self, domain: &str, cert: &Certificate) -> bool {
        cert.needs_renewal_with_ari(self.renewal_window_ratio_for(domain))
    }

    /// 📚 Returns all cached certificates, deduplicated by primary domain.
    pub async fn list_certificates(&self) -> Vec<Certificate> {
        let cache = self.cache.read().await;
        let mut seen_primary_keys = std::collections::HashSet::new();
        let mut certs = Vec::new();

        for cert in cache.values() {
            let primary_key = cert.domains.first().cloned().unwrap_or_default();
            if !primary_key.is_empty() && seen_primary_keys.insert(primary_key) {
                certs.push(cert.clone());
            }
        }

        certs
    }

    /// 🔄 Updates only `issuer_data.renewal_info` in `<site>.json` and the
    /// in-memory cache without rewriting `.crt`, `.key`, or exported PEM files.
    ///
    /// Guards against TOCTOU races where a replacement certificate was stored
    /// while an ARI poll was in flight: under `self.mutation_lock`, verifies
    /// that the cached certificate (and durable `.crt` on disk or remote
    /// storage) still matches `expected_cert_pem`. Returns `Ok(false)` without
    /// mutating any state when missing, local-authority-owned, or replaced.
    pub async fn update_renewal_info(
        &self,
        domain: &str,
        expected_cert_pem: &str,
        renewal_info: Option<serde_json::Value>,
    ) -> Result<bool, CertStoreError> {
        let _guard = self.mutation_lock.lock().await;
        let existing = {
            let cache = self.cache.read().await;
            cache.get(domain).cloned().or_else(|| {
                wildcard_covering(domain).and_then(|wildcard| cache.get(&wildcard).cloned())
            })
        };
        let Some(mut cert) = existing else {
            return Ok(false);
        };
        if cert.cert_pem != expected_cert_pem {
            tracing::debug!(
                domain = %domain,
                "⏭️ Skipping stale ARI metadata update; certificate was replaced"
            );
            return Ok(false);
        }
        let primary_domain = cert
            .domains
            .first()
            .ok_or_else(|| CertStoreError::Invalid("Certificate has no domains".to_string()))?
            .clone();

        let issuer_data = match cert.issuer_data.take() {
            Some(mut data) => {
                data.renewal_info = renewal_info;
                Some(data)
            }
            None => {
                let Some(ca_url) = self.issuer_directory_for(&primary_domain) else {
                    return Ok(false);
                };
                let mut data = crate::acme::AcmeIssuerData::for_authority(ca_url);
                data.renewal_info = renewal_info;
                Some(data)
            }
        };
        cert.issuer_data = issuer_data;
        let target_issuer_url = cert
            .issuer_data
            .as_ref()
            .and_then(|data| data.ca.as_deref())
            .or_else(|| self.issuer_directory_for(&primary_domain));

        let stem = validated_safe_key(&primary_domain)?;
        let metadata = SiteMetadata {
            sans: cert.domains.clone(),
            issuer_data: cert.issuer_data.clone(),
        };
        let json = serde_json::to_string_pretty(&metadata)
            .map_err(|error| CertStoreError::Invalid(error.to_string()))?;

        if let Some(backend) = &self.remote_storage {
            let base_key = if self.issuer_directory_url.is_some() {
                let url = target_issuer_url.expect("public store always has an issuer URL");
                format!("{}/{}/{}", self.remote_prefix, acme_issuer_key(url)?, stem)
            } else {
                format!("{}/{}", self.remote_prefix, stem)
            };
            let current_crt = backend.get(&format!("{base_key}/{stem}.crt")).await?;
            if current_crt.as_deref() != Some(expected_cert_pem.as_bytes()) {
                tracing::debug!(
                    domain = %domain,
                    "⏭️ Skipping stale remote ARI metadata update; durable certificate changed"
                );
                return Ok(false);
            }
            backend
                .put(&format!("{base_key}/{stem}.json"), json.into_bytes())
                .await?;
        } else {
            let target_dir = if self.issuer_directory_url.is_some() {
                let url = target_issuer_url.expect("public store always has an issuer URL");
                self.issuer_certificates_dir(url)?
            } else {
                self.certificates_path.clone()
            };
            let directory = target_dir.join(&stem);
            let crt_path = directory.join(format!("{stem}.crt"));
            let meta_path = directory.join(format!("{stem}.json"));
            let json_bytes = json.into_bytes();
            let expected_bytes = expected_cert_pem.as_bytes().to_vec();
            let store_root = self.path.clone();
            let updated = tokio::task::spawn_blocking(move || {
                let current_crt = match std::fs::read(&crt_path) {
                    Ok(bytes) => bytes,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        return Ok::<bool, std::io::Error>(false);
                    }
                    Err(error) => return Err(error),
                };
                if current_crt != expected_bytes {
                    return Ok(false);
                }
                crate::secure_file::ensure_private_dir_under(&store_root, &directory)?;
                crate::secure_file::write_private_file(&meta_path, &json_bytes)?;
                Ok(true)
            })
            .await
            .map_err(|error| {
                CertStoreError::Io(std::io::Error::other(format!(
                    "certificate metadata writer failed: {error}"
                )))
            })??;
            if !updated {
                tracing::debug!(
                    domain = %domain,
                    "⏭️ Skipping stale local ARI metadata update; durable certificate changed"
                );
                return Ok(false);
            }
        }

        let mut cache = self.cache.write().await;
        for san in &cert.domains {
            cache.insert(san.clone(), cert.clone());
        }
        Ok(true)
    }

    /// Returns a list of all certificates that require renewal.
    ///
    /// Deduplicates results so each certificate is only listed once. Prefers
    /// stored ACME Renewal Information (RFC 9773) over `renewal_window_ratio`.
    pub async fn get_needing_renewal(&self) -> Vec<Certificate> {
        let cache = self.cache.read().await;
        let mut seen_primary_keys = std::collections::HashSet::new();
        let mut candidates = Vec::new();

        for cert in cache.values() {
            let primary_key = cert.domains.first().cloned().unwrap_or_default();

            if !primary_key.is_empty()
                && !seen_primary_keys.contains(&primary_key)
                && cert.needs_renewal_with_ari(self.window_for_certificate(cert))
            {
                seen_primary_keys.insert(primary_key);
                candidates.push(cert.clone());
            }
        }

        candidates
    }

    /// Deletes a certificate (and its mappings) from both disk and cache.
    pub async fn remove(&self, domain: &str) -> Result<(), CertStoreError> {
        tracing::info!("🗑️ Requested removal of certificate for {}", domain);

        let _guard = self.mutation_lock.lock().await;
        let cert = { self.cache.read().await.get(domain).cloned() };

        if let Some(cert) = cert {
            let key = match cert.domains.first() {
                Some(primary) => {
                    let key = validated_safe_key(primary)?;
                    if let Some(backend) = &self.remote_storage {
                        let base_key = if self.issuer_directory_url.is_some() {
                            let url = cert
                                .issuer_data
                                .as_ref()
                                .and_then(|data| data.ca.as_deref())
                                .or_else(|| self.issuer_directory_for(primary))
                                .expect("public store always has an issuer URL");
                            format!("{}/{}/{}", self.remote_prefix, acme_issuer_key(url)?, key)
                        } else {
                            format!("{}/{}", self.remote_prefix, key)
                        };
                        backend.delete(&format!("{base_key}/{key}.json")).await?;
                        backend.delete(&format!("{base_key}/{key}.crt")).await?;
                        backend.delete(&format!("{base_key}/{key}.key")).await?;
                    } else {
                        // 🧹 Remove the whole site directory so no orphaned `.crt` or
                        // `.key` remains on disk without its siblings.
                        let base_dir = if self.issuer_directory_url.is_some() {
                            let url = cert
                                .issuer_data
                                .as_ref()
                                .and_then(|data| data.ca.as_deref())
                                .or_else(|| self.issuer_directory_for(primary))
                                .expect("public store always has an issuer URL");
                            self.issuer_certificates_dir(url)?
                        } else {
                            self.certificates_path.clone()
                        };
                        let directory = base_dir.join(&key);
                        if directory.exists() {
                            tokio::fs::remove_dir_all(&directory).await?;
                        }
                    }
                    Some(key)
                }
                None => None,
            };

            {
                let mut cache = self.cache.write().await;
                for d in &cert.domains {
                    cache.remove(d);
                }
            }

            if let (Some(key), Some(export_root)) = (key, &self.export_path) {
                remove_exported_pair(export_root, &key).await?;
            }

            tracing::info!("🗑️ Certificate deleted for {}", domain);
        } else {
            tracing::warn!("⚠️ Certificate for {} not found during removal", domain);
        }

        Ok(())
    }
}

// MARK: - Reading stored files

/// 🔒 Tightens existing non-symlink `acme/` and its immediate issuer
/// subdirectories under `store_root` to mode `0o700` on Unix.
async fn tighten_acme_directories(store_root: &Path) -> Result<(), CertStoreError> {
    let acme_dir = store_root.join("acme");
    match tokio::fs::symlink_metadata(&acme_dir).await {
        Ok(meta) if meta.file_type().is_symlink() => {
            tracing::warn!(
                "⚠️ Skipping symlinked ACME account directory {:?}; symlink traversal is disabled",
                acme_dir
            );
            return Ok(());
        }
        Ok(meta) if meta.is_dir() => {
            let root = store_root.to_path_buf();
            let dir = acme_dir.clone();
            tokio::task::spawn_blocking(move || {
                crate::secure_file::tighten_private_dir_if_exists(&root, &dir)
            })
            .await
            .map_err(|error| {
                CertStoreError::Io(std::io::Error::other(format!(
                    "ACME directory permission hardening failed: {error}"
                )))
            })??;
        }
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(CertStoreError::Io(error)),
    }
    let mut entries = match tokio::fs::read_dir(&acme_dir).await {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(CertStoreError::Io(error)),
    };
    while let Some(entry) = entries.next_entry().await? {
        let kind = match entry.file_type().await {
            Ok(kind) => kind,
            Err(_) => continue,
        };
        if kind.is_symlink() || !kind.is_dir() {
            continue;
        }
        let root = store_root.to_path_buf();
        let dir = entry.path();
        tokio::task::spawn_blocking(move || {
            crate::secure_file::tighten_private_dir_if_exists(&root, &dir)
        })
        .await
        .map_err(|error| {
            CertStoreError::Io(std::io::Error::other(format!(
                "ACME issuer directory permission hardening failed: {error}"
            )))
        })??;
    }
    Ok(())
}

/// 📚 Loads every three-file site directory under `certificates_path`.
async fn load_site_directories(
    store_root: &Path,
    certificates_path: &Path,
) -> Result<Vec<Certificate>, CertStoreError> {
    let mut loaded = Vec::new();
    match tokio::fs::symlink_metadata(certificates_path).await {
        Ok(meta) if meta.file_type().is_symlink() => {
            tracing::warn!(
                "⚠️ Skipping symlinked certificates directory {:?}; symlink traversal is disabled",
                certificates_path
            );
            return Ok(loaded);
        }
        Ok(meta) if meta.is_dir() => {
            let root = store_root.to_path_buf();
            let dir = certificates_path.to_path_buf();
            tokio::task::spawn_blocking(move || {
                crate::secure_file::tighten_private_dir_if_exists(&root, &dir)
            })
            .await
            .map_err(|error| {
                CertStoreError::Io(std::io::Error::other(format!(
                    "certificate directory permission hardening failed: {error}"
                )))
            })??;
        }
        Ok(_) => return Ok(loaded),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(loaded),
        Err(error) => return Err(CertStoreError::Io(error)),
    }
    let mut entries = match tokio::fs::read_dir(certificates_path).await {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(loaded),
        Err(error) => return Err(CertStoreError::Io(error)),
    };

    while let Some(entry) = entries.next_entry().await? {
        let directory = entry.path();
        let kind = match entry.file_type().await {
            Ok(kind) => kind,
            Err(_) => continue,
        };
        if kind.is_symlink() {
            tracing::warn!(
                "⚠️ Skipping symlinked certificate directory {:?}; symlink traversal is disabled",
                directory
            );
            continue;
        }
        if !kind.is_dir() {
            continue;
        }
        {
            let root = store_root.to_path_buf();
            let dir = directory.clone();
            tokio::task::spawn_blocking(move || {
                crate::secure_file::tighten_private_dir_if_exists(&root, &dir)
            })
            .await
            .map_err(|error| {
                CertStoreError::Io(std::io::Error::other(format!(
                    "site directory permission hardening failed: {error}"
                )))
            })??;
        }
        let Some(stem) = directory
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_owned)
        else {
            continue;
        };

        match read_site_certificate(&directory, &stem).await {
            Ok(certificate) => loaded.push(certificate),
            Err(error) => {
                tracing::warn!(
                    "⚠️ Skipping unusable certificate in {:?}: {}",
                    directory,
                    error
                );
            }
        }
    }

    Ok(loaded)
}

/// 📜 Reads a site's three files back into one certificate.
///
/// 🛡️ The chain and the key are checked against each other before either is
/// trusted: the files are separate, so a torn write or a hand-replaced `.crt`
/// is skipped rather than served.
async fn read_site_certificate(
    directory: &Path,
    stem: &str,
) -> Result<Certificate, CertStoreError> {
    let cert_pem = tokio::fs::read_to_string(directory.join(format!("{stem}.crt"))).await?;
    let key_pem = tokio::fs::read_to_string(directory.join(format!("{stem}.key"))).await?;
    let metadata = tokio::fs::read_to_string(directory.join(format!("{stem}.json"))).await?;
    parse_certificate_bundle(stem, cert_pem, key_pem, &metadata)
}

async fn read_remote_site_certificate(
    backend: &dyn crate::storage::StorageBackend,
    base_key: &str,
    stem: &str,
) -> Result<Option<Certificate>, CertStoreError> {
    let (Some(cert_bytes), Some(key_bytes), Some(meta_bytes)) = (
        backend.get(&format!("{base_key}/{stem}.crt")).await?,
        backend.get(&format!("{base_key}/{stem}.key")).await?,
        backend.get(&format!("{base_key}/{stem}.json")).await?,
    ) else {
        return Ok(None);
    };
    let cert_pem = String::from_utf8(cert_bytes)
        .map_err(|e| CertStoreError::Invalid(format!("{stem}.crt is not UTF-8: {e}")))?;
    let key_pem = String::from_utf8(key_bytes)
        .map_err(|e| CertStoreError::Invalid(format!("{stem}.key is not UTF-8: {e}")))?;
    let metadata = String::from_utf8(meta_bytes)
        .map_err(|e| CertStoreError::Invalid(format!("{stem}.json is not UTF-8: {e}")))?;
    Ok(Some(parse_certificate_bundle(
        stem, cert_pem, key_pem, &metadata,
    )?))
}

fn parse_certificate_bundle(
    stem: &str,
    cert_pem: String,
    key_pem: String,
    metadata: &str,
) -> Result<Certificate, CertStoreError> {
    let facts = read_leaf(&cert_pem)?;
    if facts.public_key != read_key_public_key(&key_pem)? {
        return Err(CertStoreError::Invalid(format!(
            "{stem}.crt and {stem}.key hold different keys"
        )));
    }

    let metadata: SiteMetadata = serde_json::from_str(metadata).map_err(|error| {
        CertStoreError::Invalid(format!("{stem}.json is not certificate metadata: {error}"))
    })?;
    if metadata.sans.is_empty() {
        return Err(CertStoreError::Invalid(format!(
            "{stem}.json names no domains"
        )));
    }
    // 🛡️ Reject mismatched directory/metadata names so `remove` and collision
    // checks can never target a different site's directory.
    let primary_stem = validated_safe_key(&metadata.sans[0])?;
    if primary_stem != stem {
        return Err(CertStoreError::Invalid(format!(
            "{stem}.json primary domain {:?} maps to {primary_stem:?}, not directory {stem:?}",
            metadata.sans[0]
        )));
    }

    Ok(Certificate {
        cert_pem,
        key_pem,
        domains: metadata.sans,
        expires_at: facts.expires_at,
        issuer_data: metadata.issuer_data,
    })
}

/// 📜 The facts the store needs from the leaf end of a PEM chain.
pub(super) struct LeafFacts {
    /// ⏰ When the leaf stops being valid, in Unix epoch seconds.
    pub(super) expires_at: i64,

    /// 🔑 The leaf's public key, for checking the key file belongs to it.
    pub(super) public_key: Vec<u8>,
}

/// 📜 Reads the first certificate of a PEM chain.
pub(super) fn read_leaf(cert_pem: &str) -> Result<LeafFacts, CertStoreError> {
    use x509_parser::prelude::{FromDer, X509Certificate};

    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()).map_err(|error| {
        CertStoreError::Invalid(format!("certificate chain is not PEM: {error}"))
    })?;
    let (_, certificate) = X509Certificate::from_der(&pem.contents).map_err(|error| {
        CertStoreError::Invalid(format!("certificate chain is not X.509: {error}"))
    })?;

    Ok(LeafFacts {
        expires_at: certificate.validity().not_after.timestamp(),
        public_key: certificate.public_key().raw.to_vec(),
    })
}

/// 🔑 Reads the public key out of a PEM private key.
pub(super) fn read_key_public_key(key_pem: &str) -> Result<Vec<u8>, CertStoreError> {
    use rcgen::PublicKeyData;

    let key = rcgen::KeyPair::from_pem(key_pem)
        .map_err(|error| CertStoreError::Invalid(format!("private key is not PEM: {error}")))?;
    Ok(key.subject_public_key_info())
}

// MARK: - Writing

/// 🏠 Writes `<certificates_path>/<stem>/<stem>.{key,crt,json}` atomically per file.
///
/// 📌 The metadata is written last, though cross-file atomicity comes from the
/// key/chain pair check in [`read_site_certificate`].
pub(super) async fn write_site_directory(
    store_root: &Path,
    certificates_path: &Path,
    stem: &str,
    cert: &Certificate,
) -> Result<(), CertStoreError> {
    let directory = certificates_path.join(stem);
    let metadata = SiteMetadata {
        sans: cert.domains.clone(),
        issuer_data: cert.issuer_data.clone(),
    };
    let json = serde_json::to_string_pretty(&metadata)
        .map_err(|error| CertStoreError::Invalid(error.to_string()))?;

    write_private_files(
        store_root.to_path_buf(),
        directory.clone(),
        vec![
            (
                directory.join(format!("{stem}.key")),
                cert.key_pem.clone().into_bytes(),
            ),
            (
                directory.join(format!("{stem}.crt")),
                cert.cert_pem.clone().into_bytes(),
            ),
            (directory.join(format!("{stem}.json")), json.into_bytes()),
        ],
    )
    .await
}

/// 📤 Publishes `<export_root>/<stem>/{privkey,fullchain}.pem` as atomic
/// regular-file copies (`0600` key, `0644` chain). Unchanged pairs keep their
/// existing inodes and mtimes so downstream path watchers stay quiet.
async fn publish_exported_pair(
    export_root: &Path,
    stem: &str,
    cert: &Certificate,
) -> Result<(), CertStoreError> {
    let export_root = export_root.to_path_buf();
    let stem = stem.to_string();
    let key_bytes = cert.key_pem.clone().into_bytes();
    let chain_bytes = cert.cert_pem.clone().into_bytes();

    tokio::task::spawn_blocking(move || {
        reject_symlink_path(&export_root, "certificate export directory")?;
        std::fs::create_dir_all(&export_root)?;

        let domain_dir = export_root.join(&stem);
        if let Ok(meta) = std::fs::symlink_metadata(&domain_dir) {
            if meta.file_type().is_symlink() {
                return Err(CertStoreError::Invalid(format!(
                    "refusing to export certificate through symlink {}",
                    domain_dir.display()
                )));
            }
            if !meta.is_dir() {
                return Err(CertStoreError::Invalid(format!(
                    "certificate export destination is not a directory: {}",
                    domain_dir.display()
                )));
            }
        } else {
            std::fs::create_dir_all(&domain_dir)?;
        }

        let key_path = domain_dir.join("privkey.pem");
        let chain_path = domain_dir.join("fullchain.pem");
        let key_matches = exported_file_matches(&key_path, &key_bytes, 0o600);
        let chain_matches = exported_file_matches(&chain_path, &chain_bytes, 0o644);
        if key_matches && chain_matches {
            return Ok(());
        }

        if !key_matches {
            crate::secure_file::write_private_file(&key_path, &key_bytes)?;
        }
        if !chain_matches {
            crate::secure_file::write_public_file(&chain_path, &chain_bytes)?;
        }
        Ok(())
    })
    .await
    .map_err(|error| {
        CertStoreError::Io(std::io::Error::other(format!(
            "certificate exporter failed: {error}"
        )))
    })?
}

/// 🧹 Removes `<export_root>/<stem>` when a certificate leaves the store.
/// Symlinks are unlinked directly rather than followed.
async fn remove_exported_pair(export_root: &Path, stem: &str) -> Result<(), CertStoreError> {
    let export_root = export_root.to_path_buf();
    let stem = stem.to_string();

    tokio::task::spawn_blocking(move || {
        reject_symlink_path(&export_root, "certificate export directory")?;
        let trimmed_root = crate::secure_file::strip_trailing_slashes(&export_root);
        let domain_dir = trimmed_root.join(&stem);
        let meta = match std::fs::symlink_metadata(&domain_dir) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(CertStoreError::Io(error)),
        };
        if meta.file_type().is_symlink() {
            std::fs::remove_file(&domain_dir)?;
        } else if meta.is_dir() {
            std::fs::remove_dir_all(&domain_dir)?;
        } else {
            std::fs::remove_file(&domain_dir)?;
        }
        #[cfg(unix)]
        if let Ok(root_meta) = std::fs::symlink_metadata(&trimmed_root)
            && !root_meta.file_type().is_symlink()
            && root_meta.is_dir()
        {
            std::fs::File::open(&trimmed_root)?.sync_all()?;
        }
        Ok(())
    })
    .await
    .map_err(|error| {
        CertStoreError::Io(std::io::Error::other(format!(
            "certificate export removal failed: {error}"
        )))
    })?
}

/// 🛡️ Refuses an existing symlink at `path` before creating or writing below it.
fn reject_symlink_path(path: &Path, label: &str) -> Result<(), CertStoreError> {
    let trimmed = crate::secure_file::strip_trailing_slashes(path);
    if let Ok(meta) = std::fs::symlink_metadata(&trimmed)
        && meta.file_type().is_symlink()
    {
        return Err(CertStoreError::Invalid(format!(
            "refusing to use symlink as {label}: {}",
            trimmed.display()
        )));
    }
    Ok(())
}

/// 🔍 Returns true when `path` is already a regular file with exact contents and Unix mode.
fn exported_file_matches(path: &Path, expected: &[u8], expected_mode: u32) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    if meta.len() != expected.len() as u64 {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o777 != expected_mode {
            return false;
        }
    }
    #[cfg(not(unix))]
    let _ = expected_mode;
    std::fs::read(path).is_ok_and(|bytes| bytes == expected)
}

/// 🔒 Writes each file through the private-material writer inside `0o700`
/// store directories, off the reactor.
async fn write_private_files(
    store_root: PathBuf,
    directory: PathBuf,
    files: Vec<(PathBuf, Vec<u8>)>,
) -> Result<(), CertStoreError> {
    tokio::task::spawn_blocking(move || {
        crate::secure_file::ensure_private_dir_under(&store_root, &directory)?;
        for (path, contents) in files {
            crate::secure_file::write_private_file(&path, &contents)?;
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|error| {
        CertStoreError::Io(std::io::Error::other(format!(
            "certificate writer failed: {error}"
        )))
    })?
    .map_err(CertStoreError::Io)
}

/// 🃏 The wildcard key that would cover `domain`, if one can exist.
fn wildcard_covering(domain: &str) -> Option<String> {
    let (_, rest) = domain.split_once('.')?;
    rest.contains('.').then(|| format!("*.{rest}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 🧪 A real self-signed certificate and its matching key.
    fn self_signed(domain: &str) -> (String, String) {
        self_signed_sans(&[domain])
    }

    /// 🧪 A real self-signed certificate covering one or more SANs.
    fn self_signed_sans(domains: &[&str]) -> (String, String) {
        use rcgen::{CertificateParams, KeyPair};

        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(
            domains
                .iter()
                .map(|name| name.to_string())
                .collect::<Vec<String>>(),
        )
        .unwrap();
        let certificate = params.self_signed(&key).unwrap();
        (certificate.pem(), key.serialize_pem())
    }

    /// 🧪 Recursively lists every file with `extension` relative to `root`.
    fn collect_with_extension(root: &Path, extension: &str) -> Vec<String> {
        let mut found = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().and_then(|ext| ext.to_str()) == Some(extension) {
                    found.push(
                        path.strip_prefix(root)
                            .unwrap()
                            .to_string_lossy()
                            .into_owned(),
                    );
                }
            }
        }
        found.sort();
        found
    }

    /// 🧾 The Admin API autosaves the active document into the store root, and
    /// startup must neither warn about it nor rename it.
    #[tokio::test]
    async fn the_autosaved_document_is_not_read_as_a_certificate() {
        use std::sync::{Arc, Mutex};

        struct Sink(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let temp_dir = tempfile::tempdir().unwrap();
        let autosave = temp_dir.path().join("autosave.json");
        let challenges = temp_dir.path().join("acme-challenges.json");
        // 🧪 Write malformed JSON so `HOUSEKEEPING_FILES` is genuinely exercised.
        std::fs::write(&autosave, "{not valid json").unwrap();
        std::fs::write(&challenges, "{not valid json").unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&captured);
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || Sink(Arc::clone(&sink)))
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        CertStore::new(temp_dir.path())
            .init()
            .await
            .expect("Init failed");

        let logged = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
        assert!(!logged.contains("autosave.json"), "{logged}");
        assert!(!logged.contains("acme-challenges.json"), "{logged}");
        assert!(autosave.is_file(), "autosave.json must remain untouched");
        assert!(
            challenges.is_file(),
            "acme-challenges.json must remain untouched"
        );
        assert!(
            !temp_dir.path().join("autosave.json.migrated").exists(),
            "autosave.json must never be renamed"
        );
        assert!(
            !temp_dir
                .path()
                .join("acme-challenges.json.migrated")
                .exists(),
            "acme-challenges.json must never be renamed"
        );
    }

    #[test]
    fn a_site_renewal_window_covers_its_names_by_the_handshakes_wildcard_rule() {
        use crate::auto_https::AutoHttpsConfig;

        let config = AutoHttpsConfig {
            renewal_window_ratio: 0.5,
            renewal_windows: [
                ("short.example".to_string(), 0.1),
                ("*.wild.example".to_string(), 0.2),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        };

        let temp_dir = tempfile::tempdir().unwrap();
        let store = CertStore::from_auto_https(&config, temp_dir.path());

        assert_eq!(store.renewal_window_ratio_for("short.example"), 0.1);
        assert_eq!(store.renewal_window_ratio_for("a.wild.example"), 0.2);
        assert_eq!(store.renewal_window_ratio_for("deep.a.wild.example"), 0.5);
        assert_eq!(store.renewal_window_ratio_for("other.example"), 0.5);
    }

    #[test]
    fn a_certificates_window_comes_from_a_name_it_serves() {
        use crate::auto_https::AutoHttpsConfig;

        let config = AutoHttpsConfig {
            renewal_window_ratio: 0.5,
            renewal_windows: [("second.example".to_string(), 0.25)].into_iter().collect(),
            ..Default::default()
        };

        let temp_dir = tempfile::tempdir().unwrap();
        let store = CertStore::from_auto_https(&config, temp_dir.path());

        let certificate = |domains: &[&str]| Certificate {
            cert_pem: "CERT".into(),
            key_pem: "KEY".into(),
            domains: domains.iter().map(|name| name.to_string()).collect(),
            expires_at: 4_102_444_800,
            issuer_data: None,
        };

        assert_eq!(
            store.window_for_certificate(&certificate(&["first.example", "second.example"])),
            0.25
        );
        assert_eq!(
            store.window_for_certificate(&certificate(&["first.example", "third.example"])),
            0.5
        );
    }

    #[tokio::test]
    async fn a_wildcard_certificate_answers_for_one_label_under_it() {
        let temp_dir = tempfile::tempdir().unwrap();
        let store = CertStore::new(temp_dir.path());
        store.init().await.expect("Init failed");

        let cert = Certificate {
            cert_pem: "CERT".into(),
            key_pem: "KEY".into(),
            domains: vec!["*.example.com".into()],
            expires_at: 4_102_444_800,
            issuer_data: None,
        };
        store.store(&cert).await.expect("Store failed");

        assert!(store.get("*.example.com").await.is_some());
        assert!(store.get("a.example.com").await.is_some());
        assert!(store.get("a.b.example.com").await.is_none());
        assert!(store.get("example.com").await.is_none());
        assert!(store.get("notexample.com").await.is_none());
    }

    #[tokio::test]
    async fn test_store_lifecycle() {
        let temp_dir = tempfile::tempdir().unwrap();

        let store = CertStore::new(temp_dir.path());
        store.init().await.expect("Init failed");
        assert!(
            !temp_dir.path().join("certificates").exists(),
            "empty store init must not create an empty issuer directory"
        );

        let (cert_pem, key_pem) = self_signed_sans(&["a.com", "b.com"]);
        let cert = Certificate {
            cert_pem,
            key_pem,
            domains: vec!["a.com".into(), "b.com".into()],
            expires_at: 1234567890,
            issuer_data: None,
        };

        store.store(&cert).await.expect("Store failed");

        let prod_key = acme_issuer_key(crate::acme::directory::LETS_ENCRYPT_PRODUCTION).unwrap();
        let site_dir = temp_dir
            .path()
            .join("certificates")
            .join(prod_key)
            .join("a.com");
        let metadata_text = std::fs::read_to_string(site_dir.join("a.com.json")).unwrap();
        assert!(
            !metadata_text.contains("PRIVATE KEY"),
            "public leaf metadata must not contain private keys: {metadata_text}"
        );
        let metadata: SiteMetadata = serde_json::from_str(&metadata_text).unwrap();
        assert_eq!(metadata.sans, vec!["a.com", "b.com"]);
        assert_eq!(
            metadata.issuer_data.and_then(|data| data.ca),
            Some(crate::acme::directory::LETS_ENCRYPT_PRODUCTION.to_string())
        );

        // Verify persistence and multi-SAN hydration.
        let store2 = CertStore::new(temp_dir.path());
        store2.init().await.expect("Re-init failed");
        assert!(store2.get("a.com").await.is_some());
        assert!(store2.get("b.com").await.is_some());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            for file in ["a.com.crt", "a.com.key", "a.com.json"] {
                let mode = std::fs::metadata(site_dir.join(file))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600, "{file} must be owner-only");
            }
        }
    }

    #[tokio::test]
    async fn public_leaf_tree_matches_caddy_byte_for_byte_except_indentation() {
        let temp_dir = tempfile::tempdir().unwrap();
        let store = CertStore::new(temp_dir.path());
        store.init().await.expect("Init failed");

        let (cert_pem, key_pem) = self_signed("example.com");
        let issuer_data = crate::acme::AcmeIssuerData {
            url: "https://acme-v02.api.letsencrypt.org/acme/cert/012345".to_string(),
            ca: Some(crate::acme::directory::LETS_ENCRYPT_PRODUCTION.to_string()),
            account: Some("https://acme-v02.api.letsencrypt.org/acme/acct/67890".to_string()),
            renewal_info: None,
        };
        let cert = Certificate {
            cert_pem,
            key_pem,
            domains: vec!["example.com".into()],
            expires_at: 4_102_444_800,
            issuer_data: Some(issuer_data.clone()),
        };
        store.store(&cert).await.expect("Store failed");

        let prod_key = acme_issuer_key(crate::acme::directory::LETS_ENCRYPT_PRODUCTION).unwrap();
        let site_dir = temp_dir
            .path()
            .join("certificates")
            .join(prod_key)
            .join("example.com");
        let mut files: Vec<String> = std::fs::read_dir(&site_dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        files.sort();
        assert_eq!(
            files,
            vec!["example.com.crt", "example.com.json", "example.com.key"]
        );

        let raw_metadata = std::fs::read_to_string(site_dir.join("example.com.json")).unwrap();
        // 🧾 Assert directly on the raw on-disk text so key order is verified
        // without passing through `serde_json::Value`'s sorted `BTreeMap`.
        let expected_pretty = concat!(
            "{\n",
            "  \"sans\": [\n",
            "    \"example.com\"\n",
            "  ],\n",
            "  \"issuer_data\": {\n",
            "    \"url\": \"https://acme-v02.api.letsencrypt.org/acme/cert/012345\",\n",
            "    \"ca\": \"https://acme-v02.api.letsencrypt.org/directory\",\n",
            "    \"account\": \"https://acme-v02.api.letsencrypt.org/acme/acct/67890\"\n",
            "  }\n",
            "}"
        );
        assert_eq!(raw_metadata, expected_pretty);
        let parsed: SiteMetadata = serde_json::from_str(&raw_metadata).unwrap();
        assert_eq!(parsed.issuer_data, Some(issuer_data));
        assert!(!raw_metadata.contains("PRIVATE KEY"));

        // 🧾 Explicit `"url": null` in an imported metadata file deserializes cleanly.
        let with_null_url: SiteMetadata = serde_json::from_str(
            r#"{"sans":["example.com"],"issuer_data":{"url":null,"ca":"https://acme.example/dir"}}"#,
        )
        .unwrap();
        assert_eq!(with_null_url.issuer_data.unwrap().url, "");
    }

    #[tokio::test]
    async fn staging_public_store_files_under_staging_issuer_directory() {
        use crate::auto_https::AutoHttpsConfig;

        let temp_dir = tempfile::tempdir().unwrap();
        let config = AutoHttpsConfig {
            staging: true,
            ..Default::default()
        };
        let store = CertStore::from_auto_https(&config, temp_dir.path());
        store.init().await.expect("Init failed");

        let (cert_pem, key_pem) = self_signed("staging.example.com");
        store
            .store(&Certificate {
                cert_pem,
                key_pem,
                domains: vec!["staging.example.com".into()],
                expires_at: 4_102_444_800,
                issuer_data: None,
            })
            .await
            .expect("Store failed");

        assert_eq!(store.path(), temp_dir.path());
        let staging_key = acme_issuer_key(crate::acme::directory::LETS_ENCRYPT_STAGING).unwrap();
        assert!(
            temp_dir
                .path()
                .join("certificates")
                .join(staging_key)
                .join("staging.example.com/staging.example.com.crt")
                .is_file()
        );
    }

    #[tokio::test]
    async fn dotted_and_underscored_domains_do_not_collide() {
        let temp_dir = tempfile::tempdir().unwrap();
        let store = CertStore::new(temp_dir.path());
        store.init().await.expect("Init failed");

        let (dot_cert, dot_key) = self_signed("example.com");
        let (under_cert, under_key) = self_signed("example_com");
        store
            .store(&Certificate {
                cert_pem: dot_cert.clone(),
                key_pem: dot_key.clone(),
                domains: vec!["example.com".into()],
                expires_at: 4_102_444_800,
                issuer_data: None,
            })
            .await
            .expect("example.com must store");
        store
            .store(&Certificate {
                cert_pem: under_cert.clone(),
                key_pem: under_key.clone(),
                domains: vec!["example_com".into()],
                expires_at: 4_102_444_800,
                issuer_data: None,
            })
            .await
            .expect("example_com must store separately");

        let reloaded = CertStore::new(temp_dir.path());
        reloaded.init().await.expect("Reload failed");
        assert_eq!(
            reloaded.get("example.com").await.unwrap().cert_pem,
            dot_cert
        );
        assert_eq!(
            reloaded.get("example_com").await.unwrap().cert_pem,
            under_cert
        );
    }

    #[tokio::test]
    async fn flat_migration_is_idempotent_preserves_newer_leaf_and_ignores_unrelated_json() {
        let temp_dir = tempfile::tempdir().unwrap();
        let root = temp_dir.path();

        // 🏠 Seed a local leaf under certificates/local/.
        let local_store = CertStore::site_directories(root.join("certificates/local"));
        local_store.init().await.unwrap();
        let (local_cert, local_key) = self_signed("internal.test");
        local_store
            .store(&Certificate {
                cert_pem: local_cert,
                key_pem: local_key,
                domains: vec!["internal.test".into()],
                expires_at: 4_102_444_800,
                issuer_data: None,
            })
            .await
            .unwrap();

        // 📦 Seed a legacy flat public leaf with a bogus expires_at to prove
        // migration reads expiry from the leaf X.509 certificate.
        let (legacy_cert, legacy_key) = self_signed("example.com");
        let expected_expiry = read_leaf(&legacy_cert).unwrap().expires_at;
        let legacy_path = root.join("example_com.json");
        std::fs::write(
            &legacy_path,
            serde_json::to_vec(&serde_json::json!({
                "cert_pem": legacy_cert,
                "key_pem": legacy_key,
                "domains": ["example.com"],
                "expires_at": 123_i64,
            }))
            .unwrap(),
        )
        .unwrap();

        // 🃏 Seed a legacy wildcard flat bundle and invalid/corrupt bundles.
        let (wild_cert, wild_key) = self_signed("*.wild.test");
        std::fs::write(
            root.join("wildcard_wild_test.json"),
            serde_json::to_vec(&serde_json::json!({
                "cert_pem": wild_cert,
                "key_pem": wild_key,
                "domains": ["*.wild.test"],
                "expires_at": 4_102_444_800_i64,
            }))
            .unwrap(),
        )
        .unwrap();
        let corrupt_path = root.join("corrupt.json");
        std::fs::write(&corrupt_path, "{not valid json").unwrap();
        let (mismatch_cert, _) = self_signed("mismatch.test");
        let (_, mismatch_key) = self_signed("other.test");
        let mismatch_path = root.join("mismatch_test.json");
        std::fs::write(
            &mismatch_path,
            serde_json::to_vec(&serde_json::json!({
                "cert_pem": mismatch_cert,
                "key_pem": mismatch_key,
                "domains": ["mismatch.test"],
            }))
            .unwrap(),
        )
        .unwrap();

        // 🙈 Seed an unrelated housekeeping JSON file in the store root.
        let unrelated_path = root.join("custom-state.json");
        std::fs::write(&unrelated_path, r#"{"version":1}"#).unwrap();

        // 🚀 First startup migrates valid legacy leaves without touching unrelated or invalid files.
        let store = CertStore::new(root);
        store.init().await.unwrap();
        assert_eq!(
            store.get("example.com").await.unwrap().expires_at,
            expected_expiry,
            "migrated expiry must come from the leaf X.509 certificate"
        );
        assert!(store.get("*.wild.test").await.is_some());
        assert!(store.get("a.wild.test").await.is_some());
        assert!(store.get("mismatch.test").await.is_none());
        assert!(!legacy_path.exists());
        assert!(root.join("example_com.json.migrated").is_file());
        assert!(root.join("wildcard_wild_test.json.migrated").is_file());
        assert!(corrupt_path.is_file());
        assert!(mismatch_path.is_file());
        assert!(unrelated_path.is_file());
        assert!(!root.join("custom-state.json.migrated").exists());

        let prod_key = acme_issuer_key(crate::acme::directory::LETS_ENCRYPT_PRODUCTION).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let migrated_dir = root
                .join("certificates")
                .join(&prod_key)
                .join("example.com");
            for file in ["example.com.crt", "example.com.key", "example.com.json"] {
                let mode = std::fs::metadata(migrated_dir.join(file))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600, "{file} must remain owner-only");
            }
        }

        let found_crts = collect_with_extension(root, "crt");
        assert_eq!(
            found_crts,
            vec![
                format!("certificates/{prod_key}/example.com/example.com.crt"),
                format!("certificates/{prod_key}/wildcard_.wild.test/wildcard_.wild.test.crt"),
                "certificates/local/internal.test/internal.test.crt".to_string(),
            ]
        );

        let migrated_crt_path = root
            .join("certificates")
            .join(&prod_key)
            .join("example.com/example.com.crt");
        #[cfg(unix)]
        let first_ino = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&migrated_crt_path).unwrap().ino()
        };
        let first_mtime = std::fs::metadata(&migrated_crt_path)
            .unwrap()
            .modified()
            .unwrap();

        // 🔁 Second startup is a no-op.
        let store2 = CertStore::new(root);
        store2.init().await.unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                std::fs::metadata(&migrated_crt_path).unwrap().ino(),
                first_ino
            );
        }
        assert_eq!(
            std::fs::metadata(&migrated_crt_path)
                .unwrap()
                .modified()
                .unwrap(),
            first_mtime
        );

        // 🛡️ Stale flat bundle beside a newer three-file leaf preserves the newer leaf,
        // and a pre-existing `.migrated` file is never overwritten.
        let mut stale_params = rcgen::CertificateParams::new(vec!["renewed.test".into()]).unwrap();
        stale_params.not_before = rcgen::date_time_ymd(2025, 1, 1);
        stale_params.not_after = rcgen::date_time_ymd(2025, 4, 1);
        let stale_key = rcgen::KeyPair::generate().unwrap();
        let stale_cert = stale_params.self_signed(&stale_key).unwrap();

        let mut fresh_params = rcgen::CertificateParams::new(vec!["renewed.test".into()]).unwrap();
        fresh_params.not_before = rcgen::date_time_ymd(2026, 1, 1);
        fresh_params.not_after = rcgen::date_time_ymd(2030, 1, 1);
        let fresh_key = rcgen::KeyPair::generate().unwrap();
        let fresh_cert = fresh_params.self_signed(&fresh_key).unwrap();

        store2
            .store(&Certificate {
                cert_pem: fresh_cert.pem(),
                key_pem: fresh_key.serialize_pem(),
                domains: vec!["renewed.test".into()],
                expires_at: fresh_params.not_after.unix_timestamp(),
                issuer_data: None,
            })
            .await
            .unwrap();
        std::fs::write(root.join("renewed_test.json.migrated"), "prior-backup").unwrap();
        std::fs::write(
            root.join("renewed_test.json"),
            serde_json::to_vec(&serde_json::json!({
                "cert_pem": stale_cert.pem(),
                "key_pem": stale_key.serialize_pem(),
                "domains": ["renewed.test"],
                "expires_at": stale_params.not_after.unix_timestamp(),
            }))
            .unwrap(),
        )
        .unwrap();

        let store3 = CertStore::new(root);
        store3.init().await.unwrap();
        assert_eq!(
            store3.get("renewed.test").await.unwrap().cert_pem,
            fresh_cert.pem(),
            "newer three-file leaf must win over an older leftover flat bundle"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("renewed_test.json.migrated")).unwrap(),
            "prior-backup",
            "existing .migrated backup must never be overwritten"
        );
        assert!(root.join("renewed_test.json.migrated.1").is_file());
    }

    #[tokio::test]
    async fn a_site_directory_holds_the_three_files_caddy_names() {
        let temp_dir = tempfile::tempdir().unwrap();
        let store = CertStore::site_directories(temp_dir.path());
        store.init().await.expect("Init failed");

        let (cert_pem, key_pem) = self_signed("stored_sandbox.test");
        let cert = Certificate {
            cert_pem: cert_pem.clone(),
            key_pem: key_pem.clone(),
            domains: vec!["stored_sandbox.test".into()],
            expires_at: 1234567890,
            issuer_data: None,
        };
        store.store(&cert).await.expect("Store failed");

        let directory = temp_dir.path().join("stored_sandbox.test");
        let mut found: Vec<String> = std::fs::read_dir(&directory)
            .expect("the site directory must exist")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        found.sort();
        assert_eq!(
            found,
            vec![
                "stored_sandbox.test.crt",
                "stored_sandbox.test.json",
                "stored_sandbox.test.key",
            ]
        );

        let metadata = std::fs::read_to_string(directory.join("stored_sandbox.test.json")).unwrap();
        assert!(!metadata.contains("PRIVATE KEY"));
        assert!(metadata.contains(r#""sans""#));
        assert!(metadata.contains(r#""issuer_data": null"#));

        let reloaded = CertStore::site_directories(temp_dir.path());
        reloaded.init().await.expect("Re-init failed");
        let restored = reloaded
            .get("stored_sandbox.test")
            .await
            .expect("the stored certificate must hydrate");
        assert_eq!(restored.cert_pem, cert_pem);
        assert_eq!(restored.key_pem, key_pem);
        assert_eq!(restored.domains, vec!["stored_sandbox.test".to_string()]);
        assert_ne!(restored.expires_at, 1234567890);
    }

    #[tokio::test]
    async fn a_mismatched_chain_and_key_are_not_loaded() {
        let temp_dir = tempfile::tempdir().unwrap();
        let store = CertStore::site_directories(temp_dir.path());
        store.init().await.expect("Init failed");

        let (cert_pem, _) = self_signed("mixed.test");
        let (_, other_key) = self_signed("other.test");
        let cert = Certificate {
            cert_pem,
            key_pem: other_key,
            domains: vec!["mixed.test".into()],
            expires_at: 1234567890,
            issuer_data: None,
        };
        store.store(&cert).await.expect("Store failed");

        let reloaded = CertStore::site_directories(temp_dir.path());
        reloaded.init().await.expect("Re-init failed");
        assert!(reloaded.get("mixed.test").await.is_none());
    }

    #[tokio::test]
    async fn a_wildcard_and_a_lookalike_hostname_may_not_share_a_directory() {
        let temp_dir = tempfile::tempdir().unwrap();
        let store = CertStore::site_directories(temp_dir.path());
        store.init().await.expect("Init failed");

        let (cert_pem, key_pem) = self_signed("*.example.com");
        store
            .store(&Certificate {
                cert_pem: cert_pem.clone(),
                key_pem: key_pem.clone(),
                domains: vec!["*.example.com".into()],
                expires_at: 1234567890,
                issuer_data: None,
            })
            .await
            .expect("the wildcard itself stores");

        let error = store
            .store(&Certificate {
                cert_pem,
                key_pem,
                domains: vec!["wildcard_.example.com".into()],
                expires_at: 1234567890,
                issuer_data: None,
            })
            .await
            .expect_err("a collision must be refused");

        let message = format!("{error}");
        assert!(message.contains("wildcard_.example.com"), "{message}");
        assert!(message.contains("*.example.com"), "{message}");
    }

    /// 🛡️ A site directory whose metadata claims a different primary domain is
    /// refused on load so `remove` can never delete another site's files.
    #[tokio::test]
    async fn mismatched_metadata_primary_domain_is_rejected() {
        let temp_dir = tempfile::tempdir().unwrap();
        let site_dir = temp_dir.path().join("foo.example.com");
        std::fs::create_dir_all(&site_dir).unwrap();
        let (cert_pem, key_pem) = self_signed("bar.example.com");
        std::fs::write(site_dir.join("foo.example.com.crt"), cert_pem).unwrap();
        std::fs::write(site_dir.join("foo.example.com.key"), key_pem).unwrap();
        std::fs::write(
            site_dir.join("foo.example.com.json"),
            r#"{"sans":["bar.example.com"],"issuer_data":null}"#,
        )
        .unwrap();

        let store = CertStore::site_directories(temp_dir.path());
        store.init().await.unwrap();
        assert!(store.get("bar.example.com").await.is_none());
        assert!(store.get("foo.example.com").await.is_none());
    }

    #[tokio::test]
    async fn unwritable_certificates_dir_keeps_flat_file_and_serves_from_memory() {
        let temp_dir = tempfile::tempdir().unwrap();
        let root = temp_dir.path();
        // 🚫 Blocking the target site directory with a regular file fails identically
        // for root and non-root while letting `load_site_directories` read the parent.
        let prod_key = acme_issuer_key(crate::acme::directory::LETS_ENCRYPT_PRODUCTION).unwrap();
        let issuer_dir = root.join("certificates").join(prod_key);
        std::fs::create_dir_all(&issuer_dir).unwrap();
        std::fs::write(issuer_dir.join("readonly.example"), "not-a-directory").unwrap();

        let (cert_pem, key_pem) = self_signed("readonly.example");
        let legacy_path = root.join("readonly_example.json");
        std::fs::write(
            &legacy_path,
            serde_json::to_vec(&serde_json::json!({
                "cert_pem": cert_pem,
                "key_pem": key_pem,
                "domains": ["readonly.example"],
                "expires_at": 4_102_444_800_i64,
            }))
            .unwrap(),
        )
        .unwrap();

        let store = CertStore::new(root);
        store.init().await.unwrap();
        assert!(
            store.get("readonly.example").await.is_some(),
            "legacy cert must still serve from memory when migration cannot write"
        );
        assert!(
            legacy_path.is_file(),
            "legacy flat file must stay intact when migration write fails"
        );
        assert!(!root.join("readonly_example.json.migrated").exists());
    }

    #[test]
    fn storage_safe_key_and_acme_issuer_key_follow_certmagic() {
        assert_eq!(storage_safe_key("example.com"), "example.com");
        assert_eq!(storage_safe_key("example_com"), "example_com");
        assert_ne!(
            storage_safe_key("example.com"),
            storage_safe_key("example_com")
        );
        assert_eq!(
            storage_safe_key("*.Wildcard.Test"),
            "wildcard_.wildcard.test"
        );
        assert_eq!(storage_safe_key("a b+c:d"), "a_b_plus_c-d");
        assert_eq!(
            acme_issuer_key("https://acme-v02.api.letsencrypt.org/directory").unwrap(),
            format!(
                "acme-v02.api.letsencrypt.org-directory-{}",
                short_sha256_hex("https://acme-v02.api.letsencrypt.org/directory")
            )
        );
        assert_eq!(
            acme_issuer_key("https://acme-staging-v02.api.letsencrypt.org/directory").unwrap(),
            format!(
                "acme-staging-v02.api.letsencrypt.org-directory-{}",
                short_sha256_hex("https://acme-staging-v02.api.letsencrypt.org/directory")
            )
        );
        assert_eq!(
            acme_issuer_key("HTTPS://ACME.Internal:14000/dir/").unwrap(),
            format!(
                "acme.internal-14000-dir-{}",
                short_sha256_hex("https://acme.internal:14000/dir/")
            )
        );
        // 🔐 Userinfo must be stripped even when URI parsing fails (e.g. spaces).
        let unparseable =
            acme_issuer_key("https://user:secret@acme.example/dir with space").unwrap();
        assert!(!unparseable.contains("user"), "{unparseable}");
        assert!(!unparseable.contains("secret"), "{unparseable}");
        assert_eq!(
            unparseable,
            format!(
                "acme.example-dir_with_space-{}",
                short_sha256_hex("https://acme.example/dir with space")
            )
        );
        assert_eq!(
            acme_issuer_key("https://user:pass@acme.example/directory").unwrap(),
            acme_issuer_key("https://acme.example/directory").unwrap()
        );
        assert!(acme_issuer_key("").is_err());
        assert!(acme_issuer_key(".!.").is_err());
        assert!(acme_issuer_key("..").is_err());
        assert!(validated_safe_key("").is_err());
        assert!(validated_safe_key("..").is_err());
        assert!(validated_safe_key(".!.").is_err());
    }

    #[test]
    fn acme_issuer_key_distinguishes_slash_and_hyphen_paths() {
        let slash = acme_issuer_key("https://acme.example/a/b").unwrap();
        let hyphen = acme_issuer_key("https://acme.example/a-b").unwrap();
        assert_ne!(slash, hyphen, "distinct ACME paths must not collide");

        for key in [&slash, &hyphen] {
            let suffix = key
                .strip_prefix("acme.example-a-b-")
                .expect("readable prefix with hash suffix");
            assert_eq!(suffix.len(), 16, "suffix must be 16 hex chars: {key}");
            assert!(
                suffix
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                "suffix must be lowercase hex: {key}"
            );
            assert!(!key.contains('/') && !key.contains('\\') && !key.contains(".."));
        }

        // Credentials never enter either the prefix or the hash suffix.
        assert_eq!(
            acme_issuer_key("https://user:pass@acme.example/a/b").unwrap(),
            slash
        );
        assert!(!slash.contains("user") && !slash.contains("pass"));

        // Scheme, trailing slash, and query differences stay distinct.
        assert_ne!(
            acme_issuer_key("http://acme.example/directory").unwrap(),
            acme_issuer_key("https://acme.example/directory").unwrap()
        );
        assert_ne!(
            acme_issuer_key("https://acme.example/dir").unwrap(),
            acme_issuer_key("https://acme.example/dir/").unwrap()
        );
        assert_ne!(
            acme_issuer_key("https://acme.example/dir?v=1").unwrap(),
            acme_issuer_key("https://acme.example/dir?v=2").unwrap()
        );

        // Unparseable URLs also keep slash vs hyphen distinct and strip credentials.
        let raw_slash = acme_issuer_key("https://user:secret@acme.example/a/b with space").unwrap();
        let raw_hyphen =
            acme_issuer_key("https://user:secret@acme.example/a-b with space").unwrap();
        assert_ne!(raw_slash, raw_hyphen);
        assert_eq!(
            raw_slash,
            acme_issuer_key("https://acme.example/a/b with space").unwrap()
        );
        assert!(!raw_slash.contains("user") && !raw_slash.contains("secret"));
        assert!(!raw_hyphen.contains("user") && !raw_hyphen.contains("secret"));
    }

    #[tokio::test]
    async fn export_path_unset_leaves_store_tree_unchanged() {
        let root = tempfile::tempdir().unwrap();
        let store = CertStore::new(root.path());
        store.init().await.unwrap();

        let (cert_pem, key_pem) = self_signed("quiet.example");
        store
            .store(&Certificate {
                cert_pem,
                key_pem,
                domains: vec!["quiet.example".to_string()],
                expires_at: 4_000_000_000,
                issuer_data: None,
            })
            .await
            .unwrap();

        let prod_key = acme_issuer_key(crate::acme::directory::LETS_ENCRYPT_PRODUCTION).unwrap();
        assert!(collect_with_extension(root.path(), "pem").is_empty());
        assert_eq!(
            collect_with_extension(root.path(), "crt"),
            vec![format!(
                "certificates/{prod_key}/quiet.example/quiet.example.crt"
            )]
        );
        store.remove("quiet.example").await.unwrap();
        assert!(collect_with_extension(root.path(), "crt").is_empty());
    }

    #[tokio::test]
    async fn export_path_writes_modes_handles_wildcards_and_cleans_up_on_remove() {
        let store_dir = tempfile::tempdir().unwrap();
        let export_dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = export_dir.path().join("wildcard_.example.com");
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let store = CertStore::new(store_dir.path())
            .with_export_path(Some(export_dir.path().to_path_buf()));
        store.init().await.unwrap();

        let (cert_pem, key_pem) = self_signed("*.example.com");
        store
            .store(&Certificate {
                cert_pem: cert_pem.clone(),
                key_pem: key_pem.clone(),
                domains: vec!["*.example.com".to_string()],
                expires_at: 4_000_000_000,
                issuer_data: None,
            })
            .await
            .unwrap();

        let domain_dir = export_dir.path().join("wildcard_.example.com");
        let chain_path = domain_dir.join("fullchain.pem");
        let key_path = domain_dir.join("privkey.pem");
        assert!(chain_path.is_file());
        assert!(key_path.is_file());
        assert!(
            !std::fs::symlink_metadata(&chain_path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            !std::fs::symlink_metadata(&key_path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read_to_string(&chain_path).unwrap(), cert_pem);
        assert_eq!(std::fs::read_to_string(&key_path).unwrap(), key_pem);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&chain_path).unwrap().permissions().mode() & 0o777,
                0o644
            );
            assert_eq!(
                std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            // Export directory permissions stay separate from the 0o700 TLS store.
            assert_eq!(
                std::fs::metadata(store_dir.path())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            let certs_dir = store_dir.path().join("certificates");
            assert_eq!(
                std::fs::metadata(&certs_dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            let prod_key =
                acme_issuer_key(crate::acme::directory::LETS_ENCRYPT_PRODUCTION).unwrap();
            let issuer_dir = certs_dir.join(prod_key);
            assert_eq!(
                std::fs::metadata(&issuer_dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                std::fs::metadata(issuer_dir.join("wildcard_.example.com"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            assert_eq!(
                std::fs::metadata(&domain_dir).unwrap().permissions().mode() & 0o777,
                0o755
            );
        }

        store.remove("*.example.com").await.unwrap();
        assert!(!domain_dir.exists());
    }

    #[tokio::test]
    async fn export_path_replaces_atomically_under_concurrent_readers() {
        let store_dir = tempfile::tempdir().unwrap();
        let export_dir = tempfile::tempdir().unwrap();
        let store = CertStore::new(store_dir.path())
            .with_export_path(Some(export_dir.path().to_path_buf()));
        store.init().await.unwrap();

        let pair_a = self_signed("rotate.example");
        let pair_b = self_signed("rotate.example");
        store
            .store(&Certificate {
                cert_pem: pair_a.0.clone(),
                key_pem: pair_a.1.clone(),
                domains: vec!["rotate.example".to_string()],
                expires_at: 4_000_000_000,
                issuer_data: None,
            })
            .await
            .unwrap();

        let domain_dir = export_dir.path().join("rotate.example");
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut readers = Vec::new();
        for _ in 0..4 {
            let stop = Arc::clone(&stop);
            let chain_path = domain_dir.join("fullchain.pem");
            let key_path = domain_dir.join("privkey.pem");
            let valid_chains = [pair_a.0.clone(), pair_b.0.clone()];
            let valid_keys = [pair_a.1.clone(), pair_b.1.clone()];
            readers.push(std::thread::spawn(move || {
                let mut reads = 0usize;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let chain = std::fs::read_to_string(&chain_path).unwrap();
                    let key = std::fs::read_to_string(&key_path).unwrap();
                    assert!(
                        valid_chains.contains(&chain),
                        "observed torn or unexpected fullchain.pem ({} bytes)",
                        chain.len()
                    );
                    assert!(
                        valid_keys.contains(&key),
                        "observed torn or unexpected privkey.pem ({} bytes)",
                        key.len()
                    );
                    reads += 1;
                }
                reads
            }));
        }

        for round in 0..60 {
            let (cert_pem, key_pem) = if round % 2 == 0 { &pair_b } else { &pair_a };
            store
                .store(&Certificate {
                    cert_pem: cert_pem.clone(),
                    key_pem: key_pem.clone(),
                    domains: vec!["rotate.example".to_string()],
                    expires_at: 4_000_000_000,
                    issuer_data: None,
                })
                .await
                .unwrap();
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for reader in readers {
            assert!(reader.join().unwrap() > 0);
        }

        let leftovers: Vec<_> = std::fs::read_dir(&domain_dir)
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }

    #[tokio::test]
    async fn export_path_hydrates_legacy_migration_and_is_idempotent() {
        let store_dir = tempfile::tempdir().unwrap();
        let export_dir = tempfile::tempdir().unwrap();
        let (cert_pem, key_pem) = self_signed("migrated.example");
        std::fs::write(
            store_dir.path().join("migrated_example.json"),
            serde_json::to_vec(&serde_json::json!({
                "cert_pem": cert_pem,
                "key_pem": key_pem,
                "domains": ["migrated.example"],
                "expires_at": 4_000_000_000i64,
            }))
            .unwrap(),
        )
        .unwrap();

        let store = CertStore::new(store_dir.path())
            .with_export_path(Some(export_dir.path().to_path_buf()));
        store.init().await.unwrap();

        let chain_path = export_dir.path().join("migrated.example/fullchain.pem");
        let key_path = export_dir.path().join("migrated.example/privkey.pem");
        assert_eq!(std::fs::read_to_string(&chain_path).unwrap(), cert_pem);
        assert_eq!(std::fs::read_to_string(&key_path).unwrap(), key_pem);

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let chain_meta_before = std::fs::metadata(&chain_path).unwrap();
            let key_meta_before = std::fs::metadata(&key_path).unwrap();

            let store2 = CertStore::new(store_dir.path())
                .with_export_path(Some(export_dir.path().to_path_buf()));
            store2.init().await.unwrap();

            let chain_meta_after = std::fs::metadata(&chain_path).unwrap();
            let key_meta_after = std::fs::metadata(&key_path).unwrap();
            assert_eq!(chain_meta_before.ino(), chain_meta_after.ino());
            assert_eq!(chain_meta_before.mtime(), chain_meta_after.mtime());
            assert_eq!(key_meta_before.ino(), key_meta_after.ino());
            assert_eq!(key_meta_before.mtime(), key_meta_after.mtime());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn export_path_refuses_symlinks_on_store_and_unlinks_without_following_on_remove() {
        let store_dir = tempfile::tempdir().unwrap();
        let export_dir = tempfile::tempdir().unwrap();
        let victim_dir = tempfile::tempdir().unwrap();
        let victim_file = victim_dir.path().join("keep.txt");
        std::fs::write(&victim_file, "untouched").unwrap();

        let link_path = export_dir.path().join("evil.example");
        std::os::unix::fs::symlink(victim_dir.path(), &link_path).unwrap();

        let store = CertStore::new(store_dir.path())
            .with_export_path(Some(export_dir.path().to_path_buf()));
        store.init().await.unwrap();

        let (cert_pem, key_pem) = self_signed("evil.example");
        let err = store
            .store(&Certificate {
                cert_pem: cert_pem.clone(),
                key_pem: key_pem.clone(),
                domains: vec!["evil.example".to_string()],
                expires_at: 4_000_000_000,
                issuer_data: None,
            })
            .await
            .expect_err("symlink export directory must be refused");
        assert!(err.to_string().contains("symlink"), "{err}");
        assert!(!victim_dir.path().join("privkey.pem").exists());
        assert!(!victim_dir.path().join("fullchain.pem").exists());

        // 🧹 Direct removal of a certificate whose export path is a symlink must
        // remove only the symlink and leave the target directory untouched.
        remove_exported_pair(export_dir.path(), "evil.example")
            .await
            .unwrap();
        assert!(std::fs::symlink_metadata(&link_path).is_err());
        assert!(victim_file.is_file());
        assert_eq!(std::fs::read_to_string(&victim_file).unwrap(), "untouched");

        // 🛡️ A symlinked export root (including with a trailing slash) must be
        // refused during both publish and removal without touching the target.
        let root_link_parent = tempfile::tempdir().unwrap();
        let root_victim = tempfile::tempdir().unwrap();
        let victim_domain_dir = root_victim.path().join("victim.example");
        std::fs::create_dir_all(&victim_domain_dir).unwrap();
        std::fs::write(victim_domain_dir.join("keep.pem"), "stay").unwrap();
        let root_link = root_link_parent.path().join("export-link");
        std::os::unix::fs::symlink(root_victim.path(), &root_link).unwrap();
        let root_link_with_slash = PathBuf::from(format!("{}/", root_link.display()));

        assert!(
            publish_exported_pair(
                &root_link_with_slash,
                "victim.example",
                &Certificate {
                    cert_pem,
                    key_pem,
                    domains: vec!["victim.example".to_string()],
                    expires_at: 4_000_000_000,
                    issuer_data: None,
                },
            )
            .await
            .is_err()
        );
        assert!(
            remove_exported_pair(&root_link_with_slash, "victim.example")
                .await
                .is_err()
        );
        assert!(victim_domain_dir.join("keep.pem").is_file());
    }

    /// 🏛️ Multi-issuer public stores isolate certificates per ACME directory URL
    /// and ignore leaves issued by a previously configured authority for a site.
    #[tokio::test]
    async fn multi_issuer_store_isolates_directories_and_respects_active_ca() {
        let dir = tempfile::tempdir().unwrap();
        let ca_a = "https://acme-a.sandbox.test/directory";
        let ca_b = "https://acme-b.sandbox.test/directory";
        let (cert_pem, key_pem) = self_signed("alpha.sandbox.test");

        let mut config = crate::auto_https::AutoHttpsConfig {
            acme_ca: Some(ca_a.to_string()),
            ..Default::default()
        };
        config.site_issuers.insert(
            "beta.sandbox.test".to_string(),
            crate::auto_https::SiteAcmeIssuerConfig {
                directory_url: ca_b.to_string(),
                email: None,
                eab: None,
                ca_roots: Vec::new(),
                preferred_chains: None,
            },
        );

        let store = CertStore::from_auto_https(&config, dir.path());
        store.init().await.unwrap();
        store
            .store(&Certificate {
                cert_pem: cert_pem.clone(),
                key_pem: key_pem.clone(),
                domains: vec!["alpha.sandbox.test".to_string()],
                expires_at: 4_000_000_000,
                issuer_data: Some(crate::acme::AcmeIssuerData::for_authority(ca_a)),
            })
            .await
            .unwrap();
        let (beta_cert, beta_key) = self_signed("beta.sandbox.test");
        store
            .store(&Certificate {
                cert_pem: beta_cert,
                key_pem: beta_key,
                domains: vec!["beta.sandbox.test".to_string()],
                expires_at: 4_000_000_000,
                issuer_data: Some(crate::acme::AcmeIssuerData::for_authority(ca_b)),
            })
            .await
            .unwrap();

        let key_a = acme_issuer_key(ca_a).unwrap();
        let key_b = acme_issuer_key(ca_b).unwrap();
        assert!(
            dir.path()
                .join("certificates")
                .join(&key_a)
                .join("alpha.sandbox.test/alpha.sandbox.test.crt")
                .is_file()
        );
        assert!(
            dir.path()
                .join("certificates")
                .join(&key_b)
                .join("beta.sandbox.test/beta.sandbox.test.crt")
                .is_file()
        );

        // Switching `alpha.sandbox.test` to `ca_b` must not hydrate its old `ca_a` leaf.
        let mut switched = config;
        switched.site_issuers.insert(
            "alpha.sandbox.test".to_string(),
            crate::auto_https::SiteAcmeIssuerConfig {
                directory_url: ca_b.to_string(),
                email: None,
                eab: None,
                ca_roots: Vec::new(),
                preferred_chains: None,
            },
        );
        let reloaded = CertStore::from_auto_https(&switched, dir.path());
        reloaded.init().await.unwrap();
        assert!(reloaded.get("alpha.sandbox.test").await.is_none());
        assert!(reloaded.get("beta.sandbox.test").await.is_some());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn init_tightens_existing_store_dirs_to_0700_and_skips_symlinks() {
        use std::os::unix::fs::PermissionsExt;

        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("store");
        let prod_key = acme_issuer_key(crate::acme::directory::LETS_ENCRYPT_PRODUCTION).unwrap();
        let certs_dir = root.join("certificates");
        let issuer_dir = certs_dir.join(&prod_key);
        let site_dir = issuer_dir.join("legacy.example");
        let acme_dir = root.join("acme");
        let acme_issuer_dir = acme_dir.join(&prod_key);
        std::fs::create_dir_all(&site_dir).unwrap();
        std::fs::create_dir_all(&acme_issuer_dir).unwrap();

        let target = outer.path().join("outside-target");
        std::fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&target, issuer_dir.join("linked.example")).unwrap();
        std::os::unix::fs::symlink(&target, acme_dir.join("linked-issuer")).unwrap();

        for dir in [
            outer.path(),
            &root,
            &certs_dir,
            &issuer_dir,
            &site_dir,
            &acme_dir,
            &acme_issuer_dir,
            &target,
        ] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let store = CertStore::new(&root);
        store.init().await.unwrap();

        let mode = |p: &Path| std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(outer.path()), 0o755);
        assert_eq!(mode(&target), 0o755);
        assert_eq!(mode(&root), 0o700);
        assert_eq!(mode(&certs_dir), 0o700);
        assert_eq!(mode(&issuer_dir), 0o700);
        assert_eq!(mode(&site_dir), 0o700);
        assert_eq!(mode(&acme_dir), 0o700);
        assert_eq!(mode(&acme_issuer_dir), 0o700);
    }

    // MARK: - ACME Renewal Information (ARI) storage and scheduling tests

    fn fresh_90d_cert(domain: &str, renewal_info: Option<serde_json::Value>) -> Certificate {
        let now = std::time::SystemTime::now();
        let now_epoch = now.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let mut params = rcgen::CertificateParams::new(vec![domain.to_string()]).unwrap();
        params.not_before = now.into();
        params.not_after = (now + std::time::Duration::from_secs(90 * 86_400)).into();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        Certificate {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            domains: vec![domain.to_string()],
            expires_at: now_epoch + 90 * 86_400,
            issuer_data: Some(crate::acme::AcmeIssuerData {
                url: "https://acme.example.test/cert/1".to_string(),
                ca: Some(crate::acme::directory::LETS_ENCRYPT_PRODUCTION.to_string()),
                account: Some("https://acme.example.test/acct/1".to_string()),
                renewal_info,
            }),
        }
    }

    /// ⏰ Early revocation: a freshly issued 90-day certificate whose ARI
    /// `suggestedWindow.start <= now` triggers renewal well before
    /// `renewal_window_ratio` (30 days remaining).
    #[tokio::test]
    async fn ari_early_revocation_triggers_renewal_on_fresh_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let now_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let store = CertStore::new(dir.path());
        store.init().await.unwrap();

        let cert = fresh_90d_cert("revoked.example", None);
        store.store(&cert).await.unwrap();
        assert!(!cert.needs_renewal(crate::acme::DEFAULT_RENEWAL_WINDOW_RATIO));
        assert!(store.get_needing_renewal().await.is_empty());

        let urgent = serde_json::json!({
            "suggestedWindow": {
                "start": crate::acme::ari::format_rfc3339_utc(now_epoch - 600),
                "end": crate::acme::ari::format_rfc3339_utc(now_epoch + 600),
            },
            "_uniqueIdentifier": "aki.serial",
            "_selectedTime": crate::acme::ari::format_rfc3339_utc(now_epoch),
            "_retryAfter": crate::acme::ari::format_rfc3339_utc(now_epoch + 3600),
        });
        assert!(
            store
                .update_renewal_info("revoked.example", &cert.cert_pem, Some(urgent))
                .await
                .unwrap()
        );
        assert!(!store.has_valid("revoked.example").await);
        let due = store.get_needing_renewal().await;
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].domains, vec!["revoked.example".to_string()]);
    }

    /// 💾 Local metadata-only `update_renewal_info` updates `<site>.json` and
    /// leaves `.crt` and `.key` untouched; storing a replacement cert with
    /// `renewal_info: None` clears it on disk and in cache.
    #[tokio::test]
    async fn ari_update_renewal_info_local_disk_is_metadata_only() {
        let dir = tempfile::tempdir().unwrap();
        let store = CertStore::new(dir.path());
        store.init().await.unwrap();

        let cert = fresh_90d_cert("meta.example", None);
        store.store(&cert).await.unwrap();

        let issuer_key = acme_issuer_key(crate::acme::directory::LETS_ENCRYPT_PRODUCTION).unwrap();
        let site_dir = dir
            .path()
            .join("certificates")
            .join(issuer_key)
            .join("meta.example");
        let crt_path = site_dir.join("meta.example.crt");
        let key_path = site_dir.join("meta.example.key");
        let json_path = site_dir.join("meta.example.json");

        let crt_before = std::fs::read(&crt_path).unwrap();
        let key_before = std::fs::read(&key_path).unwrap();
        let crt_mtime_before = std::fs::metadata(&crt_path).unwrap().modified().unwrap();
        let key_mtime_before = std::fs::metadata(&key_path).unwrap().modified().unwrap();

        let ari_json = serde_json::json!({
            "suggestedWindow": {
                "start": "2030-01-01T00:00:00Z",
                "end": "2030-01-02T00:00:00Z",
            },
            "explanationURL": "https://ca.example/ari",
            "_uniqueIdentifier": "aki.serial",
            "_selectedTime": "2030-01-01T12:00:00Z",
            "_retryAfter": "2029-12-31T18:00:00Z",
        });
        assert!(
            store
                .update_renewal_info("meta.example", &cert.cert_pem, Some(ari_json.clone()))
                .await
                .unwrap()
        );

        assert_eq!(std::fs::read(&crt_path).unwrap(), crt_before);
        assert_eq!(std::fs::read(&key_path).unwrap(), key_before);
        assert_eq!(
            std::fs::metadata(&crt_path).unwrap().modified().unwrap(),
            crt_mtime_before
        );
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().modified().unwrap(),
            key_mtime_before
        );

        // Reload from disk and verify `<site>.json` round-trips intact.
        let reloaded = CertStore::new(dir.path());
        reloaded.init().await.unwrap();
        let loaded = reloaded.get("meta.example").await.expect("reloaded cert");
        assert_eq!(
            loaded
                .issuer_data
                .as_ref()
                .and_then(|d| d.renewal_info.clone()),
            Some(ari_json)
        );

        // Storing a replacement cert resets `renewal_info` to None.
        let replacement = fresh_90d_cert("meta.example", None);
        reloaded.store(&replacement).await.unwrap();
        let raw_json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&json_path).unwrap()).unwrap();
        assert!(raw_json["issuer_data"].get("renewal_info").is_none());

        // Stale `expected_cert_pem` must be rejected without touching the newer cert.
        let stale_ari = serde_json::json!({
            "suggestedWindow": {
                "start": "2028-01-01T00:00:00Z",
                "end": "2028-01-02T00:00:00Z",
            },
            "_uniqueIdentifier": "stale.cert",
        });
        assert!(
            !reloaded
                .update_renewal_info("meta.example", &cert.cert_pem, Some(stale_ari))
                .await
                .unwrap()
        );
        let after_stale = reloaded.get("meta.example").await.unwrap();
        assert!(
            after_stale
                .issuer_data
                .as_ref()
                .and_then(|d| d.renewal_info.as_ref())
                .is_none(),
            "stale ARI update must not overwrite replacement cert metadata"
        );
    }

    /// ☁️ Remote `update_renewal_info` PUTs ONLY `<site>.json` and never
    /// rewrites `.crt` or `.key` on the `StorageBackend`.
    #[tokio::test]
    async fn ari_update_renewal_info_remote_backend_writes_only_json() {
        use crate::storage::{
            ListPage, LockReleaser, StorageBackend, StorageError, StorageFuture, StorageLock,
        };

        #[derive(Debug, Default)]
        struct RecordingMemoryBackend {
            data: std::sync::Arc<parking_lot::Mutex<HashMap<String, Vec<u8>>>>,
            puts: std::sync::Arc<parking_lot::Mutex<Vec<String>>>,
        }
        impl LockReleaser for RecordingMemoryBackend {
            fn release<'a>(
                &'a self,
                _name: &'a str,
                _token: &'a str,
            ) -> StorageFuture<'a, Result<(), StorageError>> {
                Box::pin(async { Ok(()) })
            }
            fn refresh<'a>(
                &'a self,
                _name: &'a str,
                _token: &'a str,
                _ttl: std::time::Duration,
            ) -> StorageFuture<'a, Result<bool, StorageError>> {
                Box::pin(async { Ok(true) })
            }
        }
        impl StorageBackend for RecordingMemoryBackend {
            fn is_remote(&self) -> bool {
                true
            }
            fn backend_name(&self) -> &'static str {
                "memory-recording"
            }
            fn get<'a>(
                &'a self,
                key: &'a str,
            ) -> StorageFuture<'a, Result<Option<Vec<u8>>, StorageError>> {
                let value = self.data.lock().get(key).cloned();
                Box::pin(async move { Ok(value) })
            }
            fn put<'a>(
                &'a self,
                key: &'a str,
                value: Vec<u8>,
            ) -> StorageFuture<'a, Result<(), StorageError>> {
                self.puts.lock().push(key.to_string());
                self.data.lock().insert(key.to_string(), value);
                Box::pin(async { Ok(()) })
            }
            fn delete<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Result<(), StorageError>> {
                self.data.lock().remove(key);
                Box::pin(async { Ok(()) })
            }
            fn list<'a>(
                &'a self,
                prefix: &'a str,
                _page_size: usize,
                _cursor: Option<&'a str>,
            ) -> StorageFuture<'a, Result<ListPage, StorageError>> {
                let mut keys: Vec<String> = self
                    .data
                    .lock()
                    .keys()
                    .filter(|k| k.starts_with(prefix))
                    .cloned()
                    .collect();
                keys.sort();
                Box::pin(async move {
                    Ok(ListPage {
                        keys,
                        next_cursor: None,
                    })
                })
            }
            fn lock<'a>(
                &'a self,
                name: &'a str,
                ttl: std::time::Duration,
            ) -> StorageFuture<'a, Result<StorageLock, StorageError>> {
                let releaser = Arc::new(Self {
                    data: Arc::clone(&self.data),
                    puts: Arc::clone(&self.puts),
                });
                let name = name.to_string();
                Box::pin(
                    async move { Ok(StorageLock::new(releaser, name, "tok".to_string(), ttl)) },
                )
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let backend = Arc::new(RecordingMemoryBackend::default());
        let store = CertStore::new(dir.path()).with_remote_storage(
            Arc::clone(&backend) as Arc<dyn StorageBackend>,
            "certificates",
        );
        store.init().await.unwrap();

        let cert = fresh_90d_cert("remote.example", None);
        store.store(&cert).await.unwrap();
        backend.puts.lock().clear();

        let ari_json = serde_json::json!({
            "suggestedWindow": {
                "start": "2030-02-01T00:00:00Z",
                "end": "2030-02-02T00:00:00Z",
            },
            "_uniqueIdentifier": "aki.serial",
            "_selectedTime": "2030-02-01T06:00:00Z",
            "_retryAfter": "2030-01-31T18:00:00Z",
        });
        assert!(
            store
                .update_renewal_info("remote.example", &cert.cert_pem, Some(ari_json.clone()))
                .await
                .unwrap()
        );

        let recorded_puts = backend.puts.lock().clone();
        assert_eq!(
            recorded_puts.len(),
            1,
            "expected only metadata JSON PUT: {recorded_puts:?}"
        );
        assert!(
            recorded_puts[0].ends_with("/remote.example/remote.example.json"),
            "unexpected key: {}",
            recorded_puts[0]
        );

        // Reload from remote storage and confirm round-trip.
        let reloaded = CertStore::new(dir.path()).with_remote_storage(
            Arc::clone(&backend) as Arc<dyn StorageBackend>,
            "certificates",
        );
        reloaded.init().await.unwrap();
        let loaded = reloaded.get("remote.example").await.expect("remote cert");
        assert_eq!(
            loaded
                .issuer_data
                .as_ref()
                .and_then(|d| d.renewal_info.clone()),
            Some(ari_json.clone())
        );

        // Simulate a concurrent replacement written directly to remote storage;
        // stale `expected_cert_pem` must return Ok(false) with zero PUTs.
        backend.puts.lock().clear();
        let replacement = fresh_90d_cert("remote.example", None);
        let issuer_key = acme_issuer_key(crate::acme::directory::LETS_ENCRYPT_PRODUCTION).unwrap();
        backend.data.lock().insert(
            format!("certificates/{issuer_key}/remote.example/remote.example.crt"),
            replacement.cert_pem.clone().into_bytes(),
        );
        assert!(
            !reloaded
                .update_renewal_info(
                    "remote.example",
                    &cert.cert_pem,
                    Some(serde_json::json!({
                        "suggestedWindow": {
                            "start": "2028-01-01T00:00:00Z",
                            "end": "2028-01-02T00:00:00Z",
                        },
                        "_uniqueIdentifier": "stale.remote",
                    }))
                )
                .await
                .unwrap()
        );
        assert!(
            backend.puts.lock().is_empty(),
            "stale remote ARI update must not PUT metadata"
        );
        assert_eq!(
            reloaded
                .get("remote.example")
                .await
                .unwrap()
                .issuer_data
                .and_then(|d| d.renewal_info),
            Some(ari_json)
        );
    }
}
