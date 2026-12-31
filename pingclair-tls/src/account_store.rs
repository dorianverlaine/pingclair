// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! ACME Account Credential Persistence
//!
//! 🔑 Stores the ACME account credentials (account URL + private key) on disk
//! keyed per ACME directory URL so pointing at staging or a private CA never
//! reuses another authority's account.
//!
//! **Layout:**
//! - Per-directory: `<tls_store>/acme/<issuer_key>/account.json`
//! - Legacy read fallback (only when the per-directory file is absent):
//!   - Let's Encrypt Production: `<tls_store>/acme/account.json`
//!   - Let's Encrypt Staging: `<tls_store>/acme/account.staging.json`
//!
//! Every credentials file contains the account private key and is written with
//! mode 0600 on Unix.

use std::path::{Path, PathBuf};

// MARK: - Paths

/// Returns the per-directory account credentials file for `directory_url`.
pub fn credentials_path_for_directory(
    store_root: &Path,
    directory_url: &str,
) -> Result<PathBuf, crate::cert_store::CertStoreError> {
    let issuer_key = crate::cert_store::acme_issuer_key(directory_url)?;
    Ok(store_root
        .join("acme")
        .join(issuer_key)
        .join("account.json"))
}

/// Returns the legacy flat credentials path for Let's Encrypt production or staging.
fn legacy_credentials_path(store_root: &Path, directory_url: &str) -> Option<PathBuf> {
    if directory_url == crate::acme::directory::LETS_ENCRYPT_PRODUCTION {
        Some(store_root.join("acme").join("account.json"))
    } else if directory_url == crate::acme::directory::LETS_ENCRYPT_STAGING {
        Some(store_root.join("acme").join("account.staging.json"))
    } else {
        None
    }
}

/// Returns the path of the account credentials file for Let's Encrypt staging
/// or production under the per-directory layout.
pub fn credentials_path(store_root: &Path, staging: bool) -> PathBuf {
    let directory_url = if staging {
        crate::acme::directory::LETS_ENCRYPT_STAGING
    } else {
        crate::acme::directory::LETS_ENCRYPT_PRODUCTION
    };
    credentials_path_for_directory(store_root, directory_url)
        .expect("built-in Let's Encrypt directory URLs must produce valid issuer keys")
}

// MARK: - Persistence

/// Loads the serialized account credentials from disk.
///
/// - Returns: `Ok(Some(json))` when the file exists and is readable,
///   `Ok(None)` when it does not exist, or an `Err` on I/O failure.
pub fn load(path: &Path) -> std::io::Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(json) => Ok(Some(json)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Loads credentials for `directory_url`, checking the per-directory file first
/// and falling back to the legacy Let's Encrypt file only when appropriate.
pub fn load_for_directory(
    store_root: &Path,
    directory_url: &str,
) -> Result<Option<(PathBuf, String)>, crate::cert_store::CertStoreError> {
    let primary = credentials_path_for_directory(store_root, directory_url)?;
    if let Some(json) = load(&primary)? {
        return Ok(Some((primary, json)));
    }
    if let Some(legacy) = legacy_credentials_path(store_root, directory_url)
        && let Some(json) = load(&legacy)?
    {
        return Ok(Some((legacy, json)));
    }
    Ok(None)
}

/// Saves the serialized account credentials to disk.
///
/// Creates the parent directory when needed. On Unix the file is written with
/// mode 0600 because it contains the account private key.
pub fn save(path: &Path, json: &str) -> std::io::Result<()> {
    crate::secure_file::write_private_file(path, json.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_path_isolates_directories() {
        let root = Path::new("/tmp/store");
        let prod = credentials_path(root, false);
        let staging = credentials_path(root, true);
        let custom =
            credentials_path_for_directory(root, "https://acme.sandbox.test:8443/directory")
                .unwrap();

        let prod_key =
            crate::cert_store::acme_issuer_key("https://acme-v02.api.letsencrypt.org/directory")
                .unwrap();
        let staging_key = crate::cert_store::acme_issuer_key(
            "https://acme-staging-v02.api.letsencrypt.org/directory",
        )
        .unwrap();
        let custom_key =
            crate::cert_store::acme_issuer_key("https://acme.sandbox.test:8443/directory").unwrap();

        assert_eq!(
            prod,
            PathBuf::from(format!("/tmp/store/acme/{prod_key}/account.json"))
        );
        assert_eq!(
            staging,
            PathBuf::from(format!("/tmp/store/acme/{staging_key}/account.json"))
        );
        assert_eq!(
            custom,
            PathBuf::from(format!("/tmp/store/acme/{custom_key}/account.json"))
        );
        assert_ne!(prod, staging);
        assert_ne!(prod, custom);
        assert_ne!(staging, custom);
    }

    #[test]
    fn legacy_fallback_only_matches_matching_builtin_directory() {
        let dir = tempfile::tempdir().unwrap();
        let legacy_prod = dir.path().join("acme/account.json");
        save(&legacy_prod, r#"{"id":"prod"}"#).unwrap();

        let (found_path, found_json) =
            load_for_directory(dir.path(), crate::acme::directory::LETS_ENCRYPT_PRODUCTION)
                .unwrap()
                .expect("production must see legacy account.json");
        assert_eq!(found_path, legacy_prod);
        assert_eq!(found_json, r#"{"id":"prod"}"#);

        assert!(
            load_for_directory(dir.path(), crate::acme::directory::LETS_ENCRYPT_STAGING)
                .unwrap()
                .is_none(),
            "staging must never reuse legacy production account"
        );
        assert!(
            load_for_directory(dir.path(), "https://custom.sandbox.test/directory")
                .unwrap()
                .is_none(),
            "custom CA must never reuse legacy production account"
        );
    }

    #[test]
    fn load_returns_none_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = credentials_path(dir.path(), false);
        assert_eq!(load(&path).unwrap(), None);
    }

    #[test]
    fn save_then_load_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = credentials_path(dir.path(), false);

        // The parent directory does not exist yet; save must create it.
        let json = r#"{"id":"https://acme.example/acct/1","key_pkcs8":"AAAA"}"#;
        save(&path, json).unwrap();
        assert_eq!(load(&path).unwrap().as_deref(), Some(json));

        // A second save overwrites in place.
        let json2 = r#"{"id":"https://acme.example/acct/2","key_pkcs8":"BBBB"}"#;
        save(&path, json2).unwrap();
        assert_eq!(load(&path).unwrap().as_deref(), Some(json2));
    }

    #[cfg(unix)]
    #[test]
    fn saved_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = credentials_path(dir.path(), false);
        save(&path, "{}").unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let issuer_dir = path.parent().unwrap();
        let acme_dir = issuer_dir.parent().unwrap();
        assert_eq!(
            std::fs::metadata(issuer_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(acme_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}
