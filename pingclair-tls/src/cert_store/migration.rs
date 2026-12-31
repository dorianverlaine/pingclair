// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 📦 One-release compatibility reader and startup migrator for legacy flat
//! `<site_underscored>.json` certificate bundles.
//!
//! Prior releases persisted public ACME certificates as single JSON files in
//! the store root alongside `acme-challenges.json` and `autosave.json`. On
//! startup, each valid legacy bundle is written into the three-file issuer
//! directory (`certificates/<issuer_key>/<site>/<site>.{crt,key,json}`) and
//! the original file is renamed to `<name>.migrated` rather than deleted.

use super::{
    CertStoreError, read_key_public_key, read_leaf, validated_safe_key, write_site_directory,
};
use crate::acme::{AcmeIssuerData, Certificate};
use std::path::{Path, PathBuf};

/// 📄 Store-root JSON files that are never certificate bundles: the
/// persistent ACME challenge journal and the Admin API autosave document.
const HOUSEKEEPING_FILES: [&str; 2] = ["acme-challenges.json", "autosave.json"];

/// 📏 Hard ceiling on legacy flat JSON bundle reads (1 MiB) so an unrelated
/// large JSON file in the store root cannot exhaust startup memory.
const MAX_LEGACY_CERT_FILE_BYTES: u64 = 1024 * 1024;

/// 🧾 The single-file bundle format written by earlier public-ACME stores.
#[derive(serde::Deserialize)]
struct FlatRecord {
    cert_pem: String,
    key_pem: String,
    domains: Vec<String>,
    // ⏰ Retained so legacy files parse cleanly when present; the migrated
    // expiry is always read authoritatively from the leaf X.509 certificate.
    #[serde(default)]
    #[allow(dead_code)]
    expires_at: Option<i64>,
}

/// 🔄 Migrates legacy flat public bundles from `store_root` into
/// `certificates_path` and appends usable certificates to `loaded`.
///
/// The migration is idempotent: once a legacy file is renamed to `.migrated`,
/// subsequent startups ignore it without opening it. If a three-file leaf for
/// the same primary domain already exists with an equal or newer expiration,
/// the three-file leaf is preserved and only the stale flat file is renamed.
/// If writing the new tree fails (for example on a read-only mount), the flat
/// file is kept untouched and the certificate is still served from memory.
pub(super) async fn migrate_flat_certificates(
    store_root: &Path,
    certificates_path: &Path,
    issuer_url: &str,
    loaded: &mut Vec<Certificate>,
) -> Result<(), CertStoreError> {
    let mut entries = match tokio::fs::read_dir(store_root).await {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(CertStoreError::Io(error)),
    };

    let mut candidates: Vec<PathBuf> = Vec::new();
    while let Some(entry) = entries.next_entry().await? {
        let path = entry.path();
        if path
            .extension()
            .map(|extension| extension != "json")
            .unwrap_or(true)
        {
            continue;
        }
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| HOUSEKEEPING_FILES.contains(&name))
        {
            continue;
        }
        let kind = match entry.file_type().await {
            Ok(kind) => kind,
            Err(_) => continue,
        };
        if kind.is_symlink() {
            tracing::warn!(
                "⚠️ Skipping symlinked legacy certificate file {:?}; symlink traversal is disabled",
                path
            );
            continue;
        }
        if !kind.is_file() {
            continue;
        }
        candidates.push(path);
    }

    // 🧭 Process legacy files in deterministic order across filesystems.
    candidates.sort();

    for flat_path in candidates {
        migrate_one(
            store_root,
            &flat_path,
            certificates_path,
            issuer_url,
            loaded,
        )
        .await;
    }

    Ok(())
}

/// 📦 Migrates one legacy flat JSON candidate if it is a valid certificate bundle.
async fn migrate_one(
    store_root: &Path,
    flat_path: &Path,
    certificates_path: &Path,
    issuer_url: &str,
    loaded: &mut Vec<Certificate>,
) {
    // 🛡️ Bound legacy bundle reads so an oversized JSON file cannot OOM startup.
    let size = match tokio::fs::metadata(flat_path).await {
        Ok(meta) => meta.len(),
        Err(error) => {
            tracing::warn!(
                "⚠️ Failed to stat legacy certificate file {:?}: {}",
                flat_path,
                error
            );
            return;
        }
    };
    if size > MAX_LEGACY_CERT_FILE_BYTES {
        tracing::warn!(
            "⚠️ Skipping oversized legacy JSON file {:?} ({} bytes > {} byte limit)",
            flat_path,
            size,
            MAX_LEGACY_CERT_FILE_BYTES
        );
        return;
    }

    let contents = match tokio::fs::read_to_string(flat_path).await {
        Ok(contents) => contents,
        Err(error) => {
            tracing::warn!(
                "⚠️ Failed to read legacy certificate file {:?}: {}",
                flat_path,
                error
            );
            return;
        }
    };

    let value: serde_json::Value = match serde_json::from_str(&contents) {
        Ok(value) => value,
        Err(error) => {
            tracing::warn!(
                "⚠️ Skipping corrupt legacy certificate file {:?}: {}",
                flat_path,
                error
            );
            return;
        }
    };

    // 🙈 Skip unrelated JSON housekeeping files silently without warning or renaming.
    let is_legacy_bundle = value
        .as_object()
        .is_some_and(|object| object.contains_key("cert_pem") && object.contains_key("key_pem"));
    if !is_legacy_bundle {
        return;
    }

    let record: FlatRecord = match serde_json::from_value(value) {
        Ok(record) => record,
        Err(error) => {
            tracing::warn!(
                "⚠️ Skipping malformed legacy certificate file {:?}: {}",
                flat_path,
                error
            );
            return;
        }
    };

    let Some(primary) = record.domains.first().cloned() else {
        tracing::warn!(
            "⚠️ Skipping legacy certificate file {:?}: no domains listed",
            flat_path
        );
        return;
    };

    let stem = match validated_safe_key(&primary) {
        Ok(stem) => stem,
        Err(error) => {
            tracing::warn!(
                "⚠️ Skipping legacy certificate file {:?}: {}",
                flat_path,
                error
            );
            return;
        }
    };

    let facts = match read_leaf(&record.cert_pem) {
        Ok(facts) => facts,
        Err(error) => {
            tracing::warn!(
                "⚠️ Skipping legacy certificate file {:?}: {}",
                flat_path,
                error
            );
            return;
        }
    };

    let key_spki = match read_key_public_key(&record.key_pem) {
        Ok(key_spki) => key_spki,
        Err(error) => {
            tracing::warn!(
                "⚠️ Skipping legacy certificate file {:?}: {}",
                flat_path,
                error
            );
            return;
        }
    };

    if facts.public_key != key_spki {
        tracing::warn!(
            "⚠️ Skipping legacy certificate file {:?}: certificate and private key do not match",
            flat_path
        );
        return;
    }

    let migrated_cert = Certificate {
        cert_pem: record.cert_pem,
        key_pem: record.key_pem,
        domains: record.domains,
        expires_at: facts.expires_at,
        issuer_data: Some(AcmeIssuerData::for_authority(issuer_url)),
    };

    // 🚫 Never overwrite a different site that maps to the same directory stem.
    if let Some(conflict) = loaded.iter().find(|existing| {
        existing
            .domains
            .first()
            .is_some_and(|other| other != &primary && super::storage_safe_key(other) == stem)
    }) {
        let held_by = conflict
            .domains
            .first()
            .map(String::as_str)
            .unwrap_or("<unknown>");
        tracing::warn!(
            "⚠️ Skipping migration of {:?}: {} collides with {} in directory {}",
            flat_path,
            primary,
            held_by,
            stem
        );
        return;
    }

    // 🔁 Handle interrupted previous migrations or renewed three-file leaves.
    if let Some(existing_index) = loaded.iter().position(|existing| {
        existing
            .domains
            .first()
            .is_some_and(|other| other == &primary)
    }) {
        if loaded[existing_index].expires_at >= migrated_cert.expires_at {
            rename_to_migrated(flat_path).await;
            return;
        }

        if let Err(error) =
            write_site_directory(store_root, certificates_path, &stem, &migrated_cert).await
        {
            tracing::warn!(
                "⚠️ Failed to migrate newer legacy certificate {:?} for {}: {}; serving it from memory",
                flat_path,
                primary,
                error
            );
            loaded[existing_index] = migrated_cert;
            return;
        }

        loaded[existing_index] = migrated_cert;
        rename_to_migrated(flat_path).await;
        tracing::info!(
            "📦 Migrated legacy public certificate for {} to {:?}",
            primary,
            certificates_path.join(&stem)
        );
        return;
    }

    if let Err(error) =
        write_site_directory(store_root, certificates_path, &stem, &migrated_cert).await
    {
        tracing::warn!(
            "⚠️ Failed to migrate legacy certificate {:?} for {}: {}; keeping flat file and serving it from memory",
            flat_path,
            primary,
            error
        );
        loaded.push(migrated_cert);
        return;
    }

    loaded.push(migrated_cert);
    rename_to_migrated(flat_path).await;
    tracing::info!(
        "📦 Migrated legacy public certificate for {} to {:?}",
        primary,
        certificates_path.join(&stem)
    );
}

/// 🏷️ Renames `<name>.json` to `<name>.json.migrated` (or `.migrated.<n>` if
/// a prior backup already exists), preserving file mode and syncing the parent
/// directory on Unix.
async fn rename_to_migrated(flat_path: &Path) {
    let Some(file_name) = flat_path.file_name().and_then(|name| name.to_str()) else {
        tracing::warn!(
            "⚠️ Could not determine migrated filename for {:?}",
            flat_path
        );
        return;
    };

    // 🛡️ Never overwrite an earlier preserved `.migrated` backup file.
    let mut migrated_path = flat_path.with_file_name(format!("{file_name}.migrated"));
    if migrated_path.exists() {
        let mut suffix = 1u32;
        loop {
            let candidate = flat_path.with_file_name(format!("{file_name}.migrated.{suffix}"));
            if !candidate.exists() {
                migrated_path = candidate;
                break;
            }
            suffix += 1;
            if suffix > 1000 {
                tracing::warn!(
                    "⚠️ Could not allocate a non-colliding .migrated name for {:?}",
                    flat_path
                );
                return;
            }
        }
    }

    let source = flat_path.to_path_buf();
    let target = migrated_path.clone();
    let result = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        std::fs::rename(&source, &target)?;
        #[cfg(unix)]
        if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    })
    .await;

    match result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::warn!(
            "⚠️ Migrated {:?}, but failed to rename it to {:?}: {}",
            flat_path,
            migrated_path,
            error
        ),
        Err(error) => tracing::warn!(
            "⚠️ Migrated {:?}, but rename task failed for {:?}: {}",
            flat_path,
            migrated_path,
            error
        ),
    }
}
