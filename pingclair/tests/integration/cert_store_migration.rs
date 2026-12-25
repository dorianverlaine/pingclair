// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 📦 End-to-end migration from legacy flat public certificate bundles to
//! Caddy's three-file layout alongside `tls internal` leaves.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::TestServer;

/// 🧪 Builds a valid 90-day self-signed leaf certificate matching `domain`.
fn build_leaf(domain: &str) -> (String, String, i64, reqwest::Certificate) {
    let mut params =
        rcgen::CertificateParams::new(vec![domain.to_string()]).expect("certificate params");
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, domain);
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let now = SystemTime::now();
    let expires_at = now + Duration::from_secs(90 * 24 * 60 * 60);
    // ⏳ Explicit 90-day validity prevents renewal heuristics from treating the
    // seeded certificate as due immediately against rcgen's year-4096 default.
    params.not_before = now.into();
    params.not_after = expires_at.into();

    let key = rcgen::KeyPair::generate().expect("key pair");
    let cert = params.self_signed(&key).expect("self-signed certificate");
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();
    let expires_unix = expires_at
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs() as i64;
    let root = reqwest::Certificate::from_pem(cert_pem.as_bytes()).expect("reqwest root cert");
    (cert_pem, key_pem, expires_unix, root)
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
                        .expect("path inside root")
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
    }
    found.sort();
    found
}

/// 📦 A store holding both a legacy flat public leaf and a `tls internal` site
/// migrates on first startup, serves both sites over HTTPS, and leaves a second
/// startup as a no-op.
#[tokio::test]
async fn legacy_flat_public_bundle_migrates_and_serves_alongside_local_ca() {
    let store_dir = tempfile::tempdir().expect("temp store dir");
    let store = store_dir.path();

    let (public_cert_pem, public_key_pem, expires_unix, public_root) =
        build_leaf("public.example.test");
    let legacy_path = store.join("public_example_test.json");
    std::fs::write(
        &legacy_path,
        serde_json::to_vec(&serde_json::json!({
            "cert_pem": public_cert_pem,
            "key_pem": public_key_pem,
            "domains": ["public.example.test"],
            "expires_at": expires_unix,
        }))
        .expect("serialize legacy flat bundle"),
    )
    .expect("write legacy flat bundle");

    let pingclairfile = format!(
        r#"
        {{
            admin off
            email admin@example.test
            storage file_system {store}
            http_port __PINGCLAIR_TEST_HTTP_PORT__
            https_port __PINGCLAIR_TEST_HTTPS_PORT__
        }}

        public.example.test {{
            tls {{
                dns cloudflare dummy-test-token
            }}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "public-migrated"
        }}

        internal.example.test {{
            tls internal
            respond "internal-local"
        }}
        "#,
        store = store.display(),
    );

    // 💾 First startup migrates the flat public leaf and issues the local leaf.
    let mut first = TestServer::new_pingclairfile(&pingclairfile);
    assert!(
        first.wait_until_tls_ready("public.example.test").await,
        "migrated public site failed TLS readiness; stderr:\n{}",
        std::fs::read_to_string(&first.stderr_path).unwrap_or_default()
    );

    let public_client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(public_root.clone())
        .resolve("public.example.test", first.address(0))
        .build()
        .expect("public client");
    let public_response = public_client
        .get(format!(
            "https://public.example.test:{}/",
            first.address(0).port()
        ))
        .send()
        .await
        .expect("GET public.example.test");
    assert_eq!(public_response.status(), reqwest::StatusCode::OK);
    assert_eq!(
        public_response.text().await.expect("public body"),
        "public-migrated"
    );

    let local_root_pem =
        std::fs::read_to_string(store.join("pki/authorities/local/root.crt")).expect("local root");
    let local_root =
        reqwest::Certificate::from_pem(local_root_pem.as_bytes()).expect("reqwest local root");
    let internal_client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(local_root.clone())
        .resolve("internal.example.test", first.address(0))
        .build()
        .expect("internal client");
    let internal_response = internal_client
        .get(format!(
            "https://internal.example.test:{}/",
            first.address(0).port()
        ))
        .send()
        .await
        .expect("GET internal.example.test");
    assert_eq!(internal_response.status(), reqwest::StatusCode::OK);
    assert_eq!(
        internal_response.text().await.expect("internal body"),
        "internal-local"
    );

    // 📦 Verify on-disk migration shape, mode 0600, and key-free metadata sidecar.
    assert!(!legacy_path.exists(), "legacy .json should be renamed");
    assert!(store.join("public_example_test.json.migrated").is_file());
    let issuer_key = pingclair_tls::cert_store::acme_issuer_key(
        "https://acme-v02.api.letsencrypt.org/directory",
    )
    .expect("issuer key");
    let public_site_dir = store.join(format!("certificates/{issuer_key}/public.example.test"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for file in [
            "public.example.test.crt",
            "public.example.test.key",
            "public.example.test.json",
        ] {
            let mode = std::fs::metadata(public_site_dir.join(file))
                .expect("migrated file metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{file} must remain owner-only");
        }
    }
    let public_metadata = std::fs::read_to_string(public_site_dir.join("public.example.test.json"))
        .expect("public metadata");
    assert!(
        !public_metadata.contains("PRIVATE KEY"),
        "public metadata must contain no private key: {public_metadata}"
    );
    let parsed_meta: serde_json::Value =
        serde_json::from_str(&public_metadata).expect("parse public metadata");
    assert_eq!(
        parsed_meta["sans"],
        serde_json::json!(["public.example.test"])
    );
    assert_eq!(
        parsed_meta["issuer_data"]["ca"],
        serde_json::json!("https://acme-v02.api.letsencrypt.org/directory")
    );
    assert_eq!(
        collect_with_extension(store, "crt"),
        vec![
            format!("certificates/{issuer_key}/public.example.test/public.example.test.crt"),
            "certificates/local/internal.example.test/internal.example.test.crt".to_string(),
            "pki/authorities/local/intermediate.crt".to_string(),
            "pki/authorities/local/root.crt".to_string(),
        ]
    );
    let migrated_crt = public_site_dir.join("public.example.test.crt");
    #[cfg(unix)]
    let first_ino = {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(&migrated_crt)
            .expect("migrated crt metadata")
            .ino()
    };
    let first_mtime = std::fs::metadata(&migrated_crt)
        .expect("migrated crt metadata")
        .modified()
        .expect("migrated crt mtime");

    drop(first);

    // 🔁 Second startup against the same store is a no-op and serves both sites.
    let mut second = TestServer::new_pingclairfile(&pingclairfile);
    assert!(
        second.wait_until_tls_ready("public.example.test").await,
        "second startup failed TLS readiness; stderr:\n{}",
        std::fs::read_to_string(&second.stderr_path).unwrap_or_default()
    );

    let public_client2 = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(public_root)
        .resolve("public.example.test", second.address(0))
        .build()
        .expect("second public client");
    assert_eq!(
        public_client2
            .get(format!(
                "https://public.example.test:{}/",
                second.address(0).port()
            ))
            .send()
            .await
            .expect("second GET public.example.test")
            .text()
            .await
            .expect("second public body"),
        "public-migrated"
    );

    let internal_client2 = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(local_root)
        .resolve("internal.example.test", second.address(0))
        .build()
        .expect("second internal client");
    assert_eq!(
        internal_client2
            .get(format!(
                "https://internal.example.test:{}/",
                second.address(0).port()
            ))
            .send()
            .await
            .expect("second GET internal.example.test")
            .text()
            .await
            .expect("second internal body"),
        "internal-local"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        assert_eq!(
            std::fs::metadata(&migrated_crt)
                .expect("second crt metadata")
                .ino(),
            first_ino,
            "second startup must not replace already-migrated certificate inode"
        );
    }
    assert_eq!(
        std::fs::metadata(&migrated_crt)
            .expect("second crt metadata")
            .modified()
            .expect("second crt mtime"),
        first_mtime,
        "second startup must not rewrite already-migrated certificates"
    );
    assert!(
        !store
            .join("public_example_test.json.migrated.migrated")
            .exists(),
        "second startup must not re-migrate .migrated files"
    );
}
