// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 📤 End-to-end checks for global `cert_export_dir` stable PEM pairs.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{TestServer, admin_test_pingclairfile, no_proxy_client};

/// 🧪 Builds a valid 90-day self-signed leaf certificate matching `domain`.
fn build_leaf(domain: &str) -> (String, String, i64) {
    let mut params =
        rcgen::CertificateParams::new(vec![domain.to_string()]).expect("certificate params");
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, domain);
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let now = SystemTime::now();
    let expires_at = now + Duration::from_secs(90 * 24 * 60 * 60);
    params.not_before = now.into();
    params.not_after = expires_at.into();

    let key = rcgen::KeyPair::generate().expect("key pair");
    let cert = params.self_signed(&key).expect("self-signed certificate");
    let expires_unix = expires_at
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs() as i64;
    (cert.pem(), key.serialize_pem(), expires_unix)
}

/// 📤 Both `tls internal` leaves (with leaf + intermediate chain) and hydrated
/// public ACME leaves are exported as regular-file `fullchain.pem` (`0644`) and
/// `privkey.pem` (`0600`) pairs that a downstream TLS server serves directly.
#[tokio::test]
async fn cert_export_dir_publishes_usable_pem_pairs_for_downstream_tls() {
    let workspace = tempfile::tempdir().expect("temp workspace");
    let store = workspace.path().join("store");
    let export = workspace.path().join("exported-certs");
    std::fs::create_dir_all(&store).expect("create store");

    let (public_cert_pem, public_key_pem, expires_unix) = build_leaf("public-export.sandbox.test");
    std::fs::write(
        store.join("public-export_sandbox_test.json"),
        serde_json::to_vec(&serde_json::json!({
            "cert_pem": public_cert_pem,
            "key_pem": public_key_pem,
            "domains": ["public-export.sandbox.test"],
            "expires_at": expires_unix,
        }))
        .expect("serialize legacy public bundle"),
    )
    .expect("write legacy public bundle");

    let exporter_config = format!(
        r#"
        {{
            admin off
            email admin@sandbox.test
            storage file_system {store}
            cert_export_dir {export}
            http_port __PINGCLAIR_TEST_HTTP_PORT__
            https_port __PINGCLAIR_TEST_HTTPS_PORT__
        }}

        https://mail.sandbox.test:__PINGCLAIR_TEST_PORT__ {{
            tls internal

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "exporter-ok"
        }}

        public-export.sandbox.test {{
            tls {{
                dns cloudflare dummy-test-token
            }}
            respond "public-ok"
        }}
        "#,
        store = store.display(),
        export = export.display(),
    );

    let mut exporter = TestServer::new_pingclairfile(&exporter_config);
    assert!(
        exporter.wait_until_tls_ready("mail.sandbox.test").await,
        "exporter failed TLS readiness; stderr:\n{}",
        std::fs::read_to_string(&exporter.stderr_path).unwrap_or_default()
    );

    let mail_chain = export.join("mail.sandbox.test/fullchain.pem");
    let mail_key = export.join("mail.sandbox.test/privkey.pem");
    let public_chain = export.join("public-export.sandbox.test/fullchain.pem");
    let public_key = export.join("public-export.sandbox.test/privkey.pem");

    for path in [&mail_chain, &mail_key, &public_chain, &public_key] {
        let meta = std::fs::symlink_metadata(path).expect("exported file metadata");
        assert!(meta.is_file(), "expected regular file: {}", path.display());
        assert!(
            !meta.file_type().is_symlink(),
            "exported file must be a copy, not a symlink: {}",
            path.display()
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for chain in [&mail_chain, &public_chain] {
            assert_eq!(
                std::fs::metadata(chain).unwrap().permissions().mode() & 0o777,
                0o644,
                "fullchain.pem must be 0644: {}",
                chain.display()
            );
        }
        for key in [&mail_key, &public_key] {
            assert_eq!(
                std::fs::metadata(key).unwrap().permissions().mode() & 0o777,
                0o600,
                "privkey.pem must be 0600: {}",
                key.display()
            );
        }
    }

    let chain_pem = std::fs::read_to_string(&mail_chain).expect("read mail fullchain.pem");
    assert!(
        chain_pem.matches("BEGIN CERTIFICATE").count() >= 2,
        "internal fullchain.pem must include leaf and intermediate certificates"
    );
    assert_eq!(
        std::fs::read_to_string(&public_chain).expect("read public fullchain.pem"),
        public_cert_pem
    );
    assert_eq!(
        std::fs::read_to_string(&public_key).expect("read public privkey.pem"),
        public_key_pem
    );

    // 🔁 Point a second independent TLS server directly at the exported pair
    // with zero conversion, trusting only the exporter's internal root CA.
    let downstream_config = format!(
        r#"
        {{
            admin off
            http_port __PINGCLAIR_TEST_HTTP_PORT__
        }}

        https://mail.sandbox.test:__PINGCLAIR_TEST_PORT__ {{
            tls {chain} {key}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "downstream-ok"
        }}
        "#,
        chain = mail_chain.display(),
        key = mail_key.display(),
    );
    let mut downstream = TestServer::new_pingclairfile(&downstream_config);
    assert!(
        downstream.wait_until_tls_ready("mail.sandbox.test").await,
        "downstream failed TLS readiness using exported PEM pair; stderr:\n{}",
        std::fs::read_to_string(&downstream.stderr_path).unwrap_or_default()
    );

    let root_pem = std::fs::read(store.join("pki/authorities/local/root.crt"))
        .expect("read exporter internal root CA");
    let root = reqwest::Certificate::from_pem(&root_pem).expect("parse root CA");
    let client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(root)
        .resolve("mail.sandbox.test", downstream.address(0))
        .build()
        .expect("reqwest client");
    let response = client
        .get(format!(
            "https://mail.sandbox.test:{}/",
            downstream.address(0).port()
        ))
        .send()
        .await
        .expect("GET downstream over exported TLS pair");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.expect("body"), "downstream-ok");

    downstream.stop();
    exporter.stop();
}

/// 🚫 With `cert_export_dir` unset no extra PEM pairs appear, and Admin `POST /load`
/// rejects invalid values (`400`) and runtime changes (`409 restart_required`).
#[tokio::test]
async fn cert_export_dir_defaults_off_and_admin_load_validates_and_requires_restart() {
    let mut server =
        TestServer::new_pingclairfile(&admin_test_pingclairfile("/__ready_export", "ok"));
    assert!(server.wait_until_ready().await, "server failed to start");

    let tls_dir = server._temp_dir.path().join("tls");
    let entries: Vec<_> = if tls_dir.exists() {
        std::fs::read_dir(&tls_dir)
            .expect("read harness tls dir")
            .flatten()
            .map(|entry| entry.file_name())
            .collect()
    } else {
        Vec::new()
    };
    assert!(
        entries.is_empty(),
        "default server without TLS or cert_export_dir must not create files inside the store: {entries:?}"
    );

    let client = no_proxy_client();
    let admin_listen = server.admin_address.unwrap().to_string();

    let empty_export = serde_json::json!({
        "global": { "cert_export_dir": "   " },
        "admin": { "enabled": true, "listen": admin_listen },
        "servers": [{
            "listen": [server.address(0).to_string()],
            "routes": [{ "path": "/*", "handler": { "type": "respond", "status": 200, "body": "ok" } }]
        }]
    });
    let invalid_resp = client
        .post(server.admin_url("/load"))
        .json(&empty_export)
        .send()
        .await
        .unwrap();
    assert_eq!(invalid_resp.status(), reqwest::StatusCode::BAD_REQUEST);

    let target_dir = server._temp_dir.path().join("new-export");
    let changed_export = serde_json::json!({
        "global": { "cert_export_dir": target_dir.to_string_lossy() },
        "admin": { "enabled": true, "listen": admin_listen },
        "servers": [{
            "listen": [server.address(0).to_string()],
            "routes": [{ "path": "/*", "handler": { "type": "respond", "status": 200, "body": "ok" } }]
        }]
    });
    let restart_resp = client
        .post(server.admin_url("/load"))
        .json(&changed_export)
        .send()
        .await
        .unwrap();
    assert_eq!(restart_resp.status(), reqwest::StatusCode::CONFLICT);
    let refusal = restart_resp.json::<serde_json::Value>().await.unwrap();
    assert_eq!(refusal["restart_required"], true);
    assert!(
        !target_dir.exists(),
        "rejected Admin /load must not create cert_export_dir"
    );

    server.stop();
}
