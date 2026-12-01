// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 📡 A `tls { dns … }` site enables automatic TLS and loads stored certs.
//!
//! Regression coverage for issue #348: a site configured with DNS-01 and no
//! `auto` keyword used to validate and listen on HTTPS with zero authorised
//! public certificate hostnames, failing every TLS handshake even when a valid
//! certificate already lived in the store.

use std::process::Command;

use super::TestServer;

/// 📡 Builds a valid self-signed certificate for `domain` and writes it into
/// `store_dir` in the format `CertStore` persists for public ACME certificates.
async fn seed_stored_certificate(
    store_dir: &std::path::Path,
    domain: &str,
) -> reqwest::Certificate {
    let mut params =
        rcgen::CertificateParams::new(vec![domain.to_string()]).expect("certificate params");
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, domain);
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let now = std::time::SystemTime::now();
    let expires_at = now + std::time::Duration::from_secs(90 * 24 * 60 * 60);
    // ⏳ Set explicit 90-day bounds on the leaf: rcgen's default `not_after` is
    // year 4096, which makes a 90-day `expires_at` look past its renewal window
    // and triggers a real ACME renewal attempt.
    params.not_before = now.into();
    params.not_after = expires_at.into();
    let key = rcgen::KeyPair::generate().expect("key pair");
    let cert = params.self_signed(&key).expect("self-signed certificate");
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();

    let expires_unix = expires_at
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time")
        .as_secs() as i64;
    let stored = pingclair_tls::acme::Certificate {
        cert_pem: cert_pem.clone(),
        key_pem,
        domains: vec![domain.to_string()],
        expires_at: expires_unix,
    };
    let store = pingclair_tls::cert_store::CertStore::new(store_dir);
    store.init().await.expect("initialize cert store");
    store.store(&stored).await.expect("persist certificate");

    reqwest::Certificate::from_pem(cert_pem.as_bytes()).expect("reqwest root certificate")
}

/// 📡 A site with `tls { dns cloudflare … }` and no `auto` validates, loads
/// its stored certificate, and completes real HTTPS handshakes.
#[tokio::test]
async fn dns01_site_without_explicit_auto_serves_stored_certificate() {
    let store_dir = tempfile::tempdir().expect("temp store dir");
    let root = seed_stored_certificate(store_dir.path(), "app.example.test").await;

    let pingclairfile = format!(
        r#"
        {{
            admin off
            email admin@example.test
            storage file_system {store}
            http_port __PINGCLAIR_TEST_HTTP_PORT__
            https_port __PINGCLAIR_TEST_HTTPS_PORT__
        }}

        app.example.test {{
            tls {{
                dns cloudflare dummy-test-token
            }}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "dns01-ok"
        }}
        "#,
        store = store_dir.path().display(),
    );

    // 🧪 Validate the exact DSL form from issue #348 via the real CLI first.
    let validate_dir = tempfile::tempdir().expect("validate dir");
    let validate_path = validate_dir.path().join("Pingclairfile");
    let validate_config = pingclairfile
        .replace(
            "__PINGCLAIR_TEST_HTTP_PORT__",
            &super::free_port().to_string(),
        )
        .replace(
            "__PINGCLAIR_TEST_HTTPS_PORT__",
            &super::free_port().to_string(),
        )
        .replace("__PINGCLAIR_TEST_READINESS_PATH__", "/__ready")
        .replace("__PINGCLAIR_TEST_READINESS_TOKEN__", "ready");
    std::fs::write(&validate_path, validate_config).expect("write validate Pingclairfile");
    let validated = Command::new(env!("CARGO_BIN_EXE_pingclair"))
        .args(["validate", "-c"])
        .arg(&validate_path)
        .output()
        .expect("run pingclair validate");
    assert!(
        validated.status.success(),
        "pingclair validate must accept `tls {{ dns … }}` without `auto`: {}",
        String::from_utf8_lossy(&validated.stderr)
    );

    let mut server = TestServer::new_pingclairfile(&pingclairfile);
    assert!(
        server.wait_until_tls_ready("app.example.test").await,
        "DNS-01 site without explicit `auto` failed TLS readiness; stderr:\n{}",
        std::fs::read_to_string(&server.stderr_path).unwrap_or_default()
    );

    let client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(root)
        .resolve("app.example.test", server.address(0))
        .build()
        .expect("build HTTPS client");
    let response = client
        .get(server.tls_url(0, "app.example.test", "/"))
        .send()
        .await
        .expect("HTTPS request must succeed with the stored certificate");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "dns01-ok");

    let logs = format!(
        "{}{}",
        std::fs::read_to_string(&server.stdout_path).unwrap_or_default(),
        std::fs::read_to_string(&server.stderr_path).unwrap_or_default(),
    );
    assert!(
        logs.contains("Automatic public certificates authorised for 1 hostname(s)"),
        "expected 1 authorised public certificate hostname in logs:\n{logs}"
    );
    assert!(
        logs.contains("app.example.test will be proved with DNS-01 through `cloudflare`"),
        "expected DNS-01 provider log line in logs:\n{logs}"
    );
    server.stop();
}

/// 🚫 Both `validate` and `run` refuse a TLS listener with no usable
/// certificate source rather than starting a socket that drops handshakes.
#[test]
fn cli_validate_and_run_refuse_tls_listener_without_certificate_source() {
    let dir = tempfile::tempdir().expect("temp dir");
    let bin = env!("CARGO_BIN_EXE_pingclair");

    let dsl_path = dir.path().join("Pingclairfile");
    std::fs::write(
        &dsl_path,
        format!(
            "{{\n    admin off\n    auto_https off\n    http_port {}\n    https_port {}\n}}\n\
             app.example.test {{\n    tls {{\n        http3 off\n    }}\n    respond \"ok\"\n}}\n",
            super::free_port(),
            super::free_port(),
        ),
    )
    .expect("write Pingclairfile");

    let json_path = dir.path().join("config.json");
    std::fs::write(
        &json_path,
        serde_json::json!({
            "global": {
                "http_port": super::free_port(),
                "https_port": super::free_port()
            },
            "servers": [{
                "name": "app.example.test",
                "listen": [format!(":{}", super::free_port())],
                "tls": {}
            }]
        })
        .to_string(),
    )
    .expect("write config.json");

    for path in [&dsl_path, &json_path] {
        let validate = Command::new(bin)
            .args(["validate", "-c"])
            .arg(path)
            .output()
            .expect("run validate");
        assert!(
            !validate.status.success(),
            "validate must refuse a TLS listener with no certificate source: {}",
            path.display()
        );

        let run = Command::new(bin)
            .args(["run", "-c"])
            .arg(path)
            .env("PINGCLAIR_TLS_STORE", dir.path().join("store"))
            .output()
            .expect("run pingclair");
        assert!(
            !run.status.success(),
            "run must refuse a TLS listener with no certificate source: {}",
            path.display()
        );
    }
}
