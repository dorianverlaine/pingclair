// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 📡 A `tls { dns … }` site enables automatic TLS and loads stored certs.
//!
//! Regression coverage for issue #348: a site configured with DNS-01 and no
//! `auto` keyword used to validate and listen on HTTPS with zero authorised
//! public certificate hostnames, failing every TLS handshake even when a valid
//! certificate already lived in the store.

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use super::TestServer;

/// 🧹 Ensures a spawned child never outlives a failing test assertion.
struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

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
        issuer_data: None,
    };
    let store = pingclair_tls::cert_store::CertStore::new(store_dir);
    store.init().await.expect("initialize cert store");
    store.store(&stored).await.expect("persist certificate");

    reqwest::Certificate::from_pem(cert_pem.as_bytes()).expect("reqwest root certificate")
}

/// ⏳ Runs `pingclair run` with a bounded wait so a regression that keeps
/// serving turns into an immediate test failure rather than a suite timeout.
fn run_expecting_quick_refusal(
    bin: &str,
    config_path: &std::path::Path,
    store_dir: &std::path::Path,
    log_dir: &std::path::Path,
    label: &str,
) -> String {
    let stdout_path = log_dir.join(format!("{label}.stdout.log"));
    let stderr_path = log_dir.join(format!("{label}.stderr.log"));
    let stdout = std::fs::File::create(&stdout_path).expect("create stdout log");
    let stderr = std::fs::File::create(&stderr_path).expect("create stderr log");

    let mut child = ChildGuard(
        Command::new(bin)
            .args(["run", "-c"])
            .arg(config_path)
            .env("PINGCLAIR_TLS_STORE", store_dir)
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .spawn()
            .expect("spawn pingclair run"),
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.0.try_wait().expect("poll pingclair run") {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "`pingclair run` stayed alive instead of refusing {label}; stdout:\n{}\nstderr:\n{}",
            std::fs::read_to_string(&stdout_path).unwrap_or_default(),
            std::fs::read_to_string(&stderr_path).unwrap_or_default(),
        );
        std::thread::sleep(Duration::from_millis(25));
    };

    let output = format!(
        "{}{}",
        std::fs::read_to_string(&stdout_path).unwrap_or_default(),
        std::fs::read_to_string(&stderr_path).unwrap_or_default(),
    );
    assert!(
        !status.success(),
        "`pingclair run` exited cleanly instead of refusing {label}:\n{output}"
    );
    output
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
/// certificate source (including `auto_https off` combined with `tls { dns … }`)
/// rather than starting a socket that drops handshakes.
#[test]
fn cli_validate_and_run_refuse_tls_listener_without_certificate_source() {
    let dir = tempfile::tempdir().expect("temp dir");
    let bin = env!("CARGO_BIN_EXE_pingclair");

    let no_issuer_dsl = dir.path().join("no-issuer.Pingclairfile");
    std::fs::write(
        &no_issuer_dsl,
        format!(
            "{{\n    admin off\n    auto_https off\n    http_port {}\n    https_port {}\n}}\n\
             app.example.test {{\n    tls {{\n        http3 off\n    }}\n    respond \"ok\"\n}}\n",
            super::free_port(),
            super::free_port(),
        ),
    )
    .expect("write no-issuer Pingclairfile");

    let auto_off_dns_dsl = dir.path().join("auto-off-dns.Pingclairfile");
    std::fs::write(
        &auto_off_dns_dsl,
        format!(
            "{{\n    admin off\n    auto_https off\n    http_port {}\n    https_port {}\n}}\n\
             app.example.test {{\n    tls {{\n        dns cloudflare dummy\n    }}\n    respond \"ok\"\n}}\n",
            super::free_port(),
            super::free_port(),
        ),
    )
    .expect("write auto-off-dns Pingclairfile");

    let mixed_invalid_dsl = dir.path().join("mixed-invalid.Pingclairfile");
    std::fs::write(
        &mixed_invalid_dsl,
        format!(
            "{{\n    admin off\n    http_port {}\n    https_port {}\n}}\n\
             example.com, example.com.. {{\n    respond \"ok\"\n}}\n",
            super::free_port(),
            super::free_port(),
        ),
    )
    .expect("write mixed-invalid Pingclairfile");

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

    let json_ipv6_path = dir.path().join("ipv6-mixed.json");
    std::fs::write(
        &json_ipv6_path,
        serde_json::json!({
            "global": {
                "http_port": super::free_port(),
                "https_port": super::free_port()
            },
            "servers": [{
                "name": "example.com",
                "names": ["example.com", "::1"],
                "listen": [format!(":{}", super::free_port())],
                "tls": { "auto": true }
            }]
        })
        .to_string(),
    )
    .expect("write ipv6-mixed.json");

    let json_bad_colon_path = dir.path().join("bad-colon.json");
    std::fs::write(
        &json_bad_colon_path,
        serde_json::json!({
            "global": {
                "http_port": super::free_port(),
                "https_port": super::free_port()
            },
            "servers": [{
                "name": "example.com",
                "names": ["example.com", ":not-a-port"],
                "listen": [format!(":{}", super::free_port())],
                "tls": { "auto": true }
            }]
        })
        .to_string(),
    )
    .expect("write bad-colon.json");

    let cases = [
        ("no_issuer_dsl", &no_issuer_dsl, "certificate source"),
        ("auto_off_dns_dsl", &auto_off_dns_dsl, "auto_https off"),
        ("mixed_invalid_dsl", &mixed_invalid_dsl, "example.com."),
        ("no_issuer_json", &json_path, "certificate source"),
        ("ipv6_mixed_json", &json_ipv6_path, "::1"),
        ("bad_colon_json", &json_bad_colon_path, ":not-a-port"),
    ];
    for (label, path, expected_phrase) in cases {
        let validate = Command::new(bin)
            .args(["validate", "-c"])
            .arg(path)
            .output()
            .expect("run validate");
        let validate_err = String::from_utf8_lossy(&validate.stderr);
        assert!(
            !validate.status.success() && validate_err.contains(expected_phrase),
            "validate must refuse {label} with `{expected_phrase}`; stderr:\n{validate_err}"
        );

        let run_output =
            run_expecting_quick_refusal(bin, path, &dir.path().join("store"), dir.path(), label);
        assert!(
            run_output.contains(expected_phrase),
            "run refusal for {label} must mention `{expected_phrase}`; output:\n{run_output}"
        );
    }
}

/// 🛡️ Admin `POST /load` rejects certless TLS listeners, `auto_https off` with
/// automatic issuance, and invalid public issuance hostnames.
#[tokio::test]
async fn admin_load_refuses_certless_and_invalid_public_tls_listeners() {
    let admin_port = super::free_port();
    let https_port = super::free_port();
    let dir = tempfile::tempdir().expect("temp dir");
    let config_path = dir.path().join("Pingclairfile");
    std::fs::write(
        &config_path,
        format!(
            "{{\n    admin 127.0.0.1:{admin_port}\n    http_port {}\n    https_port {https_port}\n}}\n",
            super::free_port()
        ),
    )
    .expect("write bootstrap Pingclairfile");

    let mut child = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_pingclair"))
            .args(["run", "-c"])
            .arg(&config_path)
            .env("PINGCLAIR_TLS_STORE", dir.path().join("tls"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn pingclair admin"),
    );

    let client = super::no_proxy_client();
    let config_url = format!("http://127.0.0.1:{admin_port}/config/");
    let mut base_doc = None;
    for _ in 0..200 {
        assert!(child.0.try_wait().unwrap().is_none(), "pingclair exited");
        if let Ok(response) = client.get(&config_url).send().await
            && response.status().is_success()
        {
            base_doc = Some(response.json::<serde_json::Value>().await.unwrap());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let base_doc = base_doc.expect("the Admin API never answered");
    let listen_addr = format!("127.0.0.1:{https_port}");

    let proposals = [
        (
            "certless_tls",
            None,
            "app.example.test",
            vec!["app.example.test"],
            serde_json::json!({}),
            "certificate source",
        ),
        (
            "auto_https_off_with_dns",
            Some("off"),
            "app.example.test",
            vec!["app.example.test"],
            serde_json::json!({
                "dns_challenge": {
                    "provider": { "name": "cloudflare", "arguments": ["dummy"] }
                }
            }),
            "auto_https off",
        ),
        (
            "ip_literal_auto",
            None,
            "127.0.0.1",
            vec!["127.0.0.1"],
            serde_json::json!({ "auto": true }),
            "hostname",
        ),
        (
            "trailing_double_dot_auto",
            None,
            "example.com..",
            vec!["example.com.."],
            serde_json::json!({ "auto": true }),
            "hostname",
        ),
        (
            "space_hostname_auto",
            None,
            "not a hostname",
            vec!["not a hostname"],
            serde_json::json!({ "auto": true }),
            "hostname",
        ),
        (
            "mixed_valid_and_localhost_auto",
            None,
            "example.com",
            vec!["example.com", "localhost"],
            serde_json::json!({ "auto": true }),
            "localhost",
        ),
        (
            "mixed_valid_and_ipv6_loopback_auto",
            None,
            "example.com",
            vec!["example.com", "::1"],
            serde_json::json!({ "auto": true }),
            "::1",
        ),
        (
            "mixed_valid_and_invalid_colon_port_auto",
            None,
            "example.com",
            vec!["example.com", ":not-a-port"],
            serde_json::json!({ "auto": true }),
            ":not-a-port",
        ),
    ];

    for (label, auto_https_mode, name, names, tls, expected_phrase) in proposals {
        let mut document = base_doc.clone();
        if let Some(mode) = auto_https_mode {
            document["global"]["auto_https"] = serde_json::json!(mode);
        }
        document["servers"] = serde_json::json!([{
            "name": name,
            "names": names,
            "listen": [listen_addr],
            "tls": tls,
            "routes": [{
                "path": "/*",
                "handler": { "type": "respond", "status": 200, "body": "ok" }
            }]
        }]);

        let response = client
            .post(format!("http://127.0.0.1:{admin_port}/load"))
            .header("Content-Type", "application/json")
            .body(document.to_string())
            .send()
            .await
            .expect("send /load");
        let status = response.status().as_u16();
        let body = response.text().await.unwrap();
        assert!(
            (400..500).contains(&status) && body.contains(expected_phrase),
            "/load must refuse {label} with `{expected_phrase}`; got {status}: {body}"
        );
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", https_port))
                .await
                .is_err(),
            "rejected /load for {label} must not bind {listen_addr}"
        );
    }
}
