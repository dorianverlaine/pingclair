// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔒 Plaintext on the HTTPS port is refused on every entry point.
//!
//! The rule lives in `validate_config`, and a rule there is only as good as
//! the paths that reach it: the Admin API once skipped that function entirely.
//! So these tests go through the real interfaces — the `validate` command on a
//! Pingclairfile, and a JSON body posted to a running server's `/load`.
//!
//! 📌 The posted document is JSON because the Admin path is the subject: it is
//! the one entry that never passes through an adapter. The running server is
//! configured in the DSL.

use std::process::Command;

/// 🔒 `pingclair validate` refuses an `http://` site on the HTTPS port.
#[test]
fn test_validate_refuses_an_http_site_on_the_https_port() {
    let https_port = super::free_port();
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("Pingclairfile");
    std::fs::write(
        &config_path,
        format!(
            "{{\n    https_port {https_port}\n}}\n\nhttp://localhost:{https_port} {{\n    \
             respond \"plaintext\"\n}}\n"
        ),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_pingclair"))
        .arg("validate")
        .arg("--config")
        .arg(&config_path)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && stderr.contains("the HTTPS port"),
        "validate must refuse plaintext on the HTTPS port: {stderr}"
    );
}

/// 🛡️ An Admin `/load` that declares the HTTPS port plaintext is refused, and
/// nothing starts listening there.
#[tokio::test]
async fn test_admin_load_refuses_plaintext_on_the_https_port() {
    let https_port = super::free_port();
    let mut server = super::TestServer::new_pingclairfile(&format!(
        "{{\n    admin __PINGCLAIR_TEST_ADMIN_LISTEN__\n    https_port {https_port}\n}}\n"
    ));
    assert!(
        server.wait_until_admin_ready().await,
        "the Admin API never answered"
    );

    let client = super::no_proxy_client();
    let mut document: serde_json::Value = client
        .get(server.admin_url("/config/"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let address = format!("127.0.0.1:{https_port}");
    document["servers"] = serde_json::json!([{
        "listen": [address],
        "plaintext_listen": [address],
        "routes": [{
            "path": "/*",
            "handler": {"type": "respond", "status": 200, "body": "plaintext"}
        }]
    }]);
    let loaded = client
        .post(server.admin_url("/load"))
        .header("Content-Type", "application/json")
        .body(document.to_string())
        .send()
        .await
        .unwrap();
    let status = loaded.status().as_u16();
    let body = loaded.text().await.unwrap();

    // 🎯 A raw connect, so "refused" cannot be confused with an HTTP answer.
    let listening = tokio::net::TcpStream::connect(("127.0.0.1", https_port))
        .await
        .map(|_| ())
        .map_err(|error| error.kind());
    assert!(
        (400..500).contains(&status) && body.contains("the HTTPS port"),
        "load must be refused: {status} {body}"
    );
    assert_eq!(listening, Err(std::io::ErrorKind::ConnectionRefused));
}
