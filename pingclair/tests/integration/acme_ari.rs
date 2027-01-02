// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! 🔄 Real-binary Pingclairfile integration tests for post-issuance ACME
//! Renewal Information (ARI, RFC 9773, #465).

use super::custom_acme_ca::{TestAcmeServer, start_server_with_acme, wait_for_chain};
use std::sync::atomic::Ordering;
use std::time::Duration;

/// 🗂️ Reads `<store>/certificates/<issuer_key>/<domain>/<domain>.json` if present.
fn read_site_metadata(
    store: &std::path::Path,
    directory_url: &str,
    domain: &str,
) -> Option<serde_json::Value> {
    let key = pingclair_tls::cert_store::acme_issuer_key(directory_url).expect("issuer key");
    let meta_path = store
        .join("certificates")
        .join(key)
        .join(domain)
        .join(format!("{domain}.json"));
    let raw = std::fs::read_to_string(meta_path).ok()?;
    serde_json::from_str(&raw).ok()
}

/// 🔔 Fresh eager issuance wakes the renewal daemon so `renewalInfo` is fetched
/// and persisted on the initial run without waiting 12 hours or restarting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acme_ari_polls_after_initial_eager_issuance_without_restart() {
    let workspace = tempfile::tempdir().expect("workspace");
    let store = workspace.path().join("store");
    let root_path = workspace.path().join("root.pem");

    let acme = TestAcmeServer::spawn("AriCA", "AriCA Default Root", "AriCA TLS Root").await;
    acme.ari.enabled.store(true, Ordering::SeqCst);
    std::fs::write(&root_path, &acme.root_pem).expect("write root PEM");

    let config = format!(
        r#"
        {{
            admin off
            email ari@sandbox.test
            storage file_system {store}
            acme_ca {ca}
            acme_ca_root {root}
            http_port __PINGCLAIR_TEST_HTTP_PORT__
            https_port __PINGCLAIR_TEST_HTTPS_PORT__
        }}

        https://ari-live.sandbox.test:__PINGCLAIR_TEST_PORT__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "ari-ok"
        }}
        "#,
        store = store.display(),
        ca = acme.directory_url(),
        root = root_path.display(),
    );

    let mut server = start_server_with_acme(&config, &[&acme]).await;
    let _ = wait_for_chain(
        &mut server,
        "ari-live.sandbox.test",
        Duration::from_secs(20),
    )
    .await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let metadata = loop {
        if let Some(status) = server.exit_status() {
            server.stop();
            server.print_diagnostics();
            panic!("test server exited while waiting for post-issuance ARI: {status}");
        }
        if let Some(meta) =
            read_site_metadata(&store, &acme.directory_url(), "ari-live.sandbox.test")
            && meta["issuer_data"].get("renewal_info").is_some()
        {
            break meta;
        }
        if tokio::time::Instant::now() >= deadline {
            server.stop();
            server.print_diagnostics();
            panic!(
                "timed out waiting for post-issuance ARI metadata; hits={:?}",
                acme.ari.hits.lock().unwrap()
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    let hits = acme.ari.hits.lock().unwrap().clone();
    assert_eq!(
        hits.len(),
        1,
        "expected exactly one initial ARI poll: {hits:?}"
    );
    assert!(
        hits[0].starts_with("/renewal-info/"),
        "expected RFC 9773 renewal-info path, got {hits:?}"
    );
    let renewal_info = &metadata["issuer_data"]["renewal_info"];
    assert!(renewal_info["suggestedWindow"]["start"].is_string());
    assert!(renewal_info["suggestedWindow"]["end"].is_string());
    assert!(renewal_info["_uniqueIdentifier"].is_string());
    assert!(renewal_info["_selectedTime"].is_string());
    assert!(renewal_info["_retryAfter"].is_string());
    assert_eq!(
        renewal_info["explanationURL"].as_str(),
        Some("https://ca.sandbox.test/incidents/ari-live")
    );
    assert_eq!(acme.new_account_calls.load(Ordering::SeqCst), 1);
    assert_eq!(acme.new_order_calls.load(Ordering::SeqCst), 1);
    drop(server);
}

/// ⚠️ Transient ARI 503 responses during post-issuance polling must not fail
/// issuance, discard the certificate, or interrupt HTTPS serving.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acme_ari_transient_error_preserves_issued_certificate() {
    let workspace = tempfile::tempdir().expect("workspace");
    let store = workspace.path().join("store");
    let root_path = workspace.path().join("root.pem");

    let acme = TestAcmeServer::spawn("AriErrCA", "AriErr Default Root", "AriErr TLS Root").await;
    acme.ari.enabled.store(true, Ordering::SeqCst);
    *acme.ari.response_override.lock().unwrap() = Some((
        "503 Service Unavailable".to_string(),
        r#"{"detail":"ari down"}"#.to_string(),
    ));
    std::fs::write(&root_path, &acme.root_pem).expect("write root PEM");

    let config = format!(
        r#"
        {{
            admin off
            email ari-err@sandbox.test
            storage file_system {store}
            acme_ca {ca}
            acme_ca_root {root}
            http_port __PINGCLAIR_TEST_HTTP_PORT__
            https_port __PINGCLAIR_TEST_HTTPS_PORT__
        }}

        https://ari-err.sandbox.test:__PINGCLAIR_TEST_PORT__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "ari-err-ok"
        }}
        "#,
        store = store.display(),
        ca = acme.directory_url(),
        root = root_path.display(),
    );

    let mut server = start_server_with_acme(&config, &[&acme]).await;
    let initial_chain =
        wait_for_chain(&mut server, "ari-err.sandbox.test", Duration::from_secs(20)).await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = server.exit_status() {
            server.stop();
            server.print_diagnostics();
            panic!("test server exited while waiting for ARI attempt: {status}");
        }
        if !acme.ari.hits.lock().unwrap().is_empty() {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            server.stop();
            server.print_diagnostics();
            panic!("timed out waiting for post-issuance ARI error attempt");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // The issued certificate remains valid, served, and stored without renewal_info.
    let after_chain =
        wait_for_chain(&mut server, "ari-err.sandbox.test", Duration::from_secs(5)).await;
    assert_eq!(after_chain, initial_chain);
    let metadata = read_site_metadata(&store, &acme.directory_url(), "ari-err.sandbox.test")
        .expect("certificate metadata must remain on disk");
    assert!(metadata["issuer_data"].get("renewal_info").is_none());
    assert_eq!(acme.ari.hits.lock().unwrap().len(), 1);
    assert_eq!(acme.new_order_calls.load(Ordering::SeqCst), 1);
    drop(server);
}

/// 🚫 With `auto_https off`, Pingclair serves a manual certificate and makes
/// zero outbound ACME or ARI calls even when `acme_ca` advertises `renewalInfo`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acme_ari_auto_https_off_never_contacts_acme_directory() {
    let workspace = tempfile::tempdir().expect("workspace");
    let store = workspace.path().join("store");
    let root_path = workspace.path().join("root.pem");
    let cert_path = workspace.path().join("manual.crt");
    let key_path = workspace.path().join("manual.key");

    let acme = TestAcmeServer::spawn("AriOffCA", "AriOff Default Root", "AriOff TLS Root").await;
    acme.ari.enabled.store(true, Ordering::SeqCst);
    std::fs::write(&root_path, &acme.root_pem).expect("write root PEM");

    let params = rcgen::CertificateParams::new(vec!["ari-off.sandbox.test".to_string()])
        .expect("manual SAN");
    let key = rcgen::KeyPair::generate().expect("manual key");
    let cert = params.self_signed(&key).expect("manual cert");
    std::fs::write(&cert_path, cert.pem()).expect("write manual cert");
    std::fs::write(&key_path, key.serialize_pem()).expect("write manual key");

    let config = format!(
        r#"
        {{
            admin off
            auto_https off
            storage file_system {store}
            acme_ca {ca}
            acme_ca_root {root}
            http_port __PINGCLAIR_TEST_HTTP_PORT__
            https_port __PINGCLAIR_TEST_HTTPS_PORT__
        }}

        https://ari-off.sandbox.test:__PINGCLAIR_TEST_PORT__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            tls {cert} {key}
            respond "manual-ok"
        }}
        "#,
        store = store.display(),
        ca = acme.directory_url(),
        root = root_path.display(),
        cert = cert_path.display(),
        key = key_path.display(),
    );

    let mut server = super::TestServer::new_pingclairfile(&config);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = server.exit_status() {
            if server.respawn_after_bind_race() {
                continue;
            }
            server.stop();
            server.print_diagnostics();
            panic!("test server exited before listeners became ready: {status}");
        }
        if server.announced_its_listeners() {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            server.stop();
            server.print_diagnostics();
            panic!("timed out waiting for auto_https off server to announce listeners");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = wait_for_chain(&mut server, "ari-off.sandbox.test", Duration::from_secs(10)).await;
    tokio::time::sleep(Duration::from_millis(250)).await;

    assert!(acme.ari.hits.lock().unwrap().is_empty());
    assert_eq!(acme.new_account_calls.load(Ordering::SeqCst), 0);
    assert_eq!(acme.new_order_calls.load(Ordering::SeqCst), 0);
    drop(server);
}
