// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

use super::*;

#[tokio::test]
async fn conditional_config_writes_preserve_the_read_generation() {
    let mut server = TestServer::new_pingclairfile(&admin_test_pingclairfile("/__etag", "etag"));
    assert!(server.wait_until_ready().await);
    let client = no_proxy_client();
    let root = client
        .get(server.admin_url("/config/"))
        .send()
        .await
        .unwrap();
    let root_tag = root.headers()["etag"].to_str().unwrap().to_owned();
    let path = "/config/debug";
    let node = client.get(server.admin_url(path)).send().await.unwrap();
    let tag = node.headers()["etag"].to_str().unwrap().to_owned();
    assert_ne!(tag, root_tag);
    let accepted = client
        .patch(server.admin_url(path))
        .header("If-Match", &root_tag)
        .json(&true)
        .send()
        .await
        .unwrap();
    assert_eq!(accepted.status(), reqwest::StatusCode::OK);
    let current = client.get(server.admin_url(path)).send().await.unwrap();
    assert_ne!(current.headers()["etag"], tag);
    assert_eq!(
        current.json::<serde_json::Value>().await.unwrap(),
        serde_json::json!(true)
    );
    let rejected = client
        .patch(server.admin_url(path))
        .header("If-Match", &tag)
        .json(&false)
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), reqwest::StatusCode::PRECONDITION_FAILED);
    let accepted = client
        .patch(server.admin_url(path))
        .json(&false)
        .send()
        .await
        .unwrap();
    assert_eq!(accepted.status(), reqwest::StatusCode::OK);
    let current = client.get(server.admin_url(path)).send().await.unwrap();
    let tag = current.headers()["etag"].to_str().unwrap().to_owned();
    let first = client
        .patch(server.admin_url(path))
        .header("If-Match", &tag)
        .json(&true);
    let second = client
        .patch(server.admin_url(path))
        .header("If-Match", &tag)
        .json(&true);
    let (first, second) = tokio::join!(first.send(), second.send());
    let mut statuses = [
        first.unwrap().status().as_u16(),
        second.unwrap().status().as_u16(),
    ];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 412]);
}

#[tokio::test]
async fn stale_config_writes_are_refused_before_mutation() {
    let mut server = TestServer::new_pingclairfile(&admin_test_pingclairfile("/__stale", "stale"));
    assert!(server.wait_until_ready().await);
    let client = no_proxy_client();
    let path = "/config/debug";
    for method in [
        reqwest::Method::POST,
        reqwest::Method::PUT,
        reqwest::Method::PATCH,
        reqwest::Method::DELETE,
    ] {
        let rejected = client
            .request(method, server.admin_url(path))
            .header("If-Match", "\"definitely-stale\"")
            .json(&true)
            .send()
            .await
            .unwrap();
        assert_eq!(rejected.status(), reqwest::StatusCode::PRECONDITION_FAILED);
    }

    let current = client.get(server.admin_url(path)).send().await.unwrap();
    assert_eq!(
        current.json::<serde_json::Value>().await.unwrap(),
        serde_json::json!(false)
    );
}

/// 🔐 A conditional write works when the running document holds a secret.
///
/// GET /config serves a masked document, so its ETag must be the hash of that
/// masked representation. Hashing the real document for If-Match made every
/// conditional write 412 on exactly the deployments that have an admin key or
/// DNS credential.
#[tokio::test]
async fn conditional_writes_work_when_the_document_holds_a_secret() {
    const KEY: &str = "admin-etag-secret";
    let config = format!(
        r#"
        {{
            admin __PINGCLAIR_TEST_ADMIN_LISTEN__ {KEY}
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @process_readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @process_readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            @fixture_readiness path /__etag_secret
            respond @fixture_readiness "ready-etag-secret"

            reverse_proxy 127.0.0.1:9 {{
                header_up X-Auth "Bearer S3CRET-XAUTH"
            }}
        }}
        "#
    );
    let mut server = TestServer::new_pingclairfile(&config).with_admin_key(KEY);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();
    let config_response = client
        .get(server.admin_url("/config/"))
        .bearer_auth(KEY)
        .send()
        .await
        .unwrap();
    let tag = config_response.headers()["etag"]
        .to_str()
        .unwrap()
        .to_owned();
    let body = config_response.text().await.unwrap();
    assert!(!body.contains("S3CRET-XAUTH"), "the secret was exported");
    let accepted = client
        .patch(server.admin_url("/config/debug"))
        .bearer_auth(KEY)
        .header("If-Match", &tag)
        .json(&true)
        .send()
        .await
        .unwrap();
    assert_eq!(
        accepted.status(),
        reqwest::StatusCode::OK,
        "the masked ETag must authorize the write"
    );
}

/// 🏠 The Admin listener refuses a `Host` it does not serve.
///
/// A DNS-rebinding page is same-origin after the rebind and sends no `Origin`,
/// so the Host check is what keeps it from reading `/config` on a loopback
/// Admin listener.
#[tokio::test]
async fn the_admin_listener_refuses_an_unknown_host() {
    let mut server =
        TestServer::new_pingclairfile(&admin_test_pingclairfile("/__etag_host", "ready-etag-host"));
    assert!(server.wait_until_ready().await, "server failed to start");
    let admin = server.admin_address.expect("the fixture starts Admin");
    let refused = raw_get_with_host(admin, "/health", "evil.example").await;
    let accepted = raw_get_with_host(admin, "/health", &admin.to_string()).await;
    server.stop();
    assert!(
        refused.starts_with("HTTP/1.1 403"),
        "an unknown Host reached the Admin API: {refused}"
    );
    assert!(
        accepted.starts_with("HTTP/1.1 200"),
        "the Admin listener's own Host was refused: {accepted}"
    );
}
