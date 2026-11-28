// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🛡️ A path guard sees a percent-escaped path the way the file server does.
//!
//! The ingress decodes only unreserved escapes (`%41` is `A`), so a request
//! for `/secret%21` reached the matchers spelled that way, while the file
//! server decoded it to the file `secret!`. `basic_auth /secret!` did not
//! match the escaped spelling and the file was served without credentials.

use super::*;

/// 🔑 `alice` / `secret1`, at the cheapest bcrypt cost so the test stays fast.
const ALICE_HASH: &str = "$2y$04$EBGg0.PJo2Qi2WYiMUqXsuB9orpRrMXiABirLM33AHHNb5GzEcipS";

/// 🚫 Spelling a reserved character as an escape must not take a request out
/// of a guard's scope.
#[tokio::test]
async fn test_a_path_guard_covers_an_escaped_reserved_character() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("secret!"), "TOP SECRET").unwrap();
    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            root * {}
            basic_auth /secret! {{
                alice {ALICE_HASH}
            }}
            file_server
        }}
        "#,
        root.path().to_str().unwrap()
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let mut seen = Vec::new();
    for (path, password) in [
        ("/secret!", None),
        ("/secret%21", None),
        ("/secret%21", Some("secret1")),
    ] {
        let mut request = no_proxy_client().get(server.url(0, path));
        if let Some(password) = password {
            request = request.basic_auth("alice", Some(password));
        }
        let response = request.send().await.unwrap();
        seen.push((path, password.is_some(), response.status().as_u16()));
    }
    server.stop();

    assert_eq!(
        seen,
        [
            ("/secret!", false, 401),
            ("/secret%21", false, 401),
            ("/secret%21", true, 200),
        ]
    );
}

/// 🛡️ An encoded separator must not step outside a guard's scope.
///
/// nginx decodes `%2f` and merges repeated slashes before matching a
/// location; the guard and the origin then serve one resource. This test uses
/// a local `respond` so the assertion is about the matcher itself: a request
/// for `/%2fadmin/secret` must be refused by the `@admin` policy, not fall
/// through to the public route.
#[tokio::test]
async fn a_path_guard_covers_an_encoded_separator() {
    let config = r#"
        {
            admin off
        }

        http://__PINGCLAIR_TEST_LISTEN__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            @admin path /admin/*
            access_control @admin {
                allow_ip 10.0.0.0/8
            }
            respond @admin "ADMIN"
            respond "PUBLIC"
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let plain = raw_get(server.address(0), "/admin/secret").await;
    let encoded = raw_get(server.address(0), "/%2fadmin/secret").await;
    let dots = raw_get(server.address(0), "/%2e%2e%2fadmin/secret").await;
    server.stop();

    assert!(plain.starts_with("HTTP/1.1 403"), "{plain}");
    assert!(
        encoded.starts_with("HTTP/1.1 403"),
        "an encoded separator bypassed the guard: {encoded}"
    );
    assert!(
        dots.starts_with("HTTP/1.1 403") || dots.starts_with("HTTP/1.1 404"),
        "an encoded dot-segment bypassed the guard: {dots}"
    );
}
