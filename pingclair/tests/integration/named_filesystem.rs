// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🗂️ Real-binary tests for named `filesystem` backends and `fs` selection.

use std::process::Command;

use super::{TestServer, no_proxy_client};

fn pingclair_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pingclair")
}

#[tokio::test]
async fn named_filesystems_route_static_dynamic_and_fail_closed() {
    let dir_default = tempfile::tempdir().unwrap();
    let dir_alpha = tempfile::tempdir().unwrap();
    let dir_beta = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir_alpha.path().join("sub")).unwrap();
    std::fs::write(dir_default.path().join("item.txt"), "from-default").unwrap();
    std::fs::write(dir_alpha.path().join("item.txt"), "from-alpha").unwrap();
    std::fs::write(dir_alpha.path().join("sub/nested.txt"), "from-alpha-sub").unwrap();
    std::fs::write(dir_beta.path().join("item.txt"), "from-beta").unwrap();

    let config = format!(
        r#"
        {{
            admin off
            filesystem alpha local {{
                root {alpha}
            }}
            filesystem beta local {beta}
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            root * {default}

            handle /static-alpha/* {{
                uri strip_prefix /static-alpha
                file_server {{
                    root /
                    fs alpha
                }}
            }}

            handle /sub-alpha/* {{
                uri strip_prefix /sub-alpha
                file_server {{
                    root /sub
                    fs alpha
                }}
            }}

            handle /from-beta/* {{
                uri strip_prefix /from-beta
                fs beta
                file_server {{
                    root /
                }}
            }}

            route /multi/* {{
                uri strip_prefix /multi
                handle /a/* {{
                    uri strip_prefix /a
                    file_server {{
                        root /
                        fs alpha
                    }}
                }}
                handle /b/* {{
                    uri strip_prefix /b
                    file_server {{
                        root /
                        fs beta
                    }}
                }}
            }}

            handle /dyn/* {{
                uri strip_prefix /dyn
                map {{http.request.uri.query.backend}} {{fs}} {{
                    alpha alpha
                    beta beta
                    missing nonexistent
                    default alpha
                }}
                file_server {{
                    root /
                }}
            }}

            handle /dyn-fallback/* {{
                uri strip_prefix /dyn-fallback
                map {{http.request.uri.query.backend}} {{fs}} {{
                    missing nonexistent
                    default ""
                }}
                file_server
            }}

            route /dyn-pass/* {{
                uri strip_prefix /dyn-pass
                map {{http.request.uri.query.backend}} {{fs}} {{
                    missing nonexistent
                    default ""
                }}
                file_server {{
                    pass_thru
                }}
                respond "fell-through" 200
            }}

            file_server
        }}
        "#,
        alpha = dir_alpha.path().display(),
        beta = dir_beta.path().display(),
        default = dir_default.path().display(),
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    for (path, expected_status, expected_body) in [
        ("/item.txt", 200, "from-default"),
        ("/static-alpha/item.txt", 200, "from-alpha"),
        ("/sub-alpha/nested.txt", 200, "from-alpha-sub"),
        ("/from-beta/item.txt", 200, "from-beta"),
        ("/multi/a/item.txt", 200, "from-alpha"),
        ("/multi/b/item.txt", 200, "from-beta"),
        ("/dyn/item.txt?backend=alpha", 200, "from-alpha"),
        ("/dyn/item.txt?backend=beta", 200, "from-beta"),
        ("/dyn/item.txt?backend=missing", 404, ""),
        ("/dyn-fallback/item.txt", 200, "from-default"),
        ("/dyn-fallback/item.txt?backend=missing", 404, ""),
        ("/dyn-pass/item.txt", 200, "from-default"),
        ("/dyn-pass/item.txt?backend=missing", 200, "fell-through"),
    ] {
        let response = client.get(server.url(0, path)).send().await.unwrap();
        assert_eq!(
            response.status().as_u16(),
            expected_status,
            "unexpected status for {path}"
        );
        if !expected_body.is_empty() {
            assert_eq!(
                response.text().await.unwrap(),
                expected_body,
                "unexpected body for {path}"
            );
        }
    }
}

#[test]
fn validate_refuses_unknown_fs_names_modules_and_duplicates() {
    let dir = tempfile::tempdir().unwrap();
    let cases = [
        (
            "undeclared file_server fs",
            format!(
                "{{\n    admin off\n    filesystem alpha local {root}\n}}\n:8080 {{\n    file_server {{\n        fs missing\n    }}\n}}\n",
                root = dir.path().display()
            ),
            "missing",
        ),
        (
            "undeclared fs directive",
            format!(
                "{{\n    admin off\n    filesystem alpha local {root}\n}}\n:8080 {{\n    fs missing\n    file_server\n}}\n",
                root = dir.path().display()
            ),
            "missing",
        ),
        (
            "undeclared vars fs",
            format!(
                "{{\n    admin off\n    filesystem alpha local {root}\n}}\n:8080 {{\n    vars fs missing\n    file_server\n}}\n",
                root = dir.path().display()
            ),
            "missing",
        ),
        (
            "unknown module",
            "{\n    admin off\n    filesystem remote s3\n}\n:8080 {\n    file_server {\n        fs remote\n    }\n}\n".to_string(),
            "local",
        ),
        (
            "duplicate filesystem name",
            format!(
                "{{\n    admin off\n    filesystem alpha local {root}\n    filesystem alpha local {root}\n}}\n:8080 {{\n    file_server\n}}\n",
                root = dir.path().display()
            ),
            "alpha",
        ),
    ];

    for (label, content, expected) in cases {
        let cfg_path = dir
            .path()
            .join(format!("{}.caddyfile", label.replace(' ', "_")));
        std::fs::write(&cfg_path, content).unwrap();
        let output = Command::new(pingclair_bin())
            .args(["validate", "-c"])
            .arg(&cfg_path)
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "expected validate failure for {label}"
        );
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            combined.contains(expected),
            "expected diagnostic for {label} to mention `{expected}`, got:\n{combined}"
        );
    }
}

#[tokio::test]
async fn admin_load_switches_declared_fs_and_refuses_undeclared_fs() {
    let dir_alpha = tempfile::tempdir().unwrap();
    let dir_beta = tempfile::tempdir().unwrap();
    std::fs::write(dir_alpha.path().join("hello.txt"), "alpha-gen").unwrap();
    std::fs::write(dir_beta.path().join("hello.txt"), "beta-gen").unwrap();

    let config = format!(
        r#"
        {{
            admin __PINGCLAIR_TEST_ADMIN_LISTEN__
            filesystem alpha local {alpha}
            filesystem beta local {beta}
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            file_server {{
                root /
                fs alpha
            }}
        }}
        "#,
        alpha = dir_alpha.path().display(),
        beta = dir_beta.path().display(),
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let initial = client
        .get(server.url(0, "/hello.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(initial.status(), 200);
    assert_eq!(initial.text().await.unwrap(), "alpha-gen");

    let mut doc: serde_json::Value = client
        .get(server.admin_url("/config/"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Update the FileServer handler's `fs` to `beta` (declared in global.filesystems).
    let mut switched = doc.clone();
    assert!(
        set_first_file_server_fs(&mut switched, "beta"),
        "expected to locate file_server handler in Admin config JSON"
    );
    let ok_reload = client
        .post(server.admin_url("/load"))
        .json(&switched)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_reload.status(), 200);

    let after_switch = client
        .get(server.url(0, "/hello.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(after_switch.status(), 200);
    assert_eq!(after_switch.text().await.unwrap(), "beta-gen");

    // Attempt to load an undeclared backend `gamma`: must fail closed with 400.
    assert!(
        set_first_file_server_fs(&mut doc, "gamma"),
        "expected to locate file_server handler in Admin config JSON"
    );
    let bad_reload = client
        .post(server.admin_url("/load"))
        .json(&doc)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_reload.status(), 400);

    let still_beta = client
        .get(server.url(0, "/hello.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(still_beta.status(), 200);
    assert_eq!(still_beta.text().await.unwrap(), "beta-gen");
}

#[tokio::test]
async fn handle_response_file_server_fails_closed_on_unknown_dynamic_fs() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let body = "upstream-418";
            let resp = format!(
                "HTTP/1.1 418 I'm a teapot\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let dir_default = tempfile::tempdir().unwrap();
    std::fs::write(dir_default.path().join("page.txt"), "local-fallback").unwrap();

    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            root * {default}
            map {{http.request.uri.query.backend}} {{fs}} {{
                missing nonexistent
                default ""
            }}
            reverse_proxy {upstream} {{
                @teapot status 418
                handle_response @teapot {{
                    root * {default}
                    file_server
                }}
            }}
        }}
        "#,
        default = dir_default.path().display(),
        upstream = upstream_addr,
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let ok = client.get(server.url(0, "/page.txt")).send().await.unwrap();
    assert_eq!(ok.status(), 200);
    assert_eq!(ok.text().await.unwrap(), "local-fallback");

    let missing = client
        .get(server.url(0, "/page.txt?backend=missing"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        missing.status(),
        404,
        "handle_response file_server must fail closed with 404 on unknown dynamic fs, not resurrect upstream 418"
    );
}

fn set_first_file_server_fs(value: &mut serde_json::Value, fs_name: &str) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            if map.get("type").and_then(serde_json::Value::as_str) == Some("file_server") {
                map.insert("fs".to_string(), serde_json::json!(fs_name));
                return true;
            }
            map.values_mut()
                .any(|child| set_first_file_server_fs(child, fs_name))
        }
        serde_json::Value::Array(items) => items
            .iter_mut()
            .any(|child| set_first_file_server_fs(child, fs_name)),
        _ => false,
    }
}
