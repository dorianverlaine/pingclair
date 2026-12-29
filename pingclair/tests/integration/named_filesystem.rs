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
            "{\n    admin off\n    filesystem remote gcs\n}\n:8080 {\n    file_server {\n        fs remote\n    }\n}\n".to_string(),
            "local, s3",
        ),
        (
            "s3 missing bucket",
            "{\n    admin off\n    filesystem remote s3\n}\n:8080 {\n    file_server {\n        fs remote\n    }\n}\n".to_string(),
            "bucket",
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

#[tokio::test]
async fn s3_filesystem_serves_objects_ranges_virtual_dirs_errors_and_redacts_admin() {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    type MockObjectMap = BTreeMap<String, (Vec<u8>, String)>;
    let objects: Arc<Mutex<MockObjectMap>> = Default::default();
    let large_body: Vec<u8> = (0..(300 * 1024)).map(|i| (i % 239) as u8).collect();
    {
        let mut map = objects.lock().unwrap();
        map.insert(
            "app/hello.txt".into(),
            (b"hello-from-s3".to_vec(), "\"e1\"".into()),
        );
        map.insert(
            "app/large.bin".into(),
            (large_body.clone(), "\"e2\"".into()),
        );
        map.insert(
            "app/docs/index.html".into(),
            (b"s3-docs".to_vec(), "\"e3\"".into()),
        );
        map.insert("app/list/one.txt".into(), (b"1".to_vec(), "\"e4\"".into()));
    }
    let fail_503 = Arc::new(AtomicBool::new(false));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_addr = listener.local_addr().unwrap();
    let objs_srv = Arc::clone(&objects);
    let f503_srv = Arc::clone(&fail_503);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let objs = Arc::clone(&objs_srv);
            let f503 = Arc::clone(&f503_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                if f503.load(Ordering::SeqCst) {
                    let body = "<Error><Code>SlowDown</Code></Error>";
                    let resp = format!(
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let mut lines = req.split("\r\n");
                let first = lines.next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("");
                let range = lines.find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.eq_ignore_ascii_case("range") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                });
                let (path, query) = target.split_once('?').unwrap_or((target, ""));
                if method == "GET" && query.contains("list-type=2") {
                    let prefix = query
                        .split('&')
                        .find_map(|p| p.strip_prefix("prefix="))
                        .unwrap_or("")
                        .replace("%2F", "/")
                        .replace("%2f", "/");
                    let mut xml = String::from("<ListBucketResult>");
                    let mut dirs = std::collections::BTreeSet::new();
                    for key in objs.lock().unwrap().keys() {
                        if let Some(rel) = key.strip_prefix(&prefix) {
                            if let Some(pos) = rel.find('/') {
                                dirs.insert(format!("{prefix}{}/", &rel[..pos]));
                            } else {
                                xml.push_str(&format!("<Contents><Key>{key}</Key></Contents>"));
                            }
                        }
                    }
                    for d in dirs {
                        xml.push_str(&format!(
                            "<CommonPrefixes><Prefix>{d}</Prefix></CommonPrefixes>"
                        ));
                    }
                    xml.push_str("<IsTruncated>false</IsTruncated></ListBucketResult>");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                        xml.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
                let key = path.strip_prefix("/assets-bucket/").unwrap_or("");
                let maybe = objs.lock().unwrap().get(key).cloned();
                let Some((body, etag)) = maybe else {
                    let resp =
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                };
                if method == "HEAD" {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
                if let Some(raw_range) = range {
                    let spec = raw_range.strip_prefix("bytes=").unwrap_or("");
                    let (s_str, e_str) = spec.split_once('-').unwrap_or(("0", ""));
                    let start: usize = s_str.parse().unwrap_or(usize::MAX);
                    if start >= body.len() {
                        let resp = format!(
                            "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        return;
                    }
                    let end = if e_str.is_empty() {
                        body.len() - 1
                    } else {
                        e_str
                            .parse::<usize>()
                            .unwrap_or(body.len() - 1)
                            .min(body.len() - 1)
                    };
                    let slice = &body[start..=end];
                    let resp = format!(
                        "HTTP/1.1 206 Partial Content\r\nETag: {etag}\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len(),
                        slice.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(slice).await;
                    return;
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&body).await;
            });
        }
    });

    let dir_local = tempfile::tempdir().unwrap();
    std::fs::write(dir_local.path().join("local.txt"), "from-local").unwrap();

    let config = format!(
        r#"
        {{
            admin __PINGCLAIR_TEST_ADMIN_LISTEN__
            filesystem assets s3 assets-bucket {{
                endpoint http://{s3_addr}
                region us-east-1
                prefix app
                use_path_style true
                insecure true
                access_id AKIA_CANARY_ID
                secret_key SECRET_CANARY_KEY
            }}
            filesystem disk local {local}
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            handle /s3/* {{
                uri strip_prefix /s3
                file_server {{
                    root /
                    fs assets
                    browse
                }}
            }}

            route /pass/* {{
                uri strip_prefix /pass
                file_server {{
                    root /
                    fs assets
                    pass_thru
                }}
                respond "passed-through" 200
            }}

            handle /dyn/* {{
                uri strip_prefix /dyn
                map {{http.request.uri.query.backend}} {{fs}} {{
                    s3 assets
                    local disk
                    default disk
                }}
                file_server {{
                    root /
                }}
            }}
        }}
        "#,
        local = dir_local.path().display(),
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Small object + ETag + 304
    let r = client
        .get(server.url(0, "/s3/hello.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "hello-from-s3");
    let r304 = client
        .get(server.url(0, "/s3/hello.txt"))
        .header("if-none-match", "\"e1\"")
        .send()
        .await
        .unwrap();
    assert_eq!(r304.status(), 304);

    // Streamed large object + Range 206 + Range 416
    let rl = client
        .get(server.url(0, "/s3/large.bin"))
        .send()
        .await
        .unwrap();
    assert_eq!(rl.status(), 200);
    assert_eq!(rl.bytes().await.unwrap().as_ref(), large_body.as_slice());

    let r206 = client
        .get(server.url(0, "/s3/large.bin"))
        .header("range", "bytes=5-14")
        .send()
        .await
        .unwrap();
    assert_eq!(r206.status(), 206);
    assert_eq!(r206.bytes().await.unwrap().as_ref(), &large_body[5..=14]);

    let r416 = client
        .get(server.url(0, "/s3/hello.txt"))
        .header("range", "bytes=999-1000")
        .send()
        .await
        .unwrap();
    assert_eq!(r416.status(), 416);

    // Virtual directories: 308, index.html, browse
    let r308 = client.get(server.url(0, "/s3/docs")).send().await.unwrap();
    assert_eq!(r308.status(), 308);
    assert_eq!(
        r308.headers().get("location").and_then(|v| v.to_str().ok()),
        Some("/s3/docs/")
    );
    let ridx = client.get(server.url(0, "/s3/docs/")).send().await.unwrap();
    assert_eq!(ridx.status(), 200);
    assert_eq!(ridx.text().await.unwrap(), "s3-docs");
    let rlist = client.get(server.url(0, "/s3/list/")).send().await.unwrap();
    assert_eq!(rlist.status(), 200);
    assert!(rlist.text().await.unwrap().contains("one.txt"));

    // Dynamic switching between local and s3
    let dyn_local = client
        .get(server.url(0, "/dyn/local.txt?backend=local"))
        .send()
        .await
        .unwrap();
    assert_eq!(dyn_local.status(), 200);
    assert_eq!(dyn_local.text().await.unwrap(), "from-local");
    let dyn_s3 = client
        .get(server.url(0, "/dyn/hello.txt?backend=s3"))
        .send()
        .await
        .unwrap();
    assert_eq!(dyn_s3.status(), 200);
    assert_eq!(dyn_s3.text().await.unwrap(), "hello-from-s3");

    // pass_thru falls through on S3 404
    let miss = client
        .get(server.url(0, "/pass/nope.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(miss.status(), 200);
    assert_eq!(miss.text().await.unwrap(), "passed-through");

    // Admin GET /config/ masks access_id & secret_key while keeping bucket & prefix readable
    let mut admin_doc: serde_json::Value = client
        .get(server.admin_url("/config/"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_json = admin_doc.to_string();
    assert!(!admin_json.contains("AKIA_CANARY_ID"), "{admin_json}");
    assert!(!admin_json.contains("SECRET_CANARY_KEY"), "{admin_json}");
    assert!(admin_json.contains("assets-bucket"), "{admin_json}");
    assert!(admin_json.contains("\"app\""), "{admin_json}");

    // Retargeting endpoint on POST /load without fresh credentials must fail closed (400)
    if let Some(endpoint) = admin_doc.pointer_mut("/global/filesystems/assets/options/endpoint/0") {
        *endpoint = serde_json::json!("http://127.0.0.1:1");
    } else {
        panic!("expected assets endpoint in Admin config JSON: {admin_json}");
    }
    let retarget = client
        .post(server.admin_url("/load"))
        .json(&admin_doc)
        .send()
        .await
        .unwrap();
    assert_eq!(retarget.status(), 400);

    // Remote 503 fails closed with 500 even when pass_thru is enabled
    fail_503.store(true, Ordering::SeqCst);
    let r500 = client
        .get(server.url(0, "/pass/hello.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(r500.status(), 500);
}
