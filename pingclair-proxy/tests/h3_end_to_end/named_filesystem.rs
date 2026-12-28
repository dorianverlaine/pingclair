// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🗂️ HTTP/3 parity for named `filesystem` backends and `{http.vars.fs}`.

use super::*;

#[tokio::test]
async fn h3_named_filesystem_static_dynamic_and_fail_closed() {
    let dir_default = tempfile::tempdir().unwrap();
    let dir_alpha = tempfile::tempdir().unwrap();
    let dir_beta = tempfile::tempdir().unwrap();
    std::fs::write(dir_default.path().join("item.txt"), "from-default").unwrap();
    std::fs::write(dir_alpha.path().join("item.txt"), "from-alpha").unwrap();
    std::fs::write(dir_beta.path().join("item.txt"), "from-beta").unwrap();

    let source = format!(
        r#"
        {{
            filesystem alpha local {{
                root {alpha}
            }}
            filesystem beta local {beta}
        }}

        :443 {{
            root * {default}

            handle /static-alpha/* {{
                uri strip_prefix /static-alpha
                file_server {{
                    root /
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

            file_server
        }}
        "#,
        alpha = dir_alpha.path().display(),
        beta = dir_beta.path().display(),
        default = dir_default.path().display(),
    );
    let config = pingclair_config::compile(&source).expect("named filesystem site compiles");
    let filesystems = Arc::new(
        pingclair_static::FilesystemRegistry::from_config(&config.global.filesystems)
            .expect("filesystem registry builds"),
    );
    let socket = bind_udp("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = socket.local_addr().unwrap();
    let listener_policy = Arc::new(PublishedListenerPolicy::new(Arc::new(
        ClientAuthTable::default(),
    )));
    let proxy = PingclairProxy::with_published_listener_policy(listener_policy)
        .with_filesystems(filesystems);
    let mut site = config.servers[0].clone();
    site.listen = vec![address.to_string()];
    proxy.update_config(vec![site]);

    let certs = Arc::new(CertTable::new());
    let (cert, key) = self_signed_pem(&["h3.pingclair.test"]);
    certs.upsert_pem("h3.pingclair.test", &cert, &key).unwrap();
    let server_task =
        QuicServer::new(address, Arc::new(proxy), certs, 8, 4, Vec::new()).with_socket(socket);
    tokio::spawn(async move {
        if let Err(e) = server_task.run().await {
            eprintln!("H3 server stopped: {e}");
        }
    });
    let server = address;

    for (path, expected_status, expected_body) in [
        ("/item.txt", 200, &b"from-default"[..]),
        ("/static-alpha/item.txt", 200, &b"from-alpha"[..]),
        ("/from-beta/item.txt", 200, &b"from-beta"[..]),
        ("/dyn/item.txt?backend=alpha", 200, &b"from-alpha"[..]),
        ("/dyn/item.txt?backend=beta", 200, &b"from-beta"[..]),
        ("/dyn-fallback/item.txt", 200, &b"from-default"[..]),
    ] {
        let response = h3_get(server, path).await.unwrap();
        assert_eq!(
            (response.status, response.body.as_slice()),
            (expected_status, expected_body),
            "unexpected H3 response for {path}"
        );
    }

    for missing_path in [
        "/dyn/item.txt?backend=missing",
        "/dyn-fallback/item.txt?backend=missing",
    ] {
        let missing = h3_get(server, missing_path).await.unwrap();
        assert_eq!(
            missing.status, 404,
            "unknown runtime {{http.vars.fs}} must fail closed with 404 over HTTP/3 on {missing_path}"
        );
    }
}
