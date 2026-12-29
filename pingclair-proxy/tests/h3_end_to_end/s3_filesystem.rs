// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! ☁️ Read-only S3 `filesystem` backend parity over HTTP/3.

use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn h3_s3_filesystem_serves_range_304_and_fails_closed_on_503() {
    let fail_503 = Arc::new(AtomicBool::new(false));
    let body = b"0123456789abcdef".to_vec();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_addr = listener.local_addr().unwrap();
    let f503_srv = Arc::clone(&fail_503);
    let body_srv = body.clone();

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let f503 = Arc::clone(&f503_srv);
            let body = body_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                if f503.load(Ordering::SeqCst) {
                    let resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let mut lines = req.split("\r\n");
                let first = lines.next().unwrap_or("");
                let method = first.split_whitespace().next().unwrap_or("");
                let range = lines.find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.eq_ignore_ascii_case("range") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                });
                if method == "HEAD" {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nETag: \"h3-etag\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
                if range.as_deref() == Some("bytes=2-5") {
                    let slice = &body[2..=5];
                    let resp = format!(
                        "HTTP/1.1 206 Partial Content\r\nETag: \"h3-etag\"\r\nContent-Range: bytes 2-5/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len(),
                        slice.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(slice).await;
                    return;
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nETag: \"h3-etag\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&body).await;
            });
        }
    });

    let compiled = pingclair_config::compile(&format!(
        r#"
        {{
            filesystem assets s3 h3-bucket {{
                endpoint http://{s3_addr}
                region us-east-1
                use_path_style true
                insecure true
                access_key H3TESTKEY
                secret_key H3TESTSECRET
            }}
        }}
        :443 {{
            file_server {{
                root /
                fs assets
            }}
        }}
        "#
    ))
    .unwrap();
    let filesystems = Arc::new(
        pingclair_static::FilesystemRegistry::from_config(&compiled.global.filesystems).unwrap(),
    );
    let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let socket = bind_udp(listen).unwrap();
    let server = socket.local_addr().unwrap();
    let listener_policy = Arc::new(PublishedListenerPolicy::new(Arc::new(
        ClientAuthTable::default(),
    )));
    let proxy = PingclairProxy::with_published_listener_policy(listener_policy);
    proxy.set_filesystems(filesystems);
    let mut cfg_server = compiled.servers[0].clone();
    cfg_server.listen = vec![server.to_string()];
    proxy.update_config(vec![cfg_server]);

    let certs = Arc::new(CertTable::new());
    let (cert, key) = self_signed_pem(&["h3.pingclair.test"]);
    certs.upsert_pem("h3.pingclair.test", &cert, &key).unwrap();
    let quic =
        QuicServer::new(server, Arc::new(proxy), certs, 8, 4, Vec::new()).with_socket(socket);
    tokio::spawn(async move {
        if let Err(e) = quic.run().await {
            eprintln!("H3 server stopped: {e}");
        }
    });

    let full = h3_get(server, "/item.txt").await.unwrap();
    assert_eq!((full.status, full.body.as_slice()), (200, body.as_slice()));

    let partial = h3_get_with_headers(server, "/item.txt", &[("range", "bytes=2-5")])
        .await
        .unwrap();
    assert_eq!(
        (partial.status, partial.body.as_slice()),
        (206, &body[2..=5])
    );

    let revalidated = h3_get_with_headers(server, "/item.txt", &[("if-none-match", "\"h3-etag\"")])
        .await
        .unwrap();
    assert_eq!((revalidated.status, revalidated.body.len()), (304, 0));

    fail_503.store(true, Ordering::SeqCst);
    let outage = h3_get(server, "/item.txt").await.unwrap();
    assert_eq!(outage.status, 500);
}
