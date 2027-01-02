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

fn h3_header<'a>(resp: &'a H3Response, name: &str) -> Option<&'a str> {
    resp.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// 🤐 Verifies over real QUIC/H3 that static-file `HEAD` responses preserve the
/// real `Content-Length` (never `0`), validators, and framing headers while
/// issuing zero S3 object `GET` requests.
#[tokio::test]
async fn h3_s3_filesystem_head_preserves_headers_and_never_issues_get() {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::collections::BTreeMap;
    use std::io::Write as _;
    use std::sync::Mutex;

    const LAST_MODIFIED: &str = "Wed, 21 Oct 2015 07:28:00 GMT";
    let small_body = b"hello-h3-head-test".to_vec();
    let large_body: Vec<u8> = (0..(300 * 1024)).map(|i| (i % 251) as u8).collect();
    let compress_body = vec![b'a'; 4096];
    let mut gz_encoder = GzEncoder::new(Vec::new(), Compression::default());
    gz_encoder.write_all(b"sidecar-h3-payload").unwrap();
    let gz_body = gz_encoder.finish().unwrap();

    let mut objects: BTreeMap<String, (Vec<u8>, &'static str)> = BTreeMap::new();
    objects.insert(
        "h3-bucket/small.txt".to_string(),
        (small_body.clone(), "\"small-etag\""),
    );
    objects.insert(
        "h3-bucket/large.bin".to_string(),
        (large_body.clone(), "\"large-etag\""),
    );
    objects.insert(
        "h3-bucket/asset.txt".to_string(),
        (b"sidecar-h3-payload".to_vec(), "\"asset-etag\""),
    );
    objects.insert(
        "h3-bucket/asset.txt.gz".to_string(),
        (gz_body.clone(), "\"asset-gz-etag\""),
    );
    objects.insert(
        "h3-bucket/compress.txt".to_string(),
        (compress_body.clone(), "\"compress-etag\""),
    );
    let objects = Arc::new(objects);
    let recorded: Arc<Mutex<Vec<(String, String)>>> = Default::default();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_addr = listener.local_addr().unwrap();
    let objects_srv = Arc::clone(&objects);
    let recorded_srv = Arc::clone(&recorded);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let objects = Arc::clone(&objects_srv);
            let recorded = Arc::clone(&recorded_srv);
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(2048);
                let mut tmp = [0u8; 2048];
                let head_end = loop {
                    let n = match stream.read(&mut tmp).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    if buf.len() > 64 * 1024 {
                        return;
                    }
                };
                let req = String::from_utf8_lossy(&buf[..head_end]);
                let mut lines = req.split("\r\n");
                let first = lines.next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let target = parts.next().unwrap_or("").to_string();
                let range = lines.find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("range")
                        .then(|| v.trim().to_string())
                });
                recorded
                    .lock()
                    .unwrap()
                    .push((method.clone(), target.clone()));

                let (path, query) = target.split_once('?').unwrap_or((&target, ""));
                if method == "GET" && query.contains("list-type=2") {
                    let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                        xml.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }

                let key = path.trim_start_matches('/');
                let Some((body, etag)) = objects.get(key) else {
                    let xml = "<Error><Code>NoSuchKey</Code><Message>missing</Message></Error>";
                    let resp = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                        xml.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                };

                if method == "HEAD" {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nETag: {etag}\r\nLast-Modified: {LAST_MODIFIED}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }

                if let Some(raw_range) = range.as_deref()
                    && let Some(spec) = raw_range.strip_prefix("bytes=")
                    && let Some((s, e)) = spec.split_once('-')
                    && let (Ok(start), Ok(end)) = (s.parse::<usize>(), e.parse::<usize>())
                {
                    let end = end.min(body.len() - 1);
                    let slice = &body[start..=end];
                    let resp = format!(
                        "HTTP/1.1 206 Partial Content\r\nETag: {etag}\r\nLast-Modified: {LAST_MODIFIED}\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len(),
                        slice.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(slice).await;
                    return;
                }

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nETag: {etag}\r\nLast-Modified: {LAST_MODIFIED}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(body).await;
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
            encode gzip
            file_server {{
                root /
                fs assets
                precompressed gzip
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

    let object_gets = |reqs: &Arc<Mutex<Vec<(String, String)>>>| {
        reqs.lock()
            .unwrap()
            .iter()
            .filter(|(m, t)| m == "GET" && !t.contains("list-type=2"))
            .count()
    };

    // Small 200 HEAD: real Content-Length (18), not 0, and zero object GETs.
    recorded.lock().unwrap().clear();
    let head_small = h3_attempt(
        H3Attempt {
            method: "HEAD",
            ..H3Attempt::to(server, "/small.txt")
        },
        None,
    )
    .await
    .unwrap();
    assert_eq!(object_gets(&recorded), 0);
    assert_eq!(head_small.status, 200);
    assert!(head_small.body.is_empty());
    assert_eq!(h3_header(&head_small, "content-length"), Some("18"));
    assert_eq!(
        h3_header(&head_small, "content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(h3_header(&head_small, "etag"), Some("\"small-etag\""));
    assert_eq!(h3_header(&head_small, "last-modified"), Some(LAST_MODIFIED));
    assert_eq!(h3_header(&head_small, "accept-ranges"), Some("bytes"));
    assert!(
        h3_header(&head_small, "vary")
            .is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding"))
    );

    // Large (>256 KiB) 200 HEAD: real Content-Length (307200), not 0.
    recorded.lock().unwrap().clear();
    let head_large = h3_attempt(
        H3Attempt {
            method: "HEAD",
            ..H3Attempt::to(server, "/large.bin")
        },
        None,
    )
    .await
    .unwrap();
    assert_eq!(object_gets(&recorded), 0);
    assert_eq!(head_large.status, 200);
    assert!(head_large.body.is_empty());
    assert_eq!(h3_header(&head_large, "content-length"), Some("307200"));
    assert_eq!(h3_header(&head_large, "etag"), Some("\"large-etag\""));
    assert_eq!(h3_header(&head_large, "accept-ranges"), Some("bytes"));

    // Range 206 HEAD: real window Content-Length (10) and Content-Range.
    recorded.lock().unwrap().clear();
    let head_range = h3_attempt(
        H3Attempt {
            method: "HEAD",
            extra_headers: &[("range", "bytes=10-19")],
            ..H3Attempt::to(server, "/large.bin")
        },
        None,
    )
    .await
    .unwrap();
    assert_eq!(object_gets(&recorded), 0);
    assert_eq!(head_range.status, 206);
    assert!(head_range.body.is_empty());
    assert_eq!(h3_header(&head_range, "content-length"), Some("10"));
    assert_eq!(
        h3_header(&head_range, "content-range"),
        Some("bytes 10-19/307200")
    );
    assert_eq!(h3_header(&head_range, "etag"), Some("\"large-etag\""));

    // Precompressed `.gz` sidecar HEAD: real sidecar length and ETag.
    recorded.lock().unwrap().clear();
    let gz_len = gz_body.len().to_string();
    let head_gz = h3_attempt(
        H3Attempt {
            method: "HEAD",
            extra_headers: &[("accept-encoding", "gzip")],
            ..H3Attempt::to(server, "/asset.txt")
        },
        None,
    )
    .await
    .unwrap();
    assert_eq!(object_gets(&recorded), 0);
    assert_eq!(head_gz.status, 200);
    assert!(head_gz.body.is_empty());
    assert_eq!(h3_header(&head_gz, "content-encoding"), Some("gzip"));
    assert_eq!(h3_header(&head_gz, "content-length"), Some(gz_len.as_str()));
    assert_eq!(
        h3_header(&head_gz, "etag"),
        Some("\"asset-gz-etag-sidecar-gzip\"")
    );

    // Dynamic compression HEAD on cold cache -> identity headers, real uncompressed length.
    recorded.lock().unwrap().clear();
    let head_cold = h3_attempt(
        H3Attempt {
            method: "HEAD",
            extra_headers: &[("accept-encoding", "gzip")],
            ..H3Attempt::to(server, "/compress.txt")
        },
        None,
    )
    .await
    .unwrap();
    assert_eq!(object_gets(&recorded), 0);
    assert_eq!(head_cold.status, 200);
    assert!(head_cold.body.is_empty());
    assert_eq!(h3_header(&head_cold, "content-encoding"), None);
    assert_eq!(h3_header(&head_cold, "content-length"), Some("4096"));
    assert_eq!(h3_header(&head_cold, "etag"), Some("\"compress-etag\""));
    assert!(
        h3_header(&head_cold, "vary")
            .is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding"))
    );

    // Warm the compression cache via GET, then verify HEAD reuses compressed length and ETag.
    let get_warm = h3_get_with_headers(server, "/compress.txt", &[("accept-encoding", "gzip")])
        .await
        .unwrap();
    assert_eq!(get_warm.status, 200);
    assert_eq!(h3_header(&get_warm, "content-encoding"), Some("gzip"));
    let warm_len = get_warm.body.len().to_string();
    let warm_etag = h3_header(&get_warm, "etag").unwrap().to_string();

    recorded.lock().unwrap().clear();
    let head_warm = h3_attempt(
        H3Attempt {
            method: "HEAD",
            extra_headers: &[("accept-encoding", "gzip")],
            ..H3Attempt::to(server, "/compress.txt")
        },
        None,
    )
    .await
    .unwrap();
    assert_eq!(object_gets(&recorded), 0);
    assert_eq!(head_warm.status, 200);
    assert!(head_warm.body.is_empty());
    assert_eq!(h3_header(&head_warm, "content-encoding"), Some("gzip"));
    assert_eq!(
        h3_header(&head_warm, "content-length"),
        Some(warm_len.as_str())
    );
    assert_eq!(h3_header(&head_warm, "etag"), Some(warm_etag.as_str()));
}
