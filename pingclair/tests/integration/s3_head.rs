// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! 🤐 Wire-level HTTP/1.1 and HTTP/2 regression tests for static-file `HEAD`
//! requests backed by an S3 named filesystem.

use super::{TestServer, no_proxy_client};
use flate2::Compression;
use flate2::write::GzEncoder;
use std::collections::BTreeMap;
use std::io::Write as _;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const LAST_MODIFIED: &str = "Wed, 21 Oct 2015 07:28:00 GMT";

fn header_str<'a>(headers: &'a reqwest::header::HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn count_object_gets(recorded: &Arc<Mutex<Vec<(String, String)>>>) -> usize {
    recorded
        .lock()
        .unwrap()
        .iter()
        .filter(|(method, target)| method == "GET" && !target.contains("list-type=2"))
        .count()
}

/// 🤐 Asserts across both real HTTP/1.1 and HTTP/2 that static `HEAD` requests
/// over S3 return an empty wire body with real `Content-Length`, `Content-Range`,
/// `Content-Encoding`, `ETag`, `Last-Modified`, `Vary`, and `Accept-Ranges`
/// headers while issuing zero S3 object `GET` requests.
#[tokio::test]
async fn s3_filesystem_head_preserves_headers_and_never_issues_get_on_h1_and_h2() {
    let small_body = b"hello-h1-h2-head!".to_vec();
    let large_body: Vec<u8> = (0..(300 * 1024)).map(|i| (i % 251) as u8).collect();
    let compress_body = vec![b'a'; 4096];
    let mut gz_encoder = GzEncoder::new(Vec::new(), Compression::default());
    gz_encoder.write_all(b"sidecar-h1-h2-body").unwrap();
    let gz_body = gz_encoder.finish().unwrap();

    let mut objects: BTreeMap<String, (Vec<u8>, &'static str)> = BTreeMap::new();
    objects.insert(
        "wire-bucket/small.txt".to_string(),
        (small_body.clone(), "\"small-etag\""),
    );
    objects.insert(
        "wire-bucket/large.bin".to_string(),
        (large_body.clone(), "\"large-etag\""),
    );
    objects.insert(
        "wire-bucket/asset.txt".to_string(),
        (b"sidecar-h1-h2-body".to_vec(), "\"asset-etag\""),
    );
    objects.insert(
        "wire-bucket/asset.txt.gz".to_string(),
        (gz_body.clone(), "\"asset-gz-etag\""),
    );
    objects.insert(
        "wire-bucket/compress-h1.txt".to_string(),
        (compress_body.clone(), "\"compress-h1-etag\""),
    );
    objects.insert(
        "wire-bucket/compress-h2.txt".to_string(),
        (compress_body.clone(), "\"compress-h2-etag\""),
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

    let config = format!(
        r#"
        {{
            admin off
            servers {{
                protocols h1 h2
            }}
            filesystem assets s3 wire-bucket {{
                endpoint http://{s3_addr}
                region us-east-1
                use_path_style true
                insecure true
                access_key WIRETESTKEY
                secret_key WIRETESTSECRET
            }}
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            encode gzip
            file_server {{
                root /
                fs assets
                precompressed gzip
            }}
        }}
        "#
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let h1 = no_proxy_client();
    let h2 = reqwest::Client::builder()
        .no_proxy()
        .http2_prior_knowledge()
        .build()
        .unwrap();
    let small_len = small_body.len().to_string();
    let gz_len = gz_body.len().to_string();

    for (label, client, expected_version, compress_path, compress_etag) in [
        (
            "h1",
            h1,
            reqwest::Version::HTTP_11,
            "/compress-h1.txt",
            "\"compress-h1-etag\"",
        ),
        (
            "h2",
            h2,
            reqwest::Version::HTTP_2,
            "/compress-h2.txt",
            "\"compress-h2-etag\"",
        ),
    ] {
        // Small 200 HEAD.
        recorded.lock().unwrap().clear();
        let resp = client
            .head(server.url(0, "/small.txt"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.version(), expected_version, "{label} small");
        assert_eq!(resp.status(), 200, "{label} small");
        assert_eq!(
            header_str(resp.headers(), "content-length"),
            Some(small_len.as_str()),
            "{label} small"
        );
        assert_eq!(
            header_str(resp.headers(), "content-type"),
            Some("text/plain; charset=utf-8"),
            "{label} small"
        );
        assert_eq!(
            header_str(resp.headers(), "etag"),
            Some("\"small-etag\""),
            "{label} small"
        );
        assert_eq!(
            header_str(resp.headers(), "last-modified"),
            Some(LAST_MODIFIED),
            "{label} small"
        );
        assert_eq!(
            header_str(resp.headers(), "accept-ranges"),
            Some("bytes"),
            "{label} small"
        );
        assert!(
            header_str(resp.headers(), "vary")
                .is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")),
            "{label} small vary"
        );
        assert!(resp.bytes().await.unwrap().is_empty(), "{label} small body");
        assert_eq!(count_object_gets(&recorded), 0, "{label} small GETs");

        // Large (>256 KiB) 200 HEAD.
        recorded.lock().unwrap().clear();
        let resp = client
            .head(server.url(0, "/large.bin"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.version(), expected_version, "{label} large");
        assert_eq!(resp.status(), 200, "{label} large");
        assert_eq!(
            header_str(resp.headers(), "content-length"),
            Some("307200"),
            "{label} large"
        );
        assert_eq!(
            header_str(resp.headers(), "etag"),
            Some("\"large-etag\""),
            "{label} large"
        );
        assert!(resp.bytes().await.unwrap().is_empty(), "{label} large body");
        assert_eq!(count_object_gets(&recorded), 0, "{label} large GETs");

        // Range 206 HEAD.
        recorded.lock().unwrap().clear();
        let resp = client
            .head(server.url(0, "/large.bin"))
            .header("Range", "bytes=10-19")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.version(), expected_version, "{label} range");
        assert_eq!(resp.status(), 206, "{label} range");
        assert_eq!(
            header_str(resp.headers(), "content-length"),
            Some("10"),
            "{label} range"
        );
        assert_eq!(
            header_str(resp.headers(), "content-range"),
            Some("bytes 10-19/307200"),
            "{label} range"
        );
        assert_eq!(
            header_str(resp.headers(), "etag"),
            Some("\"large-etag\""),
            "{label} range"
        );
        assert!(resp.bytes().await.unwrap().is_empty(), "{label} range body");
        assert_eq!(count_object_gets(&recorded), 0, "{label} range GETs");

        // Precompressed `.gz` sidecar HEAD.
        recorded.lock().unwrap().clear();
        let resp = client
            .head(server.url(0, "/asset.txt"))
            .header("Accept-Encoding", "gzip")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.version(), expected_version, "{label} sidecar");
        assert_eq!(resp.status(), 200, "{label} sidecar");
        assert_eq!(
            header_str(resp.headers(), "content-encoding"),
            Some("gzip"),
            "{label} sidecar"
        );
        assert_eq!(
            header_str(resp.headers(), "content-length"),
            Some(gz_len.as_str()),
            "{label} sidecar"
        );
        assert_eq!(
            header_str(resp.headers(), "etag"),
            Some("\"asset-gz-etag-sidecar-gzip\""),
            "{label} sidecar"
        );
        assert!(
            resp.bytes().await.unwrap().is_empty(),
            "{label} sidecar body"
        );
        assert_eq!(count_object_gets(&recorded), 0, "{label} sidecar GETs");

        // Dynamic compression HEAD on cold cache -> identity headers, zero object GETs.
        recorded.lock().unwrap().clear();
        let resp = client
            .head(server.url(0, compress_path))
            .header("Accept-Encoding", "gzip")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.version(), expected_version, "{label} cold");
        assert_eq!(resp.status(), 200, "{label} cold");
        assert_eq!(
            header_str(resp.headers(), "content-encoding"),
            None,
            "{label} cold"
        );
        assert_eq!(
            header_str(resp.headers(), "content-length"),
            Some("4096"),
            "{label} cold"
        );
        assert_eq!(
            header_str(resp.headers(), "etag"),
            Some(compress_etag),
            "{label} cold"
        );
        assert!(resp.bytes().await.unwrap().is_empty(), "{label} cold body");
        assert_eq!(count_object_gets(&recorded), 0, "{label} cold GETs");

        // Warm compression cache via GET, then confirm HEAD emits compressed length and ETag.
        let warm_get = client
            .get(server.url(0, compress_path))
            .header("Accept-Encoding", "gzip")
            .send()
            .await
            .unwrap();
        assert_eq!(warm_get.status(), 200, "{label} warm get");
        assert_eq!(
            header_str(warm_get.headers(), "content-encoding"),
            Some("gzip"),
            "{label} warm get"
        );
        let warm_etag = header_str(warm_get.headers(), "etag").unwrap().to_string();
        let warm_len = warm_get.bytes().await.unwrap().len().to_string();

        recorded.lock().unwrap().clear();
        let resp = client
            .head(server.url(0, compress_path))
            .header("Accept-Encoding", "gzip")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.version(), expected_version, "{label} warm head");
        assert_eq!(resp.status(), 200, "{label} warm head");
        assert_eq!(
            header_str(resp.headers(), "content-encoding"),
            Some("gzip"),
            "{label} warm head"
        );
        assert_eq!(
            header_str(resp.headers(), "content-length"),
            Some(warm_len.as_str()),
            "{label} warm head"
        );
        assert_eq!(
            header_str(resp.headers(), "etag"),
            Some(warm_etag.as_str()),
            "{label} warm head"
        );
        assert!(
            resp.bytes().await.unwrap().is_empty(),
            "{label} warm head body"
        );
        assert_eq!(count_object_gets(&recorded), 0, "{label} warm head GETs");
    }
}
