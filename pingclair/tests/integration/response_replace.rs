// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌊 Real-binary integration matrix for streaming `replace` and `replace_status` (#360).

use super::{Duration, TestServer, no_proxy_client};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

fn gzip_compress(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).expect("gzip write");
    encoder.finish().expect("gzip finish")
}

fn gzip_decompress(data: &[u8]) -> Vec<u8> {
    let mut decoder = GzDecoder::new(data);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out).expect("valid gzip stream");
    out
}

async fn wait_for_file_contains(path: &std::path::Path, needle: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let contents = std::fs::read_to_string(path).unwrap_or_default();
        if contents.contains(needle) {
            return contents;
        }
        assert!(
            Instant::now() < deadline,
            "{} never received {needle:?}; contents:\n{contents}",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn drain_http_request(stream: &mut TcpStream) -> Option<String> {
    let mut head = Vec::with_capacity(512);
    let mut buf = [0u8; 1024];
    loop {
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        head.extend_from_slice(&buf[..n]);
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            let text = String::from_utf8_lossy(&head[..pos]).into_owned();
            return Some(text);
        }
        assert!(head.len() < 16 * 1024, "oversized upstream test request");
    }
}

async fn write_chunked_piece(stream: &mut TcpStream, piece: &[u8]) -> std::io::Result<()> {
    if piece.is_empty() {
        return Ok(());
    }
    let header = format!("{:x}\r\n", piece.len());
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(piece).await?;
    stream.write_all(b"\r\n").await?;
    stream.flush().await
}

async fn write_chunked_eof(stream: &mut TcpStream) -> std::io::Result<()> {
    stream.write_all(b"0\r\n\r\n").await?;
    stream.flush().await
}

async fn spawn_piecewise_upstream(
    headers: &'static str,
    chunks: Vec<Vec<u8>>,
    use_chunked: bool,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind piecewise upstream");
    let addr = listener.local_addr().expect("upstream addr");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let chunks = chunks.clone();
            tokio::spawn(async move {
                if drain_http_request(&mut stream).await.is_none() {
                    return;
                }
                if stream.write_all(headers.as_bytes()).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
                for piece in chunks {
                    if use_chunked {
                        if write_chunked_piece(&mut stream, &piece).await.is_err() {
                            return;
                        }
                    } else if stream.write_all(&piece).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                if use_chunked {
                    let _ = write_chunked_eof(&mut stream).await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn streaming_replace_straddles_chunks_strips_length_and_weakens_etag() {
    let payload = b"hello secret-token world regex-42 end";
    let one_byte_chunks: Vec<Vec<u8>> = payload.chunks(1).map(|c| c.to_vec()).collect();
    let expanding_upstream = spawn_piecewise_upstream(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/plain\r\n\
         Content-Length: 37\r\n\
         ETag: \"v1\"\r\n\
         Content-Digest: sha-256=:deadbeef:\r\n\
         Connection: close\r\n\r\n",
        one_byte_chunks,
        false,
    )
    .await;

    let same_len_payload = b"alpha=1111 beta=2222";
    let same_len_upstream = spawn_piecewise_upstream(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/plain\r\n\
         Content-Length: 20\r\n\
         ETag: \"same\"\r\n\
         Connection: close\r\n\r\n",
        same_len_payload.chunks(3).map(|c| c.to_vec()).collect(),
        false,
    )
    .await;

    let config = format!(
        r#"
        {{
            admin off
        }}
        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            route /expand/* {{
                replace {{
                    "secret-token" "REDACTED_LONG_VALUE"
                    re "regex-([0-9]+)" "id=$1"
                    match {{
                        status 200
                        header Content-Type text/plain*
                    }}
                }}
                reverse_proxy http://{expanding_upstream}
            }}

            route /equal/* {{
                replace "1111" "9999"
                reverse_proxy http://{same_len_upstream}
            }}
        }}
        "#
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = no_proxy_client();
    let expand_resp = client
        .get(format!("http://{}/expand/test", server.address(0)))
        .send()
        .await
        .expect("GET /expand/test");
    assert_eq!(expand_resp.status(), 200);
    assert!(
        expand_resp.headers().get("content-length").is_none(),
        "non-length-preserving replace must remove stale Content-Length"
    );
    assert_eq!(
        expand_resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok()),
        Some("W/\"v1\"")
    );
    assert!(
        expand_resp.headers().get("content-digest").is_none(),
        "content-digest must be stripped after replacement"
    );
    assert_eq!(
        expand_resp.text().await.expect("expand body"),
        "hello REDACTED_LONG_VALUE world id=42 end"
    );

    let equal_resp = client
        .get(format!("http://{}/equal/test", server.address(0)))
        .send()
        .await
        .expect("GET /equal/test");
    assert_eq!(equal_resp.status(), 200);
    assert_eq!(
        equal_resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok()),
        Some("20"),
        "equal-length literal rule should preserve Content-Length"
    );
    assert_eq!(
        equal_resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok()),
        Some("W/\"same\"")
    );
    assert_eq!(
        equal_resp.text().await.expect("equal body"),
        "alpha=9999 beta=2222"
    );
}

#[tokio::test]
async fn streaming_replace_20mb_starts_before_upstream_finishes_and_max_size_abandons() {
    let head_seen = Arc::new(Notify::new());
    let release_tail = Arc::new(Notify::new());
    let head_seen_srv = Arc::clone(&head_seen);
    let release_tail_srv = Arc::clone(&release_tail);

    let listener_20mb = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind 20mb upstream");
    let addr_20mb = listener_20mb.local_addr().expect("20mb addr");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener_20mb.accept().await {
            let release = Arc::clone(&release_tail_srv);
            let _head_seen = Arc::clone(&head_seen_srv);
            tokio::spawn(async move {
                if drain_http_request(&mut stream).await.is_none() {
                    return;
                }
                let head = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                if stream.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                // Pad past the carry window so "head-TOKEN_A" plus padding flushes immediately.
                let mut first = b"head-TOKEN_A-".to_vec();
                first.extend(std::iter::repeat_n(b'.', 64));
                if write_chunked_piece(&mut stream, &first).await.is_err() {
                    return;
                }
                release.notified().await;

                // Stream 20 MiB in 64 KiB chunks before a trailing TOKEN_A match.
                let block = vec![b'x'; 64 * 1024];
                for _ in 0..(20 * 16) {
                    if write_chunked_piece(&mut stream, &block).await.is_err() {
                        return;
                    }
                }
                let _ = write_chunked_piece(&mut stream, b"-TOKEN_A-tail").await;
                let _ = write_chunked_eof(&mut stream).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let cap_upstream = spawn_piecewise_upstream(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        vec![
            b"early-MATCH_ME-mid-".to_vec(),
            vec![b'y'; 96],
            b"-late-MATCH_ME-end".to_vec(),
        ],
        true,
    )
    .await;

    let config = format!(
        r#"
        {{
            admin off
        }}
        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            route /stream20mb/* {{
                replace "TOKEN_A" "REPLACED_B"
                reverse_proxy http://{addr_20mb}
            }}

            route /capped/* {{
                replace "MATCH_ME" "REPLACED" {{
                    max_size 64
                }}
                reverse_proxy http://{cap_upstream}
            }}
        }}
        "#
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = no_proxy_client();
    let mut resp = client
        .get(format!("http://{}/stream20mb/data", server.address(0)))
        .send()
        .await
        .expect("GET /stream20mb/data");
    assert_eq!(resp.status(), 200);

    // First chunk must arrive while upstream is blocked waiting on `release_tail`.
    let mut prefix = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Some(chunk) = resp.chunk().await.expect("first 20mb chunk") {
            prefix.extend_from_slice(&chunk);
            if String::from_utf8_lossy(&prefix).contains("head-REPLACED_B-") {
                break;
            }
        } else {
            break;
        }
    }
    let prefix_str = String::from_utf8_lossy(&prefix);
    assert!(
        prefix_str.contains("head-REPLACED_B-"),
        "expected rewritten prefix before upstream finished 20 MiB stream, got {prefix_str:?}"
    );
    release_tail.notify_one();

    let mut total_bytes = prefix.len();
    let mut tail_window = Vec::new();
    while let Some(chunk) = resp.chunk().await.expect("20mb stream chunk") {
        total_bytes += chunk.len();
        tail_window.extend_from_slice(&chunk);
        if tail_window.len() > 256 {
            let drain = tail_window.len() - 256;
            tail_window.drain(..drain);
        }
    }
    assert!(
        total_bytes > 20 * 1024 * 1024,
        "expected >20 MiB, got {total_bytes}"
    );
    assert!(
        String::from_utf8_lossy(&tail_window).ends_with("-REPLACED_B-tail"),
        "expected trailing replacement at end of 20 MiB stream, got {:?}",
        String::from_utf8_lossy(&tail_window)
    );

    let cap_body = client
        .get(format!("http://{}/capped/test", server.address(0)))
        .send()
        .await
        .expect("GET /capped/test")
        .text()
        .await
        .expect("cap body");
    assert!(cap_body.starts_with("early-REPLACED-mid-"));
    assert!(
        cap_body.ends_with("-late-MATCH_ME-end"),
        "remainder past max_size=64 must stream untouched, got {cap_body:?}"
    );
}

#[tokio::test]
async fn sse_stream_flushes_immediately_and_bypasses_replace_status() {
    let release_event2 = Arc::new(Notify::new());
    let release_event2_srv = Arc::clone(&release_event2);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind SSE upstream");
    let addr = listener.local_addr().expect("SSE addr");

    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await
            && drain_http_request(&mut stream).await.is_some()
        {
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            if stream.write_all(head.as_bytes()).await.is_ok() {
                let _ = write_chunked_piece(&mut stream, b"data: secret-one\n\n").await;
                release_event2_srv.notified().await;
                let _ = write_chunked_piece(&mut stream, b"data: secret-two\n\n").await;
                let _ = write_chunked_eof(&mut stream).await;
                let _ = stream.shutdown().await;
            }
        }
    });

    let config = format!(
        r#"
        {{
            admin off
        }}
        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            route /events/* {{
                replace re "secret-([a-z]+)" "clean-$1"
                replace_status "secret-one" 500
                reverse_proxy http://{addr}
            }}
        }}
        "#
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = no_proxy_client();
    let mut resp = client
        .get(format!("http://{}/events/live", server.address(0)))
        .send()
        .await
        .expect("GET /events/live");
    assert_eq!(
        resp.status(),
        200,
        "replace_status must skip SSE streams instead of delaying headers"
    );

    let first = tokio::time::timeout(Duration::from_secs(5), resp.chunk())
        .await
        .expect("timed out waiting for SSE event 1")
        .expect("SSE chunk result")
        .expect("SSE chunk bytes");
    assert_eq!(first.as_ref(), b"data: clean-one\n\n");

    release_event2.notify_one();
    let mut rest = Vec::new();
    while let Some(chunk) = resp.chunk().await.expect("SSE tail chunk") {
        rest.extend_from_slice(&chunk);
    }
    assert_eq!(rest.as_slice(), b"data: clean-two\n\n");
}

#[tokio::test]
async fn mid_response_client_disconnect_aborts_cleanly_without_leak() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind slow upstream");
    let addr = listener.local_addr().expect("slow upstream addr");
    let aborted = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let aborted_srv = Arc::clone(&aborted);

    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await
            && drain_http_request(&mut stream).await.is_some()
        {
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            if stream.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            for _ in 0..200 {
                let chunk = vec![b'a'; 16 * 1024];
                if write_chunked_piece(&mut stream, &chunk).await.is_err() {
                    aborted_srv.store(true, std::sync::atomic::Ordering::SeqCst);
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    });

    let config = format!(
        r#"
        {{
            admin off
        }}
        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            route /slow/* {{
                replace "aaa" "bbb"
                reverse_proxy http://{addr}
            }}

            route /health {{
                respond "still-alive" 200
            }}
        }}
        "#
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let mut raw = TcpStream::connect(server.address(0))
        .await
        .expect("connect TCP client");
    raw.write_all(b"GET /slow/stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .expect("write raw request");
    let mut buf = [0u8; 512];
    let n = raw.read(&mut buf).await.expect("read initial response");
    assert!(n > 0);
    drop(raw);

    let deadline = Instant::now() + Duration::from_secs(5);
    while !aborted.load(std::sync::atomic::Ordering::SeqCst) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let health = no_proxy_client()
        .get(format!("http://{}/health", server.address(0)))
        .send()
        .await
        .expect("GET /health after client disconnect");
    assert_eq!(health.status(), 200);
    assert_eq!(health.text().await.unwrap(), "still-alive");
}

#[tokio::test]
async fn replace_compression_precompressed_policy_and_file_server_sidecar() {
    let raw_upstream = spawn_piecewise_upstream(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        vec![
            vec![b'a'; 128],
            b" tail_tok".to_vec(),
            b"en".to_vec(),
        ],
        true,
    )
    .await;

    let gz_body = gzip_compress(b"origin already compressed SECRET payload");
    let gz_len = gz_body.len();
    let precompressed_headers = Box::leak(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {gz_len}\r\nConnection: close\r\n\r\n"
        )
        .into_boxed_str(),
    );
    let precompressed_upstream =
        spawn_piecewise_upstream(precompressed_headers, vec![gz_body.clone()], false).await;

    let static_dir = tempfile::tempdir().expect("tempdir for file_server");
    let plain_bytes = "hello static sidecar test ".repeat(40);
    std::fs::write(static_dir.path().join("page.txt"), &plain_bytes).expect("write page.txt");
    std::fs::write(
        static_dir.path().join("page.txt.gz"),
        gzip_compress(plain_bytes.as_bytes()),
    )
    .expect("write page.txt.gz");

    let config = format!(
        r#"
        {{
            admin off
        }}
        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            encode gzip {{
                minimum_length 16
            }}

            root * {static_root}

            route /fused/* {{
                replace "tail_token" "TAIL_OK"
                reverse_proxy http://{raw_upstream}
            }}

            route /pre-skip/* {{
                replace "SECRET" "CLEAN" {{
                    compressed before_encode
                }}
                reverse_proxy http://{precompressed_upstream}
            }}

            route /pre-refuse/* {{
                replace "SECRET" "CLEAN" {{
                    compressed refuse
                }}
                reverse_proxy http://{precompressed_upstream}
            }}

            route /static/* {{
                uri strip_prefix /static
                replace "hello" "hola"
                file_server
            }}
        }}
        "#,
        static_root = static_dir.path().display()
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = no_proxy_client();

    let fused = client
        .get(format!("http://{}/fused/item", server.address(0)))
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .expect("GET /fused/item");
    assert_eq!(fused.status(), 200);
    assert_eq!(
        fused
            .headers()
            .get("content-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    let fused_wire = fused.bytes().await.expect("fused bytes");
    let fused_plain = String::from_utf8(gzip_decompress(&fused_wire)).expect("utf8");
    assert!(
        fused_plain.ends_with(" TAIL_OK"),
        "expected trailing carry flushed into gzip stream before trailer, got {fused_plain:?}"
    );

    let pre_skip = client
        .get(format!("http://{}/pre-skip/item", server.address(0)))
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .expect("GET /pre-skip/item");
    assert_eq!(pre_skip.status(), 200);
    assert_eq!(
        pre_skip
            .headers()
            .get("content-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    assert_eq!(
        String::from_utf8(gzip_decompress(&pre_skip.bytes().await.unwrap())).unwrap(),
        "origin already compressed SECRET payload"
    );

    let pre_refuse = client
        .get(format!("http://{}/pre-refuse/item", server.address(0)))
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .expect("GET /pre-refuse/item");
    assert_eq!(pre_refuse.status(), 502);

    let static_resp = client
        .get(format!("http://{}/static/page.txt", server.address(0)))
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .expect("GET /static/page.txt");
    assert_eq!(static_resp.status(), 200);
    assert_eq!(
        static_resp
            .headers()
            .get("content-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    let static_plain =
        String::from_utf8(gzip_decompress(&static_resp.bytes().await.unwrap())).unwrap();
    assert!(static_plain.starts_with("hola static sidecar test "));
    assert!(!static_plain.contains("hello"));

    // Verify `order replace before encode` is refused at compile time.
    let err = pingclair_config::compile(
        r#"
        {
            order replace before encode
        }
        :8080 {
            respond "ok"
        }
        "#,
    )
    .expect_err("order replace before encode must fail closed");
    assert!(
        err.to_string().contains("encode"),
        "expected explicit encode ordering refusal, got: {err}"
    );
}

#[tokio::test]
async fn replace_status_straddles_chunks_logs_status_and_works_over_h2() {
    let hit_upstream = spawn_piecewise_upstream(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        vec![
            b"{\"msg\":\"pre-".to_vec(),
            b"FATAL_".to_vec(),
            b"ERROR-post\"}".to_vec(),
        ],
        true,
    )
    .await;

    let miss_cap_upstream = spawn_piecewise_upstream(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        vec![vec![b'z'; 40], b"-FATAL_ERROR".to_vec()],
        true,
    )
    .await;

    let wrong_type_upstream = spawn_piecewise_upstream(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        vec![b"FATAL_ERROR".to_vec()],
        true,
    )
    .await;

    let log_dir = tempfile::tempdir().expect("log dir");
    let log_path = log_dir.path().join("replace-status.log");
    let config = format!(
        r#"
        {{
            admin off
            http_port __PINGCLAIR_TEST_HTTP_PORT__
            https_port __PINGCLAIR_TEST_HTTPS_PORT__
            servers {{
                protocols h1 h2
            }}
            log access {{
                output file {log_path}
                format transform "{{request>proto}} {{request>uri}} {{status}}"
            }}
        }}

        https://replace.test:__PINGCLAIR_TEST_HTTPS_PORT__ {{
            tls internal
            log access
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            route /hit/* {{
                replace_status "FATAL_ERROR" 503 {{
                    max_size 64
                    match {{
                        status 200
                        header Content-Type application/json*
                    }}
                }}
                reverse_proxy http://{hit_upstream}
            }}

            route /miss-cap/* {{
                replace_status "FATAL_ERROR" 503 {{
                    max_size 32
                }}
                reverse_proxy http://{miss_cap_upstream}
            }}

            route /wrong-type/* {{
                replace_status "FATAL_ERROR" 503 {{
                    match {{
                        header Content-Type application/json*
                    }}
                }}
                reverse_proxy http://{wrong_type_upstream}
            }}

            route /hit-rewrite/* {{
                replace "FATAL_ERROR" "MASKED_503" {{
                    match {{
                        status 503
                    }}
                }}
                replace_status "FATAL_ERROR" 503 {{
                    max_size 64
                }}
                reverse_proxy http://{hit_upstream}
            }}
        }}
        "#,
        log_path = log_path.display()
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(
        server.wait_until_tls_ready("replace.test").await,
        "HTTPS server failed to start"
    );

    let ca_pem = std::fs::read(
        server
            ._temp_dir
            .path()
            .join("tls/pki/authorities/local/root.crt"),
    )
    .expect("read local root CA");
    let cert = reqwest::Certificate::from_pem(&ca_pem).expect("parse root CA");
    let h2_client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(cert)
        .resolve("replace.test", server.address(0))
        .timeout(Duration::from_secs(10))
        .build()
        .expect("build H2 reqwest client");

    let hit = h2_client
        .get(server.tls_url(0, "replace.test", "/hit/query"))
        .send()
        .await
        .expect("GET /hit/query");
    assert_eq!(hit.version(), reqwest::Version::HTTP_2);
    assert_eq!(hit.status(), 503);
    assert_eq!(
        hit.text().await.expect("hit body"),
        "{\"msg\":\"pre-FATAL_ERROR-post\"}"
    );

    let miss_cap = h2_client
        .get(server.tls_url(0, "replace.test", "/miss-cap/query"))
        .send()
        .await
        .expect("GET /miss-cap/query");
    assert_eq!(miss_cap.status(), 200);
    assert!(miss_cap.text().await.unwrap().ends_with("-FATAL_ERROR"));

    let wrong_type = h2_client
        .get(server.tls_url(0, "replace.test", "/wrong-type/query"))
        .send()
        .await
        .expect("GET /wrong-type/query");
    assert_eq!(wrong_type.status(), 200);
    assert_eq!(wrong_type.text().await.unwrap(), "FATAL_ERROR");

    let hit_rewrite = h2_client
        .get(server.tls_url(0, "replace.test", "/hit-rewrite/query"))
        .send()
        .await
        .expect("GET /hit-rewrite/query");
    assert_eq!(hit_rewrite.version(), reqwest::Version::HTTP_2);
    assert_eq!(hit_rewrite.status(), 503);
    assert_eq!(
        hit_rewrite.text().await.unwrap(),
        "{\"msg\":\"pre-MASKED_503-post\"}"
    );

    let logs = wait_for_file_contains(&log_path, "/hit/query 503").await;
    assert!(
        logs.contains("HTTP/2.0 /hit/query 503") || logs.contains("HTTP/2 /hit/query 503"),
        "expected rewritten status 503 in access log, got:\n{logs}"
    );
}
