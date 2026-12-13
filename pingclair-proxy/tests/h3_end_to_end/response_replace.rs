// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌊 End-to-end HTTP/3 parity tests for streaming `replace` and `replace_status` (#360).

use super::*;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use std::io::{Read, Write};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

fn gzip_compress(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).expect("gzip write");
    encoder.finish().expect("gzip finish")
}

fn gzip_decompress(data: &[u8]) -> Vec<u8> {
    let mut decoder = GzDecoder::new(data);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out).expect("valid H3 gzip stream");
    out
}

async fn spawn_h3_site(source: &str) -> SocketAddr {
    let site = pingclair_config::compile(source)
        .expect("compile multi-route H3 Pingclairfile")
        .servers
        .remove(0);
    spawn_h3_server_with(|address| ServerConfig {
        listen: vec![address.to_string()],
        ..site
    })
    .await
}

async fn spawn_chunked_h1_upstream(
    head: &'static str,
    chunks: Vec<Vec<u8>>,
    chunked: bool,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind H3 test upstream");
    let addr = listener.local_addr().expect("upstream addr");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let chunks = chunks.clone();
            tokio::spawn(async move {
                let _ = read_http_head(&mut stream).await;
                if stream.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                for piece in chunks {
                    if chunked {
                        let prefix = format!("{:x}\r\n", piece.len());
                        if stream.write_all(prefix.as_bytes()).await.is_err()
                            || stream.write_all(&piece).await.is_err()
                            || stream.write_all(b"\r\n").await.is_err()
                        {
                            return;
                        }
                    } else if stream.write_all(&piece).await.is_err() {
                        return;
                    }
                    let _ = stream.flush().await;
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                if chunked {
                    let _ = stream.write_all(b"0\r\n\r\n").await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn h3_streaming_replace_straddles_chunks_and_fuses_with_gzip() {
    let body = format!("{} foo-secret mid v123 tail-secret", "padding-".repeat(24));
    let small_chunks: Vec<Vec<u8>> = body.as_bytes().chunks(3).map(|c| c.to_vec()).collect();
    let upstream = spawn_chunked_h1_upstream(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/plain\r\n\
         ETag: \"h3orig\"\r\n\
         Content-Digest: sha-256=:abcd:\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: close\r\n\r\n",
        small_chunks,
        true,
    )
    .await;

    let server = spawn_h3_from_pingclairfile(&format!(
        r#":443 {{
            encode gzip {{
                minimum_length 16
            }}
            replace {{
                "foo-secret" "bar-rewritten"
                "tail-secret" "TAIL-DONE"
                re "v([0-9]+)" "rel-$1"
            }}
            reverse_proxy http://{upstream}
        }}"#
    ))
    .await;

    let resp = h3_attempt(
        H3Attempt {
            extra_headers: &[("accept-encoding", "gzip")],
            ..H3Attempt::to(server, "/stream")
        },
        None,
    )
    .await
    .expect("H3 GET /stream");

    assert_eq!(resp.status, 200);
    assert!(
        resp.headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("content-encoding") && v == "gzip"),
        "expected H3 gzip content-encoding, got: {:?}",
        resp.headers
    );
    assert!(
        resp.headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("etag") && v == "W/\"h3orig\""),
        "expected weakened ETag on H3, got: {:?}",
        resp.headers
    );
    assert!(
        !resp
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-digest")),
        "content-digest must be stripped on H3"
    );

    let decoded = String::from_utf8(gzip_decompress(&resp.body)).expect("utf8");
    assert!(
        decoded.ends_with(" bar-rewritten mid rel-123 TAIL-DONE"),
        "unexpected decoded H3 rewritten body: {decoded:?}"
    );
}

#[tokio::test]
async fn h3_replace_max_size_abandons_and_compressed_refuse_returns_502() {
    let cap_upstream = spawn_chunked_h1_upstream(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        vec![
            b"head-OLD-".to_vec(),
            vec![b'.'; 48],
            b"-tail-OLD".to_vec(),
        ],
        true,
    )
    .await;

    let gz_payload = gzip_compress(b"precompressed-OLD");
    let gz_head = Box::leak(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            gz_payload.len()
        )
        .into_boxed_str(),
    );
    let gz_upstream = spawn_chunked_h1_upstream(gz_head, vec![gz_payload], false).await;

    let server = spawn_h3_site(&format!(
        r#":443 {{
            route /cap/* {{
                replace "OLD" "NEW" {{
                    max_size 32
                }}
                reverse_proxy http://{cap_upstream}
            }}
            route /refuse/* {{
                replace "OLD" "NEW" {{
                    compressed refuse
                }}
                reverse_proxy http://{gz_upstream}
            }}
            route /skip/* {{
                replace "OLD" "NEW"
                reverse_proxy http://{gz_upstream}
            }}
        }}"#
    ))
    .await;

    let cap_resp = h3_get(server, "/cap/item").await.expect("H3 /cap/item");
    assert_eq!(cap_resp.status, 200);
    let cap_text = String::from_utf8_lossy(&cap_resp.body);
    assert!(cap_text.starts_with("head-NEW-"));
    assert!(
        cap_text.ends_with("-tail-OLD"),
        "expected H3 max_size abandon to preserve tail untouched, got {cap_text:?}"
    );

    let refuse_resp = h3_get(server, "/refuse/item")
        .await
        .expect("H3 /refuse/item");
    assert_eq!(refuse_resp.status, 502);

    let skip_resp = h3_get(server, "/skip/item").await.expect("H3 /skip/item");
    assert_eq!(skip_resp.status, 200);
    assert_eq!(
        String::from_utf8(gzip_decompress(&skip_resp.body)).unwrap(),
        "precompressed-OLD"
    );
}

#[tokio::test]
async fn h3_replace_status_splits_across_chunks_and_respects_max_size() {
    let split_upstream = spawn_chunked_h1_upstream(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        vec![
            b"{\"err\":\"ERR_".to_vec(),
            b"GATEWAY\"}".to_vec(),
        ],
        true,
    )
    .await;

    let late_upstream = spawn_chunked_h1_upstream(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        vec![vec![b'p'; 32], b"ERR_GATEWAY".to_vec()],
        true,
    )
    .await;

    let server = spawn_h3_site(&format!(
        r#":443 {{
            route /match/* {{
                replace_status "ERR_GATEWAY" 503 {{
                    max_size 64
                }}
                reverse_proxy http://{split_upstream}
            }}
            route /late/* {{
                replace_status "ERR_GATEWAY" 503 {{
                    max_size 16
                }}
                reverse_proxy http://{late_upstream}
            }}
        }}"#
    ))
    .await;

    let hit = h3_get(server, "/match/check")
        .await
        .expect("H3 /match/check");
    assert_eq!(hit.status, 503);
    assert_eq!(
        String::from_utf8_lossy(&hit.body),
        "{\"err\":\"ERR_GATEWAY\"}"
    );

    let late = h3_get(server, "/late/check").await.expect("H3 /late/check");
    assert_eq!(late.status, 200);
    assert!(String::from_utf8_lossy(&late.body).ends_with("ERR_GATEWAY"));
}
