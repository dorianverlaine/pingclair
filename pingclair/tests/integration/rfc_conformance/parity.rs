// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🤝 Cross-server parity: properties wanted because a reference implementation
//! has them, not because a clause of an RFC demands them.
//!
//! They live in this tree deliberately: a difference from the recorded
//! reference reading (`docs/guardrails/config.md`) is a finding — just a
//! lower-priority one than a protocol violation — and a test is the cheapest
//! way to record that it was seen rather than missed. Each doc comment says what
//! this build does; the readings and measurements behind the expectations are
//! recorded in the engineering memory repository.

use super::{ScriptedUpstream, TestServer, raw_http1, site};
use crate::{no_proxy_client, read_until_marker};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// 🧩 An unknown `{placeholder}` is left as written.
///
/// A body containing literal braces — JSON, JavaScript, documentation — must
/// survive, and replacing the unknown name with nothing is the one answer that
/// silently changes content the operator wrote.
///
/// 📌 This is the upstream Caddyfile's replacer rule, which the Pingclairfile
/// follows.
#[tokio::test]
async fn test_unknown_placeholder_is_preserved() {
    let mut server = TestServer::new_pingclairfile(&site(r#"respond "open {brace} close""#));
    assert!(server.wait_until_ready().await, "server failed to start");

    let (head, body) = raw_http1(
        &server,
        b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    )
    .await;
    server.stop();

    assert!(head.starts_with("http/1.1 200"), "{head}");
    assert_eq!(
        body, b"open {brace} close",
        "text the operator wrote must not be rewritten"
    );
}

/// 🗜️ A ranged request for a precompressed file ranges over the compressed
/// representation.
///
/// This build answers `206` with `Content-Encoding: gzip` and a `Content-Range`
/// over the sidecar's length, so the representation a client negotiated is the
/// one it ranges over; the recorded reference reading does the same, and both
/// the measurement and the source line behind that claim live in the memory
/// repository (the first version of this comment asserted the opposite and was
/// wrong).
#[tokio::test]
async fn test_precompressed_range_uses_the_compressed_representation() {
    use std::io::Write;

    let root = tempfile::tempdir().unwrap();
    let body = b"0123456789".repeat(200);
    std::fs::write(root.path().join("range.txt"), &body).unwrap();
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&body).unwrap();
    let compressed = encoder.finish().unwrap();
    std::fs::write(root.path().join("range.txt.gz"), &compressed).unwrap();

    let mut server = TestServer::new_pingclairfile(&site(&format!(
        "root * {}\n            file_server {{\n                precompressed gzip\n            }}",
        root.path().display()
    )));
    assert!(server.wait_until_ready().await, "server failed to start");

    let (head, _) = raw_http1(
        &server,
        b"GET /range.txt HTTP/1.1\r\nHost: test\r\nAccept-Encoding: gzip\r\n\
          Range: bytes=0-9\r\nConnection: close\r\n\r\n",
    )
    .await;
    server.stop();

    assert!(head.starts_with("http/1.1 206"), "{head}");
    assert!(
        head.contains("\r\ncontent-encoding: gzip"),
        "the negotiated representation is the one a range applies to: {head}"
    );
    assert!(
        head.contains(&format!("/{}", compressed.len())),
        "the range describes the sidecar, not the original: {head}"
    );
}

/// 🌊 A response with a known length still leaves the proxy as it is produced.
///
/// A body whose length is declared must still leave the proxy as it is
/// produced; this check asks that of Pingclair, because a bounded event stream
/// that declares its length is otherwise silent until it ends. The origin here writes one event, waits,
/// then writes a second, and the assertion is about the first event's *arrival*
/// rather than the response's contents.
#[tokio::test]
async fn test_known_length_body_arrives_before_it_ends() {
    let events = b"data: one\n\ndata: two\n\n";
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n",
        events.len()
    );
    let first = [head.as_bytes(), b"data: one\n\n"].concat();
    let upstream = ScriptedUpstream::start(
        vec![first, b"data: two\n\n".to_vec()],
        Duration::from_millis(700),
    )
    .await;

    let mut server = TestServer::new_pingclairfile(&site(&format!(
        "reverse_proxy 127.0.0.1:{}",
        upstream.address.port()
    )));
    assert!(server.wait_until_ready().await, "server failed to start");

    let mut stream = tokio::net::TcpStream::connect(server.address(0))
        .await
        .unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let first_event = tokio::time::timeout(Duration::from_millis(400), async {
        let mut seen = Vec::new();
        loop {
            let mut chunk = [0u8; 1024];
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return None,
                Ok(read) => {
                    seen.extend_from_slice(&chunk[..read]);
                    if seen.windows(9).any(|window| window == b"data: one") {
                        return Some(seen);
                    }
                }
            }
        }
    })
    .await;
    server.stop();

    let first_bytes = first_event
        .expect("a body produced incrementally must leave the proxy incrementally")
        .expect("first event must arrive before the stream closes");
    let head = String::from_utf8_lossy(&first_bytes).to_ascii_lowercase();
    assert!(
        head.contains(&format!("\r\ncontent-length: {}", events.len())),
        "a known-length event stream must keep its declared Content-Length: {head}"
    );
}

/// 🌊 An ordinary `text/plain` proxied HTTP/1.1 response with a declared
/// `Content-Length` streams each chunk immediately without `flush_interval -1`.
///
/// The origin sends response headers with `Content-Length` plus the first chunk,
/// then blocks on a channel until the client proves it has received that first
/// chunk before emitting the second. Without per-chunk flushing in
/// `ContentLength` mode (#296), the first chunk sits in the stream write buffer
/// waiting for the rest of the body and the client times out before chunk two
/// is ever sent.
#[tokio::test]
async fn test_known_length_text_plain_body_streams_per_chunk_with_content_length_intact() {
    let chunk1 = b"first-known-length-chunk\n";
    let chunk2 = b"second-known-length-chunk\n";
    let total = chunk1.len() + chunk2.len();

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind incremental known-length origin");
    let upstream_port = listener.local_addr().unwrap().port();
    let (chunk1_received_tx, chunk1_received_rx) = tokio::sync::oneshot::channel::<()>();
    let chunk2_sent = Arc::new(AtomicBool::new(false));
    let chunk2_sent_origin = Arc::clone(&chunk2_sent);

    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept proxied request");
        let _ = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(5)).await;
        let first_flight = [
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
            chunk1.as_slice(),
        ]
        .concat();
        stream.write_all(&first_flight).await.unwrap();
        stream.flush().await.unwrap();

        // 🚧 Hold chunk two until the client proves chunk one arrived through
        // the proxy. A timeout exits cleanly so a failed run does not leak a task.
        if tokio::time::timeout(Duration::from_secs(5), chunk1_received_rx)
            .await
            .is_ok_and(|res| res.is_ok())
        {
            chunk2_sent_origin.store(true, Ordering::SeqCst);
            stream.write_all(chunk2).await.unwrap();
            stream.flush().await.unwrap();
        }
        let _ = stream.shutdown().await;
    });

    // 🧾 Plain `reverse_proxy` with no `flush_interval -1` and no SSE content type.
    let mut server =
        TestServer::new_pingclairfile(&site(&format!("reverse_proxy 127.0.0.1:{upstream_port}")));
    assert!(server.wait_until_ready().await, "server failed to start");

    let mut stream = tokio::net::TcpStream::connect(server.address(0))
        .await
        .unwrap();
    stream.set_nodelay(true).unwrap();
    stream
        .write_all(b"GET /stream HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();

    // 🌊 Read until chunk one arrives while the origin is still blocked before chunk two.
    let mut received = Vec::new();
    let chunk1_arrived = tokio::time::timeout(Duration::from_secs(5), async {
        let mut buf = [0u8; 1024];
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return false,
                Ok(read) => {
                    received.extend_from_slice(&buf[..read]);
                    if let Some(split) =
                        received.windows(4).position(|window| window == b"\r\n\r\n")
                        && received[split + 4..]
                            .windows(chunk1.len())
                            .any(|window| window == chunk1)
                    {
                        return true;
                    }
                }
            }
        }
    })
    .await;

    assert_eq!(
        chunk1_arrived,
        Ok(true),
        "chunk one must reach the client before chunk two is sent: {:?}",
        String::from_utf8_lossy(&received)
    );
    assert!(
        !chunk2_sent.load(Ordering::SeqCst),
        "origin must not have sent chunk two yet when chunk one arrived"
    );

    // 🔓 Release chunk two and read the remainder of the response to EOF.
    chunk1_received_tx
        .send(())
        .expect("origin should still be waiting to send chunk two");
    let rest_read = tokio::time::timeout(Duration::from_secs(5), async {
        let mut buf = [0u8; 1024];
        loop {
            match stream.read(&mut buf).await {
                Ok(0) => return Ok(()),
                Ok(read) => received.extend_from_slice(&buf[..read]),
                Err(error) => return Err(error),
            }
        }
    })
    .await;
    upstream_task.await.unwrap();
    server.stop();

    assert!(
        matches!(rest_read, Ok(Ok(()))),
        "reading the rest of the response must finish cleanly: {rest_read:?}"
    );
    let split = received
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("complete HTTP/1.1 response head");
    let head = String::from_utf8_lossy(&received[..split]).to_ascii_lowercase();
    let body = &received[split + 4..];

    assert!(head.starts_with("http/1.1 200"), "{head}");
    assert!(
        head.contains(&format!("\r\ncontent-length: {total}")),
        "proxied response must preserve its declared Content-Length: {head}"
    );
    assert!(
        !head.contains("\r\ntransfer-encoding:"),
        "known-length streaming must not switch to chunked framing: {head}"
    );
    assert_eq!(
        body,
        [chunk1.as_slice(), chunk2.as_slice()].concat().as_slice(),
        "client must receive the exact combined body"
    );
}

/// 🧯 A truncated upstream still answers an HTTP/2 client.
///
/// The response head the proxy already formed is passed along; a stream reset
/// with no status at all leaves the client — and the operator reading the access
/// log — with nothing to act on.
///
/// ⏳ The h2 side of this has not been compared against the recorded reading
/// yet; the differential harness in `pingclair-tests` is where that measurement
/// belongs.
#[tokio::test]
async fn test_truncated_upstream_answers_an_h2_client() {
    let upstream = ScriptedUpstream::start(
        vec![
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\n0123456789"
                .to_vec(),
        ],
        Duration::ZERO,
    )
    .await;
    let mut server = TestServer::new_pingclairfile(&site(&format!(
        "reverse_proxy 127.0.0.1:{}",
        upstream.address.port()
    )));
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = reqwest::Client::builder()
        .no_proxy()
        .http2_prior_knowledge()
        .build()
        .unwrap();
    // Whether the reset beats the response is a race inside the proxy, so one
    // request can pass by luck: whatever the scheduler does, no attempt may end
    // in a bare reset.
    let mut outcomes = Vec::new();
    for _ in 0..5 {
        outcomes.push(match client.get(server.url(0, "/")).send().await {
            Ok(response) => Ok(response.status().as_u16()),
            Err(error) => Err(error.to_string()),
        });
    }
    server.stop();

    for outcome in &outcomes {
        match outcome {
            Ok(status) => assert!(
                (200..600).contains(status),
                "the client must receive a status: {outcomes:?}"
            ),
            Err(error) => panic!("the client must not be left with a bare stream reset: {error}"),
        }
    }
}

/// 🧯 A truncated flushing route must not read as a complete HTTP/1.1
/// response.
///
/// This is the same origin break the HTTP/2 test above pins: the origin
/// declares 1 MiB, writes 256 KiB and hangs up. With per-chunk HTTP/1
/// `Content-Length` flushing (#296), `flush_interval -1` preserves the origin's
/// declared `Content-Length` rather than switching to close-delimited framing,
/// so the missing 768 KiB still surfaces as a read error at the client.
#[tokio::test]
async fn test_truncated_flushing_response_is_not_a_clean_h1_end() {
    let upstream = ScriptedUpstream::start(
        vec![
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
              Content-Length: 1048576\r\n\r\n"
                .to_vec(),
            vec![b'x'; 256 * 1024],
        ],
        Duration::ZERO,
    )
    .await;
    let mut server = TestServer::new_pingclairfile(&site(&format!(
        "reverse_proxy 127.0.0.1:{} {{\n                flush_interval -1\n            }}",
        upstream.address.port()
    )));
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = no_proxy_client();
    let outcome = async {
        let response = client.get(server.url(0, "/")).send().await?;
        let status = response.status();
        let body = response.bytes().await?;
        Ok::<_, reqwest::Error>((status, body.len()))
    }
    .await;
    server.stop();

    match outcome {
        // The break reached the client — a failed body read is the signal.
        Err(_) => {}
        Ok((status, bytes)) => panic!(
            "the origin stopped 768 KiB short, yet the client read a complete \
             response: {status} {bytes} bytes"
        ),
    }
}

/// 🔁 A flushing route keeps its declared `Content-Length` and its HTTP/1.1
/// connection for the next request.
///
/// With per-chunk HTTP/1 `Content-Length` flushing (#296), `flush_interval -1`
/// no longer strips the declared length, so the response keeps `Content-Length`
/// intact and the second request rides the same keep-alive connection.
#[tokio::test]
async fn test_flushing_route_keeps_its_h1_connection() {
    let upstream = ScriptedUpstream::start(
        vec![
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello"
                .to_vec(),
        ],
        Duration::ZERO,
    )
    .await;
    let mut server = TestServer::new_pingclairfile(&site(&format!(
        "reverse_proxy 127.0.0.1:{} {{\n                flush_interval -1\n            }}",
        upstream.address.port()
    )));
    assert!(server.wait_until_ready().await, "server failed to start");

    let mut stream = tokio::net::TcpStream::connect(server.address(0))
        .await
        .unwrap();
    stream
        .write_all(b"GET /one HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .unwrap();
    let first = read_until_marker(&mut stream, b"hello", Duration::from_secs(5)).await;
    stream
        .write_all(b"GET /two HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .unwrap();
    let second = read_until_marker(&mut stream, b"hello", Duration::from_secs(5)).await;
    server.stop();

    let first_head = String::from_utf8_lossy(&first).to_ascii_lowercase();
    assert!(
        first_head.contains("\r\ncontent-length: 5"),
        "a known-length response on a flushing route must keep its declared \
         length: {first_head}"
    );
    assert!(
        !first_head.contains("\r\ntransfer-encoding:"),
        "a known-length response must not be re-framed as chunked: {first_head}"
    );
    assert!(
        second
            .windows(b"HTTP/1.1 200".len())
            .any(|window| window == b"HTTP/1.1 200"),
        "the second response must arrive on the same connection"
    );
}

/// 🔁 A genuinely lengthless HTTP/1.1 origin response is framed as chunked so
/// the downstream connection stays reusable (#304).
///
/// An origin that sends neither `Content-Length` nor `Transfer-Encoding` would
/// otherwise leave Pingora in close-delimited mode, tearing down keep-alive on
/// every response. Adding `Transfer-Encoding: chunked` on HTTP/1.1 preserves
/// connection reuse for the second request.
#[tokio::test]
async fn test_lengthless_h1_origin_is_framed_as_chunked_and_keeps_connection() {
    let upstream = ScriptedUpstream::start(
        vec![b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello".to_vec()],
        Duration::ZERO,
    )
    .await;
    let mut server = TestServer::new_pingclairfile(&site(&format!(
        "reverse_proxy 127.0.0.1:{}",
        upstream.address.port()
    )));
    assert!(server.wait_until_ready().await, "server failed to start");

    let mut stream = tokio::net::TcpStream::connect(server.address(0))
        .await
        .unwrap();
    stream
        .write_all(b"GET /one HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .unwrap();
    let first = read_until_marker(&mut stream, b"0\r\n\r\n", Duration::from_secs(5)).await;
    stream
        .write_all(b"GET /two HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .unwrap();
    let second = read_until_marker(&mut stream, b"0\r\n\r\n", Duration::from_secs(5)).await;
    server.stop();

    let first_head = String::from_utf8_lossy(&first).to_ascii_lowercase();
    assert!(
        first_head.contains("transfer-encoding: chunked"),
        "a lengthless HTTP/1.1 response must frame its body, not lean on the \
         close: {first_head}"
    );
    assert!(
        second
            .windows(b"HTTP/1.1 200".len())
            .any(|window| window == b"HTTP/1.1 200"),
        "the second response must arrive on the same connection"
    );
}

/// ⚖️ A zero weight means the upstream is not chosen.
///
/// No RFC clause covers load-balancer weights, so this is the repository's own
/// fail-closed rule: an operator draining a backend for a cutover is entitled to
/// have the configuration mean what it says, and a silently clamped weight is
/// the one answer that satisfies nobody.
///
/// 📌 The recorded reference reading agrees, from its source; both the source
/// line and the reading live in the memory repository.
#[tokio::test]
async fn test_zero_weight_upstream_receives_no_traffic() {
    let drained = ScriptedUpstream::start(
        vec![b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()],
        Duration::ZERO,
    )
    .await;
    let live = ScriptedUpstream::start(
        vec![b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()],
        Duration::ZERO,
    )
    .await;
    let mut server = TestServer::new_pingclairfile(&site(&format!(
        "reverse_proxy 127.0.0.1:{} 127.0.0.1:{} {{\n                lb_policy weighted_round_robin 0 1\n            }}",
        drained.address.port(),
        live.address.port()
    )));
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    for _ in 0..6 {
        let _ = client.get(server.url(0, "/")).send().await;
    }
    let drained_head = drained.request_head().await;
    let live_head = live.request_head().await;
    server.stop();

    assert!(
        live_head.contains("GET /"),
        "the weighted upstream must receive traffic: {live_head:?}"
    );
    assert!(
        drained_head.is_empty(),
        "a zero-weight upstream must not be selected: {drained_head:?}"
    );
}

/// 🍪 Every `+Set-Cookie` written in one `header` block is sent.
///
/// Multiple cookies cannot be folded into one field (RFC 6265 §3 forbids it) and
/// repeated fields are ordinary HTTP (RFC 9110 §5.3), so a site that configures
/// two cookies has no way to express itself if the compiled shape keeps one value
/// per name. The block form emits both.
#[tokio::test]
async fn test_header_block_keeps_every_set_cookie() {
    let mut server = TestServer::new_pingclairfile(&site(
        "header {\n                +Set-Cookie \"a=1; Path=/\"\n                +Set-Cookie \"b=2; Path=/\"\n            }\n            respond \"ok\"",
    ));
    assert!(server.wait_until_ready().await, "server failed to start");

    let (head, _) = raw_http1(
        &server,
        b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    )
    .await;
    server.stop();

    let cookies = head
        .lines()
        .filter(|line| line.starts_with("set-cookie:"))
        .count();
    assert_eq!(cookies, 2, "both configured cookies must be sent: {head}");
}

/// 🏷️ An upstream's `Server` field line reaches the client unchanged, and a
/// response this server wrote itself carries ours.
///
/// What a client sees is the origin's product string when there is one, and
/// this build's own when there is not. This server used to insert `Pingclair`
/// over whatever arrived, which is why monitoring that identifies an origin, or
/// a mixed fleet comparing nodes, saw something different (#159).
///
/// 📌 The recorded reference reading does the same two things; its source lines
/// and the measurement are in the memory repository.
#[tokio::test]
async fn test_the_upstreams_server_header_survives_the_proxy() {
    let upstream = ScriptedUpstream::start(
        vec![
            b"HTTP/1.1 200 OK\r\nServer: audit-upstream/u1\r\nContent-Length: 2\r\n\r\nok".to_vec(),
        ],
        Duration::ZERO,
    )
    .await;
    let mut server = TestServer::new_pingclairfile(&site(&format!(
        "reverse_proxy 127.0.0.1:{}",
        upstream.address.port()
    )));
    assert!(server.wait_until_ready().await, "server failed to start");

    let (head, _) = raw_http1(
        &server,
        b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    )
    .await;
    server.stop();

    let identifications: Vec<String> = head
        .lines()
        .filter(|line| line.to_ascii_lowercase().starts_with("server:"))
        .map(|line| line.trim().to_ascii_lowercase())
        .collect();
    assert_eq!(
        identifications,
        vec!["server: audit-upstream/u1".to_string()],
        "the origin's own product string must survive: {head}"
    );
    // 🤝 `Via` still names *this* intermediary, appended to whatever chain the
    // request already crossed — the token is our product name because that is
    // what the field is for (RFC 9110 §7.6.3).
    let via = head
        .lines()
        .find(|line| line.to_ascii_lowercase().starts_with("via:"))
        .unwrap_or_default()
        .to_ascii_lowercase();
    assert!(via.contains("1.1 pingclair"), "got: {via:?} in {head}");
}

/// 🏷️ A response this server produced itself still says so.
#[tokio::test]
async fn test_a_local_response_carries_our_server_header() {
    let mut server = TestServer::new_pingclairfile(&site(r#"respond "local""#));
    assert!(server.wait_until_ready().await, "server failed to start");

    let (head, _) = raw_http1(
        &server,
        b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    )
    .await;
    server.stop();

    let identifications: Vec<String> = head
        .lines()
        .filter(|line| line.to_ascii_lowercase().starts_with("server:"))
        .map(|line| line.trim().to_ascii_lowercase())
        .collect();
    assert_eq!(identifications, vec!["server: pingclair".to_string()]);
}

/// ✅ `header X v` produces one field line, even when the origin sent its own.
///
/// This is the recorded decision from pingclair#272: this server replaces, and
/// the verb says what it does; repeated values are what `+` is for. The
/// reference readings keep both values instead, so the difference is deliberate
/// and the ADR records why. The test exists so the choice is visible to whoever
/// next reads the compatibility note.
#[tokio::test]
async fn test_header_set_yields_one_field_line() {
    let upstream = ScriptedUpstream::start(
        vec![b"HTTP/1.1 200 OK\r\nX-Test: from-origin\r\nContent-Length: 2\r\n\r\nok".to_vec()],
        Duration::ZERO,
    )
    .await;
    let mut server = TestServer::new_pingclairfile(&site(&format!(
        "reverse_proxy 127.0.0.1:{}",
        upstream.address.port()
    )));
    assert!(server.wait_until_ready().await, "server failed to start");

    let (head, _) = raw_http1(
        &server,
        b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    )
    .await;
    server.stop();

    let values = head
        .lines()
        .filter(|line| line.starts_with("x-test:"))
        .count();
    assert_eq!(values, 1, "one configured value, one field line: {head}");
}

/// 🧭 `uri` resolves placeholders in every operand, not just `replace`.
///
/// A configuration that loads cleanly and then strips nothing sends traffic to
/// a path the operator did not write — and `validate` says the file is fine. A
/// `strip_prefix` containing a named-matcher capture either resolves or should
/// be refused.
#[tokio::test]
async fn test_uri_strip_prefix_resolves_placeholders() {
    let upstream = ScriptedUpstream::start(
        vec![b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()],
        Duration::ZERO,
    )
    .await;
    let mut server = TestServer::new_pingclairfile(&site(&format!(
        "@m {{\n                path_regexp sample ^/api/static/([^/]+)/.*$\n            }}\n            handle @m {{\n                uri strip_prefix /api/static/{{re.sample.1}}\n                reverse_proxy 127.0.0.1:{}\n            }}",
        upstream.address.port()
    )));
    assert!(server.wait_until_ready().await, "server failed to start");

    let mut stream = tokio::net::TcpStream::connect(server.address(0))
        .await
        .unwrap();
    tokio::io::AsyncWriteExt::write_all(
        &mut stream,
        b"GET /api/static/plain/icon.jpg HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let _ = super::read_http1_to_end(&mut stream).await;
    let head = upstream.request_head().await;
    server.stop();

    assert!(
        head.starts_with("GET /icon.jpg "),
        "the captured prefix must be stripped: {head:?}"
    );
}

/// 📝 An origin that keeps every byte it was sent, body and trailer included.
///
/// The shared helper in this tree records only the request head, because every
/// other check here is about a header. A trailer question is about the body, so
/// this one reads on for a moment after the head and hands back the whole
/// transcript.
async fn recording_origin() -> (
    std::net::SocketAddr,
    std::sync::Arc<tokio::sync::Mutex<Vec<u8>>>,
) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind a recording origin");
    let address = listener.local_addr().expect("origin address");
    let transcript = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let recorder = std::sync::Arc::clone(&transcript);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let recorder = std::sync::Arc::clone(&recorder);
            tokio::spawn(async move {
                let mut seen = Vec::new();
                let mut chunk = [0u8; 4096];
                // A short read window rather than a framing parser: the question
                // is whether the trailer bytes arrived at all, and a proxy that
                // drops them sends nothing to wait for.
                let _ = tokio::time::timeout(Duration::from_millis(400), async {
                    loop {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(read) => {
                                seen.extend_from_slice(&chunk[..read]);
                                if seen.ends_with(b"\r\n\r\n") && seen.len() > 8 {
                                    break;
                                }
                            }
                        }
                    }
                })
                .await;
                recorder.lock().await.extend_from_slice(&seen);
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (address, transcript)
}

/// 📥 An origin that reads every upstream byte until EOF (or timeout) before replying.
///
/// Unlike `recording_origin`, this never stops early at the header-terminating
/// `\r\n\r\n`, so chunked body assertions cannot race with packet splitting.
async fn recording_origin_full() -> (
    std::net::SocketAddr,
    std::sync::Arc<tokio::sync::Mutex<Vec<u8>>>,
) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind a recording origin");
    let address = listener.local_addr().expect("origin address");
    let transcript = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let recorder = std::sync::Arc::clone(&transcript);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let recorder = std::sync::Arc::clone(&recorder);
            tokio::spawn(async move {
                let mut seen = Vec::new();
                let mut chunk = [0u8; 4096];
                let _ = tokio::time::timeout(Duration::from_millis(400), async {
                    loop {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(read) => {
                                seen.extend_from_slice(&chunk[..read]);
                                if let Some(header_end) =
                                    seen.windows(4).position(|w| w == b"\r\n\r\n")
                                    && seen[header_end + 4..].ends_with(b"0\r\n\r\n")
                                {
                                    break;
                                }
                            }
                        }
                    }
                })
                .await;
                recorder.lock().await.extend_from_slice(&seen);
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (address, transcript)
}

/// 🧾 An undeclared request trailer is refused with 501, never silently dropped.
///
/// RFC 9112 §7.1.2 makes the trailer section part of the chunked body, so a proxy
/// that forwards the body without it forwards a different message — and the
/// client is told `200 OK`. `aws-chunked` uploads put a checksum there and
/// announce it with `x-amz-trailer` rather than `Trailer:`, so the quiet path is
/// the one real clients take.
///
/// With Pingora's opt-in `reject_trailers` enabled, Pingclair fails closed with
/// `501 Not Implemented` and aborts the upstream request before sending a valid
/// `0\r\n\r\n` terminator.
#[tokio::test]
async fn test_undeclared_request_trailer_is_not_silently_dropped() {
    let (address, transcript) = recording_origin_full().await;
    let mut server = TestServer::new_pingclairfile(&site(&format!(
        "reverse_proxy 127.0.0.1:{}",
        address.port()
    )));
    assert!(server.wait_until_ready().await, "server failed to start");

    let (head, _) = raw_http1(
        &server,
        b"POST /upload HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\
          Content-Type: text/plain\r\nConnection: close\r\n\r\n\
          5\r\nhello\r\n0\r\nx-amz-checksum-crc64nvme: abc123\r\n\r\n",
    )
    .await;
    let seen = transcript.lock().await.clone();
    server.stop();

    assert!(
        head.starts_with("http/1.1 501"),
        "undeclared chunked trailer must be rejected with 501: head={head:?} seen={:?}",
        String::from_utf8_lossy(&seen)
    );
    assert!(
        !seen.windows(5).any(|window| window == b"0\r\n\r\n"),
        "upstream must not receive a terminating 0\\r\\n\\r\\n when trailers were rejected: seen={:?}",
        String::from_utf8_lossy(&seen)
    );
    assert!(
        !seen
            .windows(25)
            .any(|window| window == b"x-amz-checksum-crc64nvme: "),
        "rejected trailer must not be forwarded upstream: seen={:?}",
        String::from_utf8_lossy(&seen)
    );
}

/// ✅ A chunked POST without trailers continues to succeed with 200 OK.
#[tokio::test]
async fn test_chunked_post_without_trailers_succeeds() {
    let (address, transcript) = recording_origin_full().await;
    let mut server = TestServer::new_pingclairfile(&site(&format!(
        "reverse_proxy 127.0.0.1:{}",
        address.port()
    )));
    assert!(server.wait_until_ready().await, "server failed to start");

    let (head, _) = raw_http1(
        &server,
        b"POST /upload HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\
          Content-Type: text/plain\r\nConnection: close\r\n\r\n\
          5\r\nhello\r\n0\r\n\r\n",
    )
    .await;
    let seen = transcript.lock().await.clone();
    server.stop();

    assert!(
        head.starts_with("http/1.1 200"),
        "chunked POST without trailers must succeed: head={head:?} seen={:?}",
        String::from_utf8_lossy(&seen)
    );
    assert!(
        seen.windows(5).any(|window| window == b"hello"),
        "body bytes must reach the origin: seen={:?}",
        String::from_utf8_lossy(&seen)
    );
    assert!(
        seen.windows(5).any(|window| window == b"0\r\n\r\n"),
        "chunked terminator must reach the origin: seen={:?}",
        String::from_utf8_lossy(&seen)
    );
}

/// 🚫 HTTP chunked `x-amz-trailer` requests fail fast with 501 before proxying.
#[tokio::test]
async fn test_chunked_x_amz_trailer_is_rejected_with_501() {
    let (address, transcript) = recording_origin().await;
    let mut server = TestServer::new_pingclairfile(&site(&format!(
        "reverse_proxy 127.0.0.1:{}",
        address.port()
    )));
    assert!(server.wait_until_ready().await, "server failed to start");

    let (head, _) = raw_http1(
        &server,
        b"PUT /object HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: gzip, CHUNKED\r\n\
          x-amz-trailer: x-amz-checksum-crc64nvme\r\nConnection: close\r\n\r\n\
          5\r\nhello\r\n0\r\nx-amz-checksum-crc64nvme: abc123\r\n\r\n",
    )
    .await;
    let seen = transcript.lock().await.clone();
    server.stop();

    assert!(
        head.starts_with("http/1.1 501"),
        "chunked x-amz-trailer request must fail fast with 501: head={head:?}"
    );
    assert!(
        seen.is_empty(),
        "fast-failed request must not reach the origin: seen={:?}",
        String::from_utf8_lossy(&seen)
    );
}

/// ✅ `Content-Length` + `Content-Encoding: aws-chunked` + `x-amz-trailer` passes through intact.
#[tokio::test]
async fn test_aws_chunked_content_length_x_amz_trailer_passes_through() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind origin");
    let address = listener.local_addr().expect("origin address");
    let payload = b"5\r\nhello\r\n0\r\nx-amz-checksum-crc32:AAAAAA==\r\n\r\n";
    let received_body = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let body_store = Arc::clone(&received_body);
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let header_end = loop {
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    }
                }
            };
            while buf.len() - header_end < payload.len() {
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            body_store
                .lock()
                .await
                .extend_from_slice(&buf[header_end..]);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
            let _ = stream.shutdown().await;
        }
    });

    let mut server = TestServer::new_pingclairfile(&site(&format!(
        "reverse_proxy 127.0.0.1:{}",
        address.port()
    )));
    assert!(server.wait_until_ready().await, "server failed to start");

    let mut request = format!(
        "PUT /object HTTP/1.1\r\nHost: test\r\nContent-Encoding: aws-chunked\r\n\
         x-amz-trailer: x-amz-checksum-crc32\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        payload.len()
    )
    .into_bytes();
    request.extend_from_slice(payload);

    let (head, _) = raw_http1(&server, &request).await;
    let body = received_body.lock().await.clone();
    server.stop();

    assert!(
        head.starts_with("http/1.1 200"),
        "Content-Length aws-chunked request must pass through: head={head:?}"
    );
    assert_eq!(
        body.as_slice(),
        payload,
        "aws-chunked payload bytes including trailing checksum must reach the origin intact"
    );
}

/// 🩺 A backend that keeps failing in the response phase stops being chosen.
///
/// No RFC clause covers load-balancer health, so this is the repository's own
/// fail-closed rule, matching the recorded reference reading: a peer is ejected
/// after a small number of failures within a window, and both numbers are
/// configurable. The check asks for the modest version: after a first failure,
/// stop sending it new traffic.
#[tokio::test]
async fn test_a_truncating_backend_stops_receiving_traffic() {
    let truncating = ScriptedUpstream::start(
        vec![
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\n0123456789"
                .to_vec(),
        ],
        Duration::ZERO,
    )
    .await;
    let healthy = ScriptedUpstream::start(
        vec![b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()],
        Duration::ZERO,
    )
    .await;
    let mut server = TestServer::new_pingclairfile(&site(&format!(
        "reverse_proxy 127.0.0.1:{} 127.0.0.1:{}",
        truncating.address.port(),
        healthy.address.port()
    )));
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    for _ in 0..6 {
        let _ = client.get(server.url(0, "/")).send().await;
    }
    let bad = truncating.request_head().await;
    let good = healthy.request_head().await;
    server.stop();

    assert!(
        good.contains("GET /"),
        "the healthy backend must keep serving: {good:?}"
    );
    let bad_requests = bad.matches("GET /").count();
    assert!(
        bad_requests <= 1,
        "a backend that fails every response must be retired after the first: {bad_requests} requests"
    );
}
