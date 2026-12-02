// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🚪 A configured `max_connections` is the listener's real ceiling.
//!
//! Parsing the knob is not evidence that it reaches `ResourceGuardedProxy`.
//! This holds one keep-alive connection open, asks for a second, and checks
//! that the second receives the documented 503 before the first is released.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{TestServer, read_until_marker};

async fn send_get(stream: &mut tokio::net::TcpStream, connection: &str) -> String {
    stream
        .write_all(
            format!("GET / HTTP/1.1\r\nHost: limit.test\r\nConnection: {connection}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .expect("write the request");
    String::from_utf8_lossy(&read_until_marker(stream, b"\r\n\r\n", Duration::from_secs(5)).await)
        .into_owned()
}

/// 📏 Reads one HTTP/1 response and frames its body by the declared length.
///
/// 🚨 The old assertion stopped at the header terminator and searched for the
/// body text, so a header claiming 19 bytes over a 17-byte body still passed.
/// Reading exactly `Content-Length` bytes is what a client does: a short body
/// fails here rather than leaving someone waiting for bytes that never arrive.
async fn read_framed_response(stream: &mut tokio::net::TcpStream) -> (String, Vec<u8>) {
    let received = read_until_marker(stream, b"\r\n\r\n", Duration::from_secs(5)).await;
    let split = received
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("the marker that ended the read must still be present")
        + 4;
    let (head, body) = received.split_at(split);
    let head = String::from_utf8_lossy(head).into_owned();
    let declared = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if !name.eq_ignore_ascii_case("content-length") {
                return None;
            }
            value.trim().parse::<usize>().ok()
        })
        .expect("every complete HTTP/1 response must declare a Content-Length");
    let mut body = body.to_vec();
    assert!(
        body.len() <= declared,
        "the response carried {} body bytes for a declared {declared}",
        body.len()
    );
    if body.len() < declared {
        let mut rest = vec![0; declared - body.len()];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut rest))
            .await
            .expect("timed out waiting for the declared body")
            .expect("the connection closed before Content-Length bytes arrived");
        body.extend_from_slice(&rest);
    }
    (head, body)
}

#[tokio::test]
async fn max_connections_is_enforced_from_the_configuration_file() {
    let config = r#"
        {
            admin off
        }

        http://__PINGCLAIR_TEST_LISTEN__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            limits {
                max_connections 1
            }
            respond "ok"
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");

    // The readiness client may still be dropping its keep-alive connection.
    // Retry until the one configured slot is actually free; otherwise the
    // test measures that probe rather than the held connection below.
    let mut held = None;
    for _ in 0..100 {
        let mut stream = tokio::net::TcpStream::connect(server.address(0))
            .await
            .expect("open the held connection");
        let first = send_get(&mut stream, "keep-alive").await;
        if first.starts_with("HTTP/1.1 200") {
            held = Some(stream);
            break;
        }
        drop(stream);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let held = held.expect("the configured slot never became available");

    let mut rejected = tokio::net::TcpStream::connect(server.address(0))
        .await
        .expect("connect the second client");
    rejected
        .write_all(b"GET / HTTP/1.1\r\nHost: limit.test\r\nConnection: close\r\n\r\n")
        .await
        .expect("write the rejected request");
    let (head, body) = read_framed_response(&mut rejected).await;
    assert!(
        head.starts_with("HTTP/1.1 503"),
        "the configured ceiling must answer the excess connection: {head}"
    );
    assert_eq!(
        body.as_slice(),
        b"Connection limit\n",
        "the rejection body must carry exactly the bytes its header declares"
    );

    // 🌊 Nothing may follow the declared body, or the client would read the
    // leftover bytes as the start of another response.
    let mut tail = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), rejected.read_to_end(&mut tail)).await;
    assert!(tail.is_empty(), "bytes beyond Content-Length: {tail:?}");

    drop(held);
    let mut third = String::new();
    for _ in 0..100 {
        let mut next = tokio::net::TcpStream::connect(server.address(0))
            .await
            .expect("connect after releasing the slot");
        third = send_get(&mut next, "close").await;
        if third.starts_with("HTTP/1.1 200") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        third.starts_with("HTTP/1.1 200"),
        "the released slot must admit the next connection: {third}"
    );
}
