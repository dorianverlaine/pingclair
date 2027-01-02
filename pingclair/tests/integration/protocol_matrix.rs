// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! 🧪 Unified HTTP/1.1, HTTP/2, and HTTP/3 conformance matrix (`#462`, `#469`).
//!
//! Runs one real `pingclair` binary configured from one Pingclairfile and sends
//! the exact same requests over TLS HTTP/1.1, TLS HTTP/2, and QUIC HTTP/3 on
//! the shared listener port, asserting identical status codes, key headers, and
//! bodies across all three transports.
//!
//! 🛰️ HTTP/3 is driven directly through `tokio_quiche::quiche`, so this suite
//! runs unconditionally in `just ci` on both Linux and macOS without needing an
//! external curl build.

use super::{TestServer, free_port};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_quiche::quiche;
use tokio_quiche::quiche::h3::NameValue;

const SITE_HOST: &str = "matrix.pingclair.test";
/// 🔑 `alice` / `secret1` at the lowest bcrypt cost so tests stay fast.
const ALICE_HASH: &str = "$2y$04$EBGg0.PJo2Qi2WYiMUqXsuB9orpRrMXiABirLM33AHHNb5GzEcipS";
const BASIC_ALICE_OK: &str = "Basic YWxpY2U6c2VjcmV0MQ==";
const BASIC_ALICE_BAD: &str = "Basic YWxpY2U6d3Jvbmc=";
const HMAC_SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Http1,
    Http2,
    Http3,
}

impl Protocol {
    const ALL: [Self; 3] = [Self::Http1, Self::Http2, Self::Http3];

    fn label(self) -> &'static str {
        match self {
            Self::Http1 => "h1",
            Self::Http2 => "h2",
            Self::Http3 => "h3",
        }
    }
}

struct MatrixRequest<'a> {
    method: &'a str,
    authority: &'a str,
    path: &'a str,
    headers: &'a [(&'a str, &'a str)],
}

impl<'a> MatrixRequest<'a> {
    fn get(authority: &'a str, path: &'a str) -> Self {
        Self {
            method: "GET",
            authority,
            path,
            headers: &[],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MatrixResponse {
    status: u16,
    headers: BTreeMap<String, Vec<String>>,
    body: Vec<u8>,
}

impl MatrixResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .and_then(|values| values.first())
            .map(String::as_str)
    }

    fn body_text(&self) -> &str {
        std::str::from_utf8(&self.body).expect("response body is UTF-8")
    }
}

#[derive(Debug, PartialEq, Eq)]
enum MatrixOutcome {
    Response(MatrixResponse),
    /// 🚪 Connection close or stream reset with zero HTTP response bytes.
    Aborted,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs()
}

fn b64url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        out.push(TABLE[b0 >> 2] as char);
        out.push(TABLE[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((b1 & 0x0f) << 2) | (b2 >> 6)] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[b2 & 0x3f] as char);
        }
    }
    out
}

fn sign_hs256(secret: &[u8], kid: &str, claims: &Value) -> String {
    let header = json!({ "alg": "HS256", "typ": "JWT", "kid": kid });
    let header_b64 = b64url(header.to_string().as_bytes());
    let payload_b64 = b64url(claims.to_string().as_bytes());
    let signing_input = format!("{header_b64}.{payload_b64}");

    // 🧮 Standard RFC 2104 HMAC-SHA256 over BoringSSL's SHA-256 primitive.
    let mut k_block = [0u8; 64];
    if secret.len() > 64 {
        k_block[..32].copy_from_slice(&boring::sha::sha256(secret));
    } else {
        k_block[..secret.len()].copy_from_slice(secret);
    }
    let mut inner = Vec::with_capacity(64 + signing_input.len());
    for byte in &k_block {
        inner.push(byte ^ 0x36);
    }
    inner.extend_from_slice(signing_input.as_bytes());
    let inner_hash = boring::sha::sha256(&inner);
    let mut outer = Vec::with_capacity(64 + 32);
    for byte in &k_block {
        outer.push(byte ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    let sig = boring::sha::sha256(&outer);
    format!("{signing_input}.{}", b64url(&sig))
}

/// 🖥️ Scripted HTTP/1.1 origin covering normal proxy, 205, replace, cache, and 503.
async fn spawn_matrix_upstream() -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let addr = listener.local_addr().expect("origin addr");
    let cache_h1_hits = Arc::new(AtomicUsize::new(0));
    let cache_h3_hits = Arc::new(AtomicUsize::new(0));
    let h1_counter = Arc::clone(&cache_h1_hits);
    let h3_counter = Arc::clone(&cache_h3_hits);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let h1_counter = Arc::clone(&h1_counter);
            let h3_counter = Arc::clone(&h3_counter);
            tokio::spawn(async move {
                let mut head = Vec::with_capacity(512);
                let mut buf = [0u8; 1024];
                while head.len() < 16 * 1024 && !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&head);
                let path = text
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");

                let response = match path {
                    "/replace/body" => {
                        let body = b"before OLD_TOKEN after";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            std::str::from_utf8(body).unwrap()
                        )
                        .into_bytes()
                    }
                    "/replace/status" => {
                        let body = b"oops FORCE_418 happened";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            std::str::from_utf8(body).unwrap()
                        )
                        .into_bytes()
                    }
                    "/cache/from-h1" => {
                        let hit = h1_counter.fetch_add(1, Ordering::SeqCst) + 1;
                        let body = format!("cached-h1-{hit}");
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: public, max-age=60\r\nX-Debug-Secret: leak\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .into_bytes()
                    }
                    "/cache/from-h3" => {
                        let hit = h3_counter.fetch_add(1, Ordering::SeqCst) + 1;
                        let body = format!("cached-h3-{hit}");
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: public, max-age=60\r\nX-Debug-Secret: leak\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .into_bytes()
                    }
                    "/proxy/normal" => {
                        let body = b"proxy-body";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Debug-Secret: leak\r\nX-Keep: yes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            std::str::from_utf8(body).unwrap()
                        )
                        .into_bytes()
                    }
                    "/proxy/reset" => {
                        b"HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    }
                    "/upstream-5xx" => {
                        let body = b"origin-503";
                        format!(
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            std::str::from_utf8(body).unwrap()
                        )
                        .into_bytes()
                    }
                    _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 7\r\nConnection: close\r\n\r\nunknown"
                        .to_vec(),
                };
                let _ = stream.write_all(&response).await;
            });
        }
    });

    (addr, cache_h1_hits, cache_h3_hits)
}

async fn send_matrix(
    protocol: Protocol,
    addr: SocketAddr,
    req: &MatrixRequest<'_>,
) -> Result<MatrixOutcome, String> {
    match protocol {
        Protocol::Http1 => send_h1(addr, req).await,
        Protocol::Http2 => send_h2(addr, req).await,
        Protocol::Http3 => send_h3(addr, req).await,
    }
}

fn tls_connect_config(alpn: &[u8]) -> pingora_core::tls::ssl::ConnectConfiguration {
    use pingora_core::tls::ssl::{SslConnector, SslMethod, SslVerifyMode};

    let mut builder = SslConnector::builder(SslMethod::tls()).expect("TLS connector builder");
    builder.set_verify(SslVerifyMode::NONE);
    let mut wire = Vec::with_capacity(alpn.len() + 1);
    wire.push(alpn.len() as u8);
    wire.extend_from_slice(alpn);
    builder.set_alpn_protos(&wire).expect("set ALPN");
    builder
        .build()
        .configure()
        .expect("TLS connect configuration")
}

/// 🔌 Reads a chunked HTTP/1.1 body without pulling in another client stack.
fn decode_chunked(mut raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(line_end) = raw.windows(2).position(|w| w == b"\r\n") else {
            return Err("incomplete chunk size line".into());
        };
        let size_text = std::str::from_utf8(&raw[..line_end])
            .map_err(|e| format!("invalid chunk size encoding: {e}"))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|e| format!("invalid chunk size {size_text:?}: {e}"))?;
        raw = &raw[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if raw.len() < size + 2 {
            return Err("truncated chunk body".into());
        }
        out.extend_from_slice(&raw[..size]);
        raw = &raw[size + 2..];
    }
}

async fn send_h1(addr: SocketAddr, req: &MatrixRequest<'_>) -> Result<MatrixOutcome, String> {
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("h1 tcp connect: {e}"))?;
    let mut stream = pingora_core::protocols::tls::client::handshake(
        tls_connect_config(b"http/1.1"),
        SITE_HOST,
        pingora_core::protocols::l4::stream::Stream::from(tcp),
        None,
    )
    .await
    .map_err(|e| format!("h1 tls handshake: {e}"))?;

    let mut raw_req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        req.method, req.path, req.authority
    );
    for (name, value) in req.headers {
        raw_req.push_str(&format!("{name}: {value}\r\n"));
    }
    raw_req.push_str("\r\n");
    stream
        .write_all(raw_req.as_bytes())
        .await
        .map_err(|e| format!("h1 write: {e}"))?;

    let mut buf = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf))
        .await
        .map_err(|_| "h1 read timeout".to_owned())?;
    if let Err(err) = read {
        if buf.is_empty() {
            return Ok(MatrixOutcome::Aborted);
        }
        return Err(format!("h1 read after bytes: {err}"));
    }
    if buf.is_empty() {
        return Ok(MatrixOutcome::Aborted);
    }

    let Some(split) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(format!(
            "h1 response missing header terminator: {:?}",
            String::from_utf8_lossy(&buf)
        ));
    };
    let head = String::from_utf8_lossy(&buf[..split]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or("h1 missing status line")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("h1 bad status line: {status_line}"))?
        .parse()
        .map_err(|e| format!("h1 bad status code: {e}"))?;

    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers
                .entry(name.trim().to_ascii_lowercase())
                .or_default()
                .push(value.trim().to_owned());
        }
    }
    let raw_body = &buf[split + 4..];
    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|vals| vals.iter().any(|v| v.eq_ignore_ascii_case("chunked")));
    let body = if matches!(status, 204 | 205 | 304) || req.method.eq_ignore_ascii_case("HEAD") {
        Vec::new()
    } else if is_chunked {
        decode_chunked(raw_body)?
    } else {
        raw_body.to_vec()
    };

    Ok(MatrixOutcome::Response(MatrixResponse {
        status,
        headers,
        body,
    }))
}

async fn send_h2(addr: SocketAddr, req: &MatrixRequest<'_>) -> Result<MatrixOutcome, String> {
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("h2 tcp connect: {e}"))?;
    let stream = pingora_core::protocols::tls::client::handshake(
        tls_connect_config(b"h2"),
        SITE_HOST,
        pingora_core::protocols::l4::stream::Stream::from(tcp),
        None,
    )
    .await
    .map_err(|e| format!("h2 tls handshake: {e}"))?;
    let (mut client, connection) = h2::client::handshake(stream)
        .await
        .map_err(|e| format!("h2 handshake: {e}"))?;
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });

    let uri: http::Uri = format!("https://{}{}", req.authority, req.path)
        .parse()
        .map_err(|e| format!("h2 uri: {e}"))?;
    let mut builder = http::Request::builder().method(req.method).uri(uri);
    for (name, value) in req.headers {
        builder = builder.header(*name, *value);
    }
    let request = builder.body(()).map_err(|e| format!("h2 build: {e}"))?;
    let (response_fut, _) = client
        .send_request(request, true)
        .map_err(|e| format!("h2 send_request: {e}"))?;

    let response = match tokio::time::timeout(Duration::from_secs(5), response_fut).await {
        Ok(Ok(response)) => response,
        // 🚪 HTTP/2 `abort` resets the stream or closes the connection with zero response bytes.
        Ok(Err(err)) if err.is_reset() || err.is_io() || err.is_go_away() => {
            driver.abort();
            return Ok(MatrixOutcome::Aborted);
        }
        Ok(Err(err)) => {
            driver.abort();
            return Err(format!("h2 response error: {err}"));
        }
        Err(_) => {
            driver.abort();
            return Err("h2 response timeout".into());
        }
    };

    let status = response.status().as_u16();
    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in response.headers() {
        headers
            .entry(name.as_str().to_ascii_lowercase())
            .or_default()
            .push(String::from_utf8_lossy(value.as_bytes()).into_owned());
    }
    let mut body_stream = response.into_body();
    let mut body = Vec::new();
    while let Some(frame) = body_stream.data().await {
        let chunk = frame.map_err(|e| format!("h2 body frame: {e}"))?;
        let _ = body_stream.flow_control().release_capacity(chunk.len());
        body.extend_from_slice(&chunk);
    }
    driver.abort();
    Ok(MatrixOutcome::Response(MatrixResponse {
        status,
        headers,
        body,
    }))
}

async fn send_h3(addr: SocketAddr, req: &MatrixRequest<'_>) -> Result<MatrixOutcome, String> {
    let ssl = boring::ssl::SslContextBuilder::new(boring::ssl::SslMethod::tls()).unwrap();
    let mut config =
        quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, ssl).unwrap();
    config.verify_peer(false);
    config.set_application_protos(&[b"h3"]).unwrap();
    config.set_max_idle_timeout(5_000);
    config.set_max_recv_udp_payload_size(1350);
    config.set_max_send_udp_payload_size(1350);
    config.set_initial_max_data(16 * 1024 * 1024);
    config.set_initial_max_stream_data_bidi_local(8 * 1024 * 1024);
    config.set_initial_max_stream_data_bidi_remote(8 * 1024 * 1024);
    config.set_initial_max_stream_data_uni(1_000_000);
    config.set_initial_max_streams_bidi(100);
    config.set_initial_max_streams_uni(100);

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let local = socket.local_addr().unwrap();
    let mut scid = [0u8; quiche::MAX_CONN_ID_LEN];
    boring::rand::rand_bytes(&mut scid).unwrap();
    let scid = quiche::ConnectionId::from_ref(&scid);
    let mut conn = quiche::connect(Some(SITE_HOST), &scid, local, addr, &mut config)
        .map_err(|e| format!("h3 connect: {e}"))?;

    let mut out = [0u8; 1350];
    let mut buf = vec![0u8; 65535];
    let mut h3: Option<quiche::h3::Connection> = None;
    let mut sent = false;
    let mut status: Option<u16> = None;
    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut body = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

    macro_rules! flush {
        () => {
            while let Ok((write, info)) = conn.send(&mut out) {
                socket.send_to(&out[..write], info.to).await.unwrap();
            }
        };
    }

    flush!();
    loop {
        if conn.is_closed() {
            if status.is_none() && body.is_empty() && sent {
                return Ok(MatrixOutcome::Aborted);
            }
            return Err(format!("h3 closed: {:?}", conn.peer_error()));
        }
        let timeout = conn
            .timeout()
            .unwrap_or(Duration::from_millis(20))
            .min(Duration::from_millis(100));
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                return Err(format!("h3 timed out (sent={sent}, status={status:?}, body={})", body.len()));
            }
            received = socket.recv_from(&mut buf) => {
                let (len, from) = received.unwrap();
                let info = quiche::RecvInfo { from, to: local };
                if let Err(err) = conn.recv(&mut buf[..len], info) {
                    return Err(format!("h3 recv: {err}"));
                }
            }
            _ = tokio::time::sleep(timeout) => conn.on_timeout(),
        }

        if conn.is_established() && h3.is_none() {
            h3 = Some(
                quiche::h3::Connection::with_transport(
                    &mut conn,
                    &quiche::h3::Config::new().unwrap(),
                )
                .map_err(|e| format!("h3 setup: {e}"))?,
            );
        }

        if let Some(h3) = h3.as_mut() {
            if !sent {
                let mut list = vec![
                    quiche::h3::Header::new(b":method", req.method.as_bytes()),
                    quiche::h3::Header::new(b":scheme", b"https"),
                    quiche::h3::Header::new(b":authority", req.authority.as_bytes()),
                    quiche::h3::Header::new(b":path", req.path.as_bytes()),
                ];
                list.extend(
                    req.headers
                        .iter()
                        .map(|(k, v)| quiche::h3::Header::new(k.as_bytes(), v.as_bytes())),
                );
                match h3.send_request(&mut conn, &list, true) {
                    Ok(_) => sent = true,
                    Err(quiche::h3::Error::StreamBlocked) => {}
                    Err(e) => return Err(format!("h3 send_request: {e}")),
                }
            }

            loop {
                match h3.poll(&mut conn) {
                    Ok((_, quiche::h3::Event::Headers { list, .. })) => {
                        for header in &list {
                            let name = String::from_utf8_lossy(header.name()).to_ascii_lowercase();
                            let value = String::from_utf8_lossy(header.value()).into_owned();
                            if name == ":status" {
                                if let Ok(code) = value.parse::<u16>()
                                    && code >= 200
                                {
                                    status = Some(code);
                                }
                            } else {
                                headers.entry(name).or_default().push(value);
                            }
                        }
                    }
                    Ok((stream_id, quiche::h3::Event::Data)) => {
                        let mut chunk = [0u8; 4096];
                        while let Ok(read) = h3.recv_body(&mut conn, stream_id, &mut chunk) {
                            if read == 0 {
                                break;
                            }
                            body.extend_from_slice(&chunk[..read]);
                        }
                    }
                    Ok((_, quiche::h3::Event::Finished)) => {
                        flush!();
                        return Ok(MatrixOutcome::Response(MatrixResponse {
                            status: status.ok_or("h3 finished without :status")?,
                            headers,
                            body,
                        }));
                    }
                    // 🚪 HTTP/3 `abort` resets the request stream without headers or body.
                    Ok((_, quiche::h3::Event::Reset(_))) => {
                        flush!();
                        if status.is_none() && body.is_empty() {
                            return Ok(MatrixOutcome::Aborted);
                        }
                        return Err("h3 stream reset after response started".into());
                    }
                    Ok(_) => {}
                    Err(quiche::h3::Error::Done) => break,
                    Err(e) => return Err(format!("h3 poll: {e}")),
                }
            }
        }
        flush!();
    }
}

async fn expect_response(
    protocol: Protocol,
    addr: SocketAddr,
    req: &MatrixRequest<'_>,
) -> MatrixResponse {
    match send_matrix(protocol, addr, req)
        .await
        .unwrap_or_else(|e| panic!("{} {} failed: {e}", protocol.label(), req.path))
    {
        MatrixOutcome::Response(response) => response,
        MatrixOutcome::Aborted => panic!(
            "{} {} unexpectedly aborted without a response",
            protocol.label(),
            req.path
        ),
    }
}

/// 🧪 Runs the shared conformance matrix identically over HTTP/1.1, HTTP/2, and HTTP/3.
#[tokio::test]
async fn protocol_matrix_matches_across_h1_h2_and_h3() {
    let site_root = tempfile::tempdir().expect("site root");
    let tenant_dir = site_root.path().join(SITE_HOST);
    std::fs::create_dir_all(&tenant_dir).expect("create tenant dir");
    std::fs::write(tenant_dir.join("tenant.txt"), "tenant-canonical").expect("write tenant.txt");

    let error_root = tempfile::tempdir().expect("error root");
    std::fs::write(error_root.path().join("404.html"), "<h1>error 404</h1>").expect("write 404");
    std::fs::write(error_root.path().join("502.html"), "<h1>error 502</h1>").expect("write 502");

    let (upstream, cache_h1_hits, cache_h3_hits) = spawn_matrix_upstream().await;
    let dead_port = free_port();
    let hmac_b64 = boring::base64::encode_block(HMAC_SECRET);

    let config = format!(
        r#"
        {{
            admin off
            http_port __PINGCLAIR_TEST_HTTP_PORT__
            https_port __PINGCLAIR_TEST_HTTPS_PORT__
            servers {{
                protocols h1 h2 h3
            }}
        }}

        https://{SITE_HOST}:__PINGCLAIR_TEST_HTTPS_PORT__ {{
            tls internal
            root * {site_root}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            handle_errors {{
                root * {error_root}
                rewrite * /{{err.status_code}}.html
                file_server
            }}

            handle /healthy {{
                respond "healthy" 200
            }}

            handle /tenant/* {{
                try_files /{{host}}/tenant.txt
                file_server
            }}

            handle /strict/* {{
                try_files {{path}} =404
                file_server
            }}

            handle /replace/* {{
                replace "OLD_TOKEN" "NEW_VALUE"
                replace_status "FORCE_418" 418
                reverse_proxy http://{upstream}
            }}

            handle /cache/* {{
                reverse_proxy http://{upstream} {{
                    header_down -X-Debug-Secret
                    cache {{
                        ttl 60s
                    }}
                }}
            }}

            redir /old /new 302

            handle /upstream-down {{
                reverse_proxy http://127.0.0.1:{dead_port}
            }}

            handle /upstream-5xx {{
                reverse_proxy http://{upstream}
            }}

            route /auth/* {{
                basic_auth {{
                    alice {ALICE_HASH}
                }}
                respond "basic-ok" 200
            }}

            route /jwt/* {{
                jwt {{
                    from_header X-Assertion
                    secret HS256 {hmac_b64} h1
                    allow_any_issuer
                    allow_any_audience
                }}
                respond "jwt:{{http.auth.claims.sub}}" 200
            }}

            handle /vars/* {{
                vars greeting "hello"
                map {{http.request.uri.path}} {{tier}} {{
                    /vars/gold gold-tier
                    default std-tier
                }}
                header X-Tier "{{tier}}"
                respond "{{http.vars.greeting}}:{{tier}}" 200
            }}

            route /cors/* {{
                cors https://app.matrix.test
                respond "cors-ok" 200
            }}

            handle /proxy/* {{
                reverse_proxy http://{upstream} {{
                    header_down -X-Debug-Secret
                }}
            }}

            handle /abort {{
                abort
            }}
        }}
        "#,
        site_root = site_root.path().display(),
        error_root = error_root.path().display(),
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(
        server.wait_until_tls_ready(SITE_HOST).await,
        "matrix server did not become ready"
    );
    let addr = server.address(0);
    let canonical_authority = format!("{SITE_HOST}:{}", addr.port());
    let upper_trailing_dot_authority =
        format!("{}.:{}", SITE_HOST.to_ascii_uppercase(), addr.port());
    let now = unix_now();
    let jwt_token = sign_hs256(
        HMAC_SECRET,
        "h1",
        &json!({ "sub": "matrix-user", "iat": now, "exp": now + 300 }),
    );

    // 1. 🏠 `try_files` + canonical and uppercase trailing-dot authority (`#462`).
    for authority in [&canonical_authority, &upper_trailing_dot_authority] {
        let mut results = Vec::new();
        for protocol in Protocol::ALL {
            let resp =
                expect_response(protocol, addr, &MatrixRequest::get(authority, "/tenant/x")).await;
            results.push((protocol.label(), resp.status, resp.body_text().to_owned()));
        }
        assert_eq!(
            results,
            vec![
                ("h1", 200, "tenant-canonical".to_owned()),
                ("h2", 200, "tenant-canonical".to_owned()),
                ("h3", 200, "tenant-canonical".to_owned()),
            ],
            "try_files host canonicalization for authority {authority}"
        );
    }

    // 2. 🌊 `replace` and `replace_status`.
    for (path, expected_status, expected_body) in [
        ("/replace/body", 200, "before NEW_VALUE after"),
        ("/replace/status", 418, "oops FORCE_418 happened"),
    ] {
        let mut results = Vec::new();
        for protocol in Protocol::ALL {
            let resp = expect_response(
                protocol,
                addr,
                &MatrixRequest::get(&canonical_authority, path),
            )
            .await;
            results.push((protocol.label(), resp.status, resp.body_text().to_owned()));
        }
        assert_eq!(
            results,
            vec![
                ("h1", expected_status, expected_body.to_owned()),
                ("h2", expected_status, expected_body.to_owned()),
                ("h3", expected_status, expected_body.to_owned()),
            ],
            "replace case {path}"
        );
    }

    // 3. 🧊 Shared response cache consistency across H1 → H2 → H3 and H3 → H1 → H2.
    for (path, order, hits, expected_body) in [
        (
            "/cache/from-h1",
            [Protocol::Http1, Protocol::Http2, Protocol::Http3],
            &cache_h1_hits,
            "cached-h1-1",
        ),
        (
            "/cache/from-h3",
            [Protocol::Http3, Protocol::Http1, Protocol::Http2],
            &cache_h3_hits,
            "cached-h3-1",
        ),
    ] {
        let mut results = Vec::new();
        for (index, protocol) in order.into_iter().enumerate() {
            let resp = expect_response(
                protocol,
                addr,
                &MatrixRequest::get(&canonical_authority, path),
            )
            .await;
            let has_age = resp.header("age").is_some();
            if index > 0 {
                assert!(has_age, "{} hit on {path} must carry Age", protocol.label());
            }
            assert_eq!(
                resp.header("x-debug-secret"),
                None,
                "{} {path} must strip X-Debug-Secret",
                protocol.label()
            );
            results.push((
                resp.status,
                resp.header("content-type").map(str::to_owned),
                resp.body_text().to_owned(),
            ));
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "{path} must reach origin once"
        );
        assert_eq!(
            results,
            vec![(200, Some("text/plain".to_owned()), expected_body.to_owned()); 3],
            "cache parity for {path}"
        );
    }

    // 4. 🔁 `redir`.
    for protocol in Protocol::ALL {
        let resp = expect_response(
            protocol,
            addr,
            &MatrixRequest::get(&canonical_authority, "/old"),
        )
        .await;
        assert_eq!(
            (resp.status, resp.header("location")),
            (302, Some("/new")),
            "redir {}",
            protocol.label()
        );
    }

    // 5. 🚨 `handle_errors` (raised `=404` and dead upstream `502`) and upstream `5xx` passthrough.
    for (path, expected_status, expected_body) in [
        ("/strict/missing", 404, "<h1>error 404</h1>"),
        ("/upstream-down", 502, "<h1>error 502</h1>"),
        ("/upstream-5xx", 503, "origin-503"),
    ] {
        let mut results = Vec::new();
        for protocol in Protocol::ALL {
            let resp = expect_response(
                protocol,
                addr,
                &MatrixRequest::get(&canonical_authority, path),
            )
            .await;
            results.push((protocol.label(), resp.status, resp.body_text().to_owned()));
        }
        assert_eq!(
            results,
            vec![
                ("h1", expected_status, expected_body.to_owned()),
                ("h2", expected_status, expected_body.to_owned()),
                ("h3", expected_status, expected_body.to_owned()),
            ],
            "error case {path}"
        );
    }

    // 6. 🔐 `basic_auth` and `jwt`.
    for (label, path, headers, expected_status, expected_body) in [
        ("basic none", "/auth/secret", &[][..], 401, None),
        (
            "basic wrong",
            "/auth/secret",
            &[("authorization", BASIC_ALICE_BAD)][..],
            401,
            None,
        ),
        (
            "basic ok",
            "/auth/secret",
            &[("authorization", BASIC_ALICE_OK)][..],
            200,
            Some("basic-ok"),
        ),
        ("jwt none", "/jwt/data", &[][..], 401, None),
        (
            "jwt ok",
            "/jwt/data",
            &[("x-assertion", jwt_token.as_str())][..],
            200,
            Some("jwt:matrix-user"),
        ),
    ] {
        for protocol in Protocol::ALL {
            let resp = expect_response(
                protocol,
                addr,
                &MatrixRequest {
                    method: "GET",
                    authority: &canonical_authority,
                    path,
                    headers,
                },
            )
            .await;
            assert_eq!(resp.status, expected_status, "{label} {}", protocol.label());
            if let Some(body) = expected_body {
                assert_eq!(resp.body_text(), body, "{label} {}", protocol.label());
            } else {
                assert_ne!(
                    resp.body_text(),
                    "basic-ok",
                    "{label} {} leaked protected body",
                    protocol.label()
                );
            }
        }
    }

    // 7. 🧰 `vars` + `map` (including bare `{tier}` shorthand).
    for (path, expected_tier, expected_body) in [
        ("/vars/gold", "gold-tier", "hello:gold-tier"),
        ("/vars/other", "std-tier", "hello:std-tier"),
    ] {
        for protocol in Protocol::ALL {
            let resp = expect_response(
                protocol,
                addr,
                &MatrixRequest::get(&canonical_authority, path),
            )
            .await;
            assert_eq!(
                (resp.status, resp.header("x-tier"), resp.body_text(),),
                (200, Some(expected_tier), expected_body),
                "vars/map {path} {}",
                protocol.label()
            );
        }
    }

    // 8. 🌐 `cors` preflight and actual request.
    for protocol in Protocol::ALL {
        let preflight = expect_response(
            protocol,
            addr,
            &MatrixRequest {
                method: "OPTIONS",
                authority: &canonical_authority,
                path: "/cors/ping",
                headers: &[
                    ("origin", "https://app.matrix.test"),
                    ("access-control-request-method", "GET"),
                ],
            },
        )
        .await;
        assert_eq!(
            (
                preflight.status,
                preflight.header("access-control-allow-origin"),
                preflight.body.len(),
            ),
            (204, Some("https://app.matrix.test"), 0),
            "cors preflight {}",
            protocol.label()
        );
        let actual = expect_response(
            protocol,
            addr,
            &MatrixRequest {
                method: "GET",
                authority: &canonical_authority,
                path: "/cors/ping",
                headers: &[("origin", "https://app.matrix.test")],
            },
        )
        .await;
        assert_eq!(
            (
                actual.status,
                actual.header("access-control-allow-origin"),
                actual.body_text(),
            ),
            (200, Some("https://app.matrix.test"), "cors-ok"),
            "cors get {}",
            protocol.label()
        );
    }

    // 9. 🔁 `reverse_proxy` normal (with `header_down -X-Debug-Secret`) and `205 Reset Content`.
    for protocol in Protocol::ALL {
        let normal = expect_response(
            protocol,
            addr,
            &MatrixRequest::get(&canonical_authority, "/proxy/normal"),
        )
        .await;
        assert_eq!(
            (
                normal.status,
                normal.header("x-debug-secret"),
                normal.header("x-keep"),
                normal.body_text(),
            ),
            (200, None, Some("yes"), "proxy-body"),
            "reverse_proxy normal {}",
            protocol.label()
        );
        let reset = expect_response(
            protocol,
            addr,
            &MatrixRequest::get(&canonical_authority, "/proxy/reset"),
        )
        .await;
        assert_eq!(
            (reset.status, reset.body.len()),
            (205, 0),
            "reverse_proxy 205 {}",
            protocol.label()
        );
    }

    // 10. 🚪 `abort`: zero HTTP response bytes on all three transports
    // (connection close on H1, stream reset/close on H2, stream reset on H3).
    for protocol in Protocol::ALL {
        let healthy = expect_response(
            protocol,
            addr,
            &MatrixRequest::get(&canonical_authority, "/healthy"),
        )
        .await;
        assert_eq!(
            (healthy.status, healthy.body_text()),
            (200, "healthy"),
            "pre-abort health {}",
            protocol.label()
        );
        let outcome = send_matrix(
            protocol,
            addr,
            &MatrixRequest::get(&canonical_authority, "/abort"),
        )
        .await
        .unwrap_or_else(|e| panic!("{} /abort failed: {e}", protocol.label()));
        assert_eq!(
            outcome,
            MatrixOutcome::Aborted,
            "abort must emit zero HTTP response bytes on {}",
            protocol.label()
        );
        let still_healthy = expect_response(
            protocol,
            addr,
            &MatrixRequest::get(&canonical_authority, "/healthy"),
        )
        .await;
        assert_eq!(
            (still_healthy.status, still_healthy.body_text()),
            (200, "healthy"),
            "post-abort health {}",
            protocol.label()
        );
    }
}
