// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🪪 Real-binary integration tests for `reverse_proxy` `transport http { proxy_protocol v1|v2 }` (#346).

use super::*;
use pingora_core::tls::ssl::{NameType, SslContext, SslFiletype, SslMethod};
use std::net::Ipv4Addr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener as AsyncListener, TcpStream};
use tokio::time::timeout;

async fn read_crlf_line<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> String {
    let mut line = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await.unwrap();
        assert!(n > 0, "unexpected EOF while reading PROXY/HTTP line");
        line.push(byte[0]);
        if line.ends_with(b"\r\n") {
            break;
        }
        assert!(line.len() < 1024, "oversized header line");
    }
    String::from_utf8(line).unwrap()
}

fn generate_cert(cn: &str) -> (String, String) {
    let mut params = rcgen::CertificateParams::new(vec![cn.to_string()]).expect("cert params");
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    let key = rcgen::KeyPair::generate().expect("key pair");
    let cert = params.self_signed(&key).expect("self-signed cert");
    (cert.pem(), key.serialize_pem())
}

fn tls_acceptor_context(cert_path: &std::path::Path, key_path: &std::path::Path) -> SslContext {
    let mut builder = SslContext::builder(SslMethod::tls()).expect("ssl builder");
    builder
        .set_certificate_chain_file(cert_path)
        .expect("cert file");
    builder
        .set_private_key_file(key_path, SslFiletype::PEM)
        .expect("key file");
    builder.build()
}

fn h2_tls_acceptor_context(cert_path: &std::path::Path, key_path: &std::path::Path) -> SslContext {
    let mut builder = SslContext::builder(SslMethod::tls()).expect("ssl builder");
    builder
        .set_certificate_chain_file(cert_path)
        .expect("cert file");
    builder
        .set_private_key_file(key_path, SslFiletype::PEM)
        .expect("key file");
    builder.set_alpn_select_callback(|_, client| {
        pingora_core::tls::ssl::select_next_proto(b"\x02h2\x08http/1.1", client)
            .ok_or(pingora_core::tls::ssl::AlpnError::ALERT_FATAL)
    });
    builder.build()
}

/// 📖 Read one HTTP/1.1 request line from a stream using an explicit tiny read loop so
/// we verify exact framing on the backend.
async fn read_h1_request_head<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> String {
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await.unwrap();
        assert!(n > 0, "unexpected EOF while reading upstream HTTP request");
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
        assert!(buf.len() < 16 * 1024, "oversized test request head");
    }
    String::from_utf8(buf).unwrap()
}

fn parse_metrics_line(body: &str, prefix: &str) -> u64 {
    body.lines()
        .filter(|line| line.starts_with(prefix))
        .filter_map(|line| line.split_whitespace().last()?.parse::<f64>().ok())
        .map(|val| val as u64)
        .sum()
}

#[tokio::test]
async fn stalwart_tls_upstream_receives_proxy_v2_and_v1_before_client_hello() {
    timeout(Duration::from_secs(30), async {
        let (cert_pem, key_pem) = generate_cert("mail.example.com");
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("stalwart.pem");
        let key_path = dir.path().join("stalwart.key");
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();

        let v2_ctx = tls_acceptor_context(&cert_path, &key_path);
        let v1_ctx = tls_acceptor_context(&cert_path, &key_path);

        let backend_v2 = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let backend_v1 = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let addr_v2 = backend_v2.local_addr().unwrap();
        let addr_v1 = backend_v1.local_addr().unwrap();

        let metrics_probe = format!(
            r#"
{{
    auto_https off
    admin off
    metrics
}}
http://__PINGCLAIR_TEST_LISTEN__ {{
    @ready path __PINGCLAIR_TEST_READINESS_PATH__
    respond @ready "__PINGCLAIR_TEST_READINESS_TOKEN__"

    handle /metrics* {{
        metrics
    }}

    handle /v2* {{
        reverse_proxy https://{addr_v2} {{
            transport http {{
                proxy_protocol v2
                tls_server_name mail.example.com
                tls_trusted_ca_certs {ca}
            }}
        }}
    }}

    handle /v1* {{
        reverse_proxy https://{addr_v1} {{
            transport http {{
                proxy_protocol v1
                tls_server_name mail.example.com
                tls_trusted_ca_certs {ca}
            }}
        }}
    }}
}}
"#,
            ca = cert_path.display()
        );

        let mut server = TestServer::new_pingclairfile(&metrics_probe);
        assert!(server.wait_until_ready().await, "server failed to start");
        let listener_addr = server.listener_address(0, 0);

        let task_v2 = tokio::spawn(async move {
            let (mut stream, _) = backend_v2.accept().await.unwrap();
            let mut hdr = [0u8; 28];
            stream.read_exact(&mut hdr).await.unwrap();
            assert_eq!(&hdr[..12], b"\r\n\r\n\0\r\nQUIT\n");
            assert_eq!(hdr[12], 0x21);
            assert_eq!(hdr[13], 0x11);
            assert_eq!(&hdr[14..16], &[0x00, 0x0c]);
            assert_eq!(&hdr[16..20], &Ipv4Addr::LOCALHOST.octets());
            assert_eq!(&hdr[20..24], &Ipv4Addr::LOCALHOST.octets());
            let src_port = u16::from_be_bytes([hdr[24], hdr[25]]);
            let dst_port = u16::from_be_bytes([hdr[26], hdr[27]]);
            assert_eq!(dst_port, listener_addr.port());

            let mut peek = [0u8; 2];
            stream.peek(&mut peek).await.unwrap();
            assert_eq!(peek, [0x16, 0x03], "TLS ClientHello must immediately follow PROXY v2");

            let ssl = pingora_core::tls::ssl::Ssl::new(&v2_ctx).unwrap();
            let mut tls = pingora_core::tls::tokio_ssl::SslStream::new(ssl, stream).unwrap();
            std::pin::Pin::new(&mut tls).accept().await.unwrap();
            assert_eq!(tls.ssl().servername(NameType::HOST_NAME), Some("mail.example.com"));

            let head = read_h1_request_head(&mut tls).await;
            assert!(head.starts_with("GET /v2/mail HTTP/1.1\r\n"), "{head}");
            let body = "ok-v2";
            let resp = format!(
                "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            tls.write_all(resp.as_bytes()).await.unwrap();
            tls.flush().await.unwrap();
            src_port
        });

        let task_v1 = tokio::spawn(async move {
            let (mut stream, _) = backend_v1.accept().await.unwrap();
            let line = read_crlf_line(&mut stream).await;
            assert!(line.ends_with("\r\n"), "{line:?}");
            let trimmed = line.trim_end_matches("\r\n");
            let parts: Vec<&str> = trimmed.split(' ').collect();
            assert_eq!(parts.len(), 6, "{line:?}");
            assert_eq!(parts[0], "PROXY");
            assert_eq!(parts[1], "TCP4");
            assert_eq!(parts[2], "127.0.0.1");
            assert_eq!(parts[3], "127.0.0.1");
            let src_port: u16 = parts[4].parse().unwrap();
            let dst_port: u16 = parts[5].parse().unwrap();
            assert_eq!(dst_port, listener_addr.port());

            let mut peek = [0u8; 2];
            stream.peek(&mut peek).await.unwrap();
            assert_eq!(peek, [0x16, 0x03], "TLS ClientHello must immediately follow PROXY v1");

            let ssl = pingora_core::tls::ssl::Ssl::new(&v1_ctx).unwrap();
            let mut tls = pingora_core::tls::tokio_ssl::SslStream::new(ssl, stream).unwrap();
            std::pin::Pin::new(&mut tls).accept().await.unwrap();
            assert_eq!(tls.ssl().servername(NameType::HOST_NAME), Some("mail.example.com"));

            let head = read_h1_request_head(&mut tls).await;
            assert!(head.starts_with("GET /v1/mail HTTP/1.1\r\n"), "{head}");
            let body = "ok-v1";
            let resp = format!(
                "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            tls.write_all(resp.as_bytes()).await.unwrap();
            tls.flush().await.unwrap();
            src_port
        });

        // 🔌 Drive raw TCP clients so we assert the exact source port observed by Stalwart.
        let mut client_v2 = TcpStream::connect(listener_addr).await.unwrap();
        let expected_port_v2 = client_v2.local_addr().unwrap().port();
        let req_v2 = format!(
            "GET /v2/mail HTTP/1.1\r\nHost: {listener_addr}\r\nConnection: close\r\n\r\n"
        );
        client_v2.write_all(req_v2.as_bytes()).await.unwrap();
        let mut raw_resp_v2 = String::new();
        client_v2.read_to_string(&mut raw_resp_v2).await.unwrap();
        assert!(raw_resp_v2.starts_with("HTTP/1.1 201 "), "{raw_resp_v2:?}");
        assert!(raw_resp_v2.ends_with("\r\n\r\nok-v2"), "{raw_resp_v2:?}");
        assert_eq!(task_v2.await.unwrap(), expected_port_v2);

        let mut client_v1 = TcpStream::connect(listener_addr).await.unwrap();
        let expected_port_v1 = client_v1.local_addr().unwrap().port();
        let req_v1 = format!(
            "GET /v1/mail HTTP/1.1\r\nHost: {listener_addr}\r\nConnection: close\r\n\r\n"
        );
        client_v1.write_all(req_v1.as_bytes()).await.unwrap();
        let mut raw_resp_v1 = String::new();
        client_v1.read_to_string(&mut raw_resp_v1).await.unwrap();
        assert!(raw_resp_v1.starts_with("HTTP/1.1 201 "), "{raw_resp_v1:?}");
        assert!(raw_resp_v1.ends_with("\r\n\r\nok-v1"), "{raw_resp_v1:?}");
        assert_eq!(task_v1.await.unwrap(), expected_port_v1);

        // 📊 Verify PROXY preamble bytes (28 bytes for v2 + v1 line) are NOT added to HTTP payload response byte metrics.
        let metrics_text = no_proxy_client()
            .get(server.url(0, "/metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let status_201_sum = parse_metrics_line(
            &metrics_text,
            r#"caddy_http_response_size_bytes_sum{host="",method="GET",status="201"}"#,
        );
        assert_eq!(
            status_201_sum, 10,
            "expected status=201 response_size_bytes_sum == 10 (`ok-v2` + `ok-v1`), excluding PROXY preambles\n{metrics_text}"
        );
        assert_eq!(
            parse_metrics_line(&metrics_text, r#"pingclair_upstream_connections_total{disposition="new"}"#),
            2
        );
        assert_eq!(
            parse_metrics_line(&metrics_text, r#"pingclair_upstream_connections_total{disposition="reused"}"#),
            0
        );

        server.stop();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn plaintext_http_upstream_receives_proxy_v1_before_http_request() {
    timeout(Duration::from_secs(30), async {
        let backend = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();

        let cfg = format!(
            r#"
{{
    auto_https off
    admin off
}}
http://__PINGCLAIR_TEST_LISTEN__ {{
    @ready path __PINGCLAIR_TEST_READINESS_PATH__
    respond @ready "__PINGCLAIR_TEST_READINESS_TOKEN__"

    reverse_proxy http://{backend_addr} {{
        transport http {{
            proxy_protocol v1
        }}
    }}
}}
"#
        );

        let mut server = TestServer::new_pingclairfile(&cfg);
        assert!(server.wait_until_ready().await, "server failed to start");

        let backend_task = tokio::spawn(async move {
            let (mut stream, _) = backend.accept().await.unwrap();
            let line = read_crlf_line(&mut stream).await;
            assert!(
                line.starts_with("PROXY TCP4 127.0.0.1 127.0.0.1 "),
                "{line:?}"
            );
            assert!(line.ends_with("\r\n"), "{line:?}");

            let req_head = read_h1_request_head(&mut stream).await;
            assert!(
                req_head.starts_with("GET /plain HTTP/1.1\r\n"),
                "{req_head}"
            );

            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nplain-ok",
                )
                .await
                .unwrap();
            stream.flush().await.unwrap();
        });

        let resp = no_proxy_client()
            .get(server.url(0, "/plain"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "plain-ok");
        backend_task.await.unwrap();
        server.stop();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn proxy_protocol_disables_upstream_reuse_across_h2_and_keepalive_requests() {
    timeout(Duration::from_secs(30), async {
        let (cert_pem, key_pem) = generate_cert("mail.example.com");
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("stalwart-h2.pem");
        let key_path = dir.path().join("stalwart-h2.key");
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();
        let h2_ctx = h2_tls_acceptor_context(&cert_path, &key_path);

        let backend = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();

        let cfg = format!(
            r#"
{{
    auto_https off
    admin off
}}
http://__PINGCLAIR_TEST_LISTEN__ {{
    @ready path __PINGCLAIR_TEST_READINESS_PATH__
    respond @ready "__PINGCLAIR_TEST_READINESS_TOKEN__"

    reverse_proxy https://{backend_addr} {{
        transport http {{
            proxy_protocol v2
            versions 2
            tls_server_name mail.example.com
            tls_trusted_ca_certs {ca}
        }}
    }}
}}
"#,
            ca = cert_path.display()
        );

        let mut server = TestServer::new_pingclairfile(&cfg);
        assert!(server.wait_until_ready().await, "server failed to start");
        let listener_addr = server.listener_address(0, 0);

        // 🔁 Two distinct client TCP connections (thus distinct source ports) must open TWO
        // separate upstream TLS+H2 connections rather than sharing one pooled H2 session.
        let backend_task = tokio::spawn(async move {
            let mut ports = Vec::new();
            for seq in 0..2usize {
                let (mut stream, _) = backend.accept().await.unwrap();
                let mut hdr = [0u8; 28];
                stream.read_exact(&mut hdr).await.unwrap();
                assert_eq!(&hdr[..12], b"\r\n\r\n\0\r\nQUIT\n");
                let src_port = u16::from_be_bytes([hdr[24], hdr[25]]);
                ports.push(src_port);

                let ssl = pingora_core::tls::ssl::Ssl::new(&h2_ctx).unwrap();
                let mut tls = pingora_core::tls::tokio_ssl::SslStream::new(ssl, stream).unwrap();
                std::pin::Pin::new(&mut tls).accept().await.unwrap();
                assert_eq!(tls.ssl().selected_alpn_protocol(), Some(b"h2".as_slice()));

                let mut h2_conn = h2::server::handshake(tls).await.unwrap();
                let (_req, mut respond) = h2_conn.accept().await.unwrap().unwrap();
                let payload = format!("conn-{seq}");
                let resp = http::Response::builder()
                    .status(200)
                    .header(http::header::CONTENT_LENGTH, payload.len().to_string())
                    .body(())
                    .unwrap();
                let mut send = respond.send_response(resp, false).unwrap();
                send.send_data(payload.into(), true).unwrap();
                while let Some(next) = h2_conn.accept().await {
                    if next.is_err() {
                        break;
                    }
                }
            }
            ports
        });

        let mut client_a = TcpStream::connect(listener_addr).await.unwrap();
        let port_a = client_a.local_addr().unwrap().port();
        let req_a =
            format!("GET /one HTTP/1.1\r\nHost: {listener_addr}\r\nConnection: close\r\n\r\n");
        client_a.write_all(req_a.as_bytes()).await.unwrap();
        let mut resp_a = String::new();
        client_a.read_to_string(&mut resp_a).await.unwrap();
        if !resp_a.ends_with("conn-0") {
            server.print_diagnostics();
            if backend_task.is_finished() {
                let _ = backend_task.await.unwrap();
            }
            panic!("{resp_a:?}");
        }

        let mut client_b = TcpStream::connect(listener_addr).await.unwrap();
        let port_b = client_b.local_addr().unwrap().port();
        assert_ne!(port_a, port_b);
        let req_b =
            format!("GET /two HTTP/1.1\r\nHost: {listener_addr}\r\nConnection: close\r\n\r\n");
        client_b.write_all(req_b.as_bytes()).await.unwrap();
        let mut resp_b = String::new();
        client_b.read_to_string(&mut resp_b).await.unwrap();
        assert!(resp_b.ends_with("conn-1"), "{resp_b:?}");

        let observed_ports = backend_task.await.unwrap();
        assert_eq!(observed_ports, vec![port_a, port_b]);
        server.stop();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn proxy_protocol_write_failure_and_timeout_fail_closed_without_hanging() {
    timeout(Duration::from_secs(30), async {
        // 🚫 1) Backend closes/resets right on accept without reading the PROXY header or handshaking TLS.
        let closing_backend = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let closing_addr = closing_backend.local_addr().unwrap();
        let close_task = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((stream, _)) = closing_backend.accept().await {
                    drop(stream);
                }
            }
        });

        // ⏱️ 2) Stalled backend accepts TCP but never completes handshake within `dial_timeout 150ms`.
        let stalled_backend = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let stalled_addr = stalled_backend.local_addr().unwrap();
        let _hold = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = stalled_backend.accept().await {
                held.push(s);
            }
        });

        let cfg = format!(
            r#"
{{
    auto_https off
    admin off
}}
http://__PINGCLAIR_TEST_LISTEN__ {{
    @ready path __PINGCLAIR_TEST_READINESS_PATH__
    respond @ready "__PINGCLAIR_TEST_READINESS_TOKEN__"

    handle /closed {{
        reverse_proxy https://{closing_addr} {{
            transport http {{
                proxy_protocol v2
                tls_server_name mail.example.com
            }}
        }}
    }}

    handle /timeout {{
        reverse_proxy https://{stalled_addr} {{
            transport http {{
                proxy_protocol v2
                dial_timeout 150ms
                tls_server_name mail.example.com
            }}
        }}
    }}
}}
"#
        );

        let mut server = TestServer::new_pingclairfile(&cfg);
        assert!(server.wait_until_ready().await, "server failed to start");

        let closed_resp = no_proxy_client()
            .get(server.url(0, "/closed"))
            .send()
            .await
            .unwrap();
        assert_eq!(closed_resp.status(), 502);

        let started = std::time::Instant::now();
        let timeout_resp = no_proxy_client()
            .get(server.url(0, "/timeout"))
            .send()
            .await
            .unwrap();
        assert_eq!(timeout_resp.status(), 504);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "timeout leg hung too long: {:?}",
            started.elapsed()
        );

        close_task.abort();
        server.stop();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn active_health_check_emits_proxy_v2_before_tls_probe() {
    timeout(Duration::from_secs(30), async {
        let (cert_pem, key_pem) = generate_cert("mail.example.com");
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("stalwart.pem");
        let key_path = dir.path().join("stalwart.key");
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();

        let tls_ctx = tls_acceptor_context(&cert_path, &key_path);
        let backend = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();

        let (probe_tx, probe_rx) = tokio::sync::oneshot::channel::<()>();
        let backend_task = tokio::spawn(async move {
            let mut probe_tx = Some(probe_tx);
            loop {
                let Ok((mut stream, _)) = backend.accept().await else {
                    break;
                };
                let tls_ctx = tls_ctx.clone();
                let mut hdr = [0u8; 28];
                stream.read_exact(&mut hdr).await.unwrap();
                assert_eq!(&hdr[..12], b"\r\n\r\n\0\r\nQUIT\n");
                assert_eq!(hdr[12], 0x21);
                assert_eq!(hdr[13], 0x11);
                assert_eq!(&hdr[14..16], &[0x00, 0x0c]);

                let mut peek = [0u8; 2];
                stream.peek(&mut peek).await.unwrap();
                assert_eq!(peek, [0x16, 0x03], "TLS ClientHello must follow PROXY v2");

                let ssl = pingora_core::tls::ssl::Ssl::new(&tls_ctx).unwrap();
                let mut tls = pingora_core::tls::tokio_ssl::SslStream::new(ssl, stream).unwrap();
                std::pin::Pin::new(&mut tls).accept().await.unwrap();

                let head = read_h1_request_head(&mut tls).await;
                if head.starts_with("GET /healthz HTTP/1.1\r\n") {
                    assert_eq!(&hdr[16..20], &[0, 0, 0, 0]);
                    assert_eq!(&hdr[20..24], &[0, 0, 0, 0]);
                    assert_eq!(&hdr[24..28], &[0, 0, 0, 0]);
                    let resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                    tls.write_all(resp.as_bytes()).await.unwrap();
                    tls.flush().await.unwrap();
                    if let Some(tx) = probe_tx.take() {
                        let _ = tx.send(());
                    }
                } else {
                    assert!(head.starts_with("GET /mail HTTP/1.1\r\n"), "{head}");
                    assert_eq!(&hdr[16..20], &Ipv4Addr::LOCALHOST.octets());
                    let resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nmail";
                    tls.write_all(resp.as_bytes()).await.unwrap();
                    tls.flush().await.unwrap();
                    break;
                }
            }
        });

        let cfg = format!(
            r#"
{{
    auto_https off
    admin off
}}
http://__PINGCLAIR_TEST_LISTEN__ {{
    @ready path __PINGCLAIR_TEST_READINESS_PATH__
    respond @ready "__PINGCLAIR_TEST_READINESS_TOKEN__"

    handle /mail* {{
        reverse_proxy https://{backend_addr} {{
            health_uri /healthz
            health_interval 1s
            health_timeout 2s
            transport http {{
                proxy_protocol v2
                tls_server_name mail.example.com
                tls_trusted_ca_certs {ca}
            }}
        }}
    }}
}}
"#,
            ca = cert_path.display()
        );

        let mut server = TestServer::new_pingclairfile(&cfg);
        assert!(server.wait_until_ready().await, "server failed to start");

        probe_rx.await.unwrap();

        let resp = no_proxy_client()
            .get(server.url(0, "/mail"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "mail");

        backend_task.await.unwrap();
        server.stop();
    })
    .await
    .unwrap();
}
