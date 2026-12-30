// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🪪 Real-binary verification for Layer 4 outbound `proxy_protocol` v1/v2
//! and `proxy { upstream ... }` blocks (#345).

use super::*;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener as StdTcpListener};

fn multi_listener_fixture(blocks: &str) -> String {
    format!(
        r#"
{{
    auto_https off
    admin __PINGCLAIR_TEST_ADMIN_LISTEN__
    grace_period 5s
    layer4 {{
        {blocks}
    }}
}}
http://__PINGCLAIR_TEST_LISTEN__ {{
    @ready path __PINGCLAIR_TEST_READINESS_PATH__
    respond @ready "__PINGCLAIR_TEST_READINESS_TOKEN__"
}}
"#
    )
}

#[tokio::test]
async fn l4_emits_exact_v1_and_v2_headers_for_ipv4_and_ipv6_before_payload() {
    timeout(Duration::from_secs(30), async {
        // 1️⃣ IPv4 PROXY v2 (`proxy { proxy_protocol v2; upstream ... }`) and v1 (`proxy <addr> { proxy_protocol v1 }`)
        // using harness-reserved ports so there is no TOCTOU bind race.
        let backend_v4_v2 = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let backend_v4_v1 = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let v4_blocks = format!(
            r#"
        127.0.0.1:__PINGCLAIR_TEST_HTTP_PORT__ {{
            proxy_half_close on
            @tls tls
            route @tls {{
                proxy {v4_v1} {{
                    proxy_protocol v1
                }}
            }}
            route {{
                proxy {{
                    proxy_protocol v2
                    upstream {v4_v2}
                }}
            }}
        }}
"#,
            v4_v1 = backend_v4_v1.local_addr().unwrap(),
            v4_v2 = backend_v4_v2.local_addr().unwrap(),
        );

        let mut server = TestServer::new_pingclairfile(&multi_listener_fixture(&v4_blocks));
        assert!(server.wait_until_ready().await, "server failed to start");

        // 🧪 IPv4 PROXY v2 (`proxy { proxy_protocol v2; upstream ... }`).
        let l4_v4_addr = server.listener_address(0, 1);
        let mut client_v4 = TcpStream::connect(l4_v4_addr).await.unwrap();
        let client_v4_local = client_v4.local_addr().unwrap();
        client_v4.write_all(b"EHLO ipv4.test\r\n").await.unwrap();
        client_v4.shutdown().await.unwrap();
        let (mut origin_v4, _) = backend_v4_v2.accept().await.unwrap();

        let mut received_v4 = Vec::new();
        origin_v4.read_to_end(&mut received_v4).await.unwrap();
        assert!(received_v4.len() > 28, "{received_v4:?}");
        assert_eq!(&received_v4[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(received_v4[12], 0x21);
        assert_eq!(received_v4[13], 0x11);
        assert_eq!(&received_v4[14..16], &[0x00, 0x0c]);
        assert_eq!(&received_v4[16..20], &Ipv4Addr::LOCALHOST.octets());
        assert_eq!(&received_v4[20..24], &Ipv4Addr::LOCALHOST.octets());
        assert_eq!(
            u16::from_be_bytes([received_v4[24], received_v4[25]]),
            client_v4_local.port()
        );
        assert_eq!(
            u16::from_be_bytes([received_v4[26], received_v4[27]]),
            l4_v4_addr.port()
        );
        assert_eq!(&received_v4[28..], b"EHLO ipv4.test\r\n");
        origin_v4.write_all(b"250 V4 OK\r\n").await.unwrap();
        origin_v4.shutdown().await.unwrap();
        let mut reply_v4 = Vec::new();
        client_v4.read_to_end(&mut reply_v4).await.unwrap();
        assert_eq!(reply_v4, b"250 V4 OK\r\n");

        // 🧪 IPv4 PROXY v1 (`proxy <addr> { proxy_protocol v1 }`) triggered by TLS ClientHello.
        let mut tls_client_v1 = TcpStream::connect(l4_v4_addr).await.unwrap();
        let tls_client_v1_local = tls_client_v1.local_addr().unwrap();
        let client_hello = hello();
        tls_client_v1.write_all(&client_hello).await.unwrap();
        tls_client_v1.shutdown().await.unwrap();
        let (mut origin_v1, _) = backend_v4_v1.accept().await.unwrap();
        let mut received_v1 = Vec::new();
        origin_v1.read_to_end(&mut received_v1).await.unwrap();
        let expected_v4_v1_line = format!(
            "PROXY TCP4 127.0.0.1 127.0.0.1 {} {}\r\n",
            tls_client_v1_local.port(),
            l4_v4_addr.port()
        );
        assert!(
            received_v1.starts_with(expected_v4_v1_line.as_bytes()),
            "unexpected IPv4 v1 header: {:?}",
            String::from_utf8_lossy(&received_v1)
        );
        assert_eq!(
            &received_v1[expected_v4_v1_line.len()..],
            client_hello.as_slice()
        );
        server.stop();

        // 2️⃣ IPv6 `[::1]` PROXY v1 and v2 (skipped gracefully if IPv6 loopback is unavailable).
        if StdTcpListener::bind("[::1]:0").is_err() {
            return;
        }
        let backend_v6_v1 = AsyncListener::bind("[::1]:0").await.unwrap();
        let backend_v6_v2 = AsyncListener::bind("[::1]:0").await.unwrap();
        // 🔁 Retry `[::1]` ephemeral port assignment across parallel test suites.
        let mut v6_ready = None;
        for _ in 0..4 {
            let p1 = StdTcpListener::bind("[::1]:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let p2 = StdTcpListener::bind("[::1]:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let v6_blocks = format!(
                r#"
        [::1]:{p1} {{
            proxy_half_close on
            route {{
                proxy {{
                    proxy_protocol v1
                    upstream {v6_v1}
                }}
            }}
        }}
        [::1]:{p2} {{
            proxy_half_close on
            route {{
                proxy {{
                    proxy_protocol v2
                    upstream {v6_v2}
                }}
            }}
        }}
"#,
                v6_v1 = backend_v6_v1.local_addr().unwrap(),
                v6_v2 = backend_v6_v2.local_addr().unwrap(),
            );
            let mut srv = TestServer::new_pingclairfile(&multi_listener_fixture(&v6_blocks));
            if srv.wait_until_ready().await {
                v6_ready = Some((srv, p1, p2));
                break;
            }
        }
        let (mut v6_server, v6_v1_port, v6_v2_port) =
            v6_ready.expect("IPv6 L4 server should bind within retry budget");

        let l4_v6_v1_addr: SocketAddr = format!("[::1]:{v6_v1_port}").parse().unwrap();
        let mut client_v6_v1 = TcpStream::connect(l4_v6_v1_addr).await.unwrap();
        let client_v6_v1_local = client_v6_v1.local_addr().unwrap();
        let (mut origin_v6_v1, _) = backend_v6_v1.accept().await.unwrap();
        client_v6_v1.write_all(b"PING-V6-V1").await.unwrap();
        client_v6_v1.shutdown().await.unwrap();

        let mut received_v6_v1 = Vec::new();
        origin_v6_v1.read_to_end(&mut received_v6_v1).await.unwrap();
        let expected_v1_line = format!(
            "PROXY TCP6 ::1 ::1 {} {}\r\n",
            client_v6_v1_local.port(),
            v6_v1_port
        );
        assert!(
            received_v6_v1.starts_with(expected_v1_line.as_bytes()),
            "got: {:?}",
            String::from_utf8_lossy(&received_v6_v1)
        );
        assert_eq!(&received_v6_v1[expected_v1_line.len()..], b"PING-V6-V1");

        let l4_v6_v2_addr: SocketAddr = format!("[::1]:{v6_v2_port}").parse().unwrap();
        let mut client_v6_v2 = TcpStream::connect(l4_v6_v2_addr).await.unwrap();
        let client_v6_v2_local = client_v6_v2.local_addr().unwrap();
        let (mut origin_v6_v2, _) = backend_v6_v2.accept().await.unwrap();
        client_v6_v2.write_all(b"PING-V6-V2").await.unwrap();
        client_v6_v2.shutdown().await.unwrap();

        let mut received_v6_v2 = Vec::new();
        origin_v6_v2.read_to_end(&mut received_v6_v2).await.unwrap();
        assert!(received_v6_v2.len() > 52, "{received_v6_v2:?}");
        assert_eq!(&received_v6_v2[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(received_v6_v2[12], 0x21);
        assert_eq!(received_v6_v2[13], 0x21);
        assert_eq!(&received_v6_v2[14..16], &[0x00, 0x24]);
        assert_eq!(&received_v6_v2[16..32], &Ipv6Addr::LOCALHOST.octets());
        assert_eq!(&received_v6_v2[32..48], &Ipv6Addr::LOCALHOST.octets());
        assert_eq!(
            u16::from_be_bytes([received_v6_v2[48], received_v6_v2[49]]),
            client_v6_v2_local.port()
        );
        assert_eq!(
            u16::from_be_bytes([received_v6_v2[50], received_v6_v2[51]]),
            v6_v2_port
        );
        assert_eq!(&received_v6_v2[52..], b"PING-V6-V2");

        v6_server.stop();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tls_matcher_preread_replays_client_hello_after_proxy_v2_and_completes_handshake() {
    timeout(Duration::from_secs(30), async {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["mail.example.test".to_string()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::try_from(signing_key.serialize_der())
            .expect("private key der");

        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .expect("rustls server config"),
        );
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(cert_der).unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
        );

        let tls_origin = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let routes = format!(
            "@mail tls sni MAIL.EXAMPLE.TEST\n\
             route @mail {{\n\
                 proxy {{\n\
                     proxy_protocol v2\n\
                     upstream {}\n\
                 }}\n\
             }}",
            tls_origin.local_addr().unwrap()
        );
        let mut server = TestServer::new_pingclairfile(&fixture("", &routes));
        assert!(server.wait_until_ready().await, "server failed to start");

        let l4_addr = server.listener_address(0, 1);
        let client_tcp = TcpStream::connect(l4_addr).await.unwrap();
        let expected_client_port = client_tcp.local_addr().unwrap().port();
        let std_client = client_tcp.into_std().unwrap();
        std_client.set_nonblocking(false).unwrap();

        let backend_task = tokio::spawn(async move {
            let (mut stream, _) = tls_origin.accept().await.unwrap();
            let mut hdr = [0u8; 28];
            stream.read_exact(&mut hdr).await.unwrap();
            assert_eq!(&hdr[..12], b"\r\n\r\n\0\r\nQUIT\n");
            assert_eq!(hdr[12], 0x21);
            assert_eq!(hdr[13], 0x11);
            assert_eq!(u16::from_be_bytes([hdr[24], hdr[25]]), expected_client_port);
            assert_eq!(u16::from_be_bytes([hdr[26], hdr[27]]), l4_addr.port());

            let std_backend = stream.into_std().unwrap();
            std_backend.set_nonblocking(false).unwrap();
            tokio::task::spawn_blocking(move || {
                let conn = rustls::ServerConnection::new(server_cfg).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, std_backend);
                let mut req = [0u8; 23];
                tls.read_exact(&mut req).unwrap();
                assert_eq!(&req, b"EHLO mail.example.test\n");
                tls.write_all(b"250 mail.example.test ready\n").unwrap();
                tls.flush().unwrap();
            })
            .await
            .unwrap();
        });

        tokio::task::spawn_blocking(move || {
            let conn =
                rustls::ClientConnection::new(client_cfg, "mail.example.test".try_into().unwrap())
                    .unwrap();
            let mut tls = rustls::StreamOwned::new(conn, std_client);
            tls.write_all(b"EHLO mail.example.test\n").unwrap();
            tls.flush().unwrap();
            let mut reply = [0u8; 28];
            tls.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"250 mail.example.test ready\n");
        })
        .await
        .unwrap();

        backend_task.await.unwrap();
        server.stop();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn l4_proxy_protocol_reload_preserves_existing_tunnel_and_applies_to_new_sessions() {
    timeout(Duration::from_secs(30), async {
        let first = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let second = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let routes = format!("route {{\n proxy {}\n }}", first.local_addr().unwrap());
        let mut server = TestServer::new_pingclairfile(&fixture("", &routes));
        assert!(server.wait_until_ready().await, "server failed to start");

        // 🔌 Drain the initial readiness probe from `first`.
        let (mut probe, _) = first.accept().await.unwrap();
        let mut empty = Vec::new();
        probe.read_to_end(&mut empty).await.unwrap();
        assert!(empty.is_empty());
        drop(probe);

        let address = server.listener_address(0, 1);
        let mut old = TcpStream::connect(address).await.unwrap();
        let (mut old_origin, _) = first.accept().await.unwrap();
        old_origin.write_all(b"old-open").await.unwrap();
        let mut buf = [0u8; 8];
        old.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"old-open");

        // 🔁 Reload via Admin API adding `proxy_protocol: "v2"` and switching upstream to `second`.
        let client = no_proxy_client();
        let mut doc = client
            .get(server.admin_url("/config/"))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap();
        doc["layer4"][0]["routes"][0]["upstream"] =
            serde_json::json!(second.local_addr().unwrap().to_string());
        doc["layer4"][0]["routes"][0]["proxy_protocol"] = serde_json::json!("v2");
        let applied = client
            .post(server.admin_url("/load"))
            .json(&doc)
            .send()
            .await
            .unwrap();
        assert_eq!(applied.status(), 200, "{}", applied.text().await.unwrap());

        // 🪪 New connection receives a v2 PROXY header before its payload.
        let mut new_conn = TcpStream::connect(address).await.unwrap();
        let new_local = new_conn.local_addr().unwrap();
        let (mut new_origin, _) = second.accept().await.unwrap();
        new_conn.write_all(b"new-v2").await.unwrap();
        new_conn.shutdown().await.unwrap();
        let mut received = Vec::new();
        new_origin.read_to_end(&mut received).await.unwrap();
        assert_eq!(&received[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(
            u16::from_be_bytes([received[24], received[25]]),
            new_local.port()
        );
        assert_eq!(&received[28..], b"new-v2");

        // 🛡️ Pre-reload tunnel keeps flowing without any injected header.
        old.write_all(b"still-raw").await.unwrap();
        let mut old_got = [0u8; 9];
        old_origin.read_exact(&mut old_got).await.unwrap();
        assert_eq!(&old_got, b"still-raw");

        drop((old, old_origin, new_conn, new_origin));
        server.stop();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn l4_inbound_proxy_protocol_chains_tls_passthrough_server_first_and_fails_closed() {
    timeout(Duration::from_secs(30), async {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("inbound-pp.jsonl");
        let tls_origin = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_origin = AsyncListener::bind("127.0.0.1:0").await.unwrap();

        let config = format!(
            r#"
{{
    auto_https off
    admin __PINGCLAIR_TEST_ADMIN_LISTEN__
    grace_period 5s
    metrics
    deny 203.0.113.99
    layer4 {{
        127.0.0.1:__PINGCLAIR_TEST_HTTP_PORT__ proxy_protocol {{
            trusted_proxies 127.0.0.1/32
            proxy_half_close on
            log {{
                output file {log}
                format json
            }}
            @api {{
                tls sni example.test
                remote_ip 203.0.113.0/24
            }}
            route @api {{
                proxy {tls_addr} {{
                    proxy_protocol v2
                }}
            }}
            route {{
                proxy {fallback_addr}
            }}
        }}
    }}
}}
http://__PINGCLAIR_TEST_LISTEN__ {{
    @ready path __PINGCLAIR_TEST_READINESS_PATH__
    respond @ready "__PINGCLAIR_TEST_READINESS_TOKEN__"
}}
"#,
            log = log_path.display(),
            tls_addr = tls_origin.local_addr().unwrap(),
            fallback_addr = fallback_origin.local_addr().unwrap(),
        );
        let mut server = TestServer::new_pingclairfile(&config);
        assert!(server.wait_until_ready().await, "server failed to start");

        let l4_addr = server.listener_address(0, 1);

        // 🪪 1) Inbound PROXY v1 + TLS ClientHello -> matches @api -> outbound PROXY v2 carries original client/dest.
        let hello_bytes = hello();
        let mut v1_req = b"PROXY TCP4 203.0.113.10 198.51.100.1 54321 443\r\n".to_vec();
        v1_req.extend_from_slice(&hello_bytes);
        let expected_hello = hello_bytes.clone();
        let tls_backend = tokio::spawn(async move {
            let (mut socket, _) = tls_origin.accept().await.unwrap();
            let mut got = Vec::new();
            socket.read_to_end(&mut got).await.unwrap();
            got
        });
        let mut client = TcpStream::connect(l4_addr).await.unwrap();
        client.write_all(&v1_req).await.unwrap();
        client.shutdown().await.unwrap();
        drop(client);
        let received = tls_backend.await.unwrap();
        assert!(received.len() > 28, "{received:?}");
        assert_eq!(&received[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(&received[16..20], &[203, 0, 113, 10]);
        assert_eq!(&received[20..24], &[198, 51, 100, 1]);
        assert_eq!(u16::from_be_bytes([received[24], received[25]]), 54321);
        assert_eq!(u16::from_be_bytes([received[26], received[27]]), 443);
        assert_eq!(&received[28..], expected_hello.as_slice());

        // 🪪 2) Inbound PROXY v2 + plaintext -> fallback route.
        let mut v2_req = Vec::from(b"\r\n\r\n\0\r\nQUIT\n".as_slice());
        v2_req.extend_from_slice(&[0x21, 0x11, 0, 12]);
        v2_req.extend_from_slice(&[203, 0, 113, 20, 198, 51, 100, 2]);
        v2_req.extend_from_slice(&54322u16.to_be_bytes());
        v2_req.extend_from_slice(&25u16.to_be_bytes());
        v2_req.extend_from_slice(b"EHLO\r\n");
        let sf_backend = tokio::spawn(async move {
            let (mut socket, _) = fallback_origin.accept().await.unwrap();
            let mut got = [0u8; 6];
            socket.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"EHLO\r\n");
            socket.write_all(b"220 ok\r\n").await.unwrap();
        });
        let mut client = TcpStream::connect(l4_addr).await.unwrap();
        client.write_all(&v2_req).await.unwrap();
        let mut reply = [0u8; 8];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"220 ok\r\n");
        sf_backend.await.unwrap();
        drop(client);

        // 🚫 3) Missing PROXY header (`fallback_policy require`) is refused with status 400.
        let mut missing = TcpStream::connect(l4_addr).await.unwrap();
        let missing_port = missing.local_addr().unwrap().port();
        missing.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut drained = Vec::new();
        let _ = missing.read_to_end(&mut drained).await;
        assert!(drained.is_empty());

        // 🚫 4) Blocked client IP behind trusted proxy is refused with status 403.
        let mut blocked = TcpStream::connect(l4_addr).await.unwrap();
        blocked
            .write_all(b"PROXY TCP4 203.0.113.99 198.51.100.1 54399 443\r\n")
            .await
            .unwrap();
        let mut drained = Vec::new();
        let _ = blocked.read_to_end(&mut drained).await;
        assert!(drained.is_empty());

        // 📝 Wait for JSON access log entries.
        let entries = timeout(Duration::from_secs(5), async {
            loop {
                let parsed: Vec<serde_json::Value> = std::fs::read_to_string(&log_path)
                    .unwrap_or_default()
                    .lines()
                    .filter_map(|line| serde_json::from_str(line).ok())
                    .collect();
                if parsed.iter().any(|e| e["remote_port"] == 54321)
                    && parsed.iter().any(|e| e["remote_port"] == 54322)
                    && parsed.iter().any(|e| e["remote_port"] == missing_port)
                    && parsed.iter().any(|e| e["remote_port"] == 54399)
                {
                    break parsed;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        let v1_log = entries.iter().find(|e| e["remote_port"] == 54321).unwrap();
        assert_eq!(v1_log["remote_addr"], "203.0.113.10");
        assert_eq!(v1_log["outcome"], "completed");

        let bad_log = entries
            .iter()
            .find(|e| e["remote_port"] == missing_port)
            .unwrap();
        assert_eq!(bad_log["outcome"], "proxy_protocol_error");
        assert_eq!(bad_log["status"], 400);

        let blocked_log = entries.iter().find(|e| e["remote_port"] == 54399).unwrap();
        assert_eq!(blocked_log["remote_addr"], "203.0.113.99");
        assert_eq!(blocked_log["outcome"], "blocked");
        assert_eq!(blocked_log["status"], 403);

        server.stop();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn l4_inbound_proxy_protocol_supports_server_first_and_rejects_untrusted_and_reload() {
    timeout(Duration::from_secs(30), async {
        // 🔌 1) Server-first protocol + reload refusal when toggling listener `proxy_protocol`.
        let origin = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let blocks = format!(
            r#"
        127.0.0.1:__PINGCLAIR_TEST_HTTP_PORT__ {{
            proxy_protocol {{
                allow 127.0.0.1/32
                timeout 2s
                fallback_policy require
            }}
            route {{
                proxy {origin_addr}
            }}
        }}
"#
        );
        let mut server = TestServer::new_pingclairfile(&multi_listener_fixture(&blocks));
        assert!(server.wait_until_ready().await, "server failed to start");

        let l4_addr = server.listener_address(0, 1);

        let sf_task = tokio::spawn(async move {
            let (mut socket, _) = origin.accept().await.unwrap();
            socket.write_all(b"220 greeting\r\n").await.unwrap();
            let mut got = [0u8; 6];
            socket.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"QUIT\r\n");
        });
        let mut client = TcpStream::connect(l4_addr).await.unwrap();
        client
            .write_all(b"PROXY TCP4 203.0.113.30 198.51.100.3 55000 25\r\n")
            .await
            .unwrap();
        let mut banner = [0u8; 14];
        client.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"220 greeting\r\n");
        client.write_all(b"QUIT\r\n").await.unwrap();
        sf_task.await.unwrap();
        drop(client);

        let http = no_proxy_client();
        let mut doc = http
            .get(server.admin_url("/config/"))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap();
        doc["layer4"][0]["proxy_protocol"] = serde_json::Value::Null;
        let refused = http
            .post(server.admin_url("/load"))
            .json(&doc)
            .send()
            .await
            .unwrap();
        assert!(!refused.status().is_success());
        let body = refused.text().await.unwrap();
        assert!(body.contains("restart"), "expected restart error: {body}");

        server.stop();

        // 🚫 2) Untrusted transport peer is refused before touching the backend.
        let untouched = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let untrusted_blocks = format!(
            r#"
        127.0.0.1:__PINGCLAIR_TEST_HTTP_PORT__ proxy_protocol {{
            trusted_proxies 203.0.113.0/24
            route {{
                proxy {addr}
            }}
        }}
"#,
            addr = untouched.local_addr().unwrap(),
        );
        let mut untrusted_server =
            TestServer::new_pingclairfile(&multi_listener_fixture(&untrusted_blocks));
        assert!(
            untrusted_server.wait_until_ready().await,
            "untrusted server failed to start"
        );
        let mut peer = TcpStream::connect(untrusted_server.listener_address(0, 1))
            .await
            .unwrap();
        let _ = peer
            .write_all(b"PROXY TCP4 198.51.100.1 198.51.100.2 1234 443\r\n")
            .await;
        let mut drained = Vec::new();
        let _ = timeout(Duration::from_secs(2), peer.read_to_end(&mut drained))
            .await
            .expect("untrusted peer must close promptly");
        assert!(drained.is_empty());
        assert!(
            timeout(Duration::from_millis(50), untouched.accept())
                .await
                .is_err(),
            "untrusted peer must never reach backend"
        );
        untrusted_server.stop();
    })
    .await
    .unwrap();
}
