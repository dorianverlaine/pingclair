// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! 🐢🚦 Real-binary verification for Layer 4 byte-rate limits and per-source-IP caps (#421).

use super::*;
use std::time::Instant;

#[tokio::test]
async fn upload_and_download_rates_pace_real_tcp_traffic_and_keep_idle_timeout() {
    timeout(Duration::from_secs(30), async {
        let origin = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let routes = format!("route {{\n proxy {}\n }}", origin.local_addr().unwrap());
        let mut server = TestServer::new_pingclairfile(&fixture(
            "proxy_buffer_size 4k\n proxy_upload_rate 32k\n proxy_download_rate 64k\n proxy_timeout 1s",
            &routes,
        ));
        assert!(server.wait_until_ready().await, "server failed to start");

        // Drain the harness readiness probe before measuring.
        let (mut probe, _) = origin.accept().await.unwrap();
        let mut empty = Vec::new();
        probe.read_to_end(&mut empty).await.unwrap();
        drop(probe);

        let address = server.listener_address(0, 1);
        // Upload 32 KiB at 32 KiB/s (~3.2 KiB burst => ~0.9s expected).
        let upload_payload: Vec<u8> = (0..32_768).map(|i| (i % 251) as u8).collect();
        // Download 64 KiB at 64 KiB/s (~6.4 KiB burst => ~0.9s expected).
        let download_payload: Vec<u8> = (0..65_536).map(|i| (i % 239) as u8).collect();
        let expected_up = upload_payload.clone();
        let expected_down = download_payload.clone();

        let started = Instant::now();
        let backend = tokio::spawn(async move {
            let (mut socket, _) = origin.accept().await.unwrap();
            let mut got = Vec::new();
            socket.read_to_end(&mut got).await.unwrap();
            let up_done = Instant::now();
            assert_eq!(got, expected_up);
            socket.write_all(&download_payload).await.unwrap();
            socket.shutdown().await.unwrap();
            up_done
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(&upload_payload).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        let down_done = Instant::now();
        let up_done = backend.await.unwrap();

        assert_eq!(reply, expected_down);
        let up_elapsed = up_done.duration_since(started);
        let down_elapsed = down_done.duration_since(up_done);
        assert!(
            up_elapsed >= Duration::from_millis(750),
            "upload finished too fast: {up_elapsed:?}"
        );
        assert!(
            down_elapsed >= Duration::from_millis(750),
            "download finished too fast: {down_elapsed:?}"
        );

        server.stop();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn per_source_cap_rejects_excess_and_admin_load_fails_closed_on_zero_limits() {
    timeout(Duration::from_secs(30), async {
        let origin = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let routes = format!("route {{\n proxy {}\n }}", origin.local_addr().unwrap());
        let mut server = TestServer::new_pingclairfile(&fixture(
            "max_connections 4\n max_connections_per_ip 1",
            &routes,
        ));
        assert!(server.wait_until_ready().await, "server failed to start");

        // Drain the harness readiness probe so the single per-IP slot is free.
        let (mut probe, _) = origin.accept().await.unwrap();
        let mut empty = Vec::new();
        probe.read_to_end(&mut empty).await.unwrap();
        drop(probe);

        let address = server.listener_address(0, 1);
        let mut active = None;
        let mut backend = None;
        while active.is_none() {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let mut byte = [0];
            tokio::select! {
                pair = origin.accept() => {
                    backend = Some(pair.unwrap().0);
                    active = Some(stream);
                }
                result = stream.read(&mut byte) => {
                    assert!(matches!(result, Ok(0)) || result.is_err());
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }

        // Second concurrent connection from the same loopback IP is rejected before dialing.
        let mut refused = TcpStream::connect(address).await.unwrap();
        let res = timeout(Duration::from_secs(2), refused.read(&mut [0]))
            .await
            .unwrap();
        assert!(matches!(res, Ok(0)) || res.is_err());
        assert!(
            timeout(Duration::from_millis(50), origin.accept())
                .await
                .is_err()
        );

        // First session remains healthy.
        backend.as_mut().unwrap().write_all(b"alive").await.unwrap();
        let mut reply = [0; 5];
        active
            .as_mut()
            .unwrap()
            .read_exact(&mut reply)
            .await
            .unwrap();
        assert_eq!(&reply, b"alive");

        // Closing frees the slot for a subsequent session.
        drop((active, backend));
        loop {
            let mut next = TcpStream::connect(address).await.unwrap();
            let mut byte = [0];
            tokio::select! {
                pair = origin.accept() => {
                    let mut b = pair.unwrap().0;
                    b.write_all(b"ok").await.unwrap();
                    let mut got = [0; 2];
                    next.read_exact(&mut got).await.unwrap();
                    assert_eq!(&got, b"ok");
                    break;
                }
                _ = next.read(&mut byte) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }

        // Admin API `/load` rejects zero/invalid limits instead of bypassing the adapter.
        let http = no_proxy_client();
        let base_doc = http
            .get(server.admin_url("/config/"))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap();
        for (field, value) in [
            ("proxy_upload_rate", serde_json::json!(0)),
            ("proxy_download_rate", serde_json::json!(0)),
            ("max_connections_per_ip", serde_json::json!(0)),
            ("max_connections_per_ip", serde_json::json!(5)),
        ] {
            let mut bad = base_doc.clone();
            bad["layer4"][0][field] = value;
            let resp = http
                .post(server.admin_url("/load"))
                .json(&bad)
                .send()
                .await
                .unwrap();
            assert!(!resp.status().is_success(), "{field} should fail closed");
        }

        server.stop();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn inbound_proxy_protocol_enforces_per_source_cap_and_logs_429() {
    timeout(Duration::from_secs(30), async {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("l4-source-cap.jsonl");
        let origin = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let config = format!(
            r#"
{{
    auto_https off
    admin __PINGCLAIR_TEST_ADMIN_LISTEN__
    grace_period 5s
    layer4 {{
        127.0.0.1:__PINGCLAIR_TEST_HTTP_PORT__ proxy_protocol {{
            trusted_proxies 127.0.0.1/32
            max_connections 4
            max_connections_per_ip 1
            log {{
                output file {log}
                format json
            }}
            route {{
                proxy {origin}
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
            origin = origin.local_addr().unwrap(),
        );
        let mut server = TestServer::new_pingclairfile(&config);
        assert!(server.wait_until_ready().await, "server failed to start");

        let addr = server.listener_address(0, 1);

        // Two distinct PROXY-asserted client IPs through the same loopback proxy both succeed.
        let mut c1 = TcpStream::connect(addr).await.unwrap();
        c1.write_all(b"PROXY TCP4 203.0.113.10 198.51.100.1 50001 443\r\na")
            .await
            .unwrap();
        let (mut b1, _) = origin.accept().await.unwrap();
        let mut one = [0u8; 1];
        b1.read_exact(&mut one).await.unwrap();

        let mut c2 = TcpStream::connect(addr).await.unwrap();
        c2.write_all(b"PROXY TCP4 203.0.113.11 198.51.100.1 50002 443\r\nb")
            .await
            .unwrap();
        let (mut b2, _) = origin.accept().await.unwrap();
        b2.read_exact(&mut one).await.unwrap();

        // A second concurrent session claiming 203.0.113.10 (mapped IPv6) is rejected with 429.
        let mut dup = TcpStream::connect(addr).await.unwrap();
        dup.write_all(b"PROXY TCP6 ::ffff:203.0.113.10 ::ffff:198.51.100.1 50003 443\r\nc")
            .await
            .unwrap();
        let mut drained = Vec::new();
        let _ = dup.read_to_end(&mut drained).await;
        assert!(drained.is_empty());

        let entries = timeout(Duration::from_secs(5), async {
            loop {
                let parsed: Vec<serde_json::Value> = std::fs::read_to_string(&log_path)
                    .unwrap_or_default()
                    .lines()
                    .filter_map(|line| serde_json::from_str(line).ok())
                    .collect();
                if parsed.iter().any(|e| e["remote_port"] == 50003) {
                    break parsed;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let rejected = entries.iter().find(|e| e["remote_port"] == 50003).unwrap();
        assert_eq!(rejected["remote_addr"], "203.0.113.10");
        assert_eq!(rejected["outcome"], "connection_limit");
        assert_eq!(rejected["status"], 429);

        drop((c1, b1, c2, b2, dup));
        server.stop();
    })
    .await
    .unwrap();
}
