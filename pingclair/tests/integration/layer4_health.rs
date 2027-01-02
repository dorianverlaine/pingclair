// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! 🩺 Real-binary tests for Layer 4 active background health checks (#420).

use super::metrics::{scrape, value};
use super::{AsyncListener, TcpStream, fixture, timeout};
use crate::{Duration, TestServer, no_proxy_client};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn with_metrics(config: String) -> String {
    config
        .replace(
            "    grace_period 5s\n",
            "    grace_period 5s\n    metrics\n",
        )
        .replace(
            "    respond @ready \"__PINGCLAIR_TEST_READINESS_TOKEN__\"\n",
            "    respond @ready \"__PINGCLAIR_TEST_READINESS_TOKEN__\"\n    metrics /metrics\n",
        )
}

async fn wait_metric(server: &TestServer, name: &str, labels: &[&str], expected: f64) -> String {
    timeout(Duration::from_secs(12), async {
        loop {
            let body = scrape(server).await;
            if value(&body, name, labels) == expected {
                return body;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{name} with {labels:?} did not reach {expected}"))
}

async fn exchange(addr: std::net::SocketAddr) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(b"x").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    reply
}

async fn spawn_http_health_backend(
    label: &'static [u8],
    healthy: Arc<AtomicBool>,
) -> std::net::SocketAddr {
    let listener = AsyncListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let healthy = Arc::clone(&healthy);
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                if buf[..n].starts_with(b"GET /health HTTP/1.1\r\n") {
                    if healthy.load(Ordering::Acquire) {
                        let _ = socket
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                            .await;
                    } else {
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nDOWN",
                            )
                            .await;
                    }
                } else {
                    let _ = socket.write_all(label).await;
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn http_health_check_ejects_recovers_and_emits_bounded_ordinal_metrics() {
    timeout(Duration::from_secs(30), async {
        let a_ok = Arc::new(AtomicBool::new(true));
        let b_ok = Arc::new(AtomicBool::new(true));
        let a_addr = spawn_http_health_backend(b"A", Arc::clone(&a_ok)).await;
        let b_addr = spawn_http_health_backend(b"B", Arc::clone(&b_ok)).await;
        let routes = format!(
            "route {{\n proxy {{\n lb_policy round_robin\n upstream {a_addr}\n upstream {b_addr}\n health_check {{\n interval 500ms\n timeout 200ms\n rise 2\n fall 2\n http_path /health\n http_status 200\n http_body OK\n }}\n }}\n }}"
        );
        let mut server = TestServer::new_pingclairfile(&with_metrics(fixture("", &routes)));
        assert!(server.wait_until_ready().await);
        let l4 = server.listener_address(0, 1);

        wait_metric(&server, "l4_upstream_health", &["route=\"1\"", "member=\"1\""], 1.0).await;
        wait_metric(&server, "l4_upstream_health", &["route=\"1\"", "member=\"2\""], 1.0).await;

        // Flip member 1 unhealthy; after 2 failures gauge drops to 0 and all traffic hits B.
        a_ok.store(false, Ordering::Release);
        let scraped = wait_metric(
            &server,
            "l4_upstream_health",
            &["route=\"1\"", "member=\"1\""],
            0.0,
        )
        .await;
        assert!(
            value(
                &scraped,
                "l4_health_probes_total",
                &["route=\"1\"", "member=\"1\"", "outcome=\"status_mismatch\""]
            ) >= 2.0,
            "{scraped}"
        );
        // Bounded cardinality: member IP/port must never appear as a label on health metrics.
        for line in scraped
            .lines()
            .filter(|l| l.starts_with("l4_upstream_health") || l.starts_with("l4_health_probes_total"))
        {
            assert!(
                !line.contains(&a_addr.to_string()) && !line.contains(&b_addr.to_string()),
                "health metric leaked upstream address label: {line}"
            );
        }
        for _ in 0..6 {
            assert_eq!(exchange(l4).await, b"B");
        }

        // Recover member 1; after 2 successes gauge returns to 1 and rotation resumes.
        a_ok.store(true, Ordering::Release);
        wait_metric(&server, "l4_upstream_health", &["route=\"1\"", "member=\"1\""], 1.0).await;
        let mut seen_a = false;
        let mut seen_b = false;
        for _ in 0..6 {
            match exchange(l4).await.as_slice() {
                b"A" => seen_a = true,
                b"B" => seen_b = true,
                other => panic!("unexpected backend reply: {other:?}"),
            }
        }
        assert!(seen_a && seen_b, "expected both A and B after recovery");

        // Reload removes the route's health check and resets its gauges cleanly.
        let client = no_proxy_client();
        let mut doc = client
            .get(server.admin_url("/config/"))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap();
        doc["layer4"][0]["routes"][0] = serde_json::json!({ "upstream": b_addr.to_string() });
        assert_eq!(
            client
                .post(server.admin_url("/load"))
                .json(&doc)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        wait_metric(&server, "l4_upstream_health", &["route=\"1\"", "member=\"1\""], 0.0).await;
        wait_metric(&server, "l4_upstream_health", &["route=\"1\"", "member=\"2\""], 0.0).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn terminate_on_unhealthy_closes_active_tunnel_and_logs_completion() {
    timeout(Duration::from_secs(30), async {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("l4-health.jsonl");
        let healthy = Arc::new(AtomicBool::new(true));
        let listener = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let healthy_srv = Arc::clone(&healthy);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let healthy_srv = Arc::clone(&healthy_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    if buf[..n].starts_with(b"GET /health HTTP/1.1\r\n") {
                        let reply = if healthy_srv.load(Ordering::Acquire) {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
                                .as_slice()
                        } else {
                            b"HTTP/1.1 503 Down\r\nContent-Length: 2\r\nConnection: close\r\n\r\nNO"
                                .as_slice()
                        };
                        let _ = sock.write_all(reply).await;
                    } else {
                        let _ = sock.write_all(b"OPEN").await;
                        std::future::pending::<()>().await;
                    }
                });
            }
        });
        let log_directive = format!(
            "log {{\n output file {}\n format json\n }}\n",
            log_path.display()
        );
        let routes = format!(
            "route {{\n proxy {{\n upstream {addr}\n health_check {{\n interval 500ms\n timeout 200ms\n rise 1\n fall 1\n http_path /health\n http_status 200\n terminate_on_unhealthy\n }}\n }}\n }}"
        );
        let mut server =
            TestServer::new_pingclairfile(&with_metrics(fixture(&log_directive, &routes)));
        assert!(server.wait_until_ready().await);
        let l4 = server.listener_address(0, 1);

        wait_metric(&server, "l4_upstream_health", &["route=\"1\"", "member=\"1\""], 1.0).await;

        let mut client = TcpStream::connect(l4).await.unwrap();
        client.write_all(b"TUNNEL").await.unwrap();
        let mut greeting = [0u8; 4];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"OPEN");

        // Flip health endpoint to 503; proxy must tear down the established tunnel.
        healthy.store(false, Ordering::Release);
        wait_metric(&server, "l4_upstream_health", &["route=\"1\"", "member=\"1\""], 0.0).await;
        let mut tail = Vec::new();
        timeout(Duration::from_secs(3), client.read_to_end(&mut tail))
            .await
            .expect("established tunnel must terminate when member becomes unhealthy")
            .unwrap();
        assert!(tail.is_empty());

        // Access log must record clean completion/relay_error entry for the aborted tunnel.
        let entry = timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(contents) = std::fs::read_to_string(&log_path) {
                    for line in contents.lines() {
                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(line)
                            && val["outcome"] == "relay_error"
                        {
                            return val;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(entry["status"], 200);
        assert_eq!(entry["bytes_received"], 6);
        assert_eq!(entry["bytes_sent"], 4);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn admin_load_rejects_invalid_health_checks() {
    timeout(Duration::from_secs(30), async {
        let addr = spawn_http_health_backend(b"A", Arc::new(AtomicBool::new(true))).await;
        let routes = format!("route {{\n proxy {{\n upstream {addr}\n }}\n }}");
        let mut server = TestServer::new_pingclairfile(&fixture("", &routes));
        assert!(server.wait_until_ready().await);
        let client = no_proxy_client();
        let base = client
            .get(server.admin_url("/config/"))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap();

        for bad_hc in [
            serde_json::json!({ "interval_ms": 100 }),
            serde_json::json!({ "interval_ms": 500, "timeout_ms": 600 }),
            serde_json::json!({ "rise": 0 }),
            serde_json::json!({ "fall": 101 }),
            serde_json::json!({ "http": { "path": "/ok\r\nX-Injected: 1" } }),
            serde_json::json!({ "http": { "path": "/ok", "host": "evil\r\nHost: b" } }),
            serde_json::json!({ "http": { "path": "no-slash" } }),
            serde_json::json!({ "http": { "path": "/ok", "expected_status": 99 } }),
        ] {
            let mut doc = base.clone();
            doc["layer4"][0]["routes"][0] = serde_json::json!({
                "upstreams": [{ "address": addr.to_string(), "weight": 1 }],
                "health_check": bad_hc,
            });
            let resp = client
                .post(server.admin_url("/load"))
                .json(&doc)
                .send()
                .await
                .unwrap();
            assert!(
                !resp.status().is_success(),
                "Admin /load accepted invalid health_check: {bad_hc}"
            );
        }
    })
    .await
    .unwrap();
}
