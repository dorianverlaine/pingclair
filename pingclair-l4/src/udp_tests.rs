// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

use super::*;
use pingclair_core::config::{Layer4Matcher, Layer4Route};
use tokio::sync::Notify;
use tokio::time::timeout;

fn udp_config(
    listen: SocketAddr,
    upstream: SocketAddr,
    datagram: usize,
    log: &std::path::Path,
) -> Layer4Server {
    let mut config = Layer4Server::new(listen.to_string());
    config.network = Layer4Network::Udp;
    config.proxy_timeout_ms = 5_000;
    config.proxy_buffer_size = datagram;
    config.log = Some(
        serde_json::from_value(serde_json::json!({
            "output": { "file": log }, "format": "json", "level": null
        }))
        .unwrap(),
    );
    config.routes.push(Layer4Route {
        dynamic: None,
        matches: vec![Layer4Matcher {
            tls: None,
            remote_ip: vec!["127.0.0.0/8".into()],
        }],
        upstream: upstream.to_string(),
        upstreams: vec![],
        lb_policy: pingclair_core::config::Layer4LbPolicy::RoundRobin,
        health_check: None,
        proxy_protocol: None,
        transparent: false,
    });
    config
}

#[tokio::test]
async fn cancelled_udp_session_logs_udp_protocol_and_final_byte_counts() {
    pingclair_runtime::metrics::configure(true);
    let directory = tempfile::tempdir().unwrap();
    let log_path = directory.path().join("udp.jsonl");

    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();

    let prepared = Arc::new(
        PreparedUdp::prepare(
            &udp_config(listen_addr, origin_addr, 16, &log_path),
            &[],
            None,
        )
        .unwrap(),
    );
    let metrics = &prepared.policy.metrics;
    let logger = prepared.policy.logger.clone().unwrap();
    let stop = Arc::new(Notify::new());
    let stop_wait = Arc::clone(&stop);
    let current = Arc::clone(&prepared);
    let server = tokio::spawn(serve_udp(
        listener,
        move || Some(Arc::clone(&current)),
        Arc::new(Semaphore::new(8)),
        async move { stop_wait.notified().await },
    ));

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"hello", listen_addr).await.unwrap();
    let mut buf = [0u8; 64];
    let (len, from_proxy) = timeout(Duration::from_secs(2), origin.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..len], b"hello");

    // 📨 Send an oversized reply (17 > 16) followed by a valid exact-limit reply (16).
    origin.send_to(&[b'x'; 17], from_proxy).await.unwrap();
    origin.send_to(&[b'y'; 16], from_proxy).await.unwrap();
    let (reply_len, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..reply_len], &[b'y'; 16]);

    // 📨 An oversized client datagram on the existing session is dropped.
    client.send_to(&[b'z'; 17], listen_addr).await.unwrap();
    assert!(
        timeout(Duration::from_millis(120), origin.recv_from(&mut buf))
            .await
            .is_err()
    );
    assert_eq!(metrics.active.get(), 1);

    stop.notify_one();
    timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(metrics.active.get(), 0);

    logger.flush();
    let lines: Vec<serde_json::Value> = std::fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["protocol"], "UDP");
    assert_eq!(lines[0]["outcome"], "cancelled");
    assert_eq!(lines[0]["bytes_received"], 5);
    assert_eq!(lines[0]["upstream_bytes_sent"], 5);
    assert_eq!(lines[0]["upstream_bytes_received"], 16);
    assert_eq!(lines[0]["bytes_sent"], 16);
}

#[tokio::test]
async fn blocked_ips_and_remote_ip_filter_new_and_existing_udp_sessions() {
    let directory = tempfile::tempdir().unwrap();
    let log_path = directory.path().join("blocked.jsonl");
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();

    let mut cfg = udp_config(listen_addr, origin_addr, 64, &log_path);
    cfg.routes[0].matches[0].remote_ip = vec!["198.51.100.0/24".into()];
    let unmatched = Arc::new(PreparedUdp::prepare(&cfg, &[], None).unwrap());
    let slot = Arc::new(arc_swap::ArcSwap::from(Arc::clone(&unmatched)));
    let reader = Arc::clone(&slot);
    let stop = Arc::new(Notify::new());
    let stop_wait = Arc::clone(&stop);
    let server = tokio::spawn(serve_udp(
        listener,
        move || Some(reader.load_full()),
        Arc::new(Semaphore::new(8)),
        async move { stop_wait.notified().await },
    ));

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 64];
    client.send_to(b"denied", listen_addr).await.unwrap();
    assert!(
        timeout(Duration::from_millis(120), origin.recv_from(&mut buf))
            .await
            .is_err()
    );

    // 🔓 Allow loopback, establish a session, then block loopback on a new generation.
    cfg.routes[0].matches[0].remote_ip = vec!["127.0.0.0/8".into()];
    slot.store(Arc::new(PreparedUdp::prepare(&cfg, &[], None).unwrap()));
    client.send_to(b"first", listen_addr).await.unwrap();
    let (len, _) = timeout(Duration::from_secs(2), origin.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..len], b"first");

    slot.store(Arc::new(
        PreparedUdp::prepare(&cfg, &["127.0.0.1/32".into()], None).unwrap(),
    ));
    client.send_to(b"blocked", listen_addr).await.unwrap();
    assert!(
        timeout(Duration::from_millis(120), origin.recv_from(&mut buf))
            .await
            .is_err()
    );

    stop.notify_one();
    timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
}

#[test]
fn prepare_udp_refuses_tcp_only_listener_and_route_options() {
    let directory = tempfile::tempdir().unwrap();
    let log_path = directory.path().join("refused.jsonl");
    let base = udp_config(
        "127.0.0.1:5353".parse().unwrap(),
        "127.0.0.1:5354".parse().unwrap(),
        64,
        &log_path,
    );
    let cases: Vec<(&str, Box<dyn Fn(&mut Layer4Server)>)> = vec![
        (
            "proxy_upload_rate",
            Box::new(|c| c.proxy_upload_rate = Some(1024)),
        ),
        (
            "proxy_download_rate",
            Box::new(|c| c.proxy_download_rate = Some(1024)),
        ),
        (
            "max_connections_per_ip",
            Box::new(|c| c.max_connections_per_ip = Some(2)),
        ),
        ("proxy_half_close", Box::new(|c| c.proxy_half_close = true)),
        ("transparent", Box::new(|c| c.routes[0].transparent = true)),
        (
            "upstreams",
            Box::new(|c| {
                c.routes[0]
                    .upstreams
                    .push(pingclair_core::config::Layer4UpstreamTarget {
                        address: "127.0.0.1:5355".into(),
                        weight: 1,
                        max_connections: None,
                    });
            }),
        ),
        (
            "lb_policy",
            Box::new(|c| c.routes[0].lb_policy = pingclair_core::config::Layer4LbPolicy::LeastConn),
        ),
    ];
    for (name, mutate) in cases {
        let mut cfg = base.clone();
        mutate(&mut cfg);
        let err = match PreparedUdp::prepare(&cfg, &[], None) {
            Ok(_) => panic!("PreparedUdp::prepare must refuse TCP-only option {name}"),
            Err(error) => error,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{name}: {err}");
        assert!(err.to_string().contains("TCP-only"), "{name}: {err}");
    }
}
