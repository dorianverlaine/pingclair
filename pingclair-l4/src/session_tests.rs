// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

use super::*;
use pingclair_core::config::{Layer4Matcher, Layer4Route, Layer4TlsMatcher};
use std::sync::Arc;
use tokio::io::{AsyncWriteExt, duplex};
use tokio::net::TcpListener;
use tokio::time::timeout;

fn hello() -> Vec<u8> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let mut client =
        rustls::ClientConnection::new(Arc::new(config), "example.test".try_into().unwrap())
            .unwrap();
    let mut bytes = Vec::new();
    client.write_tls(&mut bytes).unwrap();
    bytes
}

fn config(address: SocketAddr) -> Layer4Server {
    let mut config = Layer4Server::new("127.0.0.1:9443".into());
    config.proxy_half_close = true;
    config.routes.push(Layer4Route {
        dynamic: None,
        matches: vec![Layer4Matcher {
            tls: Some(Layer4TlsMatcher {
                sni: vec!["EXAMPLE.test".into()],
                alpn: vec!["h2".into()],
            }),
            remote_ip: vec!["127.0.0.0/8".into()],
        }],
        upstream: address.to_string(),
        upstreams: vec![],
        lb_policy: pingclair_core::config::Layer4LbPolicy::RoundRobin,
        health_check: None,
        proxy_protocol: None,
        transparent: false,
    });
    config
}

#[tokio::test]
async fn a_real_rustls_hello_reaches_the_selected_origin_unchanged() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let prepared = PreparedListener::prepare(&config(origin.local_addr().unwrap()), &[]).unwrap();
    let (mut client, stream) = duplex(17);
    let wire = hello();
    let expected = wire.clone();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = origin.accept().await.unwrap();
        let mut got = Vec::new();
        socket.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, expected);
        socket.write_all(b"origin").await.unwrap();
    });
    let session = tokio::spawn(async move {
        Arc::new(prepared)
            .serve(stream, "[::ffff:127.0.0.1]:1234".parse().unwrap())
            .await
    });
    client.write_all(&wire).await.unwrap();
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, b"origin");
    backend.await.unwrap();
    session.await.unwrap().unwrap();
}

#[tokio::test]
async fn plain_input_reaches_only_the_fallback_route() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = config("127.0.0.1:1".parse().unwrap());
    cfg.routes.push(Layer4Route {
        dynamic: None,
        matches: vec![],
        upstream: origin.local_addr().unwrap().to_string(),
        upstreams: vec![],
        lb_policy: pingclair_core::config::Layer4LbPolicy::RoundRobin,
        health_check: None,
        proxy_protocol: None,
        transparent: false,
    });
    let prepared = PreparedListener::prepare(&cfg, &[]).unwrap();
    let (mut client, stream) = duplex(32);
    let session = tokio::spawn(async move {
        Arc::new(prepared)
            .serve(stream, "127.0.0.1:1234".parse().unwrap())
            .await
    });
    client.write_all(b"plain bytes").await.unwrap();
    client.shutdown().await.unwrap();
    let (mut backend, _) = origin.accept().await.unwrap();
    let mut got = Vec::new();
    backend.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"plain bytes");
    backend.shutdown().await.unwrap();
    session.await.unwrap().unwrap();
}

#[tokio::test]
async fn timeout_and_overflow_do_not_dial_the_fallback() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for overflow in [false, true] {
        let mut cfg = config(origin.local_addr().unwrap());
        cfg.preread_timeout_ms = 20;
        cfg.preread_buffer_size = 32;
        cfg.routes.push(Layer4Route {
            dynamic: None,
            matches: vec![],
            upstream: origin.local_addr().unwrap().to_string(),
            upstreams: vec![],
            lb_policy: pingclair_core::config::Layer4LbPolicy::RoundRobin,
            health_check: None,
            proxy_protocol: None,
            transparent: false,
        });
        let prepared = PreparedListener::prepare(&cfg, &[]).unwrap();
        let (mut client, stream) = duplex(32);
        client
            .write_all(if overflow {
                &[22, 3, 3, 255, 255]
            } else {
                &[22]
            })
            .await
            .unwrap();
        let error = Arc::new(prepared)
            .serve(stream, "127.0.0.1:1234".parse().unwrap())
            .await
            .unwrap_err();
        assert_eq!(
            error.kind(),
            if overflow {
                io::ErrorKind::InvalidData
            } else {
                io::ErrorKind::TimedOut
            }
        );
        assert!(
            timeout(Duration::from_millis(20), origin.accept())
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn blocked_peers_are_refused_before_any_preread_or_dial() {
    let prepared = PreparedListener::prepare(
        &config("127.0.0.1:1".parse().unwrap()),
        &["127.0.0.0/8".into()],
    )
    .unwrap();
    let prepared = Arc::new(prepared);
    for peer in ["127.0.0.1:1234", "[::ffff:127.0.0.1]:1234"] {
        let (_client, stream) = duplex(8);
        assert_eq!(
            Arc::clone(&prepared)
                .serve(stream, peer.parse().unwrap())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}

#[tokio::test]
async fn an_established_relay_releases_its_route_generation() {
    timeout(Duration::from_secs(3), async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = config(origin.local_addr().unwrap());
        config.routes[0].matches.clear();
        let prepared = Arc::new(PreparedListener::prepare(&config, &[]).unwrap());
        let weak = Arc::downgrade(&prepared);
        let (mut client, stream) = duplex(32);
        let session = tokio::spawn(async move {
            prepared
                .serve(stream, "127.0.0.1:1234".parse().unwrap())
                .await
        });
        let (mut backend, _) = origin.accept().await.unwrap();
        backend.write_all(b"ready").await.unwrap();
        let mut ready = [0; 5];
        client.read_exact(&mut ready).await.unwrap();
        assert_eq!(&ready, b"ready");
        assert!(weak.upgrade().is_none());
        client.write_all(b"retained stream").await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        backend.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"retained stream");
        backend.shutdown().await.unwrap();
        session.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn proxy_protocol_header_precedes_payload_and_excludes_header_bytes_from_metrics() {
    use tokio::io::AsyncReadExt;

    timeout(Duration::from_secs(5), async {
        pingclair_runtime::metrics::configure(true);
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("l4-proxy.jsonl");

        let mut cfg = Layer4Server::new("127.0.0.1:2525".into());
        cfg.proxy_half_close = true;
        cfg.log = Some(
            serde_json::from_value(serde_json::json!({
                "output": {"file": log_path},
                "format": "json",
                "level": null
            }))
            .unwrap(),
        );
        cfg.routes.push(Layer4Route {
            dynamic: None,
            matches: vec![],
            upstream: origin_addr.to_string(),
            upstreams: vec![],
            lb_policy: pingclair_core::config::Layer4LbPolicy::RoundRobin,
            health_check: None,
            proxy_protocol: Some(ProxyProtocolVersion::V2),
            transparent: false,
        });
        let prepared = Arc::new(PreparedListener::prepare(&cfg, &[]).unwrap());
        let before_written = prepared.policy.metrics.to_upstream.get();

        let (mut client, stream) = duplex(64);
        let peer: SocketAddr = "198.51.100.44:51234".parse().unwrap();
        let local: SocketAddr = "203.0.113.9:25".parse().unwrap();
        let logger = prepared.policy.logger.clone().unwrap();
        let metric_counter = prepared.policy.metrics.to_upstream.clone();

        let backend = tokio::spawn(async move {
            let (mut socket, _) = origin.accept().await.unwrap();
            let mut got = Vec::new();
            socket.read_to_end(&mut got).await.unwrap();
            got
        });
        let session = tokio::spawn(async move {
            prepared
                .serve_with_local_addr(stream, peer, Some(local))
                .await
        });

        client
            .write_all(b"EHLO mail.example.test\r\n")
            .await
            .unwrap();
        client.shutdown().await.unwrap();

        session.await.unwrap().unwrap();
        let received = backend.await.unwrap();
        let expected_hdr = pingclair_runtime::proxy_protocol::encode_proxy_protocol_header(
            ProxyProtocolVersion::V2,
            peer,
            local,
        );
        assert!(received.starts_with(expected_hdr.as_slice()));
        assert_eq!(
            &received[expected_hdr.as_slice().len()..],
            b"EHLO mail.example.test\r\n"
        );
        assert_eq!(metric_counter.get() - before_written, 24);

        logger.flush();
        let contents = std::fs::read_to_string(&log_path).unwrap();
        let entry: serde_json::Value = serde_json::from_str(contents.trim()).unwrap();
        assert_eq!(entry["outcome"], "completed");
        assert_eq!(entry["upstream_bytes_sent"], 24);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn proxy_protocol_header_write_stalls_and_drops_fail_in_connect_phase() {
    timeout(Duration::from_secs(5), async {
        // ⏱️ A 1-byte stalled stream cannot accept the 28-byte PROXY v2 header and triggers `TimedOut`.
        let peer: SocketAddr = "198.51.100.1:1000".parse().unwrap();
        let dest: SocketAddr = "203.0.113.1:25".parse().unwrap();
        let (mut stalled_writer, _stalled_reader) = duplex(1);
        let err = write_proxy_protocol_header(
            &mut stalled_writer,
            ProxyProtocolVersion::V2,
            peer,
            dest,
            Instant::now() + Duration::from_millis(25),
        )
        .await
        .expect_err("stalled upstream must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        // 🚫 A peer that closes before accepting the header returns an immediate write error.
        let (mut closed_writer, closed_reader) = duplex(1);
        drop(closed_reader);
        let write_err = write_proxy_protocol_header(
            &mut closed_writer,
            ProxyProtocolVersion::V1,
            peer,
            dest,
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .expect_err("dropped reader must fail PROXY header write");
        assert!(
            matches!(
                write_err.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::WriteZero
                    | io::ErrorKind::ConnectionReset
            ),
            "unexpected write error kind: {write_err}"
        );

        // 📊 Connect-phase errors map to `502`, record zero payload bytes, and increment connect failures.
        pingclair_runtime::metrics::configure(true);
        let refused_port = {
            let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
            probe.local_addr().unwrap()
        };
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("l4-connect-fail.jsonl");

        let mut cfg = Layer4Server::new("127.0.0.1:2526".into());
        cfg.proxy_connect_timeout_ms = 200;
        cfg.log = Some(
            serde_json::from_value(serde_json::json!({
                "output": {"file": log_path},
                "format": "json",
                "level": null
            }))
            .unwrap(),
        );
        cfg.routes.push(Layer4Route {
            dynamic: None,
            matches: vec![],
            upstream: refused_port.to_string(),
            upstreams: vec![],
            lb_policy: pingclair_core::config::Layer4LbPolicy::RoundRobin,
            health_check: None,
            proxy_protocol: Some(ProxyProtocolVersion::V2),
            transparent: false,
        });
        let prepared = Arc::new(PreparedListener::prepare(&cfg, &[]).unwrap());
        let logger = prepared.policy.logger.clone().unwrap();

        let (_client, stream) = duplex(16);
        let err = Arc::clone(&prepared)
            .serve_with_local_addr(stream, peer, Some(dest))
            .await
            .expect_err("refused upstream must fail connect phase");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);

        logger.flush();
        let contents = std::fs::read_to_string(&log_path).unwrap();
        let entry: serde_json::Value = serde_json::from_str(contents.trim()).unwrap();
        assert_eq!(entry["outcome"], "connect_error", "{entry}");
        assert_eq!(entry["status"], 502, "{entry}");
        assert_eq!(entry["upstream_bytes_sent"], 0, "{entry}");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn inbound_proxy_protocol_strips_header_canonicalizes_identity_and_excludes_bytes() {
    use pingclair_core::config::Layer4ProxyProtocol;
    use tokio::io::AsyncReadExt;

    timeout(Duration::from_secs(5), async {
        pingclair_runtime::metrics::configure(true);
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("l4-inbound-pp.jsonl");

        let mut cfg = Layer4Server::new("127.0.0.1:9444".into());
        cfg.proxy_half_close = true;
        cfg.proxy_protocol = Some(Layer4ProxyProtocol {
            trusted_proxies: vec!["127.0.0.0/8".into()],
            trusted_proxy_sources: vec![],
            timeout_ms: 1_000,
        });
        cfg.log = Some(
            serde_json::from_value(serde_json::json!({
                "output": {"file": log_path},
                "format": "json",
                "level": null
            }))
            .unwrap(),
        );
        cfg.routes.push(Layer4Route {
            dynamic: None,
            matches: vec![Layer4Matcher {
                tls: Some(Layer4TlsMatcher {
                    sni: vec!["example.test".into()],
                    alpn: vec!["h2".into()],
                }),
                remote_ip: vec!["203.0.113.0/24".into()],
            }],
            upstream: origin_addr.to_string(),
            upstreams: vec![],
            lb_policy: pingclair_core::config::Layer4LbPolicy::RoundRobin,
            health_check: None,
            proxy_protocol: None,
            transparent: false,
        });
        let prepared = Arc::new(PreparedListener::prepare(&cfg, &["198.51.100.9".into()]).unwrap());
        let logger = prepared.policy.logger.clone().unwrap();
        let before_to_upstream = prepared.policy.metrics.to_upstream.get();
        let before_pp_failures = prepared.policy.metrics.preread[3].get();

        // 🪪 IPv4-mapped IPv6 client in v2 header with trailing TLV canonicalizes to 203.0.113.10.
        let wire_hello = hello();
        let mut inbound = Vec::from(b"\r\n\r\n\0\r\nQUIT\n".as_slice());
        inbound.extend_from_slice(&[0x21, 0x21, 0, 41]);
        inbound.extend_from_slice(
            &"::ffff:203.0.113.10"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        inbound.extend_from_slice(
            &"::ffff:198.51.100.1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        inbound.extend_from_slice(&54321u16.to_be_bytes());
        inbound.extend_from_slice(&443u16.to_be_bytes());
        inbound.extend_from_slice(&[0x05, 0x00, 0x02, b'i', b'd']);
        inbound.extend_from_slice(&wire_hello);

        let expected_hello = wire_hello.clone();
        let backend = tokio::spawn(async move {
            let (mut socket, _) = origin.accept().await.unwrap();
            let mut got = Vec::new();
            socket.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, expected_hello);
            socket.write_all(b"ok").await.unwrap();
        });

        let (mut client, stream) = duplex(1024);
        let session = tokio::spawn({
            let prepared = Arc::clone(&prepared);
            async move {
                prepared
                    .serve(stream, "[::ffff:127.0.0.1]:4444".parse().unwrap())
                    .await
            }
        });
        client.write_all(&inbound).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"ok");
        backend.await.unwrap();
        session.await.unwrap().unwrap();
        assert_eq!(
            prepared.policy.metrics.to_upstream.get() - before_to_upstream,
            wire_hello.len() as u64
        );

        // 🚫 Blocked client IP behind a trusted proxy is refused with `403` and logged as client IP.
        let mut blocked_hdr = pingclair_runtime::proxy_protocol::encode_proxy_protocol_header(
            ProxyProtocolVersion::V1,
            "198.51.100.9:50000".parse().unwrap(),
            "198.51.100.1:443".parse().unwrap(),
        )
        .as_slice()
        .to_vec();
        blocked_hdr.extend_from_slice(&wire_hello);
        let (mut client, stream) = duplex(blocked_hdr.len().max(1024));
        client.write_all(&blocked_hdr).await.unwrap();
        let err = Arc::clone(&prepared)
            .serve(stream, "127.0.0.1:4445".parse().unwrap())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // 🛡️ Malformed header records `proxy_protocol_error` (`400`) with physical proxy peer.
        let (mut client, stream) = duplex(64);
        client.write_all(b"NOT_PROXY\r\n").await.unwrap();
        let err = Arc::clone(&prepared)
            .serve(stream, "127.0.0.1:4446".parse().unwrap())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // ⏱️ Stalled header records `proxy_protocol_timeout` (`400`).
        let mut short_cfg = cfg.clone();
        short_cfg.proxy_protocol.as_mut().unwrap().timeout_ms = 25;
        let short_prepared = Arc::new(
            PreparedListener::prepare_with_previous(&short_cfg, &[], Some(&prepared)).unwrap(),
        );
        let (_stalled_client, stream) = duplex(16);
        let err = Arc::clone(&short_prepared)
            .serve(stream, "127.0.0.1:4447".parse().unwrap())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        assert_eq!(
            prepared.policy.metrics.preread[3].get() - before_pp_failures,
            2
        );

        logger.flush();
        let entries: Vec<serde_json::Value> = std::fs::read_to_string(&log_path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let ok_entry = entries
            .iter()
            .find(|e| e["remote_port"] == 54321)
            .expect("ok entry logged");
        assert_eq!(ok_entry["remote_addr"], "203.0.113.10");
        assert_eq!(ok_entry["outcome"], "completed");
        assert_eq!(ok_entry["bytes_received"], wire_hello.len() as u64);

        let blocked_entry = entries
            .iter()
            .find(|e| e["remote_port"] == 50000)
            .expect("blocked entry logged");
        assert_eq!(blocked_entry["remote_addr"], "198.51.100.9");
        assert_eq!(blocked_entry["outcome"], "blocked");
        assert_eq!(blocked_entry["status"], 403);

        let bad_entry = entries
            .iter()
            .find(|e| e["remote_port"] == 4446)
            .expect("bad header entry logged");
        assert_eq!(bad_entry["remote_addr"], "127.0.0.1");
        assert_eq!(bad_entry["outcome"], "proxy_protocol_error");
        assert_eq!(bad_entry["status"], 400);

        let timeout_entry = entries
            .iter()
            .find(|e| e["remote_port"] == 4447)
            .expect("timeout entry logged");
        assert_eq!(timeout_entry["remote_addr"], "127.0.0.1");
        assert_eq!(timeout_entry["outcome"], "proxy_protocol_timeout");
        assert_eq!(timeout_entry["status"], 400);
    })
    .await
    .unwrap();
}

#[test]
fn connect_phase_timeout_classification_maps_to_connect_timeout_502() {
    pingclair_runtime::metrics::configure(true);
    let metrics = Metrics::prepare("127.0.0.1:2527", 1);
    let mut obs = Observation::new(&metrics, false);
    obs.phase = Phase::Connect;
    obs.finish(&Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "proxy header timeout",
    )));
    assert_eq!(obs.outcome.unwrap().name(), "connect_timeout");
    drop(obs);
}

#[tokio::test]
async fn dynamic_cloudflare_trust_fails_closed_updates_live_and_canonicalizes_mapped_v6() {
    use arc_swap::ArcSwap;
    use pingclair_core::config::{Layer4ProxyProtocol, TrustedProxySource};

    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let mut cfg = Layer4Server::new("127.0.0.1:9450".into());
    cfg.proxy_protocol = Some(Layer4ProxyProtocol {
        trusted_proxies: vec![],
        trusted_proxy_sources: vec![TrustedProxySource::Cloudflare {
            interval_ms: 60_000,
            timeout_ms: 5_000,
        }],
        timeout_ms: 1_000,
    });
    cfg.routes.push(Layer4Route {
        dynamic: None,
        matches: vec![],
        upstream: origin_addr.to_string(),
        upstreams: vec![],
        lb_policy: pingclair_core::config::Layer4LbPolicy::RoundRobin,
        health_check: None,
        proxy_protocol: None,
        transparent: false,
    });

    // 🚫 Miswired prepare (missing dynamic snapshot) fails closed loudly.
    let err = match PreparedListener::prepare(&cfg, &[]) {
        Ok(_) => panic!("missing dynamic snapshot must fail"),
        Err(error) => error,
    };
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // 🚫 Passing a dynamic snapshot when proxy_protocol is None also fails closed.
    let mut no_pp = cfg.clone();
    no_pp.proxy_protocol = None;
    let mut draft = crate::DnsRuntime::default().prepare(vec![]);
    let extra_snapshot = Arc::new(ArcSwap::from_pointee(Vec::new()));
    let err = match PreparedListener::prepare_with_dns_and_trusted_proxies(
        &no_pp,
        &[],
        None,
        &mut draft,
        vec![Arc::clone(&extra_snapshot)],
    ) {
        Ok(_) => panic!("unexpected dynamic snapshot must fail"),
        Err(error) => error,
    };
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // 🛡️ Initial empty ArcSwap snapshot fails closed (refuses all peers).
    let snapshot = Arc::new(ArcSwap::from_pointee(Vec::new()));
    let prepared = Arc::new(
        PreparedListener::prepare_with_dns_and_trusted_proxies(
            &cfg,
            &[],
            None,
            &mut draft,
            vec![Arc::clone(&snapshot)],
        )
        .unwrap(),
    );
    let cf_v4: IpAddr = "198.51.100.7".parse().unwrap();
    let cf_mapped_v6: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
    let compat_v6: IpAddr = "::198.51.100.7".parse().unwrap();
    let cf_v6: IpAddr = "2001:db8:cf::42".parse().unwrap();
    let other: IpAddr = "203.0.113.9".parse().unwrap();
    assert!(!prepared.trusts_transport_peer(cf_v4));
    assert!(!prepared.trusts_transport_peer(cf_mapped_v6));
    assert!(!prepared.trusts_transport_peer(cf_v6));
    assert!(!prepared.trusts_transport_peer(other));

    let (_client, stream) = duplex(64);
    let err = Arc::clone(&prepared)
        .serve(stream, SocketAddr::new(cf_v4, 4000))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    // 🔄 Live ArcSwap update enables Cloudflare v4, mapped v6, and v6 without recreating listener.
    snapshot.store(Arc::new(vec![
        "198.51.100.0/24".parse().unwrap(),
        "2001:db8:cf::/48".parse().unwrap(),
    ]));
    assert!(prepared.trusts_transport_peer(cf_v4));
    assert!(prepared.trusts_transport_peer(cf_mapped_v6));
    assert!(!prepared.trusts_transport_peer(compat_v6));
    assert!(prepared.trusts_transport_peer(cf_v6));
    assert!(!prepared.trusts_transport_peer(other));

    // Verify end-to-end session succeeds from IPv4-mapped IPv6 Cloudflare peer.
    let backend = tokio::spawn(async move {
        let (mut socket, _) = origin.accept().await.unwrap();
        let mut got = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut socket, &mut got)
            .await
            .unwrap();
        assert_eq!(got, b"hello");
    });
    let (mut client, stream) = duplex(256);
    client
        .write_all(b"PROXY TCP4 203.0.113.55 198.51.100.1 55555 443\r\nhello")
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    Arc::clone(&prepared)
        .serve(stream, SocketAddr::new(cf_mapped_v6, 4001))
        .await
        .unwrap();
    backend.await.unwrap();

    // 🔁 Rotating the snapshot revokes the old CIDR immediately.
    snapshot.store(Arc::new(vec!["203.0.113.0/24".parse().unwrap()]));
    assert!(!prepared.trusts_transport_peer(cf_v4));
    assert!(!prepared.trusts_transport_peer(cf_mapped_v6));
    assert!(prepared.trusts_transport_peer(other));
}

#[test]
fn prepare_probes_transparent_support_and_fails_closed_when_unavailable() {
    let mut cfg = Layer4Server::new("127.0.0.1:9443".into());
    cfg.routes.push(Layer4Route {
        dynamic: None,
        matches: vec![],
        upstream: "127.0.0.1:8443".into(),
        upstreams: vec![],
        lb_policy: pingclair_core::config::Layer4LbPolicy::RoundRobin,
        health_check: None,
        proxy_protocol: None,
        transparent: true,
    });
    match PreparedListener::prepare(&cfg, &[]) {
        Ok(_) => {
            #[cfg(not(target_os = "linux"))]
            panic!("non-Linux builds must refuse transparent routes at prepare time");
        }
        Err(err) => {
            #[cfg(not(target_os = "linux"))]
            {
                assert_eq!(err.kind(), io::ErrorKind::Unsupported, "{err}");
                assert!(err.to_string().contains("Linux"), "{err}");
            }
            #[cfg(target_os = "linux")]
            {
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
                assert!(err.to_string().contains("IP_TRANSPARENT"), "{err}");
            }
        }
    }
}

#[tokio::test]
async fn per_source_cap_canonicalizes_mapped_ipv6_and_releases_on_cancel_and_reload() {
    timeout(Duration::from_secs(5), async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = Layer4Server::new("127.0.0.1:9443".into());
        cfg.max_connections = 4;
        cfg.max_connections_per_ip = Some(2);
        cfg.routes.push(Layer4Route {
            dynamic: None,
            matches: vec![],
            upstream: origin.local_addr().unwrap().to_string(),
            upstreams: vec![],
            lb_policy: pingclair_core::config::Layer4LbPolicy::RoundRobin,
            health_check: None,
            proxy_protocol: None,
            transparent: false,
        });
        let prepared = Arc::new(PreparedListener::prepare(&cfg, &[]).unwrap());

        // Hold two concurrent sessions: one IPv4, one IPv4-mapped IPv6.
        let (c1, s1) = duplex(32);
        let (mut c2, s2) = duplex(32);
        let p1 = Arc::clone(&prepared);
        let t1 = tokio::spawn(async move { p1.serve(s1, "127.0.0.1:1001".parse().unwrap()).await });
        let (b1, _) = origin.accept().await.unwrap();
        let p2 = Arc::clone(&prepared);
        let t2 = tokio::spawn(async move {
            p2.serve(s2, "[::ffff:127.0.0.1]:1002".parse().unwrap())
                .await
        });
        let (mut b2, _) = origin.accept().await.unwrap();

        // Reloading routes preserves the live SourceCapTable counts.
        let reloaded =
            Arc::new(PreparedListener::prepare_with_previous(&cfg, &[], Some(&prepared)).unwrap());
        let (_c3, s3) = duplex(32);
        let rejected = Arc::clone(&reloaded)
            .serve(s3, "127.0.0.1:1003".parse().unwrap())
            .await
            .unwrap_err();
        assert_eq!(rejected.kind(), io::ErrorKind::ConnectionRefused);

        // Distinct IP is unaffected.
        let (mut c_other, s_other) = duplex(32);
        let p_other = Arc::clone(&reloaded);
        let t_other = tokio::spawn(async move {
            p_other
                .serve(s_other, "198.51.100.7:1004".parse().unwrap())
                .await
        });
        let (mut b_other, _) = origin.accept().await.unwrap();
        c_other.write_all(b"ok").await.unwrap();
        c_other.shutdown().await.unwrap();
        let mut buf = [0u8; 2];
        b_other.read_exact(&mut buf).await.unwrap();
        b_other.shutdown().await.unwrap();
        drop((c_other, b_other));
        t_other.await.unwrap().unwrap();

        // Aborting one active session releases its slot immediately.
        t1.abort();
        let _ = t1.await;
        drop((c1, b1));

        let (mut c4, s4) = duplex(32);
        let p4 = Arc::clone(&reloaded);
        let t4 = tokio::spawn(async move {
            p4.serve(s4, "[::ffff:127.0.0.1]:1005".parse().unwrap())
                .await
        });
        let (mut b4, _) = origin.accept().await.unwrap();
        c4.write_all(b"re").await.unwrap();
        c4.shutdown().await.unwrap();
        b4.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"re");
        b4.shutdown().await.unwrap();
        c2.shutdown().await.unwrap();
        b2.shutdown().await.unwrap();
        drop((c2, b2, c4, b4));
        let _ = t2.await;
        let _ = t4.await;
        assert_eq!(
            prepared.source_cap.as_ref().unwrap().tracked_ips(),
            0,
            "all source-cap entries must be pruned after sessions finish"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn inbound_proxy_protocol_keys_per_source_cap_on_trusted_client_ip() {
    use pingclair_core::config::Layer4ProxyProtocol;

    timeout(Duration::from_secs(5), async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = Layer4Server::new("127.0.0.1:9444".into());
        cfg.max_connections = 4;
        cfg.max_connections_per_ip = Some(1);
        cfg.proxy_protocol = Some(Layer4ProxyProtocol {
            trusted_proxies: vec!["127.0.0.1/32".into()],
            trusted_proxy_sources: vec![],
            timeout_ms: 5_000,
        });
        cfg.routes.push(Layer4Route {
            dynamic: None,
            matches: vec![],
            upstream: origin.local_addr().unwrap().to_string(),
            upstreams: vec![],
            lb_policy: pingclair_core::config::Layer4LbPolicy::RoundRobin,
            health_check: None,
            proxy_protocol: None,
            transparent: false,
        });
        let prepared = Arc::new(PreparedListener::prepare(&cfg, &[]).unwrap());
        let proxy_peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();

        // Two distinct PROXY-asserted clients through the same proxy IP both succeed.
        let (mut c1, s1) = duplex(128);
        c1.write_all(b"PROXY TCP4 203.0.113.10 198.51.100.1 1001 443\r\na")
            .await
            .unwrap();
        let p1 = Arc::clone(&prepared);
        let t1 = tokio::spawn(async move { p1.serve(s1, proxy_peer).await });
        let (mut b1, _) = origin.accept().await.unwrap();
        let mut one = [0u8; 1];
        b1.read_exact(&mut one).await.unwrap();

        let (mut c2, s2) = duplex(128);
        c2.write_all(b"PROXY TCP4 203.0.113.11 198.51.100.1 1002 443\r\nb")
            .await
            .unwrap();
        let p2 = Arc::clone(&prepared);
        let t2 = tokio::spawn(async move { p2.serve(s2, proxy_peer).await });
        let (mut b2, _) = origin.accept().await.unwrap();
        b2.read_exact(&mut one).await.unwrap();

        // Second concurrent session claiming 203.0.113.10 via IPv4-mapped IPv6 is rejected.
        let (mut c_dup, s_dup) = duplex(128);
        c_dup
            .write_all(b"PROXY TCP6 ::ffff:203.0.113.10 ::ffff:198.51.100.1 1003 443\r\nc")
            .await
            .unwrap();
        let err = Arc::clone(&prepared)
            .serve(s_dup, proxy_peer)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);

        c1.shutdown().await.unwrap();
        b1.shutdown().await.unwrap();
        c2.shutdown().await.unwrap();
        b2.shutdown().await.unwrap();
        drop((c1, b1, c2, b2, c_dup));
        let _ = t1.await;
        let _ = t2.await;
        assert_eq!(prepared.source_cap.as_ref().unwrap().tracked_ips(), 0);
    })
    .await
    .unwrap();
}
