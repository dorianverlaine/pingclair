// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! ⚖️ Real-binary tests for Layer 4 upstream pools, policies, caps, failover, and reload (#419).

use super::{AsyncListener, TcpStream, fixture, timeout};
use crate::{Duration, TestServer, no_proxy_client};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// 🏷️ Spawns a labeled TCP backend that replies with `label` after reading one byte or immediately.
async fn spawn_labeled_backend(label: &'static [u8]) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let listener = AsyncListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let mut probe = [0u8; 1];
                if socket.read(&mut probe).await.unwrap_or(0) > 0 {
                    let _ = socket.write_all(label).await;
                }
            });
        }
    });
    (addr, hits)
}

async fn exchange(addr: std::net::SocketAddr) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(b"x").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    reply
}

#[tokio::test]
async fn weighted_round_robin_and_random_and_ip_hash_route_through_pool() {
    timeout(Duration::from_secs(30), async {
        // 🔁 Weighted round-robin: 3:1 across 8 requests yields 6 and 2 hits.
        let (a_addr, a_hits) = spawn_labeled_backend(b"A").await;
        let (b_addr, b_hits) = spawn_labeled_backend(b"B").await;
        let routes = format!(
            "route {{\n proxy {{\n lb_policy round_robin\n upstream {a_addr} weight 3\n upstream {b_addr} weight 1\n }}\n }}"
        );
        let mut server = TestServer::new_pingclairfile(&fixture("", &routes));
        assert!(server.wait_until_ready().await);
        let l4 = server.listener_address(0, 1);
        let mut replies = Vec::new();
        for _ in 0..8 {
            replies.push(exchange(l4).await);
        }
        assert_eq!(replies.iter().filter(|r| *r == b"A").count(), 6, "{replies:?}");
        assert_eq!(replies.iter().filter(|r| *r == b"B").count(), 2, "{replies:?}");
        assert!(a_hits.load(Ordering::Relaxed) >= 6);
        assert!(b_hits.load(Ordering::Relaxed) >= 2);

        // #️⃣ Sticky ip_hash sends every loopback request to the same backend.
        let client = no_proxy_client();
        let mut doc = client
            .get(server.admin_url("/config/"))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap();
        doc["layer4"][0]["routes"][0]["lb_policy"] = serde_json::json!("ip_hash");
        let applied = client
            .post(server.admin_url("/load"))
            .json(&doc)
            .send()
            .await
            .unwrap();
        assert_eq!(applied.status(), 200);
        let first = exchange(l4).await;
        for _ in 0..6 {
            assert_eq!(exchange(l4).await, first);
        }

        // 🎲 Random policy distributes across weighted members over many connections.
        doc["layer4"][0]["routes"][0]["lb_policy"] = serde_json::json!("random");
        let applied = client
            .post(server.admin_url("/load"))
            .json(&doc)
            .send()
            .await
            .unwrap();
        assert_eq!(applied.status(), 200);
        let mut seen_a = 0usize;
        let mut seen_b = 0usize;
        for _ in 0..40 {
            match exchange(l4).await.as_slice() {
                b"A" => seen_a += 1,
                b"B" => seen_b += 1,
                other => panic!("unexpected backend reply: {other:?}"),
            }
        }
        assert!(seen_a > 0 && seen_b > 0, "random got A={seen_a}, B={seen_b}");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn least_conn_and_max_connections_skip_busy_members_and_release_on_close() {
    timeout(Duration::from_secs(30), async {
        let a_listener = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let b_listener = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let a_addr = a_listener.local_addr().unwrap();
        let b_addr = b_listener.local_addr().unwrap();
        let routes = format!(
            "route {{\n proxy {{\n lb_policy least_conn\n upstream {a_addr} {{\n weight 1\n max_connections 1\n }}\n upstream {b_addr} {{\n weight 1\n max_connections 1\n }}\n }}\n }}"
        );
        let mut server = TestServer::new_pingclairfile(&fixture("", &routes));
        assert!(server.wait_until_ready().await);
        // 🧹 Drain the harness readiness probe before checking live session routing.
        let (mut probe, _) = tokio::select! {
            res = a_listener.accept() => res.unwrap(),
            res = b_listener.accept() => res.unwrap(),
        };
        let mut drained = Vec::new();
        probe.read_to_end(&mut drained).await.unwrap();
        assert!(drained.is_empty());
        drop(probe);
        let l4 = server.listener_address(0, 1);

        // 🔒 Hold the first connection open on whichever backend receives it.
        let mut c1 = TcpStream::connect(l4).await.unwrap();
        c1.write_all(b"1").await.unwrap();
        let (mut s1, first_is_a) = tokio::select! {
            res = a_listener.accept() => (res.unwrap().0, true),
            res = b_listener.accept() => (res.unwrap().0, false),
        };
        let mut buf = [0u8; 1];
        s1.read_exact(&mut buf).await.unwrap();

        // 📉 Second concurrent connection must land on the idle backend.
        let mut c2 = TcpStream::connect(l4).await.unwrap();
        c2.write_all(b"2").await.unwrap();
        let (mut s2, second_is_a) = tokio::select! {
            res = a_listener.accept() => (res.unwrap().0, true),
            res = b_listener.accept() => (res.unwrap().0, false),
        };
        assert_ne!(first_is_a, second_is_a, "second connection reused busy member");
        s2.read_exact(&mut buf).await.unwrap();

        // 🚫 Third concurrent connection fails immediately because both caps (1) are full.
        let mut c3 = TcpStream::connect(l4).await.unwrap();
        let mut byte = [0u8; 1];
        let closed = c3.read(&mut byte).await;
        assert!(matches!(closed, Ok(0) | Err(_)));

        // 🧹 Closing c1 releases its RAII MemberGuard so a new connection succeeds.
        drop((c1, s1));
        let mut recovered = false;
        for _ in 0..20 {
            let mut c4 = TcpStream::connect(l4).await.unwrap();
            let _ = c4.write_all(b"4").await;
            let got = timeout(Duration::from_millis(100), async {
                tokio::select! {
                    res = a_listener.accept() => Some(res.unwrap().0),
                    res = b_listener.accept() => Some(res.unwrap().0),
                }
            })
            .await;
            if let Ok(Some(mut s4)) = got {
                s4.read_exact(&mut buf).await.unwrap();
                s4.write_all(b"ok").await.unwrap();
                drop(s4);
                recovered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(recovered, "released slot did not accept a new connection");
        drop((c2, s2));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn connect_only_failover_never_replays_after_tcp_connect() {
    timeout(Duration::from_secs(30), async {
        let refused_addr = {
            let listener = AsyncListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap()
        };
        let (live_addr, _hits) = spawn_labeled_backend(b"LIVE").await;
        let routes = format!(
            "route {{\n proxy {{\n upstream {refused_addr}\n upstream {live_addr}\n }}\n }}"
        );
        let mut server = TestServer::new_pingclairfile(&fixture("", &routes));
        assert!(server.wait_until_ready().await);
        let l4 = server.listener_address(0, 1);
        assert_eq!(exchange(l4).await, b"LIVE");

        // 🛡️ A backend that accepts TCP and closes immediately must NOT trigger replay to the sibling.
        let resetter = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let reset_addr = resetter.local_addr().unwrap();
        let reset_hits = Arc::new(AtomicUsize::new(0));
        let reset_hits_task = Arc::clone(&reset_hits);
        tokio::spawn(async move {
            while let Ok((socket, _)) = resetter.accept().await {
                reset_hits_task.fetch_add(1, Ordering::Relaxed);
                drop(socket);
            }
        });
        let (backup_addr, backup_hits) = spawn_labeled_backend(b"BACKUP").await;
        let client = no_proxy_client();
        let mut doc = client
            .get(server.admin_url("/config/"))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap();
        doc["layer4"][0]["routes"][0]["upstreams"] = serde_json::json!([
            { "address": reset_addr.to_string(), "weight": 1 },
            { "address": backup_addr.to_string(), "weight": 1 }
        ]);
        doc["layer4"][0]["routes"][0]["lb_policy"] = serde_json::json!("round_robin");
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
        let reply = exchange(l4).await;
        assert!(
            reply.is_empty(),
            "post-connect EOF must not replay: {reply:?}"
        );
        assert_eq!(reset_hits.load(Ordering::Relaxed), 1);
        assert_eq!(backup_hits.load(Ordering::Relaxed), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pool_reload_isolates_live_tunnels_and_admin_rejects_invalid_pools() {
    timeout(Duration::from_secs(30), async {
        let old_listener = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let new_listener = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let old_addr = old_listener.local_addr().unwrap();
        let new_addr = new_listener.local_addr().unwrap();
        let routes = format!(
            "route {{\n proxy {{\n upstream {old_addr} weight 1\n }}\n }}"
        );
        let mut server = TestServer::new_pingclairfile(&fixture("", &routes));
        assert!(server.wait_until_ready().await);
        // 🧹 Drain the harness readiness probe accepted on the initial pool backend.
        let (mut probe, _) = old_listener.accept().await.unwrap();
        let mut drained = Vec::new();
        probe.read_to_end(&mut drained).await.unwrap();
        assert!(drained.is_empty());
        drop(probe);
        let l4 = server.listener_address(0, 1);

        // 🔌 Open a live tunnel on the initial pool generation.
        let mut live = TcpStream::connect(l4).await.unwrap();
        let (mut old_backend, _) = old_listener.accept().await.unwrap();
        old_backend.write_all(b"old-open").await.unwrap();
        let mut greeting = [0u8; 8];
        live.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"old-open");

        let client = no_proxy_client();
        let mut doc = client
            .get(server.admin_url("/config/"))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap();

        // 🚫 Admin API `/load` rejects invalid pools without disturbing the active config.
        for bad_route in [
            serde_json::json!({ "upstreams": [{ "address": new_addr.to_string(), "weight": 0 }] }),
            serde_json::json!({ "upstreams": [{ "address": new_addr.to_string(), "weight": 10001 }] }),
            serde_json::json!({ "upstreams": [{ "address": new_addr.to_string(), "max_connections": 0 }] }),
            serde_json::json!({
                "upstream": old_addr.to_string(),
                "upstreams": [{ "address": new_addr.to_string() }]
            }),
        ] {
            let mut bad = doc.clone();
            bad["layer4"][0]["routes"][0] = bad_route;
            let resp = client
                .post(server.admin_url("/load"))
                .json(&bad)
                .send()
                .await
                .unwrap();
            assert!(!resp.status().is_success());
        }

        // 🔄 Reload swaps in a new pool for new connections; live tunnel stays intact.
        doc["layer4"][0]["routes"][0]["upstreams"] = serde_json::json!([
            { "address": new_addr.to_string(), "weight": 1 }
        ]);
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
        let mut fresh = TcpStream::connect(l4).await.unwrap();
        let (mut new_backend, _) = new_listener.accept().await.unwrap();
        new_backend.write_all(b"new").await.unwrap();
        let mut new_buf = [0u8; 3];
        fresh.read_exact(&mut new_buf).await.unwrap();
        assert_eq!(&new_buf, b"new");

        old_backend.write_all(b"still-old").await.unwrap();
        let mut still = [0u8; 9];
        live.read_exact(&mut still).await.unwrap();
        assert_eq!(&still, b"still-old");
    })
    .await
    .unwrap();
}
