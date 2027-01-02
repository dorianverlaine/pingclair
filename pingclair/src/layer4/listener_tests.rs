// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🚦 Independent listeners share the process quota before upstream dialing.

use super::*;
use pingclair_core::config::{Layer4Route, Layer4Server};
use pingclair_l4::PreparedListener;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener as AsyncListener, TcpStream};
use tokio::time::timeout;

#[tokio::test]
async fn process_quota_is_shared_and_released_across_listeners() {
    timeout(Duration::from_secs(10), async {
        let runtime = Arc::new(Runtime(
            arc_swap::ArcSwap::default(),
            Arc::new(Semaphore::new(1)),
            pingclair_l4::DnsRuntime::default(),
            arc_swap::ArcSwap::default(),
            pingclair_l4::HealthRuntime::default(),
        ));
        let origin = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let (stop, watch) = tokio::sync::watch::channel(false);
        let mut generation = super::super::Generation::new();
        let mut addresses = Vec::new();
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let socket = TcpListener::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            let address = socket.local_addr().unwrap().to_string();
            let mut config = Layer4Server::new(address.clone());
            config.routes.push(Layer4Route {
                dynamic: None,
                matches: vec![],
                upstream: origin.local_addr().unwrap().to_string(),
                upstreams: vec![],
                lb_policy: pingclair_core::config::Layer4LbPolicy::RoundRobin,
                health_check: None,
                proxy_protocol: None,
                transparent: false,
            });
            generation.insert(
                address.clone(),
                Arc::new(PreparedListener::prepare(&config, &[]).unwrap()),
            );
            addresses.push(address.clone());
            let mut listener = Listener {
                name: address.clone(),
                address,
                runtime: std::sync::Arc::clone(&runtime),
                quota: Arc::new(Semaphore::new(2)),
                socket: Some(socket),
            };
            let watch = watch.clone();
            tasks.push(tokio::spawn(async move {
                listener.start_service(None, watch, 1).await;
            }));
        }
        runtime.publish(super::super::PreparedGeneration {
            udp: Default::default(),
            listeners: generation,
            dns: runtime.2.prepare(vec![]),
            health: runtime.4.prepare(),
        });
        let mut first = TcpStream::connect(&addresses[0]).await.unwrap();
        let (mut backend, _) = origin.accept().await.unwrap();
        backend.write_all(b"a").await.unwrap();
        first.read_exact(&mut [0]).await.unwrap();
        let mut rejected = TcpStream::connect(&addresses[1]).await.unwrap();
        assert_eq!(rejected.read(&mut [0]).await.unwrap(), 0);
        drop((first, backend));
        loop {
            let mut next = TcpStream::connect(&addresses[1]).await.unwrap();
            let mut byte = [0];
            tokio::select! {
                accepted = origin.accept() => {
                    let (mut backend, _) = accepted.unwrap();
                    backend.write_all(b"b").await.unwrap();
                    next.read_exact(&mut byte).await.unwrap();
                    assert_eq!(byte, [b'b']);
                    break;
                }
                _ = next.read(&mut byte) => tokio::task::yield_now().await,
            }
        }
        stop.send(true).unwrap();
        for task in tasks {
            task.await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn untrusted_proxy_protocol_peer_is_rejected_before_taking_a_permit() {
    use pingclair_core::config::Layer4ProxyProtocol;

    timeout(Duration::from_secs(10), async {
        let runtime = Arc::new(Runtime(
            arc_swap::ArcSwap::default(),
            Arc::new(Semaphore::new(1)),
            pingclair_l4::DnsRuntime::default(),
            arc_swap::ArcSwap::default(),
            pingclair_l4::HealthRuntime::default(),
        ));
        let origin = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let (stop, watch) = tokio::sync::watch::channel(false);

        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let address = socket.local_addr().unwrap().to_string();
        let mut config = Layer4Server::new(address.clone());
        config.max_connections = 1;
        config.proxy_protocol = Some(Layer4ProxyProtocol {
            trusted_proxies: vec!["203.0.113.0/24".into()],
            trusted_proxy_sources: vec![],
            timeout_ms: 5_000,
        });
        config.routes.push(Layer4Route {
            dynamic: None,
            matches: vec![],
            upstream: origin.local_addr().unwrap().to_string(),
            upstreams: vec![],
            lb_policy: pingclair_core::config::Layer4LbPolicy::RoundRobin,
            health_check: None,
            proxy_protocol: None,
            transparent: false,
        });
        let mut generation = super::super::Generation::new();
        generation.insert(
            address.clone(),
            Arc::new(PreparedListener::prepare(&config, &[]).unwrap()),
        );
        runtime.publish(super::super::PreparedGeneration {
            udp: Default::default(),
            listeners: generation,
            dns: runtime.2.prepare(vec![]),
            health: runtime.4.prepare(),
        });

        let mut listener = Listener {
            name: address.clone(),
            address: address.clone(),
            runtime: Arc::clone(&runtime),
            quota: Arc::new(Semaphore::new(1)),
            socket: Some(socket),
        };
        let task = tokio::spawn(async move {
            listener.start_service(None, watch, 1).await;
        });

        // 🛡️ Untrusted loopback peers are closed immediately without touching the single permit.
        for _ in 0..8 {
            let mut untrusted = TcpStream::connect(&address).await.unwrap();
            let _ = untrusted
                .write_all(b"PROXY TCP4 198.51.100.1 198.51.100.2 1234 443\r\n")
                .await;
            let mut drained = Vec::new();
            let _ = timeout(Duration::from_secs(2), untrusted.read_to_end(&mut drained))
                .await
                .expect("untrusted peer must close promptly");
            assert!(drained.is_empty());
        }
        assert_eq!(runtime.1.available_permits(), 1);

        // 🔁 Reload trust to loopback and verify the listener immediately accepts a valid session.
        config.proxy_protocol.as_mut().unwrap().trusted_proxies = vec!["127.0.0.1/32".into()];
        let mut next = super::super::Generation::new();
        next.insert(
            address.clone(),
            Arc::new(PreparedListener::prepare(&config, &[]).unwrap()),
        );
        runtime.publish(super::super::PreparedGeneration {
            udp: Default::default(),
            listeners: next,
            dns: runtime.2.prepare(vec![]),
            health: runtime.4.prepare(),
        });

        let mut trusted = TcpStream::connect(&address).await.unwrap();
        trusted
            .write_all(b"PROXY TCP4 203.0.113.10 198.51.100.1 54321 443\r\nhi")
            .await
            .unwrap();
        trusted.shutdown().await.unwrap();
        let (mut backend, _) = origin.accept().await.unwrap();
        let mut got = Vec::new();
        backend.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hi");

        stop.send(true).unwrap();
        task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dynamic_cloudflare_trust_updates_listener_admission_without_restart() {
    use arc_swap::ArcSwap;
    use pingclair_core::config::{Layer4ProxyProtocol, TrustedProxySource};

    timeout(Duration::from_secs(10), async {
        let runtime = Arc::new(Runtime(
            arc_swap::ArcSwap::default(),
            Arc::new(Semaphore::new(1)),
            pingclair_l4::DnsRuntime::default(),
            arc_swap::ArcSwap::default(),
            pingclair_l4::HealthRuntime::default(),
        ));
        let origin = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let (stop, watch) = tokio::sync::watch::channel(false);

        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let address = socket.local_addr().unwrap().to_string();
        let mut config = Layer4Server::new(address.clone());
        config.max_connections = 1;
        config.proxy_protocol = Some(Layer4ProxyProtocol {
            trusted_proxies: vec![],
            trusted_proxy_sources: vec![TrustedProxySource::Cloudflare {
                interval_ms: 60_000,
                timeout_ms: 5_000,
            }],
            timeout_ms: 5_000,
        });
        config.routes.push(Layer4Route {
            dynamic: None,
            matches: vec![],
            upstream: origin.local_addr().unwrap().to_string(),
            upstreams: vec![],
            lb_policy: pingclair_core::config::Layer4LbPolicy::RoundRobin,
            health_check: None,
            proxy_protocol: None,
            transparent: false,
        });
        let snapshot = Arc::new(ArcSwap::from_pointee(Vec::new()));
        let mut dns = runtime.2.prepare(vec![]);
        let mut generation = super::super::Generation::new();
        generation.insert(
            address.clone(),
            Arc::new(
                PreparedListener::prepare_with_dns_and_trusted_proxies(
                    &config,
                    &[],
                    None,
                    &mut dns,
                    vec![Arc::clone(&snapshot)],
                )
                .unwrap(),
            ),
        );
        runtime.publish(super::super::PreparedGeneration {
            udp: Default::default(),
            listeners: generation,
            dns,
            health: runtime.4.prepare(),
        });

        let mut listener = Listener {
            name: address.clone(),
            address: address.clone(),
            runtime: Arc::clone(&runtime),
            quota: Arc::new(Semaphore::new(1)),
            socket: Some(socket),
        };
        let task = tokio::spawn(async move {
            listener.start_service(None, watch, 1).await;
        });

        // Empty initial Cloudflare snapshot fails closed before acquiring a permit.
        let mut refused = TcpStream::connect(&address).await.unwrap();
        let _ = refused
            .write_all(b"PROXY TCP4 203.0.113.10 198.51.100.1 54321 443\r\nhi")
            .await;
        let mut drained = Vec::new();
        let _ = timeout(Duration::from_secs(2), refused.read_to_end(&mut drained))
            .await
            .expect("peer must close promptly when Cloudflare snapshot is empty");
        assert!(drained.is_empty());
        assert_eq!(runtime.1.available_permits(), 1);

        // Live ArcSwap update admits loopback without republishing or restarting the listener.
        snapshot.store(Arc::new(vec!["127.0.0.1/32".parse().unwrap()]));
        let mut trusted = TcpStream::connect(&address).await.unwrap();
        trusted
            .write_all(b"PROXY TCP4 203.0.113.10 198.51.100.1 54321 443\r\nhi")
            .await
            .unwrap();
        trusted.shutdown().await.unwrap();
        let (mut backend, _) = origin.accept().await.unwrap();
        let mut got = Vec::new();
        backend.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hi");

        stop.send(true).unwrap();
        task.await.unwrap();
    })
    .await
    .unwrap();
}
