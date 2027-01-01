// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔌 Raw TCP services, immutable route generations, and process lifecycle integration.

use arc_swap::ArcSwap;
use pingclair_core::config::{
    Layer4Network, PingclairConfig, h3_udp_addresses, normalize_listen_addr,
    socket_addresses_overlap,
};
use pingclair_l4::{
    DnsPreparation, DnsRuntime, HealthPreparation, HealthRuntime, PreparedListener, PreparedUdp,
};
use pingclair_proxy::server::ConfigApplyError;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::Semaphore;

mod destinations;
mod listener;
pub(crate) use listener::register;

pub(crate) type Generation = HashMap<String, Arc<PreparedListener>>;

pub(crate) type UdpGeneration = HashMap<String, Arc<PreparedUdp>>;

/// 🚦 Process-wide ceiling on live UDP relay sessions across all UDP listeners.
/// Kept separate from TCP so unauthenticated datagram sources cannot starve TCP admission.
pub(crate) const MAX_UDP_SESSIONS: usize = 4096;

pub(crate) struct PreparedGeneration {
    listeners: Generation,
    udp: UdpGeneration,
    dns: DnsPreparation,
    health: HealthPreparation,
}

/// 📦 New connections load one generation; established tunnels retain their own state.
pub(crate) struct Runtime(
    ArcSwap<Generation>,
    Arc<Semaphore>,
    DnsRuntime,
    ArcSwap<UdpGeneration>,
    HealthRuntime,
);

impl Default for Runtime {
    fn default() -> Self {
        Self(
            ArcSwap::default(),
            Arc::new(Semaphore::new(4096)),
            DnsRuntime::default(),
            ArcSwap::default(),
            HealthRuntime::default(),
        )
    }
}

impl Runtime {
    pub(crate) fn publish(&self, next: PreparedGeneration) {
        self.0.store(Arc::new(next.listeners));
        self.3.store(Arc::new(next.udp));
        self.2.publish(next.dns);
        self.4.publish(next.health);
    }

    pub(crate) async fn run_dns(&self) {
        self.2.run(pingclair_proxy::drain::stopping()).await;
    }

    pub(crate) async fn run_health(&self) {
        self.4.run(pingclair_proxy::drain::stopping()).await;
    }
}

/// 🛡️ Checks effective HTTP companions and Admin before resolving any upstream.
pub(crate) fn prepare(
    config: &PingclairConfig,
    current: &Runtime,
    trusted_proxy_manager: &pingclair_proxy::TrustedProxyManager,
    http_addresses: impl Iterator<Item = String>,
) -> Result<PreparedGeneration, ConfigApplyError> {
    let mut occupied: Vec<SocketAddr> = http_addresses
        .filter_map(|address| address.parse().ok())
        .collect();
    if let Some(admin) = &config.admin
        && admin.enabled
        && let Some(address) = pingclair_core::config::parse_listen_addr(&admin.listen)
    {
        occupied.push(address);
    }
    // 📡 UDP sockets conflict with other UDP sockets and with HTTP/3 QUIC sockets.
    let mut occupied_udp: Vec<SocketAddr> = h3_udp_addresses(config)
        .into_iter()
        .filter_map(|address| address.parse().ok())
        .collect();
    for listener in &config.layer4 {
        let address = normalize_listen_addr(&listener.listen);
        let udp = listener.network == Layer4Network::Udp;
        let socket: SocketAddr = address
            .parse()
            .map_err(|error| ConfigApplyError::invalid(format!("invalid L4 address: {error}")))?;
        for other in if udp { &occupied_udp } else { &occupied } {
            if socket_addresses_overlap(socket, *other) {
                return Err(ConfigApplyError::invalid(format!(
                    "L4 listener {address} overlaps {} listener {other}",
                    if udp { "UDP or HTTP/3" } else { "TCP" }
                )));
            }
        }
        if udp {
            occupied_udp.push(socket);
        } else {
            occupied.push(socket);
        }
    }
    let has_dynamic = config
        .layer4
        .iter()
        .flat_map(|listener| &listener.routes)
        .any(|route| route.dynamic.is_some());
    let own = if has_dynamic {
        destinations::known(&occupied).map_err(|error| {
            ConfigApplyError::invalid(format!("cannot prepare L4 local destinations: {error}"))
        })?
    } else {
        occupied
    };
    let mut dns = current.2.prepare(own);
    let mut health = current.4.prepare();
    let previous = current.0.load();
    let mut next = HashMap::new();
    let mut next_udp = HashMap::new();
    let previous_udp = current.3.load();
    for listener in &config.layer4 {
        let address = normalize_listen_addr(&listener.listen);
        if listener.network == Layer4Network::Udp {
            let prepared = PreparedUdp::prepare(
                listener,
                &config.global.blocked_ips,
                previous_udp.get(&address).map(Arc::as_ref),
            )
            .map_err(|error| {
                ConfigApplyError::invalid(format!(
                    "cannot prepare L4 UDP listener {address}: {error}"
                ))
            })?;
            next_udp.insert(address, Arc::new(prepared));
            continue;
        }
        // 🛡️ L4 never inherits HTTP `global.trusted_proxies` or global dynamic
        // sources; only sources declared on this L4 listener are attached.
        let dynamic_trusted_proxies = listener
            .proxy_protocol
            .as_ref()
            .map(|pp| trusted_proxy_manager.snapshots_for(&pp.trusted_proxy_sources))
            .unwrap_or_default();
        let prepared = PreparedListener::prepare_with_dns_health_and_trusted_proxies(
            listener,
            &config.global.blocked_ips,
            previous.get(&address).map(Arc::as_ref),
            &mut dns,
            &mut health,
            dynamic_trusted_proxies,
        )
        .map_err(|error| {
            ConfigApplyError::invalid(format!("cannot prepare L4 listener {address}: {error}"))
        })?;
        next.insert(address, Arc::new(prepared));
    }
    // 🔁 Resolved upstreams can close a loop that literal validation cannot see.
    let udp_edges: Vec<(SocketAddr, Vec<SocketAddr>)> = next_udp
        .iter()
        .filter_map(|(address, prepared)| {
            Some((address.parse().ok()?, prepared.upstream_addresses()))
        })
        .collect();
    if let Some(address) = pingclair_core::config::udp_relay_cycle(&udp_edges) {
        return Err(ConfigApplyError::invalid(format!(
            "L4 UDP listener {address} is part of a relay loop between UDP listeners"
        )));
    }
    Ok(PreparedGeneration {
        listeners: next,
        udp: next_udp,
        dns,
        health,
    })
}

/// ♻️ Routes may change live; socket topology and listener limits require a restart.
pub(crate) fn ensure_hot_compatible(
    current: &PingclairConfig,
    next: &PingclairConfig,
) -> Result<(), ConfigApplyError> {
    let captured = |config: &PingclairConfig| {
        config
            .layer4
            .iter()
            .map(|listener| {
                let mut listener = listener.clone();
                listener.routes.clear();
                listener.log = None;
                listener.listen = normalize_listen_addr(&listener.listen);
                ((listener.network, listener.listen.clone()), listener)
            })
            .collect::<HashMap<_, _>>()
    };
    if captured(current) != captured(next) {
        return Err(ConfigApplyError::restart_required(
            "L4 listener topology or limits changed; restart Pingclair",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingclair_core::config::{
        Layer4ProxyProtocol, Layer4Route, Layer4Server, TrustedProxySource,
    };
    use pingclair_proxy::server::ConfigApplyErrorKind;

    fn config_with_cf(interval_ms: u64, timeout_ms: u64, upstream: &str) -> PingclairConfig {
        let mut config = PingclairConfig::default();
        let mut server = Layer4Server::new("127.0.0.1:9443".into());
        server.proxy_protocol = Some(Layer4ProxyProtocol {
            trusted_proxies: vec![],
            trusted_proxy_sources: vec![TrustedProxySource::Cloudflare {
                interval_ms,
                timeout_ms,
            }],
            timeout_ms: Layer4ProxyProtocol::DEFAULT_TIMEOUT_MS,
        });
        server.routes.push(Layer4Route {
            dynamic: None,
            matches: vec![],
            upstream: upstream.into(),
            upstreams: vec![],
            lb_policy: pingclair_core::config::Layer4LbPolicy::RoundRobin,
            health_check: None,
            proxy_protocol: None,
            transparent: false,
        });
        config.layer4.push(server);
        config
    }

    #[test]
    fn ensure_hot_compatible_requires_restart_on_trusted_proxy_source_changes() {
        let current = config_with_cf(60_000, 5_000, "127.0.0.1:8443");

        // Route-only change stays hot-reloadable.
        let route_only = config_with_cf(60_000, 5_000, "127.0.0.1:8444");
        assert!(ensure_hot_compatible(&current, &route_only).is_ok());

        // Changing interval_ms or timeout_ms requires restart.
        for changed in [
            config_with_cf(120_000, 5_000, "127.0.0.1:8443"),
            config_with_cf(60_000, 10_000, "127.0.0.1:8443"),
        ] {
            let err = ensure_hot_compatible(&current, &changed).unwrap_err();
            assert_eq!(err.kind, ConfigApplyErrorKind::RestartRequired);
        }

        // Switching from dynamic Cloudflare to static trust requires restart.
        let mut static_trust = config_with_cf(60_000, 5_000, "127.0.0.1:8443");
        let pp = static_trust.layer4[0].proxy_protocol.as_mut().unwrap();
        pp.trusted_proxy_sources.clear();
        pp.trusted_proxies.push("127.0.0.1/32".into());
        let err = ensure_hot_compatible(&current, &static_trust).unwrap_err();
        assert_eq!(err.kind, ConfigApplyErrorKind::RestartRequired);
    }

    #[test]
    fn prepare_refuses_multi_listener_udp_cycle() {
        let mut config = PingclairConfig::default();
        for (listen, upstream) in [
            ("127.0.0.1:19501", "127.0.0.1:19502"),
            ("127.0.0.1:19502", "127.0.0.1:19501"),
        ] {
            let mut server = Layer4Server::new(listen.into());
            server.network = Layer4Network::Udp;
            server.proxy_timeout_ms = pingclair_core::config::UDP_DEFAULT_PROXY_TIMEOUT_MS;
            server.routes.push(Layer4Route {
                dynamic: None,
                matches: vec![],
                upstream: upstream.into(),
                upstreams: vec![],
                lb_policy: pingclair_core::config::Layer4LbPolicy::RoundRobin,
                health_check: None,
                proxy_protocol: None,
                transparent: false,
            });
            config.layer4.push(server);
        }
        let runtime = Runtime::default();
        let manager = pingclair_proxy::TrustedProxyManager::default();
        let err = match prepare(&config, &runtime, &manager, std::iter::empty()) {
            Ok(_) => panic!("UDP relay cycle must be rejected"),
            Err(err) => err,
        };
        assert!(err.message.contains("relay loop"), "{}", err.message);
    }

    #[test]
    fn ensure_hot_compatible_separates_tcp_and_udp_on_the_same_port() {
        let shared = |udp_max: usize, include_udp: bool| {
            let mut config = PingclairConfig::default();
            let mut tcp = Layer4Server::new(":5353".into());
            tcp.routes.push(Layer4Route {
                dynamic: None,
                matches: vec![],
                upstream: "127.0.0.1:8053".into(),
                upstreams: vec![],
                lb_policy: pingclair_core::config::Layer4LbPolicy::RoundRobin,
                health_check: None,
                proxy_protocol: None,
                transparent: false,
            });
            config.layer4.push(tcp);
            if include_udp {
                let mut udp = Layer4Server::new(":5353".into());
                udp.network = Layer4Network::Udp;
                udp.max_connections = udp_max;
                udp.proxy_timeout_ms = pingclair_core::config::UDP_DEFAULT_PROXY_TIMEOUT_MS;
                udp.routes.push(Layer4Route {
                    dynamic: None,
                    matches: vec![],
                    upstream: "127.0.0.1:9053".into(),
                    upstreams: vec![],
                    lb_policy: pingclair_core::config::Layer4LbPolicy::RoundRobin,
                    health_check: None,
                    proxy_protocol: None,
                    transparent: false,
                });
                config.layer4.push(udp);
            }
            config
        };
        let current = shared(64, true);
        let mut route_only = shared(64, true);
        route_only.layer4[1].routes[0].upstream = "127.0.0.1:9054".into();
        assert!(ensure_hot_compatible(&current, &route_only).is_ok());

        let changed_udp_limit = shared(128, true);
        assert_eq!(
            ensure_hot_compatible(&current, &changed_udp_limit)
                .unwrap_err()
                .kind,
            ConfigApplyErrorKind::RestartRequired
        );
        let removed_udp = shared(64, false);
        assert_eq!(
            ensure_hot_compatible(&current, &removed_udp)
                .unwrap_err()
                .kind,
            ConfigApplyErrorKind::RestartRequired
        );
    }

    #[test]
    fn prepare_refuses_udp_overlapping_http3_listener() {
        let config: PingclairConfig = serde_json::from_value(serde_json::json!({
            "global": { "http3": true, "https_port": 18443 },
            "servers": [{ "name": "example.test", "tls": {}, "routes": [] }],
            "layer4": [{
                "listen": "127.0.0.1:18443",
                "network": "udp",
                "routes": [{ "upstream": "127.0.0.1:9" }]
            }]
        }))
        .unwrap();
        let runtime = Runtime::default();
        let manager = pingclair_proxy::TrustedProxyManager::default();
        let err = match prepare(&config, &runtime, &manager, std::iter::empty()) {
            Ok(_) => panic!("UDP overlapping HTTP/3 must be rejected"),
            Err(err) => err,
        };
        assert!(err.message.contains("overlaps"), "{}", err.message);
    }

    #[test]
    fn ensure_hot_compatible_requires_restart_on_rate_or_source_cap_changes() {
        let base = config_with_cf(60_000, 5_000, "127.0.0.1:8443");
        for mutate in [
            (|c: &mut Layer4Server| c.proxy_upload_rate = Some(1024)) as fn(&mut Layer4Server),
            |c: &mut Layer4Server| c.proxy_download_rate = Some(2048),
            |c: &mut Layer4Server| c.max_connections_per_ip = Some(4),
        ] {
            let mut changed = base.clone();
            mutate(&mut changed.layer4[0]);
            assert_eq!(
                ensure_hot_compatible(&base, &changed).unwrap_err().kind,
                ConfigApplyErrorKind::RestartRequired
            );
        }
    }
}
