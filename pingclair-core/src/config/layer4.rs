// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔌 Declarative TCP routing shared by configuration and the future L4 runtime.

use serde::{Deserialize, Serialize};

/// 🪪 Outbound HAProxy PROXY protocol wire version (#345, #346).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProxyProtocolVersion {
    #[serde(rename = "v1")]
    V1,
    #[serde(rename = "v2")]
    V2,
}

/// 🪪 Inbound HAProxy PROXY protocol v1 and v2 policy on a Layer 4 listener (#416).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layer4ProxyProtocol {
    /// 🛡️ Peer IPs or CIDRs authorized to supply an inbound PROXY header.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// ☁️ Dynamic trusted-proxy sources (`trusted_proxies cloudflare`) (#440).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_proxy_sources: Vec<super::TrustedProxySource>,
    /// ⏱️ Maximum time allowed to receive a complete PROXY header, in milliseconds.
    #[serde(default = "proxy_protocol_timeout")]
    pub timeout_ms: u64,
}

impl Layer4ProxyProtocol {
    /// ⏱️ Default wait budget for an inbound PROXY protocol header.
    pub const DEFAULT_TIMEOUT_MS: u64 = 5_000;
}

/// 🔌 Transport a Layer 4 listener binds (#417).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Layer4Network {
    /// 🌊 Stream relay with preread, the default.
    #[default]
    #[serde(rename = "tcp")]
    Tcp,
    /// 📨 Datagram relay with a bounded per-client session table.
    #[serde(rename = "udp")]
    Udp,
}

impl Layer4Network {
    /// 🏷️ True for the default transport, so it is omitted from serialized JSON.
    pub fn is_tcp(&self) -> bool {
        matches!(self, Self::Tcp)
    }
}

/// 🔌 One plain TCP or UDP listener; TLS belongs to the selected upstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "Layer4ServerWire")]
pub struct Layer4Server {
    /// 📍 An IP socket address, with `:port` denoting a wildcard.
    pub listen: String,
    /// 📡 Transport; `udp` relays datagrams and refuses TCP-only options (#417).
    #[serde(default, skip_serializing_if = "Layer4Network::is_tcp")]
    pub network: Layer4Network,
    /// 🪪 Optional inbound HAProxy PROXY protocol v1/v2 policy (#416).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_protocol: Option<Layer4ProxyProtocol>,
    /// 🚦 Maximum admitted sessions, including preread and upstream connection time.
    /// On UDP listeners this caps live client sessions.
    #[serde(default = "max_connections")]
    pub max_connections: usize,
    /// ⏱️ One deadline for classification, in milliseconds.
    #[serde(default = "preread_timeout")]
    pub preread_timeout_ms: u64,
    /// 📦 Maximum bytes retained while classifying the connection.
    #[serde(default = "buffer_size")]
    pub preread_buffer_size: usize,
    /// ⏱️ Maximum upstream connection time, in milliseconds.
    #[serde(default = "connect_timeout")]
    pub proxy_connect_timeout_ms: u64,
    /// ⏱️ Maximum inactivity between I/O operations, in milliseconds.
    /// On UDP listeners this is the idle timeout of one client session.
    #[serde(default = "proxy_timeout")]
    pub proxy_timeout_ms: u64,
    /// 🌊 Whether EOF shuts down only the corresponding write direction.
    #[serde(default)]
    pub proxy_half_close: bool,
    /// 📦 Relay buffer capacity for each direction; the maximum datagram size on UDP.
    #[serde(default = "buffer_size")]
    pub proxy_buffer_size: usize,
    /// 📝 An opt-in connection access log using the shared runtime writer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<super::LogConfig>,
    /// 🧭 Routes retain declaration order; the first match wins.
    pub routes: Vec<Layer4Route>,
}

/// 📨 Idle timeout a UDP listener gets when none is written: datagram sources are
/// unauthenticated, so the 600s stream default would let spoofed sources hold slots.
pub const UDP_DEFAULT_PROXY_TIMEOUT_MS: u64 = 30_000;

/// 🪞 Deserialization shape of [`Layer4Server`].
///
/// `proxy_timeout_ms` is optional here so an unset value can take a default that
/// depends on `network`, which a field-level serde default cannot see.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Layer4ServerWire {
    listen: String,
    #[serde(default)]
    network: Layer4Network,
    #[serde(default)]
    proxy_protocol: Option<Layer4ProxyProtocol>,
    #[serde(default = "max_connections")]
    max_connections: usize,
    #[serde(default = "preread_timeout")]
    preread_timeout_ms: u64,
    #[serde(default = "buffer_size")]
    preread_buffer_size: usize,
    #[serde(default = "connect_timeout")]
    proxy_connect_timeout_ms: u64,
    #[serde(default)]
    proxy_timeout_ms: Option<u64>,
    #[serde(default)]
    proxy_half_close: bool,
    #[serde(default = "buffer_size")]
    proxy_buffer_size: usize,
    #[serde(default)]
    log: Option<super::LogConfig>,
    routes: Vec<Layer4Route>,
}

impl From<Layer4ServerWire> for Layer4Server {
    fn from(wire: Layer4ServerWire) -> Self {
        let default_timeout = match wire.network {
            Layer4Network::Tcp => proxy_timeout(),
            Layer4Network::Udp => UDP_DEFAULT_PROXY_TIMEOUT_MS,
        };
        Self {
            listen: wire.listen,
            network: wire.network,
            proxy_protocol: wire.proxy_protocol,
            max_connections: wire.max_connections,
            preread_timeout_ms: wire.preread_timeout_ms,
            preread_buffer_size: wire.preread_buffer_size,
            proxy_connect_timeout_ms: wire.proxy_connect_timeout_ms,
            proxy_timeout_ms: wire.proxy_timeout_ms.unwrap_or(default_timeout),
            proxy_half_close: wire.proxy_half_close,
            proxy_buffer_size: wire.proxy_buffer_size,
            log: wire.log,
            routes: wire.routes,
        }
    }
}

/// 🔁 Finds a UDP relay loop among listeners.
///
/// Each entry is a listener address and the literal addresses its routes dial. A
/// datagram sent to an address another listener owns is relayed again, so a cycle
/// creates sessions without end until a cap stops it. Returns one listener on a cycle.
pub fn udp_relay_cycle(
    listeners: &[(std::net::SocketAddr, Vec<std::net::SocketAddr>)],
) -> Option<std::net::SocketAddr> {
    let owns = |listener: std::net::SocketAddr, target: std::net::SocketAddr| {
        listener.port() == target.port()
            && (listener.ip().is_unspecified()
                || target.ip().is_unspecified()
                || listener.ip().to_canonical() == target.ip().to_canonical())
    };
    let edges: Vec<Vec<usize>> = listeners
        .iter()
        .map(|(_, targets)| {
            (0..listeners.len())
                .filter(|&other| targets.iter().any(|&t| owns(listeners[other].0, t)))
                .collect()
        })
        .collect();
    // 🧭 Depth-first search with three colors; listener counts are tiny and load-time only.
    let mut state = vec![0u8; listeners.len()];
    fn visit(node: usize, edges: &[Vec<usize>], state: &mut [u8]) -> Option<usize> {
        state[node] = 1;
        for &next in &edges[node] {
            if state[next] == 1 {
                return Some(next);
            }
            if state[next] == 0
                && let Some(found) = visit(next, edges, state)
            {
                return Some(found);
            }
        }
        state[node] = 2;
        None
    }
    (0..listeners.len()).find_map(|start| {
        (state[start] == 0)
            .then(|| visit(start, &edges, &mut state))
            .flatten()
            .map(|node| listeners[node].0)
    })
}

/// 🧭 A route selects one upstream without interpreting HTTP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layer4Route {
    /// 🔎 Alternative matcher sets; an empty list is unconditional.
    #[serde(default)]
    pub matches: Vec<Layer4Matcher>,
    /// 📍 One static host and port; resolution belongs to provisioning.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream: String,
    /// 🌐 An opt-in DNS source, mutually exclusive with a static upstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic: Option<super::Layer4Dynamic>,
    /// 🪪 Optional outbound HAProxy PROXY protocol header version (#345).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_protocol: Option<ProxyProtocolVersion>,
}

/// 🔎 Conditions within a set are ANDed; values within a condition are ORed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layer4Matcher {
    /// 🔐 TLS metadata required by this set, including a bare TLS match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<Layer4TlsMatcher>,
    /// 🛡️ Literal peer addresses or CIDRs, compiled at load time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_ip: Vec<String>,
}

/// 🔐 Exact SNI and ALPN matches; this does not negotiate TLS.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layer4TlsMatcher {
    /// 🏷️ Exact case-insensitive hostnames; ECH exposes only the outer name.
    #[serde(default)]
    pub sni: Vec<String>,
    /// 🤝 Exact case-sensitive protocol identifiers offered by the client.
    #[serde(default)]
    pub alpn: Vec<String>,
}

fn max_connections() -> usize {
    1024
}

fn proxy_protocol_timeout() -> u64 {
    Layer4ProxyProtocol::DEFAULT_TIMEOUT_MS
}

fn preread_timeout() -> u64 {
    30_000
}
fn connect_timeout() -> u64 {
    60_000
}
fn proxy_timeout() -> u64 {
    600_000
}
fn buffer_size() -> usize {
    16 * 1024
}

impl Layer4Server {
    /// 🔌 Starts a declaration with nginx stream defaults.
    pub fn new(listen: String) -> Self {
        Self {
            listen,
            network: Layer4Network::Tcp,
            proxy_protocol: None,
            max_connections: max_connections(),
            preread_timeout_ms: preread_timeout(),
            preread_buffer_size: buffer_size(),
            proxy_connect_timeout_ms: connect_timeout(),
            proxy_timeout_ms: proxy_timeout(),
            proxy_half_close: false,
            proxy_buffer_size: buffer_size(),
            routes: Vec::new(),
            log: None,
        }
    }
}
