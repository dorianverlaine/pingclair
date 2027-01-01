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
    /// 🐢 Optional client-to-upstream byte-rate limit in bytes per second (TCP only, #421).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_upload_rate: Option<u64>,
    /// 🐢 Optional upstream-to-client byte-rate limit in bytes per second (TCP only, #421).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_download_rate: Option<u64>,
    /// 🚦 Optional concurrent session cap per canonical client IP (TCP only, #421).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections_per_ip: Option<usize>,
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
    proxy_upload_rate: Option<u64>,
    #[serde(default)]
    proxy_download_rate: Option<u64>,
    #[serde(default)]
    max_connections_per_ip: Option<usize>,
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
            proxy_upload_rate: wire.proxy_upload_rate,
            proxy_download_rate: wire.proxy_download_rate,
            max_connections_per_ip: wire.max_connections_per_ip,
            log: wire.log,
            routes: wire.routes,
        }
    }
}

/// 🔌 Returns whether two socket addresses conflict on the same transport.
///
/// Canonicalizes IPv4-mapped IPv6 addresses (`[::ffff:127.0.0.1]` == `127.0.0.1`)
/// and accounts for dual-stack `[::]` and IPv4-only `0.0.0.0` wildcards.
pub fn socket_addresses_overlap(a: std::net::SocketAddr, b: std::net::SocketAddr) -> bool {
    let a = std::net::SocketAddr::new(a.ip().to_canonical(), a.port());
    let b = std::net::SocketAddr::new(b.ip().to_canonical(), b.port());
    if a == b {
        return true;
    }
    (a.ip().is_unspecified() && super::covering_wildcard(&b.to_string(), &[a]).is_some())
        || (b.ip().is_unspecified() && super::covering_wildcard(&a.to_string(), &[b]).is_some())
}

/// 📡 Returns whether a datagram sent to `target` can land on `listener`.
///
/// Matches dual-stack semantics: `[::]` receives IPv4 and IPv6 traffic, while
/// `0.0.0.0` receives IPv4 only.
pub fn udp_address_owns(listener: std::net::SocketAddr, target: std::net::SocketAddr) -> bool {
    if listener.port() != target.port() {
        return false;
    }
    let l = listener.ip().to_canonical();
    let t = target.ip().to_canonical();
    if l == t {
        return true;
    }
    match (
        l.is_unspecified(),
        l.is_ipv6(),
        t.is_unspecified(),
        t.is_ipv6(),
    ) {
        (true, true, _, _) | (_, _, true, true) => true,
        (true, false, _, _) => t.is_ipv4(),
        (_, _, true, false) => l.is_ipv4(),
        _ => false,
    }
}

/// 🚀 Computes the UDP socket addresses that HTTP/3 binds for `config`.
///
/// Applies `bind_listeners` and `SharedPortFold` first so `proxy_protocol_listen`
/// and `listener_options` match the runtime's exact listener addresses.
pub fn h3_udp_addresses(config: &super::PingclairConfig) -> Vec<String> {
    let bound = super::bind_listeners(config);
    let effective = match super::SharedPortFold::plan(&bound, &[]) {
        Ok(fold) if !fold.folded().is_empty() => {
            let mut owned = bound.into_owned();
            fold.apply(&mut owned);
            std::borrow::Cow::Owned(owned)
        }
        _ => bound,
    };
    let (http_port, https_port) = (effective.global.http_port, effective.global.https_port);
    let mut proxy_protocol_addresses: std::collections::HashSet<String> = effective
        .servers
        .iter()
        .flat_map(|server| {
            server
                .proxy_protocol_listen
                .iter()
                .map(|declared| super::normalize_listen_addr(declared))
        })
        .collect();
    for (address, options) in &effective.global.listener_options {
        let normalized = super::normalize_listen_addr(address);
        match options.proxy_protocol {
            Some(true) => {
                proxy_protocol_addresses.insert(normalized);
            }
            Some(false) => {
                proxy_protocol_addresses.remove(&normalized);
            }
            None => {}
        }
    }
    let mut addresses = Vec::new();
    for server in &effective.servers {
        for address in server.listen_addresses(http_port, https_port) {
            if !server.requires_tls_on(&address, http_port, https_port) {
                continue;
            }
            let explicit =
                super::listener_options_for(&effective.global.listener_options, &address)
                    .and_then(|o| o.http3);
            if !proxy_protocol_addresses.contains(&address)
                && explicit.unwrap_or(effective.global.http3)
            {
                addresses.push(address);
            }
        }
    }
    addresses
}

/// 🔁 Finds a UDP relay loop among listeners.
///
/// Each entry is a listener address and the literal addresses its routes dial. A
/// datagram sent to an address another listener owns is relayed again, so a cycle
/// creates sessions without end until a cap stops it. Returns one listener on a cycle.
pub fn udp_relay_cycle(
    listeners: &[(std::net::SocketAddr, Vec<std::net::SocketAddr>)],
) -> Option<std::net::SocketAddr> {
    let edges: Vec<Vec<usize>> = listeners
        .iter()
        .map(|(_, targets)| {
            (0..listeners.len())
                .filter(|&other| {
                    targets
                        .iter()
                        .any(|&t| udp_address_owns(listeners[other].0, t))
                })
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

/// ⚖️ Load-balancing selection policy for a Layer 4 upstream pool (#419).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layer4LbPolicy {
    /// 🔁 Weighted round-robin rotation across healthy members with capacity.
    #[default]
    RoundRobin,
    /// 📉 Weighted least active connections compared without floating point.
    LeastConn,
    /// #️⃣ Keyed SipHash on canonicalized client IP across eligible members.
    IpHash,
    /// 🎲 Weighted pseudo-random selection across eligible members.
    Random,
}

impl Layer4LbPolicy {
    /// 🏷️ True for the default policy, so it is omitted from serialized JSON.
    pub fn is_default(&self) -> bool {
        matches!(self, Self::RoundRobin)
    }
}

/// ⚖️ Upper bound on a single upstream member's relative weight.
pub const MAX_LAYER4_UPSTREAM_WEIGHT: u32 = 10_000;

/// 🚦 Upper bound on a single upstream member's concurrent connection cap.
pub const MAX_LAYER4_UPSTREAM_CONNECTIONS: usize = 4_096;

/// 🩺 Default probe interval for active Layer 4 health checks, in milliseconds.
pub const DEFAULT_LAYER4_HEALTH_INTERVAL_MS: u64 = 10_000;

/// 🩺 Minimum probe interval for active Layer 4 health checks, in milliseconds.
pub const MIN_LAYER4_HEALTH_INTERVAL_MS: u64 = 500;

/// 🩺 Maximum probe interval for active Layer 4 health checks, in milliseconds.
pub const MAX_LAYER4_HEALTH_INTERVAL_MS: u64 = 3_600_000;

/// ⏱️ Default probe timeout for active Layer 4 health checks, in milliseconds.
pub const DEFAULT_LAYER4_HEALTH_TIMEOUT_MS: u64 = 2_000;

/// ⏱️ Minimum probe timeout for active Layer 4 health checks, in milliseconds.
pub const MIN_LAYER4_HEALTH_TIMEOUT_MS: u64 = 100;

/// 📈 Default consecutive successes required to mark an unhealthy member healthy.
pub const DEFAULT_LAYER4_HEALTH_RISE: u32 = 2;

/// 📉 Default consecutive failures required to mark a healthy member unhealthy.
pub const DEFAULT_LAYER4_HEALTH_FALL: u32 = 3;

/// 📏 Upper bound on `rise` and `fall` thresholds for Layer 4 health checks.
pub const MAX_LAYER4_HEALTH_THRESHOLD: u32 = 100;

/// 🌐 Default expected HTTP status code for active Layer 4 HTTP health probes.
pub const DEFAULT_LAYER4_HTTP_HEALTH_STATUS: u16 = 200;

/// 📏 Maximum length in bytes of `http.expect_body` for Layer 4 health probes.
pub const MAX_LAYER4_HEALTH_EXPECT_BODY_LEN: usize = 4_096;

/// 📏 Maximum length in bytes of `http.path` for Layer 4 health probes.
pub const MAX_LAYER4_HEALTH_PATH_LEN: usize = 2_048;

/// 📏 Maximum length in bytes of `http.host` for Layer 4 health probes.
pub const MAX_LAYER4_HEALTH_HOST_LEN: usize = 255;

/// 🌐 Optional HTTP/1.1 probe parameters for active Layer 4 health checks (#420).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layer4HttpHealthProbe {
    /// 📍 Request target path (must start with `/` and contain no whitespace or control bytes).
    pub path: String,
    /// 🏷️ Optional `Host` header value (defaults to the member's socket address).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// 🔢 Expected HTTP status code (`100..=599`, default `200`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_status: Option<u16>,
    /// 🔎 Optional substring required in the response body (at most 4096 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_body: Option<String>,
}

/// 🩺 Active background health-check policy for a Layer 4 TCP upstream pool (#420).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layer4HealthCheck {
    /// ⏱️ Time between probe attempts per member, in milliseconds (`500..=3_600_000`).
    #[serde(default = "default_health_interval_ms")]
    pub interval_ms: u64,
    /// ⏱️ Total timeout budget per probe attempt, in milliseconds (`100..=interval_ms`).
    #[serde(default = "default_health_timeout_ms")]
    pub timeout_ms: u64,
    /// 📈 Consecutive successful probes required to mark an unhealthy member healthy (`1..=100`).
    #[serde(default = "default_health_rise")]
    pub rise: u32,
    /// 📉 Consecutive failed probes required to mark a healthy member unhealthy (`1..=100`).
    #[serde(default = "default_health_fall")]
    pub fall: u32,
    /// 🌐 Optional HTTP/1.1 probe; when absent, a TCP connect probe is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<Layer4HttpHealthProbe>,
    /// 🛑 Closes established sessions connected to a member when it transitions to unhealthy.
    #[serde(default, skip_serializing_if = "is_false")]
    pub terminate_on_unhealthy: bool,
}

impl Default for Layer4HealthCheck {
    fn default() -> Self {
        Self {
            interval_ms: DEFAULT_LAYER4_HEALTH_INTERVAL_MS,
            timeout_ms: DEFAULT_LAYER4_HEALTH_TIMEOUT_MS,
            rise: DEFAULT_LAYER4_HEALTH_RISE,
            fall: DEFAULT_LAYER4_HEALTH_FALL,
            http: None,
            terminate_on_unhealthy: false,
        }
    }
}

/// 🎯 One static upstream target inside a Layer 4 pool (#419).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layer4UpstreamTarget {
    /// 📍 Static host and port; resolution belongs to provisioning.
    pub address: String,
    /// ⚖️ Relative selection weight (`1..=10_000`, default `1`).
    #[serde(default = "default_upstream_weight")]
    pub weight: u32,
    /// 🚦 Optional concurrent connection cap for this member (`1..=4096`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<usize>,
}

/// 🧭 A route selects one upstream or pool without interpreting HTTP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layer4Route {
    /// 🔎 Alternative matcher sets; an empty list is unconditional.
    #[serde(default)]
    pub matches: Vec<Layer4Matcher>,
    /// 📍 One static host and port; resolution belongs to provisioning.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream: String,
    /// 🎯 Multi-upstream pool targets (#419), mutually exclusive with `upstream` and `dynamic`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstreams: Vec<Layer4UpstreamTarget>,
    /// ⚖️ Selection policy for `upstreams` (default `round_robin`).
    #[serde(default, skip_serializing_if = "Layer4LbPolicy::is_default")]
    pub lb_policy: Layer4LbPolicy,
    /// 🩺 Optional active background health checks for `upstreams` (#420).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_check: Option<Layer4HealthCheck>,
    /// 🌐 An opt-in DNS source, mutually exclusive with static upstreams.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic: Option<super::Layer4Dynamic>,
    /// 🪪 Optional outbound HAProxy PROXY protocol header version (#345).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_protocol: Option<ProxyProtocolVersion>,
    /// 🎭 Binds the downstream client's source IP on Linux via `IP_TRANSPARENT` /
    /// `IPV6_TRANSPARENT` so upstreams observe the original client address (#418).
    #[serde(default, skip_serializing_if = "is_false")]
    pub transparent: bool,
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

fn is_false(value: &bool) -> bool {
    !*value
}

fn default_upstream_weight() -> u32 {
    1
}

fn default_health_interval_ms() -> u64 {
    DEFAULT_LAYER4_HEALTH_INTERVAL_MS
}

fn default_health_timeout_ms() -> u64 {
    DEFAULT_LAYER4_HEALTH_TIMEOUT_MS
}

fn default_health_rise() -> u32 {
    DEFAULT_LAYER4_HEALTH_RISE
}

fn default_health_fall() -> u32 {
    DEFAULT_LAYER4_HEALTH_FALL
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
            proxy_upload_rate: None,
            proxy_download_rate: None,
            max_connections_per_ip: None,
            routes: Vec::new(),
            log: None,
        }
    }
}
