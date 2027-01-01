// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔌 Load-time routing state and the bounded preread-to-relay connection path.

use crate::dns::{DnsPreparation, Source};
use crate::health::HealthPreparation;
use crate::metrics::Metrics;
use crate::observation::{Counted, Observation, Outcome, Phase};
use crate::source_cap::{SourceCapGuard, SourceCapResult, SourceCapTable};
use crate::upstream::{MemberGuard, Upstream, UpstreamPool};
use crate::{Classification, ClientHello, RelayOptions, classify, relay};
use pingclair_core::config::{
    IpRanges, Layer4Dynamic, Layer4IpVersions, Layer4Server, Layer4TlsMatcher, ProxyProtocolVersion,
};
use pingclair_runtime::access_log::AccessLogger;
use pingclair_runtime::trusted_proxy::{TrustedProxySnapshot, snapshot_contains};
use prometheus::IntCounter;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, timeout_at};

pub(crate) struct Matcher {
    pub(crate) tls: Option<Layer4TlsMatcher>,
    pub(crate) peers: IpRanges,
}

impl Matcher {
    pub(crate) fn matches(&self, hello: Option<&ClientHello<'_>>, peer: IpAddr) -> bool {
        if !self.peers.as_strings().is_empty() && !contains_peer(&self.peers, peer) {
            return false;
        }
        match (&self.tls, hello) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(tls), Some(hello)) => {
                (tls.sni.is_empty() || tls.sni.iter().any(|name| hello.matches_sni(name)))
                    && (tls.alpn.is_empty() || tls.alpn.iter().any(|alpn| hello.offers_alpn(alpn)))
            }
        }
    }
}

// 🌐 `IpRanges::contains` canonicalizes IPv4-mapped IPv6 addresses and prefixes.
fn contains_peer(ranges: &IpRanges, peer: IpAddr) -> bool {
    ranges.contains(peer)
}

struct Route {
    matches: Vec<Matcher>,
    upstream: Destination,
    proxy_protocol: Option<ProxyProtocolVersion>,
    transparent: bool,
    terminate_on_unhealthy: bool,
}

enum Destination {
    Static(Upstream),
    Pool(UpstreamPool),
    Dynamic(Source),
}

impl Destination {
    async fn connect(
        &self,
        client_ip: IpAddr,
        budget: Duration,
        attempts: Option<&IntCounter>,
        transparent_source: Option<IpAddr>,
    ) -> io::Result<(tokio::net::TcpStream, Option<MemberGuard>)> {
        let dial = |address| {
            if let Some(attempts) = attempts {
                attempts.inc();
            }
            crate::dial::dial_tcp(address, transparent_source)
        };
        match self {
            Self::Static(upstream) => upstream
                .connect_with(budget, dial)
                .await
                .map(|stream| (stream, None)),
            Self::Pool(pool) => pool
                .connect_with(client_ip, budget, dial)
                .await
                .map(|(stream, guard)| (stream, Some(guard))),
            Self::Dynamic(source) => source
                .connect_with(budget, dial)
                .await
                .map(|stream| (stream, None)),
        }
    }
}

struct SessionPolicy {
    metrics: Metrics,
    listener: String,
    logger: Option<Arc<AccessLogger>>,
    relay: RelayOptions,
}

struct InboundProxyProtocol {
    trusted_proxies: IpRanges,
    dynamic_trusted_proxies: Vec<TrustedProxySnapshot>,
    timeout: Duration,
}

/// 🧭 Routing is retained through dial; established streams keep only session policy.
pub struct PreparedListener {
    policy: Arc<SessionPolicy>,
    max_connections: usize,
    source_cap: Option<Arc<SourceCapTable>>,
    log_config: Option<pingclair_core::config::LogConfig>,
    routes: Vec<Route>,
    blocked: IpRanges,
    inbound_proxy_protocol: Option<InboundProxyProtocol>,
    needs_tls: bool,
    preread_limit: usize,
    preread_timeout: Duration,
    connect_timeout: Duration,
}

impl PreparedListener {
    /// 🏗️ Resolves upstreams and compiles CIDRs before a listener or reload is published.
    pub fn prepare(config: &Layer4Server, blocked: &[String]) -> io::Result<Self> {
        Self::prepare_with_previous(config, blocked, None)
    }

    /// ♻️ Reuses an unchanged logger so route reloads do not create writer threads.
    pub fn prepare_with_previous(
        config: &Layer4Server,
        blocked: &[String],
        previous: Option<&Self>,
    ) -> io::Result<Self> {
        Self::prepare_inner(config, blocked, previous, None, None, Vec::new())
    }

    /// 🌐 Compiles dynamic sources into a draft owned by the executable's DNS coordinator.
    pub fn prepare_with_dns(
        config: &Layer4Server,
        blocked: &[String],
        previous: Option<&Self>,
        dns: &mut DnsPreparation,
    ) -> io::Result<Self> {
        Self::prepare_inner(config, blocked, previous, Some(dns), None, Vec::new())
    }

    /// ☁️ Compiles dynamic DNS sources and attaches live trusted-proxy CIDR snapshots.
    pub fn prepare_with_dns_and_trusted_proxies(
        config: &Layer4Server,
        blocked: &[String],
        previous: Option<&Self>,
        dns: &mut DnsPreparation,
        dynamic_trusted_proxies: Vec<TrustedProxySnapshot>,
    ) -> io::Result<Self> {
        Self::prepare_inner(
            config,
            blocked,
            previous,
            Some(dns),
            None,
            dynamic_trusted_proxies,
        )
    }

    /// 🩺 Compiles dynamic DNS sources, active pool health checks, and trusted-proxy snapshots.
    pub fn prepare_with_dns_health_and_trusted_proxies(
        config: &Layer4Server,
        blocked: &[String],
        previous: Option<&Self>,
        dns: &mut DnsPreparation,
        health: &mut HealthPreparation,
        dynamic_trusted_proxies: Vec<TrustedProxySnapshot>,
    ) -> io::Result<Self> {
        Self::prepare_inner(
            config,
            blocked,
            previous,
            Some(dns),
            Some(health),
            dynamic_trusted_proxies,
        )
    }

    fn prepare_inner(
        config: &Layer4Server,
        blocked: &[String],
        previous: Option<&Self>,
        mut dns: Option<&mut DnsPreparation>,
        mut health: Option<&mut HealthPreparation>,
        dynamic_trusted_proxies: Vec<TrustedProxySnapshot>,
    ) -> io::Result<Self> {
        if config.max_connections == 0 || config.max_connections > 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid L4 connection limit",
            ));
        }
        if let Some(per_ip) = config.max_connections_per_ip
            && (per_ip == 0 || per_ip > 4096 || per_ip > config.max_connections)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid L4 per-IP connection limit",
            ));
        }
        if config.proxy_upload_rate == Some(0) || config.proxy_download_rate == Some(0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zero L4 byte-rate limit",
            ));
        }
        if config.preread_buffer_size == 0 || config.proxy_buffer_size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zero L4 buffer size",
            ));
        }
        for millis in [
            config.preread_timeout_ms,
            config.proxy_connect_timeout_ms,
            config.proxy_timeout_ms,
        ] {
            if Instant::now()
                .checked_add(Duration::from_millis(millis))
                .is_none()
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "L4 timeout overflow",
                ));
            }
        }
        let inbound_proxy_protocol = match &config.proxy_protocol {
            None => {
                if !dynamic_trusted_proxies.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "L4 dynamic trusted_proxy_sources require proxy_protocol on the listener",
                    ));
                }
                None
            }
            Some(pp) => {
                if pp.trusted_proxies.is_empty() && pp.trusted_proxy_sources.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "L4 proxy_protocol requires at least one trusted_proxies entry or dynamic source",
                    ));
                }
                if dynamic_trusted_proxies.len() != pp.trusted_proxy_sources.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "L4 proxy_protocol dynamic trusted_proxy_sources count mismatch",
                    ));
                }
                if pp.timeout_ms == 0
                    || Instant::now()
                        .checked_add(Duration::from_millis(pp.timeout_ms))
                        .is_none()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "L4 proxy_protocol timeout invalid or overflow",
                    ));
                }
                Some(InboundProxyProtocol {
                    trusted_proxies: IpRanges::parse(pp.trusted_proxies.clone())
                        .map_err(io::Error::other)?,
                    dynamic_trusted_proxies,
                    timeout: Duration::from_millis(pp.timeout_ms),
                })
            }
        };
        let mut routes = Vec::with_capacity(config.routes.len());
        let mut needs_tls = false;
        let mut transparent_needs_v4 = false;
        let mut transparent_needs_v6 = false;
        let listener = pingclair_core::config::normalize_listen_addr(&config.listen);
        for (index, route) in config.routes.iter().enumerate() {
            let upstream = match (
                &route.dynamic,
                route.upstream.is_empty(),
                route.upstreams.is_empty(),
            ) {
                (None, false, true) => {
                    if !route.lb_policy.is_default() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "L4 lb_policy requires an upstream pool",
                        ));
                    }
                    Destination::Static(Upstream::prepare(&route.upstream)?)
                }
                (None, true, false) => {
                    let pool = UpstreamPool::prepare(&route.upstreams, route.lb_policy)?;
                    if let Some(health_check) = &route.health_check {
                        let health = health.as_deref_mut().ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::Unsupported,
                                "L4 health_check requires the health coordinator",
                            )
                        })?;
                        for (member_index, member) in pool.members().iter().enumerate() {
                            health.register(
                                Arc::clone(member),
                                health_check.clone(),
                                &listener,
                                index,
                                member_index,
                            );
                        }
                    }
                    Destination::Pool(pool)
                }
                (Some(Layer4Dynamic::A(config)), true, true) => {
                    if !route.lb_policy.is_default() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "L4 lb_policy is not supported with dynamic upstreams",
                        ));
                    }
                    let dns = dns.as_deref_mut().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::Unsupported,
                            "dynamic L4 requires the DNS coordinator",
                        )
                    })?;
                    let source = dns.source(config)?;
                    dns.observe(&source, &listener, index);
                    Destination::Dynamic(source)
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "L4 route requires exactly one upstream source",
                    ));
                }
            };
            if route.health_check.is_some() && !matches!(upstream, Destination::Pool(_)) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "L4 health_check requires a static TCP upstream pool",
                ));
            }
            if route.transparent {
                match &upstream {
                    Destination::Static(pool) => {
                        for address in pool.addresses() {
                            match address.ip().to_canonical() {
                                IpAddr::V4(_) => transparent_needs_v4 = true,
                                IpAddr::V6(_) => transparent_needs_v6 = true,
                            }
                        }
                    }
                    Destination::Pool(pool) => {
                        for member in pool.members() {
                            for address in member.addresses() {
                                match address.ip().to_canonical() {
                                    IpAddr::V4(_) => transparent_needs_v4 = true,
                                    IpAddr::V6(_) => transparent_needs_v6 = true,
                                }
                            }
                        }
                    }
                    Destination::Dynamic(source) => match source.versions() {
                        Layer4IpVersions::Ipv4 => transparent_needs_v4 = true,
                        Layer4IpVersions::Ipv6 => transparent_needs_v6 = true,
                        Layer4IpVersions::Ip => {
                            transparent_needs_v4 = true;
                            transparent_needs_v6 = true;
                        }
                    },
                }
            }
            let mut matches = Vec::with_capacity(route.matches.len());
            for matcher in &route.matches {
                needs_tls |= matcher.tls.is_some();
                matches.push(Matcher {
                    tls: matcher.tls.clone(),
                    peers: IpRanges::parse(matcher.remote_ip.clone()).map_err(io::Error::other)?,
                });
            }
            routes.push(Route {
                matches,
                upstream,
                proxy_protocol: route.proxy_protocol,
                transparent: route.transparent,
                terminate_on_unhealthy: route
                    .health_check
                    .as_ref()
                    .is_some_and(|hc| hc.terminate_on_unhealthy),
            });
        }
        // 🛡️ Probe required kernel capabilities before publishing a listener or reload.
        if transparent_needs_v4 || transparent_needs_v6 {
            crate::dial::probe_transparent_support(transparent_needs_v4, transparent_needs_v6)?;
        }
        let logger = match previous.filter(|previous| previous.log_config == config.log) {
            Some(previous) => previous.policy.logger.clone(),
            None => AccessLogger::from_config(config.log.as_ref())?
                .filter(|logger| logger.admits_source("layer4.log.access"))
                .map(Arc::new),
        };
        // ♻️ Keep live per-source-IP counts across route-only reloads.
        let source_cap = config.max_connections_per_ip.and_then(|limit| {
            previous
                .and_then(|prev| prev.source_cap.as_ref())
                .filter(|table| table.limit() == limit)
                .cloned()
                .or_else(|| SourceCapTable::new(limit))
        });
        Ok(Self {
            policy: Arc::new(SessionPolicy {
                metrics: Metrics::prepare(&listener, routes.len()),
                listener,
                logger,
                relay: RelayOptions {
                    buffer_size: config.proxy_buffer_size,
                    idle_timeout: Duration::from_millis(config.proxy_timeout_ms),
                    half_close: config.proxy_half_close,
                    upload_rate: config.proxy_upload_rate,
                    download_rate: config.proxy_download_rate,
                },
            }),
            max_connections: config.max_connections,
            source_cap,
            log_config: config.log.clone(),
            routes,
            inbound_proxy_protocol,
            needs_tls,
            blocked: IpRanges::parse(blocked.to_vec()).map_err(io::Error::other)?,
            preread_limit: config.preread_buffer_size,
            preread_timeout: Duration::from_millis(config.preread_timeout_ms),
            connect_timeout: Duration::from_millis(config.proxy_connect_timeout_ms),
        })
    }

    /// 🚦 Returns the listener quota captured before accepting any sockets.
    pub fn max_connections(&self) -> usize {
        self.max_connections
    }

    /// 🛡️ Reports whether the physical transport peer may send traffic to this listener.
    pub fn trusts_transport_peer(&self, peer: IpAddr) -> bool {
        self.inbound_proxy_protocol.as_ref().is_none_or(|pp| {
            contains_peer(&pp.trusted_proxies, peer)
                || pp
                    .dynamic_trusted_proxies
                    .iter()
                    .any(|snapshot| snapshot_contains(snapshot, peer))
        })
    }

    /// 🪪 Reports whether this listener parses an inbound HAProxy PROXY protocol header.
    pub fn has_inbound_proxy_protocol(&self) -> bool {
        self.inbound_proxy_protocol.is_some()
    }

    /// 🚦 Attempts to reserve a per-source-IP slot for the canonicalized `ip`.
    pub fn try_acquire_source_cap(&self, ip: IpAddr) -> SourceCapResult {
        match &self.source_cap {
            None => SourceCapResult::Disabled,
            Some(table) => match table.try_acquire(ip) {
                Some(guard) => SourceCapResult::Acquired(guard),
                None => SourceCapResult::Exceeded,
            },
        }
    }

    /// 📊 Counts pre-session refusals without allocating an access-log entry.
    pub fn record_admission_rejection(&self) {
        if pingclair_runtime::metrics::enabled() {
            self.policy.metrics.rejected.inc();
        }
    }

    /// 🌊 Classifies and routes one raw stream without decrypting or constructing HTTP.
    pub async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
        self: Arc<Self>,
        stream: S,
        peer: SocketAddr,
    ) -> io::Result<()> {
        self.serve_with_local_addr(stream, peer, None).await
    }

    /// 🌊 Classifies and routes one raw stream carrying an accepted socket destination address.
    pub async fn serve_with_local_addr<S: AsyncRead + AsyncWrite + Unpin>(
        self: Arc<Self>,
        stream: S,
        peer: SocketAddr,
        local: Option<SocketAddr>,
    ) -> io::Result<()> {
        self.serve_admitted(stream, peer, local, None).await
    }

    /// 🌊 Serves a stream whose non-PROXY per-source-IP cap guard may already be held.
    pub async fn serve_admitted<S: AsyncRead + AsyncWrite + Unpin>(
        self: Arc<Self>,
        stream: S,
        peer: SocketAddr,
        local: Option<SocketAddr>,
        source_guard: Option<SourceCapGuard>,
    ) -> io::Result<()> {
        let policy = Arc::clone(&self.policy);
        let mut observation = Observation::new(&policy.metrics, policy.logger.is_some());
        let canonical_peer = SocketAddr::new(peer.ip().to_canonical(), peer.port());
        observation.log = policy
            .logger
            .as_ref()
            .map(|logger| (logger.as_ref(), policy.listener.as_str(), canonical_peer));
        // ⚡ Specialize byte accounting away when access logging is disabled.
        let result = if policy.logger.is_some() {
            self.serve_inner::<_, true>(stream, peer, local, source_guard, &mut observation)
                .await
        } else {
            self.serve_inner::<_, false>(stream, peer, local, source_guard, &mut observation)
                .await
        };
        observation.finish(&result);
        result
    }

    async fn serve_inner<S: AsyncRead + AsyncWrite + Unpin, const LOG: bool>(
        self: Arc<Self>,
        mut stream: S,
        peer: SocketAddr,
        local: Option<SocketAddr>,
        mut _source_guard: Option<SourceCapGuard>,
        observation: &mut Observation<'_>,
    ) -> io::Result<()> {
        if !self.trusts_transport_peer(peer.ip()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if contains_peer(&self.blocked, peer.ip()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut effective_peer = peer;
        let mut effective_local = local;
        // 🪪 Consume inbound PROXY framing before wrapping in `Counted` so
        // proxy-generated header bytes stay out of `bytes_received` and `l4_bytes_total`.
        if let Some(pp) = &self.inbound_proxy_protocol {
            let parsed = match tokio::time::timeout(
                pp.timeout,
                pingclair_runtime::proxy_protocol::read_proxy_protocol_header(&mut stream),
            )
            .await
            {
                Ok(Ok(parsed)) => parsed,
                Ok(Err(error)) => {
                    observation.outcome = Some(Outcome::ProxyProtocolError);
                    return Err(error);
                }
                Err(_) => {
                    observation.outcome = Some(Outcome::ProxyProtocolTimeout);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "L4 PROXY protocol header timed out",
                    ));
                }
            };
            effective_peer =
                SocketAddr::new(parsed.client.ip().to_canonical(), parsed.client.port());
            effective_local = Some(SocketAddr::new(
                parsed.destination.ip().to_canonical(),
                parsed.destination.port(),
            ));
            if let Some((_, _, remote)) = &mut observation.log {
                *remote = effective_peer;
            }
            if contains_peer(&self.blocked, effective_peer.ip()) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        // 🚦 Acquire per-source-IP cap on the trusted PROXY-asserted IP (or direct peer when
        // not already reserved by the accept loop). The guard outlives `drop(self)` below.
        if _source_guard.is_none() {
            match self.try_acquire_source_cap(effective_peer.ip()) {
                SourceCapResult::Disabled => {}
                SourceCapResult::Acquired(guard) => _source_guard = Some(guard),
                SourceCapResult::Exceeded => {
                    observation.outcome = Some(Outcome::ConnectionLimit);
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "L4 per-source-IP connection limit exceeded",
                    ));
                }
            }
        }
        let peer_ip = effective_peer.ip();
        let mut stream = Counted::<_, LOG> {
            inner: stream,
            stats: &mut observation.downstream,
            written: observation.metrics.map(|m| &m.to_client),
        };
        observation.phase = Phase::Preread;
        let mut prefix = Vec::new();
        if self.needs_tls {
            prefix
                .try_reserve_exact(self.preread_limit)
                .map_err(|error| {
                    observation.outcome = Some(Outcome::InternalError);
                    io::Error::other(error)
                })?;
            prefix.resize(self.preread_limit, 0);
            let deadline = Instant::now()
                .checked_add(self.preread_timeout)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "L4 timeout overflow")
                })?;
            let mut length = 0;
            let mut needed = 1;
            loop {
                if needed > self.preread_limit {
                    observation.outcome = Some(Outcome::PrereadOverflow);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "L4 preread buffer exceeded",
                    ));
                }
                while length < needed {
                    let read =
                        timeout_at(deadline, stream.read(&mut prefix[length..needed])).await??;
                    if read == 0 {
                        observation.outcome = Some(Outcome::PrereadEof);
                        return Ok(());
                    }
                    length += read;
                }
                match classify(&prefix[..length]) {
                    Classification::NeedMore(size) => needed = size,
                    classified @ (Classification::NotTls | Classification::Tls(_)) => {
                        if matches!(classified, Classification::NotTls)
                            && prefix[0] == 22
                            && let Some(metrics) = observation.metrics
                        {
                            metrics.declined.inc();
                        }
                        prefix.truncate(length);
                        break;
                    }
                }
            }
        }
        let classified = classify(&prefix);
        let hello = match &classified {
            Classification::Tls(hello) => Some(hello),
            Classification::NeedMore(_) | Classification::NotTls => None,
        };
        observation.phase = Phase::Routing;
        let (index, route) = self
            .routes
            .iter()
            .enumerate()
            .find(|(_, route)| {
                route.matches.is_empty()
                    || route
                        .matches
                        .iter()
                        .any(|matcher| matcher.matches(hello, peer_ip))
            })
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no L4 route matched"))?;
        observation.route = Some(index);
        observation.phase = Phase::Connect;
        let connect_started = LOG.then(Instant::now);
        let connect_deadline = Instant::now()
            .checked_add(self.connect_timeout)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "L4 timeout overflow"))?;
        let attempts = observation.metrics.map(|metrics| metrics.attempts(index));
        let transparent_source = route.transparent.then_some(effective_peer.ip());
        let terminate_on_unhealthy = route.terminate_on_unhealthy;
        let (mut upstream, member_guard) = route
            .upstream
            .connect(peer_ip, self.connect_timeout, attempts, transparent_source)
            .await?;
        observation.upstream_addr = Some(upstream.peer_addr()?);
        upstream.set_nodelay(true)?;
        if let Some(version) = route.proxy_protocol {
            let dest = effective_local.unwrap_or_else(|| {
                self.policy
                    .listener
                    .parse::<SocketAddr>()
                    .unwrap_or_else(|_| {
                        let unspecified = match peer_ip.to_canonical() {
                            IpAddr::V4(_) => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                            IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                        };
                        SocketAddr::new(unspecified, 0)
                    })
            });
            write_proxy_protocol_header(
                &mut upstream,
                version,
                effective_peer,
                dest,
                connect_deadline,
            )
            .await?;
        }
        observation.connect_time = connect_started.map(|started| started.elapsed());
        let relay_options = self.policy.relay;
        // 🧹 Old generations and dynamic pools cannot be pinned by a long-lived relay.
        drop(self);
        observation.phase = Phase::Relay;
        let mut upstream = Counted::<_, LOG> {
            inner: upstream,
            stats: &mut observation.upstream,
            written: observation.metrics.map(|m| &m.to_upstream),
        };
        if terminate_on_unhealthy && let Some(guard) = &member_guard {
            tokio::select! {
                biased;
                () = guard.terminated() => {
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "L4 upstream became unhealthy",
                    ))
                }
                result = relay(&mut stream, &mut upstream, prefix, relay_options) => result,
            }
        } else {
            relay(&mut stream, &mut upstream, prefix, relay_options).await
        }
    }
}

/// 🪪 Encodes and writes one outbound PROXY header bounded by `deadline`.
pub(crate) async fn write_proxy_protocol_header<W: AsyncWrite + Unpin>(
    writer: &mut W,
    version: ProxyProtocolVersion,
    peer: SocketAddr,
    dest: SocketAddr,
    deadline: Instant,
) -> io::Result<()> {
    let header =
        pingclair_runtime::proxy_protocol::encode_proxy_protocol_header(version, peer, dest);
    timeout_at(deadline, writer.write_all(header.as_slice())).await??;
    Ok(())
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "session_log_tests.rs"]
mod log_tests;
