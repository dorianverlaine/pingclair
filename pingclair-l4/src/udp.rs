// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! 📨 Bounded UDP relay: one upstream socket per client, reaped when idle (#417).
//!
//! Memory is bounded by construction. A listener admits at most
//! `max_connections` live client sessions, UDP sessions share one process-wide
//! budget that is separate from TCP, and every session owns one
//! `proxy_buffer_size + 1` byte reply buffer (the extra byte detects truncated
//! replies). Datagrams are never queued: a full socket drops the datagram, as
//! UDP permits.

use crate::metrics::Metrics;
use crate::observation::{LiveCounts, Observation, Phase};
use crate::session::Matcher;
use crate::upstream::Upstream;
use pingclair_core::config::{IpRanges, Layer4Network, Layer4Server, udp_address_owns};
use pingclair_runtime::access_log::AccessLogger;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};

/// ⏱️ Dialing a UDP upstream binds and connects a local socket; nothing waits on the network.
const DIAL_BUDGET: Duration = Duration::from_millis(250);

/// 📨 Largest receivable datagram; the listener drops anything above its own limit.
const RECEIVE_BUFFER: usize = 65_536;

struct Route {
    matches: Vec<Matcher>,
    upstream: Upstream,
}

/// 📊 Policy that established sessions keep; routes are released after dial.
struct Policy {
    metrics: Metrics,
    listener: String,
    logger: Option<Arc<AccessLogger>>,
    idle: Duration,
    datagram: usize,
}

/// 🧭 One immutable UDP route generation for a listener.
pub struct PreparedUdp {
    policy: Arc<Policy>,
    log_config: Option<pingclair_core::config::LogConfig>,
    routes: Vec<Route>,
    blocked: IpRanges,
    max_sessions: usize,
}

impl PreparedUdp {
    /// 🏗️ Resolves upstreams and compiles CIDRs before the listener or reload is published.
    pub fn prepare(
        config: &Layer4Server,
        blocked: &[String],
        previous: Option<&Self>,
    ) -> io::Result<Self> {
        let invalid =
            |message: &str| io::Error::new(io::ErrorKind::InvalidInput, message.to_string());
        if config.network != Layer4Network::Udp {
            return Err(invalid("not a UDP listener"));
        }
        let defaults = Layer4Server::new(String::new());
        if let Some((name, _)) = [
            ("proxy_protocol", config.proxy_protocol.is_some()),
            (
                "preread_timeout",
                config.preread_timeout_ms != defaults.preread_timeout_ms,
            ),
            (
                "preread_buffer_size",
                config.preread_buffer_size != defaults.preread_buffer_size,
            ),
            (
                "proxy_connect_timeout",
                config.proxy_connect_timeout_ms != defaults.proxy_connect_timeout_ms,
            ),
            ("proxy_half_close", config.proxy_half_close),
            ("proxy_upload_rate", config.proxy_upload_rate.is_some()),
            ("proxy_download_rate", config.proxy_download_rate.is_some()),
            (
                "max_connections_per_ip",
                config.max_connections_per_ip.is_some(),
            ),
        ]
        .iter()
        .find(|(_, set)| *set)
        {
            return Err(invalid(&format!("{name} is TCP-only")));
        }
        if config.max_connections == 0 || config.max_connections > 4096 {
            return Err(invalid("invalid L4 session limit"));
        }
        if config.proxy_buffer_size == 0 || config.proxy_buffer_size > RECEIVE_BUFFER - 29 {
            return Err(invalid("invalid L4 UDP datagram size"));
        }
        if config.proxy_timeout_ms == 0
            || Instant::now()
                .checked_add(Duration::from_millis(config.proxy_timeout_ms))
                .is_none()
        {
            return Err(invalid("invalid L4 UDP idle timeout"));
        }
        let listen: SocketAddr = pingclair_core::config::normalize_listen_addr(&config.listen)
            .parse()
            .map_err(|_| invalid("L4 UDP listener requires an IP address and port"))?;
        let mut routes = Vec::with_capacity(config.routes.len());
        for route in &config.routes {
            if route.dynamic.is_some()
                || route.proxy_protocol.is_some()
                || route.transparent
                || !route.upstreams.is_empty()
                || !route.lb_policy.is_default()
                || route.health_check.is_some()
            {
                return Err(invalid(
                    "dynamic upstreams, upstream pools, lb_policy, health_check, transparent, and proxy_protocol are TCP-only",
                ));
            }
            let upstream = Upstream::prepare(&route.upstream)?;
            // 🔁 A datagram relayed to its own listener would be relayed again, creating
            // one session per hop until a cap is hit.
            if upstream
                .addresses()
                .iter()
                .any(|address| udp_address_owns(listen, *address))
            {
                return Err(invalid("L4 UDP upstream points at its own listener"));
            }
            let mut matches = Vec::with_capacity(route.matches.len());
            for matcher in &route.matches {
                if matcher.tls.is_some() {
                    return Err(invalid("tls matchers are TCP-only"));
                }
                matches.push(Matcher {
                    tls: None,
                    peers: IpRanges::parse(matcher.remote_ip.clone()).map_err(io::Error::other)?,
                });
            }
            routes.push(Route { matches, upstream });
        }
        let label = format!(
            "udp/{}",
            pingclair_core::config::normalize_listen_addr(&config.listen)
        );
        let logger = match previous.filter(|previous| previous.log_config == config.log) {
            Some(previous) => previous.policy.logger.clone(),
            None => AccessLogger::from_config(config.log.as_ref())?
                .filter(|logger| logger.admits_source("layer4.log.access"))
                .map(Arc::new),
        };
        Ok(Self {
            policy: Arc::new(Policy {
                metrics: Metrics::prepare(&label, routes.len()),
                listener: label,
                logger,
                idle: Duration::from_millis(config.proxy_timeout_ms),
                datagram: config.proxy_buffer_size,
            }),
            log_config: config.log.clone(),
            routes,
            blocked: IpRanges::parse(blocked.to_vec()).map_err(io::Error::other)?,
            max_sessions: config.max_connections,
        })
    }

    /// 📍 Every resolved address this listener's routes dial, for cross-listener loop checks.
    pub fn upstream_addresses(&self) -> Vec<SocketAddr> {
        self.routes
            .iter()
            .flat_map(|route| route.upstream.addresses().iter().copied())
            .collect()
    }

    /// 🚦 Live client sessions admitted by this listener.
    pub fn max_sessions(&self) -> usize {
        self.max_sessions
    }
}

/// 🔗 One client's upstream socket, policy snapshot, and activity clock.
struct Session {
    upstream: UdpSocket,
    policy: Arc<Policy>,
    metrics_enabled: bool,
    epoch: Instant,
    last_ms: AtomicU64,
    counts: Arc<LiveCounts>,
}

impl Session {
    fn touch(&self) {
        let now = self.epoch.elapsed().as_millis();
        self.last_ms
            .store(u64::try_from(now).unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    fn idle_deadline(&self, idle: Duration) -> Instant {
        let last = Duration::from_millis(self.last_ms.load(Ordering::Relaxed));
        self.epoch
            .checked_add(last)
            .and_then(|at| at.checked_add(idle))
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(86_400))
    }

    /// 📤 Performs a single nonblocking send on the connected upstream socket.
    ///
    /// Bypasses Tokio's cached write-readiness state so a fresh socket's first
    /// datagram is sent immediately without stalling the recv loop or sharing
    /// readiness state.
    #[cfg(unix)]
    fn send_upstream(&self, datagram: &[u8]) -> Option<io::Result<usize>> {
        use std::os::fd::AsRawFd;
        // 🛡️ `self.upstream` stays owned and open for the duration of `&self`,
        // and `MSG_DONTWAIT` guarantees this call never blocks.
        let rc = unsafe {
            libc::send(
                self.upstream.as_raw_fd(),
                datagram.as_ptr().cast(),
                datagram.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if rc >= 0 {
            return Some(Ok(rc as usize));
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            None
        } else {
            Some(Err(error))
        }
    }

    #[cfg(not(unix))]
    fn send_upstream(&self, datagram: &[u8]) -> Option<io::Result<usize>> {
        match self.upstream.try_send(datagram) {
            Ok(written) => Some(Ok(written)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => None,
            Err(error) => Some(Err(error)),
        }
    }

    /// ➡️ Forwards one client datagram; a full socket drops it rather than queueing.
    fn forward(&self, datagram: &[u8]) {
        match self.send_upstream(datagram) {
            Some(Ok(written)) => {
                self.touch();
                self.counts
                    .downstream_read
                    .fetch_add(datagram.len() as u64, Ordering::Relaxed);
                self.counts
                    .upstream_written
                    .fetch_add(written as u64, Ordering::Relaxed);
                if self.metrics_enabled {
                    self.policy.metrics.to_upstream.inc_by(written as u64);
                }
            }
            None => {}
            // 🔌 ICMP errors also surface on the session's receive side, which ends it.
            Some(Err(error)) => tracing::debug!(%error, "📨 L4 UDP forward failed"),
        }
    }
}

type Table = Arc<Mutex<HashMap<SocketAddr, Arc<Session>>>>;

/// 🧹 Removes a session from the table however its task ends: idle, error, abort, or panic.
struct Registered {
    table: Table,
    peer: SocketAddr,
    session: Arc<Session>,
}

impl Drop for Registered {
    fn drop(&mut self) {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        if table
            .get(&self.peer)
            .is_some_and(|current| Arc::ptr_eq(current, &self.session))
        {
            table.remove(&self.peer);
        }
    }
}

struct Task {
    registered: Registered,
    // 📤 Cloned std socket avoids Tokio's single-writer `poll_send_to` constraint across sessions.
    client_tx: Arc<std::net::UdpSocket>,
    canonical: SocketAddr,
    route: usize,
    upstream: SocketAddr,
    _global: OwnedSemaphorePermit,
}

async fn run_session(task: Task) {
    let session = Arc::clone(&task.registered.session);
    let policy = Arc::clone(&session.policy);
    let mut observation = Observation::new(&policy.metrics, policy.logger.is_some());
    observation.protocol = "UDP";
    observation.log = policy
        .logger
        .as_ref()
        .map(|logger| (logger.as_ref(), policy.listener.as_str(), task.canonical));
    observation.route = Some(task.route);
    observation.upstream_addr = Some(task.upstream);
    observation.phase = Phase::Relay;
    observation.live_counts = Some(Arc::clone(&session.counts));
    let result = relay_replies(&task, &session, &policy, &mut observation).await;
    observation.finish(&result);
}

/// ⬅️ Copies upstream datagrams to the client until the session is idle or the upstream fails.
async fn relay_replies(
    task: &Task,
    session: &Session,
    policy: &Policy,
    observation: &mut Observation<'_>,
) -> io::Result<()> {
    // 📏 One spare byte distinguishes an exact-limit datagram from a truncated one.
    let mut buffer = vec![0u8; policy.datagram + 1];
    let sleep = sleep_until(session.idle_deadline(policy.idle));
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            received = session.upstream.recv(&mut buffer) => {
                let length = received?;
                if length > policy.datagram {
                    tracing::debug!("📨 L4 UDP reply exceeds proxy_buffer_size and was dropped");
                    continue;
                }
                observation.upstream.read = observation.upstream.read.saturating_add(length as u64);
                // 🌊 Direct nonblocking send avoids Tokio's shared writer waker and never queues.
                match task.client_tx.send_to(&buffer[..length], task.registered.peer) {
                    Ok(written) => {
                        session.touch();
                        observation.downstream.written =
                            observation.downstream.written.saturating_add(written as u64);
                        if let Some(metrics) = observation.metrics {
                            metrics.to_client.inc_by(written as u64);
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => tracing::debug!(%error, "📨 L4 UDP reply send failed"),
                }
            }
            () = &mut sleep => {
                // 💤 Idle expiry is the normal end of a UDP session.
                let deadline = session.idle_deadline(policy.idle);
                if deadline <= Instant::now() {
                    return Ok(());
                }
                sleep.as_mut().reset(deadline);
            }
        }
    }
}

fn unspecified_for(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
        SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
    }
}

/// 📨 Relays datagrams for one bound socket until `stop` resolves.
///
/// `current` returns the listener's latest route generation; it is consulted
/// only when a new client session is admitted, so reloads apply to new
/// sessions while established ones keep running. `global` is the process-wide
/// UDP session budget, kept separate from TCP so spoofed sources cannot starve it.
pub async fn serve_udp(
    socket: UdpSocket,
    current: impl Fn() -> Option<Arc<PreparedUdp>>,
    global: Arc<Semaphore>,
    stop: impl Future<Output = ()>,
) {
    let std_rx = match socket.into_std() {
        Ok(socket) => socket,
        Err(error) => {
            tracing::error!(%error, "📨 Cannot detach L4 UDP listener socket");
            return;
        }
    };
    let client_tx = match std_rx.try_clone().and_then(|tx| {
        tx.set_nonblocking(true)?;
        Ok(tx)
    }) {
        Ok(tx) => Arc::new(tx),
        Err(error) => {
            tracing::error!(%error, "📨 Cannot clone L4 UDP listener socket for replies");
            return;
        }
    };
    let socket = match UdpSocket::from_std(std_rx) {
        Ok(socket) => socket,
        Err(error) => {
            tracing::error!(%error, "📨 Cannot reattach L4 UDP listener socket");
            return;
        }
    };
    let table: Table = Arc::default();
    let mut sessions = JoinSet::new();
    let mut buffer = vec![0u8; RECEIVE_BUFFER];
    tokio::pin!(stop);
    loop {
        let (length, peer) = tokio::select! {
            biased;
            () = &mut stop => break,
            Some(_) = sessions.join_next(), if !sessions.is_empty() => continue,
            received = socket.recv_from(&mut buffer) => match received {
                Ok(pair) => pair,
                Err(error) => {
                    tracing::warn!(%error, "📨 L4 UDP receive failed");
                    // 🛡️ Avoid spinning on a persistent error; shutdown interrupts the pause.
                    tokio::select! {
                        () = &mut stop => break,
                        () = tokio::time::sleep(Duration::from_millis(100)) => {}
                    }
                    continue;
                }
            },
        };
        let Some(prepared) = current() else { continue };
        let datagram = &buffer[..length];
        let canonical_ip: IpAddr = peer.ip().to_canonical();
        let metrics_enabled = pingclair_runtime::metrics::enabled();
        // 🛡️ Size and block policy apply to every datagram, not only to a session's first.
        if length > prepared.policy.datagram || prepared.blocked.contains(canonical_ip) {
            if metrics_enabled {
                prepared.policy.metrics.rejected.inc();
            }
            continue;
        }
        let existing = table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&peer)
            .cloned();
        if let Some(session) = existing {
            session.forward(datagram);
            continue;
        }
        let reject = || {
            if metrics_enabled {
                prepared.policy.metrics.rejected.inc();
            }
        };
        let Some((index, route)) = prepared.routes.iter().enumerate().find(|(_, route)| {
            route.matches.is_empty()
                || route
                    .matches
                    .iter()
                    .any(|matcher| matcher.matches(None, canonical_ip))
        }) else {
            reject();
            continue;
        };
        if table.lock().unwrap_or_else(PoisonError::into_inner).len() >= prepared.max_sessions {
            reject();
            continue;
        }
        let Ok(permit) = Arc::clone(&global).try_acquire_owned() else {
            reject();
            continue;
        };
        let attempts = metrics_enabled.then(|| prepared.policy.metrics.attempts(index));
        let dialed = route
            .upstream
            .connect_with(DIAL_BUDGET, |address| {
                if let Some(counter) = attempts {
                    counter.inc();
                }
                async move {
                    let socket = UdpSocket::bind(unspecified_for(address)).await?;
                    socket.connect(address).await?;
                    Ok(socket)
                }
            })
            .await;
        let upstream = match dialed {
            Ok(upstream) => upstream,
            Err(error) => {
                tracing::debug!(%error, "📨 L4 UDP upstream unavailable");
                if metrics_enabled {
                    prepared
                        .policy
                        .metrics
                        .record_connect_failure(error.kind() == io::ErrorKind::TimedOut);
                }
                continue;
            }
        };
        let upstream_address = match upstream.peer_addr() {
            Ok(address) => address,
            Err(error) => {
                tracing::debug!(%error, "📨 L4 UDP upstream peer address unavailable");
                if metrics_enabled {
                    prepared.policy.metrics.record_connect_failure(false);
                }
                continue;
            }
        };
        let session = Arc::new(Session {
            upstream,
            policy: Arc::clone(&prepared.policy),
            metrics_enabled,
            epoch: Instant::now(),
            last_ms: AtomicU64::new(0),
            counts: Arc::default(),
        });
        // 🥇 The opening datagram goes out synchronously before the entry is visible, so later ones cannot overtake it.
        session.forward(datagram);
        table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(peer, Arc::clone(&session));
        sessions.spawn(run_session(Task {
            registered: Registered {
                table: Arc::clone(&table),
                peer,
                session,
            },
            client_tx: Arc::clone(&client_tx),
            canonical: SocketAddr::new(canonical_ip, peer.port()),
            route: index,
            upstream: upstream_address,
            _global: permit,
        }));
    }
    // 🧹 Abort and join so every `Observation::drop` logs `cancelled` with final byte counts before exit.
    sessions.abort_all();
    while sessions.join_next().await.is_some() {}
}

#[cfg(test)]
#[path = "udp_tests.rs"]
mod tests;
