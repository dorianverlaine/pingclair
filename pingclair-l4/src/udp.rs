// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! 📨 Bounded UDP relay: one upstream socket per client, reaped when idle (#417).
//!
//! Memory is bounded by construction. A listener admits at most
//! `max_connections` live client sessions, UDP sessions share one process-wide
//! budget that is separate from TCP, and every session owns one datagram-sized buffer.
//! Datagrams are never queued: a full socket drops the datagram, as UDP does.

use crate::metrics::Metrics;
use crate::observation::{Observation, Phase};
use crate::session::Matcher;
use crate::upstream::Upstream;
use pingclair_core::config::{IpRanges, Layer4Network, Layer4Server};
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
            if route.dynamic.is_some() || route.proxy_protocol.is_some() {
                return Err(invalid("dynamic upstreams and proxy_protocol are TCP-only"));
            }
            let upstream = Upstream::prepare(&route.upstream)?;
            // 🔁 A datagram relayed to its own listener would be relayed again, creating
            // one session per hop until a cap is hit.
            if upstream.addresses().iter().any(|address| {
                address.port() == listen.port()
                    && (listen.ip().is_unspecified()
                        || address.ip().is_unspecified()
                        || address.ip().to_canonical() == listen.ip().to_canonical())
            }) {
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

/// 📤 Attempts one non-blocking send by polling the socket once.
///
/// `try_send` consults cached readiness and reports `WouldBlock` for a socket
/// the reactor has not polled yet, which would drop the first datagram of every
/// session. Polling the send attempts the system call and registers readiness.
async fn send_once(
    mut send: impl FnMut(&mut std::task::Context<'_>) -> std::task::Poll<io::Result<usize>>,
) -> Option<io::Result<usize>> {
    std::future::poll_fn(|cx| {
        std::task::Poll::Ready(match send(cx) {
            std::task::Poll::Ready(result) => Some(result),
            std::task::Poll::Pending => None,
        })
    })
    .await
}

/// 🔗 One client's upstream socket and its activity clock.
struct Session {
    upstream: UdpSocket,
    epoch: Instant,
    last_ms: AtomicU64,
    from_client: AtomicU64,
    to_upstream: AtomicU64,
}

impl Session {
    fn touch(&self) {
        let now = self.epoch.elapsed().as_millis();
        self.last_ms
            .store(u64::try_from(now).unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    fn idle_deadline(&self, idle: Duration) -> Instant {
        self.epoch + Duration::from_millis(self.last_ms.load(Ordering::Relaxed)) + idle
    }

    /// ➡️ Forwards one client datagram; a full socket drops it rather than queueing.
    ///
    /// A session's first datagram goes through [`Session::send_first`] instead:
    /// a fresh socket has no cached write readiness, so a single poll reports
    /// `Pending` even though the send would succeed.
    async fn forward(&self, datagram: &[u8], policy: &Policy) {
        match send_once(|cx| self.upstream.poll_send(cx, datagram)).await {
            Some(Ok(written)) => self.record(datagram.len(), written, policy),
            None => {}
            // 🔌 ICMP errors also surface on the session's receive side, which ends it.
            Some(Err(error)) => tracing::debug!(%error, "📨 L4 UDP forward failed"),
        }
    }

    /// 🥇 Sends the datagram that opened the session, waiting for the fresh socket's readiness.
    async fn send_first(&self, datagram: &[u8], policy: &Policy) {
        match tokio::time::timeout(DIAL_BUDGET, self.upstream.send(datagram)).await {
            Ok(Ok(written)) => self.record(datagram.len(), written, policy),
            Ok(Err(error)) => tracing::debug!(%error, "📨 L4 UDP forward failed"),
            Err(_) => {}
        }
    }

    fn record(&self, received: usize, written: usize, policy: &Policy) {
        self.touch();
        self.from_client
            .fetch_add(received as u64, Ordering::Relaxed);
        self.to_upstream
            .fetch_add(written as u64, Ordering::Relaxed);
        if pingclair_runtime::metrics::enabled() {
            policy.metrics.to_upstream.inc_by(written as u64);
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
    client: Arc<UdpSocket>,
    canonical: SocketAddr,
    route: usize,
    upstream: SocketAddr,
    policy: Arc<Policy>,
    _global: OwnedSemaphorePermit,
}

async fn run_session(task: Task) {
    let policy = Arc::clone(&task.policy);
    let session = Arc::clone(&task.registered.session);
    let mut observation = Observation::new(&policy.metrics, policy.logger.is_some());
    observation.log = policy
        .logger
        .as_ref()
        .map(|logger| (logger.as_ref(), policy.listener.as_str(), task.canonical));
    observation.route = Some(task.route);
    observation.upstream_addr = Some(task.upstream);
    observation.phase = Phase::Relay;
    let result = relay_replies(&task, &session, &policy, &mut observation).await;
    observation.downstream.read = session.from_client.load(Ordering::Relaxed);
    observation.upstream.written = session.to_upstream.load(Ordering::Relaxed);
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
                // 🌊 Never await the client socket: a full send buffer drops the datagram.
                if let Some(Ok(written)) = send_once(|cx| {
                    task.client.poll_send_to(cx, &buffer[..length], task.registered.peer)
                })
                .await
                {
                    session.touch();
                    observation.downstream.written =
                        observation.downstream.written.saturating_add(written as u64);
                    if let Some(metrics) = observation.metrics {
                        metrics.to_client.inc_by(written as u64);
                    }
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
    let socket = Arc::new(socket);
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
        // 🛡️ Size and block policy apply to every datagram, not only to a session's first.
        if length > prepared.policy.datagram || prepared.blocked.contains(canonical_ip) {
            if pingclair_runtime::metrics::enabled() {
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
            session.forward(datagram, &prepared.policy).await;
            continue;
        }
        let reject = || {
            if pingclair_runtime::metrics::enabled() {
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
        let dialed = route
            .upstream
            .connect_with(DIAL_BUDGET, |address| async move {
                let socket = UdpSocket::bind(unspecified_for(address)).await?;
                socket.connect(address).await?;
                Ok(socket)
            })
            .await;
        let upstream = match dialed {
            Ok(upstream) => upstream,
            Err(error) => {
                tracing::debug!(%error, "📨 L4 UDP upstream unavailable");
                reject();
                continue;
            }
        };
        let Ok(upstream_address) = upstream.peer_addr() else {
            continue;
        };
        let session = Arc::new(Session {
            upstream,
            epoch: Instant::now(),
            last_ms: AtomicU64::new(0),
            from_client: AtomicU64::new(0),
            to_upstream: AtomicU64::new(0),
        });
        // 🥇 The opening datagram goes out before the entry is visible, so later ones cannot overtake it.
        session.send_first(datagram, &prepared.policy).await;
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
            client: Arc::clone(&socket),
            canonical: SocketAddr::new(canonical_ip, peer.port()),
            route: index,
            upstream: upstream_address,
            policy: Arc::clone(&prepared.policy),
            _global: permit,
        }));
    }
}
