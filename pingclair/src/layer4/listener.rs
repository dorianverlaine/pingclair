// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🚦 TCP acceptance with admission before session task allocation.

use super::Runtime;
use pingora_core::server::{ListenFds, ShutdownWatch};
use pingora_core::services::Service;
use std::{net::TcpListener, sync::Arc, time::Duration};
use tokio::sync::Semaphore;

/// 🔌 Reserves sockets before readiness and keeps quotas across route generations.
pub(crate) fn register(
    server: &mut pingora_core::server::Server,
    runtime: &Arc<Runtime>,
    inherited: &mut crate::systemd::InheritedSockets,
) -> anyhow::Result<()> {
    for (address, prepared) in runtime.0.load().iter() {
        let socket = match inherited.take_tcp(address)? {
            Some(socket) => socket,
            None => {
                let socket = TcpListener::bind(address).map_err(|error| {
                    let hint = inherited
                        .eaddrinuse_hint_tcp(address, &error)
                        .unwrap_or_default();
                    anyhow::anyhow!("failed to bind {address}: {error}{hint}")
                })?;
                socket.set_nonblocking(true)?;
                socket
            }
        };
        server.add_service(Listener {
            name: format!("L4 {address}"),
            address: address.clone(),
            runtime: Arc::clone(runtime),
            quota: Arc::new(Semaphore::new(prepared.max_connections())),
            socket: Some(socket),
        });
        tracing::info!(listener = %address, "🔌 Reserved L4 TCP listener");
    }
    // 🛡️ UDP sources are unauthenticated, so UDP sessions draw on their own process-wide
    // budget; a flood of spoofed sources cannot exhaust TCP admission.
    let udp_budget = Arc::new(Semaphore::new(super::MAX_UDP_SESSIONS));
    for (address, prepared) in runtime.3.load().iter() {
        let socket_addr: std::net::SocketAddr = address.parse()?;
        let socket = match inherited.take_udp(socket_addr)? {
            Some(socket) => socket,
            None => {
                let socket = std::net::UdpSocket::bind(socket_addr).map_err(|error| {
                    let hint = inherited
                        .eaddrinuse_hint_udp(socket_addr, &error)
                        .unwrap_or_default();
                    anyhow::anyhow!("failed to bind udp/{address}: {error}{hint}")
                })?;
                socket.set_nonblocking(true)?;
                socket
            }
        };
        server.add_service(UdpListener {
            name: format!("L4 udp/{address}"),
            address: address.clone(),
            runtime: Arc::clone(runtime),
            budget: Arc::clone(&udp_budget),
            socket: Some(socket),
        });
        tracing::info!(
            listener = %address,
            max_sessions = prepared.max_sessions(),
            "📨 Reserved L4 UDP listener"
        );
    }
    Ok(())
}

struct Listener {
    name: String,
    address: String,
    runtime: Arc<Runtime>,
    quota: Arc<Semaphore>,
    socket: Option<TcpListener>,
}

// 🔌 Pingora 0.9.0 requires async-trait for its external Service interface.
#[async_trait::async_trait]
impl Service for Listener {
    async fn start_service(
        &mut self,
        _fds: Option<ListenFds>,
        mut shutdown: ShutdownWatch,
        _listeners_per_fd: usize,
    ) {
        let Some(socket) = self.socket.take() else {
            return;
        };
        let socket = tokio::net::TcpListener::from_std(socket)
            .expect("reserved L4 socket must attach to the service runtime");
        loop {
            if *shutdown.borrow() || pingclair_proxy::drain::is_stopping() {
                break;
            }
            let accepted = tokio::select! {
                biased;
                _ = pingclair_proxy::drain::stopping() => break,
                changed = shutdown.changed() => {
                    if changed.is_err() { break; }
                    continue;
                }
                accepted = socket.accept() => accepted,
            };
            let (stream, peer) = match accepted {
                Ok(pair) => pair,
                Err(error) => {
                    tracing::warn!(listener = %self.address, %error, "🔌 L4 accept failed");
                    // 🛡️ Resource exhaustion must not spin or flood logs; shutdown interrupts backoff.
                    tokio::select! {
                        _ = pingclair_proxy::drain::stopping() => break,
                        _ = shutdown.changed() => {}
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                    continue;
                }
            };
            let in_flight = pingclair_proxy::drain::InFlight::enter();
            if *shutdown.borrow() || pingclair_proxy::drain::is_stopping() {
                break;
            }
            let Some(prepared) = self.runtime.0.load().get(&self.address).cloned() else {
                continue;
            };
            // 🛡️ Drop untrusted transport peers before acquiring session permits
            // so scanner traffic cannot exhaust `max_connections` or spawn tasks.
            if !prepared.trusts_transport_peer(peer.ip()) {
                prepared.record_admission_rejection();
                tracing::debug!(
                    listener = %self.address,
                    %peer,
                    "🚫 Refused untrusted transport peer on L4 PROXY protocol listener"
                );
                continue;
            }
            let Ok(local) = Arc::clone(&self.quota).try_acquire_owned() else {
                prepared.record_admission_rejection();
                continue;
            };
            let Ok(global) = Arc::clone(&self.runtime.1).try_acquire_owned() else {
                prepared.record_admission_rejection();
                continue;
            };
            // 🚦 Enforce per-source-IP cap before spawning when the client IP is already known.
            // Listeners with inbound `proxy_protocol` acquire on the trusted PROXY-asserted IP
            // inside `serve_admitted` after header parsing.
            let source_guard = if prepared.has_inbound_proxy_protocol() {
                None
            } else {
                match prepared.try_acquire_source_cap(peer.ip()) {
                    pingclair_l4::SourceCapResult::Disabled => None,
                    pingclair_l4::SourceCapResult::Acquired(guard) => Some(guard),
                    pingclair_l4::SourceCapResult::Exceeded => {
                        prepared.record_admission_rejection();
                        continue;
                    }
                }
            };
            if let Err(error) = stream.set_nodelay(true) {
                tracing::debug!(%error, "🔌 Cannot configure L4 socket");
                continue;
            }
            // 🛑 Count accepted work before spawning so shutdown cannot miss a queued task.
            // ⚡ Preserve distribution across Pingora workers without work stealing.
            let local_addr = stream.local_addr().ok();
            pingora_runtime::current_handle().spawn(async move {
                let _guards = (local, global, in_flight);
                if let Err(error) = prepared
                    .serve_admitted(stream, peer, local_addr, source_guard)
                    .await
                {
                    tracing::debug!(%error, "🔌 L4 connection ended");
                }
            });
        }
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn listen_addresses(&self) -> Option<Vec<String>> {
        Some(vec![self.address.clone()])
    }
}

#[cfg(test)]
#[path = "listener_tests.rs"]
mod tests;

/// 📨 One bound UDP socket relayed by `pingclair_l4::serve_udp`.
struct UdpListener {
    name: String,
    address: String,
    runtime: Arc<Runtime>,
    budget: Arc<Semaphore>,
    socket: Option<std::net::UdpSocket>,
}

#[async_trait::async_trait]
impl Service for UdpListener {
    async fn start_service(
        &mut self,
        _fds: Option<ListenFds>,
        mut shutdown: ShutdownWatch,
        _listeners_per_fd: usize,
    ) {
        let Some(socket) = self.socket.take() else {
            return;
        };
        let socket = tokio::net::UdpSocket::from_std(socket)
            .expect("reserved L4 UDP socket must attach to the service runtime");
        let runtime = Arc::clone(&self.runtime);
        let address = self.address.clone();
        // 🛑 Sessions are aborted and joined on shutdown so `Observation::drop`
        // runs with final byte counts before the exit budget expires.
        let _open = pingclair_proxy::drain::OpenConnection::enter();
        let stop = async move {
            loop {
                if *shutdown.borrow() {
                    return;
                }
                tokio::select! {
                    () = pingclair_proxy::drain::stopping() => return,
                    changed = shutdown.changed() => if changed.is_err() { return },
                }
            }
        };
        pingclair_l4::serve_udp(
            socket,
            move || runtime.3.load().get(&address).cloned(),
            Arc::clone(&self.budget),
            stop,
        )
        .await;
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn listen_addresses(&self) -> Option<Vec<String>> {
        Some(vec![self.address.clone()])
    }
}
