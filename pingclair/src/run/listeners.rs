// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🛡️ Turning each address's proxy into a bound, registered Pingora service.
//!
//! Every address is bound here once, synchronously, before Pingora binds it
//! for real, so a port another process holds stops startup with the address
//! in the message instead of leaving a process that listens on nothing. The
//! same pass attaches TLS (with mutual TLS when a site demands it), binds the
//! HTTP/3 UDP socket next to its TCP twin, and starts the PROXY-protocol
//! ingress for addresses that require the header.

use super::http3::BoundH3Port;
use crate::certs::DynamicCertResolver;
use crate::listen::reserve_private_listener_address;
use crate::runtime_listeners::PreparedListenerPolicy;
use parking_lot::RwLock;
use pingclair_proxy::server::PingclairProxy;
use pingora_core::listeners::tls::TlsSettings;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

/// 🛡️ What the listener phase reads, all of it decided by earlier phases.
pub(super) struct ListenerInputs<'a> {
    pub(super) port_proxies: &'a RwLock<HashMap<String, PingclairProxy>>,
    pub(super) tls_listeners: &'a HashSet<String>,
    pub(super) proxy_protocol_addresses: &'a HashSet<String>,
    pub(super) prepared_listener_policies: &'a HashMap<String, PreparedListenerPolicy>,
    pub(super) tls_manager: &'a Arc<pingclair_tls::manager::TlsManager>,
    pub(super) blocked_client_networks: &'a [ipnet::IpNet],
    pub(super) http3_globally_enabled: bool,
    /// 🧭 Options an addressed `servers <address> { … }` block set, so a
    /// listener can be opted out of HTTP/3 (or into it) on its own.
    pub(super) listener_options: &'a BTreeMap<String, pingclair_core::config::ListenerOptions>,
    pub(super) h3_excluded_domains: &'a [String],
    /// 🔌 Alternate TCP ports configured via `alt_tlsalpn_port` for RFC 8737
    /// TLS-ALPN-01 validation, paired with an optional explicit bind address.
    pub(super) alt_tlsalpn_ports: &'a [(u16, Option<String>)],
    pub(super) bg_handle: &'a tokio::runtime::Handle,
}

/// 🛡️ What the listener phase leaves for the rest of startup.
pub(super) struct BoundListeners {
    /// 🌐 The UDP sockets bound for HTTP/3, one per HTTPS address.
    pub(super) https_ports: Vec<BoundH3Port>,
    /// 🔓 Bound probe sockets for non-PROXY site listeners and private loopback
    /// sockets for PROXY-protocol services, held until immediately before
    /// `server.run(...)` so nothing steals a port during remaining startup.
    pub(super) listener_reservations: Vec<std::net::TcpListener>,
}

/// 🧭 Resolves whether an HTTPS listener binds HTTP/3 and advertises `Alt-Svc`.
///
/// PROXY protocol wraps TCP streams only, so enabling UDP/H3 on the same port
/// would bypass the ingress filter and expose the listener directly over QUIC.
fn should_enable_http3(
    requires_proxy_protocol: bool,
    explicit_h3: Option<bool>,
    http3_globally_enabled: bool,
) -> bool {
    !requires_proxy_protocol && explicit_h3.unwrap_or(http3_globally_enabled)
}

/// 🔌 Wraps a Pingora listening service with one pre-bound systemd descriptor
/// so `Service::start_service` adopts it directly without re-binding.
#[cfg(unix)]
struct PreboundListeningService<A> {
    inner: pingora_core::services::listening::Service<A>,
    address: String,
    listener: Option<std::net::TcpListener>,
}

#[cfg(unix)]
#[async_trait::async_trait]
impl<A: pingora_core::apps::ServerApp + Send + Sync + 'static> pingora_core::services::Service
    for PreboundListeningService<A>
{
    async fn start_service(
        &mut self,
        _fds: Option<pingora_core::server::ListenFds>,
        shutdown: pingora_core::server::ShutdownWatch,
        listeners_per_fd: usize,
    ) {
        use std::os::fd::IntoRawFd;

        let mut fds = pingora_core::server::Fds::new();
        if self
            .inner
            .listen_addresses()
            .is_some_and(|addrs| addrs.contains(&self.address))
            && let Some(listener) = self.listener.take()
        {
            // 🔌 Pingora 0.9.1 takes ownership of this fd inside `listeners::l4::from_raw_fd`.
            fds.add(self.address.clone(), listener.into_raw_fd());
        }
        self.inner
            .start_service(
                Some(Arc::new(parking_lot::Mutex::new(fds))),
                shutdown,
                listeners_per_fd,
            )
            .await;
    }

    fn name(&self) -> &str {
        self.inner.name()
    }

    fn threads(&self) -> Option<usize> {
        self.inner.threads()
    }

    fn runtime_opts_override(
        &self,
        global: &pingora_core::server::RuntimeOpts,
    ) -> Option<pingora_core::server::RuntimeOpts> {
        self.inner.runtime_opts_override(global)
    }

    fn listen_addresses(&self) -> Option<Vec<String>> {
        self.inner.listen_addresses()
    }
}

/// 🛡️ Probes, configures and registers one Pingora service per address.
pub(super) fn register(
    server: &mut pingora::server::Server,
    inputs: ListenerInputs<'_>,
    inherited: &mut crate::systemd::InheritedSockets,
) -> anyhow::Result<BoundListeners> {
    let ListenerInputs {
        port_proxies,
        tls_listeners,
        proxy_protocol_addresses,
        prepared_listener_policies,
        tls_manager,
        blocked_client_networks,
        http3_globally_enabled,
        listener_options,
        h3_excluded_domains,
        alt_tlsalpn_ports,
        bg_handle,
    } = inputs;
    // 🛡️ One filter for every listener, built from networks parsed once.
    let connection_filter = (!blocked_client_networks.is_empty()).then(|| {
        std::sync::Arc::new(pingclair_proxy::PingclairConnectionFilter::new(
            blocked_client_networks.to_vec(),
        ))
    });
    let mut https_ports: Vec<BoundH3Port> = Vec::new();
    let mut listener_reservations = Vec::new();
    {
        let proxies_guard = port_proxies.read();
        for (addr, proxy_logic) in proxies_guard.iter() {
            let is_https = tls_listeners.contains(addr);
            let requires_proxy_protocol = proxy_protocol_addresses.contains(addr);
            let internal_reservation = requires_proxy_protocol
                .then(reserve_private_listener_address)
                .transpose()?;
            let internal_address = internal_reservation.as_ref().map(|(_, address)| *address);
            let service_address = internal_address
                .map(|address| address.to_string())
                .unwrap_or_else(|| addr.clone());
            // 🌐 Enables prior-knowledge h2c only on plaintext listeners while TLS uses ALPN.
            let mut server_options = pingora_core::apps::HttpServerOptions::default();
            server_options.h2c = !is_https;
            // 🔌 Pingora refuses `CONNECT` itself unless this is set, with a
            // bare 405: no `Allow`, no access-log line, and no hook ever runs.
            // Letting it through does not open a tunnel — `request_filter`
            // refuses every `CONNECT` through the same local-hop answer as
            // HTTP/3 — it only moves the refusal to where it is logged.
            server_options.allow_connect_method_proxying = true;
            let mut listener_limits = proxy_logic.listener_limits();
            // 🔌 The reference's connection ceiling applies whether or not the
            // configuration wrote one down. Resolving it here, where the
            // service's thread count is known, keeps the H1/H2 semaphore, the
            // PROXY ingress and the H3 accept loop admitting the same number.
            let ceiling = pingclair_proxy::connection_limit::resolve(
                &listener_limits,
                server.configuration.threads,
            );
            listener_limits.max_connections = Some(ceiling);
            // 🔁 How many requests one keepalive connection serves before it
            // is retired; see `keepalive_requests` for the reference's number.
            server_options.keepalive_request_limit =
                pingclair_proxy::keepalive_requests::resolve(&listener_limits);
            // 🧱 Captured before the guard consumes the limits, so the public
            // PROXY ingress can carry the same ceiling as the private hop.
            let ingress_max_connections = listener_limits.max_connections;
            let proxy = pingora_proxy::HttpProxy::new(
                proxy_logic.clone(),
                Arc::clone(&server.configuration),
            );
            let app = crate::resource_guard::ResourceGuardedProxy::new(
                proxy,
                listener_limits,
                server_options,
            );
            let mut service = pingora_core::services::listening::Service::new(
                "Pingclair HTTP Proxy Service".to_string(),
                app,
            );

            // 🛡️ The global block list, shared by every listener. A PROXY
            // listener filters at its public ingress instead, where the real
            // client address is known.
            if let Some(filter) = connection_filter.as_ref()
                && !requires_proxy_protocol
            {
                service.set_connection_filter(
                    Arc::clone(filter) as Arc<dyn pingora_core::listeners::ConnectionFilter>
                );
            }

            // 🛡️ Claim an inherited systemd socket when present; otherwise bind
            // a probe socket before remaining startup steps run.
            //
            // 🤡 Without this probe, a taken port panics inside Pingora's
            // service runtime (`Failed to build listeners: … Address already in
            // use`). For non-PROXY listeners the probe stays open in
            // `listener_reservations` until immediately before `server.run(...)`
            // so another process cannot steal the port during Layer 4, HTTP/3,
            // admin, or control-socket initialization. PROXY-protocol listeners
            // hand their inherited or newly bound socket directly to `run_ingress`.
            let inherited_public = inherited.take_tcp(addr)?;
            if inherited_public.is_none() {
                let probe = std::net::TcpListener::bind(addr).map_err(|error| {
                    let hint = inherited
                        .eaddrinuse_hint_tcp(addr, &error)
                        .unwrap_or_default();
                    anyhow::anyhow!("failed to bind {addr}: {error}{hint}")
                })?;
                if internal_address.is_some() {
                    drop(probe);
                } else {
                    listener_reservations.push(probe);
                }
            }

            // 🔐 Explicit TLS configuration supports HTTPS and H3 on non-standard ports.
            let mut tls_enabled = false;
            let mut http3_enabled = false;

            if is_https {
                // 🔐 Enable dynamic certificates and advertise HTTP/2 plus HTTP/1.1 over ALPN.
                // 🪪 Derived from the table having something in it, not merely
                // existing, so this flag can never disagree with what the
                // acceptor installs. They gate different things — one turns on
                // the SNI-against-Host check, the other records the name that
                // check reads — and a listener where only the first fires would
                // answer 421 to every request.
                let listener_policy = proxy_logic.listener_policy();
                let requires_client_auth = listener_policy.client_auth_reload_capable();
                let prepared_policy = prepared_listener_policies.get(addr);
                let acceptor = DynamicCertResolver::new(Arc::clone(tls_manager))
                    .with_default_sni(
                        prepared_policy.and_then(|policy| policy.default_sni.as_deref()),
                    )
                    .with_listener_ip_cert(
                        prepared_policy.and_then(|policy| policy.listener_ip_cert.as_deref()),
                    )
                    .with_listener_policy(listener_policy);
                let install_name_alert = acceptor.name_alert_installer();
                match TlsSettings::with_callbacks(Box::new(acceptor)) {
                    Ok(mut tls_settings) => {
                        // 🔒 Detect `acme-tls/1` in `select_certificate_cb` before
                        // `servername_cb` and `cert_cb` run, and disable session
                        // tickets on those handshakes.
                        crate::acme_tls_alpn::install_select_cert_callback(
                            &mut tls_settings,
                            false,
                        );
                        install_name_alert(&mut tls_settings);
                        tls_settings.enable_h2();
                        // 🔒 Installed AFTER `enable_h2()` so Pingora's
                        // `prefer_h2` callback does not reject `acme-tls/1`.
                        crate::acme_tls_alpn::install_alpn_select_callback(
                            &mut tls_settings,
                            crate::acme_tls_alpn::TcpAlpnMode::H2H1,
                        );
                        if requires_client_auth {
                            // 🚫 Session resumption is turned off for the whole
                            // listener, and this is a deliberate trade rather
                            // than caution. A resumed handshake carries no
                            // `CertificateRequest` — BoringSSL restores the
                            // peer's chain from the ticket and never asks
                            // again — so a ticket issued before a certificate
                            // expired, was revoked, or before the trust pool
                            // changed would keep letting its holder in. The
                            // cost is a full handshake per connection on this
                            // listener; the alternative is a site that reports
                            // mutual TLS and, for the lifetime of a ticket,
                            // does not enforce it.
                            tls_settings.set_options(boring::ssl::SslOptions::NO_TICKET);
                            tls_settings
                                .set_session_cache_mode(boring::ssl::SslSessionCacheMode::OFF);
                            tracing::info!(
                                "🪪 Mutual TLS is enforced on {} (session resumption off, \
                                 SNI must match Host)",
                                addr
                            );
                        }
                        service.add_tls_with_settings(&service_address, None, tls_settings);
                        tls_enabled = true;
                    }
                    Err(e) => {
                        anyhow::bail!("failed to create TlsSettings for {addr}: {e}");
                    }
                }

                // Enable HTTP/3 for HTTPS ports when the global switch is on:
                // advertise Alt-Svc on this listener and queue the port for
                // a QUIC socket.
                //
                // 🪪 A listener demanding a client certificate starts HTTP/3
                // like any other: `quic.rs` installs the same compiled policy
                // through its own BoringSSL context, and enforces the same
                // SNI-against-`:authority` rule. Suppressing HTTP/3 here was
                // the fail-closed answer while that was not true.
                //
                // 🚫 The UDP socket is bound here, synchronously and next to
                // the TCP listener, and a failed bind stops startup. `Alt-Svc`
                // is set only once the socket exists: it tells clients to
                // come back over QUIC for a day, so publishing it for a port
                // this process does not hold would send them to nothing.
                //
                // 📌 An address that is not a literal socket address never
                // had HTTP/3 (the QUIC task refused it before, too); it stays
                // a log line rather than a new reason to refuse startup.
                // 🧭 `servers <address> { protocols h1 h2 }` takes HTTP/3 off
                // that one listener, and `protocols … h3` puts it back on a
                // listener the global list left off. Bound here rather than
                // afterwards because the UDP socket — and the `Alt-Svc`
                // advertisement that sends clients to it for a day — belong to
                // the listener, not to the process.
                let explicit_h3 =
                    pingclair_core::config::listener_options_for(listener_options, addr)
                        .and_then(|options| options.http3);
                let h3_requested = explicit_h3.unwrap_or(http3_globally_enabled);
                let h3_here = should_enable_http3(
                    requires_proxy_protocol,
                    explicit_h3,
                    http3_globally_enabled,
                );
                if requires_proxy_protocol && h3_requested {
                    if explicit_h3 == Some(true) {
                        tracing::warn!(
                            addr = %addr,
                            "⚠️ HTTP/3 is disabled on this listener because PROXY protocol is required"
                        );
                    } else {
                        tracing::info!(
                            addr = %addr,
                            "ℹ️ HTTP/3 is disabled on this listener because PROXY protocol is required"
                        );
                    }
                }
                let h3_address = h3_here
                    .then(|| addr.parse::<std::net::SocketAddr>())
                    .and_then(|parsed| {
                        parsed
                            .inspect_err(|error| {
                                tracing::error!(
                                    "❌ Invalid HTTP/3 listen address {}: {}",
                                    addr,
                                    error
                                );
                            })
                            .ok()
                    });
                if let Some(socket_addr) = h3_address {
                    let socket = match inherited.take_udp(socket_addr)? {
                        Some(socket) => socket,
                        None => pingclair_proxy::quic::bind_udp(socket_addr).map_err(|error| {
                            let hint = match &error {
                                pingclair_proxy::quic::QuicError::Io(io_error) => inherited
                                    .eaddrinuse_hint_udp(socket_addr, io_error)
                                    .unwrap_or_default(),
                                pingclair_proxy::quic::QuicError::Tls(_)
                                | pingclair_proxy::quic::QuicError::Quic(_)
                                | pingclair_proxy::quic::QuicError::H3(_) => String::new(),
                            };
                            anyhow::anyhow!("failed to bind HTTP/3 (UDP) on {addr}: {error}{hint}")
                        })?,
                    };
                    https_ports.push((addr.clone(), socket_addr, socket));
                    http3_enabled = true;
                    proxy_logic.set_alt_svc(socket_addr.port(), h3_excluded_domains);
                }
            } else {
                service.add_tcp(&service_address);
            }

            if let Some(internal_address) = internal_address {
                let public_listener = match inherited_public {
                    Some(listener) => listener,
                    None => std::net::TcpListener::bind(addr).map_err(|error| {
                        let hint = inherited
                            .eaddrinuse_hint_tcp(addr, &error)
                            .unwrap_or_default();
                        anyhow::anyhow!(
                            "failed to bind PROXY protocol ingress on {addr}: {error}{hint}"
                        )
                    })?,
                };
                let registry = proxy_logic.proxy_protocol_registry();
                let trusted = proxy_logic.trusted_proxy_networks();
                let blocked = blocked_client_networks.to_vec();
                bg_handle.spawn(async move {
                    if let Err(error) = pingclair_proxy::proxy_protocol::run_ingress(
                        public_listener,
                        internal_address,
                        registry,
                        trusted,
                        blocked,
                        ingress_max_connections,
                    )
                    .await
                    {
                        tracing::error!(
                            %error,
                            "❌ PROXY protocol ingress stopped unexpectedly"
                        );
                    }
                });
                if let Some((reservation, _)) = internal_reservation {
                    listener_reservations.push(reservation);
                }
                tracing::info!(
                    "   🌐 Server listening on {} (TLS: {}, HTTP/3: {})",
                    addr,
                    if tls_enabled { "enabled" } else { "disabled" },
                    if http3_enabled { "enabled" } else { "disabled" }
                );
                server.add_service(service);
            } else {
                if let Some((reservation, _)) = internal_reservation {
                    listener_reservations.push(reservation);
                }

                // Enhanced diagnostic logging for each binding
                tracing::info!(
                    "   🌐 Server listening on {} (TLS: {}, HTTP/3: {})",
                    addr,
                    if tls_enabled { "enabled" } else { "disabled" },
                    if http3_enabled { "enabled" } else { "disabled" }
                );

                #[cfg(unix)]
                if let Some(listener) = inherited_public {
                    server.add_service(PreboundListeningService {
                        inner: service,
                        address: service_address,
                        listener: Some(listener),
                    });
                    continue;
                }
                server.add_service(service);
            }
        }

        // 🔒 Register dedicated TLS-ALPN-01 responder listeners for any
        // `alt_tlsalpn_port` not already served by an HTTPS listener on the
        // same bind scope (matching IP or wildcard).
        let tls_bindings: Vec<(Option<std::net::IpAddr>, u16)> = tls_listeners
            .iter()
            .filter_map(|addr| parse_listener_binding(addr))
            .collect();
        let plaintext_bindings: Vec<(Option<std::net::IpAddr>, u16, &str)> = proxies_guard
            .keys()
            .filter(|addr| !tls_listeners.contains(*addr))
            .filter_map(|addr| {
                parse_listener_binding(addr).map(|(ip, port)| (ip, port, addr.as_str()))
            })
            .collect();
        let mut bound_alt_listeners: HashSet<(u16, Option<String>)> = HashSet::new();
        for (port, bind_ip) in alt_tlsalpn_ports {
            let normalized_ip = bind_ip.as_deref().and_then(normalize_bind_ip);
            let dedup_key = (*port, normalized_ip.map(|ip| ip.to_string()));
            if !bound_alt_listeners.insert(dedup_key) {
                continue;
            }
            if tls_bindings.iter().any(|(existing_ip, existing_port)| {
                *existing_port == *port && bind_scopes_overlap(*existing_ip, normalized_ip)
            }) {
                tracing::debug!(
                    port = *port,
                    bind_ip = ?bind_ip,
                    "🔒 `alt_tlsalpn_port` is already served by an existing TLS listener"
                );
                continue;
            }
            if let Some((_, _, conflict)) =
                plaintext_bindings
                    .iter()
                    .find(|(existing_ip, existing_port, _)| {
                        *existing_port == *port && bind_scopes_overlap(*existing_ip, normalized_ip)
                    })
            {
                anyhow::bail!(
                    "alt_tlsalpn_port {port} conflicts with plaintext HTTP listener {conflict}"
                );
            }
            let (alt_addr, probe) = bind_alt_tlsalpn_probe(*port, bind_ip.as_deref())?;
            listener_reservations.push(probe);

            let acceptor = DynamicCertResolver::new_acme_tls_alpn_only(Arc::clone(tls_manager));
            let install_name_alert = acceptor.name_alert_installer();
            let mut tls_settings =
                TlsSettings::with_callbacks(Box::new(acceptor)).map_err(|e| {
                    anyhow::anyhow!("failed to create TLS-ALPN-01 TlsSettings for {alt_addr}: {e}")
                })?;
            crate::acme_tls_alpn::install_select_cert_callback(&mut tls_settings, true);
            install_name_alert(&mut tls_settings);
            crate::acme_tls_alpn::install_alpn_select_callback(
                &mut tls_settings,
                crate::acme_tls_alpn::TcpAlpnMode::AcmeTlsOnly,
            );
            tls_settings.set_options(boring::ssl::SslOptions::NO_TICKET);
            tls_settings.set_session_cache_mode(boring::ssl::SslSessionCacheMode::OFF);

            let app = crate::acme_tls_alpn::AcmeTlsAlpnApp::new(
                crate::acme_tls_alpn::ALT_TLSALPN_MAX_CONNECTIONS,
            );
            let mut service = pingora_core::services::listening::Service::new(
                "Pingclair ACME TLS-ALPN-01 Responder".to_string(),
                app,
            );
            if let Some(filter) = connection_filter.as_ref() {
                service.set_connection_filter(
                    Arc::clone(filter) as Arc<dyn pingora_core::listeners::ConnectionFilter>
                );
            }
            service.add_tls_with_settings(&alt_addr, None, tls_settings);
            tracing::info!("   🔒 ACME TLS-ALPN-01 responder listening on {alt_addr}");
            server.add_service(service);
        }
    }

    Ok(BoundListeners {
        https_ports,
        listener_reservations,
    })
}

/// 🔌 Parses an optional bind IP and port from a formatted listen address.
fn parse_listener_binding(addr: &str) -> Option<(Option<std::net::IpAddr>, u16)> {
    if let Ok(sock) = addr.parse::<std::net::SocketAddr>() {
        let ip = sock.ip();
        return Some(((!ip.is_unspecified()).then_some(ip), sock.port()));
    }
    let (host, port_str) = addr.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    let ip = if host.is_empty() {
        None
    } else {
        normalize_bind_ip(host)
    };
    Some((ip, port))
}

/// 🔌 Normalizes an explicit bind IP string, treating unspecified addresses as wildcard (`None`).
fn normalize_bind_ip(raw: &str) -> Option<std::net::IpAddr> {
    let trimmed = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    let ip = trimmed.parse::<std::net::IpAddr>().ok()?;
    (!ip.is_unspecified()).then_some(ip)
}

/// 🔌 Returns whether two bind scopes on the same port overlap (either wildcard or identical IP).
fn bind_scopes_overlap(a: Option<std::net::IpAddr>, b: Option<std::net::IpAddr>) -> bool {
    match (a, b) {
        (None, _) | (_, None) => true,
        (Some(a), Some(b)) => a == b,
    }
}

/// 🔌 Binds a probe socket for a dedicated `alt_tlsalpn_port` listener.
fn bind_alt_tlsalpn_probe(
    port: u16,
    explicit_bind: Option<&str>,
) -> anyhow::Result<(String, std::net::TcpListener)> {
    if let Some(bind_ip) = explicit_bind {
        let addr = if bind_ip.contains(':') && !bind_ip.starts_with('[') {
            format!("[{bind_ip}]:{port}")
        } else {
            format!("{bind_ip}:{port}")
        };
        let probe = std::net::TcpListener::bind(&addr)
            .map_err(|error| anyhow::anyhow!("failed to bind alt_tlsalpn_port {addr}: {error}"))?;
        return Ok((addr, probe));
    }

    let v6_addr = format!("[::]:{port}");
    if let Ok(probe) = std::net::TcpListener::bind(&v6_addr) {
        return Ok((v6_addr, probe));
    }
    let v4_addr = format!("0.0.0.0:{port}");
    let probe = std::net::TcpListener::bind(&v4_addr)
        .map_err(|error| anyhow::anyhow!("failed to bind alt_tlsalpn_port {v4_addr}: {error}"))?;
    Ok((v4_addr, probe))
}

#[cfg(test)]
mod tests {
    use super::should_enable_http3;

    #[test]
    fn proxy_protocol_disables_http3_even_when_globally_or_explicitly_enabled() {
        assert!(!should_enable_http3(true, None, true));
        assert!(!should_enable_http3(true, Some(true), false));
        assert!(!should_enable_http3(true, Some(true), true));
        assert!(!should_enable_http3(true, Some(false), true));

        assert!(should_enable_http3(false, None, true));
        assert!(!should_enable_http3(false, None, false));
        assert!(!should_enable_http3(false, Some(false), true));
        assert!(should_enable_http3(false, Some(true), false));
    }
}
