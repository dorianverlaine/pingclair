// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🚀 Everything between a compiled configuration and a serving process.
//!
//! `run_server` is one sequence with an order that matters: build the Pingora
//! server, prepare every certificate source, place sites on addresses, bind
//! and register listeners, start HTTP/3, start the Admin API, install signal
//! handlers, and only then announce readiness. Several of those steps are
//! ordering constraints rather than steps — announcing readiness before the
//! listeners exist is what makes a rolling deploy drop requests, and it is a
//! one-line mistake to make.
//!
//! 🧭 So the order stays here, readable top to bottom, and each phase's body
//! lives in the submodule that owns it:
//!
//! - `server_conf` — the Pingora knobs this process runs with.
//! - `certificates` — the TLS store, the manager, internal and manual
//!   certificates, and which ACME challenge proves which name.
//! - `sites` — which site answers on which address.
//! - `listeners` — bind-probing, TLS, the HTTP/3 UDP socket and the
//!   PROXY-protocol ingress for each address.
//! - `http3` — QUIC servers over the sockets `listeners` bound.
//! - `admin` — the Admin API.
//! - `reload` — the SIGUSR1 reload listener.
//!
//! 🛑 Shutdown lives in `crate::shutdown` and the descriptor check in
//! `crate::fd_budget`, because neither is only a startup concern.

use crate::certs::{eager_issuance_domains, h3_excluded_domains};
use crate::listen::{automatic_http_available_with_inherited, bind_and_fold_listeners};
use crate::runtime_listeners::{
    RuntimeListeners, RuntimePublisherInputs, prepare_listener_policies,
};
use crate::systemd::{notify_systemd_ready, take_inherited_sockets};
use parking_lot::RwLock;
use pingclair_proxy::client_auth::PublishedListenerPolicy;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

mod admin;
mod certificates;
mod http3;
mod listeners;
#[cfg(unix)]
pub(crate) mod reload;
mod server_conf;
pub(crate) mod sites;

pub(crate) fn run_server(
    config_path: String,
    config: pingclair_core::config::PingclairConfig,
) -> anyhow::Result<()> {
    run_server_with_adapter(config_path, config, None)
}

/// 🧾 Keeps an explicit CLI adapter attached to the source for signal reloads.
pub(crate) fn run_server_with_adapter(
    config_path: String,
    config: pingclair_core::config::PingclairConfig,
    adapter: Option<crate::cli::config::ConfigAdapter>,
) -> anyhow::Result<()> {
    // Create a background Tokio runtime for async tasks (HTTP/3, SIGHUP, etc.)
    // We do this in a separate thread to avoid conflicts with Pingora's runtime.
    let bg_runtime = tokio::runtime::Runtime::new().expect("Failed to create background runtime");
    let bg_handle = bg_runtime.handle().clone();

    std::thread::spawn(move || {
        bg_runtime.block_on(async {
            // Keep the runtime alive
            std::future::pending::<()>().await;
        });
    });

    // Enhanced diagnostic logging
    tracing::info!("🚀 Starting Pingclair v{}", env!("PINGCLAIR_VERSION"));
    tracing::info!("📄 Loaded configuration from: {}", config_path);
    tracing::info!(
        "🔧 Configured {} HTTP site(s), {} L4 listener(s)",
        config.servers.len(),
        config.layer4.len()
    );

    // 📊 Collection is off unless the configuration says `metrics`, matching
    // Caddy. Deciding it here, once, is what lets request paths skip metric
    // work with a single atomic load instead of consulting the configuration.
    pingclair_proxy::metrics::configure(config.global.metrics);
    pingclair_proxy::server::configure_response_cache(&config.servers);
    // 🧮 The static-file caches are sized from this machine's memory before any
    // file server exists to size itself from a constant (#33).
    crate::memory_budget::install_cache_budgets();

    // 📡 OTLP push is parsed so a configuration written elsewhere still loads
    // and still says what it meant, but nothing here exports it. Refusing beats
    // starting: an operator who asked for push and got a silent scrape-only
    // server finds out when an incident needs the dashboard that was never
    // receiving anything.
    if config.global.metrics_options.otlp {
        anyhow::bail!(
            "🚫 `metrics {{ otlp }}` is configured, but Pingclair has no OTLP exporter — \
             metrics are exposed by scraping only. Remove `otlp` to start."
        );
    }

    // 📊 Publish the label policy before any request path reads it, and give it
    // every host this configuration serves so `per_host` can tell a host it was
    // set up for from one a stranger typed into the `Host` header.
    pingclair_proxy::metrics::configure_host_labels(
        &config.global.metrics_options,
        config
            .servers
            .iter()
            .flat_map(|s| s.names.iter().map(String::as_str)),
    );

    // 🪵 Named log channels must exist before any ProxyState resolves a
    // reference to one. Registration is idempotent, so a reload that keeps a
    // channel keeps its writer thread and its queue rather than spawning a
    // second writer onto the same file.
    pingclair_runtime::access_log::register_channels(&config.logging.channels);

    // 🔐 A `jwt { from_header … }` names a credential carrier, so the access
    // logger must treat that header as sensitive even when its spelling does
    // not look like one.
    pingclair_runtime::redaction::set_extra_sensitive_headers(
        pingclair_config::compiler::jwt_token_headers(&config),
    );

    // 🔢 The startup configuration is version 1. The number itself is
    // meaningless; two instances behind one balancer reporting *different*
    // versions is the signal — it means a reload reached one and not the other,
    // which is otherwise invisible until they start behaving differently.
    pingclair_proxy::metrics::CONFIG_VERSION.set(1);

    if config.global.auto_https != pingclair_core::config::AutoHttpsMode::Off {
        // 🔐 The mode is named, not just "enabled": `ignore_loaded_certs`
        // changes which sites reach a certificate authority, so an operator
        // reading the startup log has to be able to tell it apart from the
        // default without diffing the config they just loaded.
        match config.global.auto_https {
            pingclair_core::config::AutoHttpsMode::IgnoreLoadedCerts => {
                tracing::info!("🔐 Auto HTTPS: enabled (ignore_loaded_certs)");
            }
            pingclair_core::config::AutoHttpsMode::DisableRedirects => {
                tracing::info!("🔐 Auto HTTPS: enabled (disable_redirects)");
            }
            _ => tracing::info!("🔐 Auto HTTPS: enabled"),
        }
        if let Some(email) = &config.global.email {
            tracing::info!("📧 ACME email: {}", email);
        }
    } else {
        tracing::info!("🔐 Auto HTTPS: disabled");
    }

    // 📡 An admin-only process must stay alive even without data-plane
    // listeners. A configuration with no site, no L4 listener, and no Admin
    // API has nothing to keep alive, so it is either an explicit choice
    // (`allow_empty`) or a mistake the loader should already have caught.
    if !config.serves_anything() {
        if config.global.allow_empty {
            tracing::warn!(
                "⚠️ No HTTP servers, L4 listeners, or admin API configured; `allow_empty` is \
                 set, so this process is deliberately idle and exits now"
            );
            return Ok(());
        }
        anyhow::bail!(
            "🚫 No HTTP servers, L4 listeners, or admin API configured; refusing to start a \
             process that would exit without serving. Add a site or listener, enable the Admin \
             API, or set `allow_empty` if an idle process is intentional."
        );
    }

    // 🔌 Consume systemd `LISTEN_FDS` descriptors harvested at the start of `main()`.
    let mut inherited_sockets = take_inherited_sockets()?;

    // 🧮 Every Pingora knob is chosen deliberately; see `server_conf`.
    let (server_conf, grace_period_secs) = server_conf::build(&config);

    let mut server = pingora::server::Server::new_with_opt_and_conf(
        Some(pingora::server::configuration::Opt {
            upgrade: false,
            daemon: false,
            nocapture: false,
            test: false,
            conf: None, // We build ServerConf ourselves above; no file to load.
        }),
        server_conf,
    );
    server.bootstrap();
    // 🩺 One Pingora-owned driver follows weak pool registrations across hot reloads.
    server.add_service(pingora::services::background::background_service(
        "Pingclair active health checks",
        pingclair_proxy::health_check::HealthCheckDriver,
    ));

    // 🔐 Certificate sources are ready before any listener exists; see
    // `certificates`.
    let certificates::PreparedCertificates {
        runtime: tls_runtime,
        manager: tls_manager,
        manual: manual_certs,
    } = certificates::prepare(&config)?;

    // 🏗️ Startup and every later reload compile listener policy through this
    // same path. Trust files are read now; handshakes only load one published
    // generation and never parse configuration or PEM material.
    let automatic_http_available =
        automatic_http_available_with_inherited(&config, &inherited_sockets);
    // 🔌 Every site sits on its `bind` host, and one port is one socket: a
    // specific address that shares its port with a wildcard is served through
    // the wildcard from here on, so every listener
    // below — TCP, TLS, PROXY protocol, and HTTP/3's UDP socket — is derived
    // from one address per port (#246). The Admin API keeps the document the
    // operator wrote, as it does after a reload.
    let active_document = serde_json::to_value(&config)
        .unwrap_or_else(|_| serde_json::Value::Object(Default::default()));
    let config = bind_and_fold_listeners(&config, automatic_http_available)
        .map_err(|conflict| anyhow::anyhow!("🚫 {conflict}"))?
        .into_owned();
    let prepared_listener_policies = prepare_listener_policies(&config, automatic_http_available)
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    // ☁️ Build the deduplicated dynamic trusted-proxy feed handles before
    // `layer4::prepare` so L4 and HTTP clone the same `ArcSwap` snapshots.
    // The network fetch stays deferred until local startup checks succeed.
    let trusted_proxy_manager = pingclair_proxy::TrustedProxyManager::from_config(&config)
        .map_err(|error| anyhow::anyhow!("trusted proxy source setup failed: {error}"))?;
    let layer4 = Arc::new(crate::layer4::Runtime::default());
    layer4.publish(
        crate::layer4::prepare(
            &config,
            &layer4,
            &trusted_proxy_manager,
            prepared_listener_policies.keys().cloned(),
        )
        .map_err(|error| anyhow::anyhow!(error.to_string()))?,
    );
    let listener_security_by_address: HashMap<String, Arc<PublishedListenerPolicy>> =
        prepared_listener_policies
            .iter()
            .map(|(address, policy)| {
                (
                    address.clone(),
                    Arc::new(
                        PublishedListenerPolicy::new(Arc::clone(&policy.client_auth))
                            .with_default_sni(policy.default_sni.as_deref())
                            .with_listener_ip_cert(policy.listener_ip_cert.as_deref()),
                    ),
                )
            })
            .collect();

    match tls_manager.refresh_manual_certs(&manual_certs) {
        Ok(count) if count > 0 => {
            tracing::info!("🔐 Loaded {count} manual TLS certificate(s)");
        }
        Ok(_) => {}
        Err(problems) => {
            for problem in &problems {
                tracing::error!("❌ Manual TLS certificate rejected: {problem}");
            }
            anyhow::bail!(
                "{} manual TLS certificate(s) could not be loaded; refusing to start with \
                 certificates the operator asked for but that cannot serve",
                problems.len()
            );
        }
    }

    // 🚀 Collect domains eligible for eager `tls auto` issuance; the task
    // itself waits until Pingora enters `Running` and plaintext HTTP
    // listeners accept connections before contacting any ACME CA.
    let eager_domains = eager_issuance_domains(&config);

    // 🚫 Sites that asked to stay off HTTP/3; see `h3_excluded_domains`.
    let h3_excluded_domains = h3_excluded_domains(&config);
    let http3_globally_enabled = config.global.http3;
    // 🧭 Which listen addresses require a PROXY header, resolved once. The
    // compiler has already rejected any address two servers disagree about, so
    // membership here is the whole answer for a given socket.
    let mut proxy_protocol_addresses: std::collections::HashSet<String> = config
        .servers
        .iter()
        .flat_map(|server| server.proxy_protocol_listen.iter().cloned())
        .collect();
    // 🧭 The JSON/Admin `listener_options` form of the same policy. The DSL
    // lowers it into each server's `proxy_protocol_listen`; JSON documents do
    // not pass through that lowering, so apply the addressed option here, at
    // the one point every loader reaches. `Some(false)` removes a server-level
    // declaration for that address, matching the option's "this socket" scope.
    for (address, options) in &config.global.listener_options {
        let normalized = pingclair_core::config::normalize_listen_addr(address);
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
    let blocked_client_networks =
        pingclair_proxy::proxy_protocol::parse_networks(&config.global.blocked_ips)?;

    // ☁️ Fetch initial dynamic trusted-proxy snapshots before listeners accept
    // traffic, then start jittered background refreshes. HTTP and L4 already
    // hold `Arc` handles to the shared `ArcSwap` snapshots.
    if !trusted_proxy_manager.is_empty() {
        bg_handle.block_on(trusted_proxy_manager.initial_refresh());
        trusted_proxy_manager.spawn_background_refreshes(&bg_handle);
    }

    // 🔐 Register the shared background Tokio runtime so JWKS feeds spawned
    // when listeners compile can poll outside the main startup thread.
    pingclair_proxy::register_background_runtime(bg_handle.clone());

    // 📍 Place every site on its addresses before anything is bound; see
    // `sites`.
    let sites::SiteGroups {
        port_proxies,
        tls_listeners,
    } = sites::group_by_address(
        &config,
        &listener_security_by_address,
        automatic_http_available,
        &tls_manager,
        &trusted_proxy_manager,
        &proxy_protocol_addresses,
    )?;
    // ☁️ Warm initial `jwks_url` key sets before listeners accept traffic.
    bg_handle.block_on(pingclair_proxy::warm_initial_jwks_feeds(
        port_proxies.values(),
    ));
    // 🌐 Plaintext HTTP-01 listeners to probe before starting eager ACME
    // issuance, mapping unspecified bind addresses onto loopback.
    let http_probe_addrs: Vec<std::net::SocketAddr> = port_proxies
        .keys()
        .filter(|addr| !tls_listeners.contains(*addr) && !proxy_protocol_addresses.contains(*addr))
        .filter_map(|addr| addr.parse::<std::net::SocketAddr>().ok())
        .map(|addr| match addr.ip() {
            std::net::IpAddr::V4(ip) if ip.is_unspecified() => {
                std::net::SocketAddr::from(([127, 0, 0, 1], addr.port()))
            }
            std::net::IpAddr::V6(ip) if ip.is_unspecified() => {
                std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, addr.port()))
            }
            _ => addr,
        })
        .collect();
    let port_proxies = Arc::new(RwLock::new(port_proxies));

    let ignore_loaded =
        config.global.auto_https == pingclair_core::config::AutoHttpsMode::IgnoreLoadedCerts;
    let alt_tlsalpn_ports: Vec<(u16, Option<String>)> = config
        .servers
        .iter()
        .filter_map(|server| {
            let tls = server.tls.as_ref()?;
            if tls.internal || tls.disable_tlsalpn_challenge || tls.dns_challenge.is_some() {
                return None;
            }
            let uses_public_acme = if ignore_loaded {
                tls.auto || tls.cert.is_some()
            } else {
                tls.auto && tls.cert.is_none()
            };
            if !uses_public_acme {
                return None;
            }
            let port = tls.alt_tlsalpn_port?;
            let bind_ip = server.bind.clone();
            Some((port, bind_ip))
        })
        .collect();

    // 🛡️ Bind-probe and register every listener; see `listeners`.
    let listeners::BoundListeners {
        https_ports,
        listener_reservations,
    } = listeners::register(
        &mut server,
        listeners::ListenerInputs {
            port_proxies: &port_proxies,
            tls_listeners: &tls_listeners,
            proxy_protocol_addresses: &proxy_protocol_addresses,
            prepared_listener_policies: &prepared_listener_policies,
            tls_manager: &tls_manager,
            blocked_client_networks: &blocked_client_networks,
            http3_globally_enabled,
            listener_options: &config.global.listener_options,
            h3_excluded_domains: &h3_excluded_domains,
            alt_tlsalpn_ports: &alt_tlsalpn_ports,
            bg_handle: &bg_handle,
        },
        &mut inherited_sockets,
    )?;

    crate::layer4::register(&mut server, &layer4, &mut inherited_sockets)?;

    // ⚠️ Every listener is known now, so this is the first point where the
    // descriptors the keepalive pools may hold can be compared with the limit.
    crate::fd_budget::warn_if_over_limit(crate::fd_budget::DescriptorReservation {
        pool_size: server.configuration.upstream_keepalive_pool_size,
        worker_threads: server.configuration.threads,
        tcp_listeners: port_proxies.read().len()
            + config
                .layer4
                .iter()
                .filter(|listener| listener.network == pingclair_core::config::Layer4Network::Tcp)
                .count(),
        h3_ports: https_ports.len(),
        udp_listeners: config
            .layer4
            .iter()
            .filter(|listener| listener.network == pingclair_core::config::Layer4Network::Udp)
            .count(),
        udp_sessions: config
            .layer4
            .iter()
            .filter(|listener| listener.network == pingclair_core::config::Layer4Network::Udp)
            .map(|listener| listener.max_connections)
            .sum::<usize>()
            .min(crate::layer4::MAX_UDP_SESSIONS),
        admin_listener: config.admin.as_ref().is_some_and(|admin| admin.enabled),
    });

    // 🌐 Turn the bound UDP sockets into QUIC servers; see `http3`.
    let h3_cert_table = http3::start(
        &config,
        http3::H3Sockets {
            ports: https_ports,
            blocked_networks: &blocked_client_networks,
        },
        &h3_excluded_domains,
        &tls_runtime,
        &tls_manager,
        &port_proxies,
        &bg_handle,
    );

    #[cfg(unix)]
    let (stop_requested, stop_watch) = tokio::sync::watch::channel(false);

    // 🛑 `POST /stop` notifies this; the shutdown task treats it like SIGTERM.
    let admin_shutdown = Arc::new(tokio::sync::Notify::new());
    // 🚫 Caddy disables SIGUSR1 reloads once the Admin API has changed the
    // config; this flag records that transition.
    let api_changed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // 🔐 Admin access and every data-plane listener share one transaction
    // publisher. A reload therefore either publishes all prepared policy or
    // leaves the startup generation untouched.
    let admin_listen = config
        .admin
        .as_ref()
        .map(|admin| admin.listen.clone())
        .unwrap_or_else(|| "localhost:2019".to_string());
    let admin_listener_available = config.admin.as_ref().is_some_and(|admin| admin.enabled);
    // 📦 Admin publishes the written document (captured before the shared
    // port fold) with its access policy, so a read keeps one complete
    // generation even when a reload changes the running config.
    let admin_policy = Arc::new(pingclair_api::AdminPolicy::new(
        admin_listen,
        config.admin.as_ref(),
        admin_listener_available,
        active_document,
    ));
    let dns_runtime = Arc::clone(&layer4);
    let l4_dns = bg_handle.spawn(async move { dns_runtime.run_dns().await });
    let health_runtime = Arc::clone(&layer4);
    let l4_health = bg_handle.spawn(async move { health_runtime.run_health().await });
    let config_publisher: Arc<dyn pingclair_proxy::server::ConfigPublisher> =
        Arc::new(RuntimeListeners::new(
            RuntimePublisherInputs {
                layer4,
                #[cfg(unix)]
                trusted_proxy_manager: trusted_proxy_manager.clone(),
                #[cfg(not(unix))]
                trusted_proxy_manager,
                #[cfg(unix)]
                bootstrap: crate::runtime_listeners::BootstrapRuntime {
                    handle: bg_handle.clone(),
                    configuration: Arc::clone(&server.configuration),
                    shutdown: stop_watch.clone(),
                    trusted_proxy_manager,
                },
                port_proxies: Arc::clone(&port_proxies),
                tls_manager: Arc::clone(&tls_manager),
                h3_cert_table,
                admin_policy: Arc::clone(&admin_policy),
                listener_policies: listener_security_by_address,
                automatic_http_available,
                api_changed: Arc::clone(&api_changed),
            },
            config.clone(),
            prepared_listener_policies,
        ));

    // 🔧 Admin API, bound now so a taken port stops startup; see `admin`.
    admin::start(
        &config,
        admin::AdminShared {
            shutdown: Arc::clone(&admin_shutdown),
            publisher: Arc::clone(&config_publisher),
            policy: admin_policy,
        },
        &mut inherited_sockets,
    )?;

    // 🧹 Close any inherited descriptors no configured listener claimed before
    // announcing readiness, so mismatched socket units cannot leak open ports.
    inherited_sockets.close_unclaimed();

    // 🛑🔔 Claim every signal handler before the readiness announcement below.
    //
    // 🙈 Claiming a stream is what registers the process-wide handler: the
    // default terminate action (SIGHUP above all) is gone the moment the claim
    // returns. Spawning the listener tasks alone orders nothing — a task may
    // first run after READY — and a SIGHUP delivered in that window kills the
    // process with no log line at all (#299). The tasks below only consume
    // what was claimed here.
    #[cfg(unix)]
    let (reload_signals, stop_signals) = bg_handle.block_on(async {
        (
            reload::ReloadSignals::claim(),
            crate::shutdown::StopSignals::claim(),
        )
    });

    // 🔌 Bind the Unix control socket synchronously before readiness so
    // `systemctl reload pingclair` (`ExecReload=`) can never race startup.
    #[cfg(unix)]
    let control_listener = crate::control::resolve_server_socket_path()
        .map(crate::control::ControlSocketListener::bind)
        .transpose()?;

    // 🔔 SIGUSR1 and the control socket share one serialized disk-reload path.
    #[cfg(unix)]
    {
        let reload_executor = Arc::new(reload::ReloadExecutor::new(
            config_path,
            adapter,
            Arc::clone(&config_publisher),
            api_changed,
        ));
        match reload_signals {
            Ok(signals) => {
                bg_handle.spawn(reload::listen_for_reload(
                    signals,
                    Arc::clone(&reload_executor),
                ));
            }
            Err(error) => {
                tracing::error!("❌ Failed to claim the reload signals: {error}");
            }
        }
        if let Some(listener) = control_listener {
            bg_handle.spawn(listener.serve(reload_executor));
        }
    }

    // 🔄 ========================================
    // 🔄 Upstream DNS re-resolution.
    // 🔄 ========================================
    // 🔄 Every route was resolved once while its ProxyState was built. One
    // shared scheduler honors each dynamic source's interval while ordinary
    // hostname pools follow the global interval.
    //
    // ♻️ The task runs even when no pool has registered yet because a hot
    // reload can introduce the first hostname or explicitly scheduled source.
    let dns_refresh_secs = config.global.dns_refresh_secs;
    let default_dns_interval = if dns_refresh_secs == 0 {
        tracing::info!("🔄 Global upstream DNS re-resolution disabled (dns_refresh off)");
        None
    } else {
        Some(std::time::Duration::from_secs(dns_refresh_secs))
    };
    bg_handle.spawn(pingclair_proxy::dns::run(default_dns_interval));

    // ========================================
    // 🛑 Graceful shutdown (SIGINT, SIGTERM, admin `POST /stop`)
    // ========================================
    // 🧭 The order lives in `crate::shutdown`. The listener records a stop
    // request from now on, Pingora reads it through `SignalWatch` and closes
    // the listeners, and the drain task then waits for running requests,
    // flushes the logs, and exits.
    #[cfg(unix)]
    bg_handle.spawn(crate::shutdown::listen_for_stop(
        stop_signals,
        admin_shutdown,
        stop_requested,
    ));
    bg_handle.spawn(crate::shutdown::drain_then_exit(
        server.watch_execution_phase(),
        Duration::from_secs(grace_period_secs),
        l4_dns,
        l4_health,
    ));

    println!("🚀 Pingclair running...");
    // 🔓 Releases held site probes and private loopback reservations
    // immediately before Pingora binds them.
    drop(listener_reservations);

    // 🛑 Pingora panics on its service worker thread when a listener bind fails
    // inside `server.run`, leaving the process alive while listening on
    // nothing. Print the full panic diagnostic first, then exit non-zero so
    // supervisors and callers observe the failed startup immediately.
    let default_panic_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_panic_hook(info);
        let message = info
            .payload()
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| info.payload().downcast_ref::<String>().map(String::as_str));
        if message.is_some_and(|text| text.starts_with("Failed to build listeners")) {
            std::process::exit(1);
        }
    }));

    // 🚦 Ready only now. Every listener has been added to the server and the
    // reservations are released, so the next thing that happens is Pingora
    // binding them. Announcing readiness any earlier — right after parsing the
    // config, say — is what makes a rolling deploy drop requests: the
    // orchestrator believes the instance is serving and sends it traffic while
    // the sockets are still being created.
    //
    // 📣 systemd learns the same fact at the same moment. With `Type=notify`
    // the unit is not considered started until this arrives, so `systemctl
    // start` blocks until the process can actually answer, and anything
    // ordered `After=` it starts against a working proxy rather than a
    // half-open one.
    pingclair_proxy::readiness::mark_ready();
    notify_systemd_ready();

    // 🚀 Start renewals and eager ACME issuance only after Pingora reaches
    // `Running` and plaintext HTTP listeners accept connections, avoiding
    // premature HTTP-01 probes or wasted CA calls on failed startups.
    let mut startup_phases = server.watch_execution_phase();
    let tls_manager_for_tasks = Arc::clone(&tls_manager);
    bg_handle.spawn(async move {
        loop {
            match startup_phases.recv().await {
                Ok(pingora_core::server::ExecutionPhase::Running)
                | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => break,
                Ok(pingora_core::server::ExecutionPhase::GracefulTerminate)
                | Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                Ok(_) => continue,
            }
        }
        if !eager_domains.is_empty() && !http_probe_addrs.is_empty() {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                let mut all_accepting = true;
                for addr in &http_probe_addrs {
                    let connected = tokio::time::timeout(
                        Duration::from_millis(100),
                        tokio::net::TcpStream::connect(addr),
                    )
                    .await;
                    if !matches!(connected, Ok(Ok(_))) {
                        all_accepting = false;
                        break;
                    }
                }
                if all_accepting || tokio::time::Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        tls_manager_for_tasks.start_background_issuance(eager_domains);
    });

    #[cfg(unix)]
    server.run(pingora::server::RunArgs {
        shutdown_signal: Box::new(crate::shutdown::SignalWatch {
            requested: stop_watch,
        }),
    });
    #[cfg(not(unix))]
    server.run(pingora::server::RunArgs::default());
    // 🧯 Pingora returns only if the drain task above never ran; leave through
    // the same log drains rather than its own bare `exit`.
    crate::shutdown::shutdown_and_exit();
}
