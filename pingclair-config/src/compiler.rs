// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🏗️ Compiler for the Pingclair configuration DSL.
//!
//! This module converts the AST into a runtime `PingclairConfig`.

use crate::caddyfile::parser::ast::*;
use pingclair_core::config::Encoding as CoreEncoding;
use pingclair_core::config::{
    AccessControlConfig as CoreAccessControlConfig, AdminConfig,
    AutoHttpsMode as CoreAutoHttpsMode, BasicAuthAlgorithm as CoreBasicAuthAlgorithm, ConfigText,
    DnsChallengeConfig, HandlerConfig, HandlerElement as CoreHandlerElement, LoadBalanceConfig,
    LogConfig, LogFormat as CoreLogFormat, LogOutput as CoreLogOutput, Matcher as CoreMatcher,
    MatcherCondition, NamedLogConfig, PingclairConfig, ProxyUpstream,
    RateLimitKey as CoreRateLimitKey, ReverseProxyConfig, RouteConfig, ServerConfig, TextSegment,
    TlsConfig, default_gzip_types,
};
use pingclair_core::server::{
    MATCHER_PLACEHOLDER_PREFIXES, MATCHER_PLACEHOLDERS, MAX_BCRYPT_COST, argon2id_hash_valid,
    bcrypt_hash_cost,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use thiserror::Error;

/// Compiler errors
#[derive(Debug, Error)]
pub enum CompileError {
    #[error("Invalid server configuration: {message}")]
    InvalidServer { message: String },

    #[error("Invalid route configuration: {message}")]
    InvalidRoute { message: String },

    #[error("Unsupported feature: {feature}")]
    UnsupportedFeature { feature: String },
}

pub(crate) type CompileResult<T> = Result<T, CompileError>;

/// Compile AST to PingclairConfig
pub fn compile_ast(ast: &Ast) -> CompileResult<PingclairConfig> {
    let mut config = PingclairConfig::default();

    // Compile global config
    if let Some(global) = &ast.global {
        compile_global(&global.inner, &mut config)?;
    }

    // 🔌 Read from the AST rather than kept beside the compiled global: what the
    // runtime reads is each server's `proxy_protocol_listen`, and a global flag
    // saying the same thing would be a second answer to keep in step with the
    // first. The addressless `servers { listener_wrappers { proxy_protocol } }`
    // is the only spelling that reaches this point — the addressed one is
    // refused in the adapter, where the address is still visible.
    let listener_proxy_protocol = ast
        .global
        .as_ref()
        .is_some_and(|global| global.inner.listener_proxy_protocol);

    // Compile servers
    for server_node in &ast.servers {
        let block = &server_node.inner;
        let mut server_config = compile_server(block)?;
        // 🌐 A site that named no `bind` of its own inherits the global
        // default. Applied here rather than inside `compile_server` because
        // this is where the global block is in scope, and because "the site
        // said nothing" is only knowable next to what it did say.
        //
        // 📌 There is at most one address: this server binds one host per
        // listener, so the adapter refuses a list.
        //
        // 🎧 A site whose `listen` named an interface has said where it
        // belongs, so the default does not move it.
        if server_config.bind.is_none()
            && !block.listens.iter().any(|listen| listen.explicit_interface)
            && let Some(first) = config.global.default_bind.first()
        {
            server_config.bind = Some(first.clone());
        }
        // 🛡️ `bind` names the interface for every listener of the site,
        // explicit address or not. Applied here, before anything below reads
        // the addresses, so `adapt` shows the sockets that will exist.
        server_config.apply_bind();
        // 🧢 `servers { listener_wrappers { proxy_protocol } }` applies to every
        // listener of every server, so the flat list is built here — the same
        // place `default_bind` above is applied, and for the same reason: this
        // is where the global block is in scope.
        //
        // 📌 Only the listeners this block names are marked. The plaintext
        // companion that automatic HTTPS creates for a hostname site is not one
        // of them, which is upstream's behaviour too (`servers` applies to the
        // servers the Caddyfile produced, not to the ones added at runtime).
        //
        // 📌 The list is built from the site's *effective* addresses, so the
        // invariant `validate_config` enforces — every entry also names an
        // address the site listens on — cannot be broken here, whether the site
        // said `listen :8443` or said nothing and lands on the derived port.
        //
        // 🧭 An addressed `servers <address> { … }` block marks that address
        // wherever it appears, and `Some(false)` takes it back — which is the
        // only way to say "the header everywhere except this port".
        let addresses =
            server_config.listen_addresses(config.global.http_port, config.global.https_port);
        for addr in &addresses {
            let named = |wanted: bool| {
                config.global.listener_options.iter().any(|(key, options)| {
                    options.proxy_protocol == Some(wanted)
                        && pingclair_core::config::normalize_listen_addr(key) == *addr
                })
            };
            if (listener_proxy_protocol || named(true))
                && !named(false)
                && !server_config.proxy_protocol_listen.contains(addr)
            {
                server_config.proxy_protocol_listen.push(addr.clone());
            }
        }
        // 🌐 Caddy serves any named site over HTTPS by default: a bare
        // hostname with no explicit scheme/listen and automatic HTTPS
        // enabled gets `tls auto` (localhost/IP sites already get the
        // internal authority from the adapter). An explicit `https://`
        // address qualifies exactly like a bare hostname, while `http://`
        // keeps its explicit plaintext listener.
        //
        // 🔢 The test upstream applies is the **port**, not the scheme:
        // `automaticHTTPSPhase1` skips a server only when every listener it
        // names is the HTTP port. Testing the scheme instead left a bare
        // `secure.example:8443` — a hostname, a non-standard port, no scheme —
        // with a `tls` block that enabled TLS and specified no way to obtain a
        // certificate, so the handshake could never be completed. A site with
        // no derived listener (the bare `example.com` spelling) is not
        // affected either way, which is why the emptiness is spelled out:
        // `all()` over nothing is `true`, and would read as "pinned to :80".
        let http_port = config.global.http_port;
        let every_listener_is_the_http_port = !block.listens.is_empty()
            && block
                .listens
                .iter()
                .all(|listen| listen.force_plaintext || listen.port == Some(http_port));
        // 🔐 A `tls { … }` block that only tunes transport or policy options
        // (such as `http3 off`, `client_auth`, `default_sni`, or
        // `renewal_window_ratio`) still needs the site's default automatic
        // certificate source when no explicit issuer (`auto`, `internal`, or
        // `cert/key`) was written.
        let has_explicit_cert_source = server_config
            .tls
            .as_ref()
            .is_some_and(|tls| tls.auto || tls.internal || tls.cert.is_some());
        if !has_explicit_cert_source
            && !every_listener_is_the_http_port
            && config.global.auto_https != CoreAutoHttpsMode::Off
            && block
                .names
                .iter()
                .any(|name| !name.is_empty() && name != "_")
        {
            // 🔐 The global `local_certs` option moves every default policy
            // onto the built-in local authority, exactly as a `tls internal`
            // on the site would; a site that named localhost, a local-only
            // suffix (`.localhost`, `.local`, `.internal`), or an IP literal
            // already lands there.
            let internal = config.global.local_certs
                || server_config
                    .site_names()
                    .iter()
                    .any(|name| pingclair_core::config::is_local_https_host(name));
            let automatic = TlsConfig {
                auto: !internal,
                internal,
                ..Default::default()
            };
            match server_config.tls.as_mut() {
                // 🔐 `compile_server` already created a scheme-derived
                // default for an explicit `https://` address; upgrade it to
                // the same automatic issuer a bare hostname gets instead of
                // leaving TLS enabled with no certificate management.
                Some(tls) => {
                    tls.auto = automatic.auto;
                    tls.internal = automatic.internal;
                }
                None => server_config.tls = Some(automatic),
            }
        }
        // 📴 With `auto_https off`, a site that names no host, writes no `tls`
        // and uses no `https://` address gets no TLS policy, so its listeners
        // serve plaintext even on the HTTPS port — the reference's reading of
        // `auto_https off` plus `:443 { … }`. Recorded as explicit plaintext,
        // because the runtime would otherwise infer TLS from the port alone.
        if config.global.auto_https == CoreAutoHttpsMode::Off
            && block.tls.is_none()
            && block
                .listens
                .iter()
                .all(|listen| listen.scheme != Scheme::Https)
            && !block
                .names
                .iter()
                .any(|name| !name.is_empty() && name != "_")
        {
            server_config.tls = None;
            for address in &server_config.listen {
                if !server_config.plaintext_listen.contains(address) {
                    server_config.plaintext_listen.push(address.clone());
                }
            }
        }
        config.servers.push(server_config);
    }

    // 🏷️ The global `default_sni` is the fallback for every site that did not
    // name its own, resolved here rather than per handshake: a TLS callback
    // runs on every connection, and the answer cannot change between them.
    if let Some(default_sni) = &ast
        .global
        .as_ref()
        .and_then(|g| g.inner.default_sni.clone())
    {
        for server in &mut config.servers {
            if let Some(tls) = server.tls.as_mut()
                && tls.default_sni.is_none()
            {
                tls.default_sni = Some(default_sni.clone());
            }
        }
    }

    // 📡 DNS-01 inheritance, once every site exists — the rule depends on what
    // each site said for itself, so it cannot be applied while parsing one.
    apply_global_dns_challenge(&mut config);

    // 🌍 Propagate resolved global `geoip2` database paths onto sites that
    // enable `geoip2_vars` without opening files during `adapt`.
    if let Some(geoip2) = &config.global.geoip2
        && config
            .servers
            .iter()
            .any(|server| server.geoip2_vars.is_some())
    {
        let resolved_paths =
            pingclair_core::geoip::resolve_geoip2_paths(geoip2).map_err(|err| {
                CompileError::InvalidServer {
                    message: err.to_string(),
                }
            })?;
        for server in &mut config.servers {
            if let Some(vars_cfg) = server.geoip2_vars.as_mut()
                && vars_cfg.db_paths.is_empty()
            {
                vars_cfg.db_paths = resolved_paths.clone();
            }
        }
    }

    // 🌍 Convert valid Unicode domains and `*.` wildcards across all config
    // fields into canonical lowercase ASCII A-labels once at compilation time.
    crate::domains::normalize(&mut config);

    Ok(config)
}

/// 📡 Spreads the global DNS-01 options over the sites that need them.
///
/// Three rules, in the order upstream applies them:
///
/// - A site that configured anything under `tls { dns … }` already wants the
///   DNS challenge; it only needs the blanks filling in.
/// - The global `acme_dns` option moves *every* remaining automatic site onto
///   DNS-01, which is the whole point of writing it.
/// - Whatever is still unset falls back to the global `dns` provider and the
///   global `tls_resolvers`.
///
/// 🏎️ Startup work, deliberately: every site's challenge settings are resolved
/// once here so an issuance or a renewal never has to consult the global block
/// again. It is also the only place the three sources are visible together,
/// which is what stops the precedence from being re-derived in two places.
fn apply_global_dns_challenge(config: &mut PingclairConfig) {
    let global_provider = config.global.dns.clone();
    let global_resolvers = config.global.tls_resolvers.clone();
    let acme_dns = config.global.acme_dns.clone();

    if global_provider.is_none() && global_resolvers.is_empty() && acme_dns.is_none() {
        return;
    }

    for server in &mut config.servers {
        let Some(tls) = server.tls.as_mut() else {
            continue;
        };
        // 🚫 A site with its own certificate, or one served by the internal
        // authority, never talks to a public CA — so it has no challenge to
        // configure and must not acquire one from a global option.
        let manages_its_own = tls.cert.is_some() || tls.internal;
        if tls.dns_challenge.is_none() {
            if manages_its_own {
                continue;
            }
            match &acme_dns {
                Some(provider) => {
                    tls.dns_challenge = Some(DnsChallengeConfig {
                        provider: provider.clone(),
                        ..Default::default()
                    })
                }
                None => continue,
            }
        }

        let challenge = tls
            .dns_challenge
            .as_mut()
            .expect("the challenge was just ensured");
        if challenge.provider.is_none() {
            challenge.provider = global_provider.clone();
        }
        if challenge.resolvers.is_empty() {
            challenge.resolvers = global_resolvers.clone();
        }
    }
}

fn compile_global(global: &GlobalBlock, config: &mut PingclairConfig) -> CompileResult<()> {
    config.layer4.clone_from(&global.layer4);
    // Set debug mode
    if let Some(debug) = global.debug {
        config.debug = debug;
    }

    // Set global ACME email
    if let Some(email) = &global.email {
        config.global.email = Some(email.clone());
    }

    // 📡 The DNS-01 globals. Carried across as written; turning them into a
    // per-site challenge happens once every site exists, below, because the
    // rule depends on what each site said for itself.
    if let Some(provider) = &global.dns {
        config.global.dns = Some(provider.clone());
    }
    if let Some(acme_dns) = &global.acme_dns {
        config.global.acme_dns = Some(acme_dns.clone());
    }
    if !global.tls_resolvers.is_empty() {
        config.global.tls_resolvers = global.tls_resolvers.clone();
    }

    // 🏛️ Carried across so the configuration round-trips through `adapt`;
    // nothing reads either of these at runtime. `skip_install_trust` describes
    // behaviour this build already has, and `pki` is refused when a site tries
    // to act on it.
    if !global.pki.is_empty() {
        config.global.pki = global.pki.clone();
    }
    if global.skip_install_trust {
        config.global.skip_install_trust = true;
    }
    // 📴 Carried across like the line above, and for the same reason: it names
    // behaviour this build already has. No OCSP response is stapled onto a
    // handshake here, so `ocsp_stapling off` asks for nothing to change — the
    // field is the record that the operator asked for the state we are in, and
    // `run.rs` says so at startup rather than leaving it to be discovered.
    if global.ocsp_stapling_off {
        config.global.ocsp_stapling_off = true;
    }

    // 🔄 The renewal window, and the bind addresses sites inherit.
    if let Some(ratio) = global.renewal_window_ratio {
        config.global.renewal_window_ratio = Some(ratio);
    }
    if !global.default_bind.is_empty() {
        config.global.default_bind = global.default_bind.clone();
    }
    // 🏛️ Custom ACME directory URL, External Account Binding, and root CA bundle.
    if let Some(ca) = &global.acme_ca {
        config.global.acme_ca = Some(ca.clone());
    }
    if let Some(eab) = &global.acme_eab {
        config.global.acme_eab = Some(eab.clone());
    }
    if let Some(ca_root) = &global.acme_ca_root {
        config.global.acme_ca_root = Some(ca_root.clone());
    }
    // 🔗 Alternate-chain preference applied when an ACME CA offers multiple chains.
    if let Some(preference) = &global.preferred_chains {
        config.global.preferred_chains = Some(preference.clone());
    }
    if let Some(geoip2) = &global.geoip2 {
        config.global.geoip2 = Some(geoip2.clone());
    }
    if !global.filesystems.is_empty() {
        config.global.filesystems = global.filesystems.clone();
    }

    // 🔐 Caddy's `local_certs` option selects the built-in local authority
    // for every site that has no explicit certificate management.
    if global.local_certs {
        config.global.local_certs = true;
    }

    // 🌐 Port overrides flow straight into the runtime config; every
    // hard-coded 80/443 derivation consults these instead.
    if global.allow_empty {
        config.global.allow_empty = true;
    }
    if let Some(port) = global.http_port {
        config.global.http_port = port;
    }
    if let Some(port) = global.https_port {
        config.global.https_port = port;
    }
    if let Some(enabled) = global.metrics {
        config.global.metrics = enabled;
    }
    config.global.metrics_options.merge(&global.metrics_options);

    // Set global auto-HTTPS mode
    if let Some(mode) = global.auto_https {
        // Map AST AutoHttpsMode to Core AutoHttpsMode
        use pingclair_core::config::AutoHttpsMode as CoreMode;
        config.global.auto_https = match mode {
            AutoHttpsMode::On => CoreMode::On,
            AutoHttpsMode::Off => CoreMode::Off,
            AutoHttpsMode::DisableRedirects => CoreMode::DisableRedirects,
            AutoHttpsMode::IgnoreLoadedCerts => CoreMode::IgnoreLoadedCerts,
        };
    }

    // Set admin API configuration (`admin <listen> [api_key]` / `admin off`)
    if let Some(admin) = &global.admin {
        config.admin = Some(AdminConfig {
            listen: admin.listen.clone(),
            enabled: admin.enabled,
            api_key: admin.api_key.as_deref().map(Into::into),
            origins: admin.origins.clone(),
            enforce_origin: admin.enforce_origin,
            insecure_allow_plaintext_remote_admin: false,
        });
    }

    config.global.trusted_proxies = global.trusted_proxies.clone();
    config.global.trusted_proxy_sources = global.trusted_proxy_sources.clone();
    config.global.blocked_ips = global.blocked_ips.clone();
    config.global.client_ip_headers = global.client_ip_headers.clone();
    config.global.expected_underscore_headers = global.expected_underscore_headers.clone();
    config.global.storage_path = global.storage_path.clone();
    config.global.storage = global.storage.clone();
    config.global.cert_export_dir = global.cert_export_dir.clone();

    // 🚰 Left as `None` when unset, which is not "unconfigured" but the actual
    // Caddy behaviour: wait for in-flight requests however long they take.
    config.global.grace_period_secs = global.grace_period_secs;
    if let Some(secs) = global.dns_refresh_secs {
        config.global.dns_refresh_secs = secs;
    }

    // 🚫 An operator who writes `servers { protocols h1 h2 }` is asking for
    // HTTP/3 to be switched off. Until 2026-08-04 this list was parsed into
    // the AST and then dropped on the floor here, so the request compiled
    // cleanly and QUIC kept serving — the operator believed a protocol was
    // disabled when it was not. That is worse than an unimplemented feature,
    // because the failure is silent and it points the wrong way.
    //
    // 📌 An empty list means the directive was never written, which is not
    // the same as "no protocols allowed"; only an explicit list decides.
    // 🪵 Named channels compile through the same path as an inline `log`
    // block, so a channel cannot drift into supporting a different subset of
    // the log grammar than a site's own block does.
    if let Some(logging) = &global.logging {
        for (name, block) in &logging.channels {
            config
                .logging
                .channels
                .insert(name.clone(), compile_log(block)?);
        }
        if let Some(default) = &logging.default {
            config.logging.default = Some(compile_log(default)?);
        }
    }

    if !global.protocols.is_empty() {
        config.global.http3 = global.protocols.contains(&Protocol::H3);
    }

    // 🧭 One listener's options, keyed by the address the operator wrote. A
    // block that selected only `metrics` has nothing to say to a listener, and
    // is dropped here rather than stored as an entry that means nothing.
    config.global.listener_options = global
        .listener_options
        .iter()
        .filter(|(_, options)| {
            options.proxy_protocol.is_some()
                || options.http3.is_some()
                || options.trusted_proxies.is_some()
                || options.trusted_proxy_sources.is_some()
                || options.client_ip_headers.is_some()
                || options.expected_underscore_headers.is_some()
        })
        .map(|(address, options)| {
            (
                address.clone(),
                pingclair_core::config::ListenerOptions {
                    expected_underscore_headers: options.expected_underscore_headers.clone(),
                    proxy_protocol: options.proxy_protocol,
                    http3: options.http3,
                    trusted_proxies: options.trusted_proxies.clone(),
                    trusted_proxy_sources: options.trusted_proxy_sources.clone(),
                    client_ip_headers: options.client_ip_headers.clone(),
                },
            )
        })
        .collect();

    Ok(())
}

/// 🗜️ Lowers the `encode` directive into the runtime's coding preference list.
///
/// 🎯 This function is where a Pingclairfile decides whether a site compresses
/// at all, and it is the only place that decides it. A site with no `encode`
/// directive gets no codings, which is what Caddy does; the file servers
/// underneath then have their own `compress` flag lowered to match by
/// [`apply_site_compression`]. The alternative — defaulting to gzip here and
/// letting each file server keep its own `compress: true` — is how a site whose
/// Caddyfile says nothing about compression came to answer
/// `Content-Encoding: gzip`, which is the divergence this function now closes.
///
/// 📌 The JSON configuration keeps its own default. `ServerConfig::encodings`
/// still falls back to gzip when the field is absent, because a `0.1.7`
/// document predates the field and must keep behaving the way it was written.
/// The two entry points are allowed to differ: a Pingclairfile is read by a
/// person who can see the `encode` directive, a stored JSON document is not.
///
/// The grammar accepts `br` because Caddyfiles in the wild write it, but the
/// reverse-proxy body filter has no streaming Brotli encoder. Rejecting it
/// here is deliberate: the alternative is to drop it from the list and quietly
/// serve gzip, which looks identical in a smoke test and is only discovered
/// much later, from a `Content-Encoding` that was never asked for.
fn compile_encodings(server: &ServerBlock) -> CompileResult<Vec<CoreEncoding>> {
    let Some(algos) = &server.compress else {
        return Ok(Vec::new());
    };

    let mut encodings = Vec::with_capacity(algos.len());
    for algo in algos {
        encodings.push(match algo {
            CompressionAlgo::Gzip => CoreEncoding::Gzip,
            CompressionAlgo::Zstd => CoreEncoding::Zstd,
            CompressionAlgo::Br => {
                return Err(CompileError::UnsupportedFeature {
                    feature: "`encode br`: Brotli is not implemented for proxied responses; \
                              use `encode zstd gzip`"
                        .to_string(),
                });
            }
        });
    }
    Ok(encodings)
}

/// 🔤 Spells a site name the one way every runtime table keys on it.
///
/// DNS names are case-insensitive and may end in the dot of an absolute name,
/// so `Example.test` and `example.test.` are the same site. The runtime looks
/// names up by what a client sends — lowercase SNI, a canonical `Host` — and a
/// table keyed on the operator's spelling instead never matches: a site written
/// `Example.test` with `tls <cert> <key>` served no certificate at all. Doing
/// it here, once, means no table has to guess which spelling it was given.
///
/// 📌 One dot, not every trailing dot: `example.test..` is not a name, and
/// quietly repairing it would invent a spelling the DNS never had.
fn canonical_site_name(name: &str) -> String {
    pingclair_core::config::normalize_site_name(name).unwrap_or_else(|_| name.to_string())
}

/// 🔤 Canonicalizes a hostname for listener/host collision checks, stripping
/// surrounding IPv6 brackets so `::1` and `[::1]` compare equal.
fn canonical_collision_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(trimmed);
    canonical_site_name(unbracketed).to_ascii_lowercase()
}

/// 🌐 Canonicalizes a listen address for collision checks, bracketing unbracketed
/// IPv6 hosts before `:port` so `::1:8080` and `[::1]:8080` compare equal.
fn canonical_collision_listen(address: &str) -> String {
    let normalized = pingclair_core::config::normalize_listen_addr(address.trim());
    if normalized.parse::<std::net::Ipv6Addr>().is_ok() {
        return normalized;
    }
    if let Some((host, port)) = normalized.rsplit_once(':')
        && !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && let Some(socket_host) = pingclair_core::config::bind_socket_host(host)
    {
        return format!("{socket_host}:{port}");
    }
    normalized
}

fn compile_server(server: &ServerBlock) -> CompileResult<ServerConfig> {
    // 🗜️ Resolved before the routes are built, because the file servers need the
    // answer: `encode off` is the directive that opts a whole server out of
    // response compression, and a file server that compressed anyway made it a
    // setting that compiled and meant nothing.
    let site_encodings = compile_encodings(server)?;
    let mut config = ServerConfig {
        name: Some(canonical_site_name(&server.name)),
        names: server
            .names
            .iter()
            .map(|name| canonical_site_name(name))
            .collect(),
        bind: server.bind.clone(),
        listen: Vec::new(),
        proxy_protocol_listen: Vec::new(),
        plaintext_listen: Vec::new(),
        routes: Vec::new(),
        tls: None,
        log: None,
        log_channels: server.log_channels.clone(),
        named_logs: Vec::new(),
        // 📥 No ceiling by default: the default belongs to the format, and the
        // format applies none. A site that wants one says so with
        // `request_body { max_size … }` or `client_max_body_size`.
        // 📥 No ceiling unless the configuration names one; see
        // `default_body_limit` for the incident behind that.
        client_max_body_size: pingclair_core::config::default_body_limit(),
        limits: pingclair_core::config::ResourceLimitsConfig {
            header_timeout_ms: server.limits.header_timeout_ms,
            body_timeout_ms: server.limits.body_timeout_ms,
            idle_timeout_ms: server.limits.idle_timeout_ms,
            request_timeout_ms: server.limits.request_timeout_ms,
            send_timeout_ms: server.limits.send_timeout_ms,
            max_header_count: server.limits.max_header_count,
            max_header_bytes: server.limits.max_header_bytes,
            max_connections: server.limits.max_connections,
            keepalive_requests: server.limits.keepalive_requests,
            upload_bytes_per_sec: server.limits.upload_bytes_per_sec,
            download_bytes_per_sec: server.limits.download_bytes_per_sec,
            long_connections: pingclair_core::config::LongConnectionLimits {
                idle_timeout_ms: server.limits.long_connections.idle_timeout_ms,
                request_timeout_ms: server.limits.long_connections.request_timeout_ms,
            },
        },
        security: Default::default(),
        gzip_types: if server.gzip_types.is_empty() {
            default_gzip_types()
        } else {
            server.gzip_types.clone()
        },
        encodings: site_encodings,
        encode: server.encode.clone(),
        error_pages: server.error_pages.iter().cloned().collect(),
        error_routes: Vec::new(),
        vars_routes: Vec::new(),
        geoip2_vars: server.geoip2_vars.clone(),
    };

    // Listen addresses
    for listen in &server.listens {
        let addr = if let Some(port) = listen.port {
            format!("{}:{}", listen.host, port)
        } else {
            listen.host.clone()
        };
        if listen.proxy_protocol && !config.proxy_protocol_listen.contains(&addr) {
            config.proxy_protocol_listen.push(addr.clone());
        }
        if listen.force_plaintext && !config.plaintext_listen.contains(&addr) {
            config.plaintext_listen.push(addr.clone());
        }
        config.listen.push(addr);

        // 🔐 Set TLS based on scheme or the conventional HTTPS ports. A bare
        // `:443`/`:8443` listener is HTTPS in Caddy (and in this runtime's
        // `server_requires_tls`), so the compiled config must say so too;
        // otherwise ACME provisioning and the port-80 companion never start.
        if listen.scheme == Scheme::Https || listen.port.is_some_and(|p| matches!(p, 443 | 8443)) {
            config.tls = Some(TlsConfig::default());
        }
    }

    // 🔐 The explicit directive merges with the HTTPS scheme without losing either source.
    if let Some(tls) = &server.tls {
        let mut merged = config.tls.take().unwrap_or_default();
        merged.auto = merged.auto || tls.auto;
        merged.internal = merged.internal || tls.internal;
        if tls.cert.is_some() {
            merged.cert = tls.cert.clone();
        }
        if tls.key.is_some() {
            merged.key = tls.key.clone();
        }
        if tls.acme_email.is_some() {
            merged.acme_email = tls.acme_email.clone();
        }
        if tls.ca.is_some() {
            merged.ca = tls.ca.clone();
        }
        if tls.eab.is_some() {
            merged.eab = tls.eab.clone();
        }
        if !tls.ca_roots.is_empty() {
            merged.ca_roots = tls.ca_roots.clone();
        }
        if tls.preferred_chains.is_some() {
            merged.preferred_chains = tls.preferred_chains.clone();
        }
        if let Some(http3) = tls.http3 {
            merged.http3 = http3;
        }
        if tls.default_sni.is_some() {
            merged.default_sni = tls.default_sni.clone();
        }
        // 🔄 A site's renewal window is its own policy, so it is carried
        // rather than merged with the global one — the two decide different
        // names, and the runtime picks between them by name.
        if tls.renewal_window_ratio.is_some() {
            merged.renewal_window_ratio = tls.renewal_window_ratio;
        }
        if tls.dns_challenge.is_some() {
            merged.dns_challenge = tls.dns_challenge.clone();
        }
        merged.disable_http_challenge = merged.disable_http_challenge || tls.disable_http_challenge;
        merged.disable_tlsalpn_challenge =
            merged.disable_tlsalpn_challenge || tls.disable_tlsalpn_challenge;
        if tls.alt_tlsalpn_port.is_some() {
            merged.alt_tlsalpn_port = tls.alt_tlsalpn_port;
        }
        if tls.client_auth.is_some() {
            merged.client_auth = tls.client_auth.clone();
        }
        // 📧 An ACME email with no certificate management of its own is
        // an instruction to *keep* automatic issuance with that account,
        // not to stop it — `tls you@example.com` and
        // `tls { acme_email you@example.com }` both mean "issue
        // automatically as this account".
        // 📡 A DNS-01 challenge (`tls { dns … }` or its options) and per-site
        // ACME issuer overrides (`ca`, `ca_root`, `preferred_chains`) likewise
        // imply automatic certificate management when neither a manual cert nor
        // `internal` is configured.
        if (merged.acme_email.is_some()
            || merged.ca.is_some()
            || merged.eab.is_some()
            || !merged.ca_roots.is_empty()
            || merged.preferred_chains.is_some()
            || merged.dns_challenge.is_some()
            || merged.disable_http_challenge
            || merged.disable_tlsalpn_challenge
            || merged.alt_tlsalpn_port.is_some())
            && merged.cert.is_none()
            && !merged.internal
        {
            merged.auto = true;
        }
        config.tls = Some(merged);
    }

    // 📍 The `bind` directive names the interface, not a listener. Keeping it
    // separate from `listen` lets the runtime derive 443/80 for a hostname
    // site (e.g. `example.com { bind 127.0.0.1; tls auto }`) instead of a
    // bare `127.0.0.1` being mistaken for a complete listen address.
    config.bind = server.bind.clone();

    // Log configuration
    if let Some(log) = &server.log {
        config.log = Some(compile_log(&log.inner)?);
    }
    config.named_logs = server
        .named_logs
        .iter()
        .map(|log| {
            Ok(NamedLogConfig {
                name: log.inner.name.clone().unwrap_or_default(),
                config: compile_log(&log.inner)?,
            })
        })
        .collect::<CompileResult<Vec<_>>>()?;

    // Routes
    if let Some(routes) = &server.routes {
        for arm in &routes.inner.arms {
            config.routes.extend(compile_route_arm(
                &arm.inner,
                &server.matchers,
                server.root.as_deref(),
            )?);
        }
    }

    // 🚨 Error routes compile like routes: their handlers inherit the named
    // matchers and a document root, so a `file_server` inside `handle_errors`
    // serves the same directory it would have outside — or the block's own
    // `root`, which wins over the site's the way upstream's `{http.vars.root}`
    // does when an error route sets it.
    config.error_routes = server
        .error_routes
        .iter()
        .map(|route| {
            let root = route.root.as_deref().or(server.root.as_deref());
            let mut handlers = route
                .handlers
                .iter()
                .map(|element| compile_handler_element(element, &server.matchers, root))
                .collect::<CompileResult<Vec<_>>>()?;
            // 🤡 The site root used to reach only `templates` here: a bare
            // `file_server` kept its `"."` and served the error page from the
            // process's working directory, whatever `root` the site named.
            for element in &mut handlers {
                if let Some(root) = root {
                    if let Some(matcher) = &mut element.matcher {
                        apply_site_root_to_matcher(matcher, root);
                    }
                    apply_site_root(&mut element.handler, root);
                }
                if config.encodings.is_empty() {
                    apply_site_compression(&mut element.handler);
                }
            }
            Ok(pingclair_core::config::ErrorRouteConfig {
                codes: route.codes.clone(),
                hundreds: route.hundreds.clone(),
                handlers,
            })
        })
        .collect::<CompileResult<Vec<_>>>()?;

    // 🧰 Site-level `vars` rules compile their matchers once, like every
    // other matcher, so request time never re-parses them.
    config.vars_routes = server
        .vars_routes
        .iter()
        .map(|rule| {
            Ok(pingclair_core::config::VarsRule {
                matcher: rule
                    .matcher
                    .as_ref()
                    .map(|matcher| compile_matcher(matcher, &server.matchers, 0))
                    .transpose()?,
                values: rule.values.clone(),
            })
        })
        .collect::<CompileResult<Vec<_>>>()?;

    config.geoip2_vars = server.geoip2_vars.clone();

    // 📂 Hand the `root` directive to every file server that did not name its
    // own root. Caddy's `file_server` takes no root argument; the site root
    // comes from `root`, so a bare `file_server` must inherit it.
    if let Some(site_root) = &server.root {
        for route in &mut config.routes {
            if let Some(matcher) = &mut route.matcher {
                apply_site_root_to_matcher(matcher, site_root);
            }
            apply_site_root(&mut route.handler, site_root);
        }
    }

    // 🚫 The same walk downwards for `encode off`. It only ever lowers the flag:
    // a site that asked for a coding must not have `file_server { compress }`
    // re-enable compression for itself alone, and a `file_server { compress off }`
    // is already false, so raising it would be wrong in the other direction.
    if config.encodings.is_empty() {
        for route in &mut config.routes {
            apply_site_compression(&mut route.handler);
        }
    }

    // Process generic directives for settings like tls, client_max_body_size
    for directive in &server.directives {
        if let Directive::Setting { key, value } = directive {
            match key.as_str() {
                "client_max_body_size" => {
                    if let Expr::Integer(size) = value {
                        config.client_max_body_size = *size as u64;
                    }
                }
                "tls" => {
                    let mut tls = TlsConfig::default();
                    match value {
                        Expr::Ident(id) if id == "auto" => {
                            tls.auto = true;
                        }
                        Expr::Ident(id) if id == "internal" => {
                            tls.internal = true;
                        }
                        Expr::Map(map) => {
                            if let Some(Expr::Bool(b)) = map.get("auto") {
                                tls.auto = *b;
                            }
                            if let Some(Expr::Bool(b)) = map.get("internal") {
                                tls.internal = *b;
                            }
                            if let Some(Expr::String(s)) = map.get("cert") {
                                tls.cert = Some(s.clone());
                            }
                            if let Some(Expr::String(s)) = map.get("key") {
                                tls.key = Some(s.clone());
                            }
                            if let Some(Expr::String(s)) = map.get("acme_email") {
                                tls.acme_email = Some(s.clone());
                            }
                            if let Some(Expr::Bool(b)) = map.get("http3") {
                                tls.http3 = *b;
                            }
                        }
                        _ => {}
                    }
                    config.tls = Some(tls);
                }
                _ => {}
            }
        }
    }

    Ok(config)
}

/// 🚫 Recursively turns off compression on every file server below `handler`.
///
/// 🤡 `encode off` sets the server's coding list to empty and the file server
/// went on gzipping regardless, because its `compress` flag is a separate
/// setting with its own default. The directive compiled, the operator saw
/// `Content-Encoding: gzip`, and nothing anywhere said the two settings were
/// unrelated — the "silently ignoring a setting" shape this repository treats
/// as a defect rather than a preference.
///
/// 📌 `file_server { compress off }` is unaffected: it is already false, and
/// this pass never raises the flag, so a site with a coding still honours a file
/// server that opted out on its own.
fn apply_site_compression(handler: &mut pingclair_core::config::HandlerConfig) {
    use pingclair_core::config::HandlerConfig;
    match handler {
        HandlerConfig::FileServer { compress, .. } => *compress = false,
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                apply_site_compression(&mut element.handler);
            }
        }
        HandlerConfig::TryFiles {
            fallback: Some(fallback),
            ..
        } => apply_site_compression(fallback),
        _ => {}
    }
}

/// 📂 Recursively replaces a file server's default root with the site root.
fn apply_site_root(handler: &mut pingclair_core::config::HandlerConfig, site_root: &str) {
    match handler {
        pingclair_core::config::HandlerConfig::FileServer { root, .. } => {
            if root == "." {
                *root = site_root.to_string();
            }
        }
        // 🧵 The FastCGI transport's document root defaults to the site
        // root, exactly like Caddy's `{http.vars.root}` default.
        pingclair_core::config::HandlerConfig::ReverseProxy(config) => {
            if let Some(fastcgi) = config.fastcgi.as_mut()
                && fastcgi.root.is_none()
            {
                fastcgi.root = Some(site_root.to_string());
            }
        }
        pingclair_core::config::HandlerConfig::Pipeline { handlers }
        | pingclair_core::config::HandlerConfig::FirstMatch { handlers }
        | pingclair_core::config::HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                if let Some(matcher) = &mut element.matcher {
                    apply_site_root_to_matcher(matcher, site_root);
                }
                apply_site_root(&mut element.handler, site_root);
            }
        }
        _ => {}
    }
}

/// 📂 Fills a `file` matcher's root with the site root, recursively.
fn apply_site_root_to_matcher(matcher: &mut pingclair_core::config::Matcher, site_root: &str) {
    match matcher {
        pingclair_core::config::Matcher::File { root, .. } if root.is_none() => {
            *root = Some(site_root.to_string());
        }
        pingclair_core::config::Matcher::And(left, right)
        | pingclair_core::config::Matcher::Or(left, right) => {
            apply_site_root_to_matcher(left, site_root);
            apply_site_root_to_matcher(right, site_root);
        }
        pingclair_core::config::Matcher::Not(inner) => {
            apply_site_root_to_matcher(inner, site_root);
        }
        _ => {}
    }
}

/// 🛡️ Rejects TLS combinations that cannot have deterministic runtime behavior.
/// 🪵 Refuses a server that writes to a log channel nobody declared.
///
/// A typo in `log erors` would otherwise mean the site quietly writes to no
/// channel at all — the shape this project fails closed on everywhere else,
/// and a particularly bad one here: the missing output is the very thing an
/// operator would use to notice something is missing.
/// 🚫 Refuses an `include`/`exclude` pair that cannot mean anything.
///
/// Populating both lists says "this rule, except that exception", so every
/// entry has to be a super- or subspace of one in the other list. A namespace
/// in both is a direct contradiction; one that is neither above nor below
/// anything in the other list is neither a rule nor an exception, and the
/// operator has expressed something that cannot be honoured either way.
///
/// Upstream refuses both at provision time. We refuse them in `validate_config`
/// so a JSON config posted to the Admin API — which never sees the adapter —
/// is held to the same bar.
fn validate_namespace_filter(
    name: &str,
    include: &[String],
    exclude: &[String],
) -> CompileResult<()> {
    if include.is_empty() || exclude.is_empty() {
        return Ok(());
    }
    for allow in include {
        if exclude.iter().any(|deny| deny == allow) {
            return Err(CompileError::InvalidServer {
                message: format!(
                    "log channel `{name}` lists `{allow}` in both include and exclude, \
                     which cannot be both a rule and its own exception"
                ),
            });
        }
    }
    for allow in include {
        let nested = exclude.iter().any(|deny| {
            format!("{allow}.").starts_with(&format!("{deny}."))
                || format!("{deny}.").starts_with(&format!("{allow}."))
        });
        if !nested {
            return Err(CompileError::InvalidServer {
                message: format!(
                    "log channel `{name}` includes `{allow}`, which is neither inside nor \
                     outside any excluded namespace — when both lists are set, each entry \
                     must be a superspace or subspace of one in the other"
                ),
            });
        }
    }
    Ok(())
}

fn validate_log_channels_exist(config: &PingclairConfig) -> CompileResult<()> {
    // 🚫 `hostnames` picks which request hosts reach a logger. A global logger
    // is not attached to a site block, so it has no hosts to pick from and the
    // setting can never take effect. Refusing it here rather than only in the
    // adapter is the point: a JSON config posted to the Admin API does not go
    // through the adapter, and a rule that lives there alone is a rule the
    // Admin API bypasses.
    for (name, logger) in config
        .logging
        .channels
        .iter()
        .map(|(name, logger)| (name.as_str(), logger))
        .chain(config.logging.default.iter().map(|l| ("<default>", l)))
    {
        if !logger.hostnames.is_empty() {
            return Err(CompileError::InvalidServer {
                message: format!(
                    "global log channel `{name}` sets `hostnames`, which only applies to a \
                     site block's own logger — remove it, or declare the logger inside the site"
                ),
            });
        }
        validate_namespace_filter(name, &logger.include, &logger.exclude)?;
    }

    for server in &config.servers {
        for channel in &server.log_channels {
            if !config.logging.channels.contains_key(channel) {
                // 🧭 Upstream `log <name>` names a log *source*: a global
                // logger subscribes to it with `include http.log.access.<name>`.
                // The name is therefore valid even when no channel of that
                // exact name exists.
                let included_elsewhere = config
                    .logging
                    .channels
                    .values()
                    .chain(config.logging.default.iter())
                    .any(|logger| {
                        logger
                            .include
                            .iter()
                            .any(|source| source == &format!("http.log.access.{channel}"))
                    });
                if included_elsewhere {
                    continue;
                }
                let mut known: Vec<&str> =
                    config.logging.channels.keys().map(String::as_str).collect();
                known.sort_unstable();
                let hint = if known.is_empty() {
                    "no channels are declared; add `log <name> { … }` to the global block"
                        .to_string()
                } else {
                    format!("declared channels are: {}", known.join(", "))
                };
                return Err(CompileError::InvalidServer {
                    message: format!(
                        "server `{}` writes to log channel `{channel}`, which is not declared — \
                         {hint}",
                        server.name.as_deref().unwrap_or("_")
                    ),
                });
            }
        }
    }
    Ok(())
}

/// 📏 Refuses a configuration whose routes disagree about the cache ceiling.
///
/// The response store is process-wide — one memory budget shared by every route
/// that enables caching — so there is exactly one ceiling no matter how many
/// places name it. `max_size` nonetheless lives inside the per-route `cache`
/// block, because that is where an operator looks for it.
///
/// That combination has one bad outcome: two routes asking for different
/// ceilings, one of them silently losing. Whichever we picked — first, last,
/// largest — the other operator would have written a number, seen it accepted,
/// and got something else. So the configuration is refused instead, naming both
/// values. A single `cache` block, or several that agree, is unaffected.
fn validate_cache_ceiling_agrees(config: &PingclairConfig) -> CompileResult<()> {
    let mut agreed: Option<(usize, String)> = None;
    for server in &config.servers {
        for route in &server.routes {
            let HandlerConfig::ReverseProxy(proxy) = &route.handler else {
                continue;
            };
            let Some(cache) = &proxy.cache else { continue };
            let here = route.path.clone();
            match &agreed {
                None => agreed = Some((cache.max_size_bytes, here)),
                Some((size, first)) if *size != cache.max_size_bytes => {
                    return Err(CompileError::InvalidServer {
                        message: format!(
                            "cache max_size disagrees between routes: `{first}` asks for {size} \
                             bytes and `{here}` asks for {}. The response cache is one shared \
                             store, so it has one ceiling — make them equal, or omit max_size to \
                             use the default.",
                            cache.max_size_bytes
                        ),
                    });
                }
                Some(_) => {}
            }
        }
    }
    Ok(())
}

/// 🧭 Applies the global options that the Caddyfile adapter normally lowers
/// into each site.
///
/// The DSL compiler writes `local_certs`, global `dns`/`acme_dns` and
/// `tls_resolvers` into every relevant site before `validate_config` runs. A
/// JSON document (including one posted to the Admin API) never passes through
/// that lowering, so those options were accepted, serialized, and then read by
/// nobody. Applying them here, in the shared compiler crate, is what makes the
/// two loaders mean the same thing.
///
/// Idempotent: a DSL-produced document already has the per-site fields, and
/// the branches below only fill absent ones or replace an automatic public
/// policy with the local authority.
pub fn normalize_global_options(config: &mut PingclairConfig) {
    let local_certs = config.global.local_certs;
    let acme_provider = config
        .global
        .acme_dns
        .as_ref()
        .and_then(|provider| provider.clone())
        .or_else(|| config.global.dns.clone());
    let resolvers = config.global.tls_resolvers.clone();
    let auto_https_off = config.global.auto_https == pingclair_core::config::AutoHttpsMode::Off;

    for server in &mut config.servers {
        // 📧📡 A JSON document that sets an ACME email or DNS-01 challenge
        // without an explicit `"auto": true` asks for automatic issuance the
        // same way a Pingclairfile `tls { dns … }` or `tls { acme_email … }`
        // block does.
        if let Some(tls) = server.tls.as_mut()
            && !tls.internal
            && tls.cert.is_none()
            && (tls.acme_email.is_some() || tls.dns_challenge.is_some())
        {
            tls.auto = true;
        }
        if local_certs
            && let Some(tls) = server.tls.as_mut()
            && tls.auto
            && !tls.internal
            && tls.cert.is_none()
            && tls.key.is_none()
            && tls.dns_challenge.is_none()
            && tls.acme_email.is_none()
        {
            // 🔐 Same effect as a site-level `tls internal`: default
            // automation uses the persistent local authority instead of
            // sending an internal name to a public CA.
            tls.auto = false;
            tls.internal = true;
        }
        // 🌐 `acme_dns` (and the provider it inherits from `dns`) switches
        // automatic sites onto DNS-01. The provider is cloned because the
        // same provider may be shared by several sites.
        if !auto_https_off
            && let Some(provider) = acme_provider.clone()
            && let Some(tls) = server.tls.as_mut()
            && tls.auto
            && tls.dns_challenge.is_none()
        {
            tls.dns_challenge = Some(pingclair_core::config::DnsChallengeConfig {
                provider: Some(provider),
                resolvers: resolvers.clone(),
                ..Default::default()
            });
        } else if !resolvers.is_empty()
            && let Some(challenge) = server
                .tls
                .as_mut()
                .and_then(|tls| tls.dns_challenge.as_mut())
            && challenge.resolvers.is_empty()
        {
            challenge.resolvers = resolvers.clone();
        }
    }

    // 🌍 Mirror the Caddyfile compiler's canonical A-label normalization on
    // JSON/Admin/multi-file configurations before shared validation runs.
    crate::domains::normalize(config);
}

/// 🚫 Refuses handlers this build can parse but cannot serve.
///
/// `acme_server` is deliberately accepted by `validate_config`: the Caddyfile
/// adapter must translate and round-trip the document, and a unit test pins
/// the "valid configuration, refused at startup" distinction. The Admin API
/// is different — it reports a live mutation as successful — so it calls this
/// check before publishing instead of answering 200 and failing only when a
/// request or restart reaches the handler.
pub fn refuse_unservable_handlers(config: &PingclairConfig) -> CompileResult<()> {
    fn walk(handler: &HandlerConfig) -> bool {
        match handler {
            HandlerConfig::AcmeServer(_) => true,
            HandlerConfig::Pipeline { handlers }
            | HandlerConfig::FirstMatch { handlers }
            | HandlerConfig::HandlePath { handlers, .. } => {
                handlers.iter().any(|element| walk(&element.handler))
            }
            HandlerConfig::HandleErrors { errors } => errors.values().flatten().any(walk),
            HandlerConfig::TryFiles { fallback, .. } => fallback.as_deref().is_some_and(walk),
            HandlerConfig::Intercept { handlers } => {
                handlers.iter().flat_map(|entry| &entry.handlers).any(walk)
            }
            _ => false,
        }
    }
    for server in &config.servers {
        if server.routes.iter().any(|route| walk(&route.handler))
            || server
                .error_routes
                .iter()
                .flat_map(|route| &route.handlers)
                .any(|element| walk(&element.handler))
        {
            return Err(CompileError::InvalidRoute {
                message: "handler `acme_server` is not implemented in this build; Pingclair \
                          does not act as a certificate authority issuing to other clients"
                    .to_string(),
            });
        }
    }
    Ok(())
}

/// 🔐 Every request header a `jwt` handler reads its token from.
///
/// The access logger needs this set before the first request: `from_header`
/// accepts any name, so `X-Assertion` carries a credential without looking
/// like one to the suffix heuristic. The walk mirrors `refuse_unservable_handlers`
/// because the handler tree is the same shape.
pub fn jwt_token_headers(config: &PingclairConfig) -> Vec<String> {
    fn walk(handler: &HandlerConfig, out: &mut Vec<String>) {
        match handler {
            HandlerConfig::Jwt(jwt) => out.push(jwt.from_header.clone()),
            HandlerConfig::Pipeline { handlers }
            | HandlerConfig::FirstMatch { handlers }
            | HandlerConfig::HandlePath { handlers, .. } => {
                for element in handlers {
                    walk(&element.handler, out);
                }
            }
            HandlerConfig::HandleErrors { errors } => {
                for handler in errors.values().flatten() {
                    walk(handler, out);
                }
            }
            HandlerConfig::TryFiles { fallback, .. } => {
                if let Some(fallback) = fallback.as_deref() {
                    walk(fallback, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for server in &config.servers {
        for route in &server.routes {
            walk(&route.handler, &mut out);
        }
        for route in &server.error_routes {
            for element in &route.handlers {
                walk(&element.handler, &mut out);
            }
        }
    }
    out
}

// 📡 DNS-01 providers and challenge settings are validated in `crate::dns_providers`.

/// 🔑 Validates an ACME External Account Binding config across both
/// Pingclairfile and Admin JSON `/load` paths without echoing `mac_key`.
fn validate_acme_eab(
    field: &str,
    eab: &pingclair_core::config::AcmeEabConfig,
) -> CompileResult<()> {
    if eab.key_id.trim().is_empty() {
        return Err(CompileError::InvalidServer {
            message: format!("`{field}.key_id` must not be empty"),
        });
    }
    if eab.mac_key.expose() == pingclair_core::config::SecretString::REDACTED {
        return Err(CompileError::InvalidServer {
            message: format!(
                "`{field}.mac_key` cannot be the redacted placeholder `{}`",
                pingclair_core::config::SecretString::REDACTED
            ),
        });
    }
    if let Err(reason) = eab.decode_mac_key() {
        return Err(CompileError::InvalidServer {
            message: format!("`{field}.mac_key` {reason}"),
        });
    }
    Ok(())
}

/// 🏛️ Validates global and per-site ACME issuer options across both the
/// Pingclairfile and Admin JSON `/load` paths.
fn validate_acme_issuer_options(config: &PingclairConfig) -> CompileResult<()> {
    if let Some(url) = config.global.acme_ca.as_deref() {
        validate_acme_directory_url("acme_ca", url)?;
    }
    if let Some(eab) = &config.global.acme_eab {
        validate_acme_eab("acme_eab", eab)?;
    }
    if let Some(root) = config.global.acme_ca_root.as_deref() {
        validate_ca_root_path("acme_ca_root", root)?;
    }
    if let Some(preference) = &config.global.preferred_chains {
        validate_preferred_chains_value("preferred_chains", preference)?;
    }

    type EffectiveIssuer<'a> = (
        &'a str,
        Option<&'a pingclair_core::config::AcmeEabConfig>,
        Vec<&'a str>,
        Option<&'a str>,
        Option<&'a pingclair_core::config::PreferredChains>,
        bool,
        bool,
        Option<u16>,
    );
    const LETS_ENCRYPT_PRODUCTION_DIRECTORY: &str =
        "https://acme-v02.api.letsencrypt.org/directory";
    let ignore_loaded =
        config.global.auto_https == pingclair_core::config::AutoHttpsMode::IgnoreLoadedCerts;
    let mut issuers_by_host: std::collections::HashMap<String, EffectiveIssuer<'_>> =
        std::collections::HashMap::new();

    for server in &config.servers {
        let Some(tls) = &server.tls else {
            continue;
        };
        if let Some(url) = tls.ca.as_deref() {
            validate_acme_directory_url("tls.ca", url)?;
        }
        if let Some(eab) = &tls.eab {
            validate_acme_eab("tls.eab", eab)?;
        }
        for root in &tls.ca_roots {
            validate_ca_root_path("tls.ca_roots", root)?;
        }
        if let Some(preference) = &tls.preferred_chains {
            validate_preferred_chains_value("tls.preferred_chains", preference)?;
        }
        if tls.alt_tlsalpn_port == Some(0) {
            return Err(CompileError::InvalidServer {
                message: "`tls.alt_tlsalpn_port` must be between 1 and 65535".to_string(),
            });
        }
        if tls.disable_http_challenge
            && tls.disable_tlsalpn_challenge
            && tls.dns_challenge.is_none()
        {
            return Err(CompileError::InvalidServer {
                message: "cannot disable both HTTP-01 (`disable_http_challenge`) and \
                          TLS-ALPN-01 (`disable_tlsalpn_challenge`) without configuring DNS-01"
                    .to_string(),
            });
        }
        if tls.internal
            && (tls.ca.is_some()
                || tls.eab.is_some()
                || !tls.ca_roots.is_empty()
                || tls.preferred_chains.is_some()
                || tls.acme_email.is_some()
                || tls.dns_challenge.is_some()
                || tls.disable_http_challenge
                || tls.disable_tlsalpn_challenge
                || tls.alt_tlsalpn_port.is_some())
        {
            return Err(CompileError::InvalidServer {
                message: "`tls.internal` cannot be combined with ACME issuer options \
                          (`ca`, `eab`, `ca_roots`, `preferred_chains`, `acme_email`, \
                          `dns_challenge`, `disable_http_challenge`, `disable_tlsalpn_challenge`, \
                          or `alt_tlsalpn_port`)"
                    .to_string(),
            });
        }

        let uses_public_acme = if tls.internal {
            false
        } else if ignore_loaded {
            tls.auto || tls.cert.is_some()
        } else {
            tls.auto && tls.cert.is_none()
        };
        if !uses_public_acme {
            continue;
        }
        let effective_ca = tls
            .ca
            .as_deref()
            .or(config.global.acme_ca.as_deref())
            .unwrap_or(LETS_ENCRYPT_PRODUCTION_DIRECTORY);
        // Only inherit `global.acme_ca_root` and `global.acme_eab` when the
        // site stays on the global ACME directory; overriding `tls.ca` to
        // another authority without `ca_root`/`eab` uses WebPKI roots and no EAB.
        let overrides_global_ca =
            tls.ca.is_some() && tls.ca.as_deref() != config.global.acme_ca.as_deref();
        let effective_eab = if tls.eab.is_some() {
            tls.eab.as_ref()
        } else if overrides_global_ca {
            None
        } else {
            config.global.acme_eab.as_ref()
        };
        let mut effective_roots: Vec<&str> = if !tls.ca_roots.is_empty() {
            tls.ca_roots.iter().map(String::as_str).collect()
        } else if overrides_global_ca {
            Vec::new()
        } else {
            config.global.acme_ca_root.as_deref().into_iter().collect()
        };
        effective_roots.sort_unstable();
        effective_roots.dedup();
        let effective_email = tls.acme_email.as_deref().or(config.global.email.as_deref());
        let effective_chains = tls
            .preferred_chains
            .as_ref()
            .or(config.global.preferred_chains.as_ref());
        let candidate: EffectiveIssuer<'_> = (
            effective_ca,
            effective_eab,
            effective_roots,
            effective_email,
            effective_chains,
            tls.disable_http_challenge,
            tls.disable_tlsalpn_challenge,
            tls.alt_tlsalpn_port,
        );
        for name in server.site_names() {
            if !pingclair_core::config::is_valid_public_issuance_name(name) {
                continue;
            }
            let key = name.trim_end_matches('.').to_ascii_lowercase();
            if let Some(existing) = issuers_by_host.get(&key) {
                if existing != &candidate {
                    return Err(CompileError::InvalidServer {
                        message: format!(
                            "site `{key}` has conflicting ACME issuer settings across server blocks"
                        ),
                    });
                }
            } else {
                issuers_by_host.insert(key, candidate.clone());
            }
        }
    }
    Ok(())
}

/// 🔐 Ensures an ACME directory URL is strictly HTTPS, credential-free, and maps
/// to a safe issuer storage key without traversal segments.
fn validate_acme_directory_url(field: &str, raw: &str) -> CompileResult<()> {
    if raw.trim().is_empty()
        || raw
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\0')
    {
        return Err(CompileError::InvalidServer {
            message: format!(
                "`{field}` must be a valid HTTPS URL without whitespace or control characters"
            ),
        });
    }
    let uri: http::Uri = raw.parse().map_err(|error| CompileError::InvalidServer {
        message: format!("`{field}` is not a valid URL: {error}"),
    })?;
    if uri.scheme_str() != Some("https") {
        return Err(CompileError::InvalidServer {
            message: format!("`{field}` must use the `https://` scheme"),
        });
    }
    let Some(authority) = uri.authority() else {
        return Err(CompileError::InvalidServer {
            message: format!("`{field}` must include a host"),
        });
    };
    if authority.host().is_empty() {
        return Err(CompileError::InvalidServer {
            message: format!("`{field}` must include a host"),
        });
    }
    if authority.as_str().contains('@') {
        return Err(CompileError::InvalidServer {
            message: format!("`{field}` must not embed userinfo credentials"),
        });
    }
    if uri.query().is_some() || raw.contains('#') {
        return Err(CompileError::InvalidServer {
            message: format!("`{field}` must not contain a query string or fragment"),
        });
    }
    let host_port = authority.as_str();
    let replaced_path = uri.path().replace(['/', '\\'], "-");
    let trimmed_path = replaced_path.trim_matches('-');
    let key_input = if trimmed_path.is_empty() {
        host_port.to_string()
    } else {
        format!("{host_port}-{trimmed_path}")
    };
    // Match `pingclair_tls::cert_store::storage_safe_key` + `validated_safe_key`
    // so URLs like `https://acme.test/.!./directory` fail during `validate_config`.
    let key = sanitize_issuer_storage_key(&key_input);
    if key.is_empty() || key == "." || key == ".." || key.contains("..") {
        return Err(CompileError::InvalidServer {
            message: format!("`{field}` does not produce a safe issuer storage key"),
        });
    }
    Ok(())
}

/// 🧭 Mirrors `pingclair_tls::cert_store::storage_safe_key` so config validation
/// refuses every directory URL that the certificate/account store would reject.
fn sanitize_issuer_storage_key(input: &str) -> String {
    let lowered = input.trim().to_lowercase();
    let bytes = lowered.as_bytes();
    let mut output = String::with_capacity(lowered.len());
    let mut index = 0;

    while index < bytes.len() {
        let rest = &lowered[index..];
        if rest.starts_with("..") {
            index += 2;
        } else if rest.starts_with(' ') {
            output.push('_');
            index += 1;
        } else if rest.starts_with('+') {
            output.push_str("_plus_");
            index += 1;
        } else if rest.starts_with('*') {
            output.push_str("wildcard_");
            index += 1;
        } else if rest.starts_with(':') {
            output.push('-');
            index += 1;
        } else {
            let ch = rest.chars().next().expect("index is on a UTF-8 boundary");
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '@' | '.' | '-') {
                output.push(ch);
            }
            index += ch.len_utf8();
        }
    }

    output
}

/// 🔐 Ensures a CA root bundle path is non-empty and contains no NUL bytes.
fn validate_ca_root_path(field: &str, raw: &str) -> CompileResult<()> {
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(CompileError::InvalidServer {
            message: format!("`{field}` must be a non-empty PEM file path without NUL bytes"),
        });
    }
    Ok(())
}

/// 🔗 Ensures common-name lists inside `preferred_chains` are non-empty and NUL-free.
fn validate_preferred_chains_value(
    field: &str,
    preference: &pingclair_core::config::PreferredChains,
) -> CompileResult<()> {
    use pingclair_core::config::PreferredChains;
    match preference {
        PreferredChains::Smallest => Ok(()),
        PreferredChains::AnyCommonName(names) | PreferredChains::RootCommonName(names) => {
            if names.is_empty()
                || names
                    .iter()
                    .any(|name| name.trim().is_empty() || name.contains('\0'))
            {
                return Err(CompileError::InvalidServer {
                    message: format!(
                        "`{field}` must list at least one non-empty common name without NUL bytes"
                    ),
                });
            }
            Ok(())
        }
    }
}

/// 🗄️ Validates global TLS storage settings for both Pingclairfile and Admin
/// JSON `/load` configurations.
fn validate_global_storage(config: &PingclairConfig) -> CompileResult<()> {
    if config.global.storage_path.is_some() && config.global.storage.is_some() {
        return Err(CompileError::InvalidServer {
            message: "`storage_path` and `storage` cannot both be set".to_string(),
        });
    }
    let Some(storage) = &config.global.storage else {
        return Ok(());
    };
    match storage {
        pingclair_core::config::TlsStorageConfig::FileSystem(fs) => {
            if fs.root.trim().is_empty() || fs.root.contains('\0') {
                return Err(CompileError::InvalidServer {
                    message:
                        "`storage file_system` root must be a non-empty path without NUL bytes"
                            .to_string(),
                });
            }
        }
        pingclair_core::config::TlsStorageConfig::S3(s3) => {
            let bucket = s3.bucket.trim();
            if bucket.is_empty() || bucket.contains('/') || bucket.contains('\\') {
                return Err(CompileError::InvalidServer {
                    message: "`storage s3` bucket must be a non-empty name without slashes"
                        .to_string(),
                });
            }
            if let Some(region) = s3.region.as_deref()
                && region.trim().is_empty()
            {
                return Err(CompileError::InvalidServer {
                    message: "`storage s3` region must not be empty".to_string(),
                });
            }
            if let Some(prefix) = s3.prefix.as_deref()
                && !is_valid_storage_prefix(prefix)
            {
                return Err(CompileError::InvalidServer {
                    message: "`storage s3` prefix is invalid (no NUL, backslash, empty/`.`/`..` segments, or `locks/`)"
                        .to_string(),
                });
            }
            if let Some(ca_root) = s3.ca_root.as_deref()
                && (ca_root.trim().is_empty() || ca_root.contains('\0'))
            {
                return Err(CompileError::InvalidServer {
                    message: "`storage s3` ca_root must be a non-empty path without NUL bytes"
                        .to_string(),
                });
            }
            if let Some(timeout_secs) = s3.timeout_secs
                && timeout_secs == 0
            {
                return Err(CompileError::InvalidServer {
                    message: "`storage s3` timeout must be greater than zero".to_string(),
                });
            }
            if let Some(endpoint) = s3.endpoint.as_deref() {
                let trimmed = endpoint.trim();
                if trimmed.is_empty() || trimmed.contains('?') || trimmed.contains('#') {
                    return Err(CompileError::InvalidServer {
                        message: "`storage s3` endpoint must be a non-empty URL without query or fragment".to_string(),
                    });
                }
                let lower = trimmed.to_ascii_lowercase();
                if lower.starts_with("https://") && s3.insecure {
                    return Err(CompileError::InvalidServer {
                        message: "`storage s3` `insecure` cannot be combined with an `https://` endpoint; use `ca_root` for private CAs".to_string(),
                    });
                }
                if lower.starts_with("http://") {
                    let rest = &trimmed[7..];
                    let authority = rest.split('/').next().unwrap_or("");
                    if authority.contains('@') {
                        return Err(CompileError::InvalidServer {
                            message: "`storage s3` endpoint must not embed credentials".to_string(),
                        });
                    }
                    let host = if let Some(after) = authority.strip_prefix('[') {
                        after.split(']').next().unwrap_or("")
                    } else {
                        authority.rsplit_once(':').map_or(authority, |(h, _)| h)
                    };
                    let loopback = host.eq_ignore_ascii_case("localhost")
                        || host
                            .parse::<std::net::IpAddr>()
                            .is_ok_and(|ip| ip.is_loopback());
                    if !loopback && !s3.insecure {
                        return Err(CompileError::InvalidServer {
                            message: "`storage s3` non-loopback `http://` endpoint requires `insecure true`".to_string(),
                        });
                    }
                } else if lower.starts_with("https://") {
                    let rest = &trimmed[8..];
                    let authority = rest.split('/').next().unwrap_or("");
                    if authority.contains('@') {
                        return Err(CompileError::InvalidServer {
                            message: "`storage s3` endpoint must not embed credentials".to_string(),
                        });
                    }
                } else if lower.contains("://") {
                    return Err(CompileError::InvalidServer {
                        message: "`storage s3` endpoint scheme must be `http://` or `https://`"
                            .to_string(),
                    });
                } else if s3.insecure {
                    return Err(CompileError::InvalidServer {
                        message: "`storage s3` `insecure` cannot be used with a schemeless endpoint (which defaults to `https://`)".to_string(),
                    });
                }
            } else if s3.insecure {
                return Err(CompileError::InvalidServer {
                    message:
                        "`storage s3` `insecure` only applies to plaintext `http://` endpoints"
                            .to_string(),
                });
            }
            let has_access = s3
                .access_key
                .as_ref()
                .is_some_and(|s| !s.expose().trim().is_empty());
            let has_secret = s3
                .secret_key
                .as_ref()
                .is_some_and(|s| !s.expose().trim().is_empty());
            if has_access != has_secret {
                return Err(CompileError::InvalidServer {
                    message: "`storage s3` requires both `access_key` and `secret_key` when either is set".to_string(),
                });
            }
        }
        pingclair_core::config::TlsStorageConfig::Redis(redis) => {
            if redis.address.is_some() && (redis.host.is_some() || redis.port.is_some()) {
                return Err(CompileError::InvalidServer {
                    message: "`storage redis` cannot set both `address` and `host`/`port`"
                        .to_string(),
                });
            }
            let addr = if let Some(raw) = redis.address.as_deref() {
                raw.trim().to_string()
            } else {
                let host = redis.host.as_deref().unwrap_or("127.0.0.1").trim();
                let port = redis.port.unwrap_or(6379);
                if port == 0 {
                    return Err(CompileError::InvalidServer {
                        message: "`storage redis` port must not be 0".to_string(),
                    });
                }
                if host.contains(':') && !host.starts_with('[') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                }
            };
            if addr.is_empty() || addr.contains('\0') || addr.contains(' ') {
                return Err(CompileError::InvalidServer {
                    message: "`storage redis` address must be a valid `host:port`".to_string(),
                });
            }
            let has_port = if let Some(after) = addr.strip_prefix('[') {
                after
                    .split_once("]:")
                    .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok_and(|n| n > 0))
            } else {
                addr.rsplit_once(':').is_some_and(|(h, p)| {
                    !h.is_empty() && !h.contains(':') && p.parse::<u16>().is_ok_and(|n| n > 0)
                })
            };
            if !has_port {
                return Err(CompileError::InvalidServer {
                    message: format!("`storage redis` address `{addr}` must be `host:port`"),
                });
            }
            if let Some(prefix) = redis.prefix.as_deref()
                && !is_valid_storage_prefix(prefix)
            {
                return Err(CompileError::InvalidServer {
                    message: "`storage redis` prefix is invalid (no NUL, backslash, empty/`.`/`..` segments, or `locks/`)"
                        .to_string(),
                });
            }
            if redis.username.as_deref().is_some_and(|u| !u.is_empty())
                && redis
                    .password
                    .as_ref()
                    .is_none_or(|p| p.expose().is_empty())
            {
                return Err(CompileError::InvalidServer {
                    message: "`storage redis` `username` requires a non-empty `password`"
                        .to_string(),
                });
            }
            if redis.tls_ca_root.is_some() && !redis.tls_enabled {
                return Err(CompileError::InvalidServer {
                    message: "`storage redis` `tls_ca_root` requires `tls_enabled true`"
                        .to_string(),
                });
            }
            if let Some(ca_root) = redis.tls_ca_root.as_deref()
                && (ca_root.trim().is_empty() || ca_root.contains('\0'))
            {
                return Err(CompileError::InvalidServer {
                    message:
                        "`storage redis` tls_ca_root must be a non-empty path without NUL bytes"
                            .to_string(),
                });
            }
            if let Some(timeout_secs) = redis.timeout_secs
                && timeout_secs == 0
            {
                return Err(CompileError::InvalidServer {
                    message: "`storage redis` timeout must be greater than zero".to_string(),
                });
            }
        }
    }
    Ok(())
}

fn is_valid_storage_prefix(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.contains('\0')
        || trimmed.contains('\\')
        || trimmed == "locks"
        || trimmed.starts_with("locks/")
    {
        return false;
    }
    trimmed
        .split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// 📤 Validates the global `cert_export_dir` option for both Pingclairfile and
/// Admin JSON `/load` configurations. When `storage_path` is unset, overlap
/// with `$PINGCLAIR_TLS_STORE` or the platform default store is checked at
/// startup inside `pingclair/src/run/certificates.rs`.
fn validate_cert_export_dir(config: &PingclairConfig) -> CompileResult<()> {
    let Some(raw_export) = config.global.cert_export_dir.as_deref() else {
        return Ok(());
    };
    if raw_export.trim().is_empty() || raw_export.contains('\0') {
        return Err(CompileError::InvalidServer {
            message: "`cert_export_dir` must be a non-empty directory path without NUL bytes"
                .to_string(),
        });
    }
    let raw_store = match (
        config.global.storage_path.as_deref(),
        config.global.storage.as_ref(),
    ) {
        (Some(path), None) => Some(path),
        (None, Some(pingclair_core::config::TlsStorageConfig::FileSystem(fs))) => {
            Some(fs.root.as_str())
        }
        (None, Some(_)) | (None, None) => None,
        (Some(_), Some(_)) => {
            return Err(CompileError::InvalidServer {
                message: "`storage_path` and `storage` cannot both be set".to_string(),
            });
        }
    };
    let Some(raw_store) = raw_store else {
        return Ok(());
    };
    if raw_store.trim().is_empty() || raw_store.contains('\0') {
        return Ok(());
    }
    let export_path = normalize_lexical_path(std::path::Path::new(raw_export));
    let store_path = normalize_lexical_path(std::path::Path::new(raw_store));
    let conflicts = export_path == store_path
        || store_path.starts_with(&export_path)
        || ["certificates", "pki", "acme"]
            .into_iter()
            .any(|subdir| export_path.starts_with(store_path.join(subdir)));
    if conflicts {
        return Err(CompileError::InvalidServer {
            message: format!(
                "`cert_export_dir` ({raw_export}) must be separate from `storage file_system` \
                 ({raw_store}) and its internal `certificates`, `pki`, and `acme` directories"
            ),
        });
    }
    Ok(())
}

/// 🧭 Normalizes `.` and `..` components without touching the filesystem so
/// overlap checks work identically during `validate` and Admin `/load`.
fn normalize_lexical_path(path: &std::path::Path) -> std::path::PathBuf {
    use std::path::Component;
    let mut normalized = std::path::PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                // 🛡️ Never pop `RootDir` or a Windows prefix; `/../srv/store`
                // stays rooted at `/srv/store` rather than becoming relative.
                match normalized.components().next_back() {
                    Some(Component::Normal(_)) => {
                        normalized.pop();
                    }
                    Some(Component::RootDir | Component::Prefix(_)) => {}
                    Some(Component::ParentDir | Component::CurDir) | None => {
                        normalized.push(component);
                    }
                }
            }
            other => normalized.push(other),
        }
    }
    normalized
}

pub fn validate_config(config: &PingclairConfig) -> CompileResult<()> {
    // 🚫 A configuration with nothing to serve is refused here, where `run`,
    // `validate`, the Admin `/load` endpoint, and a reload all pass, rather
    // than at startup. The process it used to produce logged a warning and
    // exited 0, which `Restart=on-failure` reads as a clean stop and
    // `restart: unless-stopped` reads as a process to restart forever — the
    // supervisor cannot see the difference between "nothing to do" and "the
    // configuration file was the wrong one".
    if !config.serves_anything() && !config.global.allow_empty {
        return Err(CompileError::InvalidServer {
            message: "configuration serves nothing: it has no HTTP site, no L4 listener, and \
                      no enabled Admin API. A process started from it would exit without ever \
                      listening, which a supervisor cannot tell apart from a successful stop. \
                      Add a site or listener, enable the Admin API, or set `allow_empty` \
                      (global option `{ allow_empty }`) if an idle process is intentional."
                .to_string(),
        });
    }
    crate::domains::validate(config)?;
    crate::layer4::validate(config)?;
    crate::underscore_headers::validate(config)?;
    validate_global_storage(config)?;
    validate_cert_export_dir(config)?;
    validate_global_filesystems(&config.global.filesystems)?;
    let global_geoip2_paths = if let Some(geoip2) = &config.global.geoip2 {
        Some(
            pingclair_core::geoip::validate_geoip2_global_config(geoip2).map_err(|err| {
                CompileError::InvalidServer {
                    message: err.to_string(),
                }
            })?,
        )
    } else {
        None
    };
    for server in &config.servers {
        pingclair_core::server::Router::validate_paths(&server.routes).map_err(|error| {
            CompileError::InvalidRoute {
                message: format!("cannot compile route paths: {error}"),
            }
        })?;
        if !(1..=9).contains(&server.encode.gzip_level) {
            return Err(CompileError::InvalidServer {
                message: "encode gzip level must be between 1 and 9".into(),
            });
        }
    }
    for server in &config.servers {
        if let Some(matcher) = &server.encode.matcher {
            for name in matcher.headers.keys() {
                if http::HeaderName::from_bytes(name.strip_prefix('!').unwrap_or(name).as_bytes())
                    .is_err()
                {
                    return Err(CompileError::InvalidServer {
                        message: format!("encode match has an invalid header name `{name}`"),
                    });
                }
            }
        }
    }
    // 🚫 `{remote_ip}` is refused wherever it appears (see that module).
    crate::retired_placeholders::refuse_retired_placeholders(config)?;
    // 💬 Compiled text segments: error sources only inside error routes, and
    // no segments in the stages that resolve without a request.
    crate::typed_text::validate(config)?;
    // 🛡️ Both lists are refused here rather than at listener setup, so
    // `pingclair validate`, the Admin `/load` endpoint and a reload all reject
    // a bad entry. `blocked_ips` used to be checked by nobody: the listener
    // logged a warning and dropped the entry, so a typo in a block list
    // silently let the address it meant to block through.
    let network_lists = [
        ("trusted_proxies", &config.global.trusted_proxies),
        ("blocked_ips", &config.global.blocked_ips),
    ];
    for (option, rules) in network_lists {
        for rule in rules {
            if rule.parse::<ipnet::IpNet>().is_err() && rule.parse::<std::net::IpAddr>().is_err() {
                return Err(CompileError::InvalidServer {
                    message: format!("{option} contains invalid IP or CIDR `{rule}`"),
                });
            }
        }
    }
    let mut cloudflare_schedule: Option<(u64, u64)> = None;
    let mut record_source =
        |source: &pingclair_core::config::TrustedProxySource| -> CompileResult<()> {
            validate_trusted_proxy_source(source)?;
            match source {
                pingclair_core::config::TrustedProxySource::Cloudflare {
                    interval_ms,
                    timeout_ms,
                } => {
                    let schedule = (*interval_ms, *timeout_ms);
                    if let Some(previous) = cloudflare_schedule {
                        if previous != schedule {
                            return Err(CompileError::InvalidServer {
                                message: "conflicting trusted_proxies cloudflare schedules across scopes; use one shared interval and timeout".to_string(),
                            });
                        }
                    } else {
                        cloudflare_schedule = Some(schedule);
                    }
                }
            }
            Ok(())
        };
    for source in &config.global.trusted_proxy_sources {
        record_source(source)?;
    }
    for (address, options) in &config.global.listener_options {
        if let Some(rules) = &options.trusted_proxies {
            for rule in rules {
                if rule.parse::<ipnet::IpNet>().is_err()
                    && rule.parse::<std::net::IpAddr>().is_err()
                {
                    return Err(CompileError::InvalidServer {
                        message: format!(
                            "trusted_proxies for listener `{address}` contains invalid IP or CIDR `{rule}`"
                        ),
                    });
                }
            }
        }
        if let Some(sources) = &options.trusted_proxy_sources {
            for source in sources {
                record_source(source)?;
            }
        }
    }
    for server in &config.layer4 {
        if let Some(pp) = &server.proxy_protocol {
            for source in &pp.trusted_proxy_sources {
                record_source(source)?;
            }
        }
    }
    // 🙈 The admin API masks secrets in what it exports. Posting that export
    // back unchanged would install the placeholder itself as the admin key or
    // the DNS token — a string anyone can read in this source — so it is
    // refused, and the message says to put the real value back.
    let mut providers = [
        config.global.dns.as_ref(),
        config.global.acme_dns.as_ref().and_then(Option::as_ref),
    ]
    .into_iter()
    .chain(config.servers.iter().map(|server| {
        server
            .tls
            .as_ref()
            .and_then(|tls| tls.dns_challenge.as_ref())
            .and_then(|challenge| challenge.provider.as_ref())
    }))
    .flatten();
    let masked = |secret: &pingclair_core::config::SecretString| {
        secret.expose() == pingclair_core::config::SecretString::REDACTED
    };
    if let Some(key) = config
        .admin
        .as_ref()
        .and_then(|admin| admin.api_key.as_ref())
        && key.expose().trim().is_empty()
    {
        return Err(CompileError::InvalidServer {
            message: "admin api_key is empty; an empty key authenticates nothing meaningfully                       and is usually an unset environment variable. Set a real key or remove                       `api_key` to use the loopback-only default."
                .to_string(),
        });
    }
    if config
        .admin
        .as_ref()
        .and_then(|admin| admin.api_key.as_ref())
        .is_some_and(masked)
        || providers.any(|provider| {
            provider.arguments.iter().any(masked)
                || provider.settings.values().any(masked)
                || provider.env.values().any(masked)
        })
        || config.servers.iter().any(|server| {
            server
                .routes
                .iter()
                .any(|route| handler_carries_masked_jwt_secret(&route.handler, &masked))
                || server.error_routes.iter().any(|error_route| {
                    error_route
                        .handlers
                        .iter()
                        .any(|el| handler_carries_masked_jwt_secret(&el.handler, &masked))
                })
        })
    {
        return Err(CompileError::InvalidServer {
            message: format!(
                "a secret is the placeholder `{}` from a masked /config export; \
                 put the real value back before loading this document",
                pingclair_core::config::SecretString::REDACTED
            ),
        });
    }
    // 🛡️ Checked here as well as in the DSL adapter, so a JSON document cannot
    // hand the runtime a header name it would have to drop. A dropped name
    // means the client address quietly comes from a source nobody chose.
    // 📌 An empty global list means "the built-in set"; an empty listener list
    // has no such meaning and would leave that listener with no source at all.
    if config.global.listener_options.values().any(|options| {
        options
            .client_ip_headers
            .as_ref()
            .is_some_and(Vec::is_empty)
    }) {
        return Err(CompileError::InvalidServer {
            message: "client_ip_headers for a listener names no header".into(),
        });
    }
    let header_names = config.global.client_ip_headers.iter().chain(
        config
            .global
            .listener_options
            .values()
            .filter_map(|options| options.client_ip_headers.as_ref())
            .flatten(),
    );
    for name in header_names {
        if http::HeaderName::from_bytes(name.as_bytes()).is_err() {
            return Err(CompileError::InvalidServer {
                message: format!("client_ip_headers contains invalid header name `{name}`"),
            });
        }
    }
    // 🚧 An Admin listen address that cannot be parsed is a typo, and a typo has
    // to be reported here rather than at bind time. It used to reach a
    // `.parse().expect()` on the Admin startup thread: in release, where the
    // profile sets `panic = "abort"`, that is the whole process dying over a
    // setting; in debug it killed only that thread, so the server came up and
    // served traffic with no Admin API and nothing but one panic line to say so.
    // 📌 Only when it is actually going to bind. `admin off` compiles to a
    // disabled block with an empty listen string, which never reaches a socket
    // and must not be judged as though it did.
    if let Some(admin) = &config.admin
        && admin.enabled
    {
        let Some(addr) = pingclair_core::config::parse_listen_addr(&admin.listen) else {
            return Err(CompileError::InvalidServer {
                message: format!(
                    "admin listen address `{}` is not a port or an address and port \
                     (the Admin listener binds a socket, it does not resolve a name)",
                    admin.listen
                ),
            });
        };
        if !addr.ip().is_loopback() && !admin.insecure_allow_plaintext_remote_admin {
            return Err(CompileError::InvalidServer {
                message: format!(
                    "admin listen address `{}` binds a non-loopback address over plaintext HTTP, \
                     which exposes bearer `api_key` credentials and configuration payloads in \
                     transit. Bind loopback (`127.0.0.1:2019` or `[::1]:2019`) and tunnel remote \
                     access over SSH/TLS, or set `insecure_allow_plaintext_remote_admin: true` \
                     explicitly in JSON to opt out.",
                    admin.listen
                ),
            });
        }
    }

    // 🚫 A knob this build cannot honour fails closed **here**, not at startup,
    // which is where `run` used to be the only thing that noticed:
    // `pingclair validate` accepted a document the server would then refuse to
    // start with. `adapt` still converts it — converting and provisioning are
    // different questions, and the corpus that measures adaptation scores this
    // shape — but nothing that has to honour the document accepts it.
    if config.global.metrics_options.otlp {
        return Err(CompileError::InvalidServer {
            message: "`metrics { otlp }` is configured, but this build has no OTLP exporter \
                      — metrics are exposed by scraping only. Remove `otlp`."
                .to_string(),
        });
    }

    // 📡 Built-in DNS providers live in `crate::dns_providers`. Every other
    // unrecognised module name fails closed naming what this build ships,
    // checked on the global options and on every site.
    let global_providers = config
        .global
        .dns
        .iter()
        .chain(config.global.acme_dns.iter().flatten());
    let site_providers = config.servers.iter().filter_map(|server| {
        server
            .tls
            .as_ref()
            .and_then(|tls| tls.dns_challenge.as_ref())
            .and_then(|challenge| challenge.provider.as_ref())
    });
    for provider in global_providers.chain(site_providers) {
        crate::dns_providers::validate_dns_provider(provider)?;
    }
    // 🏛️ Validate global and per-site ACME issuer options (`acme_ca`,
    // `acme_ca_root`, `preferred_chains`, and `tls.{ca,ca_roots,preferred_chains}`)
    // for both Pingclairfile and Admin JSON `/load`.
    validate_acme_issuer_options(config)?;

    // 🚫 One address, as the Pingclairfile adapter insists: each listener sits
    // on one interface, and taking the first of a JSON list would silently
    // drop the rest.
    if let [_, _, ..] = config.global.default_bind.as_slice() {
        return Err(CompileError::InvalidServer {
            message: format!(
                "`default_bind` names {} addresses, and this build binds one. Use one \
                 address, `[::]` for every interface, or a `bind` per site",
                config.global.default_bind.len()
            ),
        });
    }
    // 📍 The listener rules judge the sockets that will exist, which for a
    // JSON document with `bind` are not yet the addresses it spells: two sites
    // can only disagree about one socket once their `bind` has put them on it.
    let bound = pingclair_core::config::bind_listeners(config);
    validate_proxy_protocol_listeners(&bound)?;
    validate_listener_options(&bound)?;
    validate_plaintext_listeners(&bound)?;
    crate::https_port::refuse_plaintext_on_https_port(&bound)?;
    crate::shared_ports::validate_shared_ports(&bound)?;
    // 🚫 A `tls` block on a site that has no TLS listener is a promise the
    // runtime cannot keep. The plaintext companion of a normal HTTPS site is a
    // separate server config with no `tls` block, so this only rejects a site
    // that wrote TLS options and then declared every one of its addresses
    // plaintext (an `http://` address or `tls off`). In particular an
    // `http://` site carrying `client_auth { mode require_and_verify }` used to
    // start with "TLS: disabled" and serve the protected content in the clear.
    for server in &config.servers {
        let claims_client_auth = server
            .tls
            .as_ref()
            .and_then(|tls| tls.client_auth.as_ref())
            .is_some();
        if !claims_client_auth || config.global.http_port == config.global.https_port {
            // ✋ When the two ports are equal, `https_port` validation owns the
            // diagnostic; this check would otherwise describe the same
            // configuration as "plaintext TLS block".
            continue;
        }
        let addresses = server.listen_addresses(config.global.http_port, config.global.https_port);
        // 📌 Fail closed on every listener this server actually binds: if any
        // address is plaintext (declared `http://`/`tls off`, or falling on
        // `http_port` where `requires_tls_on` returns `false`), `client_auth`
        // would be silently skipped on that socket.
        let plaintext_addresses: Vec<String> = addresses
            .iter()
            .filter(|address| {
                !server.requires_tls_on(address, config.global.http_port, config.global.https_port)
            })
            .cloned()
            .collect();
        if plaintext_addresses.is_empty() {
            continue;
        }
        let name = server
            .name
            .as_deref()
            .or_else(|| server.names.first().map(String::as_str))
            .unwrap_or("(unnamed site)");
        return Err(CompileError::InvalidServer {
            message: format!(
                "server `{name}` declares `tls.client_auth`, but listener(s) {} are \
                 plaintext, so mutual TLS would never be enforced there. Move the \
                 plaintext redirect/ACME listener into a separate server block without \
                 `tls.client_auth`, or bind this site only to TLS listeners.",
                plaintext_addresses.join(", ")
            ),
        });
    }

    // 🚫 Two server objects sharing any canonical hostname on the same
    // normalized listener would let the later object silently replace the
    // earlier one's routes and security policy. Check every name in
    // `site_names()` (plus `name` if populated separately) against every
    // bound, normalized listener address.
    {
        use std::collections::HashMap as _HashMap;
        let mut seen: _HashMap<(String, String), (usize, String)> = _HashMap::new();
        for (server_idx, server) in bound.servers.iter().enumerate() {
            let mut listens: Vec<String> = server
                .listen
                .iter()
                .map(|address| canonical_collision_listen(address))
                .collect();
            if listens.is_empty() {
                listens = server
                    .listen_addresses(bound.global.http_port, bound.global.https_port)
                    .into_iter()
                    .map(|address| canonical_collision_listen(&address))
                    .collect();
            }
            for raw_name in server.site_names().iter().chain(server.name.iter()) {
                if raw_name.is_empty() {
                    continue;
                }
                let canonical_host = canonical_collision_host(raw_name);
                if canonical_host.is_empty() {
                    continue;
                }
                for listen in &listens {
                    let key = (listen.clone(), canonical_host.clone());
                    match seen.get(&key) {
                        Some((previous_idx, _)) if *previous_idx == server_idx => {}
                        Some((_, previous_name)) => {
                            return Err(CompileError::InvalidServer {
                                message: format!(
                                    "server `{raw_name}` is declared more than once on listener \
                                     `{listen}` (conflicts with `{previous_name}`); the later \
                                     document would silently replace the earlier one's routes and \
                                     security policy"
                                ),
                            });
                        }
                        None => {
                            seen.insert(key, (server_idx, raw_name.clone()));
                        }
                    }
                }
            }
        }
    }

    validate_cache_ceiling_agrees(config)?;
    validate_log_channels_exist(config)?;
    validate_log_formats(config)?;

    for server in &config.servers {
        let limits = &server.limits;
        let positive_durations = [
            ("header_timeout_ms", limits.header_timeout_ms),
            ("body_timeout_ms", limits.body_timeout_ms),
            ("idle_timeout_ms", limits.idle_timeout_ms),
            ("request_timeout_ms", limits.request_timeout_ms),
        ];
        if let Some((name, _)) = positive_durations
            .into_iter()
            .find(|(_, value)| value.is_some_and(|value| value == 0 || value > 31_536_000_000))
        {
            return Err(CompileError::InvalidServer {
                message: format!("{name} must be between 1 ms and 365 days"),
            });
        }
        for (name, value) in [
            (
                "long_connections.idle_timeout_ms",
                limits.long_connections.idle_timeout_ms,
            ),
            (
                "long_connections.request_timeout_ms",
                limits.long_connections.request_timeout_ms,
            ),
            // 📮 Zero is off here as well: the reference disables its send
            // timeout the same way, and a request-time bound of "never" is a
            // choice the operator is allowed to make.
            ("send_timeout_ms", limits.send_timeout_ms),
        ] {
            if value.is_some_and(|value| value > 31_536_000_000) {
                return Err(CompileError::InvalidServer {
                    message: format!("{name} must be off, zero, or at most 365 days"),
                });
            }
        }
        // 🔢 Zero turns the ceiling off, as it does everywhere else in this
        // project; the reference instead refuses every field at
        // `max_headers 0`, a difference the engineering memory records (#58).
        if limits.max_header_count.is_some_and(|value| value > 4096) {
            return Err(CompileError::InvalidServer {
                message: "max_header_count must be off, zero, or between 1 and 4096".to_string(),
            });
        }
        if limits
            .max_header_bytes
            .is_some_and(|value| value > 1_048_575)
        {
            return Err(CompileError::InvalidServer {
                message: "max_header_bytes must be off, zero, or between 1 and 1048575".to_string(),
            });
        }
        // 🔢 Zero is refused here, not read as "off" the way header ceilings
        // are: a TCP listener refuses it the same way, and the reference has
        // no off switch for its connection ceiling either.
        if limits.max_connections == Some(0) {
            return Err(CompileError::InvalidServer {
                message: "max_connections must be greater than zero".to_string(),
            });
        }
        // 🔁 Zero is refused for the same reason as `max_connections`: the
        // listener-wide value is the smallest bound configured, so a zero
        // read as "unlimited" would silently void every other site's number.
        if limits.keepalive_requests == Some(0) {
            return Err(CompileError::InvalidServer {
                message: "keepalive_requests must be greater than zero".to_string(),
            });
        }
        if limits.upload_bytes_per_sec == Some(0) || limits.download_bytes_per_sec == Some(0) {
            return Err(CompileError::InvalidServer {
                message: "bandwidth limits must be greater than zero".to_string(),
            });
        }

        for route in &server.routes {
            validate_proxy_protection_handler(&route.handler)?;
            validate_basic_auth_credentials(&route.handler)?;
            validate_jwt_handler(&route.handler)?;
            validate_trace_handler(&route.handler)?;
            validate_response_replace_handler(&route.handler)?;
            validate_subrequest_handler(&route.handler)?;
            validate_map_handler(&route.handler)?;
            reject_unimplemented_handler(&route.handler)?;
            if let Some(matcher) = &route.matcher {
                validate_matcher(matcher)?;
            }
            validate_matchers_under(&route.handler)?;
            validate_gated_headers(&route.handler, false)?;
            validate_response_subroute_handlers(&route.handler, false)?;
            validate_fs_references_under(&route.handler, &config.global.filesystems)?;
            // 🚫 CR, LF or NUL in a configured header (see that module).
            crate::header_fields::validate_header_fields(&route.handler)?;
        }
        validate_cache_upstream_header_isolation(&server.routes)?;
        for error_route in &server.error_routes {
            for element in &error_route.handlers {
                validate_proxy_protection_handler(&element.handler)?;
                validate_basic_auth_credentials(&element.handler)?;
                validate_jwt_handler(&element.handler)?;
                validate_trace_handler(&element.handler)?;
                validate_response_replace_handler(&element.handler)?;
                validate_subrequest_handler(&element.handler)?;
                validate_map_handler(&element.handler)?;
                reject_unimplemented_handler(&element.handler)?;
                if let Some(matcher) = &element.matcher {
                    validate_matcher(matcher)?;
                }
                validate_matchers_under(&element.handler)?;
                validate_gated_headers(&element.handler, false)?;
                validate_response_subroute_handlers(&element.handler, false)?;
                validate_fs_references_under(&element.handler, &config.global.filesystems)?;
                crate::header_fields::validate_header_fields(&element.handler)?;
            }
        }
        for rule in &server.vars_routes {
            if let Some(matcher) = &rule.matcher {
                validate_matcher(matcher)?;
            }
            if let Some(fs_name) = rule.values.get("fs") {
                validate_fs_reference(fs_name, &config.global.filesystems, true)?;
            }
        }
        if let Some(vars_cfg) = &server.geoip2_vars {
            let mut effective = vars_cfg.clone();
            if effective.db_paths.is_empty()
                && let Some(paths) = &global_geoip2_paths
            {
                effective.db_paths = paths.clone();
            }
            pingclair_core::geoip::validate_geoip2_vars(&effective).map_err(|err| {
                CompileError::InvalidServer {
                    message: err.to_string(),
                }
            })?;
        }

        let Some(tls) = &server.tls else {
            continue;
        };

        if tls.cert.is_some() != tls.key.is_some() {
            return Err(CompileError::InvalidServer {
                message: "TLS cert and key must be specified together".to_string(),
            });
        }

        // 🚫 The runtime indexes manual sources by site name and cannot serve an unnamed pair.
        if tls.cert.is_some()
            && server
                .name
                .as_deref()
                .is_none_or(|name| name.is_empty() || name == "_")
        {
            return Err(CompileError::InvalidServer {
                message: "manual TLS requires a named site; unnamed and `_` sites cannot select a certificate".to_string(),
            });
        }

        if let Some(client_auth) = &tls.client_auth {
            validate_client_auth(client_auth)?;
        }

        // 📡 A DNS-01 challenge with nobody to answer it is not a partial
        // configuration, it is a broken one: the certificate can never be
        // issued, and the site would fail at renewal rather than at load.
        // Upstream refuses the same shapes — both the bare `acme_dns` with no
        // `dns` option and a `tls { propagation_delay … }` that names no
        // provider — which is why the message names the two ways to fix it.
        if let Some(challenge) = &tls.dns_challenge {
            if challenge.provider.is_none() {
                return Err(CompileError::InvalidServer {
                    message: format!(
                        "site {} asks for the DNS-01 challenge but names no DNS provider; \
                         set one with `tls {{ dns <provider> }}` or the global `dns` option",
                        server.name.as_deref().unwrap_or("_")
                    ),
                });
            }
            // 🏢 The zone and the per-request deadline belong to the challenge,
            // so they are refused here rather than at the provider, which never
            // sees them until it is built.
            crate::dns_providers::validate_dns_challenge(challenge)?;
        }

        // 🚫 `auto_https off` disables public ACME acquisition globally, so a
        // site whose only certificate source is `tls.auto` cannot obtain one.
        if tls.auto
            && !tls.internal
            && tls.cert.is_none()
            && config.global.auto_https == CoreAutoHttpsMode::Off
        {
            return Err(CompileError::InvalidServer {
                message: format!(
                    "site `{}` asks for automatic ACME certificate issuance, which cannot be used \
                     while global `auto_https off` disables certificate acquisition; remove \
                     `auto_https off` or configure `tls internal` or `tls <cert> <key>`",
                    server.name.as_deref().unwrap_or("_")
                ),
            });
        }

        // 🌐 Automatic public certificate issuance requires at least one
        // public multi-label DNS hostname or `*.suffix` wildcard, and every
        // non-catch-all subject on the site must qualify so no configured host
        // goes without a certificate.
        if tls.auto
            && !tls.internal
            && tls.cert.is_none()
            && let Err(problem) =
                pingclair_core::config::validate_public_issuance_names(server.site_names())
        {
            let site = server.name.as_deref().unwrap_or("_");
            let message = match problem {
                Some(invalid) => format!(
                    "site `{site}` asks for automatic public TLS, but subject `{invalid}` is \
                     not a valid public DNS hostname; provide public domain names or configure \
                     `tls internal` / a manual certificate"
                ),
                None => format!(
                    "site `{site}` asks for automatic public TLS but has no valid public DNS \
                     hostname to issue a certificate for; provide a public domain name or \
                     configure `tls internal` / a manual certificate"
                ),
            };
            return Err(CompileError::InvalidServer { message });
        }

        if !tls.internal {
            continue;
        }

        if tls.auto
            || tls.cert.is_some()
            || tls.acme_email.is_some()
            || tls.dns_challenge.is_some()
            || tls.disable_http_challenge
            || tls.disable_tlsalpn_challenge
            || tls.alt_tlsalpn_port.is_some()
        {
            return Err(CompileError::InvalidServer {
                message: "tls internal cannot be combined with auto, cert/key, an ACME email, \
                          ACME challenge options, or DNS-01 options"
                    .to_string(),
            });
        }

        let name = server.name.as_deref().unwrap_or_default();
        // 🏗️ A wildcard site (`*.sandbox.localhost`) is issuable by the
        // internal authority; only a wildcard that is exactly `*.suffix`
        // qualifies, so `foo.*.bar` and bare `*` stay rejected.
        let wildcard_ok = name
            .strip_prefix("*.")
            .is_some_and(|suffix| !suffix.is_empty() && !suffix.contains('*'));
        let concrete_ok = !name.contains('*');
        if name.is_empty() || name == "_" || name.starts_with(':') || !(wildcard_ok || concrete_ok)
        {
            // 🚫 **Deliberate refusal, decided 2026-09-24 by the maintainer.**
            //
            // The internal authority issues one certificate per *name*. A
            // port-only site (`:8443`) has no name, so an issued certificate
            // would have to carry a name nobody asked for — and every client's
            // handshake would then depend on our guess. The issue asked what a
            // port-only site should be issued a certificate *for*; the answer
            // is "nothing", and this refuses rather than guessing.
            //
            // 📌 What Caddy does here was measured, and it is not a reason to
            // copy: `caddy adapt` accepts the configuration (rc=0), Caddy starts
            // and serves, and then **every** handshake fails with
            // `tlsv1 alert internal error` (alert 80) — six of six retries,
            // with and without SNI, because it also has no name to issue for.
            // The transcript is in
            // `compat-audit/verify/impl-gaps-ab/runtime/162/case-port-only/`.
            //
            // 📌 This is not a "not implemented yet". Do not add a default name
            // here without re-opening the issue: the failure mode is a listener
            // that accepts connections and drops them, which is worse than a
            // configuration that does not load.
            //
            // 🧭 The old wording ("tls internal requires a concrete server
            // name") was true and unusable: a port-only site has no name to add
            // to, so the message has to name the shape that works.
            return Err(CompileError::InvalidServer {
                message: format!(
                    "`tls internal` issues one certificate per site name, and this site has no name — `{name}` is only a port, so there is nothing for the internal authority to issue for. Write the name the clients will use, as in `localhost:8443 {{ tls internal }}` or `example.test:8443`, or drop `tls internal` to serve this listener without TLS. Refusing is deliberate: Caddy accepts this configuration and then fails every handshake with `tlsv1 alert internal error`, for the same reason, and a listener that accepts connections and drops them is worse than one that does not load"
                ),
            });
        }
    }

    Ok(())
}

/// 🛡️ How deeply `trust_pool combined { … }` may nest before it is refused.
///
/// The Caddyfile adapter bounds this too, and the duplication is deliberate:
/// the Admin API deserialises a config document straight into the core types
/// and never runs the adapter, so a rule that lives only there is a rule with a
/// documented way around it.
const MAX_TRUST_POOL_DEPTH: usize = 8;

/// 🪪 Validates one site's mutual-TLS block.
fn validate_client_auth(
    client_auth: &pingclair_core::config::ClientAuthConfig,
) -> CompileResult<()> {
    // 📜 `trust_pool` replaced the flat `trusted_ca_cert*` fields. Accepting
    // both would leave the operator with no way to know which one is in force,
    // so upstream refuses the combination and so do we.
    if client_auth.trust_pool.is_some()
        && (!client_auth.trusted_ca_certs.is_empty()
            || !client_auth.trusted_ca_cert_files.is_empty())
    {
        return Err(CompileError::InvalidServer {
            message: "tls client_auth cannot set both `trust_pool` and the deprecated \
                      `trusted_ca_cert`/`trusted_ca_cert_file`"
                .to_string(),
        });
    }

    if let Some(pool) = &client_auth.trust_pool {
        validate_trust_pool(pool, 0)?;
    }

    Ok(())
}

/// 🧩 Walks a possibly nested trust pool, refusing excessive depth and empty file pools.
fn validate_trust_pool(
    pool: &pingclair_core::config::TrustPool,
    depth: usize,
) -> CompileResult<()> {
    if depth > MAX_TRUST_POOL_DEPTH {
        return Err(CompileError::InvalidServer {
            message: format!("tls client_auth trust_pool nests deeper than {MAX_TRUST_POOL_DEPTH}"),
        });
    }
    match pool {
        pingclair_core::config::TrustPool::File { pem_files } => {
            if pem_files.is_empty() {
                return Err(CompileError::InvalidServer {
                    message: "tls client_auth trust_pool file requires at least one PEM file path"
                        .to_string(),
                });
            }
            if pem_files.iter().any(|path| path.trim().is_empty()) {
                return Err(CompileError::InvalidServer {
                    message: "tls client_auth trust_pool file path must not be empty".to_string(),
                });
            }
        }
        pingclair_core::config::TrustPool::Combined { sources } => {
            for source in sources {
                validate_trust_pool(source, depth + 1)?;
            }
        }
        pingclair_core::config::TrustPool::Inline { .. }
        | pingclair_core::config::TrustPool::System
        | pingclair_core::config::TrustPool::PkiRoot { .. }
        | pingclair_core::config::TrustPool::PkiIntermediate { .. } => {}
    }
    Ok(())
}

/// 🔁 Validates inline proxy exchanges on the Admin API's shared config path.
fn validate_subrequest_handler(handler: &HandlerConfig) -> CompileResult<()> {
    let validate = |config: &pingclair_core::config::ReverseProxyConfig| {
        let policy = config
            .subrequest
            .as_ref()
            .ok_or_else(|| CompileError::InvalidRoute {
                message: "inline subrequest is missing its continuation policy".to_string(),
            })?;
        if config.upstreams.len() != 1
            || config.dynamic_upstream.is_some()
            || config.fastcgi.is_some()
        {
            return Err(CompileError::InvalidRoute {
                message: "inline subrequest requires exactly one HTTP upstream".to_string(),
            });
        }
        let upstream = &config.upstreams[0];
        if upstream.contains('{') || pingclair_proxy_address_is_invalid(upstream) {
            return Err(CompileError::InvalidRoute {
                message: format!("inline subrequest upstream `{upstream}` is invalid"),
            });
        }
        if config.rewrite_method.as_deref() != Some("GET") {
            return Err(CompileError::InvalidRoute {
                message: "inline subrequest must use GET so the client body is never replayed"
                    .to_string(),
            });
        }
        if config.rewrite_uri.as_deref().is_none_or(str::is_empty) {
            return Err(CompileError::InvalidRoute {
                message: "inline subrequest requires a non-empty URI rewrite".to_string(),
            });
        }
        if policy.continue_status_classes.is_empty()
            || policy
                .continue_status_classes
                .iter()
                .any(|class| !(1..=5).contains(class))
        {
            return Err(CompileError::InvalidRoute {
                message: "inline subrequest continuation classes must be between 1 and 5"
                    .to_string(),
            });
        }
        for mapping in &policy.copy_headers {
            let destination = mapping.to.as_deref().unwrap_or(&mapping.from);
            if mapping.from.is_empty()
                || destination.is_empty()
                || http::HeaderName::from_bytes(mapping.from.as_bytes()).is_err()
                || http::HeaderName::from_bytes(destination.as_bytes()).is_err()
            {
                return Err(CompileError::InvalidRoute {
                    message: "inline subrequest copy_headers contains an invalid header name"
                        .to_string(),
                });
            }
        }
        Ok(())
    };

    match handler {
        HandlerConfig::ReverseProxy(config) if config.subrequest.is_some() => validate(config),
        // 🔐 Legacy JSON is normalized before applying the exact same rules.
        HandlerConfig::ForwardAuth(config) => validate(&config.as_reverse_proxy_subrequest()),
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                validate_subrequest_handler(&element.handler)?;
            }
            Ok(())
        }
        HandlerConfig::HandleErrors { errors } => {
            for handlers in errors.values() {
                for handler in handlers {
                    validate_subrequest_handler(handler)?;
                }
            }
            Ok(())
        }
        HandlerConfig::TryFiles {
            fallback: Some(fallback),
            ..
        } => validate_subrequest_handler(fallback),
        HandlerConfig::TryFiles { fallback: None, .. } => Ok(()),
        _ => Ok(()),
    }
}

/// 🧭 Applies the same address grammar the proxy runtime parses without resolving DNS.
fn pingclair_proxy_address_is_invalid(address: &str) -> bool {
    if let Some(path) = address
        .strip_prefix("unix+h2c/")
        .or_else(|| address.strip_prefix("unix/"))
    {
        return path.is_empty() || path == "/";
    }
    let candidate = if let Some(candidate) = address
        .strip_prefix("https://")
        .or_else(|| address.strip_prefix("http://"))
        .or_else(|| address.strip_prefix("h2c://"))
        .or_else(|| address.strip_prefix("h2://"))
    {
        candidate
    } else {
        if address.contains("://") {
            return true;
        }
        address
    };
    if candidate.is_empty() || candidate == ":" || candidate.contains('/') {
        return true;
    }
    if let Some(bracketed) = candidate.strip_prefix('[') {
        let Some(close) = bracketed.find(']') else {
            return true;
        };
        let host = &bracketed[..close];
        let suffix = &bracketed[close + 1..];
        return host.is_empty()
            || (!suffix.is_empty()
                && suffix
                    .strip_prefix(':')
                    .is_none_or(|port| port.parse::<u16>().is_err()));
    }
    if candidate.matches(':').count() > 1 {
        return true;
    }
    match candidate.rsplit_once(':') {
        Some((host, port)) => {
            port.is_empty()
                || port.parse::<u16>().is_err()
                || (!host.is_empty()
                    && !pingclair_core::config::is_ip_literal(host)
                    && pingclair_core::config::normalize_domain_host(host).is_err())
        }
        None => {
            !pingclair_core::config::is_ip_literal(candidate)
                && pingclair_core::config::normalize_domain_host(candidate).is_err()
        }
    }
}

/// 🚫 Rejects handlers the server cannot execute.
///
/// A configuration that validates and then does nothing is the worst of both
/// worlds: the operator believes a rule is in force and no error ever says
/// otherwise. Living here rather than in the DSL adapter is deliberate: the
/// Admin API deserializes straight into core types, so an adapter-only check is
/// a bypass — see the note on `validate_config` being the single validation
/// path. (`"type": "plugin"` JSON is refused even earlier at deserialization
/// because `HandlerConfig` has no `Plugin` variant.)
fn reject_unimplemented_handler(handler: &HandlerConfig) -> CompileResult<()> {
    match handler {
        HandlerConfig::Templates { .. } => Ok(()),
        HandlerConfig::Map(_) => Ok(()),
        HandlerConfig::LogAppend(_) | HandlerConfig::LogName { .. } => Ok(()),
        // 🚫 A 1xx is an interim response: it announces that a final one is
        // coming, and it carries no content (RFC 9110 §15.2). `respond` sends
        // exactly one response and then ends the exchange, so a 1xx there
        // would leave the client waiting for a final answer that never comes.
        HandlerConfig::Respond {
            status: Some(status),
            ..
        } if (100..200).contains(status) => Err(CompileError::InvalidRoute {
            message: format!(
                "`respond` cannot send {status}: a 1xx status is informational and \
                     must be followed by a final response, which `respond` never sends"
            ),
        }),
        HandlerConfig::Respond {
            status: Some(status),
            ..
        } if !(200..=599).contains(status) => Err(CompileError::InvalidRoute {
            message: format!("`respond` status {status} must be a final HTTP status in 200..=599"),
        }),
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                reject_unimplemented_handler(&element.handler)?;
            }
            Ok(())
        }
        // 🚫 The canonical `handle_errors` representation is
        // `ServerConfig::error_routes`; the handler variant is JSON-only and
        // all three transports skip it. Accepting it meant an Admin-loaded
        // error policy did nothing while the load reported success.
        HandlerConfig::HandleErrors { .. } => Err(CompileError::InvalidRoute {
            message: "handler `handle_errors` is not implemented as a route handler; use the \
                      site-level `error_routes` (the Caddyfile `handle_errors` block) instead"
                .to_string(),
        }),
        HandlerConfig::TryFiles { fallback, .. } => match fallback {
            Some(fallback) => reject_unimplemented_handler(fallback),
            None => Ok(()),
        },
        HandlerConfig::Intercept { handlers } => {
            for entry in handlers {
                for handler in &entry.handlers {
                    reject_unimplemented_handler(handler)?;
                }
            }
            Ok(())
        }
        // 🧭 Named exhaustively rather than with a wildcard: a new handler
        // variant must force a decision here about whether it is executable,
        // instead of defaulting to "allowed" and shipping as a silent no-op.
        HandlerConfig::FileServer { .. }
        | HandlerConfig::ReverseProxy(_)
        | HandlerConfig::CopyResponse { .. }
        | HandlerConfig::CopyResponseHeaders { .. }
        | HandlerConfig::ForwardAuth(_)
        | HandlerConfig::Redirect { .. }
        | HandlerConfig::Rewrite { .. }
        | HandlerConfig::Respond { .. }
        | HandlerConfig::Error { .. }
        | HandlerConfig::Headers { .. }
        | HandlerConfig::RequestHeaders { .. }
        | HandlerConfig::RequestBody { .. }
        | HandlerConfig::Abort
        | HandlerConfig::Metrics { .. }
        | HandlerConfig::LogSkip
        | HandlerConfig::Vars { .. }
        | HandlerConfig::BasicAuth { .. }
        | HandlerConfig::Jwt(_)
        | HandlerConfig::Trace(_)
        | HandlerConfig::ResponseReplace(_)
        | HandlerConfig::ResponseStatusReplace(_)
        | HandlerConfig::RateLimit { .. }
        | HandlerConfig::Cors { .. }
        | HandlerConfig::AcmeServer(_)
        | HandlerConfig::AccessControl(_) => Ok(()),
    }
}

/// 🔤 Validates `map` handlers on every configuration path.
fn validate_map_handler(handler: &HandlerConfig) -> CompileResult<()> {
    match handler {
        HandlerConfig::Map(config) => validate_map_config(config),
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                validate_map_handler(&element.handler)?;
            }
            Ok(())
        }
        HandlerConfig::HandleErrors { errors } => {
            for handlers in errors.values() {
                for handler in handlers {
                    validate_map_handler(handler)?;
                }
            }
            Ok(())
        }
        HandlerConfig::TryFiles {
            fallback: Some(fallback),
            ..
        } => validate_map_handler(fallback),
        _ => Ok(()),
    }
}

/// 🛡️ Validates FastCGI `split` extensions so both Caddyfile and JSON configs
/// enforce the same rules.
///
/// Matching is byte-wise ASCII case-insensitive (`split_position` / `first_split`),
/// and `php_fastcgi` turns each entry into a `*{extension}` path matcher.
pub(crate) fn validate_fastcgi_split_path(split_path: &[String]) -> Result<(), String> {
    let mut seen = HashSet::new();
    for split in split_path {
        if !split.is_ascii() {
            return Err(format!(
                "split path `{split}` contains non-ASCII characters"
            ));
        }
        if !split.starts_with('.')
            || split.len() < 2
            || split.contains("..")
            || split.ends_with('.')
        {
            return Err(format!(
                "split path `{split}` must start with `.`, be at least 2 characters, and not contain `..` or end with `.`"
            ));
        }
        if split.bytes().any(|byte| {
            matches!(byte, b'/' | b'\\' | b'*' | b'?')
                || byte.is_ascii_whitespace()
                || byte.is_ascii_control()
        }) {
            return Err(format!(
                "split path `{split}` must not contain `/`, `\\`, `*`, `?`, whitespace, or control characters"
            ));
        }
        if !seen.insert(split.to_ascii_lowercase()) {
            return Err(format!("duplicate split path `{split}`"));
        }
    }
    Ok(())
}

/// 🔤 Validates the map's destinations, defaults, and mapping rows.
fn validate_map_config(config: &pingclair_core::config::MapConfig) -> CompileResult<()> {
    if config.source.trim().is_empty() {
        return Err(CompileError::InvalidRoute {
            message: "map source must be a placeholder template".to_string(),
        });
    }
    if config.destinations.is_empty() {
        return Err(CompileError::InvalidRoute {
            message: "map requires at least one destination".to_string(),
        });
    }
    let mut seen_destinations = HashSet::new();
    let destinations: Vec<&str> = config
        .destinations
        .iter()
        .map(|destination| {
            destination
                .strip_prefix('{')
                .and_then(|value| value.strip_suffix('}'))
                .unwrap_or(destination)
        })
        .collect();
    for destination in &destinations {
        if destination.is_empty()
            || destination.contains(['{', '}'])
            || !seen_destinations.insert((*destination).to_string())
        {
            return Err(CompileError::InvalidRoute {
                message: format!(
                    "map destinations must be unique, non-empty placeholder names; got `{destination}`"
                ),
            });
        }
    }
    if config.defaults.len() > destinations.len() {
        return Err(CompileError::InvalidRoute {
            message: "map defaults cannot exceed the destination count".to_string(),
        });
    }
    let mut seen_literals = HashSet::new();
    let mut seen_regexes = HashSet::new();
    for (index, mapping) in config.mappings.iter().enumerate() {
        match (&mapping.input, &mapping.input_regex) {
            (Some(input), None) => {
                if input.is_empty() || !seen_literals.insert(input.clone()) {
                    return Err(CompileError::InvalidRoute {
                        message: format!(
                            "map mapping {index} has an empty or duplicate literal input"
                        ),
                    });
                }
            }
            (None, Some(pattern)) => {
                if pattern.is_empty()
                    || !seen_regexes.insert(pattern.clone())
                    || regex::Regex::new(pattern).is_err()
                {
                    return Err(CompileError::InvalidRoute {
                        message: format!(
                            "map mapping {index} has an empty, duplicate, or invalid regular expression"
                        ),
                    });
                }
            }
            (Some(_), Some(_)) | (None, None) => {
                return Err(CompileError::InvalidRoute {
                    message: format!(
                        "map mapping {index} must set exactly one of input or input_regex"
                    ),
                });
            }
        }
        if mapping.outputs.len() > destinations.len() {
            return Err(CompileError::InvalidRoute {
                message: format!("map mapping {index} has too many outputs"),
            });
        }
    }
    Ok(())
}

/// 🛡️ Refuses plaintext or malformed credentials no matter where the
/// configuration came from.
///
/// The DSL adapter validates while compiling, but the Admin API deserializes
/// straight into core types — an adapter-only check is a bypass, which is why
/// the same rules live here, on the single validation path every source goes
/// through.
fn validate_basic_auth_credentials(handler: &HandlerConfig) -> CompileResult<()> {
    match handler {
        HandlerConfig::BasicAuth { credentials, .. } => {
            for credential in credentials {
                let algorithm = match credential.algorithm {
                    CoreBasicAuthAlgorithm::Bcrypt => "bcrypt",
                    CoreBasicAuthAlgorithm::Argon2id => "argon2id",
                };
                let valid = match credential.algorithm {
                    CoreBasicAuthAlgorithm::Bcrypt => bcrypt_hash_cost(&credential.password)
                        .is_some_and(|cost| cost <= MAX_BCRYPT_COST),
                    CoreBasicAuthAlgorithm::Argon2id => argon2id_hash_valid(&credential.password),
                };
                if !valid {
                    return Err(CompileError::InvalidRoute {
                        message: format!(
                            "basic_auth credential `{}` is not a valid {algorithm} hash; \
                             plaintext passwords are refused — hash one with \
                             `pingclair hash-password`",
                            credential.username
                        ),
                    });
                }
            }
            Ok(())
        }
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                validate_basic_auth_credentials(&element.handler)?;
            }
            Ok(())
        }
        HandlerConfig::HandleErrors { errors } => {
            for handlers in errors.values() {
                for handler in handlers {
                    validate_basic_auth_credentials(handler)?;
                }
            }
            Ok(())
        }
        HandlerConfig::TryFiles { fallback, .. } => match fallback {
            Some(fallback) => validate_basic_auth_credentials(fallback),
            None => Ok(()),
        },
        // 🧭 Named exhaustively for the same reason `reject_unimplemented_handler`
        // is: a new handler variant must decide whether it can hold credentials.
        HandlerConfig::FileServer { .. }
        | HandlerConfig::ReverseProxy(_)
        | HandlerConfig::CopyResponse { .. }
        | HandlerConfig::CopyResponseHeaders { .. }
        | HandlerConfig::Intercept { .. }
        | HandlerConfig::ForwardAuth(_)
        | HandlerConfig::Redirect { .. }
        | HandlerConfig::Rewrite { .. }
        | HandlerConfig::Respond { .. }
        | HandlerConfig::Error { .. }
        | HandlerConfig::Headers { .. }
        | HandlerConfig::RequestHeaders { .. }
        | HandlerConfig::RequestBody { .. }
        | HandlerConfig::Abort
        | HandlerConfig::Metrics { .. }
        | HandlerConfig::LogSkip
        | HandlerConfig::LogAppend(_)
        | HandlerConfig::LogName { .. }
        | HandlerConfig::Vars { .. }
        | HandlerConfig::Map(_)
        | HandlerConfig::RateLimit { .. }
        | HandlerConfig::Cors { .. }
        | HandlerConfig::AccessControl(_)
        | HandlerConfig::Jwt(_)
        | HandlerConfig::Trace(_)
        | HandlerConfig::ResponseReplace(_)
        | HandlerConfig::ResponseStatusReplace(_)
        | HandlerConfig::AcmeServer(_)
        | HandlerConfig::Templates { .. } => Ok(()),
    }
}

/// 🔐 Returns true when a handler tree holds a `jwt` signer secret still set
/// to the Admin API mask placeholder.
fn handler_carries_masked_jwt_secret(
    handler: &HandlerConfig,
    masked: &impl Fn(&pingclair_core::config::SecretString) -> bool,
) -> bool {
    match handler {
        HandlerConfig::Jwt(jwt) => {
            jwt.jwks_url.as_deref().is_some_and(|url| {
                url.split_once('?').is_some_and(|(_, query)| {
                    query == pingclair_core::config::SecretString::REDACTED
                })
            }) || jwt
                .signers
                .iter()
                .filter_map(|signer| signer.secret_base64.as_ref())
                .any(masked)
        }
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => handlers
            .iter()
            .any(|el| handler_carries_masked_jwt_secret(&el.handler, masked)),
        HandlerConfig::HandleErrors { errors } => errors
            .values()
            .flatten()
            .any(|inner| handler_carries_masked_jwt_secret(inner, masked)),
        HandlerConfig::TryFiles {
            fallback: Some(fallback),
            ..
        } => handler_carries_masked_jwt_secret(fallback, masked),
        _ => false,
    }
}

/// 🔐 Validates every `jwt` handler in a route tree using the shared core builder.
fn validate_jwt_handler(handler: &HandlerConfig) -> CompileResult<()> {
    match handler {
        HandlerConfig::Jwt(jwt) => {
            pingclair_core::config::build_jwt_verifier_spec(jwt)
                .map_err(|message| CompileError::InvalidRoute { message })?;
            if jwt.issuers.is_empty() && !jwt.allow_any_issuer {
                return Err(CompileError::InvalidRoute {
                    message: "jwt requires at least one `issuer` (or explicit \
                              `allow_any_issuer` to opt out of `iss` verification)"
                        .to_string(),
                });
            }
            if jwt.audiences.is_empty() && !jwt.allow_any_audience {
                return Err(CompileError::InvalidRoute {
                    message: "jwt requires at least one `audience` (or explicit \
                              `allow_any_audience` to opt out of `aud` verification)"
                        .to_string(),
                });
            }
            Ok(())
        }
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                validate_jwt_handler(&element.handler)?;
            }
            Ok(())
        }
        HandlerConfig::HandleErrors { errors } => {
            for handlers in errors.values() {
                for inner in handlers {
                    validate_jwt_handler(inner)?;
                }
            }
            Ok(())
        }
        HandlerConfig::TryFiles {
            fallback: Some(fallback),
            ..
        } => validate_jwt_handler(fallback),
        _ => Ok(()),
    }
}

/// 🔬 Enforces bounded body capture on every `trace` handler, including Admin JSON loads.
fn validate_trace_handler(handler: &HandlerConfig) -> CompileResult<()> {
    match handler {
        HandlerConfig::Trace(trace) => {
            if trace.body_bytes > pingclair_core::config::MAX_TRACE_BODY_BYTES {
                return Err(CompileError::InvalidRoute {
                    message: format!(
                        "trace body limit {} bytes exceeds safety ceiling of {} bytes (64 KiB)",
                        trace.body_bytes,
                        pingclair_core::config::MAX_TRACE_BODY_BYTES
                    ),
                });
            }
            Ok(())
        }
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                validate_trace_handler(&element.handler)?;
            }
            Ok(())
        }
        HandlerConfig::HandleErrors { errors } => {
            for handlers in errors.values() {
                for inner in handlers {
                    validate_trace_handler(inner)?;
                }
            }
            Ok(())
        }
        HandlerConfig::TryFiles {
            fallback: Some(fallback),
            ..
        } => validate_trace_handler(fallback),
        _ => Ok(()),
    }
}

/// 🌊 Validates every `replace` and `replace_status` handler, including Admin JSON loads.
fn validate_response_replace_handler(handler: &HandlerConfig) -> CompileResult<()> {
    match handler {
        HandlerConfig::ResponseReplace(config) => {
            if config.replacements.is_empty() {
                return Err(CompileError::InvalidRoute {
                    message: "`replace` requires at least one replacement rule".to_string(),
                });
            }
            if config.max_size == Some(0) {
                return Err(CompileError::InvalidRoute {
                    message: "`replace` `max_size` must be greater than zero".to_string(),
                });
            }
            for rule in &config.replacements {
                validate_replace_pattern("replace", &rule.search, rule.regex)?;
            }
            if let Some(matcher) = &config.matcher {
                validate_inline_response_matcher("replace", matcher)?;
            }
            Ok(())
        }
        HandlerConfig::ResponseStatusReplace(config) => {
            validate_replace_pattern("replace_status", &config.search, config.regex)?;
            if !(200..=599).contains(&config.status_code) {
                return Err(CompileError::InvalidRoute {
                    message: format!(
                        "`replace_status` target status {} must be between 200 and 599",
                        config.status_code
                    ),
                });
            }
            if config.max_size == 0
                || config.max_size > pingclair_core::config::MAX_REPLACE_STATUS_BUFFER_BYTES
            {
                return Err(CompileError::InvalidRoute {
                    message: format!(
                        "`replace_status` `max_size` {} bytes must be between 1 and {} bytes (8 MiB)",
                        config.max_size,
                        pingclair_core::config::MAX_REPLACE_STATUS_BUFFER_BYTES
                    ),
                });
            }
            if let Some(matcher) = &config.matcher {
                validate_inline_response_matcher("replace_status", matcher)?;
            }
            Ok(())
        }
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                validate_response_replace_handler(&element.handler)?;
            }
            Ok(())
        }
        HandlerConfig::HandleErrors { errors } => {
            for handlers in errors.values() {
                for inner in handlers {
                    validate_response_replace_handler(inner)?;
                }
            }
            Ok(())
        }
        HandlerConfig::TryFiles {
            fallback: Some(fallback),
            ..
        } => validate_response_replace_handler(fallback),
        _ => Ok(()),
    }
}

fn validate_replace_pattern(directive: &str, search: &str, is_regex: bool) -> CompileResult<()> {
    if search.is_empty() {
        return Err(CompileError::InvalidRoute {
            message: format!("`{directive}` search pattern must not be empty"),
        });
    }
    if is_regex {
        regex::bytes::Regex::new(search).map_err(|error| CompileError::InvalidRoute {
            message: format!("invalid `{directive}` regex `{search}`: {error}"),
        })?;
    } else if search.len() > pingclair_core::config::MAX_LITERAL_SEARCH_BYTES {
        return Err(CompileError::InvalidRoute {
            message: format!(
                "`{directive}` literal search pattern of {} bytes exceeds safety ceiling of {} bytes",
                search.len(),
                pingclair_core::config::MAX_LITERAL_SEARCH_BYTES
            ),
        });
    }
    Ok(())
}

fn validate_inline_response_matcher(
    directive: &str,
    matcher: &pingclair_core::config::ResponseMatcher,
) -> CompileResult<()> {
    for &code in &matcher.status_codes {
        if !(1..=5).contains(&code) && !(100..=599).contains(&code) {
            return Err(CompileError::InvalidRoute {
                message: format!("`{directive}` response matcher has invalid status code {code}"),
            });
        }
    }
    for name in matcher.headers.keys() {
        if name.is_empty() || name.bytes().any(|byte| byte.is_ascii_whitespace()) {
            return Err(CompileError::InvalidRoute {
                message: format!("`{directive}` response matcher has invalid header name `{name}`"),
            });
        }
    }
    Ok(())
}

/// 🔎 Validates every `format filter` exclusion path against supported fields.
fn validate_log_filter_fields(context: &str, log: &LogConfig) -> CompileResult<()> {
    for field in &log.exclude_fields {
        pingclair_core::config::parse_log_filter_field(field).map_err(|message| {
            CompileError::InvalidServer {
                message: format!("{context}: {message}"),
            }
        })?;
    }
    Ok(())
}

/// 🔐 Validates `LogRotation::mode` and `LogRotation::dir_mode` across DSL and Admin JSON.
fn validate_log_rotation_modes(context: &str, log: &LogConfig) -> CompileResult<()> {
    if let Some(mode) = &log.rotation.mode
        && pingclair_core::config::parse_octal_mode(mode).is_none()
    {
        return Err(CompileError::InvalidServer {
            message: format!(
                "{context}: `log output file mode` `{mode}` is not an octal permission such as 0644"
            ),
        });
    }
    if let Some(dir_mode) = &log.rotation.dir_mode
        && !pingclair_core::config::is_valid_log_dir_mode(dir_mode)
    {
        return Err(CompileError::InvalidServer {
            message: format!(
                "{context}: `log output file dir_mode` `{dir_mode}` is not an octal permission such as 0755, `inherit`, or `from_file`"
            ),
        });
    }
    Ok(())
}

/// 📝 Validates every `format transform` template, `format filter` path, and rotation mode across channels, sites, and L4 listeners.
fn validate_log_formats(config: &PingclairConfig) -> CompileResult<()> {
    if let Some(default_log) = &config.logging.default {
        if matches!(default_log.format, CoreLogFormat::Transform(_)) {
            return Err(CompileError::InvalidServer {
                message: "unnamed global `log` configures the process lifecycle logger (`text` or `json`); use site `log` or a named channel `log <name> { ... }` for `format transform`"
                    .to_string(),
            });
        }
        validate_log_filter_fields("global `log`", default_log)?;
        validate_log_rotation_modes("global `log`", default_log)?;
    }
    for (name, log) in &config.logging.channels {
        if let CoreLogFormat::Transform(cfg) = &log.format {
            pingclair_core::config::CompiledLogTemplate::compile(cfg).map_err(|message| {
                CompileError::InvalidServer {
                    message: format!("log channel `{name}`: {message}"),
                }
            })?;
        }
        let context = format!("log channel `{name}`");
        validate_log_filter_fields(&context, log)?;
        validate_log_rotation_modes(&context, log)?;
    }
    for server in &config.servers {
        let label = server.name.as_deref().unwrap_or("_");
        if let Some(log) = &server.log {
            if let CoreLogFormat::Transform(cfg) = &log.format {
                pingclair_core::config::CompiledLogTemplate::compile(cfg).map_err(|message| {
                    CompileError::InvalidServer {
                        message: format!("site `{label}` log: {message}"),
                    }
                })?;
            }
            let context = format!("site `{label}` log");
            validate_log_filter_fields(&context, log)?;
            validate_log_rotation_modes(&context, log)?;
        }
        for named in &server.named_logs {
            if let CoreLogFormat::Transform(cfg) = &named.config.format {
                pingclair_core::config::CompiledLogTemplate::compile(cfg).map_err(|message| {
                    CompileError::InvalidServer {
                        message: format!("site `{label}` log `{}`: {message}", named.name),
                    }
                })?;
            }
            let context = format!("site `{label}` log `{}`", named.name);
            validate_log_filter_fields(&context, &named.config)?;
            validate_log_rotation_modes(&context, &named.config)?;
        }
    }
    for (index, l4) in config.layer4.iter().enumerate() {
        if let Some(log) = &l4.log {
            if let CoreLogFormat::Transform(cfg) = &log.format {
                pingclair_core::config::CompiledLogTemplate::compile(cfg).map_err(|message| {
                    CompileError::InvalidServer {
                        message: format!("layer4 listener #{} log: {message}", index + 1),
                    }
                })?;
            }
            let context = format!("layer4 listener #{} log", index + 1);
            validate_log_filter_fields(&context, log)?;
            validate_log_rotation_modes(&context, log)?;
        }
    }
    Ok(())
}

/// 🚫 Validates DNS-source policy for both Pingclairfiles and direct JSON.
fn validate_dynamic_upstream(
    source: &pingclair_core::config::DynamicUpstreamConfig,
) -> CompileResult<()> {
    let (refresh_secs, resolvers, fallback_delay_ms) = match source {
        pingclair_core::config::DynamicUpstreamConfig::A(source) => {
            if let Err(error) = pingclair_core::config::normalize_strict_domain_host(&source.name) {
                return Err(CompileError::InvalidRoute {
                    message: format!("dynamic A upstream has {error}"),
                });
            }
            if !matches!(
                source.versions.as_deref(),
                None | Some("ip" | "ip4" | "ip6" | "ipv4" | "ipv6")
            ) {
                return Err(CompileError::InvalidRoute {
                    message: "dynamic A versions must be ipv4, ipv6, or ip".to_string(),
                });
            }
            (
                source.refresh_secs,
                source.resolvers.as_slice(),
                source.fallback_delay_ms,
            )
        }
        pingclair_core::config::DynamicUpstreamConfig::Srv(source) => {
            if let Err(error) = pingclair_core::config::normalize_domain_host(&source.name) {
                return Err(CompileError::InvalidRoute {
                    message: format!("dynamic SRV upstream has {error}"),
                });
            }
            if let Some(service) = source.service.as_deref()
                && !is_valid_srv_label(service)
            {
                return Err(CompileError::InvalidRoute {
                    message: format!("dynamic SRV service `{service}` is not a valid DNS label"),
                });
            }
            if let Some(proto) = source.proto.as_deref()
                && !is_valid_srv_label(proto)
            {
                return Err(CompileError::InvalidRoute {
                    message: format!("dynamic SRV proto `{proto}` is not a valid DNS label"),
                });
            }
            (
                source.refresh_secs,
                source.resolvers.as_slice(),
                source.fallback_delay_ms,
            )
        }
    };

    if refresh_secs == Some(0) {
        return Err(CompileError::InvalidRoute {
            message: "dynamic refresh interval must be at least one second".to_string(),
        });
    }
    if let Some(resolver) = resolvers
        .iter()
        .find(|resolver| resolver.parse::<std::net::IpAddr>().is_err())
    {
        return Err(CompileError::InvalidRoute {
            message: format!("dynamic resolver `{resolver}` is not an IP address"),
        });
    }
    if fallback_delay_ms.is_some() {
        return Err(CompileError::InvalidRoute {
            message: "dynamic dial_fallback_delay is unsupported because Hickory has no exact \
                      RFC 6555 resolver-dial fallback hook"
                .to_string(),
        });
    }
    Ok(())
}

pub(crate) fn is_valid_srv_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// 🛡️ Rejects upstream header mutations (`request_header`, `forward_auth
/// copy_headers`, or `reverse_proxy copy_headers`) that can execute before a
/// cached `reverse_proxy`. Because the cache key uses only the client's URL
/// and original request headers, a mutated header would let different tenants
/// receive each other's cached response.
fn validate_cache_upstream_header_isolation(
    routes: &[pingclair_core::config::RouteConfig],
) -> CompileResult<()> {
    if !routes
        .iter()
        .any(|route| handler_contains_cached_proxy(&route.handler))
    {
        return Ok(());
    }
    let mut upstream_mutated = false;
    for route in routes {
        upstream_mutated = check_handler_cache_isolation(&route.handler, upstream_mutated)?;
    }
    Ok(())
}

fn handler_contains_cached_proxy(handler: &HandlerConfig) -> bool {
    match handler {
        HandlerConfig::ReverseProxy(proxy) => proxy.cache.is_some(),
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => handlers
            .iter()
            .any(|element| handler_contains_cached_proxy(&element.handler)),
        HandlerConfig::TryFiles { fallback, .. } => fallback
            .as_deref()
            .is_some_and(handler_contains_cached_proxy),
        HandlerConfig::HandleErrors { errors } => {
            errors.values().flatten().any(handler_contains_cached_proxy)
        }
        _ => false,
    }
}

fn check_handler_cache_isolation(
    handler: &HandlerConfig,
    upstream_mutated: bool,
) -> CompileResult<bool> {
    match handler {
        HandlerConfig::ReverseProxy(proxy) => {
            if proxy.cache.is_some() && upstream_mutated {
                return Err(CompileError::InvalidRoute {
                    message: "cache cannot be combined with upstream header mutation \
                              (`request_header` or `copy_headers`) earlier in the route: \
                              the cache key is the client URL and would conflate responses \
                              for different upstream resources. Remove the header mutation \
                              or disable `cache`."
                        .to_string(),
                });
            }
            Ok(upstream_mutated
                || proxy
                    .subrequest
                    .as_ref()
                    .is_some_and(|sub| !sub.copy_headers.is_empty()))
        }
        HandlerConfig::RequestHeaders {
            set, add, replace, ..
        } => Ok(upstream_mutated || !set.is_empty() || !add.is_empty() || !replace.is_empty()),
        HandlerConfig::ForwardAuth(cfg) => Ok(upstream_mutated || !cfg.copy_headers.is_empty()),
        HandlerConfig::Pipeline { handlers } | HandlerConfig::HandlePath { handlers, .. } => {
            let mut mutated = upstream_mutated;
            for element in handlers {
                mutated = check_handler_cache_isolation(&element.handler, mutated)?;
            }
            Ok(mutated)
        }
        HandlerConfig::FirstMatch { handlers } => {
            // Sibling `FirstMatch` branches are mutually exclusive, so a
            // mutation in one branch does not leak into another branch's check.
            let mut any_mutated = upstream_mutated;
            for element in handlers {
                let branch_mutated =
                    check_handler_cache_isolation(&element.handler, upstream_mutated)?;
                any_mutated |= branch_mutated;
            }
            Ok(any_mutated)
        }
        HandlerConfig::TryFiles { fallback, .. } => {
            if let Some(fallback) = fallback {
                check_handler_cache_isolation(fallback, upstream_mutated)
            } else {
                Ok(upstream_mutated)
            }
        }
        _ => Ok(upstream_mutated),
    }
}

/// 🛡️ Rejects unsafe retry, overload, and circuit-breaker policies.
fn validate_proxy_protection_handler(handler: &HandlerConfig) -> CompileResult<()> {
    match handler {
        HandlerConfig::ReverseProxy(proxy) => {
            // 🚫 A static upstream whose host still contains a colon is not a
            // host: `127.0.0.1:127.0.0.1:54321` used to pass validation and
            // fail only when the first request tried to dial it. Placeholders
            // are skipped because their final shape is decided per request.
            for upstream in proxy
                .upstreams
                .iter()
                .chain(proxy.upstream_options.iter().map(|option| &option.address))
                .filter(|upstream| !upstream.contains('{'))
            {
                if pingclair_proxy_address_is_invalid(upstream) {
                    return Err(CompileError::InvalidRoute {
                        message: format!(
                            "upstream `{upstream}` is not a valid host:port address; \
                             bracket IPv6 literals and use a scheme only where the upstream \
                             accepts one"
                        ),
                    });
                }
            }

            if let Some(source) = proxy.dynamic_upstream.as_deref() {
                validate_dynamic_upstream(source)?;
            }
            for replacement in &proxy.headers_up_replace {
                validate_regex_pattern(&replacement.search_regexp, "header_up replacement")?;
            }

            // ⏳ A zero TTL would admit entries that are stale on arrival, and an
            // unbounded one would pin a response past any plausible deployment.
            // Both are configuration mistakes rather than useful settings.
            if let Some(cache) = &proxy.cache {
                if cache.ttl_secs == 0 || cache.ttl_secs > 31_536_000 {
                    return Err(CompileError::InvalidRoute {
                        message: "cache ttl must be between 1 second and 365 days".to_string(),
                    });
                }
                // 🛡️ The cache key is the client's URL, computed before the
                // proxy's request-dependent rewrite and `header_up` values are
                // applied. If those can change the upstream resource, two
                // clients asking for the same URL can receive each other's
                // cached response — a tenant leak, not a cache miss. Refuse
                // every non-static mutation (allowlist) until the key can
                // express the resolved upstream request.
                // 📌 Only literal values and segments containing no
                // `TextSegment::Source` stay legal. Any legacy template
                // carrying `{` (including `{header.*}`, `{http.vars.*}`,
                // `{query.*}`, `{http.auth.*}`, and future placeholders), any
                // `headers_up_replace`, and any `copy_headers` is refused.
                let is_static_header_value = |value: &ConfigText| match value {
                    ConfigText::Literal { .. } => true,
                    ConfigText::Segments { segments } => segments
                        .iter()
                        .all(|segment| matches!(segment, TextSegment::Literal(_))),
                    ConfigText::Template(raw) => !raw.contains('{'),
                };
                let request_dependent = proxy
                    .rewrite_uri
                    .as_deref()
                    .is_some_and(|uri| uri.contains('{'))
                    || !proxy.headers_up_replace.is_empty()
                    || proxy
                        .subrequest
                        .as_ref()
                        .is_some_and(|sub| !sub.copy_headers.is_empty())
                    || proxy
                        .headers_up
                        .values()
                        .any(|value| !is_static_header_value(value))
                    || proxy
                        .headers_up_add
                        .values()
                        .flatten()
                        .any(|value| !is_static_header_value(value));
                if request_dependent {
                    return Err(CompileError::InvalidRoute {
                        message: "cache cannot be combined with a request-dependent \
                                  `rewrite`, `header_up`, `headers_up_replace`, or \
                                  `copy_headers` on the same proxy: the cache key is \
                                  the client URL and would conflate responses for \
                                  different upstream resources. Remove the dynamic \
                                  mutation or disable `cache`."
                            .to_string(),
                    });
                }
            }

            let retry = &proxy.retry;
            if !(1..=16).contains(&retry.max_attempts) {
                return Err(CompileError::InvalidRoute {
                    message: "retry max_attempts must be between 1 and 16".to_string(),
                });
            }
            if retry
                .total_timeout_ms
                .is_some_and(|value| value == 0 || value > 31_536_000_000)
            {
                return Err(CompileError::InvalidRoute {
                    message: "retry total_timeout_ms must be between 1 ms and 365 days".to_string(),
                });
            }
            if retry.backoff_ms > 31_536_000_000 {
                return Err(CompileError::InvalidRoute {
                    message: "retry backoff_ms must not exceed 365 days".to_string(),
                });
            }
            if retry
                .total_timeout_ms
                .is_some_and(|total| retry.max_attempts > 1 && retry.backoff_ms >= total)
            {
                return Err(CompileError::InvalidRoute {
                    message: "retry backoff_ms must be shorter than total_timeout_ms".to_string(),
                });
            }

            // 🧱 The predicate tree is recursive and reachable from the Admin
            // API, so both its depth and its width are bounded here rather than
            // in the DSL adapter — a config posted as JSON never passes through
            // the adapter at all. 64 alternatives is already more retry rules
            // than anyone has written on purpose.
            if retry.retry_match.len() > 64 {
                return Err(CompileError::InvalidRoute {
                    message: "retry_match accepts at most 64 alternatives".to_string(),
                });
            }
            for predicate in &retry.retry_match {
                if predicate.depth() > pingclair_core::config::MAX_RETRY_PREDICATE_DEPTH {
                    return Err(CompileError::InvalidRoute {
                        message: format!(
                            "a retry_match condition nests deeper than {} levels",
                            pingclair_core::config::MAX_RETRY_PREDICATE_DEPTH
                        ),
                    });
                }
                // 🔢 The bounds the flat `status_codes` and `methods` lists
                // used to carry now live on the shapes that replaced them, so
                // both configuration paths get them: a list of hundreds of
                // statuses is a typo, and 3xx is not a failure.
                let mut out_of_bounds = None;
                predicate.for_each_condition(&mut |condition| {
                    if out_of_bounds.is_some() {
                        return;
                    }
                    out_of_bounds = match condition {
                        pingclair_core::config::RetryPredicate::Status { any_of } => {
                            (any_of.is_empty()
                                || any_of.len() > 200
                                || any_of.iter().collect::<HashSet<_>>().len() != any_of.len()
                                || any_of.iter().any(|status| !(400..=599).contains(status)))
                            .then(|| {
                                "retry_match status lists must be non-empty, unique, 4xx/5xx                                  only, and at most 200 entries"
                                    .to_string()
                            })
                        }
                        pingclair_core::config::RetryPredicate::StatusAtLeast { code } => {
                            (!(400..=599).contains(code)).then(|| {
                                "retry_match status thresholds must be a 4xx or 5xx value"
                                    .to_string()
                            })
                        }
                        // 🧭 Non-idempotent methods are allowed when the
                        // operator names them explicitly, because the format
                        // accepts them. The runtime only honours them for
                        // connection failures, and says so with a warning
                        // when it builds the route (`retry::non_idempotent_methods`).
                        pingclair_core::config::RetryPredicate::Method { any_of } => {
                            (any_of.is_empty()
                                || any_of.len() > 12
                                || any_of.iter().collect::<HashSet<_>>().len() != any_of.len())
                            .then(|| {
                                "retry_match method lists must be non-empty, unique, and at most                                  12 entries"
                                    .to_string()
                            })
                        }
                        _ => None,
                    };
                });
                if let Some(message) = out_of_bounds {
                    return Err(CompileError::InvalidRoute { message });
                }

                // 🔤 Compiled here so an invalid pattern is a load error rather
                // than a surprise on the first failed attempt — the moment the
                // server is least able to absorb one.
                let mut invalid = None;
                predicate.for_each_regex(&mut |pattern| {
                    if invalid.is_none()
                        && let Err(error) = regex::Regex::new(pattern)
                    {
                        invalid = Some(format!("`{pattern}` is not a valid regex: {error}"));
                    }
                });
                if let Some(message) = invalid {
                    return Err(CompileError::InvalidRoute {
                        message: format!("retry_match {message}"),
                    });
                }
            }

            // 🧱 `-1` is the encoding for `unlimited` and `0` means "stream";
            // every other negative number is a value nobody can have meant.
            // The DSL can only produce `-1` or a non-negative size, so this
            // guards the JSON path — which is exactly the path that reaches
            // the runtime without passing the adapter.
            for (name, value) in [
                ("request_buffers", proxy.request_buffer_bytes),
                ("response_buffers", proxy.response_buffer_bytes),
            ] {
                if value.is_some_and(|bytes| bytes < -1) {
                    return Err(CompileError::InvalidRoute {
                        message: format!(
                            "{name} must be a size in bytes, 0 to stream, or -1 for unlimited"
                        ),
                    });
                }
            }

            if let Some(fastcgi) = &proxy.fastcgi {
                if proxy.proxy_protocol.is_some() {
                    return Err(CompileError::InvalidRoute {
                        message: "fastcgi transport does not support proxy_protocol".to_string(),
                    });
                }
                if let Err(message) = validate_fastcgi_split_path(&fastcgi.split_path) {
                    return Err(CompileError::InvalidRoute { message });
                }
            }

            let overload = &proxy.overload;
            if overload
                .max_in_flight
                .is_some_and(|value| value == 0 || value > 1_000_000)
                || overload
                    .upstream_max_connections
                    .is_some_and(|value| value == 0 || value > 1_000_000)
                || overload.max_pending > 1_000_000
            {
                return Err(CompileError::InvalidRoute {
                    message: "overload limits must be between 1 and 1000000".to_string(),
                });
            }
            if overload.max_pending > 0 && overload.max_in_flight.is_none() {
                return Err(CompileError::InvalidRoute {
                    message: "overload max_pending requires max_in_flight".to_string(),
                });
            }
            if **overload != pingclair_core::config::OverloadConfig::default()
                && overload.max_in_flight.is_none()
                && overload.max_pending == 0
                && overload.upstream_max_connections.is_none()
            {
                return Err(CompileError::InvalidRoute {
                    message: "overload requires at least one active limit".to_string(),
                });
            }
            if overload.max_pending > 0
                && (overload.pending_timeout_ms == 0
                    || overload.pending_timeout_ms > 31_536_000_000)
            {
                return Err(CompileError::InvalidRoute {
                    message:
                        "overload pending_timeout_ms must be between 1 ms and 365 days when queuing"
                            .to_string(),
                });
            }

            let breaker = &proxy.circuit_breaker;
            if !breaker.enabled()
                && **breaker != pingclair_core::config::CircuitBreakerConfig::default()
            {
                return Err(CompileError::InvalidRoute {
                    message: "circuit_breaker requires consecutive_failures or error_rate_percent"
                        .to_string(),
                });
            }
            if breaker
                .consecutive_failures
                .is_some_and(|value| value == 0 || value > 1_000_000)
            {
                return Err(CompileError::InvalidRoute {
                    message: "circuit_breaker consecutive_failures must be between 1 and 1000000"
                        .to_string(),
                });
            }
            if breaker
                .error_rate_percent
                .is_some_and(|value| !(1..=100).contains(&value))
            {
                return Err(CompileError::InvalidRoute {
                    message: "circuit_breaker error_rate_percent must be between 1 and 100"
                        .to_string(),
                });
            }
            if breaker.enabled()
                && (breaker.minimum_requests == 0
                    || breaker.window_requests == 0
                    || breaker.minimum_requests > breaker.window_requests
                    || breaker.window_requests > 10_000)
            {
                return Err(CompileError::InvalidRoute {
                    message:
                        "circuit_breaker requires 1 <= minimum_requests <= window_requests <= 10000"
                            .to_string(),
                });
            }
            if breaker.enabled()
                && (breaker.open_duration_ms == 0
                    || breaker.open_duration_ms > 31_536_000_000
                    || breaker.half_open_requests == 0
                    || breaker.half_open_requests > 1_000)
            {
                return Err(CompileError::InvalidRoute {
                    message: "circuit_breaker recovery values are outside their safe bounds"
                        .to_string(),
                });
            }
            if breaker
                .failure_statuses
                .iter()
                .any(|status| !(400..=599).contains(status))
                || breaker.failure_statuses.len() > 200
                || breaker
                    .failure_statuses
                    .iter()
                    .collect::<HashSet<_>>()
                    .len()
                    != breaker.failure_statuses.len()
            {
                return Err(CompileError::InvalidRoute {
                    message: "circuit_breaker failure_statuses must be unique 4xx or 5xx values"
                        .to_string(),
                });
            }

            if let Some(health) = &proxy.health_check {
                validate_health_check(health)?;
            }
            validate_upstream_tls(&proxy.upstream_tls)?;
            // ⚖️ A drained pool or an out-of-range weight (see that module).
            crate::upstream_weights::validate_upstream_weights(proxy)?;
            for entry in &proxy.handle_response {
                for inner in &entry.handlers {
                    validate_proxy_protection_handler(inner)?;
                }
            }
        }
        HandlerConfig::RateLimit {
            requests,
            window_secs,
            burst,
            key,
            ..
        } => {
            if *requests == 0 || *requests > 1_000_000_000 {
                return Err(CompileError::InvalidRoute {
                    message: "rate_limit requests must be between 1 and 1000000000".to_string(),
                });
            }
            if *window_secs == 0 || *window_secs > 86_400 {
                return Err(CompileError::InvalidRoute {
                    message: "rate_limit window_secs must be between 1 and 86400".to_string(),
                });
            }
            if *burst > 1_000_000_000 || requests.checked_add(*burst).is_none() {
                return Err(CompileError::InvalidRoute {
                    message: "rate_limit burst must not exceed 1000000000".to_string(),
                });
            }
            if let Some(CoreRateLimitKey::Header(name) | CoreRateLimitKey::Tenant(name)) = key
                && (name.len() > 128 || http::HeaderName::from_bytes(name.as_bytes()).is_err())
            {
                return Err(CompileError::InvalidRoute {
                    message: "rate_limit key header must be a valid HTTP field name".to_string(),
                });
            }
        }
        HandlerConfig::LogAppend(config) if config.early => {
            return Err(CompileError::InvalidRoute {
                message: "log_append `<` (early) is not implemented; the runtime resolves \
                          every append after the handler chain"
                    .to_string(),
            });
        }
        HandlerConfig::Cors {
            allowed_origins,
            allow_credentials,
            ..
        } => {
            // 🚫 An empty origin list used to mean "reflect any Origin". With
            // `allow_credentials` that is a credentialed cross-origin read
            // for every website; make the operator spell `*` deliberately and
            // refuse the combination that cannot be made safe.
            if allowed_origins.is_empty() {
                return Err(CompileError::InvalidRoute {
                    message: "cors must name at least one origin; an empty list would \
                              reflect every Origin"
                        .to_string(),
                });
            }
            if *allow_credentials && allowed_origins.iter().any(|origin| origin == "*") {
                return Err(CompileError::InvalidRoute {
                    message: "cors cannot combine `*` with `allow_credentials`; name the \
                              allowed origins explicitly"
                        .to_string(),
                });
            }
        }
        HandlerConfig::Headers { replace, .. } | HandlerConfig::RequestHeaders { replace, .. } => {
            for replacement in replace {
                validate_regex_pattern(&replacement.search_regexp, "header replacement")?;
            }
        }
        HandlerConfig::Rewrite {
            regex: Some(pattern),
            ..
        } => validate_regex_pattern(pattern, "rewrite")?,
        HandlerConfig::TryFiles {
            files, fallback, ..
        } => {
            for candidate in files {
                validate_try_files_candidate(candidate)?;
            }
            if let Some(fallback) = fallback {
                validate_proxy_protection_handler(fallback)?;
            }
        }
        HandlerConfig::Intercept { handlers } => {
            for entry in handlers {
                for inner in &entry.handlers {
                    validate_proxy_protection_handler(inner)?;
                }
            }
        }
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                validate_proxy_protection_handler(&element.handler)?;
            }
        }
        HandlerConfig::HandleErrors { errors } => {
            for handlers in errors.values() {
                for handler in handlers {
                    validate_proxy_protection_handler(handler)?;
                }
            }
        }
        // Exhaustive list so new handler variants that carry nested handlers
        // cannot bypass proxy/protection validation via a wildcard arm.
        HandlerConfig::FileServer { .. }
        | HandlerConfig::AcmeServer(_)
        | HandlerConfig::Templates { .. }
        | HandlerConfig::CopyResponse { .. }
        | HandlerConfig::CopyResponseHeaders { .. }
        | HandlerConfig::ForwardAuth(_)
        | HandlerConfig::Jwt(_)
        | HandlerConfig::Trace(_)
        | HandlerConfig::ResponseReplace(_)
        | HandlerConfig::ResponseStatusReplace(_)
        | HandlerConfig::Redirect { .. }
        | HandlerConfig::Abort
        | HandlerConfig::Metrics { .. }
        | HandlerConfig::RequestBody { .. }
        | HandlerConfig::Respond { .. }
        | HandlerConfig::Error { .. }
        | HandlerConfig::LogSkip
        | HandlerConfig::Vars { .. }
        | HandlerConfig::Map(_)
        | HandlerConfig::LogName { .. }
        | HandlerConfig::BasicAuth { .. }
        | HandlerConfig::AccessControl(_) => {}
        HandlerConfig::LogAppend(_) => {}
        HandlerConfig::Rewrite { regex: None, .. } => {}
    }
    Ok(())
}

/// 🛡️ Walks a handler tree and validates every matcher it guards.
///
/// The matcher is what `try_files` compiles to, so the rules that used to sit
/// on the `try_files` handler have to live here or the Pingclairfile path
/// would lose them entirely.
fn validate_matchers_under(handler: &HandlerConfig) -> CompileResult<()> {
    match handler {
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                if let Some(matcher) = &element.matcher {
                    validate_matcher(matcher)?;
                }
                validate_matchers_under(&element.handler)?;
            }
        }
        HandlerConfig::HandleErrors { errors } => {
            for handlers in errors.values() {
                for handler in handlers {
                    validate_matchers_under(handler)?;
                }
            }
        }
        HandlerConfig::Intercept { handlers } => {
            for entry in handlers {
                for inner in &entry.handlers {
                    validate_matchers_under(inner)?;
                }
            }
        }
        HandlerConfig::ReverseProxy(proxy) => {
            for entry in &proxy.handle_response {
                for inner in &entry.handlers {
                    validate_matchers_under(inner)?;
                }
            }
        }
        HandlerConfig::TryFiles {
            files, fallback, ..
        } => {
            for candidate in files {
                validate_try_files_candidate(candidate)?;
            }
            if let Some(fallback) = fallback {
                validate_matchers_under(fallback)?;
            }
        }
        // 📁 The index is joined onto a directory after the request path has
        // already been confined, so it is the one path component nothing else
        // was treating as untrusted.
        HandlerConfig::FileServer { index, hide, .. } => {
            for entry in index {
                validate_file_server_index(entry)?;
            }
            for pattern in hide {
                validate_hide_pattern(pattern)?;
            }
        }
        // Exhaustive list so new container variants cannot bypass matcher
        // validation via a wildcard arm.
        HandlerConfig::AcmeServer(_)
        | HandlerConfig::Templates { .. }
        | HandlerConfig::CopyResponse { .. }
        | HandlerConfig::CopyResponseHeaders { .. }
        | HandlerConfig::ForwardAuth(_)
        | HandlerConfig::Jwt(_)
        | HandlerConfig::Trace(_)
        | HandlerConfig::ResponseReplace(_)
        | HandlerConfig::ResponseStatusReplace(_)
        | HandlerConfig::Redirect { .. }
        | HandlerConfig::Rewrite { .. }
        | HandlerConfig::Abort
        | HandlerConfig::Metrics { .. }
        | HandlerConfig::RequestHeaders { .. }
        | HandlerConfig::RequestBody { .. }
        | HandlerConfig::Respond { .. }
        | HandlerConfig::Error { .. }
        | HandlerConfig::Headers { .. }
        | HandlerConfig::LogSkip
        | HandlerConfig::Vars { .. }
        | HandlerConfig::Map(_)
        | HandlerConfig::LogAppend(_)
        | HandlerConfig::LogName { .. }
        | HandlerConfig::BasicAuth { .. }
        | HandlerConfig::RateLimit { .. }
        | HandlerConfig::Cors { .. }
        | HandlerConfig::AccessControl(_) => {}
    }
    Ok(())
}

/// 🗂️ Built-in filesystem backend modules supported by this build.
const BUILTIN_FILESYSTEM_MODULES: &[&str] = pingclair_core::config::BUILTIN_FILESYSTEM_MODULES;

/// 🛡️ Validates every named backend declared under `global.filesystems`.
fn validate_global_filesystems(
    filesystems: &std::collections::BTreeMap<
        String,
        pingclair_core::config::FilesystemBackendConfig,
    >,
) -> CompileResult<()> {
    for (name, cfg) in filesystems {
        pingclair_core::config::validate_filesystem_backend_config(name, cfg)
            .map_err(|message| CompileError::InvalidServer { message })?;
    }
    Ok(())
}

/// 🛡️ Checks one `file_server { fs ... }`, `fs <name>`, or `vars fs <name>` value.
fn validate_fs_reference(
    raw: &str,
    declared: &std::collections::BTreeMap<String, pingclair_core::config::FilesystemBackendConfig>,
    allow_general_placeholder: bool,
) -> CompileResult<()> {
    if raw.is_empty() || raw == "{http.vars.fs}" || raw == "{vars.fs}" {
        return Ok(());
    }
    if raw.contains('{') {
        if allow_general_placeholder {
            return Ok(());
        }
        return Err(CompileError::InvalidRoute {
            message: format!(
                "file_server `fs` accepts a declared backend name or `{{http.vars.fs}}`, got `{raw}`"
            ),
        });
    }
    if declared.contains_key(raw) {
        return Ok(());
    }
    let declared_list = if declared.is_empty() {
        "none".to_string()
    } else {
        declared
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    };
    Err(CompileError::InvalidRoute {
        message: format!(
            "unknown filesystem backend `{raw}`; declared filesystems: {declared_list}; \
             built-in modules in this build: {}",
            BUILTIN_FILESYSTEM_MODULES.join(", ")
        ),
    })
}

/// 🔎 Recursively validates every `FileServer.fs` and `vars fs` reference.
fn validate_fs_references_under(
    handler: &HandlerConfig,
    declared: &std::collections::BTreeMap<String, pingclair_core::config::FilesystemBackendConfig>,
) -> CompileResult<()> {
    match handler {
        HandlerConfig::FileServer { fs: Some(name), .. } => {
            validate_fs_reference(name, declared, false)?;
        }
        HandlerConfig::Vars { values } => {
            if let Some(name) = values.get("fs") {
                validate_fs_reference(name, declared, true)?;
            }
        }
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                validate_fs_references_under(&element.handler, declared)?;
            }
        }
        HandlerConfig::HandleErrors { errors } => {
            for handlers in errors.values() {
                for inner in handlers {
                    validate_fs_references_under(inner, declared)?;
                }
            }
        }
        HandlerConfig::TryFiles {
            fallback: Some(fallback),
            ..
        } => {
            validate_fs_references_under(fallback, declared)?;
        }
        HandlerConfig::Intercept { handlers } => {
            for entry in handlers {
                for inner in &entry.handlers {
                    validate_fs_references_under(inner, declared)?;
                }
            }
        }
        HandlerConfig::ReverseProxy(proxy) => {
            for entry in &proxy.handle_response {
                for inner in &entry.handlers {
                    validate_fs_references_under(inner, declared)?;
                }
            }
        }
        HandlerConfig::FileServer { fs: None, .. }
        | HandlerConfig::TryFiles { fallback: None, .. }
        | HandlerConfig::AcmeServer(_)
        | HandlerConfig::Templates { .. }
        | HandlerConfig::CopyResponse { .. }
        | HandlerConfig::CopyResponseHeaders { .. }
        | HandlerConfig::ForwardAuth(_)
        | HandlerConfig::Jwt(_)
        | HandlerConfig::Trace(_)
        | HandlerConfig::ResponseReplace(_)
        | HandlerConfig::ResponseStatusReplace(_)
        | HandlerConfig::Redirect { .. }
        | HandlerConfig::Rewrite { .. }
        | HandlerConfig::Abort
        | HandlerConfig::Metrics { .. }
        | HandlerConfig::RequestHeaders { .. }
        | HandlerConfig::RequestBody { .. }
        | HandlerConfig::Respond { .. }
        | HandlerConfig::Error { .. }
        | HandlerConfig::Headers { .. }
        | HandlerConfig::LogSkip
        | HandlerConfig::Map(_)
        | HandlerConfig::LogAppend(_)
        | HandlerConfig::LogName { .. }
        | HandlerConfig::BasicAuth { .. }
        | HandlerConfig::RateLimit { .. }
        | HandlerConfig::Cors { .. }
        | HandlerConfig::AccessControl(_) => {}
    }
    Ok(())
}

/// 🚫 Rejects handlers inside `intercept` or `handle_response` subroutes that
/// `pingclair-proxy`'s `evaluate_response_handlers` skips at runtime.
///
/// Accepting dead `jwt`, `basic_auth`, `access_control`, `rate_limit`, or
/// `cors` entries inside a response subroute creates security configuration
/// that validates cleanly and enforces nothing.
fn validate_response_subroute_handlers(
    handler: &HandlerConfig,
    in_response_subroute: bool,
) -> CompileResult<()> {
    if in_response_subroute {
        let unsupported = match handler {
            // Supported by `pingclair-proxy/src/http_policy.rs::evaluate_response_handlers`.
            HandlerConfig::Headers { .. }
            | HandlerConfig::CopyResponseHeaders { .. }
            | HandlerConfig::Vars { .. }
            | HandlerConfig::Respond { .. }
            | HandlerConfig::Error { .. }
            | HandlerConfig::Metrics { .. }
            | HandlerConfig::CopyResponse { .. }
            | HandlerConfig::Rewrite {
                replace: Some(_), ..
            }
            | HandlerConfig::FileServer { .. } => None,
            // Skipped at runtime in `http_policy.rs` (lines 398-405 and 518-536).
            HandlerConfig::Intercept { .. } => Some("intercept"),
            HandlerConfig::ForwardAuth(_) => Some("forward_auth"),
            HandlerConfig::ReverseProxy(_) => Some("reverse_proxy"),
            HandlerConfig::Redirect { .. } => Some("redirect"),
            HandlerConfig::Rewrite { replace: None, .. } => Some("rewrite (without replace)"),
            HandlerConfig::Templates { .. } => Some("templates"),
            HandlerConfig::LogSkip => Some("log_skip"),
            HandlerConfig::BasicAuth { .. } => Some("basic_auth"),
            HandlerConfig::Jwt(_) => Some("jwt"),
            HandlerConfig::Trace(_) => Some("trace"),
            HandlerConfig::RateLimit { .. } => Some("rate_limit"),
            HandlerConfig::Cors { .. } => Some("cors"),
            HandlerConfig::AccessControl(_) => Some("access_control"),
            HandlerConfig::TryFiles { .. } => Some("try_files"),
            HandlerConfig::AcmeServer(_) => Some("acme_server"),
            HandlerConfig::HandleErrors { .. } => Some("handle_errors"),
            HandlerConfig::FirstMatch { .. } => Some("first_match"),
            HandlerConfig::HandlePath { .. } => Some("handle_path"),
            HandlerConfig::Pipeline { .. } => Some("pipeline"),
            HandlerConfig::RequestHeaders { .. } => Some("request_headers"),
            HandlerConfig::RequestBody { .. } => Some("request_body"),
            HandlerConfig::ResponseReplace(_) => Some("response_replace"),
            HandlerConfig::ResponseStatusReplace(_) => Some("response_status_replace"),
            HandlerConfig::Map(_) => Some("map"),
            HandlerConfig::LogAppend(_) => Some("log_append"),
            HandlerConfig::LogName { .. } => Some("log_name"),
            HandlerConfig::Abort => Some("abort"),
        };
        if let Some(name) = unsupported {
            return Err(CompileError::InvalidRoute {
                message: format!(
                    "handler `{name}` cannot execute inside a response subroute \
                     (`intercept` or `handle_response`); the runtime would skip it"
                ),
            });
        }
        return Ok(());
    }

    match handler {
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                validate_response_subroute_handlers(&element.handler, false)?;
            }
        }
        HandlerConfig::HandleErrors { errors } => {
            for handlers in errors.values() {
                for inner in handlers {
                    validate_response_subroute_handlers(inner, false)?;
                }
            }
        }
        HandlerConfig::TryFiles {
            fallback: Some(fallback),
            ..
        } => validate_response_subroute_handlers(fallback, false)?,
        HandlerConfig::Intercept { handlers } => {
            for entry in handlers {
                for inner in &entry.handlers {
                    validate_response_subroute_handlers(inner, true)?;
                }
            }
        }
        HandlerConfig::ReverseProxy(proxy) => {
            for entry in &proxy.handle_response {
                for inner in &entry.handlers {
                    validate_response_subroute_handlers(inner, true)?;
                }
            }
        }
        HandlerConfig::FileServer { .. }
        | HandlerConfig::AcmeServer(_)
        | HandlerConfig::Templates { .. }
        | HandlerConfig::CopyResponse { .. }
        | HandlerConfig::CopyResponseHeaders { .. }
        | HandlerConfig::ForwardAuth(_)
        | HandlerConfig::Jwt(_)
        | HandlerConfig::Trace(_)
        | HandlerConfig::ResponseReplace(_)
        | HandlerConfig::ResponseStatusReplace(_)
        | HandlerConfig::Redirect { .. }
        | HandlerConfig::Rewrite { .. }
        | HandlerConfig::Abort
        | HandlerConfig::Metrics { .. }
        | HandlerConfig::RequestHeaders { .. }
        | HandlerConfig::RequestBody { .. }
        | HandlerConfig::Respond { .. }
        | HandlerConfig::Error { .. }
        | HandlerConfig::Headers { .. }
        | HandlerConfig::LogSkip
        | HandlerConfig::Vars { .. }
        | HandlerConfig::Map(_)
        | HandlerConfig::LogAppend(_)
        | HandlerConfig::LogName { .. }
        | HandlerConfig::BasicAuth { .. }
        | HandlerConfig::RateLimit { .. }
        | HandlerConfig::Cors { .. }
        | HandlerConfig::AccessControl(_)
        | HandlerConfig::TryFiles { fallback: None, .. } => {}
    }
    Ok(())
}

/// 🧭 Refuses `match { … }` inside a response subroute's `header` block.
///
/// Upstream evaluates such a gate against the response the *subroute* produces,
/// not the one it was handed. Measured 2026-09-24 against an origin answering
/// 500: `handle_response @err { header { match { status 502 } … } respond
/// "handled" 502 }` applies its header, while the same block gated on
/// `status 500` — the upstream's status — does not
/// (`verify/impl-gaps-ab/runtime/41/caddy/case-inner-status502/` and
/// `case-inner-status500/`). Honouring that here means evaluating the gate once
/// the subroute has composed its answer, which this build does not do, and
/// dropping the gate instead would turn a written matcher into a silent no-op.
///
/// 🚪 The Caddyfile adapter refuses this shape too. This walk is what stops a
/// hand-written JSON document from taking the door the adapter closed, which is
/// the rule `validate_config` exists to keep.
fn validate_gated_headers(
    handler: &HandlerConfig,
    in_response_subroute: bool,
) -> CompileResult<()> {
    match handler {
        HandlerConfig::Headers {
            require: Some(_), ..
        } if in_response_subroute => Err(CompileError::InvalidServer {
            message: "`header { match { … } }` inside `handle_response` is not implemented: \
                      the matcher would have to be judged against the response the \
                      subroute itself produces, not the upstream response it was handed. \
                      Move the gated block to the site level, or drop the `match`."
                .to_string(),
        }),
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                validate_gated_headers(&element.handler, in_response_subroute)?;
            }
            Ok(())
        }
        HandlerConfig::HandleErrors { errors } => {
            for handlers in errors.values() {
                for handler in handlers {
                    validate_gated_headers(handler, in_response_subroute)?;
                }
            }
            Ok(())
        }
        // 🧭 The two doors into a response subroute: `intercept`, and
        // `reverse_proxy`'s `handle_response` entries.
        HandlerConfig::Intercept { handlers } => {
            for entry in handlers {
                for handler in &entry.handlers {
                    validate_gated_headers(handler, true)?;
                }
            }
            Ok(())
        }
        HandlerConfig::ReverseProxy(proxy) => {
            for entry in &proxy.handle_response {
                for handler in &entry.handlers {
                    validate_gated_headers(handler, true)?;
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// 🛡️ Validates every rule this build has about the matchers in one tree.
fn validate_matcher(matcher: &pingclair_core::config::Matcher) -> CompileResult<()> {
    match matcher {
        pingclair_core::config::Matcher::File {
            try_files,
            try_policy,
            ..
        } => {
            for candidate in try_files {
                validate_try_files_candidate(candidate)?;
            }
            // 🚫 An unrecognised policy matches nothing at all, which reads as
            // "no candidate exists" — the same symptom as a typo in a filename.
            if let Some(policy) = try_policy
                && !matches!(
                    policy.as_str(),
                    "" | "first_exist"
                        | "first_exist_fallback"
                        | "largest_size"
                        | "smallest_size"
                        | "most_recently_modified"
                )
            {
                return Err(CompileError::InvalidRoute {
                    message: format!(
                        "file matcher policy `{policy}` is not one of first_exist, \
                         first_exist_fallback, largest_size, smallest_size, \
                         most_recently_modified"
                    ),
                });
            }
            Ok(())
        }
        pingclair_core::config::Matcher::PathRegexp { pattern, .. }
        | pingclair_core::config::Matcher::HeaderRegexp { pattern, .. } => {
            validate_regex_pattern(pattern, "matcher")?;
            Ok(())
        }
        pingclair_core::config::Matcher::Header { condition, .. }
        | pingclair_core::config::Matcher::Query { condition, .. } => {
            if let pingclair_core::config::MatcherCondition::Regex(pattern) = condition {
                validate_regex_pattern(pattern, "matcher")?;
            }
            Ok(())
        }
        pingclair_core::config::Matcher::And(left, right)
        | pingclair_core::config::Matcher::Or(left, right) => {
            validate_matcher(left)?;
            validate_matcher(right)
        }
        pingclair_core::config::Matcher::Host(hosts) => {
            if hosts.is_empty() {
                return Err(CompileError::InvalidRoute {
                    message: "host matcher requires at least one hostname".to_string(),
                });
            }
            for host in hosts {
                if let Err(error) = pingclair_core::config::normalize_host_matcher_entry(host) {
                    return Err(CompileError::InvalidRoute {
                        message: format!("host matcher has {error}"),
                    });
                }
            }
            Ok(())
        }
        // 🧰 A `vars` matcher key in braces is a placeholder, and the same
        // short list answers it that answers a `file` matcher candidate.
        pingclair_core::config::Matcher::Vars { name, .. } => validate_vars_matcher_key(name),
        pingclair_core::config::Matcher::MaxmindGeolocation(spec) => {
            pingclair_core::geoip::validate_matcher_spec(spec).map_err(|err| {
                CompileError::InvalidRoute {
                    message: err.to_string(),
                }
            })
        }
        pingclair_core::config::Matcher::Not(inner) => validate_matcher(inner),
        pingclair_core::config::Matcher::Path { .. }
        | pingclair_core::config::Matcher::Method { .. }
        | pingclair_core::config::Matcher::RemoteIp(_)
        | pingclair_core::config::Matcher::ClientIp(_)
        | pingclair_core::config::Matcher::Protocol(_) => Ok(()),
    }
}

/// 🧪 Refuses a regular expression the runtime would silently fail to compile.
///
/// A bad pattern in the DSL adapter is rejected there, but a hand-written
/// JSON document (and therefore the Admin API) reached
/// `CompiledMatcher::collect_regexes`, which skips `Err` and leaves the node
/// permanently non-matching. A guard that never matches is an open door, so
/// the shared validator checks every pattern, not just the adapter.
fn validate_regex_pattern(pattern: &str, context: &str) -> CompileResult<()> {
    regex::Regex::new(pattern).map_err(|error| CompileError::InvalidRoute {
        message: format!("{context} regular expression `{pattern}` is invalid: {error}"),
    })?;
    Ok(())
}

/// 🛡️ Rejects a `vars` matcher key that names a placeholder nothing resolves.
///
/// Two spellings mean two different things, and only one of them is a
/// placeholder. Braces are the placeholder form — `{http.request.method}` —
/// and a bare key is a variable name the request's own `vars` map is asked for,
/// so any name is legal there: whether it was set is decided per request by
/// `vars` rules this same configuration writes.
///
/// 🚫 The brace form is checked against [`MATCHER_PLACEHOLDERS`] for the same
/// reason a `try_files` candidate is. A name the resolver does not know does
/// not fail — it resolves to the empty string on every request — so the
/// matcher would compile, load, and silently never match. That is the shape
/// this build refuses rather than ships, and it is checked here rather than in
/// the adapter because the Admin API deserialises straight into the canonical
/// types and never sees the adapter at all.
fn validate_vars_matcher_key(key: &str) -> CompileResult<()> {
    let Some(placeholder) = key
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
        .filter(|rest| !rest.contains('{') && !rest.contains('}'))
    else {
        return Ok(());
    };
    let known = MATCHER_PLACEHOLDERS.contains(&placeholder)
        || MATCHER_PLACEHOLDER_PREFIXES
            .iter()
            .any(|prefix| placeholder.starts_with(prefix));
    if known {
        return Ok(());
    }
    Err(CompileError::InvalidRoute {
        message: format!(
            "vars matcher key `{key}` names a placeholder a matcher cannot resolve; it \
             understands {}",
            MATCHER_PLACEHOLDERS.join(", ")
        ),
    })
}

/// 🛡️ Rejects a candidate that could leave the document root or that names a
/// placeholder nothing expands.
///
/// The `..` rule exists so the request path never has to be re-examined. The
/// candidates come from configuration and the request path is normalized long
/// before a matcher sees it, so if no candidate can spell `..` then no request
/// can produce one either — confinement stays lexical and costs nothing per
/// request, which is the same bargain the static file server makes. The
/// matcher refuses `..` again at request time; this is the half that tells the
/// operator, rather than silently never matching.
///
/// 🚫 The placeholder rule is the fail-closed half. A name the matcher cannot
/// resolve would be looked up as a file whose name contains braces, find
/// nothing, and fall through — a misconfiguration that behaves exactly like a
/// missing file. The set it checks against is the matcher's own, so the two
/// cannot drift: see `MATCHER_PLACEHOLDERS`.
/// 🚫 Refuses a `file_server` index that could name something outside the root.
///
/// An index is a **filename**, not a path to go looking with — `index.html`,
/// maybe `index/default.html`. The reason it needs its own validation is that it
/// is joined onto a directory *after* the request path has already been confined,
/// so nothing downstream was treating it as untrusted. And `Path::join` has a
/// rule that turns a careless value into an escape rather than an error: joining
/// an **absolute** path discards everything on the left, so an index of
/// `/etc/passwd` does not resolve under the root, it *replaces* the root.
///
/// Rejected here, at load, because a misconfiguration that fails closed at the
/// first request is still a site that serves the wrong file until somebody
/// notices. The runtime keeps its own containment check as a second line — see
/// `pingclair-static`'s `resolve_path` — but this is where an operator gets told.
///
/// 📌 In `validate_config` rather than only in the Caddyfile adapter, because the
/// Admin API deserialises straight into the canonical types and never sees the
/// adapter. A rule that lives only in the DSL is a rule with a JSON-shaped hole
/// in it — this codebase has paid for that one twice.
/// 🙈 Refuses a `hide` glob that cannot be compiled.
///
/// The file server used to drop such a pattern with a warning and start
/// anyway, so `hide [secret` hid nothing and served the files the operator
/// meant to keep private. A hide rule is security policy, and a broken one
/// fails closed: the server does not start until it is fixed.
///
/// 📌 Only a pattern without a separator is a glob; one with a separator is a
/// literal path prefix, in which `[` is an ordinary character. The split is
/// the one `HidePolicy::new` makes in pingclair-static.
fn validate_hide_pattern(pattern: &str) -> CompileResult<()> {
    let is_prefix = pattern.contains('/') || pattern.contains(std::path::MAIN_SEPARATOR);
    if is_prefix {
        // 🚫 A prefix is joined onto the document root and compared with
        // `Path::starts_with`, which never contains `..`: `hide
        // sub/../private` was accepted and hid nothing. Reject the component
        // rather than normalise it silently, so the operator sees the mistake.
        if pattern
            .split(['/', std::path::MAIN_SEPARATOR])
            .any(|component| component == "..")
        {
            return Err(CompileError::InvalidRoute {
                message: format!(
                    "file_server hide pattern `{pattern}` contains a `..` component; \
                     hide prefixes are resolved against the document root and a `..` \
                     would never match, so write the resolved path instead"
                ),
            });
        }
        return Ok(());
    }
    if pingclair_core::server::ComponentGlob::new(pattern).is_some() {
        return Ok(());
    }
    Err(CompileError::InvalidRoute {
        message: format!(
            "file_server hide pattern `{pattern}` has a `[` set that never closes, so it \
             would hide nothing; close the set, or write `[[]` for a literal `[`"
        ),
    })
}

fn validate_file_server_index(index: &str) -> CompileResult<()> {
    let reject = |reason: &str| {
        Err(CompileError::InvalidRoute {
            message: format!("file_server index `{index}` {reason}"),
        })
    };
    if index.is_empty() {
        return reject("is empty, so it names the directory itself rather than a file in it");
    }
    // 🪟 A leading `/` — or a Windows drive or UNC prefix — makes `Path::join`
    // throw the document root away entirely.
    if index.starts_with('/') || index.starts_with('\\') {
        return reject(
            "is absolute; an index is a filename resolved inside the directory, and an \
             absolute value would replace the document root instead of extending it",
        );
    }
    if index.contains(':') {
        return reject(
            "contains `:`, which some platforms read as a drive or stream prefix and would \
             resolve outside the document root",
        );
    }
    // 🪟 Backslash is a separator on Windows and an ordinary filename character
    // on Unix, so a value containing one means two different files depending on
    // where the server runs. Neither reading is worth guessing at.
    if index.contains('\\') {
        return reject(
            "contains a backslash, which is a path separator on some platforms and a \
             filename character on others",
        );
    }
    if index.split('/').any(|segment| segment == "..") {
        return reject("contains `..`, which would resolve outside the document root");
    }
    Ok(())
}

fn validate_try_files_candidate(candidate: &str) -> CompileResult<()> {
    if candidate.split('/').any(|segment| segment == "..") {
        return Err(CompileError::InvalidRoute {
            message: format!(
                "try_files candidate `{candidate}` contains `..`, which would resolve outside \
                 the document root"
            ),
        });
    }
    let mut rest = candidate;
    while let Some(start) = rest.find('{') {
        let Some(end) = rest[start..].find('}') else {
            return Err(CompileError::InvalidRoute {
                message: format!(
                    "try_files candidate `{candidate}` has an unclosed `{{`, so part of it would \
                     be taken as a literal filename"
                ),
            });
        };
        let name = &rest[start + 1..start + end];
        let known = MATCHER_PLACEHOLDERS.contains(&name)
            || MATCHER_PLACEHOLDER_PREFIXES
                .iter()
                .any(|prefix| name.starts_with(prefix));
        if !known {
            return Err(CompileError::InvalidRoute {
                message: format!(
                    "try_files candidate `{candidate}` uses `{{{name}}}`, which a file matcher \
                     cannot resolve; it understands {}",
                    MATCHER_PLACEHOLDERS.join(", ")
                ),
            });
        }
        rest = &rest[start + end + 1..];
    }
    Ok(())
}

/// 🩺 Rejects health probes that are ambiguous, unbounded, or unsafe to send.
fn validate_health_check(health: &pingclair_core::config::HealthCheckConfig) -> CompileResult<()> {
    if !health.path.starts_with('/')
        || health.path.bytes().any(|byte| byte.is_ascii_control())
        || health.path.len() > 8_192
    {
        return Err(CompileError::InvalidRoute {
            message: "health_check path must be a control-free absolute path".to_string(),
        });
    }
    if health.interval == 0
        || health.interval > 86_400
        || health.timeout == 0
        || health.timeout > 86_400
    {
        return Err(CompileError::InvalidRoute {
            message: "health_check interval and timeout must be between 1 and 86400 seconds"
                .to_string(),
        });
    }
    if !matches!(health.method.as_str(), "GET" | "HEAD" | "OPTIONS") {
        return Err(CompileError::InvalidRoute {
            message: "health_check method must be GET, HEAD, or OPTIONS".to_string(),
        });
    }
    if health.method == "HEAD" && health.expected_body.is_some() {
        return Err(CompileError::InvalidRoute {
            message: "health_check cannot validate a response body with method HEAD".to_string(),
        });
    }
    if let Some(host) = health.host.as_deref() {
        if host.is_empty() || host.len() > 253 || host.bytes().any(|byte| byte.is_ascii_control()) {
            return Err(CompileError::InvalidRoute {
                message: "health_check host must be a non-empty, control-free hostname".to_string(),
            });
        }
        if !host.contains('{')
            && let Err(error) = pingclair_core::config::normalize_host_or_hostport(host)
        {
            return Err(CompileError::InvalidRoute {
                message: format!("health_check host has {error}"),
            });
        }
    }
    // 🛡️ Both the number of names and the total number of values are bounded.
    // Counting names alone was enough while a name held one value; now that a
    // name holds a list, 64 names could carry any number of lines and the
    // ceiling would say nothing about the size of the probe request.
    let total_values: usize = health.headers.values().map(Vec::len).sum();
    if health.headers.len() > 64
        || total_values > 256
        || health.headers.iter().any(|(name, values)| {
            name.is_empty()
                || name.len() > 256
                || values.is_empty()
                || !name.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric()
                        || matches!(
                            byte,
                            b'!' | b'#'
                                | b'$'
                                | b'%'
                                | b'&'
                                | b'\''
                                | b'*'
                                | b'+'
                                | b'-'
                                | b'.'
                                | b'^'
                                | b'_'
                                | b'`'
                                | b'|'
                                | b'~'
                        )
                })
                || values.iter().any(|value| {
                    value.len() > 8_192
                        || value.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0))
                })
        })
    {
        return Err(CompileError::InvalidRoute {
            message: "health_check headers contain an invalid or oversized name/value".to_string(),
        });
    }
    let failure_threshold = health.consecutive_failure.unwrap_or(health.threshold);
    if !(1..=1_000_000).contains(&health.consecutive_success)
        || !(1..=1_000_000).contains(&failure_threshold)
    {
        return Err(CompileError::InvalidRoute {
            message: "health_check consecutive thresholds must be between 1 and 1000000"
                .to_string(),
        });
    }
    if health.expected_statuses.is_empty()
        || health.expected_statuses.len() > 500
        || health
            .expected_statuses
            .iter()
            .any(|status| !(100..=599).contains(status))
        || health
            .expected_statuses
            .iter()
            .collect::<HashSet<_>>()
            .len()
            != health.expected_statuses.len()
    {
        return Err(CompileError::InvalidRoute {
            message: "health_check expected_statuses must be unique HTTP status codes".to_string(),
        });
    }
    if health.port == Some(0)
        || health.max_response_body_bytes == 0
        || health.max_response_body_bytes > 1_048_576
        || health
            .expected_body
            .as_ref()
            .is_some_and(|body| body.is_empty() || body.len() > health.max_response_body_bytes)
        || health.slow_start_ms > 86_400_000
    {
        return Err(CompileError::InvalidRoute {
            message:
                "health_check port, body bound, expected body, or slow_start is outside safe bounds"
                    .to_string(),
        });
    }
    Ok(())
}

/// 🧭 Every address an addressed `servers <address> { … }` block named must be
/// a listener this configuration actually has.
///
/// 🚫 Upstream silently ignores a block that matches nothing
/// (`serveroptions.go`, `slices.IndexFunc` → `continue`), which is the shape
/// this option exists to stop being: an operator who typed `:8443` where their
/// site listens on `:443` gets no listener optioned, no message, and a server
/// that behaves as though the block were never written. This build refuses it,
/// which is a deliberate divergence and the same choice made for the other
/// silent no-ops in this compiler.
///
/// 📌 The comparison uses the site's effective addresses, so a site that named
/// no `listen` still matches the port it lands on.
fn validate_listener_options(config: &PingclairConfig) -> CompileResult<()> {
    if config.global.listener_options.is_empty() {
        return Ok(());
    }
    let mut listeners: HashSet<String> = HashSet::new();
    for server in &config.servers {
        listeners
            .extend(server.listen_addresses(config.global.http_port, config.global.https_port));
    }
    // 🔁 The automatic plaintext companion is a listener too: an HTTPS site on
    // :443 also answers on :80, and `servers :80 { … }` is a way to say so.
    listeners.insert(format!("[::]:{}", config.global.http_port));

    for address in config.global.listener_options.keys() {
        let normalized = pingclair_core::config::normalize_listen_addr(address);
        if !listeners.contains(&normalized) {
            let mut known: Vec<&str> = listeners.iter().map(String::as_str).collect();
            known.sort_unstable();
            return Err(CompileError::InvalidServer {
                message: format!(
                    "`servers {address} {{ … }}` names a listener this configuration does not \
                     have, so none of its options would apply. It listens on: {}. This build \
                     refuses the block rather than ignoring it (Caddy ignores it silently)",
                    known.join(", ")
                ),
            });
        }
    }
    Ok(())
}

/// 🧭 Rejects PROXY protocol listener declarations that cannot be honoured.
///
/// Three ways this can be written wrong, each of which would otherwise leave a
/// listener the operator believes is protected accepting anything:
///
/// - naming an address that is not listened on, usually a typo;
/// - two servers sharing a port and disagreeing about it, since a port is one
///   socket and can only have one answer;
/// - requiring the header with no `trusted_proxies`, which would reject every
///   connection because no peer can ever be authorised to send one.
pub(crate) fn validate_proxy_protocol_listeners(config: &PingclairConfig) -> CompileResult<()> {
    // 📌 Addresses are compared *normalized*: `:8443` and `[::]:8443` are one
    // socket, and a site that named no `listen` still listens on the derived
    // port. Comparing the raw strings made both answers "not the same listener",
    // so `servers :8443 { listener_wrappers { proxy_protocol } }` could never
    // mark the site it was written for.
    let effective = |server: &pingclair_core::config::ServerConfig| {
        server.listen_addresses(config.global.http_port, config.global.https_port)
    };

    let mut requires: HashSet<String> = HashSet::new();
    for server in &config.servers {
        let addresses = effective(server);
        for address in &server.proxy_protocol_listen {
            let normalized = pingclair_core::config::normalize_listen_addr(address);
            if !addresses.contains(&normalized) {
                return Err(CompileError::InvalidServer {
                    message: format!(
                        "proxy_protocol is declared on `{address}`, which this server does not listen on"
                    ),
                });
            }
            requires.insert(normalized);
        }
    }

    // 🔌 A port is a single socket. If one server wants the header there and
    // another does not, there is no configuration that satisfies both, and
    // picking either one silently would be a security decision made by
    // accident.
    for server in &config.servers {
        for address in effective(server) {
            let declared = server
                .proxy_protocol_listen
                .iter()
                .any(|a| pingclair_core::config::normalize_listen_addr(a) == address);
            if requires.contains(&address) && !declared {
                return Err(CompileError::InvalidServer {
                    message: format!(
                        "listener `{address}` is shared by servers that disagree about \
                         proxy_protocol; declare it on every server bound to that address"
                    ),
                });
            }
        }
    }

    // 🚫 A listener requiring inbound PROXY protocol cannot expose HTTP/3
    // because QUIC has no equivalent authenticated PROXY ingress. Refuse an
    // explicit `protocols ... h3` override rather than ignoring it silently.
    for address in &requires {
        if pingclair_core::config::listener_options_for(&config.global.listener_options, address)
            .and_then(|options| options.http3)
            == Some(true)
        {
            return Err(CompileError::InvalidServer {
                message: format!(
                    "listener `{address}` enables both `proxy_protocol` and HTTP/3 (`protocols h3`), \
                     but HTTP/3 does not enforce inbound PROXY protocol. Remove `h3` from that \
                     listener's `protocols` option or disable `proxy_protocol` on `{address}`."
                ),
            });
        }
    }

    let has_trusted_proxies = |address: &str| {
        if let Some(options) =
            pingclair_core::config::listener_options_for(&config.global.listener_options, address)
            && options.has_trusted_proxy_override()
        {
            let has_static = options
                .trusted_proxies
                .as_ref()
                .is_some_and(|rules| !rules.is_empty());
            let has_dynamic = options
                .trusted_proxy_sources
                .as_ref()
                .is_some_and(|sources| !sources.is_empty());
            return has_static || has_dynamic;
        }
        !config.global.trusted_proxies.is_empty() || !config.global.trusted_proxy_sources.is_empty()
    };

    if requires.iter().any(|address| !has_trusted_proxies(address)) {
        return Err(CompileError::InvalidServer {
            message: "proxy_protocol requires at least one trusted_proxies rule".to_string(),
        });
    }
    Ok(())
}

/// ☁️ Rejects zero or multi-year dynamic trusted-proxy refresh schedules.
pub(crate) fn validate_trusted_proxy_source(
    source: &pingclair_core::config::TrustedProxySource,
) -> CompileResult<()> {
    const MAX_DURATION_MS: u64 = 31_536_000_000;
    match source {
        pingclair_core::config::TrustedProxySource::Cloudflare {
            interval_ms,
            timeout_ms,
        } => {
            if *interval_ms == 0 || *interval_ms > MAX_DURATION_MS {
                return Err(CompileError::InvalidServer {
                    message: format!(
                        "trusted_proxies cloudflare interval must be between 1ms and {MAX_DURATION_MS}ms (got {interval_ms}ms)"
                    ),
                });
            }
            if *timeout_ms == 0 || *timeout_ms > MAX_DURATION_MS {
                return Err(CompileError::InvalidServer {
                    message: format!(
                        "trusted_proxies cloudflare timeout must be between 1ms and {MAX_DURATION_MS}ms (got {timeout_ms}ms)"
                    ),
                });
            }
            Ok(())
        }
    }
}

/// 🛡️ Rejects plaintext listener declarations that cannot be honoured.
///
/// A shared socket has one transport policy. Accepting disagreement here would
/// make server order decide whether the same bytes are parsed as HTTP or TLS.
pub(crate) fn validate_plaintext_listeners(config: &PingclairConfig) -> CompileResult<()> {
    let mut policies: HashMap<String, bool> = HashMap::new();

    for server in &config.servers {
        for address in &server.plaintext_listen {
            let normalized = normalize_config_listen(address);
            if !server
                .listen
                .iter()
                .any(|listen| normalize_config_listen(listen) == normalized)
            {
                return Err(CompileError::InvalidServer {
                    message: format!(
                        "plaintext is declared on `{address}`, which this server does not listen on"
                    ),
                });
            }
        }

        for address in &server.listen {
            let normalized = normalize_config_listen(address);
            // 🔐 The runtime's own rule, so this check and the acceptor the
            // runtime installs can never disagree about a socket.
            let requires_tls = server.requires_tls_on(
                &normalized,
                config.global.http_port,
                config.global.https_port,
            );

            if let Some(existing) = policies.insert(normalized.clone(), requires_tls)
                && existing != requires_tls
            {
                return Err(CompileError::InvalidServer {
                    message: format!(
                        "listener `{normalized}` is shared by servers that disagree about TLS"
                    ),
                });
            }
        }
    }

    Ok(())
}

/// 🌐 Normalizes the shorthand accepted by JSON before comparing sockets.
fn normalize_config_listen(address: &str) -> String {
    address
        .strip_prefix(':')
        .map_or_else(|| address.to_string(), |port| format!("[::]:{port}"))
}

/// 🔐 Rejects upstream TLS settings whose parts cancel each other out.
///
/// The Pingclairfile adapter refuses the same combinations, but this is the
/// check that protects the JSON path — the Admin API accepts a configuration
/// document directly and never passes through the adapter, so a rule enforced
/// only there is a rule an operator can post straight past.
fn validate_upstream_tls(tls: &pingclair_core::config::UpstreamTlsConfig) -> CompileResult<()> {
    if let Err(message) = tls.client_identity() {
        return Err(CompileError::InvalidRoute {
            message: message.to_string(),
        });
    }
    if tls.insecure_skip_verify && !tls.trusted_ca_certs.is_empty() {
        return Err(CompileError::InvalidRoute {
            message: "upstream_tls cannot set insecure_skip_verify together with \
                      trusted_ca_certs: the configured roots would never be consulted"
                .to_string(),
        });
    }
    if tls.insecure_skip_verify && tls.server_name.is_some() {
        return Err(CompileError::InvalidRoute {
            message: "upstream_tls cannot set insecure_skip_verify together with \
                      server_name: the name would be sent as SNI but never verified"
                .to_string(),
        });
    }
    if let Some(sni) = tls.server_name.as_deref()
        && !sni.contains('{')
        && let Err(error) = pingclair_core::config::normalize_domain_host(sni)
    {
        return Err(CompileError::InvalidRoute {
            message: format!("upstream_tls server_name has {error}"),
        });
    }
    if tls
        .trusted_ca_certs
        .iter()
        .any(|path| path.trim().is_empty())
    {
        return Err(CompileError::InvalidRoute {
            message: "upstream_tls trusted_ca_certs entries must be non-empty paths".to_string(),
        });
    }
    Ok(())
}

pub(crate) fn compile_log(log: &LogBlock) -> CompileResult<LogConfig> {
    let output = match &log.output {
        LogOutput::File(path) => CoreLogOutput::File(path.clone()),
        LogOutput::Stdout => CoreLogOutput::Stdout,
        LogOutput::Stderr => CoreLogOutput::Stderr,
    };

    let format = match &log.format.format_type {
        LogFormatType::Json => CoreLogFormat::Json,
        LogFormatType::Text => CoreLogFormat::Text,
        LogFormatType::Transform(cfg) => CoreLogFormat::Transform(cfg.clone()),
    };

    // Carry the `format filter { fields { x delete } }` exclusions through.
    // These used to be parsed and then dropped here, so the directive was
    // accepted and silently ignored.
    let exclude_fields = log
        .format
        .filter
        .as_ref()
        .map(|filter| filter.exclude.clone())
        .unwrap_or_default();

    Ok(LogConfig {
        output,
        format,
        level: log.level.map(|level| match level {
            crate::caddyfile::parser::ast::LogLevel::Trace => "trace".to_string(),
            crate::caddyfile::parser::ast::LogLevel::Debug => "debug".to_string(),
            crate::caddyfile::parser::ast::LogLevel::Info => "info".to_string(),
            crate::caddyfile::parser::ast::LogLevel::Warn => "warn".to_string(),
            crate::caddyfile::parser::ast::LogLevel::Error => "error".to_string(),
        }),
        exclude_fields,
        rotation: pingclair_core::config::LogRotation {
            max_size_bytes: log.rotation.max_size_bytes,
            max_age_secs: log.rotation.max_age_secs,
            keep: log.rotation.keep,
            compress: log.rotation.compress,
            mode: log.rotation.mode.clone(),
            dir_mode: log.rotation.dir_mode.clone(),
            roll_local_time: log.rotation.roll_local_time,
            roll_interval_secs: log.rotation.roll_interval_secs,
            roll_at: log.rotation.roll_at.clone(),
            roll_minutes: log.rotation.roll_minutes.clone(),
            roll_compression: log.rotation.roll_compression.clone(),
        },
        request_headers: log.request_headers.clone(),
        response_headers: log.response_headers.clone(),
        include_tls: log.include_tls,
        hostnames: log.hostnames.clone(),
        include: log.include.clone(),
        exclude: log.exclude.clone(),
        sampling: log
            .sampling
            .map(|sampling| pingclair_core::config::LogSampling {
                interval_secs: sampling.interval_secs,
                first: sampling.first,
                thereafter: sampling.thereafter,
            }),
    })
}

/// 🕳️ Maximum matcher nesting, mirroring the block-nesting cap in `parser.rs`.
///
/// Matchers are a *separate* recursion from blocks and were never given the
/// same bound, so `not not not …` five thousand deep exhausted the stack and,
/// under a release profile that aborts on panic, took the process with it.
/// Nothing legitimate nests matchers more than a handful deep.
const MAX_MATCHER_DEPTH: usize = 32;

fn compile_route_arm(
    arm: &RouteArm,
    matchers: &HashMap<String, Matcher>,
    root: Option<&str>,
) -> CompileResult<Vec<RouteConfig>> {
    // 🧭 A matcher may carry several path patterns (`path /js/* /css/*`).
    // Each pattern becomes its own router entry so every one of them routes;
    // the compiled matcher stays attached so non-path conditions still apply.
    let patterns = arm
        .matcher
        .as_ref()
        .map(|m| path_patterns(m, matchers, 0))
        .unwrap_or_default();

    // Compile matcher conditions
    let matcher = arm
        .matcher
        .as_ref()
        .map(|m| compile_matcher(m, matchers, 0))
        .transpose()?;

    // Compile handler
    let handler = compile_handler(&arm.handler, matchers, root)?;

    if patterns.is_empty() {
        return Ok(vec![RouteConfig {
            path: "/*".to_string(),
            handler,
            methods: None,
            matcher,
        }]);
    }
    Ok(patterns
        .into_iter()
        .map(|path| RouteConfig {
            path,
            handler: handler.clone(),
            methods: None,
            matcher: matcher.clone(),
        })
        .collect())
}

/// 🧭 Collects every path pattern reachable from a matcher, following named
/// references and both sides of `and`/`or` combinations.
fn path_patterns(
    matcher: &Matcher,
    matchers: &HashMap<String, Matcher>,
    depth: usize,
) -> Vec<String> {
    if depth > MAX_MATCHER_DEPTH {
        return Vec::new();
    }
    match matcher {
        Matcher::Path(pm) => pm.patterns.clone(),
        Matcher::Named(name) => matchers
            .get(name)
            .map(|m| path_patterns(m, matchers, depth + 1))
            .unwrap_or_default(),
        Matcher::And(left, right) | Matcher::Or(left, right) => {
            let mut patterns = path_patterns(left, matchers, depth + 1);
            patterns.extend(path_patterns(right, matchers, depth + 1));
            patterns
        }
        _ => Vec::new(),
    }
}

/// 🚫 Parses an IP matcher's ranges once, here, so a malformed range stops the
/// configuration instead of becoming a range that silently matches nothing.
fn compile_ip_ranges(
    matcher: &str,
    ranges: &[String],
) -> CompileResult<pingclair_core::config::IpRanges> {
    pingclair_core::config::IpRanges::parse(ranges.iter().map(String::as_str)).map_err(|error| {
        CompileError::InvalidRoute {
            message: format!("{matcher} matcher: {error}"),
        }
    })
}

fn compile_matcher(
    matcher: &Matcher,
    matchers: &HashMap<String, Matcher>,
    depth: usize,
) -> CompileResult<CoreMatcher> {
    if depth > MAX_MATCHER_DEPTH {
        return Err(CompileError::InvalidRoute {
            message: format!("matcher nesting exceeds the maximum depth of {MAX_MATCHER_DEPTH}"),
        });
    }
    Ok(match matcher {
        Matcher::Named(name) => {
            // 🚨 An unresolved name used to fall through to `path /*`, which
            // matches *everything*. So `handle @admin_onlyy` — one typo — turned
            // a restricted route into an open one, and the configuration
            // validated cleanly. A name that does not resolve is a mistake, and
            // the only safe reading of a mistake in a matcher is to refuse.
            let Some(inner) = matchers.get(name) else {
                return Err(CompileError::InvalidRoute {
                    message: format!(
                        "matcher `{}` is not defined; define it or fix the name \
                         (an unresolved matcher would otherwise match every request)",
                        // The stored name already carries its `@`.
                        name.strip_prefix('@').map_or(name.as_str(), |bare| bare)
                    ),
                });
            };
            compile_matcher(inner, matchers, depth + 1)?
        }
        Matcher::Path(pm) => CoreMatcher::Path {
            patterns: pm.patterns.clone(),
        },
        Matcher::Header(hm) => {
            let condition = match &hm.condition {
                HeaderCondition::Exists => MatcherCondition::Exists,
                HeaderCondition::Equals(v) => MatcherCondition::Equals(v.clone()),
                HeaderCondition::Contains(v) => MatcherCondition::Contains(v.clone()),
                HeaderCondition::StartsWith(v) => MatcherCondition::StartsWith(v.clone()),
                HeaderCondition::EndsWith(v) => MatcherCondition::EndsWith(v.clone()),
                HeaderCondition::Regex(v) => MatcherCondition::Regex(v.clone()),
            };
            CoreMatcher::Header {
                name: hm.name.clone(),
                condition,
            }
        }
        Matcher::Method(methods) => CoreMatcher::Method {
            methods: methods
                .iter()
                .map(|m| format!("{m:?}").to_uppercase())
                .collect(),
        },
        Matcher::Query(qm) => {
            let condition = match &qm.condition {
                HeaderCondition::Exists => MatcherCondition::Exists,
                HeaderCondition::Equals(v) => MatcherCondition::Equals(v.clone()),
                _ => MatcherCondition::Exists,
            };
            CoreMatcher::Query {
                name: qm.name.clone(),
                condition,
            }
        }
        Matcher::Host(hosts) => CoreMatcher::Host(hosts.clone()),
        // 🚫 Parsed here, once, so a malformed range stops the configuration
        // instead of becoming a range that silently matches nothing.
        Matcher::RemoteIp(ips) => CoreMatcher::RemoteIp(compile_ip_ranges("remote_ip", ips)?),
        Matcher::ClientIp(ips) => CoreMatcher::ClientIp(compile_ip_ranges("client_ip", ips)?),
        Matcher::Protocol(protocols) => CoreMatcher::Protocol(protocols.clone()),
        Matcher::Vars { name, values } => CoreMatcher::Vars {
            name: name.clone(),
            values: values.clone(),
        },
        Matcher::PathRegexp { name, pattern } => CoreMatcher::PathRegexp {
            name: name.clone(),
            pattern: pattern.clone(),
        },
        Matcher::HeaderRegexp {
            name,
            field,
            pattern,
        } => CoreMatcher::HeaderRegexp {
            name: name.clone(),
            field: field.clone(),
            pattern: pattern.clone(),
        },
        Matcher::File {
            try_files,
            root,
            try_policy,
            split_path,
        } => CoreMatcher::File {
            try_files: try_files.clone(),
            root: root.clone(),
            try_policy: try_policy.clone(),
            split_path: split_path.clone(),
        },
        Matcher::MaxmindGeolocation(spec) => CoreMatcher::MaxmindGeolocation(spec.clone()),
        Matcher::And(left, right) => CoreMatcher::And(
            Box::new(compile_matcher(left, matchers, depth + 1)?),
            Box::new(compile_matcher(right, matchers, depth + 1)?),
        ),
        Matcher::Or(left, right) => CoreMatcher::Or(
            Box::new(compile_matcher(left, matchers, depth + 1)?),
            Box::new(compile_matcher(right, matchers, depth + 1)?),
        ),
        Matcher::Not(inner) => {
            CoreMatcher::Not(Box::new(compile_matcher(inner, matchers, depth + 1)?))
        }
    })
}

fn compile_handler(
    handler: &Handler,
    matchers: &HashMap<String, Matcher>,
    root: Option<&str>,
) -> CompileResult<HandlerConfig> {
    match handler {
        Handler::Map(config) => Ok(HandlerConfig::Map(config.clone())),
        Handler::LogAppend(config) => Ok(HandlerConfig::LogAppend(config.clone())),
        Handler::LogName(names) => Ok(HandlerConfig::LogName {
            names: names.clone(),
        }),
        Handler::AcmeServer(server) => Ok(HandlerConfig::AcmeServer(server.clone())),
        Handler::Proxy(proxy) => {
            let mut config = ReverseProxyConfig {
                upstreams: proxy.upstreams.clone(),
                dynamic_upstream: proxy.dynamic.clone().map(Box::new),
                handle_response: proxy.handle_response.clone(),
                subrequest: None,
                rewrite_method: proxy.rewrite_method.clone(),
                rewrite_uri: proxy.rewrite_uri.clone(),
                request_buffer_bytes: proxy.request_buffer_bytes,
                response_buffer_bytes: proxy.response_buffer_bytes,
                upstream_versions: proxy.upstream_versions,
                proxy_protocol: None,
                fastcgi: proxy.fastcgi.clone().map(Box::new),
                upstream_options: proxy
                    .upstream_options
                    .iter()
                    .map(|upstream| ProxyUpstream {
                        address: upstream.address.clone(),
                        weight: upstream.weight,
                        backup: upstream.backup,
                    })
                    .collect(),
                load_balance: LoadBalanceConfig::default(),
                health_check: proxy.health_check.as_ref().map(|health| {
                    Box::new(pingclair_core::config::HealthCheckConfig {
                        path: health.path.clone(),
                        interval: health.interval_secs,
                        timeout: health.timeout_secs,
                        threshold: health.consecutive_failure,
                        method: health.method.clone(),
                        host: health.host.clone(),
                        headers: health.headers.clone(),
                        expected_statuses: health.expected_statuses.clone(),
                        expected_body: health.expected_body.clone(),
                        port: health.port,
                        consecutive_success: health.consecutive_success,
                        consecutive_failure: Some(health.consecutive_failure),
                        reuse_connection: health.reuse_connection,
                        max_response_body_bytes: health.max_response_body_bytes,
                        slow_start_ms: health.slow_start_ms,
                    })
                }),
                max_fails: proxy.max_fails,
                fail_duration_ms: proxy.fail_duration_ms,
                headers_up: BTreeMap::new(),
                headers_up_add: BTreeMap::new(),
                headers_up_remove: Vec::new(),
                headers_up_replace: Vec::new(),
                headers_down: BTreeMap::new(),
                headers_down_add: BTreeMap::new(),
                headers_down_remove: Vec::new(),
                headers_down_default: BTreeMap::new(),
                headers_down_replace: Vec::new(),
                flush_interval: None,
                read_timeout: None,
                write_timeout: None,
                connect_timeout: None,
                first_byte_timeout: None,
                between_reads_timeout: None,
                cache: proxy.cache.as_ref().map(|cache| {
                    Box::new(pingclair_core::config::CacheConfig {
                        ttl_secs: cache.ttl_secs,
                        max_size_bytes: cache.max_size_bytes,
                    })
                }),
                retry: Box::new(pingclair_core::config::RetryConfig {
                    max_attempts: proxy.retry.max_attempts,
                    total_timeout_ms: proxy.retry.total_timeout_ms,
                    backoff_ms: proxy.retry.backoff_ms,
                    // 🔄 A flat `retry { status_codes … methods … }` block is
                    // upstream's spelling, not a second policy: it becomes one
                    // predicate here, through the same constructor the JSON
                    // path uses.
                    retry_match: if proxy.retry.retry_match.is_empty() {
                        pingclair_core::config::RetryPredicate::from_flat_lists(
                            proxy.retry.status_codes.clone(),
                            proxy.retry.methods.clone(),
                            proxy.retry.path_patterns.clone(),
                        )
                        .into_iter()
                        .collect()
                    } else {
                        proxy.retry.retry_match.clone()
                    },
                }),
                overload: Box::new(pingclair_core::config::OverloadConfig {
                    max_in_flight: proxy.overload.max_in_flight,
                    max_pending: proxy.overload.max_pending,
                    pending_timeout_ms: proxy.overload.pending_timeout_ms,
                    upstream_max_connections: proxy.overload.upstream_max_connections,
                }),
                circuit_breaker: Box::new(pingclair_core::config::CircuitBreakerConfig {
                    consecutive_failures: proxy.circuit_breaker.consecutive_failures,
                    error_rate_percent: proxy.circuit_breaker.error_rate_percent,
                    minimum_requests: proxy.circuit_breaker.minimum_requests,
                    window_requests: proxy.circuit_breaker.window_requests,
                    open_duration_ms: proxy.circuit_breaker.open_duration_ms,
                    half_open_requests: proxy.circuit_breaker.half_open_requests,
                    failure_statuses: proxy.circuit_breaker.failure_statuses.clone(),
                }),
                upstream_tls: Box::new(pingclair_core::config::UpstreamTlsConfig::default()),
            };

            if let Some(policy) = &proxy.lb_policy {
                config.load_balance.strategy = policy.clone();
            }
            config.load_balance.hash_key = proxy.lb_hash_key.clone();

            // Flush interval
            if let Some(fi) = &proxy.flush_interval {
                config.flush_interval = Some(match fi {
                    FlushInterval::Immediate => -1,
                    FlushInterval::Duration(ms) => *ms as i64,
                });
            }

            // 🗄️ Header up. The op set the DSL built is spread back into the
            // flat fields the runtime reads, exactly as the response side is
            // below — the two directives now share one parser, so they carry
            // the same shapes (#311). There is no request-side `?N` field: the
            // reference refuses that modifier on requests and the parser
            // refuses it first.
            config.headers_up = proxy
                .header_up
                .set
                .iter()
                .map(|(name, value)| (name.clone(), value.clone().into()))
                .collect();
            config.headers_up_add = proxy
                .header_up
                .add
                .iter()
                .map(|(name, values)| {
                    (
                        name.clone(),
                        values.iter().cloned().map(Into::into).collect(),
                    )
                })
                .collect();
            config.headers_up_remove = proxy.header_up.remove.clone();
            config.headers_up_replace = proxy.header_up.replace.clone();

            // 🗄️ Header down. The op set the DSL built is spread back into the
            // flat fields the runtime reads — the same fields the JSON
            // configuration and `--header-down` already filled. Before this
            // block existed, all of them were written empty, so a Pingclairfile
            // could not say what a JSON configuration could; the fields being
            // present is what made that read as an implemented feature.
            config.headers_down = proxy
                .header_down
                .set
                .iter()
                .map(|(name, value)| (name.clone(), value.clone().into()))
                .collect();
            config.headers_down_add = proxy
                .header_down
                .add
                .iter()
                .map(|(name, values)| {
                    (
                        name.clone(),
                        values.iter().cloned().map(Into::into).collect(),
                    )
                })
                .collect();
            config.headers_down_remove = proxy.header_down.remove.clone();
            config.headers_down_default = proxy
                .header_down
                .default_set
                .iter()
                .map(|(name, value)| (name.clone(), value.clone().into()))
                .collect();
            config.headers_down_replace = proxy.header_down.replace.clone();

            // Transport
            if let Some(transport) = &proxy.transport {
                config.connect_timeout = transport.connect_timeout.map(|ms| ms as i64);
                config.first_byte_timeout = transport.first_byte_timeout.map(|ms| ms as i64);
                config.between_reads_timeout = transport.between_reads_timeout.map(|ms| ms as i64);
                config.read_timeout = transport.read_timeout.map(|ms| ms as i64);
                config.write_timeout = transport.write_timeout.map(|ms| ms as i64);
                config.proxy_protocol = transport.proxy_protocol;
                config.upstream_tls = Box::new(pingclair_core::config::UpstreamTlsConfig {
                    enable: transport.tls.enable,
                    server_name: transport.tls.server_name.clone(),
                    trusted_ca_certs: transport.tls.trusted_ca_certs.clone(),
                    client_cert: transport.tls.client_cert.clone(),
                    client_key: transport.tls.client_key.clone(),
                    insecure_skip_verify: transport.tls.insecure_skip_verify,
                });
            }

            Ok(HandlerConfig::ReverseProxy(Box::new(config)))
        }

        Handler::Intercept(handlers) => Ok(HandlerConfig::Intercept {
            handlers: handlers.clone(),
        }),

        // 🔐 The Pingclairfile shortcut compiles to the same typed reverse-proxy
        // subrequest used at runtime; only legacy JSON retains `type: forward_auth`.
        Handler::ForwardAuth(config) => Ok(HandlerConfig::ReverseProxy(Box::new(
            config.as_reverse_proxy_subrequest(),
        ))),

        Handler::Respond(resp) => Ok(HandlerConfig::Respond {
            status: resp.status,
            body: resp.body.as_ref().and_then(|e| match e {
                Expr::String(s) => Some(s.clone().into()),
                _ => None,
            }),
            headers: resp.headers.clone(),
        }),

        Handler::Error(config) => Ok(HandlerConfig::Error {
            status: config.status,
            message: config.message.clone().map(Into::into),
        }),

        Handler::Redirect(redir) => Ok(HandlerConfig::Redirect {
            to: redir.to.clone().into(),
            code: redir.code,
        }),

        Handler::Headers(headers) => {
            // 🛡️ A bad pattern is refused while compiling, not discovered on
            // the request path — the same rule `request_header` follows.
            for replacement in &headers.replace {
                // 🧭 A pattern carrying a placeholder is not a pattern yet —
                // `:{http.request.local.port}` is not valid regex syntax and is
                // not meant to be. It becomes one per request, once the
                // placeholder has a value, so it cannot be checked here.
                if replacement.search_regexp.contains('{') {
                    continue;
                }
                regex::Regex::new(&replacement.search_regexp).map_err(|error| {
                    CompileError::InvalidRoute {
                        message: format!(
                            "invalid header replace regex `{}`: {error}",
                            replacement.search_regexp
                        ),
                    }
                })?;
            }
            Ok(HandlerConfig::Headers {
                set: headers
                    .set
                    .iter()
                    .map(|(name, value)| (name.clone(), value.clone().into()))
                    .collect(),
                add: headers
                    .add
                    .iter()
                    .map(|(name, values)| {
                        (
                            name.clone(),
                            values.iter().cloned().map(Into::into).collect(),
                        )
                    })
                    .collect(),
                remove: headers.remove.clone(),
                replace: headers.replace.clone(),
                default_set: headers
                    .default_set
                    .iter()
                    .map(|(name, value)| (name.clone(), value.clone().into()))
                    .collect(),
                require: headers.require.clone(),
            })
        }

        Handler::RequestHeaders(headers) => {
            // 🛡️ A bad pattern is refused while compiling, not discovered on
            // the request path — the same rule `rewrite` follows one arm over.
            for replacement in &headers.replace {
                // 🧭 A pattern carrying a placeholder is not a pattern yet —
                // `:{http.request.local.port}` is not valid regex syntax and is
                // not meant to be. It becomes one per request, once the
                // placeholder has a value, so it cannot be checked here.
                if replacement.search_regexp.contains('{') {
                    continue;
                }
                regex::Regex::new(&replacement.search_regexp).map_err(|error| {
                    CompileError::InvalidRoute {
                        message: format!(
                            "invalid request_header replace regex `{}`: {error}",
                            replacement.search_regexp
                        ),
                    }
                })?;
            }
            Ok(HandlerConfig::RequestHeaders {
                set: headers
                    .set
                    .iter()
                    .map(|(name, value)| (name.clone(), value.clone().into()))
                    .collect(),
                add: headers
                    .add
                    .iter()
                    .map(|(name, values)| {
                        (
                            name.clone(),
                            values.iter().cloned().map(Into::into).collect(),
                        )
                    })
                    .collect(),
                remove: headers.remove.clone(),
                replace: headers.replace.clone(),
            })
        }

        Handler::RequestBody(config) => Ok(HandlerConfig::RequestBody {
            max_size: config.max_size,
            read_timeout_ms: config.read_timeout_ms,
            write_timeout_ms: config.write_timeout_ms,
            // 📌 Compiled once at load, never per request, so the clone costs
            // nothing that matters; the AST is borrowed for the whole walk.
            set: config.set.clone(),
        }),

        Handler::Abort => Ok(HandlerConfig::Abort),
        Handler::Metrics {
            disable_openmetrics,
        } => Ok(HandlerConfig::Metrics {
            disable_openmetrics: *disable_openmetrics,
        }),

        Handler::LogSkip => Ok(HandlerConfig::LogSkip),

        Handler::Vars(config) => Ok(HandlerConfig::Vars {
            values: config.values.clone(),
        }),

        Handler::Pipeline(elements) => {
            let handlers = elements
                .iter()
                .map(|element| compile_handler_element(element, matchers, root))
                .collect::<CompileResult<Vec<_>>>()?;
            Ok(HandlerConfig::Pipeline { handlers })
        }

        Handler::FileServer(fs) => Ok(HandlerConfig::FileServer {
            root: fs.root.clone(),
            index: fs.index.clone(),
            browse: fs.browse,
            browse_limit: fs.browse_limit,
            compress: fs.compress,
            precompressed: fs.precompressed.clone(),
            hide: fs.hide.clone(),
            status: fs.status,
            pass_thru: fs.pass_thru,
            canonical_uris: fs.canonical_uris,
            etag_file_extensions: fs.etag_file_extensions.clone(),
            negotiate: fs.negotiate.clone(),
            fs: fs.fs.clone(),
        }),

        Handler::Templates => Ok(HandlerConfig::Templates {
            root: root.map(str::to_string),
        }),

        Handler::HandlePath { prefix, handlers } => {
            let handlers = handlers
                .iter()
                .map(|element| compile_handler_element(element, matchers, root))
                .collect::<CompileResult<Vec<_>>>()?;
            Ok(HandlerConfig::HandlePath {
                prefix: prefix.clone(),
                handlers,
            })
        }

        // 🧵 A selected handle must run its whole body, including any response
        // 🧵 after middleware. The adapter groups siblings one level above this
        // 🧵 pipeline, after sorting their directives at configuration time.
        Handler::Handle(elements) => {
            let handlers = elements
                .iter()
                .map(|element| compile_handler_element(element, matchers, root))
                .collect::<CompileResult<Vec<_>>>()?;
            Ok(HandlerConfig::Pipeline { handlers })
        }

        Handler::BasicAuth(config) => {
            let credentials = config
                .credentials
                .iter()
                .map(|(username, password)| {
                    compile_basic_auth_credential(username, password, config.algorithm)
                })
                .collect::<CompileResult<Vec<_>>>()?;
            Ok(HandlerConfig::BasicAuth {
                realm: config
                    .realm
                    .clone()
                    .unwrap_or_else(|| "Restricted".to_string()),
                credentials,
            })
        }

        Handler::Jwt(config) => Ok(HandlerConfig::Jwt(Box::new(config.clone()))),

        Handler::Trace(config) => Ok(HandlerConfig::Trace(config.clone())),

        Handler::ResponseReplace(config) => Ok(HandlerConfig::ResponseReplace(config.clone())),

        Handler::ResponseStatusReplace(config) => {
            Ok(HandlerConfig::ResponseStatusReplace(config.clone()))
        }

        Handler::RateLimit(config) => Ok(HandlerConfig::RateLimit {
            requests: config.requests,
            window_secs: config.window_ms / 1_000,
            by_ip: matches!(config.key, RateLimitKey::Ip),
            burst: config.burst,
            key: Some(match &config.key {
                RateLimitKey::Ip => CoreRateLimitKey::Ip,
                RateLimitKey::Global => CoreRateLimitKey::Global,
                RateLimitKey::Route => CoreRateLimitKey::Route,
                RateLimitKey::ApiKey => CoreRateLimitKey::ApiKey,
                RateLimitKey::Header(name) => CoreRateLimitKey::Header(name.clone()),
                RateLimitKey::Tenant(name) => CoreRateLimitKey::Tenant(name.clone()),
            }),
            dry_run: config.dry_run,
        }),

        Handler::Rewrite(rewrite) => {
            if let Some(pattern) = &rewrite.regex {
                regex::Regex::new(pattern).map_err(|error| CompileError::InvalidRoute {
                    message: format!("invalid rewrite regex `{pattern}`: {error}"),
                })?;
            }
            Ok(HandlerConfig::Rewrite {
                strip_prefix: rewrite.strip_prefix.clone(),
                strip_suffix: rewrite.strip_suffix.clone(),
                replace: rewrite.replace.clone(),
                regex: rewrite.regex.clone(),
                regex_replace: rewrite.regex_replace.clone(),
                method: rewrite.method.clone(),
            })
        }

        // 🧩 Sibling handles and try_files both stop after the first match.
        // 🗂️ File matchers inherit the site root through the same compiler
        // 🗂️ path as other matcher-guarded elements.
        Handler::TryFiles(elements) | Handler::HandleGroup(elements) => {
            let handlers = elements
                .iter()
                .map(|element| compile_handler_element(element, matchers, root))
                .collect::<CompileResult<Vec<_>>>()?;
            Ok(HandlerConfig::FirstMatch { handlers })
        }

        Handler::Cors(cors) => Ok(HandlerConfig::Cors {
            allowed_origins: cors.allowed_origins.clone(),
            allowed_methods: if cors.allowed_methods.is_empty() {
                vec![
                    "GET".into(),
                    "POST".into(),
                    "PUT".into(),
                    "DELETE".into(),
                    "OPTIONS".into(),
                ]
            } else {
                cors.allowed_methods.clone()
            },
            allowed_headers: if cors.allowed_headers.is_empty() {
                vec![
                    "Content-Type".into(),
                    "Authorization".into(),
                    "X-Requested-With".into(),
                ]
            } else {
                cors.allowed_headers.clone()
            },
            exposed_headers: cors.exposed_headers.clone(),
            allow_credentials: cors.allow_credentials,
            max_age: cors.max_age.unwrap_or(86_400),
        }),

        Handler::AccessControl(access) => {
            Ok(HandlerConfig::AccessControl(CoreAccessControlConfig {
                allowed_ips: access.allowed_ips.clone(),
                denied_ips: access.denied_ips.clone(),
                allowed_referers: access.allowed_referers.clone(),
                denied_referers: access.denied_referers.clone(),
                allowed_user_agents: access.allowed_user_agents.clone(),
                denied_user_agents: access.denied_user_agents.clone(),
            }))
        }
    }
}

/// 🧩 Compiles one matcher-guarded pipeline element.
fn compile_handler_element(
    element: &HandlerElement,
    matchers: &HashMap<String, Matcher>,
    root: Option<&str>,
) -> CompileResult<CoreHandlerElement> {
    Ok(CoreHandlerElement {
        matcher: element
            .matcher
            .as_ref()
            .map(|matcher| compile_matcher(matcher, matchers, 0))
            .transpose()?,
        handler: compile_handler(&element.handler, matchers, root)?,
    })
}

/// 🔐 Compiles one Basic Auth credential against its declared algorithm.
///
/// The algorithm comes from the directive (`basic_auth bcrypt|argon2id`),
/// never from the hash text: prefix-guessing is what let an `$argon2id$`
/// string become a literal password. Anything that is not a valid hash of
/// the declared kind is refused, so plaintext cannot be configured at all.
/// 🔐 Checks one credential's hash against its declared algorithm.
fn compile_basic_auth_credential(
    username: &str,
    password: &str,
    algorithm: CoreBasicAuthAlgorithm,
) -> CompileResult<pingclair_core::config::BasicAuthCredential> {
    match algorithm {
        CoreBasicAuthAlgorithm::Bcrypt => {
            let Some(cost) = bcrypt_hash_cost(password) else {
                return Err(CompileError::InvalidRoute {
                    message: format!(
                        "invalid bcrypt hash for basic_auth user `{username}`; plaintext \
                         passwords are refused — hash one with `pingclair hash-password`"
                    ),
                });
            };
            if cost > MAX_BCRYPT_COST {
                return Err(CompileError::InvalidRoute {
                    message: format!(
                        "bcrypt cost {cost} for basic_auth user `{username}` exceeds the maximum {MAX_BCRYPT_COST}"
                    ),
                });
            }
        }
        CoreBasicAuthAlgorithm::Argon2id => {
            if !argon2id_hash_valid(password) {
                return Err(CompileError::InvalidRoute {
                    message: format!(
                        "invalid argon2id hash for basic_auth user `{username}`; plaintext \
                         passwords are refused — hash one with `pingclair hash-password`"
                    ),
                });
            }
        }
    }

    Ok(pingclair_core::config::BasicAuthCredential {
        username: username.to_string(),
        password: password.to_string(),
        algorithm,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 🚫 The global-logger `hostnames` refusal must hold for JSON too.
    ///
    /// The Caddyfile adapter already rejects it, but the Admin API deserialises
    /// straight into `PingclairConfig` and never runs the adapter. A rule that
    /// lives only in the adapter is a rule the Admin API bypasses, which is why
    /// this one is asserted against `validate_config` directly.
    #[test]
    fn a_global_log_channel_may_not_carry_hostnames_even_from_json() {
        let config: PingclairConfig = serde_json::from_str(
            r#"{
                "logging": {
                    "channels": {
                        "audit": {
                            "output": "stdout",
                            "format": "json",
                            "hostnames": ["a.example"]
                        }
                    }
                },
                "global": { "allow_empty": true },
                "servers": []
            }"#,
        )
        .expect("the shape still deserialises for backward compatibility");

        let error = validate_config(&config)
            .expect_err("a global channel with hostnames must be refused")
            .to_string();
        assert!(
            error.contains("audit") && error.contains("hostnames"),
            "the message must name the channel and the setting: {error}"
        );
    }

    /// 🚫 A gated `header` block inside a response subroute is refused for JSON too.
    ///
    /// The Caddyfile adapter refuses the shape, but the Admin API deserialises
    /// straight into `PingclairConfig` and never runs the adapter — so without
    /// this the gate would be accepted from JSON and silently ignored, which is
    /// the failure mode the refusal exists to prevent (`validate_gated_headers`
    /// carries the measurement).
    #[test]
    fn a_gated_header_block_in_a_response_subroute_is_refused_from_json() {
        let config: PingclairConfig = serde_json::from_str(
            r#"{
                "servers": [{
                    "routes": [{
                        "path": "/",
                        "handler": {
                            "type": "reverse_proxy",
                            "upstreams": ["localhost:8080"],
                            "handle_response": [{
                                "handlers": [{
                                    "type": "headers",
                                    "set": {"X-Gated": "yes"},
                                    "require": {"status_code": [500]}
                                }]
                            }]
                        }
                    }]
                }]
            }"#,
        )
        .expect("the document parses; it is the gate that has to be refused");

        let error = validate_config(&config)
            .expect_err("a gate in a response subroute must be refused")
            .to_string();
        assert!(
            error.contains("handle_response") && error.contains("match"),
            "the message must name the shape and the setting: {error}"
        );
    }

    /// 📡 The DNS challenge is validated from JSON too, where no adapter runs.
    ///
    /// 📌 `pingclair validate` and the Admin `/load` endpoint deserialise straight
    /// into `PingclairConfig`, so a rule that lived only in the Caddyfile adapter
    /// was a rule they skipped. An empty `zone` and a zero
    /// `request_timeout_secs` are the two settings no provider constructor ever
    /// sees, so nothing else could have refused them: they reached the provider as
    /// a zone called nothing, and as a deadline that abandons every API call
    /// before it is sent.
    #[test]
    fn an_unusable_dns_challenge_is_refused_from_json() {
        let document = |challenge: &str| {
            format!(
                r#"{{
                    "servers": [{{
                        "name": "example.com",
                        "routes": [{{
                            "path": "/*",
                            "handler": {{"type": "respond", "status": 200, "body": "hi"}}
                        }}],
                        "tls": {{"auto": true, "dns_challenge": {challenge}}}
                    }}]
                }}"#
            )
        };
        let refusal = |challenge: &str, reason: &str| {
            let source = document(challenge);
            let config: PingclairConfig = serde_json::from_str(&source)
                .unwrap_or_else(|error| panic!("`{reason}` must parse as JSON: {error}"));
            validate_config(&config)
                .expect_err(&format!("`{reason}` must be refused: {source}"))
                .to_string()
        };

        let message = refusal(
            r#"{"provider": {"name": "alidns", "arguments": ["id", "secret"]}, "zone": ""}"#,
            "an empty dns_zone",
        );
        assert!(message.contains("dns_zone"), "{message}");

        let message = refusal(
            r#"{"provider": {"name": "cloudflare", "arguments": ["token"]},
                "request_timeout_secs": 0}"#,
            "a zero request timeout",
        );
        assert!(message.contains("dns_request_timeout"), "{message}");

        // 🚪 A JSON document gets no longer leash than a Pingclairfile: the
        // argument count and the blank credential are refused on this path too.
        for (challenge, reason) in [
            (
                r#"{"provider": {"name": "cloudflare", "arguments": []}}"#,
                "a provider with no token",
            ),
            (
                r#"{"provider": {"name": "alidns", "arguments": ["id", "  "]}}"#,
                "a blank AccessKey secret",
            ),
        ] {
            let message = refusal(challenge, reason);
            assert!(message.contains("DNS provider"), "{reason}: {message}");
        }
    }

    /// 🚫 A namespace in both `include` and `exclude` is a contradiction.
    #[test]
    fn a_namespace_in_both_lists_is_refused() {
        let error = validate_namespace_filter(
            "audit",
            &["http.log.access".to_string()],
            &["http.log.access".to_string()],
        )
        .expect_err("a namespace cannot be both a rule and its own exception")
        .to_string();
        assert!(error.contains("http.log.access"), "{error}");
    }

    /// 🚫 With both lists set, an entry unrelated to the other list means nothing.
    ///
    /// Populating both says "this rule, except that exception". A namespace that
    /// is neither above nor below anything excluded is neither, so the operator
    /// has written something that cannot be honoured either way.
    #[test]
    fn an_include_unrelated_to_every_exclude_is_refused() {
        let error = validate_namespace_filter(
            "audit",
            &["http.log.access".to_string()],
            &["tls".to_string()],
        )
        .expect_err("an unrelated pair cannot be resolved")
        .to_string();
        assert!(error.contains("superspace or subspace"), "{error}");

        // 👍 Nested in either direction is the shape that does mean something.
        validate_namespace_filter(
            "audit",
            &["http.log.access".to_string()],
            &["http.log.access.noisy".to_string()],
        )
        .expect("carving one logger out of an included tree is valid");
    }

    /// 👍 One list alone carries no contradiction, so neither check applies.
    #[test]
    fn a_single_list_is_always_accepted() {
        validate_namespace_filter("audit", &["http.log.access".to_string()], &[]).unwrap();
        validate_namespace_filter("audit", &[], &["tls".to_string()]).unwrap();
    }

    /// 🚫 `protocols` without `h3` must actually switch HTTP/3 off.
    ///
    /// Before 2026-08-04 the list was parsed and then ignored, so this
    /// configuration compiled and QUIC kept listening. The operator asked for
    /// a protocol to be disabled and was told, silently, that it was.
    #[test]
    fn protocols_without_h3_disables_http3() {
        let ast = crate::caddyfile::parser::compile(
            "{\n    servers {\n        protocols h1 h2\n    }\n}\nexample.com {\n    listen :8080\n}\n",
        )
        .expect("`protocols h1 h2` is valid Caddy syntax");
        let config = compile_ast(&ast).expect("compiles");
        assert!(
            !config.global.http3,
            "`protocols h1 h2` asked for HTTP/3 to be off, but it stayed on"
        );
    }

    /// 🎯 The mirror case, so the fix cannot be "always off".
    #[test]
    fn protocols_listing_h3_keeps_http3_on() {
        let ast = crate::caddyfile::parser::compile(
            "{\n    servers {\n        protocols h1 h2 h3\n    }\n}\nexample.com {\n    listen :8080\n}\n",
        )
        .expect("compiles");
        let config = compile_ast(&ast).expect("compiles");
        assert!(config.global.http3, "`h3` was listed, so it must stay on");
    }

    /// 📌 No `protocols` directive at all is not the same as an empty allow
    /// list — the default (HTTP/3 on) must survive.
    #[test]
    fn absent_protocols_directive_leaves_http3_default() {
        let ast = crate::caddyfile::parser::compile("example.com {\n    listen :8080\n}\n")
            .expect("compiles");
        let config = compile_ast(&ast).expect("compiles");
        assert!(
            config.global.http3,
            "an unwritten directive must not disable anything"
        );
    }

    #[test]
    fn test_compile_simple_server() {
        let ast = crate::caddyfile::parser::compile(
            r#"
            example.com {
                listen :8080
            }
        "#,
        )
        .unwrap();

        let config = compile_ast(&ast).unwrap();
        assert_eq!(config.servers.len(), 1);
        assert_eq!(config.servers[0].name, Some("example.com".to_string()));
    }

    #[test]
    fn test_compile_proxy() {
        let ast = crate::caddyfile::parser::compile(
            r#"
            api.example.com {
                listen :8080
                reverse_proxy localhost:3000
            }
        "#,
        )
        .unwrap();

        let config = compile_ast(&ast).unwrap();
        assert_eq!(config.servers[0].routes.len(), 1);
    }

    #[test]
    fn active_health_check_reaches_compiled_runtime_config() {
        let ast = crate::caddyfile::parser::compile(
            r#"
            api.example.com {
                reverse_proxy https://origin.internal:8443 {
                    health_check {
                        path /ready
                        interval 2s
                        timeout 1s
                        method GET
                        host health.internal
                        header X-Probe pingclair
                        status 200 204
                        body ready
                        port 9443
                        consecutive_success 2
                        consecutive_failure 4
                        reuse_connection
                        max_response_body_bytes 4096
                        slow_start 15s
                    }
                }
            }
        "#,
        )
        .unwrap();
        let config = compile_ast(&ast).unwrap();
        validate_config(&config).unwrap();
        let HandlerConfig::ReverseProxy(proxy) = &config.servers[0].routes[0].handler else {
            panic!("expected reverse proxy");
        };
        let health = proxy.health_check.as_ref().expect("health check");
        assert_eq!(health.path, "/ready");
        assert_eq!(health.interval, 2);
        assert_eq!(health.method, "GET");
        assert_eq!(health.host.as_deref(), Some("health.internal"));
        assert_eq!(
            health.headers.get("X-Probe"),
            Some(&vec!["pingclair".to_string()])
        );
        assert_eq!(health.expected_statuses, [200, 204]);
        assert_eq!(health.expected_body.as_deref(), Some("ready"));
        assert_eq!(health.port, Some(9443));
        assert_eq!(health.consecutive_success, 2);
        assert_eq!(health.consecutive_failure, Some(4));
        assert!(health.reuse_connection);
        assert_eq!(health.max_response_body_bytes, 4096);
        assert_eq!(health.slow_start_ms, 15_000);
    }

    #[test]
    fn json_health_check_validation_cannot_bypass_the_adapter() {
        let mut config: PingclairConfig = serde_json::from_value(serde_json::json!({
            "servers": [{
                "listen": ["127.0.0.1:8080"],
                "routes": [{
                    "path": "/*",
                    "handler": {
                        "type": "reverse_proxy",
                        "upstreams": ["127.0.0.1:9000"],
                        "health_check": {
                            "path": "/health",
                            "method": "POST"
                        }
                    }
                }]
            }]
        }))
        .unwrap();
        let error = validate_config(&config).unwrap_err().to_string();
        assert!(error.contains("method must be GET, HEAD, or OPTIONS"));

        let HandlerConfig::ReverseProxy(proxy) = &mut config.servers[0].routes[0].handler else {
            panic!("expected reverse proxy");
        };
        proxy.health_check.as_mut().unwrap().method = "GET".to_string();
        proxy.health_check.as_mut().unwrap().max_response_body_bytes = 0;
        let error = validate_config(&config).unwrap_err().to_string();
        assert!(error.contains("outside safe bounds"));
    }

    #[test]
    fn exact_rate_limit_reaches_compiled_runtime_config() {
        let ast = crate::caddyfile::parser::compile(
            r#"
            api.example.com {
                rate_limit 5 60s {
                    burst 2
                    key tenant X-Tenant
                    dry_run
                }
                respond "ok"
            }
        "#,
        )
        .unwrap();
        let config = compile_ast(&ast).unwrap();
        validate_config(&config).unwrap();
        let HandlerConfig::Pipeline { handlers } = &config.servers[0].routes[0].handler else {
            panic!("expected middleware pipeline");
        };
        let HandlerConfig::RateLimit {
            requests,
            window_secs,
            burst,
            key,
            dry_run,
            ..
        } = &handlers[0].handler
        else {
            panic!("expected rate limiter");
        };
        assert_eq!((*requests, *window_secs, *burst), (5, 60, 2));
        assert_eq!(key, &Some(CoreRateLimitKey::Tenant("X-Tenant".to_string())));
        assert!(*dry_run);
    }

    #[test]
    fn json_rate_limit_validation_cannot_bypass_the_adapter() {
        let config: PingclairConfig = serde_json::from_value(serde_json::json!({
            "servers": [{
                "listen": ["127.0.0.1:8080"],
                "routes": [{
                    "path": "/*",
                    "handler": {
                        "type": "rate_limit",
                        "requests": 5,
                        "window_secs": 60,
                        "by_ip": false,
                        "burst": 2,
                        "key": {"header": "bad header"},
                        "dry_run": false
                    }
                }]
            }]
        }))
        .unwrap();

        assert!(validate_config(&config).is_err());
    }

    /// 🚫 An upstream host that still contains a colon is refused at load.
    ///
    /// The runtime splits on the last colon, so `127.0.0.1:127.0.0.1:54321`
    /// used to validate and then answer the first request with a 502. The
    /// valid spellings — bracketed IPv6, a bare port, and a Unix socket — must
    /// keep loading.
    #[test]
    fn an_unbracketed_colon_in_an_upstream_host_is_refused() {
        let error = crate::compile(":18080 {\n\treverse_proxy 127.0.0.1:127.0.0.1:54321\n}\n")
            .expect_err("a doubled host must not validate")
            .to_string();
        assert!(
            error.contains("127.0.0.1:127.0.0.1:54321") && error.contains("host:port"),
            "the message must name the address and the contract: {error}"
        );

        for address in [
            "[::1]:54321",
            ":54321",
            "localhost:54321",
            "unix//tmp/backend.sock",
        ] {
            assert!(
                crate::compile(&format!(":18080 {{\n\treverse_proxy {address}\n}}\n")).is_ok(),
                "`{address}` is a legitimate upstream spelling"
            );
        }

        let config: PingclairConfig = serde_json::from_value(serde_json::json!({
            "servers": [{
                "listen": ["127.0.0.1:8080"],
                "routes": [{
                    "path": "/*",
                    "handler": {
                        "type": "reverse_proxy",
                        "upstreams": [],
                        "upstream_options": [{
                            "address": "127.0.0.1:127.0.0.1:54321",
                            "weight": 1,
                            "backup": false
                        }]
                    }
                }]
            }]
        }))
        .expect("the document parses; the address is what must be refused");
        assert!(
            validate_config(&config).is_err(),
            "the Admin API path must apply the same address grammar"
        );
    }

    fn admin_listening_on(listen: &str) -> pingclair_core::config::AdminConfig {
        pingclair_core::config::AdminConfig {
            listen: listen.to_string(),
            enabled: true,
            api_key: None,
            origins: Vec::new(),
            enforce_origin: false,
            insecure_allow_plaintext_remote_admin: false,
        }
    }

    /// 🚧 An Admin listen address that cannot be parsed is refused at load.
    ///
    /// 🤡 It used to reach a `.parse().expect()` on the Admin startup thread. In
    /// release, where the profile sets `panic = "abort"`, that is the whole
    /// process dying on a typo; in debug it killed only that thread, so the data
    /// plane came up and served traffic with **no Admin API and no error** past
    /// one panic line. Neither is a way to report a bad setting.
    #[test]
    fn an_unparseable_admin_listen_address_is_refused() {
        let mut config = PingclairConfig {
            admin: Some(admin_listening_on("not-an-address")),
            ..Default::default()
        };
        assert!(
            validate_config(&config).is_err(),
            "a listen address nothing can bind must not reach startup"
        );

        config.admin = Some(admin_listening_on("127.0.0.1:2019"));
        assert!(validate_config(&config).is_ok());

        // 🎯 A host name is not a socket address either — the Admin listener
        // binds, it does not resolve.
        config.admin = Some(admin_listening_on("localhost:2019"));
        assert!(validate_config(&config).is_err());

        // 🎯 A port with no colon is a typo; `:2019` is the ordinary spelling and
        // has to keep working — it is what this repository's own fixtures use, and
        // it is exactly what used to panic.
        config.admin = Some(admin_listening_on("2019"));
        assert!(validate_config(&config).is_err());

        config.admin = Some(admin_listening_on(":2019"));
        assert!(
            validate_config(&config).is_err(),
            "wildcard plaintext remote admin must fail closed without explicit opt-in"
        );

        let mut opted_in = admin_listening_on(":2019");
        opted_in.insecure_allow_plaintext_remote_admin = true;
        config.admin = Some(opted_in);
        assert!(
            validate_config(&config).is_ok(),
            "wildcard admin must remain usable with explicit insecure opt-in"
        );

        // 🎯 `admin off` compiles to a disabled block with an empty listen. It
        // binds nothing, so there is nothing to judge — refusing it would make
        // turning the Admin API off impossible. A site keeps the document from
        // being empty for the unrelated rule this case exists to check.
        config.servers.push(pingclair_core::config::ServerConfig {
            listen: vec![":8080".to_string()],
            ..Default::default()
        });
        config.admin = Some(pingclair_core::config::AdminConfig {
            listen: String::new(),
            enabled: false,
            api_key: None,
            origins: Vec::new(),
            enforce_origin: false,
            insecure_allow_plaintext_remote_admin: false,
        });
        assert!(validate_config(&config).is_ok());
    }

    /// 🔗 Well-formed ACME issuer options (`acme_ca`, `acme_ca_root`,
    /// `preferred_chains`, and per-site `tls.{ca,ca_roots,preferred_chains}`)
    /// pass `validate_config`, while insecure, credentialed, empty, or
    /// conflicting values are refused on both Pingclairfile and JSON paths.
    #[test]
    fn acme_issuer_options_validate_and_fail_closed() {
        use pingclair_core::config::{AcmeEabConfig, PreferredChains, ServerConfig, TlsConfig};

        let mut config = PingclairConfig::default();
        config.global.allow_empty = true;
        config.global.acme_ca = Some("https://acme.sandbox.test/directory".to_string());
        config.global.acme_ca_root = Some("/etc/pingclair/acme-root.pem".to_string());
        config.global.preferred_chains = Some(PreferredChains::RootCommonName(vec![
            "ISRG Root X1".to_string(),
        ]));
        assert!(validate_config(&config).is_ok());

        for bad_url in [
            "http://acme.sandbox.test/directory",
            "https://user:pass@acme.sandbox.test/directory",
            "https:///directory",
            "https://acme.sandbox.test/dir\nnewline",
            "https://acme.sandbox.test/directory?foo=bar",
            "https://acme.sandbox.test/directory#frag",
            "https://acme.sandbox.test/.!./directory",
            "not-a-url",
            "",
        ] {
            let mut candidate = config.clone();
            candidate.global.acme_ca = Some(bad_url.to_string());
            assert!(
                validate_config(&candidate).is_err(),
                "expected refusal for acme_ca={bad_url:?}"
            );
        }

        for bad_root in ["", "   ", "/tmp/root\0.pem"] {
            let mut candidate = config.clone();
            candidate.global.acme_ca_root = Some(bad_root.to_string());
            assert!(
                validate_config(&candidate).is_err(),
                "expected refusal for acme_ca_root={bad_root:?}"
            );
        }

        for bad_pref in [
            PreferredChains::RootCommonName(vec![]),
            PreferredChains::AnyCommonName(vec!["  ".to_string()]),
            PreferredChains::RootCommonName(vec!["Root\0CN".to_string()]),
        ] {
            let mut candidate = config.clone();
            candidate.global.preferred_chains = Some(bad_pref);
            assert!(
                validate_config(&candidate).is_err(),
                "expected refusal for malformed preferred_chains"
            );
        }

        let mut mixed_internal = PingclairConfig::default();
        mixed_internal.servers.push(ServerConfig {
            name: Some("internal.sandbox.test".to_string()),
            tls: Some(TlsConfig {
                internal: true,
                ca: Some("https://acme.sandbox.test/directory".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(
            validate_config(&mixed_internal).is_err(),
            "tls.internal combined with tls.ca must be refused in validate_config"
        );

        let mut alt_zero = PingclairConfig::default();
        alt_zero.servers.push(ServerConfig {
            name: Some("alpn-zero.sandbox.test".to_string()),
            tls: Some(TlsConfig {
                auto: true,
                alt_tlsalpn_port: Some(0),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(
            validate_config(&alt_zero).is_err(),
            "alt_tlsalpn_port == 0 must be refused in validate_config"
        );

        let mut disabled_all = PingclairConfig::default();
        disabled_all.servers.push(ServerConfig {
            name: Some("alpn-none.sandbox.test".to_string()),
            tls: Some(TlsConfig {
                auto: true,
                disable_http_challenge: true,
                disable_tlsalpn_challenge: true,
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(
            validate_config(&disabled_all).is_err(),
            "disabling both HTTP-01 and TLS-ALPN-01 without DNS-01 must be refused"
        );

        let mut disabled_with_dns = PingclairConfig::default();
        disabled_with_dns.servers.push(ServerConfig {
            name: Some("alpn-dns.sandbox.test".to_string()),
            tls: Some(TlsConfig {
                auto: true,
                disable_http_challenge: true,
                disable_tlsalpn_challenge: true,
                dns_challenge: Some(pingclair_core::config::DnsChallengeConfig {
                    provider: Some(pingclair_core::config::DnsProviderConfig {
                        name: "cloudflare".to_string(),
                        arguments: vec!["test-token".into()],
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(
            validate_config(&disabled_with_dns).is_ok(),
            "disabling both HTTP-01 and TLS-ALPN-01 with DNS-01 must succeed"
        );

        for (label, tls) in [
            (
                "disable_http_challenge",
                TlsConfig {
                    internal: true,
                    disable_http_challenge: true,
                    ..Default::default()
                },
            ),
            (
                "disable_tlsalpn_challenge",
                TlsConfig {
                    internal: true,
                    disable_tlsalpn_challenge: true,
                    ..Default::default()
                },
            ),
            (
                "alt_tlsalpn_port",
                TlsConfig {
                    internal: true,
                    alt_tlsalpn_port: Some(8443),
                    ..Default::default()
                },
            ),
        ] {
            let mut internal_with_flag = PingclairConfig::default();
            internal_with_flag.servers.push(ServerConfig {
                name: Some("internal-alpn.sandbox.test".to_string()),
                tls: Some(tls),
                ..Default::default()
            });
            assert!(
                validate_config(&internal_with_flag).is_err(),
                "tls.internal combined with {label} must be refused in validate_config"
            );
        }

        // Conflicting challenge controls across server blocks for one host fail closed.
        let mut conflicting_hosts = PingclairConfig::default();
        conflicting_hosts.servers.push(ServerConfig {
            name: Some("dup-alpn.sandbox.test".to_string()),
            tls: Some(TlsConfig {
                auto: true,
                disable_http_challenge: true,
                ..Default::default()
            }),
            ..Default::default()
        });
        conflicting_hosts.servers.push(ServerConfig {
            name: Some("dup-alpn.sandbox.test".to_string()),
            tls: Some(TlsConfig {
                auto: true,
                disable_tlsalpn_challenge: true,
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(
            validate_config(&conflicting_hosts).is_err(),
            "conflicting ACME challenge flags across server blocks for one host must be refused"
        );

        let mut conflicting_alt_port = PingclairConfig::default();
        conflicting_alt_port.servers.push(ServerConfig {
            name: Some("dup-port.sandbox.test".to_string()),
            tls: Some(TlsConfig {
                auto: true,
                alt_tlsalpn_port: Some(8443),
                ..Default::default()
            }),
            ..Default::default()
        });
        conflicting_alt_port.servers.push(ServerConfig {
            name: Some("dup-port.sandbox.test".to_string()),
            tls: Some(TlsConfig {
                auto: true,
                alt_tlsalpn_port: Some(9443),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(
            validate_config(&conflicting_alt_port).is_err(),
            "conflicting alt_tlsalpn_port across server blocks for one host must be refused"
        );

        let mut internal_with_eab = PingclairConfig::default();
        internal_with_eab.servers.push(ServerConfig {
            name: Some("internal-eab.sandbox.test".to_string()),
            tls: Some(TlsConfig {
                internal: true,
                eab: Some(AcmeEabConfig {
                    key_id: "kid-1".to_string(),
                    mac_key: "dGVzdC1tYWMta2V5".into(),
                }),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(
            validate_config(&internal_with_eab).is_err(),
            "tls.internal combined with tls.eab must be refused in validate_config"
        );

        // Valid unpadded and padded base64url pass; invalid values fail closed without echoing mac_key.
        for valid_key in ["dGVzdC1tYWMta2V5LWZvci1leGFtcGxl", "YWJjZA==", "YWI="] {
            let mut candidate = PingclairConfig::default();
            candidate.global.allow_empty = true;
            candidate.global.acme_eab = Some(AcmeEabConfig {
                key_id: "kid-ok".to_string(),
                mac_key: valid_key.into(),
            });
            assert!(
                validate_config(&candidate).is_ok(),
                "expected valid base64url EAB key {valid_key:?} to pass"
            );
        }
        for bad_key in [
            "",
            "!!!not-base64!!!",
            "abc+def/ghi=",
            "YWJj=",
            "YWJj===",
            "YWJj\n",
            "[redacted]",
        ] {
            let mut candidate = PingclairConfig::default();
            candidate.global.acme_eab = Some(AcmeEabConfig {
                key_id: "kid-bad".to_string(),
                mac_key: bad_key.into(),
            });
            let err = validate_config(&candidate)
                .expect_err(&format!("expected refusal for global mac_key={bad_key:?}"))
                .to_string();
            if !bad_key.is_empty() && bad_key != "[redacted]" {
                assert!(!err.contains(bad_key), "error leaked mac_key: {err}");
            }

            let mut site_candidate = PingclairConfig::default();
            site_candidate.servers.push(ServerConfig {
                name: Some("eab.sandbox.test".to_string()),
                tls: Some(TlsConfig {
                    auto: true,
                    eab: Some(AcmeEabConfig {
                        key_id: "kid-bad".to_string(),
                        mac_key: bad_key.into(),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            });
            let site_err = validate_config(&site_candidate)
                .expect_err(&format!("expected refusal for site mac_key={bad_key:?}"))
                .to_string();
            if !bad_key.is_empty() && bad_key != "[redacted]" {
                assert!(
                    !site_err.contains(bad_key),
                    "error leaked mac_key: {site_err}"
                );
            }
        }
        let mut empty_kid = PingclairConfig::default();
        empty_kid.global.acme_eab = Some(AcmeEabConfig {
            key_id: "   ".to_string(),
            mac_key: "YWJj".into(),
        });
        assert!(validate_config(&empty_kid).is_err());

        // Conflicting EAB across two server blocks for the same host must fail.
        let mut conflicting_eab = PingclairConfig::default();
        conflicting_eab.servers.push(ServerConfig {
            name: Some("eab-dup.sandbox.test".to_string()),
            tls: Some(TlsConfig {
                auto: true,
                eab: Some(AcmeEabConfig {
                    key_id: "kid-a".to_string(),
                    mac_key: "YWJj".into(),
                }),
                ..Default::default()
            }),
            ..Default::default()
        });
        conflicting_eab.servers.push(ServerConfig {
            name: Some("eab-dup.sandbox.test".to_string()),
            tls: Some(TlsConfig {
                auto: true,
                eab: Some(AcmeEabConfig {
                    key_id: "kid-b".to_string(),
                    mac_key: "ZGVm".into(),
                }),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(validate_config(&conflicting_eab).is_err());

        let redacted_dbg = format!(
            "{:?}",
            AcmeEabConfig {
                key_id: "kid-dbg".to_string(),
                mac_key: "super-secret-mac".into(),
            }
        );
        assert!(!redacted_dbg.contains("super-secret-mac"), "{redacted_dbg}");

        let mut conflicting = PingclairConfig::default();
        conflicting.servers.push(ServerConfig {
            name: Some("dup.sandbox.test".to_string()),
            tls: Some(TlsConfig {
                auto: true,
                ca: Some("https://acme-a.sandbox.test/directory".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        });
        conflicting.servers.push(ServerConfig {
            name: Some("DUP.sandbox.test.".to_string()),
            tls: Some(TlsConfig {
                auto: true,
                ca: Some("https://acme-b.sandbox.test/directory".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(
            validate_config(&conflicting).is_err(),
            "conflicting ACME directories for the same hostname must fail closed"
        );
    }

    /// 🚫 A malformed `blocked_ips` entry is refused by the one validation
    /// path, so no entry point can install a block list with a hole in it.
    #[test]
    fn blocked_ips_refuses_an_entry_that_is_not_a_network() {
        let mut config = PingclairConfig::default();
        // 🧪 This test is about a global option, not about serving; the
        // explicitly empty document says so.
        config.global.allow_empty = true;
        config.global.blocked_ips = vec!["10.0.0.0/8".to_string(), "not-an-ip".to_string()];
        let message = validate_config(&config)
            .expect_err("a malformed block-list entry must be refused")
            .to_string();
        assert!(
            message.contains("blocked_ips contains invalid IP or CIDR `not-an-ip`"),
            "the refusal must name the option and the entry: {message}"
        );

        config.global.blocked_ips = vec!["10.0.0.0/8".to_string(), "192.0.2.7".to_string()];
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn json_proxy_protocol_validation_cannot_bypass_the_adapter() {
        // 🧭 The Admin API posts this document straight into the core types, so
        // every rule the Pingclairfile adapter enforces has to hold here too.
        let mut config = PingclairConfig::default();
        config.servers.push(ServerConfig {
            listen: vec!["0.0.0.0:443".to_string()],
            proxy_protocol_listen: vec!["0.0.0.0:443".to_string()],
            ..Default::default()
        });

        // Requiring the header with nothing trusted would reject every peer.
        assert!(validate_config(&config).is_err());

        config.global.trusted_proxies = vec!["not-a-network".to_string()];
        assert!(validate_config(&config).is_err());

        config.global.trusted_proxies = vec!["127.0.0.1/32".to_string()];
        assert!(validate_config(&config).is_ok());

        // An address that is not listened on is a typo, not a no-op.
        config.servers[0].proxy_protocol_listen = vec!["0.0.0.0:8443".to_string()];
        assert!(validate_config(&config).is_err());

        // Two servers on one socket cannot disagree about it.
        config.servers[0].proxy_protocol_listen = vec!["0.0.0.0:443".to_string()];
        config.servers.push(ServerConfig {
            listen: vec!["0.0.0.0:443".to_string()],
            ..Default::default()
        });
        assert!(validate_config(&config).is_err());
    }

    #[test]
    fn test_compile_named_matcher() {
        let ast = crate::caddyfile::parser::compile(
            r#"
            example.com {
                @api {
                    path /api/*
                    method POST
                }
                reverse_proxy @api localhost:3000
            }
        "#,
        )
        .unwrap();

        let config = compile_ast(&ast).unwrap();
        assert_eq!(config.servers[0].routes.len(), 1);

        let route = &config.servers[0].routes[0];
        assert_eq!(route.path, "/api/*");

        if let Some(CoreMatcher::And(left, right)) = &route.matcher {
            // Verify it's combined as expected
            match (left.as_ref(), right.as_ref()) {
                (CoreMatcher::Path { .. }, CoreMatcher::Method { .. }) => {}
                (CoreMatcher::Method { .. }, CoreMatcher::Path { .. }) => {}
                _ => panic!("Expected Path and Method matchers, got {:?}", route.matcher),
            }
        } else {
            panic!("Expected And matcher, got {:?}", route.matcher);
        }
    }
}

// MARK: - Fail-closed handler validation

/// 🚫 Pinning fail-closed validation on direct JSON / `PingclairConfig` inputs.
///
/// The DSL adapter rejects unsupported syntax on its own path, while JSON
/// configs (files and the Admin API) bypass the adapter and deserialize
/// straight into core structs. These tests pin both halves: legacy
/// `{"type": "plugin"}` JSON is refused at deserialization, and nested
/// container handlers recurse through `validate_config` without dropping
/// unimplemented or invalid inner handlers.
#[cfg(test)]
mod fail_closed_handler_tests {
    use super::*;
    use pingclair_core::config::{HandlerConfig, PingclairConfig, RouteConfig, ServerConfig};

    fn harmless() -> HandlerConfig {
        HandlerConfig::Respond {
            status: Some(200),
            body: Some(pingclair_core::config::ConfigText::Template(
                "ok".to_string(),
            )),
            headers: std::collections::BTreeMap::new(),
        }
    }

    fn config_with(handler: HandlerConfig) -> PingclairConfig {
        PingclairConfig {
            servers: vec![ServerConfig {
                listen: vec!["0.0.0.0:8080".to_string()],
                routes: vec![RouteConfig {
                    path: "/*".to_string(),
                    handler,
                    methods: None,
                    matcher: None,
                }],
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    /// 🚫 A `file_server` index that could name something outside the root is
    /// refused at load, on the path the Admin API actually takes.
    ///
    /// The absolute case is the one worth naming: `Path::join` **discards the
    /// left side** when the right is absolute, so an index of `/etc/passwd` did
    /// not resolve under the document root, it replaced it. Nothing about that
    /// looks like an error at the call site, which is exactly why it has to be
    /// caught where an operator is told.
    ///
    /// 📌 Asserted through `validate_config`, not through the Caddyfile adapter.
    /// The Admin API deserialises straight into these types and never sees the
    /// adapter, so a rule tested only against the DSL is a rule with a
    /// JSON-shaped hole in it.
    #[test]
    fn a_file_server_index_that_could_leave_the_root_is_refused() {
        let file_server = |index: Vec<String>| HandlerConfig::FileServer {
            root: "/srv/www".to_string(),
            index,
            browse: false,
            browse_limit: None,
            compress: false,
            precompressed: Vec::new(),
            hide: Vec::new(),
            status: None,
            pass_thru: false,
            canonical_uris: true,
            etag_file_extensions: Vec::new(),
            negotiate: Vec::new(),
            fs: None,
        };

        for bad in [
            "/etc/passwd",
            "../../etc/passwd",
            "sub/../../escape.html",
            "\\\\server\\share\\index.html",
            "sub\\index.html",
            "C:/windows/win.ini",
            "",
        ] {
            let outcome = validate_config(&config_with(file_server(vec![bad.to_string()])));
            assert!(
                outcome.is_err(),
                "index `{bad}` was accepted; it can name something outside the root"
            );
        }

        // 🧭 The ordinary forms stay valid, including a nested path — only the
        // escaping and ambiguous shapes are refused.
        for good in ["index.html", "index.htm", "deep/default.html", "a.b.c.html"] {
            let outcome = validate_config(&config_with(file_server(vec![good.to_string()])));
            assert!(
                outcome.is_ok(),
                "index `{good}` is legitimate but was refused: {outcome:?}"
            );
        }

        // 🧾 A list is checked entry by entry: one bad entry among good ones is
        // still a configuration that can serve the wrong file.
        assert!(
            validate_config(&config_with(file_server(vec![
                "index.html".to_string(),
                "/etc/passwd".to_string(),
            ])))
            .is_err(),
            "a bad entry hidden behind a good one was accepted"
        );
    }

    /// 🙈 A `hide` pattern with a `[` set that never closes is refused, from
    /// the DSL and from JSON alike. It used to be dropped with a warning, so
    /// `hide [secret` served the very files it named.
    #[test]
    fn a_malformed_hide_pattern_is_refused() {
        let file_server = |hide: &str| HandlerConfig::FileServer {
            root: "/srv/www".to_string(),
            index: Vec::new(),
            browse: false,
            browse_limit: None,
            compress: false,
            precompressed: Vec::new(),
            hide: vec![hide.to_string()],
            status: None,
            pass_thru: false,
            canonical_uris: true,
            etag_file_extensions: Vec::new(),
            negotiate: Vec::new(),
            fs: None,
        };
        let json = |hide: &str| validate_config(&config_with(file_server(hide))).is_ok();
        let dsl = |hide: &str| {
            crate::compile(&format!(":8080 {{\n file_server {{\n hide {hide}\n }}\n}}")).is_ok()
        };
        // 📁 A pattern with a separator is a literal path prefix, not a glob,
        // so a `[` in it is just a character.
        let verdicts =
            ["[secret", "*.env", "[!a].env", "/srv/[x"].map(|hide| (hide, json(hide), dsl(hide)));
        assert_eq!(
            verdicts,
            [
                ("[secret", false, false),
                ("*.env", true, true),
                ("[!a].env", true, true),
                ("/srv/[x", true, true),
            ]
        );
    }

    /// 🚫 A 1xx `respond` is refused, from the DSL and from JSON alike.
    ///
    /// Both used to compile. An interim status promises a final response that
    /// `respond` never sends, so the client would wait for an answer forever.
    #[test]
    fn respond_with_an_informational_status_is_refused() {
        assert!(crate::compile(":80 {\n respond \"x\" 103\n}").is_err());
        let informational = HandlerConfig::Respond {
            status: Some(100),
            body: None,
            headers: std::collections::BTreeMap::new(),
        };
        assert!(validate_config(&config_with(informational)).is_err());
        // 📌 The neighbour stays valid: 204 is a final response with no content.
        assert!(crate::compile(":80 {\n respond 204\n}").is_ok());
    }

    #[test]
    fn legacy_forward_auth_json_loads_and_normalizes_to_one_subrequest_policy() {
        let handler: HandlerConfig = serde_json::from_str(
            r#"{
                "type":"forward_auth",
                "upstream":"http://127.0.0.1:9000",
                "uri":"/auth",
                "copy_headers":[{"from":"X-User","to":"X-Identity"}]
            }"#,
        )
        .unwrap();
        assert!(validate_config(&config_with(handler.clone())).is_ok());

        let HandlerConfig::ForwardAuth(legacy) = handler else {
            panic!("legacy JSON must retain its deserialization entry point");
        };
        let normalized = legacy.as_reverse_proxy_subrequest();
        assert_eq!(normalized.rewrite_method.as_deref(), Some("GET"));
        assert_eq!(normalized.rewrite_uri.as_deref(), Some("/auth"));
        assert_eq!(
            normalized
                .subrequest
                .as_ref()
                .unwrap()
                .continue_status_classes,
            [2]
        );
    }

    #[test]
    fn direct_json_subrequests_fail_closed_on_ambiguous_runtime_shapes() {
        let valid = pingclair_core::config::ForwardAuthConfig {
            upstream: "http://127.0.0.1:9000".to_string(),
            uri: "/auth".to_string(),
            copy_headers: Vec::new(),
            upstream_tls: None,
        }
        .as_reverse_proxy_subrequest();
        for (config, expected) in [
            (
                {
                    let mut config = valid.clone();
                    config.upstreams.push("127.0.0.1:9001".to_string());
                    config
                },
                "exactly one",
            ),
            (
                {
                    let mut config = valid.clone();
                    config.rewrite_method = Some("POST".to_string());
                    config
                },
                "must use GET",
            ),
            (
                {
                    let mut config = valid;
                    config.subrequest.as_mut().unwrap().copy_headers.push(
                        pingclair_core::config::ForwardAuthHeaderMap {
                            from: "bad header".to_string(),
                            to: None,
                        },
                    );
                    config
                },
                "invalid header",
            ),
        ] {
            let error =
                validate_config(&config_with(HandlerConfig::ReverseProxy(Box::new(config))))
                    .expect_err("an ambiguous subrequest must be rejected");
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    /// 🌐 Builds a direct-JSON-shaped proxy around one dynamic DNS source.
    fn config_with_dynamic_source(
        source: pingclair_core::config::DynamicUpstreamConfig,
    ) -> PingclairConfig {
        config_with(HandlerConfig::ReverseProxy(Box::new(
            pingclair_core::config::ReverseProxyConfig {
                dynamic_upstream: Some(Box::new(source)),
                ..Default::default()
            },
        )))
    }

    /// 🚫 Direct JSON must not bypass dynamic resolver validation or retain a
    /// resolver option that the runtime would silently ignore.
    #[test]
    fn direct_json_dynamic_dns_policy_fails_closed() {
        use pingclair_core::config::{DynamicAddrUpstream, DynamicUpstreamConfig};

        let source = |refresh_secs, resolvers, fallback_delay_ms, versions| {
            DynamicUpstreamConfig::A(DynamicAddrUpstream {
                name: "app.example.test".to_string(),
                port: 8080,
                refresh_secs,
                resolvers,
                dial_timeout_ms: None,
                fallback_delay_ms,
                versions,
            })
        };
        for (source, expected) in [
            (source(Some(0), vec![], None, None), "at least one second"),
            (
                source(None, vec!["resolver.example.test".to_string()], None, None),
                "is not an IP address",
            ),
            (
                source(None, vec![], None, Some("tcp".to_string())),
                "versions",
            ),
            (
                source(None, vec!["127.0.0.1".to_string()], Some(300), None),
                "unsupported",
            ),
        ] {
            let error = validate_config(&config_with_dynamic_source(source))
                .expect_err("an inexact dynamic DNS policy must be refused");
            assert!(
                error.to_string().contains(expected),
                "the rejection must name the invalid policy: {error}"
            );
        }

        // 🚫 Direct JSON combining `fastcgi` and `proxy_protocol` fails closed.
        let fastcgi_proxy = config_with(HandlerConfig::ReverseProxy(Box::new(
            pingclair_core::config::ReverseProxyConfig {
                upstreams: vec!["127.0.0.1:9000".to_string()],
                proxy_protocol: Some(pingclair_core::config::ProxyProtocolVersion::V2),
                fastcgi: Some(Box::new(pingclair_core::config::FastCgiTransportConfig {
                    root: Some("/srv".to_string()),
                    split_path: Vec::new(),
                    env: Default::default(),
                    resolve_root_symlink: false,
                    dial_timeout_ms: None,
                    read_timeout_ms: None,
                    write_timeout_ms: None,
                    capture_stderr: false,
                })),
                ..Default::default()
            },
        )));
        let error = validate_config(&fastcgi_proxy)
            .expect_err("fastcgi combined with proxy_protocol must fail validation");
        assert!(
            error.to_string().contains("proxy_protocol"),
            "unexpected error: {error}"
        );
    }

    /// 🗄️ Builds a config whose two routes each enable caching with the given
    /// ceilings, which is the only way the shared-store conflict can arise.
    fn config_with_two_cache_ceilings(first: usize, second: usize) -> PingclairConfig {
        let route = |path: &str, max_size_bytes: usize| RouteConfig {
            path: path.to_string(),
            handler: HandlerConfig::ReverseProxy(Box::new(
                pingclair_core::config::ReverseProxyConfig {
                    upstreams: vec!["127.0.0.1:9000".to_string()],
                    cache: Some(Box::new(pingclair_core::config::CacheConfig {
                        ttl_secs: 60,
                        max_size_bytes,
                    })),
                    ..Default::default()
                },
            )),
            methods: None,
            matcher: None,
        };
        PingclairConfig {
            servers: vec![ServerConfig {
                listen: vec!["0.0.0.0:8080".to_string()],
                routes: vec![route("/a", first), route("/b", second)],
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    /// 📏 Two routes asking for different ceilings must be refused, not
    /// silently resolved.
    ///
    /// The response store is process-wide, so one of the two numbers can never
    /// take effect. Whichever we picked, an operator would have written a value,
    /// seen it accepted and got something else — the silent-misconfiguration
    /// shape this project fails closed on.
    #[test]
    fn disagreeing_cache_ceilings_are_rejected_by_value() {
        let error = validate_config(&config_with_two_cache_ceilings(1_000, 2_000))
            .expect_err("a config that cannot be honoured must not compile");
        let message = error.to_string();
        assert!(
            message.contains("1000") && message.contains("2000"),
            "the rejection must name both values so the operator can see the conflict: {message}"
        );
        assert!(
            message.contains("/a") && message.contains("/b"),
            "and both routes: {message}"
        );
    }

    /// 🎯 The mirror case, so the rule cannot degrade into "caching on two
    /// routes is an error".
    #[test]
    fn agreeing_cache_ceilings_compile() {
        validate_config(&config_with_two_cache_ceilings(4_096, 4_096))
            .expect("routes that agree about the ceiling are fine");
    }

    /// 🪪 The two `client_auth` rules have to live in `validate_config`, not
    /// only in the Caddyfile adapter.
    ///
    /// The adapter refuses both of these already, and that is exactly why the
    /// duplication matters: the Admin API deserialises a config document
    /// straight into the core types and never runs the adapter, so a rule that
    /// lives only there is a rule with a documented way around it.
    #[test]
    fn client_auth_conflicts_are_refused_on_the_json_path_too() {
        use pingclair_core::config::{ClientAuthConfig, ClientAuthMode, TlsConfig, TrustPool};

        let config_with_client_auth = |client_auth: ClientAuthConfig| PingclairConfig {
            servers: vec![ServerConfig {
                name: Some("secure.example".to_string()),
                listen: vec![":8443".to_string()],
                tls: Some(TlsConfig {
                    client_auth: Some(client_auth),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        };

        // 📜 `trust_pool` replaced the flat spellings; accepting both would
        // leave no way to tell which one is in force.
        let both = validate_config(&config_with_client_auth(ClientAuthConfig {
            mode: Some(ClientAuthMode::RequireAndVerify),
            trust_pool: Some(TrustPool::System),
            trusted_ca_cert_files: vec!["/etc/ca.pem".to_string()],
            ..Default::default()
        }))
        .expect_err("a config naming two trust sources must not compile");
        assert!(
            both.to_string().contains("trust_pool"),
            "the rejection must name the conflict: {both}"
        );

        // 🛡️ `combined` is recursive, and the Admin API decides how deep.
        let mut deep = TrustPool::System;
        for _ in 0..(MAX_TRUST_POOL_DEPTH + 2) {
            deep = TrustPool::Combined {
                sources: vec![deep],
            };
        }
        assert!(
            validate_config(&config_with_client_auth(ClientAuthConfig {
                mode: Some(ClientAuthMode::RequireAndVerify),
                trust_pool: Some(deep),
                ..Default::default()
            }))
            .is_err(),
            "nesting past the bound must be refused"
        );

        // 🚫 An empty or blank `trust_pool file` fails closed on the JSON/Admin path too.
        for bad_pool in [
            TrustPool::File {
                pem_files: Vec::new(),
            },
            TrustPool::File {
                pem_files: vec!["   ".to_string()],
            },
            TrustPool::Combined {
                sources: vec![TrustPool::File {
                    pem_files: Vec::new(),
                }],
            },
        ] {
            let err = validate_config(&config_with_client_auth(ClientAuthConfig {
                mode: Some(ClientAuthMode::RequireAndVerify),
                trust_pool: Some(bad_pool),
                ..Default::default()
            }))
            .expect_err("empty or blank trust_pool file must be refused");
            assert!(
                err.to_string().contains("trust_pool file"),
                "rejection must name trust_pool file: {err}"
            );
        }

        // 🎯 The mirror case, so neither rule can degrade into "client_auth is
        // an error".
        validate_config(&config_with_client_auth(ClientAuthConfig {
            mode: Some(ClientAuthMode::RequireAndVerify),
            trust_pool: Some(TrustPool::File {
                pem_files: vec!["/etc/ca.pem".to_string()],
            }),
            ..Default::default()
        }))
        .expect("an ordinary client_auth block validates");
    }

    fn rejection_for(handler: HandlerConfig) -> String {
        match validate_config(&config_with(handler)) {
            Ok(()) => panic!("an invalid/unimplemented handler was accepted"),
            Err(error) => error.to_string(),
        }
    }

    fn invalid_informational_respond() -> HandlerConfig {
        HandlerConfig::Respond {
            status: Some(103),
            body: None,
            headers: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn legacy_plugin_json_is_refused_during_deserialization() {
        let plugin_json = serde_json::json!({
            "type": "plugin",
            "name": "not-a-real-plugin",
            "args": []
        });
        let doc = serde_json::json!({
            "servers": [{
                "listen": ["127.0.0.1:8080"],
                "routes": [{
                    "path": "/*",
                    "handler": plugin_json
                }]
            }]
        });
        let err = serde_json::from_value::<PingclairConfig>(doc)
            .expect_err("legacy JSON plugin handler must be rejected");
        let message = err.to_string();
        assert!(
            message.contains("plugin"),
            "deserialization rejection must name `plugin`, got: {message}"
        );

        let nested_pipeline = serde_json::json!({
            "type": "pipeline",
            "handlers": [
                serde_json::to_value(CoreHandlerElement::plain(harmless())).unwrap(),
                plugin_json
            ]
        });
        let nested_err = serde_json::from_value::<HandlerConfig>(nested_pipeline)
            .expect_err("nested JSON plugin handler must be rejected");
        assert!(nested_err.to_string().contains("plugin"), "{nested_err}");
    }

    #[test]
    fn an_invalid_handler_nested_in_any_container_is_still_rejected() {
        // 🪆 Each of these wraps other handlers, so the guard has to recurse.
        // A container that forgets to recurse turns the fail-closed rule into
        // "fails closed only at the top level", which is the same as off for
        // any real configuration.
        let containers: Vec<(&str, HandlerConfig)> = vec![
            (
                "pipeline",
                HandlerConfig::Pipeline {
                    handlers: vec![
                        CoreHandlerElement::plain(harmless()),
                        CoreHandlerElement::plain(invalid_informational_respond()),
                    ],
                },
            ),
            (
                "handle",
                HandlerConfig::FirstMatch {
                    handlers: vec![CoreHandlerElement::plain(invalid_informational_respond())],
                },
            ),
            (
                "handle_path",
                HandlerConfig::HandlePath {
                    prefix: "/api".to_string(),
                    handlers: vec![
                        CoreHandlerElement::plain(harmless()),
                        CoreHandlerElement::plain(invalid_informational_respond()),
                    ],
                },
            ),
            (
                "try_files fallback",
                HandlerConfig::TryFiles {
                    files: vec!["{path}".to_string()],
                    root: None,
                    fallback: Some(Box::new(invalid_informational_respond())),
                },
            ),
            (
                "two containers deep",
                HandlerConfig::FirstMatch {
                    handlers: vec![CoreHandlerElement::plain(HandlerConfig::Pipeline {
                        handlers: vec![
                            CoreHandlerElement::plain(harmless()),
                            CoreHandlerElement::plain(invalid_informational_respond()),
                        ],
                    })],
                },
            ),
            (
                "a try_files fallback inside a pipeline",
                HandlerConfig::Pipeline {
                    handlers: vec![CoreHandlerElement::plain(HandlerConfig::TryFiles {
                        files: vec!["{path}".to_string()],
                        root: None,
                        fallback: Some(Box::new(invalid_informational_respond())),
                    })],
                },
            ),
        ];

        for (description, handler) in containers {
            let message = rejection_for(handler);
            assert!(
                message.contains("103"),
                "an invalid handler nested in {description} was not reported: {message}"
            );
        }
    }

    #[test]
    fn implemented_handlers_are_left_alone() {
        // 🛡️ Fail-closed is only useful if it does not also reject working
        // configurations; otherwise the pressure is to remove the guard.
        let allowed = vec![
            harmless(),
            HandlerConfig::Pipeline {
                handlers: vec![
                    CoreHandlerElement::plain(harmless()),
                    CoreHandlerElement::plain(harmless()),
                ],
            },
            HandlerConfig::TryFiles {
                files: vec!["{path}".to_string()],
                root: None,
                fallback: None,
            },
            HandlerConfig::TryFiles {
                files: vec!["{path}".to_string()],
                root: None,
                fallback: Some(Box::new(harmless())),
            },
        ];
        for handler in allowed {
            validate_config(&config_with(handler))
                .expect("an implemented handler must still compile");
        }
    }

    #[test]
    fn validate_config_checks_maxmind_db_and_schema_for_json_configs() {
        use pingclair_core::config::{Matcher, MaxmindGeolocationMatcher};

        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../pingclair-core/tests/fixtures");
        let country_db = fixtures.join("country_primary.mmdb");
        let asn_db = fixtures.join("asn_primary.mmdb");
        let ipinfo_db = fixtures.join("ipinfo_lite_primary.mmdb");
        let missing_db = fixtures.join("does_not_exist.mmdb");

        let config_with_geo = |geo: MaxmindGeolocationMatcher| -> PingclairConfig {
            let mut cfg = config_with(harmless());
            cfg.servers[0].routes[0].matcher = Some(Matcher::MaxmindGeolocation(geo));
            cfg
        };

        validate_config(&config_with_geo(MaxmindGeolocationMatcher {
            db_path: country_db.to_string_lossy().into_owned(),
            allow_countries: vec!["US".into()],
            deny_countries: Vec::new(),
            allow_asn: Vec::new(),
            deny_asn: Vec::new(),
        }))
        .expect("country DB accepts country rules");

        validate_config(&config_with_geo(MaxmindGeolocationMatcher {
            db_path: ipinfo_db.to_string_lossy().into_owned(),
            allow_countries: vec!["US".into()],
            deny_countries: Vec::new(),
            allow_asn: vec![13335],
            deny_asn: Vec::new(),
        }))
        .expect("IPinfo Lite DB accepts both country and ASN rules");

        let missing_str = missing_db.to_string_lossy().into_owned();
        let missing_err = validate_config(&config_with_geo(MaxmindGeolocationMatcher {
            db_path: missing_str.clone(),
            allow_countries: vec!["US".into()],
            deny_countries: Vec::new(),
            allow_asn: Vec::new(),
            deny_asn: Vec::new(),
        }))
        .expect_err("missing DB must fail validation")
        .to_string();
        assert!(missing_err.contains(&missing_str), "{missing_err}");

        let mismatch_err = validate_config(&config_with_geo(MaxmindGeolocationMatcher {
            db_path: country_db.to_string_lossy().into_owned(),
            allow_countries: Vec::new(),
            deny_countries: Vec::new(),
            allow_asn: Vec::new(),
            deny_asn: vec![64496],
        }))
        .expect_err("ASN rule against Country DB must fail validation")
        .to_string();
        assert!(
            mismatch_err.contains("autonomous_system_number"),
            "{mismatch_err}"
        );

        let country_on_asn_err = validate_config(&config_with_geo(MaxmindGeolocationMatcher {
            db_path: asn_db.to_string_lossy().into_owned(),
            allow_countries: Vec::new(),
            deny_countries: vec!["RU".into()],
            allow_asn: Vec::new(),
            deny_asn: Vec::new(),
        }))
        .expect_err("country rule against ASN DB must fail validation")
        .to_string();
        assert!(
            country_on_asn_err.contains("country.iso_code"),
            "{country_on_asn_err}"
        );
    }

    /// 🚫 Duplicate server check inspects every hostname in `site_names()` and
    /// canonicalizes IPv6 brackets and listeners so secondary aliases or
    /// `::1` vs `[::1]` cannot silently override another server.
    #[test]
    fn duplicate_server_check_catches_secondary_names_and_ipv6_spellings() {
        let secondary_collision: PingclairConfig = serde_json::from_value(serde_json::json!({
            "servers": [
                {
                    "name": "primary.test",
                    "names": ["primary.test", "Alias.Test."],
                    "listen": [":8080"],
                    "routes": []
                },
                {
                    "name": "alias.test",
                    "listen": ["[::]:8080"],
                    "routes": []
                }
            ]
        }))
        .unwrap();
        let error = validate_config(&secondary_collision)
            .expect_err("secondary name on equivalent listener must collide")
            .to_string();
        assert!(error.contains("alias.test"), "{error}");

        let ipv6_bind_collision: PingclairConfig = serde_json::from_value(serde_json::json!({
            "servers": [
                {
                    "name": "::1",
                    "bind": "::1",
                    "listen": [":8080"],
                    "routes": []
                },
                {
                    "name": "[::1]",
                    "bind": "[::1]",
                    "listen": ["[::1]:8080"],
                    "routes": []
                }
            ]
        }))
        .unwrap();
        let error = validate_config(&ipv6_bind_collision)
            .expect_err("::1 and [::1] on the same bound listener must collide")
            .to_string();
        assert!(error.contains("declared more than once"), "{error}");
    }

    /// 🚫 Validation runs `validate_proxy_protection_handler` inside
    /// `error_routes` and rejects injected CR/LF/NUL headers in JSON
    /// `Respond.headers`.
    #[test]
    fn error_routes_and_respond_headers_are_validated() {
        let bad_error_route: PingclairConfig = serde_json::from_value(serde_json::json!({
            "servers": [
                {
                    "name": "example.test",
                    "listen": [":8080"],
                    "routes": [],
                    "error_routes": [
                        {
                            "handlers": [
                                {
                                    "type": "reverse_proxy",
                                    "upstreams": ["127.0.0.1:9000"],
                                    "retry": {
                                        "max_attempts": 99
                                    }
                                }
                            ]
                        }
                    ]
                }
            ]
        }))
        .unwrap();
        let error = validate_config(&bad_error_route)
            .expect_err("invalid reverse_proxy inside error_routes must fail")
            .to_string();
        assert!(error.contains("max_attempts"), "{error}");

        for value in ["a\r\nInjected: yes", "a\0b"] {
            let bad_respond_header: PingclairConfig = serde_json::from_value(serde_json::json!({
                "servers": [
                    {
                        "name": "example.test",
                        "listen": [":8080"],
                        "routes": [
                            {
                                "path": "/*",
                                "handler": {
                                    "type": "respond",
                                    "status": 200,
                                    "body": "ok",
                                    "headers": {
                                        "X-Inject": value
                                    }
                                }
                            }
                        ]
                    }
                ]
            }))
            .unwrap();
            let error = validate_config(&bad_respond_header)
                .expect_err("CR/LF/NUL in Respond.headers must fail validation")
                .to_string();
            assert!(error.contains("CR, LF or NUL"), "{value:?}: {error}");
        }
    }

    /// 🚫 Security and request-only handlers placed inside `Intercept` or
    /// `handle_response` are skipped at runtime and must be rejected at
    /// validation time instead of silently doing nothing.
    #[test]
    fn intercept_rejects_handlers_skipped_in_response_context() {
        for (label, handler_json) in [
            ("jwt", serde_json::json!({ "type": "jwt" })),
            (
                "basic_auth",
                serde_json::json!({
                    "type": "basic_auth",
                    "realm": "Restricted",
                    "credentials": [
                        {
                            "username": "alice",
                            "password": "$2y$14$abcdefghijklmnopqrstuvwx01234567890123456789012345678",
                            "algorithm": "bcrypt"
                        }
                    ]
                }),
            ),
            (
                "access_control",
                serde_json::json!({
                    "type": "access_control",
                    "allowed_ips": ["127.0.0.1/32"]
                }),
            ),
            (
                "rate_limit",
                serde_json::json!({
                    "type": "rate_limit",
                    "requests": 10,
                    "window_secs": 60
                }),
            ),
            (
                "cors",
                serde_json::json!({
                    "type": "cors",
                    "allowed_origins": ["https://example.test"]
                }),
            ),
        ] {
            let config: PingclairConfig = serde_json::from_value(serde_json::json!({
                "servers": [
                    {
                        "name": "example.test",
                        "listen": [":8080"],
                        "routes": [
                            {
                                "path": "/*",
                                "handler": {
                                    "type": "intercept",
                                    "handlers": [
                                        {
                                            "handlers": [handler_json]
                                        }
                                    ]
                                }
                            }
                        ]
                    }
                ]
            }))
            .unwrap();
            let error = validate_config(&config)
                .expect_err(&format!("{label} inside Intercept must be rejected"))
                .to_string();
            assert!(error.contains("response subroute"), "{label}: {error}");
        }
    }

    /// 🔐 `validate_config` enforces `LogRotation.mode` and `dir_mode` across
    /// every logger scope so Admin JSON `/load` cannot bypass the adapter.
    #[test]
    fn validate_config_rejects_malformed_log_rotation_modes_in_every_scope() {
        let base_json = || {
            serde_json::json!({
                "servers": [
                    {
                        "name": "example.test",
                        "listen": [":8080"],
                        "routes": [
                            {
                                "path": "/*",
                                "handler": { "type": "respond", "status": 200 }
                            }
                        ]
                    }
                ]
            })
        };

        type ScopeSetter = (&'static str, fn(&mut serde_json::Value, serde_json::Value));
        let scopes: [ScopeSetter; 5] = [
            ("global `log`", |doc, rotation| {
                doc["logging"] = serde_json::json!({
                    "default": { "output": "stdout", "format": "json", "rotation": rotation }
                });
            }),
            ("log channel `audit`", |doc, rotation| {
                doc["logging"] = serde_json::json!({
                    "channels": {
                        "audit": { "output": "stderr", "format": "json", "rotation": rotation }
                    }
                });
            }),
            ("site `example.test` log", |doc, rotation| {
                doc["servers"][0]["log"] = serde_json::json!({
                    "output": "stdout",
                    "format": "json",
                    "rotation": rotation
                });
            }),
            ("site `example.test` log `errors`", |doc, rotation| {
                doc["servers"][0]["named_logs"] = serde_json::json!([
                    {
                        "name": "errors",
                        "output": "stderr",
                        "format": "json",
                        "rotation": rotation
                    }
                ]);
            }),
            ("layer4 listener #1 log", |doc, rotation| {
                doc["layer4"] = serde_json::json!([
                    {
                        "listen": ":9000",
                        "routes": [
                            { "upstream": "127.0.0.1:9001" }
                        ],
                        "log": { "output": "stdout", "format": "json", "rotation": rotation }
                    }
                ]);
            }),
        ];

        for (expected_context, apply) in &scopes {
            for bad_mode in [
                "",
                "0844",
                "+644",
                "0o0o644",
                "10000",
                "from_file",
                "inherit",
            ] {
                let mut doc = base_json();
                apply(&mut doc, serde_json::json!({ "mode": bad_mode }));
                let cfg: PingclairConfig = serde_json::from_value(doc).unwrap();
                let err = validate_config(&cfg)
                    .expect_err(&format!("{expected_context} must reject mode `{bad_mode}`"))
                    .to_string();
                assert!(
                    err.contains(expected_context) && err.contains("mode"),
                    "{expected_context} mode `{bad_mode}`: {err}"
                );
            }

            for bad_dir_mode in ["", "bogus", "0844", "+755", "0o0o755", "10000"] {
                let mut doc = base_json();
                apply(&mut doc, serde_json::json!({ "dir_mode": bad_dir_mode }));
                let cfg: PingclairConfig = serde_json::from_value(doc).unwrap();
                let err = validate_config(&cfg)
                    .expect_err(&format!(
                        "{expected_context} must reject dir_mode `{bad_dir_mode}`"
                    ))
                    .to_string();
                assert!(
                    err.contains(expected_context) && err.contains("dir_mode"),
                    "{expected_context} dir_mode `{bad_dir_mode}`: {err}"
                );
            }

            for good_dir_mode in ["0755", "0o750", "inherit", "from_file"] {
                let mut doc = base_json();
                apply(
                    &mut doc,
                    serde_json::json!({ "mode": "0640", "dir_mode": good_dir_mode }),
                );
                let cfg: PingclairConfig = serde_json::from_value(doc).unwrap();
                validate_config(&cfg).unwrap_or_else(|err| {
                    panic!("{expected_context} must accept dir_mode `{good_dir_mode}`: {err}")
                });
            }
        }
    }

    /// 🗜️ `PingclairConfig` JSON has no `encode` handler variant or directive
    /// order table: an explicit `"encode"` handler is rejected at decode time,
    /// while server-level `encodings` with nested `response_replace` stays valid
    /// because runtime execution always rewrites identity bytes before encoding.
    #[test]
    fn json_config_cannot_place_replace_before_an_encode_handler() {
        let with_encode_handler = serde_json::json!({
            "servers": [
                {
                    "name": "example.test",
                    "listen": [":8080"],
                    "routes": [
                        {
                            "path": "/*",
                            "handler": {
                                "type": "pipeline",
                                "handlers": [
                                    {
                                        "type": "response_replace",
                                        "replacements": [{ "search": "a", "replace": "b" }]
                                    },
                                    { "type": "encode" }
                                ]
                            }
                        }
                    ]
                }
            ]
        });
        let decode_err = serde_json::from_value::<PingclairConfig>(with_encode_handler)
            .expect_err("HandlerConfig must not accept an `encode` handler variant")
            .to_string();
        assert!(
            decode_err.contains("encode"),
            "unexpected decode error: {decode_err}"
        );

        let with_server_encodings = serde_json::json!({
            "servers": [
                {
                    "name": "example.test",
                    "listen": [":8080"],
                    "encodings": ["gzip"],
                    "routes": [
                        {
                            "path": "/*",
                            "handler": {
                                "type": "pipeline",
                                "handlers": [
                                    {
                                        "type": "response_replace",
                                        "replacements": [{ "search": "a", "replace": "b" }]
                                    },
                                    {
                                        "type": "response_status_replace",
                                        "search": "err",
                                        "status_code": 503
                                    },
                                    { "type": "respond", "status": 200 }
                                ]
                            }
                        }
                    ]
                }
            ]
        });
        let cfg: PingclairConfig = serde_json::from_value(with_server_encodings).unwrap();
        validate_config(&cfg).expect("server-level encodings run after replace at runtime");
    }
}
