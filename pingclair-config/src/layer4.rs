// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🛡️ Shared L4 validation; JSON, DSL, reload and admin use the same gate.

use crate::compiler::{CompileError, CompileResult};
use pingclair_core::config::{
    Layer4HealthCheck, Layer4Network, Layer4Server, Layer4UpstreamTarget,
    MAX_LAYER4_HEALTH_EXPECT_BODY_LEN, MAX_LAYER4_HEALTH_HOST_LEN, MAX_LAYER4_HEALTH_INTERVAL_MS,
    MAX_LAYER4_HEALTH_PATH_LEN, MAX_LAYER4_HEALTH_THRESHOLD, MAX_LAYER4_UPSTREAM_CONNECTIONS,
    MAX_LAYER4_UPSTREAM_WEIGHT, MIN_LAYER4_HEALTH_INTERVAL_MS, MIN_LAYER4_HEALTH_TIMEOUT_MS,
    PingclairConfig, h3_udp_addresses, normalize_domain_host, normalize_listen_addr,
    socket_addresses_overlap,
};
use std::net::{IpAddr, SocketAddr};

fn invalid(message: impl Into<String>) -> CompileError {
    CompileError::InvalidServer {
        message: message.into(),
    }
}

pub(crate) fn validate(config: &PingclairConfig) -> CompileResult<()> {
    if config.layer4.is_empty() {
        return Ok(());
    }
    validate_declarations(config)
}

fn validate_declarations(config: &PingclairConfig) -> CompileResult<()> {
    crate::layer4_dynamic::validate_pools(config)?;
    let mut http: Vec<String> = config
        .servers
        .iter()
        .flat_map(|server| {
            let mut server = server.clone();
            server.inherit_default_bind(&config.global.default_bind);
            server.apply_bind();
            server.listen_addresses(config.global.http_port, config.global.https_port)
        })
        .collect();
    if let Some(admin) = &config.admin
        && admin.enabled
        && let Some(address) = pingclair_core::config::parse_listen_addr(&admin.listen)
    {
        http.push(address.to_string());
    }
    // 🚀 QUIC sockets HTTP/3 binds on UDP; a `udp/` listener may not take the same address.
    let h3 = h3_udp_addresses(config);
    let mut listeners = Vec::new();
    let mut udp_listeners: Vec<String> = Vec::new();
    for server in &config.layer4 {
        let udp = server.network == Layer4Network::Udp;
        if udp {
            validate_udp_options(server)?;
        }
        if server.max_connections == 0 || server.max_connections > 4096 {
            return Err(invalid("layer4 max_connections must be between 1 and 4096"));
        }
        if let Some(per_ip) = server.max_connections_per_ip {
            if per_ip == 0 || per_ip > 4096 {
                return Err(invalid(
                    "layer4 max_connections_per_ip must be between 1 and 4096",
                ));
            }
            if per_ip > server.max_connections {
                return Err(invalid(
                    "layer4 max_connections_per_ip cannot exceed max_connections",
                ));
            }
        }
        if server.proxy_upload_rate == Some(0) {
            return Err(invalid("layer4 proxy_upload_rate must be positive"));
        }
        if server.proxy_download_rate == Some(0) {
            return Err(invalid("layer4 proxy_download_rate must be positive"));
        }
        // 🛡️ Layer 4 never inherits HTTP `global.trusted_proxies` so edge CDN
        // trust cannot silently authorize raw TCP PROXY header spoofing.
        if let Some(pp) = &server.proxy_protocol {
            if pp.trusted_proxies.is_empty() && pp.trusted_proxy_sources.is_empty() {
                return Err(invalid(
                    "layer4 proxy_protocol requires at least one trusted_proxies IP, CIDR or dynamic source",
                ));
            }
            for ip in &pp.trusted_proxies {
                if ip.parse::<IpAddr>().is_err() && ip.parse::<ipnet::IpNet>().is_err() {
                    return Err(invalid(format!(
                        "layer4 proxy_protocol trusted_proxies contains invalid IP or CIDR {ip}"
                    )));
                }
            }
            for source in &pp.trusted_proxy_sources {
                crate::compiler::validate_trusted_proxy_source(source)?;
            }
            if pp.timeout_ms == 0 || pp.timeout_ms > i64::MAX as u64 {
                return Err(invalid(
                    "layer4 proxy_protocol timeout must be positive and within the supported timer range",
                ));
            }
        }
        if let Some(log) = &server.log {
            if !log.request_headers.is_empty()
                || !log.response_headers.is_empty()
                || log.include_tls
                || !log.hostnames.is_empty()
            {
                return Err(invalid(
                    "layer4 log cannot record HTTP headers, negotiated TLS, or select hostnames",
                ));
            }
            for field in &log.exclude_fields {
                if let Ok(target) = pingclair_core::config::parse_log_filter_field(field) {
                    match target {
                        pingclair_core::config::LogFilterTarget::RequestHeader(_)
                        | pingclair_core::config::LogFilterTarget::ResponseHeader(_)
                        | pingclair_core::config::LogFilterTarget::Extra(_)
                        | pingclair_core::config::LogFilterTarget::Field(
                            "tls_version" | "tls_cipher" | "request_headers" | "response_headers",
                        ) => {
                            return Err(invalid(format!(
                                "layer4 log cannot exclude HTTP or TLS field `{field}`"
                            )));
                        }
                        pingclair_core::config::LogFilterTarget::Field(_) => {}
                    }
                }
            }
            if log
                .level
                .as_deref()
                .is_some_and(|level| !level.eq_ignore_ascii_case("info"))
            {
                return Err(invalid("layer4 access records use level info"));
            }
            if log
                .sampling
                .is_some_and(|sampling| sampling.interval_secs == 0 || sampling.thereafter == 0)
            {
                return Err(invalid(
                    "layer4 log sampling requires a positive interval and thereafter",
                ));
            }
        }
        let address = normalize_listen_addr(&server.listen)
            .parse::<SocketAddr>()
            .map_err(|_| {
                invalid(format!(
                    "layer4 listener {} requires an IP address and port",
                    server.listen
                ))
            })?;
        if address.port() == 0 {
            return Err(invalid("layer4 listener port must be nonzero"));
        }
        // 📡 UDP and TCP sockets do not conflict; UDP only collides with UDP.
        let (peers, kind): (Vec<&String>, &str) = if udp {
            (
                udp_listeners.iter().chain(h3.iter()).collect(),
                "UDP or HTTP/3",
            )
        } else {
            (listeners.iter().chain(http.iter()).collect(), "TCP")
        };
        for other in peers {
            if let Ok(other_addr) = other.parse::<SocketAddr>()
                && socket_addresses_overlap(address, other_addr)
            {
                return Err(invalid(format!(
                    "layer4 listener {address} overlaps {kind} listener {other}"
                )));
            }
        }
        if udp {
            udp_listeners.push(address.to_string());
        } else {
            listeners.push(address.to_string());
        }
        if server.preread_buffer_size == 0 || server.proxy_buffer_size == 0 {
            return Err(invalid("layer4 buffer sizes must be nonzero"));
        }
        if [
            server.preread_timeout_ms,
            server.proxy_connect_timeout_ms,
            server.proxy_timeout_ms,
        ]
        .into_iter()
        .any(|n| n > i64::MAX as u64)
        {
            return Err(invalid("layer4 timeout exceeds the supported timer range"));
        }
        if server.routes.is_empty() {
            return Err(invalid("layer4 listener requires a route"));
        }
        for (index, route) in server.routes.iter().enumerate() {
            if route.matches.is_empty() && index + 1 != server.routes.len() {
                return Err(invalid("layer4 unconditional route must be last"));
            }
            crate::layer4_dynamic::validate_source(route)?;
            if udp
                && let Some((what, verb)) = udp_tcp_only_phrase(
                    route.dynamic.is_some(),
                    &route.upstreams,
                    route.lb_policy.is_default(),
                    route.health_check.is_some(),
                    route.proxy_protocol.is_some(),
                )
            {
                return Err(invalid(format!(
                    "layer4 {what} {verb} TCP-only and {verb} refused on UDP listeners"
                )));
            }
            if udp && route.transparent {
                return Err(invalid(
                    "layer4 transparent source binding is TCP-only and is refused on UDP listeners",
                ));
            }
            // 🛡️ Fail closed outside Linux so JSON/Admin API loads cannot accept
            // a source-IP preservation guarantee this platform cannot honor.
            #[cfg(not(target_os = "linux"))]
            if route.transparent {
                return Err(invalid(
                    "layer4 transparent source binding (IP_TRANSPARENT / IPV6_TRANSPARENT) requires Linux with CAP_NET_ADMIN / CAP_NET_RAW and policy routing",
                ));
            }
            if !route.lb_policy.is_default() && route.upstreams.is_empty() {
                return Err(invalid("layer4 lb_policy requires an upstream pool"));
            }
            if let Some(health_check) = &route.health_check {
                if route.dynamic.is_some() || route.upstreams.is_empty() {
                    return Err(invalid(
                        "layer4 health_check requires a static TCP upstream pool (upstreams)",
                    ));
                }
                validate_health_check(health_check)?;
            }
            if !route.upstreams.is_empty() {
                for target in &route.upstreams {
                    if !is_valid_static_upstream(&target.address) {
                        return Err(invalid(format!(
                            "layer4 proxy requires static host:port upstreams, got {}",
                            target.address
                        )));
                    }
                    if target.weight == 0 || target.weight > MAX_LAYER4_UPSTREAM_WEIGHT {
                        return Err(invalid(format!(
                            "layer4 upstream weight must be between 1 and {MAX_LAYER4_UPSTREAM_WEIGHT}"
                        )));
                    }
                    if target
                        .max_connections
                        .is_some_and(|cap| cap == 0 || cap > MAX_LAYER4_UPSTREAM_CONNECTIONS)
                    {
                        return Err(invalid(format!(
                            "layer4 upstream max_connections must be between 1 and {MAX_LAYER4_UPSTREAM_CONNECTIONS}"
                        )));
                    }
                }
            } else if route.dynamic.is_none() && !is_valid_static_upstream(&route.upstream) {
                return Err(invalid(format!(
                    "layer4 proxy requires one static host:port, got {}",
                    route.upstream
                )));
            }
            for matcher in &route.matches {
                if udp && matcher.tls.is_some() {
                    return Err(invalid(
                        "layer4 tls matchers are TCP-only and are refused on UDP listeners",
                    ));
                }
                if matcher.tls.is_none() && matcher.remote_ip.is_empty() {
                    return Err(invalid("layer4 matcher set must not be empty"));
                }
                for ip in &matcher.remote_ip {
                    if ip.parse::<IpAddr>().is_err() && ip.parse::<ipnet::IpNet>().is_err() {
                        return Err(invalid(format!(
                            "layer4 remote_ip contains invalid IP or CIDR {ip}"
                        )));
                    }
                }
                if let Some(tls) = &matcher.tls {
                    if tls.sni.iter().any(|s| normalize_domain_host(s).is_err()) {
                        return Err(invalid(
                            "layer4 sni requires exact ASCII or valid IDN DNS names; wildcards and regex are unsupported",
                        ));
                    }
                    if tls.alpn.iter().any(|s| s.is_empty() || s.len() > 255) {
                        return Err(invalid(
                            "layer4 alpn requires identifiers of 1 to 255 bytes",
                        ));
                    }
                }
            }
        }
    }
    validate_udp_loops(config)?;
    Ok(())
}

/// 🔁 Refuses literal upstreams that route one UDP listener into another in a cycle.
fn validate_udp_loops(config: &PingclairConfig) -> CompileResult<()> {
    let listeners: Vec<(SocketAddr, Vec<SocketAddr>)> = config
        .layer4
        .iter()
        .filter(|server| server.network == Layer4Network::Udp)
        .filter_map(|server| {
            let listen = normalize_listen_addr(&server.listen).parse().ok()?;
            let targets = server
                .routes
                .iter()
                .filter_map(|route| route.upstream.parse().ok())
                .collect();
            Some((listen, targets))
        })
        .collect();
    match pingclair_core::config::udp_relay_cycle(&listeners) {
        Some(address) => Err(invalid(format!(
            "layer4 UDP listener {address} is part of a relay loop between UDP listeners"
        ))),
        None => Ok(()),
    }
}

/// 🚫 Refuses every TCP-only option on a UDP listener by name (#417).
///
/// JSON has no notion of "explicitly set", so an option is refused when it
/// differs from the declaration default, which is the only way it can matter.
fn validate_udp_options(server: &Layer4Server) -> CompileResult<()> {
    let defaults = Layer4Server::new(String::new());
    let refused = [
        ("proxy_protocol", server.proxy_protocol.is_some()),
        (
            "preread_timeout",
            server.preread_timeout_ms != defaults.preread_timeout_ms,
        ),
        (
            "preread_buffer_size",
            server.preread_buffer_size != defaults.preread_buffer_size,
        ),
        (
            "proxy_connect_timeout",
            server.proxy_connect_timeout_ms != defaults.proxy_connect_timeout_ms,
        ),
        ("proxy_half_close", server.proxy_half_close),
        ("proxy_upload_rate", server.proxy_upload_rate.is_some()),
        ("proxy_download_rate", server.proxy_download_rate.is_some()),
        (
            "max_connections_per_ip",
            server.max_connections_per_ip.is_some(),
        ),
    ];
    if let Some((name, _)) = refused.iter().find(|(_, set)| *set) {
        return Err(invalid(format!(
            "layer4 {name} is TCP-only and is refused on UDP listeners"
        )));
    }
    if server.proxy_timeout_ms == 0 {
        return Err(invalid(
            "layer4 proxy_timeout on a UDP listener is the session idle timeout and must be positive",
        ));
    }
    if server.proxy_buffer_size > MAX_UDP_DATAGRAM {
        return Err(invalid(format!(
            "layer4 proxy_buffer_size on a UDP listener is the datagram size limit and cannot exceed {MAX_UDP_DATAGRAM} bytes"
        )));
    }
    Ok(())
}

/// 🚫 Formats only the TCP-only Layer 4 `proxy` options present on a UDP route,
/// pairing the phrase with the matching singular or plural verb.
pub(crate) fn udp_tcp_only_phrase(
    has_dynamic: bool,
    upstreams: &[Layer4UpstreamTarget],
    lb_policy_is_default: bool,
    has_health_check: bool,
    has_proxy_protocol: bool,
) -> Option<(String, &'static str)> {
    let mut items = Vec::new();
    if has_dynamic {
        items.push("`dynamic`");
    }
    let tuned_pool = upstreams.len() > 1
        || upstreams
            .iter()
            .any(|target| target.weight != 1 || target.max_connections.is_some());
    if tuned_pool {
        items.push("upstream pool");
    }
    if !lb_policy_is_default {
        items.push("`lb_policy`");
    }
    if has_health_check {
        items.push("`health_check`");
    }
    if has_proxy_protocol {
        items.push("outbound `proxy_protocol`");
    }
    // 🧭 A single bare `upstream` entry can appear in JSON without pool knobs.
    if items.is_empty() && !upstreams.is_empty() {
        items.push("upstream pool");
    }
    match items.as_slice() {
        [] => None,
        [only] => Some(((*only).to_string(), "is")),
        [first, second] => Some((format!("{first} and {second}"), "are")),
        [head @ .., last] => Some((format!("{}, and {last}", head.join(", ")), "are")),
    }
}

/// 🩺 Validates active background health-check settings across DSL, JSON, reload, and Admin API.
fn validate_health_check(hc: &Layer4HealthCheck) -> CompileResult<()> {
    if !(MIN_LAYER4_HEALTH_INTERVAL_MS..=MAX_LAYER4_HEALTH_INTERVAL_MS).contains(&hc.interval_ms) {
        return Err(invalid(format!(
            "layer4 health_check interval (interval_ms) must be between 500ms and 1h ({MIN_LAYER4_HEALTH_INTERVAL_MS}..={MAX_LAYER4_HEALTH_INTERVAL_MS} ms)"
        )));
    }
    if hc.timeout_ms < MIN_LAYER4_HEALTH_TIMEOUT_MS || hc.timeout_ms > hc.interval_ms {
        return Err(invalid(format!(
            "layer4 health_check timeout (timeout_ms) must be between 100ms and interval ({MIN_LAYER4_HEALTH_TIMEOUT_MS}..={} ms)",
            hc.interval_ms
        )));
    }
    if hc.rise == 0 || hc.rise > MAX_LAYER4_HEALTH_THRESHOLD {
        return Err(invalid(format!(
            "layer4 health_check rise must be between 1 and {MAX_LAYER4_HEALTH_THRESHOLD}"
        )));
    }
    if hc.fall == 0 || hc.fall > MAX_LAYER4_HEALTH_THRESHOLD {
        return Err(invalid(format!(
            "layer4 health_check fall must be between 1 and {MAX_LAYER4_HEALTH_THRESHOLD}"
        )));
    }
    if let Some(http) = &hc.http {
        if http.path.is_empty() || !http.path.starts_with('/') {
            return Err(invalid("layer4 health_check http path must start with '/'"));
        }
        if http.path.len() > MAX_LAYER4_HEALTH_PATH_LEN {
            return Err(invalid(format!(
                "layer4 health_check http path must not exceed {MAX_LAYER4_HEALTH_PATH_LEN} bytes"
            )));
        }
        if http
            .path
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(invalid(
                "layer4 health_check http path must not contain control characters or whitespace",
            ));
        }
        if let Some(host) = &http.host {
            if host.is_empty() || host.len() > MAX_LAYER4_HEALTH_HOST_LEN {
                return Err(invalid(format!(
                    "layer4 health_check http host must be between 1 and {MAX_LAYER4_HEALTH_HOST_LEN} bytes"
                )));
            }
            if host.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(invalid(
                    "layer4 health_check http host must not contain control characters or whitespace",
                ));
            }
        }
        if http
            .expected_status
            .is_some_and(|code| !(100..=599).contains(&code))
        {
            return Err(invalid(
                "layer4 health_check http expected_status must be between 100 and 599",
            ));
        }
        if let Some(body) = &http.expect_body
            && (body.is_empty() || body.len() > MAX_LAYER4_HEALTH_EXPECT_BODY_LEN)
        {
            return Err(invalid(format!(
                "layer4 health_check http expect_body must be between 1 and {MAX_LAYER4_HEALTH_EXPECT_BODY_LEN} bytes"
            )));
        }
    }
    Ok(())
}

/// 📍 Checks that a static Layer 4 upstream is a valid `ip:port` or `domain:port` with nonzero port.
fn is_valid_static_upstream(upstream: &str) -> bool {
    upstream
        .parse::<SocketAddr>()
        .map(|a| a.port() != 0)
        .unwrap_or_else(|_| {
            upstream.rsplit_once(':').is_some_and(|(host, port)| {
                normalize_domain_host(host).is_ok() && port.parse::<u16>().is_ok_and(|p| p != 0)
            })
        })
}

/// 📨 Largest UDP payload over IPv4 (65535 - 8 UDP - 20 IP headers).
const MAX_UDP_DATAGRAM: usize = 65_507;

#[cfg(test)]
#[path = "layer4_tests.rs"]
mod tests;
