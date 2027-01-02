// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔌 Caddy-style blocks with nginx stream option names and numeric units.

use super::{AdapterError, args::expect_one_argument};
use crate::caddyfile::parser::caddy_ast::Directive;
use pingclair_core::config::{
    Layer4Matcher, Layer4Network, Layer4ProxyProtocol, Layer4Route, Layer4Server, Layer4TlsMatcher,
};
use std::collections::{HashMap, HashSet};

mod dynamic;

type Result<T> = std::result::Result<T, AdapterError>;

fn invalid(d: &Directive, reason: &str) -> AdapterError {
    AdapterError::InvalidArgument(d.name.clone(), reason.into())
}

fn children(d: &Directive) -> Result<&[Directive]> {
    d.block
        .as_ref()
        .map(|b| b.directives.as_slice())
        .ok_or_else(|| invalid(d, "expected a block"))
}

fn unsupported(d: &Directive) -> AdapterError {
    let reason = match d.name.as_str() {
        "matching_timeout" => "use nginx preread_timeout; matching_timeout has different semantics",
        "idle_timeout" => "use nginx proxy_timeout; idle_timeout has different semantics",
        _ => "outside the supported Layer 4 configuration subset",
    };
    AdapterError::UnsupportedFeature(d.name.clone(), reason.into())
}

pub(super) fn adapt(d: &Directive) -> Result<Vec<Layer4Server>> {
    if !d.args.is_empty() {
        return Err(invalid(d, "expected no arguments"));
    }
    let mut servers = Vec::new();
    for listener in children(d)? {
        let mut has_proxy_protocol = false;
        let mut pp_timeout_ms = Layer4ProxyProtocol::DEFAULT_TIMEOUT_MS;
        let mut allow_ranges: Option<Vec<String>> = None;
        let mut listener_trusted_proxies: Option<Vec<String>> = None;
        let mut listener_trusted_proxy_sources: Vec<pingclair_core::config::TrustedProxySource> =
            Vec::new();
        let mut options: HashSet<&str> = HashSet::new();
        match listener.args.as_slice() {
            [] => {}
            [modifier] if modifier == "proxy_protocol" => {
                has_proxy_protocol = true;
                options.insert("proxy_protocol");
            }
            _ => {
                return Err(invalid(
                    listener,
                    "use one listener address per block, optionally followed by proxy_protocol",
                ));
            }
        }
        // 📡 caddy-l4 spells the transport as an address prefix: `udp/:5353`, `tcp/:9443`.
        let (network, listen) = split_network(&listener.name);
        let udp = network == Layer4Network::Udp;
        let mut server = Layer4Server::new(listen.to_string());
        server.network = network;
        if udp {
            // ⏱️ Datagram sources are unauthenticated; 600s of TCP idle time would let spoofed
            // sources hold session slots for ten minutes.
            server.proxy_timeout_ms = pingclair_core::config::UDP_DEFAULT_PROXY_TIMEOUT_MS;
        }
        if udp && has_proxy_protocol {
            return Err(tcp_only(listener, "proxy_protocol"));
        }
        let mut matchers = HashMap::new();
        // 🔎 Resolve definitions first so routes may reference a later matcher.
        for item in children(listener)? {
            if item.name.starts_with('@') {
                if item.name.len() == 1 || matchers.contains_key(&item.name) {
                    return Err(invalid(item, "empty or duplicate matcher name"));
                }
                let mut set = Layer4Matcher::default();
                if item.args.is_empty() {
                    for condition in children(item)? {
                        condition_into(condition, &mut set)?;
                    }
                } else {
                    let mut condition = item.clone();
                    condition.name = condition.args.remove(0);
                    condition_into(&condition, &mut set)?;
                }
                if set == Layer4Matcher::default() {
                    return Err(invalid(item, "empty matcher set"));
                }
                if udp && set.tls.is_some() {
                    return Err(tcp_only(item, "tls matcher"));
                }
                matchers.insert(item.name.clone(), set);
            }
        }
        for item in children(listener)? {
            if item.name.starts_with('@') {
                continue;
            }
            if item.name == "route" {
                let mut sets = Vec::new();
                for name in &item.args {
                    sets.push(
                        matchers
                            .get(name)
                            .cloned()
                            .ok_or_else(|| invalid(item, &format!("undefined matcher {name}")))?,
                    );
                }
                if udp && sets.iter().any(|set| set.tls.is_some()) {
                    return Err(tcp_only(item, "tls matcher"));
                }
                let handlers = children(item)?;
                if handlers
                    .iter()
                    .any(|handler| handler.name == "proxy_protocol")
                {
                    return Err(invalid(
                        item,
                        "inbound proxy_protocol belongs on the layer4 listener (before preread and route matching), not inside route; for outbound headers use route { proxy { proxy_protocol v1|v2 ... } }",
                    ));
                }
                if handlers.len() != 1 {
                    return Err(invalid(item, "expected exactly one proxy handler"));
                }
                let proxy = &handlers[0];
                if proxy.name != "proxy" {
                    return Err(unsupported(proxy));
                }
                let mut source = dynamic::source(proxy)?;
                if udp
                    && let Some((what, verb)) = crate::layer4::udp_tcp_only_phrase(
                        source.dynamic.is_some(),
                        &source.upstreams,
                        source.lb_policy.is_default(),
                        source.health_check.is_some(),
                        source.proxy_protocol.is_some(),
                    )
                {
                    return Err(invalid(
                        proxy,
                        &format!("{what} {verb} TCP-only and {verb} refused on a `udp/` listener"),
                    ));
                }
                if udp && source.transparent {
                    return Err(tcp_only(proxy, "proxy_bind transparent"));
                }
                if source.upstreams.is_empty() {
                    source.upstream =
                        route_upstream(proxy, network, source.upstream, source.dynamic.is_some())?;
                } else {
                    for target in &mut source.upstreams {
                        target.address = route_upstream(
                            proxy,
                            network,
                            std::mem::take(&mut target.address),
                            false,
                        )?;
                    }
                }
                server.routes.push(Layer4Route {
                    dynamic: source.dynamic,
                    matches: sets,
                    upstream: source.upstream,
                    upstreams: source.upstreams,
                    lb_policy: source.lb_policy,
                    health_check: source.health_check,
                    proxy_protocol: source.proxy_protocol,
                    transparent: source.transparent,
                });
                continue;
            }
            if !options.insert(item.name.as_str()) {
                return Err(invalid(item, "duplicate option"));
            }
            if udp
                && matches!(
                    item.name.as_str(),
                    "proxy_protocol"
                        | "trusted_proxies"
                        | "preread_timeout"
                        | "preread_buffer_size"
                        | "proxy_connect_timeout"
                        | "proxy_half_close"
                        | "proxy_upload_rate"
                        | "proxy_download_rate"
                        | "max_connections_per_ip"
                )
            {
                return Err(tcp_only(item, &item.name));
            }
            if item.name == "proxy_protocol" {
                if !item.args.is_empty() {
                    return Err(invalid(
                        item,
                        "listener proxy_protocol accepts v1 and v2 automatically; unexpected argument",
                    ));
                }
                has_proxy_protocol = true;
                if let Some(block) = &item.block {
                    let (allow, timeout) = parse_inbound_proxy_protocol_block(block)?;
                    allow_ranges = allow;
                    if let Some(timeout) = timeout {
                        pp_timeout_ms = timeout;
                    }
                }
                continue;
            }
            if item.name == "log" {
                if !item.args.is_empty() {
                    return Err(invalid(
                        item,
                        "L4 supports one unnamed log block per listener",
                    ));
                }
                let block =
                    item.block
                        .clone()
                        .unwrap_or(crate::caddyfile::parser::caddy_ast::Block {
                            directives: Vec::new(),
                        });
                let log = super::logs::adapt_log_block(block)?;
                server.log = Some(
                    crate::compiler::compile_log(&log)
                        .map_err(|e| invalid(item, &e.to_string()))?,
                );
                continue;
            }
            if item.name == "trusted_proxies" {
                if item.args.is_empty() {
                    return Err(invalid(
                        item,
                        "expected at least one IP, CIDR, private_ranges or cloudflare",
                    ));
                }
                if item.args[0] == "cloudflare" {
                    if item.args.len() > 1 {
                        return Err(invalid(
                            item,
                            &format!("unexpected argument `{}`", item.args[1]),
                        ));
                    }
                    listener_trusted_proxy_sources.push(
                        super::options::parse_cloudflare_trusted_proxies(item.block.as_ref())?,
                    );
                    continue;
                }
                if item.block.is_some() {
                    return Err(invalid(
                        item,
                        "only `trusted_proxies cloudflare` accepts a configuration block",
                    ));
                }
                let rules = if item.args[0] == "static" {
                    if item.args.len() == 1 {
                        return Err(invalid(
                            item,
                            "trusted_proxies static requires at least one IP, CIDR or private_ranges",
                        ));
                    }
                    &item.args[1..]
                } else if item.args[0] != "private_ranges"
                    && !item.args[0]
                        .bytes()
                        .any(|byte| byte.is_ascii_digit() || byte == b':')
                {
                    return Err(AdapterError::UnsupportedFeature(
                        format!("layer4: trusted_proxies {}", item.args[0]),
                        "layer4 listeners support static IP/CIDR ranges, `private_ranges`, and `cloudflare` only".into(),
                    ));
                } else {
                    &item.args
                };
                listener_trusted_proxies = Some(expand_ip_arguments(item, rules)?);
                continue;
            }
            if item.block.is_some() {
                return Err(invalid(item, "option does not accept a block"));
            }
            match item.name.as_str() {
                "max_connections" => {
                    server.max_connections = expect_one_argument(item)?
                        .parse()
                        .map_err(|_| invalid(item, "expected a positive connection count"))?;
                }
                "max_connections_per_ip" => {
                    server.max_connections_per_ip = Some(positive_count(
                        item,
                        "expected a positive per-IP connection count",
                    )?);
                }
                "proxy_upload_rate" => server.proxy_upload_rate = Some(byte_rate(item)?),
                "proxy_download_rate" => server.proxy_download_rate = Some(byte_rate(item)?),
                "preread_timeout" => server.preread_timeout_ms = duration(item)?,
                "proxy_connect_timeout" => server.proxy_connect_timeout_ms = duration(item)?,
                "proxy_timeout" => server.proxy_timeout_ms = duration(item)?,
                "preread_buffer_size" => server.preread_buffer_size = size(item)?,
                "proxy_buffer_size" => server.proxy_buffer_size = size(item)?,
                "proxy_half_close" => {
                    server.proxy_half_close = match expect_one_argument(item)? {
                        "on" => true,
                        "off" => false,
                        _ => return Err(invalid(item, "expected on or off")),
                    }
                }
                _ => return Err(unsupported(item)),
            }
        }
        let has_listener_trust =
            listener_trusted_proxies.is_some() || !listener_trusted_proxy_sources.is_empty();
        if has_listener_trust && !has_proxy_protocol {
            return Err(invalid(
                listener,
                "layer4 trusted_proxies requires proxy_protocol on the listener",
            ));
        }
        if has_listener_trust && allow_ranges.is_some() {
            return Err(invalid(
                listener,
                "specify trusted peers with either listener trusted_proxies or proxy_protocol { allow ... }, not both",
            ));
        }
        if has_proxy_protocol {
            let trusted_proxies = listener_trusted_proxies
                .or(allow_ranges)
                .unwrap_or_default();
            server.proxy_protocol = Some(Layer4ProxyProtocol {
                trusted_proxies,
                trusted_proxy_sources: listener_trusted_proxy_sources,
                timeout_ms: pp_timeout_ms,
            });
        }
        servers.push(server);
    }
    if servers.is_empty() {
        return Err(invalid(d, "expected at least one listener"));
    }
    Ok(servers)
}

/// 📡 Splits a caddy-l4 network prefix (`udp/`, `tcp/`) from a listener address.
fn split_network(name: &str) -> (Layer4Network, &str) {
    if let Some(rest) = name.strip_prefix("udp/") {
        (Layer4Network::Udp, rest)
    } else if let Some(rest) = name.strip_prefix("tcp/") {
        (Layer4Network::Tcp, rest)
    } else {
        (Layer4Network::Tcp, name)
    }
}

/// 🚫 Names a TCP-only option refused on a UDP listener.
fn tcp_only(d: &Directive, what: &str) -> AdapterError {
    invalid(
        d,
        &format!("{what} is TCP-only and is refused on a udp/ listener"),
    )
}

/// 🧭 Applies the caddy-l4 upstream scheme: a UDP listener needs `udp/host:port`.
fn route_upstream(
    proxy: &Directive,
    network: Layer4Network,
    upstream: String,
    dynamic: bool,
) -> Result<String> {
    if dynamic {
        return Ok(upstream);
    }
    match (network, upstream.strip_prefix("udp/")) {
        (Layer4Network::Udp, Some(rest)) => Ok(rest.to_string()),
        (Layer4Network::Udp, None) => Err(invalid(
            proxy,
            "a udp/ listener requires a udp/host:port upstream",
        )),
        (Layer4Network::Tcp, Some(_)) => Err(invalid(
            proxy,
            "a udp/ upstream requires a udp/ listener; a TCP listener relays streams",
        )),
        (Layer4Network::Tcp, None) => Ok(upstream
            .strip_prefix("tcp/")
            .unwrap_or(&upstream)
            .to_string()),
    }
}

fn expand_ip_arguments(d: &Directive, args: &[String]) -> Result<Vec<String>> {
    if args.is_empty() {
        return Err(invalid(
            d,
            "expected at least one IP, CIDR or private_ranges",
        ));
    }
    let mut expanded = Vec::with_capacity(args.len());
    for entry in args {
        if entry == "private_ranges" {
            expanded.extend(
                pingclair_core::config::PRIVATE_RANGES
                    .iter()
                    .map(|range| (*range).to_string()),
            );
        } else {
            expanded.push(entry.clone());
        }
    }
    Ok(expanded)
}

fn parse_inbound_proxy_protocol_block(
    block: &crate::caddyfile::parser::caddy_ast::Block,
) -> Result<(Option<Vec<String>>, Option<u64>)> {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut allow = None;
    let mut timeout = None;
    for sub in &block.directives {
        if !seen.insert(sub.name.as_str()) {
            return Err(invalid(sub, "duplicate proxy_protocol option"));
        }
        if sub.block.is_some() {
            return Err(invalid(
                sub,
                "proxy_protocol option does not accept a block",
            ));
        }
        match sub.name.as_str() {
            "allow" => {
                allow = Some(expand_ip_arguments(sub, &sub.args)?);
            }
            "timeout" => {
                let ms = duration(sub)?;
                if ms == 0 {
                    return Err(invalid(sub, "proxy_protocol timeout must be positive"));
                }
                timeout = Some(ms);
            }
            "fallback_policy" => {
                let policy = expect_one_argument(sub)?;
                if !policy.eq_ignore_ascii_case("require") {
                    return Err(AdapterError::UnsupportedFeature(
                        "layer4: proxy_protocol fallback_policy".into(),
                        format!(
                            "`{policy}` is not supported; Pingclair requires a valid PROXY header from a trusted peer (`fallback_policy require`)"
                        ),
                    ));
                }
            }
            "deny" => {
                return Err(AdapterError::UnsupportedFeature(
                    "layer4: proxy_protocol deny".into(),
                    "inbound proxy_protocol trusts only explicitly allowed ranges (`allow` or `trusted_proxies`); use global `deny` to block peers".into(),
                ));
            }
            _ => {
                return Err(invalid(
                    sub,
                    "unknown proxy_protocol option; expected allow, timeout or fallback_policy",
                ));
            }
        }
    }
    Ok((allow, timeout))
}

fn condition_into(d: &Directive, set: &mut Layer4Matcher) -> Result<()> {
    match d.name.as_str() {
        "remote_ip" => {
            if !set.remote_ip.is_empty() || d.args.is_empty() || d.block.is_some() {
                return Err(invalid(d, "expected one nonempty remote_ip condition"));
            }
            set.remote_ip = expand_ip_arguments(d, &d.args)?;
        }
        "tls" => {
            if set.tls.is_some() {
                return Err(invalid(d, "duplicate TLS condition"));
            }
            let mut tls = Layer4TlsMatcher::default();
            if !d.args.is_empty() {
                if d.block.is_some() {
                    return Err(invalid(d, "use arguments or a TLS block"));
                }
                tls_values(&d.args[0], &d.args[1..], &mut tls, d)?;
            } else if let Some(block) = &d.block {
                for sub in &block.directives {
                    if sub.block.is_some() {
                        return Err(invalid(sub, "unexpected nested block"));
                    }
                    tls_values(&sub.name, &sub.args, &mut tls, sub)?;
                }
            }
            set.tls = Some(tls);
        }
        _ => return Err(unsupported(d)),
    }
    Ok(())
}

fn tls_values(
    name: &str,
    values: &[String],
    tls: &mut Layer4TlsMatcher,
    d: &Directive,
) -> Result<()> {
    let target = match name {
        "sni" => &mut tls.sni,
        "alpn" => &mut tls.alpn,
        _ => return Err(unsupported(d)),
    };
    if values.is_empty() || !target.is_empty() {
        return Err(invalid(d, "empty or duplicate TLS condition"));
    }
    target.extend_from_slice(values);
    Ok(())
}

fn positive_count(d: &Directive, message: &str) -> Result<usize> {
    let raw = expect_one_argument(d)?;
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid(d, message));
    }
    raw.parse::<usize>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| invalid(d, message))
}

fn byte_rate(d: &Directive) -> Result<u64> {
    let raw = expect_one_argument(d)?;
    let (digits, multiplier) = match raw.as_bytes().last() {
        Some(b'k' | b'K') => (&raw[..raw.len() - 1], 1024u64),
        Some(b'm' | b'M') => (&raw[..raw.len() - 1], 1024u64 * 1024),
        Some(b'g' | b'G') => (&raw[..raw.len() - 1], 1024u64 * 1024 * 1024),
        _ => (raw, 1u64),
    };
    // 📏 Match layer4's binary unit convention (k/m/g = 1024^n bytes/s); zero is refused.
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid(
            d,
            "expected a positive byte rate with optional k, m or g suffix",
        ));
    }
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(multiplier))
        .filter(|n| *n > 0)
        .ok_or_else(|| {
            invalid(
                d,
                "expected a positive byte rate with optional k, m or g suffix",
            )
        })
}

fn size(d: &Directive) -> Result<usize> {
    let raw = expect_one_argument(d)?;
    let (digits, multiplier) = match raw.as_bytes().last() {
        Some(b'k' | b'K') => (&raw[..raw.len() - 1], 1024usize),
        Some(b'm' | b'M') => (&raw[..raw.len() - 1], 1024usize * 1024),
        _ => (raw, 1),
    };
    // 📏 nginx ngx_parse_size uses binary k/m units, unlike the HTTP log parser.
    digits
        .parse::<usize>()
        .ok()
        .filter(|_| digits.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.checked_mul(multiplier))
        .filter(|n| *n > 0)
        .ok_or_else(|| {
            invalid(
                d,
                "expected a positive byte size with optional k or m suffix",
            )
        })
}

fn duration(d: &Directive) -> Result<u64> {
    let raw = expect_one_argument(d)?;
    let mut rest = raw;
    let mut total = 0u64;
    let mut previous = u64::MAX;
    // ⏱️ nginx millisecond directives interpret a bare integer as seconds.
    while !rest.is_empty() {
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        let n = rest[..end]
            .parse::<u64>()
            .map_err(|_| invalid(d, "invalid duration"))?;
        rest = &rest[end..];
        let (unit, factor) = if rest.is_empty() {
            ("", 1000)
        } else {
            [
                ("ms", 1),
                ("s", 1000),
                ("m", 60_000),
                ("h", 3_600_000),
                ("d", 86_400_000),
                ("w", 604_800_000),
            ]
            .into_iter()
            .find(|(unit, _)| rest.starts_with(unit))
            .ok_or_else(|| invalid(d, "expected integer ms, s, m, h, d or w units"))?
        };
        if factor >= previous {
            return Err(invalid(d, "duration units must decrease"));
        }
        previous = factor;
        total = n
            .checked_mul(factor)
            .and_then(|n| total.checked_add(n))
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or_else(|| invalid(d, "duration overflow"))?;
        rest = &rest[unit.len()..];
    }
    if raw.is_empty() {
        return Err(invalid(d, "empty duration"));
    }
    Ok(total)
}
