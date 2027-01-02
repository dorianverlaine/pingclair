// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌐 Layer 4 `proxy` block adapter supporting static `upstream` pools, `lb_policy`,
//! `dynamic a`, outbound `proxy_protocol` (#345), `proxy_bind transparent` (#418),
//! and weighted upstream pools (#419).

use super::{Result, children, duration, expect_one_argument, invalid};
use crate::caddyfile::parser::caddy_ast::Directive;
use pingclair_core::config::{
    Layer4Dns, Layer4Dynamic, Layer4HealthCheck, Layer4HttpHealthProbe, Layer4IpVersions,
    Layer4LbPolicy, Layer4UpstreamTarget, MAX_LAYER4_UPSTREAM_CONNECTIONS,
    MAX_LAYER4_UPSTREAM_WEIGHT, ProxyProtocolVersion,
};

/// 🧭 Normalized output of adapting one Layer 4 `proxy` directive.
pub(super) struct ProxySource {
    pub(super) upstream: String,
    pub(super) upstreams: Vec<Layer4UpstreamTarget>,
    pub(super) lb_policy: Layer4LbPolicy,
    pub(super) health_check: Option<Layer4HealthCheck>,
    pub(super) dynamic: Option<Layer4Dynamic>,
    pub(super) proxy_protocol: Option<ProxyProtocolVersion>,
    pub(super) transparent: bool,
}

pub(super) fn source(proxy: &Directive) -> Result<ProxySource> {
    if proxy.block.is_none() {
        return Ok(ProxySource {
            upstream: expect_one_argument(proxy)?.into(),
            upstreams: Vec::new(),
            lb_policy: Layer4LbPolicy::RoundRobin,
            health_check: None,
            dynamic: None,
            proxy_protocol: None,
            transparent: false,
        });
    }

    let positional_upstream = if proxy.args.is_empty() {
        None
    } else {
        Some(expect_one_argument(proxy)?.to_string())
    };
    let mut pool_targets: Vec<(Layer4UpstreamTarget, bool)> = Vec::new();
    let mut lb_policy: Option<Layer4LbPolicy> = None;
    let mut health_check: Option<Layer4HealthCheck> = None;
    let mut dynamic = None;
    let mut proxy_protocol = None;
    let mut transparent = false;

    for option in children(proxy)? {
        match option.name.as_str() {
            "upstream" => {
                if positional_upstream.is_some() || dynamic.is_some() {
                    return Err(invalid(
                        option,
                        "proxy requires static upstream entries or one dynamic source, not both",
                    ));
                }
                pool_targets.push(parse_upstream_target(option)?);
            }
            "lb_policy" => {
                if option.block.is_some() {
                    return Err(invalid(option, "lb_policy does not accept a block"));
                }
                if lb_policy.is_some() {
                    return Err(invalid(option, "duplicate lb_policy setting"));
                }
                if positional_upstream.is_some() || dynamic.is_some() {
                    return Err(invalid(
                        option,
                        "lb_policy is supported only with upstream pool entries",
                    ));
                }
                lb_policy = Some(match expect_one_argument(option)? {
                    "round_robin" => Layer4LbPolicy::RoundRobin,
                    "least_conn" => Layer4LbPolicy::LeastConn,
                    "ip_hash" => Layer4LbPolicy::IpHash,
                    "random" => Layer4LbPolicy::Random,
                    _ => {
                        return Err(invalid(
                            option,
                            "lb_policy requires round_robin, least_conn, ip_hash or random",
                        ));
                    }
                });
            }
            "health_check" => {
                if health_check.is_some() {
                    return Err(invalid(option, "duplicate health_check block"));
                }
                if positional_upstream.is_some() || dynamic.is_some() {
                    return Err(invalid(
                        option,
                        "health_check is supported only with upstream pool entries",
                    ));
                }
                health_check = Some(parse_health_check(option)?);
            }
            "dynamic" => {
                if option.args.as_slice() != ["a"] {
                    return Err(invalid(option, "TCP proxy supports dynamic a only"));
                }
                if positional_upstream.is_some()
                    || !pool_targets.is_empty()
                    || dynamic.is_some()
                    || lb_policy.is_some()
                    || health_check.is_some()
                {
                    return Err(invalid(
                        option,
                        "proxy requires exactly one static upstream, upstream pool, or dynamic source",
                    ));
                }
                dynamic = Some(parse_dynamic_a(option)?);
            }
            "proxy_protocol" => {
                if option.block.is_some() {
                    return Err(invalid(option, "proxy_protocol does not accept a block"));
                }
                if proxy_protocol.is_some() {
                    return Err(invalid(option, "duplicate proxy_protocol setting"));
                }
                proxy_protocol = Some(match expect_one_argument(option)? {
                    "v1" => ProxyProtocolVersion::V1,
                    "v2" => ProxyProtocolVersion::V2,
                    _ => return Err(invalid(option, "proxy_protocol requires v1 or v2")),
                });
            }
            "proxy_bind" => {
                if option.block.is_some() {
                    return Err(invalid(option, "proxy_bind does not accept a block"));
                }
                if transparent {
                    return Err(invalid(option, "duplicate proxy_bind setting"));
                }
                match expect_one_argument(option)? {
                    "transparent" => transparent = true,
                    _ => {
                        return Err(invalid(option, "proxy_bind supports only `transparent`"));
                    }
                }
            }
            _ => {
                return Err(invalid(option, "unsupported L4 proxy option"));
            }
        }
    }

    if let Some(upstream) = positional_upstream {
        return Ok(ProxySource {
            upstream,
            upstreams: Vec::new(),
            lb_policy: Layer4LbPolicy::RoundRobin,
            health_check: None,
            dynamic: None,
            proxy_protocol,
            transparent,
        });
    }
    if let Some(dyn_src) = dynamic {
        return Ok(ProxySource {
            upstream: String::new(),
            upstreams: Vec::new(),
            lb_policy: Layer4LbPolicy::RoundRobin,
            health_check: None,
            dynamic: Some(dyn_src),
            proxy_protocol,
            transparent,
        });
    }
    if pool_targets.is_empty() {
        return Err(invalid(
            proxy,
            "proxy requires an upstream or dynamic a source",
        ));
    }
    // 🔁 Keep single bare `upstream <addr>` in the legacy scalar field so existing
    // configs and serialized JSON remain unchanged when no pool knobs are used.
    if pool_targets.len() == 1
        && !pool_targets[0].1
        && lb_policy.is_none()
        && health_check.is_none()
    {
        let (target, _) = pool_targets.pop().expect("len checked above");
        return Ok(ProxySource {
            upstream: target.address,
            upstreams: Vec::new(),
            lb_policy: Layer4LbPolicy::RoundRobin,
            health_check: None,
            dynamic: None,
            proxy_protocol,
            transparent,
        });
    }
    Ok(ProxySource {
        upstream: String::new(),
        upstreams: pool_targets.into_iter().map(|(target, _)| target).collect(),
        lb_policy: lb_policy.unwrap_or_default(),
        health_check,
        dynamic: None,
        proxy_protocol,
        transparent,
    })
}

/// 🩺 Parses `health_check { interval; timeout; rise; fall; http_*; terminate_on_unhealthy }`.
fn parse_health_check(option: &Directive) -> Result<Layer4HealthCheck> {
    if !option.args.is_empty() {
        return Err(invalid(option, "health_check does not accept arguments"));
    }
    let mut seen = std::collections::HashSet::new();
    let mut config = Layer4HealthCheck::default();
    let mut http_path: Option<String> = None;
    let mut http_host: Option<String> = None;
    let mut http_status: Option<u16> = None;
    let mut http_body: Option<String> = None;

    for sub in children(option)? {
        if !seen.insert(sub.name.as_str()) {
            return Err(invalid(sub, "duplicate health_check option"));
        }
        if sub.block.is_some() {
            return Err(invalid(sub, "health_check option does not accept a block"));
        }
        match sub.name.as_str() {
            "interval" => config.interval_ms = duration(sub)?,
            "timeout" => config.timeout_ms = duration(sub)?,
            "rise" => {
                config.rise = expect_one_argument(sub)?
                    .parse()
                    .map_err(|_| invalid(sub, "health_check rise must be a positive integer"))?;
            }
            "fall" => {
                config.fall = expect_one_argument(sub)?
                    .parse()
                    .map_err(|_| invalid(sub, "health_check fall must be a positive integer"))?;
            }
            "http_path" => http_path = Some(expect_one_argument(sub)?.into()),
            "http_host" => http_host = Some(expect_one_argument(sub)?.into()),
            "http_status" => {
                http_status = Some(
                    expect_one_argument(sub)?
                        .parse()
                        .map_err(|_| invalid(sub, "health_check http_status must be 100..=599"))?,
                );
            }
            "http_body" => http_body = Some(expect_one_argument(sub)?.into()),
            "terminate_on_unhealthy" => {
                if !sub.args.is_empty() {
                    return Err(invalid(
                        sub,
                        "terminate_on_unhealthy does not accept arguments",
                    ));
                }
                config.terminate_on_unhealthy = true;
            }
            _ => {
                return Err(invalid(
                    sub,
                    "unknown health_check option; expected interval, timeout, rise, fall, http_path, http_host, http_status, http_body or terminate_on_unhealthy",
                ));
            }
        }
    }

    if !seen.contains("timeout") {
        config.timeout_ms = config.timeout_ms.min(config.interval_ms);
    }

    if let Some(path) = http_path {
        config.http = Some(Layer4HttpHealthProbe {
            path,
            host: http_host,
            expected_status: http_status,
            expect_body: http_body,
        });
    } else if http_host.is_some() || http_status.is_some() || http_body.is_some() {
        return Err(invalid(
            option,
            "health_check http_host, http_status, and http_body require http_path",
        ));
    }

    Ok(config)
}

/// 🎯 Parses `upstream <addr> [weight <n>] [max_connections <n>]` or its block form.
fn parse_upstream_target(option: &Directive) -> Result<(Layer4UpstreamTarget, bool)> {
    let Some((address, inline)) = option.args.split_first() else {
        return Err(invalid(option, "upstream requires an address"));
    };
    if option.block.is_some() && !inline.is_empty() {
        return Err(invalid(
            option,
            "use either inline upstream options or a block, not both",
        ));
    }
    let mut target = Layer4UpstreamTarget {
        address: address.clone(),
        weight: 1,
        max_connections: None,
    };
    let mut seen_weight = false;
    let mut seen_max_connections = false;
    let mut apply_option = |d: &Directive, name: &str, value: &str| -> Result<()> {
        match name {
            "weight" => {
                if seen_weight {
                    return Err(invalid(d, "duplicate upstream weight"));
                }
                seen_weight = true;
                let weight: u32 = value
                    .parse()
                    .ok()
                    .filter(|w| (1..=MAX_LAYER4_UPSTREAM_WEIGHT).contains(w))
                    .ok_or_else(|| {
                        invalid(
                            d,
                            &format!(
                                "upstream weight must be between 1 and {MAX_LAYER4_UPSTREAM_WEIGHT}"
                            ),
                        )
                    })?;
                target.weight = weight;
                Ok(())
            }
            "max_connections" => {
                if seen_max_connections {
                    return Err(invalid(d, "duplicate upstream max_connections"));
                }
                seen_max_connections = true;
                let cap: usize = value
                    .parse()
                    .ok()
                    .filter(|c| (1..=MAX_LAYER4_UPSTREAM_CONNECTIONS).contains(c))
                    .ok_or_else(|| {
                        invalid(
                            d,
                            &format!(
                                "upstream max_connections must be between 1 and {MAX_LAYER4_UPSTREAM_CONNECTIONS}"
                            ),
                        )
                    })?;
                target.max_connections = Some(cap);
                Ok(())
            }
            _ => Err(invalid(
                d,
                "unknown upstream option; expected weight or max_connections",
            )),
        }
    };

    if let Some(block) = &option.block {
        for sub in &block.directives {
            if sub.block.is_some() {
                return Err(invalid(sub, "upstream option does not accept a block"));
            }
            let value = expect_one_argument(sub)?;
            apply_option(sub, &sub.name, value)?;
        }
    } else {
        let mut iter = inline.iter();
        while let Some(name) = iter.next() {
            let value = iter.next().ok_or_else(|| {
                invalid(option, &format!("upstream option `{name}` expects a value"))
            })?;
            apply_option(option, name, value)?;
        }
    }

    Ok((target, seen_weight || seen_max_connections))
}

fn parse_dynamic_a(source: &Directive) -> Result<Layer4Dynamic> {
    let mut seen = std::collections::HashSet::new();
    let mut config = Layer4Dns {
        name: String::new(),
        port: 0,
        resolvers: None,
        versions: Layer4IpVersions::Ip,
        valid_ms: None,
        stale_ms: 60_000,
        allow_ip: None,
    };
    for option in children(source)? {
        if !seen.insert(option.name.as_str()) {
            return Err(invalid(option, "duplicate TCP dynamic setting"));
        }
        if option.block.is_some() {
            return Err(invalid(option, "dynamic option does not accept a block"));
        }
        match option.name.as_str() {
            "name" => config.name = expect_one_argument(option)?.into(),
            "port" => {
                config.port = expect_one_argument(option)?
                    .parse()
                    .ok()
                    .filter(|port| *port > 0)
                    .ok_or_else(|| invalid(option, "port must be between 1 and 65535"))?
            }
            "versions" => {
                config.versions = match expect_one_argument(option)? {
                    "ipv4" => Layer4IpVersions::Ipv4,
                    "ipv6" => Layer4IpVersions::Ipv6,
                    "ip" => Layer4IpVersions::Ip,
                    _ => return Err(invalid(option, "versions requires ipv4, ipv6 or ip")),
                }
            }
            "valid" => config.valid_ms = Some(duration(option)?),
            "stale" => config.stale_ms = duration(option)?,
            "resolvers" | "allow_ip" => {
                if option.args.is_empty() {
                    return Err(invalid(option, "dynamic option requires a nonempty list"));
                }
                if option.name == "resolvers" {
                    config.resolvers = Some(option.args.clone());
                } else {
                    config.allow_ip = Some(option.args.clone());
                }
            }
            _ => return Err(invalid(option, "unknown TCP dynamic setting")),
        }
    }
    if !seen.contains("name") || !seen.contains("port") {
        return Err(invalid(source, "dynamic a requires name and port"));
    }
    Ok(Layer4Dynamic::A(config))
}
