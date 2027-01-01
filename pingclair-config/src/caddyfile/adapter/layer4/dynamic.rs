// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌐 Layer 4 `proxy` block adapter supporting static `upstream`, `dynamic a`,
//! and outbound `proxy_protocol` (#345).

use super::{Result, children, duration, expect_one_argument, invalid};
use crate::caddyfile::parser::caddy_ast::Directive;
use pingclair_core::config::{Layer4Dns, Layer4Dynamic, Layer4IpVersions, ProxyProtocolVersion};

/// 🧭 Parsed fields from a Layer 4 `proxy` directive.
pub(super) struct ProxySource {
    pub(super) upstream: String,
    pub(super) dynamic: Option<Layer4Dynamic>,
    pub(super) proxy_protocol: Option<ProxyProtocolVersion>,
    pub(super) transparent: bool,
}

pub(super) fn source(proxy: &Directive) -> Result<ProxySource> {
    if proxy.block.is_none() {
        return Ok(ProxySource {
            upstream: expect_one_argument(proxy)?.into(),
            dynamic: None,
            proxy_protocol: None,
            transparent: false,
        });
    }

    let mut static_upstream = if proxy.args.is_empty() {
        None
    } else {
        Some(expect_one_argument(proxy)?.to_string())
    };
    let mut dynamic = None;
    let mut proxy_protocol = None;
    let mut transparent = false;

    for option in children(proxy)? {
        match option.name.as_str() {
            "upstream" => {
                if option.block.is_some() {
                    return Err(invalid(option, "upstream option does not accept a block"));
                }
                if static_upstream.is_some() || dynamic.is_some() {
                    return Err(invalid(
                        option,
                        "proxy requires exactly one static upstream or dynamic source",
                    ));
                }
                static_upstream = Some(expect_one_argument(option)?.to_string());
            }
            "dynamic" => {
                if option.args.as_slice() != ["a"] {
                    return Err(invalid(option, "TCP proxy supports dynamic a only"));
                }
                if static_upstream.is_some() || dynamic.is_some() {
                    return Err(invalid(
                        option,
                        "proxy requires exactly one static upstream or dynamic source",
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

    match (static_upstream, dynamic) {
        (Some(upstream), None) => Ok(ProxySource {
            upstream,
            dynamic: None,
            proxy_protocol,
            transparent,
        }),
        (None, Some(dyn_src)) => Ok(ProxySource {
            upstream: String::new(),
            dynamic: Some(dyn_src),
            proxy_protocol,
            transparent,
        }),
        _ => Err(invalid(
            proxy,
            "proxy requires an upstream or dynamic a source",
        )),
    }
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
