// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🛡️ Route-level IP, referer-host, and User-Agent access policy.

use ipnet::IpNet;
use pingclair_core::config::AccessControlConfig;
use regex::Regex;
use std::net::IpAddr;

/// Pre-compiled request access rules. Parsing, IDNA normalization, and regex
/// compilation happen only on configuration load/hot reload, never on the request path.
pub(super) struct RouteAccessControl {
    pub(super) allowed_ips: Vec<IpNet>,
    pub(super) denied_ips: Vec<IpNet>,
    pub(super) allowed_referers: Vec<String>,
    pub(super) denied_referers: Vec<String>,
    pub(super) allowed_user_agents: Vec<Regex>,
    pub(super) denied_user_agents: Vec<Regex>,
    pub(super) invalid: bool,
}

impl RouteAccessControl {
    pub(super) fn from_config(config: &AccessControlConfig) -> Self {
        let mut invalid = false;
        let parse_ips = |rules: &[String], invalid: &mut bool| {
            rules
                .iter()
                .filter_map(|rule| {
                    match rule
                        .parse::<IpNet>()
                        .or_else(|_| rule.parse::<IpAddr>().map(IpNet::from))
                    {
                        Ok(network) => Some(network),
                        Err(error) => {
                            tracing::error!(
                                rule,
                                %error,
                                "🧯 Invalid access-control IP/CIDR rule"
                            );
                            *invalid = true;
                            None
                        }
                    }
                })
                .collect()
        };
        let parse_regexes = |rules: &[String], invalid: &mut bool| {
            rules
                .iter()
                .filter_map(|rule| match Regex::new(rule) {
                    Ok(regex) => Some(regex),
                    Err(error) => {
                        tracing::error!(
                            rule,
                            %error,
                            "🧯 Invalid access-control User-Agent regex"
                        );
                        *invalid = true;
                        None
                    }
                })
                .collect()
        };
        let normalize_referers = |rules: &[String], invalid: &mut bool| {
            rules
                .iter()
                .filter_map(|value| {
                    match pingclair_core::config::normalize_host_matcher_entry(value) {
                        Ok(normalized) => Some(normalized),
                        Err(error) => {
                            tracing::error!(
                                rule = value,
                                %error,
                                "🧯 Invalid access-control referer rule"
                            );
                            *invalid = true;
                            None
                        }
                    }
                })
                .collect()
        };
        Self {
            allowed_ips: parse_ips(&config.allowed_ips, &mut invalid),
            denied_ips: parse_ips(&config.denied_ips, &mut invalid),
            allowed_referers: normalize_referers(&config.allowed_referers, &mut invalid),
            denied_referers: normalize_referers(&config.denied_referers, &mut invalid),
            allowed_user_agents: parse_regexes(&config.allowed_user_agents, &mut invalid),
            denied_user_agents: parse_regexes(&config.denied_user_agents, &mut invalid),
            invalid,
        }
    }

    pub(super) fn allows(&self, remote_ip: &str, headers: &http::HeaderMap) -> bool {
        if self.invalid {
            return false;
        }
        // 🛡️ Canonicalize IPv4-mapped IPv6 addresses so IPv4 CIDR rules cannot
        // be bypassed on dual-stack sockets.
        let ip = remote_ip.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
        if self
            .denied_ips
            .iter()
            .any(|network| ip.is_some_and(|ip| network.contains(&ip)))
        {
            return false;
        }
        if !self.allowed_ips.is_empty()
            && !self
                .allowed_ips
                .iter()
                .any(|network| ip.is_some_and(|ip| network.contains(&ip)))
        {
            return false;
        }

        let referer = headers
            .get(http::header::REFERER)
            .and_then(|value| value.to_str().ok())
            .and_then(referer_host);
        if self
            .denied_referers
            .iter()
            .any(|rule| referer.is_some_and(|host| host_matches_rule(host, rule)))
        {
            return false;
        }
        if !self.allowed_referers.is_empty()
            && !self
                .allowed_referers
                .iter()
                .any(|rule| referer.is_some_and(|host| host_matches_rule(host, rule)))
        {
            return false;
        }

        let user_agent = headers
            .get(http::header::USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        if self
            .denied_user_agents
            .iter()
            .any(|regex| regex.is_match(user_agent))
        {
            return false;
        }
        self.allowed_user_agents.is_empty()
            || self
                .allowed_user_agents
                .iter()
                .any(|regex| regex.is_match(user_agent))
    }
}

pub(super) fn referer_host(referer: &str) -> Option<&str> {
    let authority = referer.split_once("://")?.1.split('/').next()?;
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if let Some(bracketed) = host.strip_prefix('[') {
        return bracketed.split_once(']').map(|(host, _)| host);
    }
    Some(host.split(':').next().unwrap_or(host))
}

pub(super) fn host_matches_rule(host: &str, rule: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    let rule = rule.strip_suffix('.').unwrap_or(rule);
    if let Some(suffix) = rule.strip_prefix("*.") {
        host.len() > suffix.len()
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
    } else {
        host == rule
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_canonicalizes_ipv4_mapped_ipv6_for_ipv4_cidrs() {
        let headers = http::HeaderMap::new();

        let deny = RouteAccessControl::from_config(&AccessControlConfig {
            denied_ips: vec!["127.0.0.1/32".to_string()],
            ..Default::default()
        });
        assert!(!deny.allows("::ffff:127.0.0.1", &headers));
        assert!(deny.allows("::ffff:203.0.113.7", &headers));
        assert!(deny.allows("::127.0.0.1", &headers));

        let allow = RouteAccessControl::from_config(&AccessControlConfig {
            allowed_ips: vec!["127.0.0.1/32".to_string()],
            ..Default::default()
        });
        assert!(allow.allows("::ffff:127.0.0.1", &headers));
        assert!(!allow.allows("::ffff:203.0.113.7", &headers));
        assert!(!allow.allows("::127.0.0.1", &headers));
    }
}
