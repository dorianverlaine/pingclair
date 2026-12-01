// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌍 Configuration-wide IDNA normalization and fail-closed validation.
//!
//! Both the Pingclairfile compiler (`compile_ast`) and JSON/Admin paths
//! (`normalize_global_options`) call [`normalize`] so valid Unicode domains and
//! `*.` wildcards enter `PingclairConfig` in canonical lowercase ASCII A-label
//! (`xn--...`) form, and `validate` (called from `validate_config`) rejects any
//! malformed IDNA or hostname before routing or certificate setup runs.

use crate::compiler::{CompileError, CompileResult};
use pingclair_core::config::{
    HandlerConfig, Layer4Dynamic, Matcher, PingclairConfig, is_ip_literal, normalize_domain_host,
    normalize_domain_pattern, normalize_host_matcher_entry, normalize_site_name,
    normalize_strict_domain_host,
};
use std::net::SocketAddr;

// MARK: - Normalization

/// 🌍 Normalizes all domain-bearing fields across `config` to canonical lowercase
/// ASCII A-labels where valid, leaving invalid values intact for `validate` to
/// reject with the caller's spelling.
pub(crate) fn normalize(config: &mut PingclairConfig) {
    for server in &mut config.servers {
        if let Some(name) = server.name.as_mut()
            && !name.is_empty()
            && let Ok(normalized) = normalize_site_name(name)
        {
            *name = normalized;
        }
        for name in &mut server.names {
            if let Ok(normalized) = normalize_site_name(name) {
                *name = normalized;
            }
        }

        if let Some(tls) = server.tls.as_mut() {
            if let Some(default_sni) = tls.default_sni.as_mut()
                && let Ok(normalized) = normalize_domain_host(default_sni)
            {
                *default_sni = normalized;
            }
            if let Some(challenge) = tls.dns_challenge.as_mut()
                && let Some(override_domain) = challenge.challenge_override_domain.as_mut()
                && let Ok(normalized) = normalize_domain_host(override_domain)
            {
                *override_domain = normalized;
            }
        }

        if let Some(log) = server.log.as_mut() {
            normalize_hostnames(&mut log.hostnames);
        }
        for named in &mut server.named_logs {
            normalize_hostnames(&mut named.config.hostnames);
        }

        for route in &mut server.routes {
            if let Some(matcher) = route.matcher.as_mut() {
                normalize_matcher(matcher);
            }
            normalize_handler(&mut route.handler);
        }
        for error_route in &mut server.error_routes {
            for element in &mut error_route.handlers {
                if let Some(matcher) = element.matcher.as_mut() {
                    normalize_matcher(matcher);
                }
                normalize_handler(&mut element.handler);
            }
        }
        for vars_rule in &mut server.vars_routes {
            if let Some(matcher) = vars_rule.matcher.as_mut() {
                normalize_matcher(matcher);
            }
        }
    }

    for server in &mut config.layer4 {
        for route in &mut server.routes {
            for matcher in &mut route.matches {
                if let Some(tls) = matcher.tls.as_mut() {
                    for sni in &mut tls.sni {
                        if let Ok(normalized) = normalize_domain_host(sni) {
                            *sni = normalized;
                        }
                    }
                }
            }
            if !route.upstream.is_empty()
                && route.upstream.parse::<SocketAddr>().is_err()
                && let Some((host, port)) = route.upstream.rsplit_once(':')
                && port.parse::<u16>().is_ok_and(|p| p != 0)
                && let Ok(normalized) = normalize_domain_host(host)
            {
                route.upstream = format!("{normalized}:{port}");
            }
            if let Some(Layer4Dynamic::A(dns)) = route.dynamic.as_mut()
                && let Ok(normalized) = normalize_strict_domain_host(&dns.name)
            {
                dns.name = normalized;
            }
        }
    }
}

fn normalize_hostnames(hostnames: &mut [String]) {
    for host in hostnames {
        if let Ok(normalized) = normalize_host_matcher_entry(host) {
            *host = normalized;
        }
    }
}

fn normalize_matcher(matcher: &mut Matcher) {
    match matcher {
        Matcher::Host(hosts) => normalize_hostnames(hosts),
        Matcher::And(left, right) | Matcher::Or(left, right) => {
            normalize_matcher(left);
            normalize_matcher(right);
        }
        Matcher::Not(inner) => normalize_matcher(inner),
        Matcher::Path { .. }
        | Matcher::Header { .. }
        | Matcher::Method { .. }
        | Matcher::Query { .. }
        | Matcher::RemoteIp(_)
        | Matcher::ClientIp(_)
        | Matcher::Protocol(_)
        | Matcher::Vars { .. }
        | Matcher::PathRegexp { .. }
        | Matcher::HeaderRegexp { .. }
        | Matcher::File { .. } => {}
    }
}

fn normalize_handler(handler: &mut HandlerConfig) {
    match handler {
        HandlerConfig::ReverseProxy(proxy) => {
            if let Some(sni) = proxy.upstream_tls.server_name.as_mut()
                && !sni.contains('{')
                && let Ok(normalized) = normalize_domain_host(sni)
            {
                *sni = normalized;
            }
            for upstream in &mut proxy.upstreams {
                if !upstream.contains('{')
                    && let Ok(normalized) = normalize_upstream_address(upstream)
                {
                    *upstream = normalized;
                }
            }
            for option in &mut proxy.upstream_options {
                if !option.address.contains('{')
                    && let Ok(normalized) = normalize_upstream_address(&option.address)
                {
                    option.address = normalized;
                }
            }
            if let Some(health_check) = proxy.health_check.as_mut()
                && let Some(host) = health_check.host.as_mut()
                && !host.contains('{')
                && let Ok(normalized) = normalize_host_or_hostport(host)
            {
                *host = normalized;
            }
        }
        HandlerConfig::ForwardAuth(auth) => {
            if !auth.upstream.contains('{')
                && let Ok(normalized) = normalize_upstream_address(&auth.upstream)
            {
                auth.upstream = normalized;
            }
            if let Some(tls) = auth.upstream_tls.as_mut()
                && let Some(sni) = tls.server_name.as_mut()
                && !sni.contains('{')
                && let Ok(normalized) = normalize_domain_host(sni)
            {
                *sni = normalized;
            }
        }
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                if let Some(matcher) = element.matcher.as_mut() {
                    normalize_matcher(matcher);
                }
                normalize_handler(&mut element.handler);
            }
        }
        HandlerConfig::HandleErrors { errors } => {
            for handlers in errors.values_mut() {
                for inner in handlers {
                    normalize_handler(inner);
                }
            }
        }
        HandlerConfig::TryFiles {
            fallback: Some(fallback),
            ..
        } => normalize_handler(fallback),
        HandlerConfig::Intercept { handlers } => {
            for entry in handlers {
                for inner in &mut entry.handlers {
                    normalize_handler(inner);
                }
            }
        }
        HandlerConfig::FileServer { .. }
        | HandlerConfig::AcmeServer(_)
        | HandlerConfig::Templates { .. }
        | HandlerConfig::CopyResponse { .. }
        | HandlerConfig::CopyResponseHeaders { .. }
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
        | HandlerConfig::TryFiles { fallback: None, .. }
        | HandlerConfig::Plugin { .. } => {}
    }
}

/// 🔌 Normalizes the host portion of a static proxy upstream (`scheme://host:port`),
/// leaving Unix socket paths, IP literals, schemes, and ports intact.
pub(crate) fn normalize_upstream_address(
    address: &str,
) -> Result<String, pingclair_core::config::InvalidDomainName> {
    let trimmed = address.trim();
    if trimmed.starts_with("unix+h2c/") || trimmed.starts_with("unix/") {
        return Ok(trimmed.to_string());
    }
    let (scheme, rest) = ["h2c://", "h2://", "https://", "http://"]
        .into_iter()
        .find_map(|prefix| trimmed.strip_prefix(prefix).map(|rest| (prefix, rest)))
        .unwrap_or(("", trimmed));

    let normalized_rest = normalize_host_or_hostport(rest)?;
    Ok(format!("{scheme}{normalized_rest}"))
}

fn normalize_host_or_hostport(
    authority: &str,
) -> Result<String, pingclair_core::config::InvalidDomainName> {
    if is_ip_literal(authority) {
        return Ok(authority.to_ascii_lowercase());
    }
    let port_sep = match authority.rfind(']') {
        Some(bracket) => authority[bracket..].rfind(':').map(|off| bracket + off),
        None => authority.rfind(':'),
    };
    if let Some(index) = port_sep {
        let host = &authority[..index];
        let port = &authority[index + 1..];
        if host.is_empty() && port.parse::<u16>().is_ok() {
            // Bare `:port` upstreams map to `127.0.0.1:port` in the runtime.
            return Ok(authority.to_string());
        }
        if is_ip_literal(host) {
            return Ok(format!("{}:{port}", host.to_ascii_lowercase()));
        }
        let normalized_host = normalize_domain_host(host)?;
        return Ok(format!("{normalized_host}:{port}"));
    }
    normalize_domain_host(authority)
}

// MARK: - Validation

/// 🛡️ Fails closed on any malformed IDNA label or hostname in site names,
/// matchers, `default_sni`, DNS-01 override domains, and logger hostnames.
pub(crate) fn validate(config: &PingclairConfig) -> CompileResult<()> {
    for server in &config.servers {
        let site_label = server
            .name
            .as_deref()
            .or_else(|| server.names.first().map(String::as_str))
            .unwrap_or("_");

        if server.names.is_empty() {
            if let Some(name) = server.name.as_deref()
                && !name.is_empty()
                && let Err(error) = normalize_site_name(name)
            {
                return Err(CompileError::InvalidServer {
                    message: format!("site `{site_label}` has {error}"),
                });
            }
        } else {
            for name in &server.names {
                if let Err(error) = normalize_site_name(name) {
                    return Err(CompileError::InvalidServer {
                        message: format!("site `{site_label}` has {error}"),
                    });
                }
            }
        }

        if let Some(tls) = &server.tls {
            if let Some(default_sni) = &tls.default_sni
                && let Err(error) = normalize_domain_host(default_sni)
            {
                return Err(CompileError::InvalidServer {
                    message: format!("site `{site_label}` `default_sni` has {error}"),
                });
            }
            if let Some(challenge) = &tls.dns_challenge
                && let Some(override_domain) = &challenge.challenge_override_domain
                && let Err(error) = normalize_domain_host(override_domain)
            {
                return Err(CompileError::InvalidServer {
                    message: format!(
                        "site `{site_label}` `dns_challenge_override_domain` has {error}"
                    ),
                });
            }
        }

        if let Some(log) = &server.log {
            validate_log_hostnames(site_label, &log.hostnames)?;
        }
        for named in &server.named_logs {
            validate_log_hostnames(site_label, &named.config.hostnames)?;
        }
    }
    Ok(())
}

fn validate_log_hostnames(site_label: &str, hostnames: &[String]) -> CompileResult<()> {
    for host in hostnames {
        if let Err(error) = normalize_domain_pattern(host) {
            return Err(CompileError::InvalidServer {
                message: format!("site `{site_label}` `log.hostnames` has {error}"),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use pingclair_core::config::{HandlerConfig, Matcher, PingclairConfig};

    fn normalize_and_validate_json(value: serde_json::Value) -> Result<PingclairConfig, String> {
        let mut config: PingclairConfig =
            serde_json::from_value(value).map_err(|e| format!("parse: {e}"))?;
        crate::compiler::normalize_global_options(&mut config);
        crate::compiler::validate_config(&config).map_err(|e| e.to_string())?;
        Ok(config)
    }

    #[test]
    fn pingclairfile_and_json_normalize_cjk_domains_to_identical_a_labels() {
        let dsl = r#"
        {
            admin off
            default_sni 例子.测试
        }

        例子.测试, *.例え.テスト, 실례.테스트., xn--fsqu00a.xn--0zwm56d {
            tls {
                dns cloudflare dummy-token
                dns_challenge_override_domain _acme-challenge.例子.测试
            }
            log {
                hostnames 例子.测试 *.例え.テスト
            }
            @zh host 例子.测试 *.例え.テスト
            handle @zh {
                reverse_proxy https://后端.例子.测试:8443 {
                    transport http {
                        tls_server_name 上游.例子.测试
                    }
                }
            }
            respond "ok"
        }
        "#;
        let compiled = crate::compile(dsl).expect("Unicode Pingclairfile compiles");
        let server = &compiled.servers[0];
        assert_eq!(server.name.as_deref(), Some("xn--fsqu00a.xn--0zwm56d"));
        assert_eq!(
            server.names,
            vec![
                "xn--fsqu00a.xn--0zwm56d",
                "*.xn--r8jz45g.xn--zckzah",
                "xn--9n2bp8q.xn--9t4b11yi5a",
                "xn--fsqu00a.xn--0zwm56d",
            ]
        );
        let tls = server.tls.as_ref().expect("tls config");
        assert_eq!(tls.default_sni.as_deref(), Some("xn--fsqu00a.xn--0zwm56d"));
        assert_eq!(
            tls.dns_challenge
                .as_ref()
                .and_then(|c| c.challenge_override_domain.as_deref()),
            Some("_acme-challenge.xn--fsqu00a.xn--0zwm56d")
        );
        assert_eq!(
            server.log.as_ref().unwrap().hostnames,
            vec!["xn--fsqu00a.xn--0zwm56d", "*.xn--r8jz45g.xn--zckzah"]
        );

        let Matcher::Host(matcher_hosts) = server.routes[0].matcher.as_ref().unwrap() else {
            panic!("expected Host matcher");
        };
        assert_eq!(
            matcher_hosts,
            &vec![
                "xn--fsqu00a.xn--0zwm56d".to_string(),
                "*.xn--r8jz45g.xn--zckzah".to_string()
            ]
        );
        let HandlerConfig::Pipeline { handlers } = &server.routes[0].handler else {
            panic!("expected Pipeline from handle block");
        };
        let HandlerConfig::ReverseProxy(proxy) = &handlers[0].handler else {
            panic!("expected ReverseProxy inside handle pipeline");
        };
        assert_eq!(
            proxy.upstreams,
            vec!["https://xn--fqrs81g.xn--fsqu00a.xn--0zwm56d:8443"]
        );
        assert_eq!(
            proxy.upstream_tls.server_name.as_deref(),
            Some("xn--fhq779e.xn--fsqu00a.xn--0zwm56d")
        );

        let json_cfg = normalize_and_validate_json(serde_json::json!({
            "servers": [{
                "name": "例子.测试",
                "names": ["例子.测试", "*.例え.テスト", "실례.테스트.", "xn--fsqu00a.xn--0zwm56d"],
                "tls": {
                    "auto": true,
                    "default_sni": "例子.测试",
                    "dns_challenge": {
                        "provider": { "name": "cloudflare", "arguments": ["dummy-token"] },
                        "challenge_override_domain": "_acme-challenge.例子.测试"
                    }
                },
                "log": {
                    "output": "stdout",
                    "format": "text",
                    "level": null,
                    "hostnames": ["例子.测试", "*.例え.テスト"]
                },
                "routes": [{
                    "path": "/*",
                    "matcher": { "host": ["例子.测试", "*.例え.テスト"] },
                    "handler": {
                        "type": "reverse_proxy",
                        "upstreams": ["https://后端.例子.测试:8443"],
                        "upstream_tls": { "enable": true, "server_name": "上游.例子.测试" }
                    }
                }]
            }]
        }))
        .expect("Unicode JSON config validates");

        let json_server = &json_cfg.servers[0];
        assert_eq!(json_server.names, server.names);
        assert_eq!(
            json_server.tls.as_ref().unwrap().default_sni,
            tls.default_sni
        );
        assert_eq!(
            json_server
                .tls
                .as_ref()
                .unwrap()
                .dns_challenge
                .as_ref()
                .unwrap()
                .challenge_override_domain,
            tls.dns_challenge
                .as_ref()
                .unwrap()
                .challenge_override_domain
        );
        assert_eq!(
            json_server.log.as_ref().unwrap().hostnames,
            server.log.as_ref().unwrap().hostnames
        );
        assert_eq!(json_server.routes[0].matcher, server.routes[0].matcher);
    }

    #[test]
    fn validate_config_rejects_malformed_idna_across_all_surfaces() {
        for bad_dsl in [
            "例子..测试 {\n respond \"ok\"\n}\n",
            "-例子.测试 {\n respond \"ok\"\n}\n",
            "xn--! {\n respond \"ok\"\n}\n",
            "example.test {\n @h host 例子..测试\n respond @h \"ok\"\n}\n",
            "example.test {\n tls {\n internal\n default_sni *.例子.测试\n }\n respond \"ok\"\n}\n",
            "example.test {\n tls {\n dns cloudflare tok\n dns_challenge_override_domain 例子..测试\n }\n respond \"ok\"\n}\n",
            "example.test {\n log {\n hostnames 例子..测试\n }\n respond \"ok\"\n}\n",
            "example.test {\n reverse_proxy https://backend.test:8443 {\n transport http {\n tls_server_name *.例子.测试\n }\n }\n}\n",
        ] {
            assert!(
                crate::compile(bad_dsl).is_err(),
                "expected compilation failure for:\n{bad_dsl}"
            );
        }

        // JSON documents bypassed through `validate_config` directly (without normalization)
        // also fail closed on malformed IDNA labels.
        let bad_json = serde_json::json!({
            "servers": [{
                "name": "xn--!",
                "listen": [":8080"],
                "routes": []
            }]
        });
        assert!(normalize_and_validate_json(bad_json).is_err());

        let direct_bad: PingclairConfig = serde_json::from_value(serde_json::json!({
            "servers": [{
                "name": "example.test",
                "routes": [{
                    "path": "/*",
                    "matcher": { "host": ["例子..测试"] },
                    "handler": { "type": "respond", "status": 200 }
                }]
            }]
        }))
        .unwrap();
        assert!(crate::compiler::validate_config(&direct_bad).is_err());
    }
}
