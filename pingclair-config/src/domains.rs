// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌍 Configuration-wide IDNA normalization and fail-closed validation.
//!
//! Both the Pingclairfile compiler (`compile_ast`) and JSON/Admin paths
//! (`normalize_global_options`) call [`normalize`] so valid Unicode domains and
//! `*.` wildcards enter `PingclairConfig` in canonical lowercase ASCII A-label
//! (`xn--...`) form, and `validate` (called from `validate_config`) rejects any
//! malformed IDNA or hostname before routing or certificate setup runs.

use crate::compiler::{CompileError, CompileResult, is_valid_srv_label};
use pingclair_core::config::{
    DnsProviderConfig, DynamicUpstreamConfig, HandlerConfig, Layer4Dynamic, Matcher,
    PingclairConfig, SecretString, normalize_admin_origin, normalize_cors_origin,
    normalize_domain_host, normalize_domain_pattern, normalize_host_matcher_entry,
    normalize_host_or_hostport, normalize_site_name, normalize_strict_domain_host,
};
use std::net::SocketAddr;

// MARK: - Normalization

/// 🌍 Normalizes all domain-bearing fields across `config` to canonical lowercase
/// ASCII A-labels where valid, leaving invalid values intact for `validate` to
/// reject with the caller's spelling.
pub(crate) fn normalize(config: &mut PingclairConfig) {
    if let Some(admin) = config.admin.as_mut() {
        for origin in &mut admin.origins {
            if let Ok(normalized) = normalize_admin_origin(origin) {
                *origin = normalized;
            }
        }
    }

    if let Some(provider) = config.global.dns.as_mut() {
        normalize_dns_provider_hosts(provider);
    }
    if let Some(Some(provider)) = config.global.acme_dns.as_mut() {
        normalize_dns_provider_hosts(provider);
    }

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
            if let Some(challenge) = tls.dns_challenge.as_mut() {
                if let Some(override_domain) = challenge.challenge_override_domain.as_mut()
                    && let Ok(normalized) = normalize_domain_host(override_domain)
                {
                    *override_domain = normalized;
                }
                if let Some(zone) = challenge.zone.as_mut()
                    && !zone.trim().is_empty()
                    && let Ok(normalized) = normalize_domain_host(zone)
                {
                    *zone = normalized;
                }
                if let Some(provider) = challenge.provider.as_mut() {
                    normalize_dns_provider_hosts(provider);
                }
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
            normalize_upstream_addr(&mut route.upstream);
            for target in &mut route.upstreams {
                normalize_upstream_addr(&mut target.address);
            }
            if let Some(Layer4Dynamic::A(dns)) = route.dynamic.as_mut()
                && let Ok(normalized) = normalize_strict_domain_host(&dns.name)
            {
                dns.name = normalized;
            }
        }
    }
}

/// 🌐 Normalizes the hostname portion of a static Layer 4 `host:port` target.
fn normalize_upstream_addr(addr: &mut String) {
    if !addr.is_empty()
        && addr.parse::<SocketAddr>().is_err()
        && let Some((host, port)) = addr.rsplit_once(':')
        && port.parse::<u16>().is_ok_and(|p| p != 0)
        && let Ok(normalized) = normalize_domain_host(host)
    {
        *addr = format!("{normalized}:{port}");
    }
}

fn normalize_dns_provider_hosts(provider: &mut DnsProviderConfig) {
    if provider.name != "rfc2136" {
        return;
    }
    if let Some(server) = provider.settings.get_mut("server")
        && let Ok(normalized) = normalize_host_or_hostport(server.expose())
    {
        *server = SecretString::from(normalized.as_str());
    }
    if let Some(key_name) = provider.settings.get_mut("key_name")
        && let Ok(normalized) = normalize_domain_host(key_name.expose())
    {
        *key_name = SecretString::from(normalized.as_str());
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
        | Matcher::File { .. }
        | Matcher::MaxmindGeolocation(_) => {}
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
            if let Some(dynamic) = proxy.dynamic_upstream.as_deref_mut() {
                match dynamic {
                    DynamicUpstreamConfig::A(source) => {
                        if let Ok(normalized) = normalize_strict_domain_host(&source.name) {
                            source.name = normalized;
                        }
                    }
                    DynamicUpstreamConfig::Srv(source) => {
                        if let Ok(normalized) = normalize_domain_host(&source.name) {
                            source.name = normalized;
                        }
                        if let Some(service) = source.service.as_mut()
                            && is_valid_srv_label(service)
                        {
                            *service = service.to_ascii_lowercase();
                        }
                        if let Some(proto) = source.proto.as_mut()
                            && is_valid_srv_label(proto)
                        {
                            *proto = proto.to_ascii_lowercase();
                        }
                    }
                }
            }
            if let Some(health_check) = proxy.health_check.as_mut()
                && let Some(host) = health_check.host.as_mut()
                && !host.contains('{')
                && let Ok(normalized) = normalize_host_or_hostport(host)
            {
                *host = normalized;
            }
            for entry in &mut proxy.handle_response {
                for inner in &mut entry.handlers {
                    normalize_handler(inner);
                }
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
        HandlerConfig::AccessControl(access) => {
            normalize_hostnames(&mut access.allowed_referers);
            normalize_hostnames(&mut access.denied_referers);
        }
        HandlerConfig::Cors {
            allowed_origins, ..
        } => {
            for origin in allowed_origins {
                if let Ok(normalized) = normalize_cors_origin(origin) {
                    *origin = normalized;
                }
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
        | HandlerConfig::Jwt(_)
        | HandlerConfig::Trace(_)
        | HandlerConfig::ResponseReplace(_)
        | HandlerConfig::ResponseStatusReplace(_)
        | HandlerConfig::RateLimit { .. }
        | HandlerConfig::TryFiles { fallback: None, .. } => {}
    }
}

/// 🔌 Normalizes the host portion of a static proxy upstream (`scheme://host:port`),
/// leaving Unix socket paths, bare `:port` shorthand, IP literals, schemes, and ports intact.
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

    if let Some(port) = rest.strip_prefix(':')
        && !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok()
    {
        // Bare `:port` upstreams map to `127.0.0.1:port` in the runtime.
        return Ok(format!("{scheme}{rest}"));
    }

    let normalized_rest = normalize_host_or_hostport(rest)?;
    Ok(format!("{scheme}{normalized_rest}"))
}

// MARK: - Validation

/// 🛡️ Fails closed on any malformed IDNA label or hostname in Admin origins,
/// site names, matchers, handlers (`access_control`, `cors`, `reverse_proxy`,
/// `forward_auth`), `default_sni`, DNS-01 override domains, and logger hostnames.
pub(crate) fn validate(config: &PingclairConfig) -> CompileResult<()> {
    if let Some(admin) = &config.admin {
        for origin in &admin.origins {
            if let Err(error) = normalize_admin_origin(origin) {
                return Err(CompileError::InvalidServer {
                    message: format!("admin `origins` entry `{origin}` is invalid: {error}"),
                });
            }
        }
    }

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
            if let Some(challenge) = &tls.dns_challenge {
                if let Some(override_domain) = &challenge.challenge_override_domain
                    && let Err(error) = normalize_domain_host(override_domain)
                {
                    return Err(CompileError::InvalidServer {
                        message: format!(
                            "site `{site_label}` `dns_challenge_override_domain` has {error}"
                        ),
                    });
                }
                if let Some(zone) = &challenge.zone
                    && !zone.trim().is_empty()
                    && let Err(error) = normalize_domain_host(zone)
                {
                    return Err(CompileError::InvalidServer {
                        message: format!("site `{site_label}` `dns_zone` has {error}"),
                    });
                }
            }
        }

        if let Some(log) = &server.log {
            validate_log_hostnames(site_label, &log.hostnames)?;
        }
        for named in &server.named_logs {
            validate_log_hostnames(site_label, &named.config.hostnames)?;
        }
        for route in &server.routes {
            validate_handler(site_label, &route.handler)?;
        }
        for error_route in &server.error_routes {
            for element in &error_route.handlers {
                validate_handler(site_label, &element.handler)?;
            }
        }
    }
    Ok(())
}

fn validate_handler(site_label: &str, handler: &HandlerConfig) -> CompileResult<()> {
    match handler {
        HandlerConfig::AccessControl(access) => {
            for referer in &access.allowed_referers {
                if let Err(error) = normalize_host_matcher_entry(referer) {
                    return Err(CompileError::InvalidRoute {
                        message: format!(
                            "site `{site_label}` `access_control` allow_referer has {error}"
                        ),
                    });
                }
            }
            for referer in &access.denied_referers {
                if let Err(error) = normalize_host_matcher_entry(referer) {
                    return Err(CompileError::InvalidRoute {
                        message: format!(
                            "site `{site_label}` `access_control` deny_referer has {error}"
                        ),
                    });
                }
            }
            Ok(())
        }
        HandlerConfig::Cors {
            allowed_origins, ..
        } => {
            for origin in allowed_origins {
                if let Err(error) = normalize_cors_origin(origin) {
                    return Err(CompileError::InvalidRoute {
                        message: format!("site `{site_label}` `cors` origin has {error}"),
                    });
                }
            }
            Ok(())
        }
        HandlerConfig::ReverseProxy(proxy) => {
            if let Some(dynamic) = proxy.dynamic_upstream.as_deref() {
                match dynamic {
                    DynamicUpstreamConfig::A(source) => {
                        if let Err(error) = normalize_strict_domain_host(&source.name) {
                            return Err(CompileError::InvalidRoute {
                                message: format!(
                                    "site `{site_label}` `dynamic a` upstream has {error}"
                                ),
                            });
                        }
                    }
                    DynamicUpstreamConfig::Srv(source) => {
                        if let Err(error) = normalize_domain_host(&source.name) {
                            return Err(CompileError::InvalidRoute {
                                message: format!(
                                    "site `{site_label}` `dynamic srv` upstream has {error}"
                                ),
                            });
                        }
                        if let Some(service) = source.service.as_deref()
                            && !is_valid_srv_label(service)
                        {
                            return Err(CompileError::InvalidRoute {
                                message: format!(
                                    "site `{site_label}` `dynamic srv` service `{service}` is not a valid DNS label"
                                ),
                            });
                        }
                        if let Some(proto) = source.proto.as_deref()
                            && !is_valid_srv_label(proto)
                        {
                            return Err(CompileError::InvalidRoute {
                                message: format!(
                                    "site `{site_label}` `dynamic srv` proto `{proto}` is not a valid DNS label"
                                ),
                            });
                        }
                    }
                }
            }
            if let Some(health) = &proxy.health_check
                && let Some(host) = health.host.as_deref()
                && !host.contains('{')
                && let Err(error) = normalize_host_or_hostport(host)
            {
                return Err(CompileError::InvalidRoute {
                    message: format!("site `{site_label}` `health_check` host has {error}"),
                });
            }
            if let Some(sni) = proxy.upstream_tls.server_name.as_deref()
                && !sni.contains('{')
                && let Err(error) = normalize_domain_host(sni)
            {
                return Err(CompileError::InvalidRoute {
                    message: format!("site `{site_label}` `upstream_tls` server_name has {error}"),
                });
            }
            for entry in &proxy.handle_response {
                for inner in &entry.handlers {
                    validate_handler(site_label, inner)?;
                }
            }
            Ok(())
        }
        HandlerConfig::ForwardAuth(auth) => {
            if !auth.upstream.contains('{')
                && let Err(error) = normalize_upstream_address(&auth.upstream)
            {
                return Err(CompileError::InvalidRoute {
                    message: format!("site `{site_label}` `forward_auth` upstream has {error}"),
                });
            }
            if let Some(sni) = auth
                .upstream_tls
                .as_ref()
                .and_then(|tls| tls.server_name.as_deref())
                && !sni.contains('{')
                && let Err(error) = normalize_domain_host(sni)
            {
                return Err(CompileError::InvalidRoute {
                    message: format!(
                        "site `{site_label}` `forward_auth` upstream_tls server_name has {error}"
                    ),
                });
            }
            Ok(())
        }
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => {
            for element in handlers {
                validate_handler(site_label, &element.handler)?;
            }
            Ok(())
        }
        HandlerConfig::HandleErrors { errors } => {
            for handlers in errors.values() {
                for inner in handlers {
                    validate_handler(site_label, inner)?;
                }
            }
            Ok(())
        }
        HandlerConfig::TryFiles {
            fallback: Some(fallback),
            ..
        } => validate_handler(site_label, fallback),
        HandlerConfig::Intercept { handlers } => {
            for entry in handlers {
                for inner in &entry.handlers {
                    validate_handler(site_label, inner)?;
                }
            }
            Ok(())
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
        | HandlerConfig::Jwt(_)
        | HandlerConfig::Trace(_)
        | HandlerConfig::ResponseReplace(_)
        | HandlerConfig::ResponseStatusReplace(_)
        | HandlerConfig::RateLimit { .. }
        | HandlerConfig::TryFiles { fallback: None, .. } => Ok(()),
    }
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
                dns_zone 例子.测试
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
            tls.dns_challenge.as_ref().and_then(|c| c.zone.as_deref()),
            Some("xn--fsqu00a.xn--0zwm56d")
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
            "example.test {\n tls {\n dns cloudflare tok\n dns_zone 例子..测试\n }\n respond \"ok\"\n}\n",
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

        for bad_surface in [
            "example.test {\n access_control {\n deny_referer 例子..测试\n }\n respond \"ok\"\n}\n",
            "example.test {\n access_control {\n allow_referer xn--!\n }\n respond \"ok\"\n}\n",
            "example.test {\n cors 例子.测试\n respond \"ok\"\n}\n",
            "example.test {\n cors app.example.com\n respond \"ok\"\n}\n",
            "example.test {\n cors https://xn--!\n respond \"ok\"\n}\n",
            "example.test {\n cors https://例子..测试\n respond \"ok\"\n}\n",
            "{\n admin :2019 {\n origins https://xn--!\n }\n}\nexample.test {\n respond \"ok\"\n}\n",
            "{\n admin :2019 {\n origins 例子..测试\n }\n}\nexample.test {\n respond \"ok\"\n}\n",
            "example.test {\n reverse_proxy {\n dynamic a {\n name xn--!\n port 8080\n }\n }\n}\n",
            "example.test {\n reverse_proxy {\n dynamic srv _api._tcp.xn--!\n }\n}\n",
            "example.test {\n reverse_proxy https://127.0.0.1:8443 {\n health_check {\n path /health\n host xn--!\n }\n }\n}\n",
            "example.test {\n forward_auth https://127.0.0.1:8443 {\n tls_server_name *.例子.测试\n }\n}\n",
        ] {
            assert!(
                crate::compile(bad_surface).is_err(),
                "expected fail-closed refusal for:\n{bad_surface}"
            );
        }
    }

    #[test]
    fn normalizes_access_control_cors_admin_dynamic_health_and_local_idn_sites() {
        let dsl = r#"
        {
            admin 127.0.0.1:2019 {
                origins https://例子.测试 例子.测试:2019
            }
        }

        https://例子.ｌｏｃａｌ {
            respond "local-default"
        }

        例子.ｉｎｔｅｒｎａｌ {
            tls {
                http3 off
            }
            respond "local-options"
        }

        例子.测试. {
            tls internal
            access_control {
                allow_referer *.例子.测试
                deny_referer 坏.例子.测试
            }
            cors https://例子.测试:443
            reverse_proxy {
                dynamic a 后端.例子.测试 8080
            }
        }

        例子, 실례 {
            tls internal
            respond "single-label-idn"
        }

        例え.テスト {
            tls internal
            reverse_proxy https://127.0.0.1:8443 {
                health_check {
                    path /health
                    host 上游.例子.测试
                }
            }
        }
        "#;

        let compiled = crate::compile(dsl).expect("all IDN config surfaces compile");
        assert_eq!(
            compiled.admin.as_ref().unwrap().origins,
            vec![
                "https://xn--fsqu00a.xn--0zwm56d",
                "xn--fsqu00a.xn--0zwm56d:2019"
            ]
        );

        let local_default = &compiled.servers[0];
        assert_eq!(local_default.name.as_deref(), Some("xn--fsqu00a.local"));
        let local_tls = local_default.tls.as_ref().unwrap();
        assert!(local_tls.internal && !local_tls.auto);

        let local_with_opts = &compiled.servers[1];
        assert_eq!(
            local_with_opts.name.as_deref(),
            Some("xn--fsqu00a.internal")
        );
        let opts_tls = local_with_opts.tls.as_ref().unwrap();
        assert!(opts_tls.internal && !opts_tls.auto && !opts_tls.http3);

        let app_site = &compiled.servers[2];
        let HandlerConfig::Pipeline { handlers } = &app_site.routes[0].handler else {
            panic!("expected Pipeline");
        };
        let has_cors = handlers.iter().any(|el| {
            matches!(
                &el.handler,
                HandlerConfig::Cors { allowed_origins, .. }
                    if allowed_origins == &vec!["https://xn--fsqu00a.xn--0zwm56d".to_string()]
            )
        });
        assert!(has_cors, "expected normalized CORS origin in {handlers:?}");

        let has_access = handlers.iter().any(|el| {
            matches!(
                &el.handler,
                HandlerConfig::AccessControl(access)
                    if access.allowed_referers == vec!["*.xn--fsqu00a.xn--0zwm56d"]
                        && access.denied_referers == vec!["xn--7es.xn--fsqu00a.xn--0zwm56d"]
            )
        });
        assert!(
            has_access,
            "expected normalized access_control referers in {handlers:?}"
        );

        let has_dynamic_a = handlers.iter().any(|el| {
            matches!(
                &el.handler,
                HandlerConfig::ReverseProxy(proxy)
                    if matches!(
                        proxy.dynamic_upstream.as_deref(),
                        Some(pingclair_core::config::DynamicUpstreamConfig::A(source))
                            if source.name == "xn--fqrs81g.xn--fsqu00a.xn--0zwm56d"
                    )
            )
        });
        assert!(
            has_dynamic_a,
            "expected normalized dynamic A host in {handlers:?}"
        );

        let single_label_site = &compiled.servers[3];
        assert_eq!(single_label_site.name.as_deref(), Some("xn--fsqu00a"));
        assert_eq!(single_label_site.names, vec!["xn--fsqu00a", "xn--9n2bp8q"]);

        let health_site = &compiled.servers[4];
        let HandlerConfig::ReverseProxy(proxy) = &health_site.routes[0].handler else {
            panic!("expected ReverseProxy");
        };
        assert_eq!(
            proxy.health_check.as_ref().and_then(|h| h.host.as_deref()),
            Some("xn--fhq779e.xn--fsqu00a.xn--0zwm56d")
        );
    }
}
