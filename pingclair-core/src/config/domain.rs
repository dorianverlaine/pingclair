// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌍 Canonical IDNA domain normalization and validation shared across configuration paths.
//!
//! Browsers, TLS ClientHello SNI, HTTP `Host` headers, X.509 SANs, and ACME
//! `Identifier::Dns` orders all carry ASCII A-labels (`xn--...`). Converting valid Unicode
//! U-labels here once — at configuration load and validation time — keeps routing, certificate
//! tables, client-auth policies, ACME/DNS-01, and L4 matchers aligned without adding IDNA
//! work to request or handshake hot paths.

use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
use std::net::IpAddr;

use super::is_catch_all_site_name;

/// 🚫 A configured DNS hostname or wildcard pattern that cannot be canonicalized.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid DNS hostname `{input}`: {reason}")]
pub struct InvalidDomainName {
    input: String,
    reason: &'static str,
}

impl InvalidDomainName {
    fn new(input: impl Into<String>, reason: &'static str) -> Self {
        Self {
            input: input.into(),
            reason,
        }
    }

    /// The raw hostname or pattern that failed validation.
    pub fn input(&self) -> &str {
        &self.input
    }
}

/// 🔌 Whether `raw` is a bare IPv4/IPv6 literal or a bracketed IPv6 literal (`[::1]`).
pub fn is_ip_literal(raw: &str) -> bool {
    raw.parse::<IpAddr>().is_ok()
        || raw
            .strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .is_some_and(|inner| inner.parse::<IpAddr>().is_ok())
}

/// ✂️ Strips at most one trailing DNS root-label separator (`.` or ideographic full stops).
///
/// Leaving a second separator behind ensures malformed spellings such as `example.com..`
/// fail DNS-length validation instead of being repaired into something DNS never meant.
fn strip_single_root_dot(raw: &str) -> &str {
    raw.strip_suffix(['.', '\u{3002}', '\u{FF0E}', '\u{FF61}'])
        .unwrap_or(raw)
}

/// 🔍 Normalizes an exact DNS hostname (no wildcards, no IP literals, no catch-alls) to its
/// canonical lowercase ASCII A-label form.
///
/// Underscores (`_`) are permitted so internal service names and DNS-01 override records such
/// as `_acme-challenge.例子.测试` survive normalization; public ACME issuance and strict DNS
/// consumers enforce `no underscores` separately.
pub fn normalize_domain_host(raw: &str) -> Result<String, InvalidDomainName> {
    if raw.is_empty() {
        return Err(InvalidDomainName::new(raw, "hostname cannot be empty"));
    }
    if raw.contains('*') {
        return Err(InvalidDomainName::new(
            raw,
            "wildcards are not valid in exact hostnames",
        ));
    }

    let without_root_dot = strip_single_root_dot(raw);
    if without_root_dot.is_empty() {
        return Err(InvalidDomainName::new(raw, "hostname cannot be empty"));
    }
    if raw.starts_with('[')
        || raw.ends_with(']')
        || is_ip_literal(raw)
        || is_ip_literal(without_root_dot)
    {
        return Err(InvalidDomainName::new(
            raw,
            "IP literals are not DNS hostnames",
        ));
    }

    let ascii = Uts46::new()
        .to_ascii(
            without_root_dot.as_bytes(),
            AsciiDenyList::URL,
            Hyphens::CheckFirstLast,
            DnsLength::Verify,
        )
        .map_err(|_| InvalidDomainName::new(raw, "malformed IDNA or DNS label"))?;

    let normalized = ascii.into_owned();
    if !is_valid_ascii_dns_host(&normalized, true) {
        return Err(InvalidDomainName::new(
            raw,
            "hostname contains invalid DNS label characters or bounds",
        ));
    }
    Ok(normalized)
}

/// 🏷️ Normalizes a strict RFC 1123 DNS hostname (no wildcards, no underscores, no IP literals).
pub fn normalize_strict_domain_host(raw: &str) -> Result<String, InvalidDomainName> {
    let host = normalize_domain_host(raw)?;
    if host.contains('_') {
        return Err(InvalidDomainName::new(
            raw,
            "underscores are not valid in DNS hostnames here",
        ));
    }
    Ok(host)
}

/// 🃏 Normalizes an exact hostname or single leftmost wildcard (`*.例子.测试`) to lowercase
/// ASCII A-label form.
pub fn normalize_domain_pattern(raw: &str) -> Result<String, InvalidDomainName> {
    if let Some(base) = raw.strip_prefix("*.") {
        let base = normalize_domain_host(base)?;
        return Ok(format!("*.{base}"));
    }
    if raw.contains('*') {
        return Err(InvalidDomainName::new(
            raw,
            "only a single leftmost `*.` wildcard is supported",
        ));
    }
    normalize_domain_host(raw)
}

/// 🏠 Normalizes a site virtual-host selector (`ServerConfig::name` or `names`).
///
/// Catch-all labels (`_`, `*`, `:<port>`) and IP literals (`127.0.0.1`, `[::1]`) are
/// preserved; hostnames and `*.suffix` wildcards are converted to lowercase ASCII A-labels.
pub fn normalize_site_name(raw: &str) -> Result<String, InvalidDomainName> {
    if is_catch_all_site_name(raw) {
        return Ok(raw.to_string());
    }
    if is_ip_literal(raw) {
        return Ok(raw.to_ascii_lowercase());
    }
    normalize_domain_pattern(raw)
}

/// 🎯 Normalizes a `Matcher::Host` entry, preserving IP literals and normalizing exact or
/// `*.` wildcard hostnames.
pub fn normalize_host_matcher_entry(raw: &str) -> Result<String, InvalidDomainName> {
    if is_ip_literal(raw) {
        return Ok(raw.to_ascii_lowercase());
    }
    normalize_domain_pattern(raw)
}

/// 🏠 Whether `raw` selects a loopback or local-authority domain (or IP literal)
/// that defaults to Pingclair's internal certificate authority rather than public ACME.
///
/// Unicode U-labels (including fullwidth ASCII such as `例子.ｌｏｃａｌ`) are normalized
/// before inspecting the TLD so automatic-HTTPS policy agrees with canonical routing names.
pub fn is_local_https_host(raw: &str) -> bool {
    let canonical_storage;
    let candidate = if let Ok(normalized) = normalize_site_name(raw) {
        canonical_storage = normalized;
        canonical_storage.as_str()
    } else {
        raw.trim()
    };
    let trimmed = strip_single_root_dot(candidate);
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed.rsplit_once('.').is_some_and(|(_, tld)| {
            tld.eq_ignore_ascii_case("localhost")
                || tld.eq_ignore_ascii_case("local")
                || tld.eq_ignore_ascii_case("internal")
        })
        || is_ip_literal(trimmed)
}

/// 🔌 Normalizes an authority formatted as `host` or `host:port` (supporting
/// IPv4, IPv6, bracketed IPv6, and Unicode/ASCII hostnames).
pub fn normalize_host_or_hostport(authority: &str) -> Result<String, InvalidDomainName> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return Err(InvalidDomainName::new(
            authority,
            "hostname cannot be empty",
        ));
    }
    if is_ip_literal(trimmed) {
        return Ok(trimmed.to_ascii_lowercase());
    }
    if let Some(bracketed) = trimmed.strip_prefix('[') {
        let Some((host, after)) = bracketed.split_once(']') else {
            return Err(InvalidDomainName::new(authority, "malformed IPv6 host"));
        };
        if !is_ip_literal(host) {
            return Err(InvalidDomainName::new(authority, "malformed IPv6 host"));
        }
        return match after {
            "" => Ok(format!("[{}]", host.to_ascii_lowercase())),
            _ => match after.strip_prefix(':') {
                Some(port)
                    if !port.is_empty()
                        && port.bytes().all(|byte| byte.is_ascii_digit())
                        && port.parse::<u16>().is_ok() =>
                {
                    Ok(format!("[{}]:{port}", host.to_ascii_lowercase()))
                }
                _ => Err(InvalidDomainName::new(authority, "invalid host port")),
            },
        };
    }
    if trimmed.matches(':').count() > 1 {
        return Err(InvalidDomainName::new(
            authority,
            "unbracketed IPv6 or extra colon in host",
        ));
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if port.is_empty()
            || !port.bytes().all(|byte| byte.is_ascii_digit())
            || port.parse::<u16>().is_err()
        {
            return Err(InvalidDomainName::new(authority, "invalid host port"));
        }
        if host.is_empty() {
            return Err(InvalidDomainName::new(
                authority,
                "hostname cannot be empty",
            ));
        }
        if is_ip_literal(host) {
            return Ok(format!("{}:{port}", host.to_ascii_lowercase()));
        }
        let normalized_host = normalize_domain_host(host)?;
        return Ok(format!("{normalized_host}:{port}"));
    }
    normalize_domain_host(trimmed)
}

fn strip_default_origin_port(scheme: &str, authority: &str) -> String {
    let normalized = match (
        scheme,
        authority.strip_suffix(":80"),
        authority.strip_suffix(":443"),
    ) {
        ("http://", Some(host), _) => host,
        ("https://", _, Some(host)) => host,
        _ => authority,
    };
    format!("{scheme}{normalized}")
}

fn normalize_origin_internal(
    raw: &str,
    require_scheme: bool,
    allow_trailing_slash: bool,
) -> Result<String, InvalidDomainName> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(InvalidDomainName::new(raw, "origin cannot be empty"));
    }
    let (scheme, rest) = if trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
    {
        ("http://", &trimmed[7..])
    } else if trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        ("https://", &trimmed[8..])
    } else if trimmed.contains("://") {
        return Err(InvalidDomainName::new(
            raw,
            "only http:// and https:// origin schemes are supported",
        ));
    } else if require_scheme {
        return Err(InvalidDomainName::new(
            raw,
            "origin must include an http:// or https:// scheme",
        ));
    } else {
        ("", trimmed)
    };

    let authority = if allow_trailing_slash && !scheme.is_empty() {
        rest.strip_suffix('/').unwrap_or(rest)
    } else {
        rest
    };
    if authority.is_empty()
        || authority.contains(['/', '?', '#', '@'])
        || authority
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err(InvalidDomainName::new(
            raw,
            "origin contains invalid authority, path, or control characters",
        ));
    }
    let normalized_authority = normalize_host_or_hostport(authority)?;
    Ok(strip_default_origin_port(scheme, &normalized_authority))
}

/// 🌐 Normalizes one CORS `allowed_origins` entry (`*`, `null`, or `http(s)://host[:port]`),
/// stripping explicit default ports (`:80` / `:443`) so it matches browser `Origin` headers.
pub fn normalize_cors_origin(raw: &str) -> Result<String, InvalidDomainName> {
    let trimmed = raw.trim();
    if trimmed == "*" {
        return Ok("*".to_string());
    }
    if trimmed.eq_ignore_ascii_case("null") {
        return Ok("null".to_string());
    }
    normalize_origin_internal(trimmed, true, false)
}

/// 🛡️ Normalizes one Admin API `origins` entry (`http(s)://host[:port][/]` or `host[:port]`).
pub fn normalize_admin_origin(raw: &str) -> Result<String, InvalidDomainName> {
    normalize_origin_internal(raw, false, true)
}

fn is_valid_ascii_dns_host(host: &str, allow_underscores: bool) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        bytes.iter().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || *byte == b'-'
                || (allow_underscores && *byte == b'_')
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_unicode_domains_and_wildcards_to_lowercase_a_labels() {
        assert_eq!(
            normalize_domain_host("例子.测试").unwrap(),
            "xn--fsqu00a.xn--0zwm56d"
        );
        assert_eq!(
            normalize_domain_host("例え.テスト").unwrap(),
            "xn--r8jz45g.xn--zckzah"
        );
        assert_eq!(
            normalize_domain_host("실례.테스트").unwrap(),
            "xn--9n2bp8q.xn--9t4b11yi5a"
        );
        assert_eq!(
            normalize_domain_host("例子.测试.").unwrap(),
            "xn--fsqu00a.xn--0zwm56d"
        );
        assert_eq!(
            normalize_domain_host("例子。测试。").unwrap(),
            "xn--fsqu00a.xn--0zwm56d"
        );
        assert_eq!(
            normalize_domain_pattern("*.例子.测试").unwrap(),
            "*.xn--fsqu00a.xn--0zwm56d"
        );
        assert_eq!(
            normalize_domain_host("XN--FSQU00A.xn--0zwm56d").unwrap(),
            "xn--fsqu00a.xn--0zwm56d"
        );
        assert_eq!(
            normalize_domain_host("_acme-challenge.例子.测试").unwrap(),
            "_acme-challenge.xn--fsqu00a.xn--0zwm56d"
        );
        assert_eq!(normalize_site_name("_").unwrap(), "_");
        assert_eq!(normalize_site_name("*").unwrap(), "*");
        assert_eq!(normalize_site_name(":443").unwrap(), ":443");
        assert_eq!(normalize_site_name("[::1]").unwrap(), "[::1]");
        assert_eq!(normalize_site_name("127.0.0.1").unwrap(), "127.0.0.1");
    }

    #[test]
    fn rejects_malformed_idna_labels_and_invalid_hostnames() {
        for invalid in [
            "",
            ".",
            "..",
            "not a hostname",
            "example.com..",
            "例子..测试",
            "例子.测试..",
            "例子。测试。。",
            ".例子.测试",
            "-例子.测试",
            "例子-.测试",
            "-bad.test",
            "bad-.test",
            "xn--",
            "xn--!",
            "{sni}",
            "127.0.0.1",
            "[::1]",
            "*",
            "*.",
            "foo.*.例子.测试",
            "*.*.例子.测试",
        ] {
            assert!(
                normalize_domain_host(invalid).is_err(),
                "`{invalid}` must be rejected as an exact DNS host"
            );
        }

        for invalid_pattern in ["*", "*.", "a.*.例子.测试", "*.*.例子.测试", "*.127.0.0.1"]
        {
            assert!(
                normalize_domain_pattern(invalid_pattern).is_err(),
                "`{invalid_pattern}` must be rejected as a domain pattern"
            );
        }
    }

    #[test]
    fn strict_host_rejects_underscores() {
        assert!(normalize_strict_domain_host("under_score.例子.测试").is_err());
        assert_eq!(
            normalize_strict_domain_host("后端.例子.测试").unwrap(),
            "xn--fqrs81g.xn--fsqu00a.xn--0zwm56d"
        );
    }

    #[test]
    fn local_https_host_normalizes_fullwidth_and_unicode_domains() {
        for local in [
            "localhost",
            "Ｌｏｃａｌｈｏｓｔ",
            "app.localhost",
            "例子.ｌｏｃａｌｈｏｓｔ",
            "例子.ｌｏｃａｌ",
            "*.例子.ｌｏｃａｌ",
            "测试.ｉｎｔｅｒｎａｌ",
            "127.0.0.1",
            "[::1]",
        ] {
            assert!(is_local_https_host(local), "{local} should use internal CA");
        }
        for public in ["例子.测试", "app.example.com", "*.例子.测试"] {
            assert!(!is_local_https_host(public), "{public} should not be local");
        }
    }

    #[test]
    fn host_or_hostport_and_origins_normalize_and_fail_closed() {
        assert_eq!(
            normalize_host_or_hostport("后端.例子.测试:8443").unwrap(),
            "xn--fqrs81g.xn--fsqu00a.xn--0zwm56d:8443"
        );
        assert_eq!(
            normalize_host_or_hostport("[::1]:8443").unwrap(),
            "[::1]:8443"
        );
        assert!(normalize_host_or_hostport(":8080").is_err());
        assert!(normalize_host_or_hostport("xn--!").is_err());
        assert!(normalize_host_or_hostport("例子.测试:99999").is_err());

        assert_eq!(normalize_cors_origin("*").unwrap(), "*");
        assert_eq!(normalize_cors_origin("null").unwrap(), "null");
        assert_eq!(normalize_cors_origin("NULL").unwrap(), "null");
        assert_eq!(
            normalize_cors_origin("HTTPS://例子.测试:8443").unwrap(),
            "https://xn--fsqu00a.xn--0zwm56d:8443"
        );
        assert_eq!(
            normalize_cors_origin("https://例子.测试:443").unwrap(),
            "https://xn--fsqu00a.xn--0zwm56d"
        );
        assert_eq!(
            normalize_cors_origin("http://例子.测试:80").unwrap(),
            "http://xn--fsqu00a.xn--0zwm56d"
        );
        assert!(normalize_cors_origin("例子.测试").is_err());
        assert!(normalize_cors_origin("app.example.com").is_err());
        assert!(normalize_cors_origin("https://xn--!").is_err());
        assert!(normalize_cors_origin("https://例子.测试/path").is_err());
        assert!(normalize_cors_origin("ftp://例子.测试").is_err());

        assert_eq!(
            normalize_admin_origin("http://例子.测试:2019/").unwrap(),
            "http://xn--fsqu00a.xn--0zwm56d:2019"
        );
        assert_eq!(
            normalize_admin_origin("https://例子.测试:443").unwrap(),
            "https://xn--fsqu00a.xn--0zwm56d"
        );
        assert_eq!(
            normalize_admin_origin("例子.测试:2019").unwrap(),
            "xn--fsqu00a.xn--0zwm56d:2019"
        );
        assert!(normalize_admin_origin("*").is_err());
        assert!(normalize_admin_origin("例子..测试").is_err());
    }
}
