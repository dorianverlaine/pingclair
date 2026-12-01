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
}
