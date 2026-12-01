// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔐 Whether one listener address speaks TLS, decided in one place.
//!
//! The same bytes on a socket are either an HTTP request or a TLS
//! ClientHello, so every reader that asks "is this listener encrypted?" has to
//! get the same answer: the runtime that installs the acceptor, the reload
//! path that rebuilds a listener, and the validator that refuses a
//! configuration before either of them runs. When the validator and the
//! runtime each carried their own copy of this rule, the validator could pass
//! a socket the runtime then opened differently.
//!
//! The rule, in priority order:
//!
//! 1. 📴 An address the site declared plaintext (an `http://` address, or
//!    `tls off`) is plaintext.
//! 2. 🛡️ The HTTP port is plaintext even beside a `tls` block: ACME's HTTP-01
//!    probe arrives in the clear and would fail a TLS handshake.
//! 3. 🔐 Otherwise a `tls` block, the HTTPS port, or 8443 (the legacy
//!    convention) means TLS.
//!
//! 📌 Load path only — validation, startup and reload. Nothing here runs per
//! request.

use super::{ServerConfig, normalize_listen_addr};

/// 🔒 The port browsers and clients assume is HTTPS, whatever `https_port`
/// says. Plaintext here is refused even when `https_port` names another port.
pub const CONVENTIONAL_HTTPS_PORT: u16 = 443;

/// 🔢 The port of a listen address, `None` when it does not spell one.
pub fn listen_port(address: &str) -> Option<u16> {
    address
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
}

/// 🌐 Whether `name` is a DNS hostname or `*.suffix` wildcard eligible for
/// public ACME (`Identifier::Dns`) certificate issuance.
///
/// Rejects catch-all spellings (`_`, `*`, `:port`), IP literals, `localhost`
/// and `.localhost` (RFC 6761 §6.3), bare single-label names, trailing/leading/
/// empty labels (`example.com..`, `.example.com`, `a..b`), invalid label
/// characters, all-numeric top-level labels, and malformed wildcards (`*`,
/// `*.`, `*.com`, `a.*.b`).
pub fn is_valid_public_issuance_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    // 🌍 Support Unicode U-labels passed directly before config normalization,
    // while still refusing trailing root dots (like `example.com.`) on raw
    // subject checks and rejecting malformed punycode `xn--...` labels.
    let base = name.strip_prefix("*.").unwrap_or(name);
    let has_punycode_label = base.split('.').any(|label| {
        label
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case("xn--"))
    });
    let canonical_storage;
    let candidate = if !name.is_ascii() || has_punycode_label {
        if name.ends_with(['.', '\u{3002}', '\u{FF0E}', '\u{FF61}']) {
            return false;
        }
        let Ok(ascii) = super::domain::normalize_domain_pattern(name) else {
            return false;
        };
        canonical_storage = ascii;
        canonical_storage.as_str()
    } else {
        name
    };
    if candidate.is_empty() || candidate.len() > 253 {
        return false;
    }
    // 🃏 At most one leftmost `*.` wildcard prefix is valid for a TLS subject.
    let host = match candidate.strip_prefix("*.") {
        Some(rest) => rest,
        None => candidate,
    };
    if host.is_empty() || host.contains('*') {
        return false;
    }
    // 🚫 ACME uses `Identifier::Dns`, so IPv4/IPv6 literals never qualify.
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if host.starts_with('[') || unbracketed.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    // 🚫 Public CAs cannot issue for reserved `.localhost` names (RFC 6761).
    if host.eq_ignore_ascii_case("localhost")
        || host
            .as_bytes()
            .get(host.len().saturating_sub(".localhost".len())..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(b".localhost"))
    {
        return false;
    }
    // 🏷️ Require at least two non-empty RFC 1123 labels so bare single-label
    // names, `*.tld` wildcards, and empty labels (`example.com..`) are refused.
    let mut label_count = 0usize;
    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric()
            || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
            || !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
        label_count += 1;
        last_label = label;
    }
    label_count >= 2 && !last_label.bytes().all(|b| b.is_ascii_digit())
}

/// 🌐 Whether `name` is a catch-all routing label (`_`, `*`, or `:<port>`
/// with a non-zero `u16` port) that does not name a certificate subject.
pub fn is_catch_all_site_name(name: &str) -> bool {
    matches!(name, "_" | "*")
        || name.strip_prefix(':').is_some_and(|port| {
            !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|port| port != 0)
        })
}

/// 🌐 Checks every address of an automatic-public-TLS site: every non-catch-all
/// subject must be a valid public DNS name, and at least one concrete subject
/// must be present.
///
/// Returns `Err(Some(invalid_name))` for the first non-catch-all name that does
/// not qualify, or `Err(None)` when no concrete subject exists at all.
pub fn validate_public_issuance_names(names: &[String]) -> Result<(), Option<&str>> {
    let mut valid_count = 0usize;
    for name in names {
        if is_catch_all_site_name(name) {
            continue;
        }
        if !is_valid_public_issuance_name(name) {
            return Err(Some(name.as_str()));
        }
        valid_count += 1;
    }
    if valid_count == 0 { Err(None) } else { Ok(()) }
}

impl ServerConfig {
    /// 🏠 Every name this site answers to: `names` when populated, or `name`
    /// as a one-element fallback when `names` is empty.
    pub fn site_names(&self) -> &[String] {
        if self.names.is_empty() {
            self.name.as_slice()
        } else {
            &self.names
        }
    }

    /// 🔐 Whether this site expects TLS on `address`; see the module rule.
    pub fn requires_tls_on(&self, address: &str, http_port: u16, https_port: u16) -> bool {
        let normalized = normalize_listen_addr(address);
        if self
            .plaintext_listen
            .iter()
            .any(|declared| normalize_listen_addr(declared) == normalized)
        {
            return false;
        }
        let port = listen_port(&normalized);
        if port == Some(http_port) {
            return false;
        }
        self.tls.is_some() || port.is_some_and(|port| port == https_port || port == 8443)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 🔐 A `tls` block enables TLS on any port; the HTTPS port and 8443
    /// imply it without one.
    #[test]
    fn explicit_tls_enables_a_nonstandard_https_listener() {
        let config = ServerConfig {
            listen: vec!["127.0.0.1:21209".to_string()],
            tls: Some(Default::default()),
            ..Default::default()
        };
        assert!(config.requires_tls_on("127.0.0.1:21209", 80, 443));

        let plain = ServerConfig::default();
        assert!(!plain.requires_tls_on("127.0.0.1:21209", 80, 443));
        assert!(plain.requires_tls_on("[::]:443", 80, 443));
        assert!(plain.requires_tls_on("[::]:8443", 80, 443));
    }

    /// 📴 Explicit plaintext policy wins over every port and TLS heuristic.
    #[test]
    fn explicit_http_and_tls_off_listeners_stay_plaintext() {
        let explicit_http = ServerConfig {
            listen: vec!["127.0.0.1:21209".to_string()],
            plaintext_listen: vec!["127.0.0.1:21209".to_string()],
            tls: Some(Default::default()),
            ..Default::default()
        };
        assert!(!explicit_http.requires_tls_on("127.0.0.1:21209", 80, 21209));

        let tls_off = ServerConfig {
            listen: vec!["[::]:443".to_string()],
            plaintext_listen: vec![":443".to_string()],
            ..Default::default()
        };
        assert!(!tls_off.requires_tls_on("[::]:443", 80, 443));
    }

    /// 🚫 A `tls` block must not drag port 80 into TLS along with it.
    ///
    /// `example.com { listen :80  listen :443  tls auto }` is the config anyone
    /// writes first, and it used to make port 80 a TLS listener. Let's Encrypt
    /// then sent its plaintext HTTP-01 probe into a TLS handshake, the listener
    /// logged `[HTTP_REQUEST]`, and the order failed — automatic HTTPS could
    /// never obtain the certificate it was trying to install.
    #[test]
    fn port_80_stays_plaintext_even_with_an_explicit_tls_block() {
        let config = ServerConfig {
            listen: vec!["[::]:80".to_string(), "[::]:443".to_string()],
            tls: Some(Default::default()),
            ..Default::default()
        };

        assert!(
            !config.requires_tls_on("[::]:80", 80, 443),
            "ACME HTTP-01 validation is plaintext on port 80 and must reach the proxy"
        );
        assert!(
            config.requires_tls_on("[::]:443", 80, 443),
            "the TLS block must still apply to the HTTPS listener"
        );
    }

    /// 🌐 Public issuance accepts multi-label DNS names and `*.domain.tld`
    /// wildcards while rejecting IPs, `localhost`, empty labels, and noise.
    #[test]
    fn public_issuance_name_requires_valid_public_dns_subject() {
        for valid in [
            "app.example.com",
            "*.example.com",
            "xn--bcher-kva.example",
            "a-1.sub.example.test",
            "例子.测试",
            "*.例子.测试",
            "例え.テスト",
            "실례.테스트",
        ] {
            assert!(
                is_valid_public_issuance_name(valid),
                "{valid} should be accepted"
            );
        }

        for invalid in [
            "",
            "_",
            "*",
            ":443",
            "not a hostname",
            "127.0.0.1",
            "::1",
            "[::1]",
            "127.0.0.999",
            "localhost",
            "app.localhost",
            "*.localhost",
            "*.LOCALHOST",
            "example.com..",
            "example.com.",
            ".example.com",
            "example..com",
            "*.com",
            "intranet",
            "a.*.example.com",
            "-bad.example.com",
            "bad-.example.com",
            "under_score.example.com",
            "例子..测试",
            "例子.测试.",
            "-例子.测试",
            "xn--!",
        ] {
            assert!(
                !is_valid_public_issuance_name(invalid),
                "{invalid} should be rejected"
            );
        }
    }

    /// 🎭 Every non-catch-all name on a site must qualify: one valid name must
    /// not hide an invalid sibling subject, while explicit catch-alls (`_`,
    /// `*`, `:port`) stay exempt when paired with a valid concrete subject.
    #[test]
    fn public_issuance_names_refuses_mixed_valid_and_invalid_subjects() {
        assert_eq!(
            validate_public_issuance_names(&["example.com".into(), "www.example.com".into()]),
            Ok(())
        );
        assert_eq!(
            validate_public_issuance_names(&["example.com".into(), "_".into(), ":443".into()]),
            Ok(())
        );
        assert_eq!(
            validate_public_issuance_names(&["example.com".into(), "example.com..".into()]),
            Err(Some("example.com.."))
        );
        assert_eq!(
            validate_public_issuance_names(&["example.com".into(), "localhost".into()]),
            Err(Some("localhost"))
        );
        assert_eq!(
            validate_public_issuance_names(&["example.com".into(), "".into()]),
            Err(Some(""))
        );
        // 🚪 Only genuine `:<u16-port>` labels (1..=65535) qualify as colon
        // catch-alls; IPv6 literals and invalid ports must be rejected.
        for bad_colon in ["::1", ":not-a-port", ":65536", ":0", ":+443", ":"] {
            assert!(
                !is_catch_all_site_name(bad_colon),
                "`{bad_colon}` must not be treated as a catch-all port"
            );
            assert_eq!(
                validate_public_issuance_names(&["example.com".into(), bad_colon.into()]),
                Err(Some(bad_colon)),
                "`{bad_colon}` paired with a valid host must still be refused"
            );
        }
        assert_eq!(
            validate_public_issuance_names(&["_".into(), ":443".into()]),
            Err(None)
        );
    }
}
