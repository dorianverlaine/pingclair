// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! API authentication

use std::net::IpAddr;

/// API key authentication
pub struct ApiKeyAuth {
    key: String,
}

impl ApiKeyAuth {
    /// Create new API key auth
    pub fn new(key: impl Into<String>) -> Self {
        Self { key: key.into() }
    }

    /// 🔐 Validates a presented API key in constant time with respect to its
    /// contents.
    ///
    /// 🤡 The previous implementation was commented `Constant-time comparison`
    /// and was not one: `.all()` short-circuits, so it returned as soon as two
    /// bytes differed and the time it took revealed how many leading bytes were
    /// right. That is the classic way a secret is recovered one byte at a time,
    /// and the comment was the worst part — it told the next reader the property
    /// had been handled, so nobody looked.
    ///
    /// `subtle::ConstantTimeEq` reads every byte whatever it finds. Length is
    /// still compared normally, by `subtle` itself: a key's length is not the
    /// secret, and no implementation hides it.
    pub fn validate(&self, provided: &str) -> bool {
        use subtle::ConstantTimeEq as _;

        self.key.as_bytes().ct_eq(provided.as_bytes()).into()
    }
}

/// Outcome of an admin API authentication check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthDecision {
    /// The request is allowed to proceed.
    Allowed,
    /// The request must be rejected with 401 Unauthorized.
    Unauthorized,
    /// The request must be rejected with 403 Forbidden.
    Forbidden,
}

/// Decide whether a request may access the admin API.
///
/// When an API key is configured, the request must present it as an
/// `Authorization: Bearer <key>` header. When no key is configured, only
/// loopback clients are allowed, so local operations keep working while
/// remote access to the unauthenticated API is refused.
pub fn authorize(
    key: Option<&ApiKeyAuth>,
    authorization: Option<&str>,
    peer: IpAddr,
) -> AuthDecision {
    match key {
        Some(auth) => match authorization.and_then(|h| h.strip_prefix("Bearer ")) {
            Some(provided) if auth.validate(provided) => AuthDecision::Allowed,
            _ => AuthDecision::Unauthorized,
        },
        None => {
            if peer.is_loopback() {
                AuthDecision::Allowed
            } else {
                AuthDecision::Forbidden
            }
        }
    }
}

/// 🌐 Policy for which browser origins may reach the admin API.
#[derive(Debug, Clone, Default)]
pub struct OriginPolicy {
    /// Allowed `Origin`/`Host` values. Empty means "only the listen address".
    pub allowed: Vec<String>,
    /// Apply the check even to loopback callers.
    pub enforce: bool,
    /// The address this admin server is bound to, always allowed.
    pub listen: String,
}

/// 🛡️ Decides whether a request's `Origin` may talk to the admin API.
///
/// **Why this check exists at all.** The admin API can replace the entire
/// running configuration. A page on any website could otherwise `fetch()` a new
/// config into a developer's locally-bound admin endpoint, and the only thing
/// stopping it would be that the attacker had to guess the port. Browsers send
/// `Origin` on exactly those cross-site requests, so refusing unknown ones
/// closes the hole.
///
/// **Why a request with no `Origin` is allowed by default.** `curl` and
/// `systemctl` send none, and browsers do not send one for same-origin
/// navigation. Refusing those would break every command-line use for no gain,
/// since the attack being prevented is specifically a *browser* one. An
/// operator who wants the stricter rule sets `enforce_origin`.
pub fn origin_allowed(policy: &OriginPolicy, origin: Option<&str>, peer: IpAddr) -> bool {
    let Some(origin) = origin else {
        // 🚪 No Origin header: a non-browser caller, unless enforcement is on.
        return !policy.enforce;
    };

    // 🧹 Compare hosts, not full URLs: `http://x:2019` and `https://x:2019`
    // name the same admin endpoint, and an operator writing `origins x:2019`
    // means both.
    let host_of = |value: &str| -> String {
        value
            .trim()
            .trim_start_matches("http://")
            .trim_start_matches("https://")
            .trim_end_matches('/')
            .to_ascii_lowercase()
    };
    let candidate = host_of(origin);

    if host_of(&policy.listen) == candidate {
        return true;
    }
    if policy.allowed.iter().any(|a| host_of(a) == candidate) {
        return true;
    }
    // 🏠 Loopback origins are permitted unless enforcement is on, matching
    // Caddy: the endpoint is bound to loopback in the common case anyway.
    if !policy.enforce {
        let bare = candidate.split(':').next().unwrap_or_default();
        if bare == "localhost" || bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()) {
            return true;
        }
    }
    let _ = peer;
    false
}

/// 🏠 Decides whether a request may address the Admin listener by its `Host`.
///
/// The Admin API is localhost-bound by default, and a browser is the one
/// client that can be made to send a request to localhost by a page on another
/// origin. `Origin` catches a cross-origin `fetch`, but a DNS-rebinding page is
/// *same-origin* after the rebind and sends no `Origin` at all. Caddy checks
/// the `Host` for exactly this reason; without the check, the rebinding page
/// can read `/config` (masked, but still internal topology, and any field the
/// redaction predicate misses).
///
/// A wildcard listener (`:2019`, `0.0.0.0:2019`, `[::]:2019`) has no specific
/// host to match, so it accepts only loopback names and explicitly allowed
/// origins rather than trusting any `Host` header.
pub fn host_allowed(policy: &OriginPolicy, host: Option<&str>) -> bool {
    let Some(host) = host else {
        return false;
    };
    let candidate = host_without_port(host);
    if candidate.is_empty() {
        return false;
    }
    let listen = host_without_port(&policy.listen);
    // 🛡️ Wildcard binds (`:2019`, `0.0.0.0:2019`, `[::]:2019`) never admit
    // arbitrary `Host` headers; otherwise a DNS-rebinding page reaches the
    // Admin API with no `Origin`. Allow loopback names and configured origins.
    if is_wildcard_listen(&listen) {
        return is_loopback_name(&candidate)
            || policy
                .allowed
                .iter()
                .any(|allowed| host_without_port(allowed).eq_ignore_ascii_case(&candidate));
    }
    if listen.eq_ignore_ascii_case(&candidate) {
        return true;
    }
    // 🔁 `admin 127.0.0.1:2019` is also reached as `localhost:2019` by a
    // browser, and vice versa. Both are loopback names for the same socket.
    if is_loopback_name(&listen) && is_loopback_name(&candidate) {
        return true;
    }
    policy
        .allowed
        .iter()
        .any(|allowed| host_without_port(allowed).eq_ignore_ascii_case(&candidate))
}

fn is_wildcard_listen(listen: &str) -> bool {
    listen.is_empty()
        || listen
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_unspecified())
}

/// 🔤 Lowercased host part of an authority or URL, without a port.
fn host_without_port(value: &str) -> String {
    let value = value
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/');
    let host = if let Some(bracketed) = value.strip_prefix('[') {
        bracketed
            .split_once(']')
            .map_or(bracketed, |(host, _)| host)
    } else if value.bytes().filter(|byte| *byte == b':').count() > 1 {
        value
    } else {
        value
            .rsplit_once(':')
            .filter(|(_, port)| port.is_empty() || port.bytes().all(|byte| byte.is_ascii_digit()))
            .map_or(value, |(host, _)| host)
    };
    host.to_ascii_lowercase()
}

fn is_loopback_name(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// 🔐 The comparison must not stop at the first differing byte.
    ///
    /// ⚠️ What this test proves is behaviour, not timing. It cannot show that the
    /// comparison is constant-time — a timing assertion would be flaky on a
    /// shared runner and worthless anyway. The constant-time property comes from
    /// `subtle::ConstantTimeEq`; this test only guards the answers, so that
    /// switching to it did not quietly break authentication.
    ///
    /// 🤡 The comment above the old implementation said `constant-time` while the
    /// implementation was `.all()`, which short-circuits. A comment claiming a
    /// security property the code does not have is worse than no comment: it stops
    /// the next reader from checking.
    #[test]
    fn key_validation_answers_correctly_at_every_length() {
        let auth = ApiKeyAuth::new("s3cret-token");

        assert!(auth.validate("s3cret-token"));
        // 🎯 Differs at the first byte, the last byte, and in length — the three
        // shapes a short-circuiting comparison treats differently.
        assert!(!auth.validate("X3cret-token"));
        assert!(!auth.validate("s3cret-tokeX"));
        assert!(!auth.validate("s3cret-toke"));
        assert!(!auth.validate("s3cret-tokenn"));
        assert!(!auth.validate(""));
        assert!(!auth.validate("completely different and longer"));
    }

    /// 🔐 An empty configured key matches only an empty presentation — it must not
    /// become a key that matches everything.
    #[test]
    fn an_empty_configured_key_does_not_match_everything() {
        let auth = ApiKeyAuth::new("");
        assert!(!auth.validate("anything"));
        assert!(auth.validate(""));
    }

    fn policy(allowed: &[&str], enforce: bool) -> OriginPolicy {
        OriginPolicy {
            allowed: allowed.iter().map(|s| (*s).to_string()).collect(),
            enforce,
            listen: "127.0.0.1:2019".to_string(),
        }
    }

    /// 🛡️ The attack this exists to stop: a page on some other site posting a
    /// new configuration into a locally-bound admin endpoint.
    #[test]
    fn an_unknown_browser_origin_is_refused() {
        assert!(!origin_allowed(
            &policy(&[], false),
            Some("https://evil.example"),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        ));
    }

    /// 🚪 curl and systemctl send no Origin, and must keep working.
    #[test]
    fn a_request_without_an_origin_is_allowed_by_default() {
        assert!(origin_allowed(
            &policy(&[], false),
            None,
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        ));
    }

    /// 🛡️ …unless the operator asked for the stricter rule.
    #[test]
    fn enforce_origin_refuses_a_request_without_one() {
        assert!(!origin_allowed(
            &policy(&[], true),
            None,
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        ));
    }

    #[test]
    fn a_named_origin_is_allowed_whatever_its_scheme() {
        let p = policy(&["admin.example.com"], true);
        for origin in ["http://admin.example.com", "https://admin.example.com"] {
            assert!(
                origin_allowed(&p, Some(origin), IpAddr::V4(Ipv4Addr::LOCALHOST)),
                "{origin} should be allowed"
            );
        }
    }

    /// 🏠 The endpoint's own address always works, or the admin UI could not
    /// talk to the server hosting it.
    #[test]
    fn the_listen_address_is_always_allowed() {
        assert!(origin_allowed(
            &policy(&[], true),
            Some("http://127.0.0.1:2019"),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        ));
    }

    /// 🚫 A prefix must not satisfy the check: `evil.com` must not be admitted
    /// by an allow list containing `admin.evil.com.attacker.net`, nor the
    /// reverse.
    #[test]
    fn origins_match_whole_hosts_not_prefixes() {
        let p = policy(&["admin.example.com"], true);
        assert!(!origin_allowed(
            &p,
            Some("https://admin.example.com.attacker.net"),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        ));
    }

    const KEY: &str = "s3cret-admin-key";

    #[test]
    fn correct_key_is_allowed() {
        let auth = ApiKeyAuth::new(KEY);
        let decision = authorize(
            Some(&auth),
            Some("Bearer s3cret-admin-key"),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        );
        assert_eq!(decision, AuthDecision::Allowed);
    }

    #[test]
    fn wrong_key_is_unauthorized() {
        let auth = ApiKeyAuth::new(KEY);
        let decision = authorize(
            Some(&auth),
            Some("Bearer wrong-key"),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        );
        assert_eq!(decision, AuthDecision::Unauthorized);
    }

    #[test]
    fn missing_header_is_unauthorized() {
        let auth = ApiKeyAuth::new(KEY);
        let decision = authorize(Some(&auth), None, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(decision, AuthDecision::Unauthorized);
    }

    #[test]
    fn keyless_loopback_is_allowed() {
        let v4 = authorize(None, None, IpAddr::V4(Ipv4Addr::LOCALHOST));
        let v6 = authorize(None, None, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(v4, AuthDecision::Allowed);
        assert_eq!(v6, AuthDecision::Allowed);
    }

    #[test]
    fn admin_host_must_match_the_listener_or_an_allowed_origin() {
        let policy = OriginPolicy {
            allowed: vec!["https://admin.example.com".to_string()],
            enforce: false,
            listen: "127.0.0.1:2019".to_string(),
        };
        for host in [
            "127.0.0.1:2019",
            "localhost:2019",
            "admin.example.com",
            "admin.example.com:8443",
        ] {
            assert!(
                host_allowed(&policy, Some(host)),
                "{host} should be allowed"
            );
        }
        for host in ["evil.example:2019", "127.0.0.1.evil.example:2019", ""] {
            assert!(
                !host_allowed(&policy, Some(host)),
                "{host} should be refused"
            );
        }
        assert!(!host_allowed(&policy, None), "a missing Host is refused");
    }

    #[test]
    fn wildcard_admin_listener_rejects_arbitrary_host_headers() {
        for listen in [":2019", "0.0.0.0:2019", "[::]:2019"] {
            let policy = OriginPolicy {
                allowed: vec!["https://admin.example.com".to_string()],
                enforce: false,
                listen: listen.to_string(),
            };
            for host in [
                "localhost:2019",
                "LOCALHOST:2019",
                "127.0.0.1:2019",
                "[::1]:2019",
                "admin.example.com",
                "admin.example.com:2019",
            ] {
                assert!(
                    host_allowed(&policy, Some(host)),
                    "listen={listen} should allow {host}"
                );
            }
            for host in [
                "evil.example:2019",
                "127.0.0.1.evil.example:2019",
                "0.0.0.0:2019",
                "[::]:2019",
                "",
            ] {
                assert!(
                    !host_allowed(&policy, Some(host)),
                    "listen={listen} should refuse {host}"
                );
            }
            assert!(
                !host_allowed(&policy, None),
                "listen={listen} should refuse a missing Host"
            );
        }
    }

    #[test]
    fn keyless_remote_is_forbidden() {
        let decision = authorize(None, None, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)));
        assert_eq!(decision, AuthDecision::Forbidden);
    }
}
