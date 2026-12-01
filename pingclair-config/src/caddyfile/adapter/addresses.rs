// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

use super::AdapterError;
use crate::caddyfile::parser::ast::*;

/// 🏠 Whether a site name is a localhost-style host or an IP literal, which
/// Caddy serves over HTTPS with a locally-trusted certificate by default.
pub(super) fn is_local_https_default(name: &str) -> bool {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.eq_ignore_ascii_case("localhost") || tld.eq_ignore_ascii_case("local") || tld.eq_ignore_ascii_case("internal"))
        // 🔐 Site names keep IPv6 brackets (`[::1]`), and an IP literal is one
        // with or without them; checking only the bare form served
        // `https://[::1]` without TLS.
        || is_ip_literal(name)
}

/// 🚫 Rejects a site address that cannot mean anything, before it becomes a
/// listener nobody can reach.
///
/// These three were accepted silently until 2026-08-05, and the reason they
/// went unnoticed is worth keeping: the format's own corpus tests all three,
/// and every one of those tests was **passing** — for the wrong reason. Each
/// fixture writes the bad address in the braceless form, so the file was being
/// refused by a misclassification one layer up rather than by any check on the
/// address. Fixing the misclassification is what made them visible.
///
/// 📌 Port `0` is deliberately not rejected: it means "let the operating system
/// choose", which is a real thing to ask for.
pub(super) fn reject_impossible_address(addr: &str) -> Result<(), AdapterError> {
    if let Some((scheme, _)) = addr.split_once("://") {
        match scheme {
            "http" | "https" => {}
            // 🌐 A browser speaks `ws://` over an ordinary HTTP listener, so
            // there is nothing for a server to bind: naming it here is a
            // misunderstanding worth correcting rather than a feature to add.
            "ws" | "wss" => {
                return Err(AdapterError::InvalidArgument(
                    "site address".into(),
                    format!(
                        "the scheme `{scheme}://` only exists in browsers; a server \
                         listens with `http://` or `https://`"
                    ),
                ));
            }
            other => {
                return Err(AdapterError::InvalidArgument(
                    "site address".into(),
                    format!("unsupported URL scheme `{other}://`"),
                ));
            }
        }
    }

    // 🔢 A port above 65535 does not exist. Left alone it parsed to `None` and
    // the site quietly became a bare hostname with no listener at all.
    let bare = addr
        .strip_prefix("https://")
        .or_else(|| addr.strip_prefix("http://"))
        .unwrap_or(addr);
    // 🚫 A bracket opens an IPv6 literal, and only a closing bracket and an
    // optional `:port` may follow it. Anything else used to parse to no
    // address at all, which made the site the unnamed catch-all for every
    // Host on the listener; refusing it fails closed instead.
    if let Some(literal) = bare.strip_prefix('[') {
        let well_formed = literal.split_once(']').is_some_and(|(host, after)| {
            // 📌 A zone (`%eth0`) is let through so the unsupported-feature
            // check can name it, rather than calling it malformed here.
            (host.contains('%') || host.parse::<std::net::Ipv6Addr>().is_ok())
                && (after.is_empty() || after.starts_with(':'))
        });
        if !well_formed {
            return Err(AdapterError::InvalidArgument(
                "site address".into(),
                format!("`{addr}` is not a bracketed IPv6 address such as `[::1]` or `[::1]:8080`"),
            ));
        }
    }

    let after_bracket = bare.rfind(']').map_or(bare, |i| &bare[i..]);
    if let Some((_, port)) = after_bracket.rsplit_once(':')
        && !port.is_empty()
        && port.chars().all(|c| c.is_ascii_digit())
        && port.parse::<u16>().is_err()
    {
        return Err(AdapterError::InvalidArgument(
            "site address".into(),
            format!("port {port} is out of range"),
        ));
    }

    Ok(())
}

/// 🚫 Refuses a scheme that contradicts its port, the way the reference does.
///
/// `http://example.com:443` asks for plaintext on the port every client opens
/// with a TLS handshake, and `https://example.com:80` asks for TLS on the port
/// ACME's HTTP-01 probe reaches in the clear. Neither can be honoured, and the
/// second used to load and quietly serve plaintext, because the HTTP port is
/// never a TLS listener. The ports are the configured `http_port` and
/// `https_port`, so `https_port 8443` moves the rule with it.
pub(super) fn reject_scheme_port_conflict(
    addr: &str,
    global: &GlobalBlock,
) -> Result<(), AdapterError> {
    let Some(parsed) = parse_server_address(addr, global) else {
        return Ok(());
    };
    if !addr.contains("://") {
        return Ok(());
    }
    let http_port = global.http_port.unwrap_or(80);
    let https_port = global.https_port.unwrap_or(443);
    let conflict = match (parsed.listen.scheme, parsed.listen.port) {
        (Scheme::Http, Some(port)) => port == https_port,
        (Scheme::Https, Some(port)) => port == http_port,
        _ => false,
    };
    if conflict {
        return Err(AdapterError::InvalidArgument(
            "site address".into(),
            format!(
                "`{addr}`: scheme and port violate convention. `http://` cannot name the \
                 HTTPS port ({https_port}) and `https://` cannot name the HTTP port \
                 ({http_port})"
            ),
        ));
    }
    Ok(())
}

/// 🚫 Whether an address string uses Caddy syntax that Pingclair cannot
/// honor yet: a network prefix (`tcp/`, `unix/`), a Unix socket path
/// (`unix//...`), or a port range (`:8080-8085`).
pub(super) fn looks_like_unsupported_address(addr: &str) -> bool {
    let bare = addr
        .strip_prefix("https://")
        .or_else(|| addr.strip_prefix("http://"))
        .unwrap_or(addr);
    // 🔧 IPv6 zone identifiers (`fe80::1%eth0`) are valid Caddy syntax but
    // need socket-address parsing this codebase does not do yet. Reject them
    // instead of treating the zone as part of a hostname.
    if bare.contains('[') && bare.contains('%') {
        return true;
    }
    let has_network_prefix = bare.split('/').next().is_some_and(|head| {
        matches!(
            head,
            "tcp"
                | "tcp4"
                | "tcp6"
                | "udp"
                | "udp4"
                | "udp6"
                | "ip"
                | "ip4"
                | "ip6"
                | "unix"
                | "unixgram"
                | "unixpacket"
        )
    });
    let has_port_range = bare
        .rsplit_once(':')
        .is_some_and(|(_, port)| port.contains('-'));
    has_network_prefix || has_port_range
}

// MARK: - URL Address Parsing

pub(super) struct ParsedAddress {
    pub(super) hostname: String,
    pub(super) listen: ListenAddr,
    /// 📍 Whether the address itself named a port or a scheme. A bare
    /// hostname (`example.com`) is a virtual-host selector, not a listener:
    /// the runtime derives 443/80 from TLS later, exactly like Caddy.
    pub(super) explicit: bool,
}

/// 🌐 Parses a Caddy server address like `http://ai.408timeout.com:20615`
/// or `:8080` or `example.com`.
pub(super) fn parse_server_address(addr: &str, global: &GlobalBlock) -> Option<ParsedAddress> {
    // 🚫 Caddy network addresses may carry a network prefix (`tcp/`,
    // `unix/`, ...) or a port range (`:8080-8085`). Neither has a runtime
    // equivalent here, and treating them as hostnames silently produces a
    // listener that serves the wrong thing.
    if addr.split('/').next().is_some_and(|head| {
        matches!(
            head,
            "tcp"
                | "tcp4"
                | "tcp6"
                | "udp"
                | "udp4"
                | "udp6"
                | "ip"
                | "ip4"
                | "ip6"
                | "unix"
                | "unixgram"
                | "unixpacket"
        )
    }) {
        return None;
    }

    let (scheme, rest) = if let Some(stripped) = addr.strip_prefix("https://") {
        (Scheme::Https, stripped)
    } else if let Some(stripped) = addr.strip_prefix("http://") {
        (Scheme::Http, stripped)
    } else {
        (Scheme::Http, addr)
    };
    let explicit_scheme = addr.contains("://");
    // 🔢 An address without a port listens on its scheme's global port.
    let default_port = |scheme| match scheme {
        Scheme::Https => global.https_port.unwrap_or(443),
        Scheme::Http => global.http_port.unwrap_or(80),
    };

    // rest is either: "host:port", ":port", "host", ""
    if rest.is_empty() {
        return None;
    }

    // 🌐 An IPv6 literal carries its own colons, so the brackets (RFC 3986
    // §3.2.2), not the last colon, decide where the host ends. Splitting
    // `[::1]` on its last colon left host `[:` and port `1]`, the address
    // parsed to nothing, and the site became the unnamed catch-all.
    let bracketed = rest
        .starts_with('[')
        .then(|| rest.find(']'))
        .flatten()
        .map(|close| rest.split_at(close + 1));

    let (hostname, port, explicit_port) = if let Some(port) = rest.strip_prefix(':') {
        // :port
        let p = port.parse::<u16>().ok()?;
        ("[::]".to_string(), Some(p), true)
    } else if let Some((host, after)) = bracketed {
        // 📌 A zoned literal (`[fe80::1%eth0]`) is not one this parser binds;
        // `None` sends it to the unsupported-address refusal.
        if !is_ip_literal(host) {
            return None;
        }
        match after.strip_prefix(':') {
            Some(port) => (host.to_string(), Some(port.parse::<u16>().ok()?), true),
            // 🌐 `http://[::1]` takes the scheme's port, as `http://127.0.0.1` does.
            None if after.is_empty() => (host.to_string(), Some(default_port(scheme)), false),
            None => return None,
        }
    } else if let Some(colon_pos) = rest.rfind(':') {
        // host:port
        let h = &rest[..colon_pos];
        let p = rest[colon_pos + 1..].parse::<u16>().ok()?;
        (h.to_string(), Some(p), true)
    } else {
        // 🌐 Scheme-only addresses inherit the configured listener port.
        (rest.to_string(), Some(default_port(scheme)), false)
    };

    // Caddy/nginx semantics: only an IP literal in the site address is a
    // bind address. A *hostname* selects the virtual host via the Host
    // header while the listener binds all interfaces. Previously the
    // hostname was passed literally to Pingora as the bind host, so
    // `bench.local:8080 { ... }` crashed at startup with a BindError unless
    // the name happened to resolve to a local interface (localhost worked,
    // real domains didn't) — see benchmarks/README.md.
    let bind_host = if is_ip_literal(&hostname) {
        hostname.clone()
    } else {
        "[::]".to_string()
    };

    Some(ParsedAddress {
        hostname: hostname.clone(),
        listen: ListenAddr {
            scheme,
            host: bind_host,
            port,
            force_plaintext: explicit_scheme && scheme == Scheme::Http,
            // 📍 A site address carries no listener flags; `listen` does.
            proxy_protocol: false,
            explicit_interface: false,
        },
        // ⚙️ A bare hostname with neither scheme nor port is implicit; the
        // runtime decides the listener from TLS. Everything else (an IP
        // literal, `host:port`, `:port`, `http://`/`https://`) names a
        // listener explicitly.
        // 📍 Explicit means the address itself named a listener: an explicit
        // scheme (`http://`, `https://`), an explicit port (`:8080`,
        // `host:8080`) or an IP literal (which binds by definition). A bare
        // hostname carries only a default port for scheme inference and must
        // not create a listener on its own.
        explicit: explicit_scheme || explicit_port || is_ip_literal(&hostname),
    })
}

/// Whether `host` is an IP literal (bare or bracketed IPv6 included) rather
/// than a hostname.
pub(super) fn is_ip_literal(host: &str) -> bool {
    pingclair_core::config::is_ip_literal(host)
}

// MARK: - P2 Address Semantics Tests

/// 📍 P2 regressions: a bare hostname site must not create an implicit
/// listener, a multi-listener site must keep its virtual-host name, and
/// Caddy's address forms must derive the expected listeners.
#[cfg(test)]
mod address_semantics_tests {
    use crate::compile;

    /// 🚫 A scheme that contradicts its port is refused in both directions,
    /// and the configured ports move the rule with them.
    #[test]
    fn a_scheme_that_contradicts_its_port_is_refused() {
        for source in [
            "http://example.test:443 {\n respond \"x\"\n}",
            "https://example.test:80 {\n respond \"x\"\n}",
            "{\n http_port 8080\n https_port 8443\n}\nhttp://example.test:8443 {\n respond \"x\"\n}",
            "{\n http_port 8080\n https_port 8443\n}\nhttps://example.test:8080 {\n respond \"x\"\n}",
        ] {
            let error = compile(source).expect_err(source).to_string();
            assert!(
                error.contains("scheme and port violate convention"),
                "{error}"
            );
        }
        // 👍 The matching pairs, and either scheme on an unrelated port, load.
        for source in [
            "http://example.test:80 {\n respond \"x\"\n}",
            "https://example.test:443 {\n tls internal\n respond \"x\"\n}",
            "http://example.test:8080 {\n respond \"x\"\n}",
        ] {
            compile(source).unwrap_or_else(|error| panic!("{source}: {error}"));
        }
    }

    #[test]
    fn scheme_only_addresses_use_global_ports_and_keep_explicit_ports() {
        for (scheme, port) in [("http", 8080), ("https", 8443)] {
            for (suffix, expected) in [("", port), (":9090", 9090)] {
                let source = format!(
                    "{{\n http_port 8080\n https_port 8443\n}}\n{scheme}://example.test{suffix} {{\n respond \"x\"\n}}"
                );
                let server = first_server(&source);
                assert_eq!(server.listen, [format!("[::]:{expected}")], "{source}");
            }
        }
    }

    #[test]
    fn global_ports_group_equivalent_site_addresses() {
        let config = compile(
            "{\n http_port 8080\n https_port 8443\n}\nhttp://a.test, http://b.test:8080 {\n respond \"x\"\n}"
        ).unwrap();
        assert_eq!(config.servers.len(), 1);
        assert_eq!(config.servers[0].names, ["a.test", "b.test"]);
        assert_eq!(config.servers[0].listen, ["[::]:8080", "[::]:8080"]);
    }

    #[test]
    fn catch_all_schemes_use_global_ports() {
        for (scheme, port) in [("http", 8080), ("https", 8443)] {
            let server = first_server(&format!(
                "{{\n http_port 8080\n https_port 8443\n}}\n{scheme}:// {{\n respond \"x\"\n}}"
            ));
            assert_eq!(server.listen, [format!("[::]:{port}")]);
        }
    }

    fn first_server(source: &str) -> pingclair_core::config::ServerConfig {
        compile(source)
            .expect("config must compile")
            .servers
            .into_iter()
            .next()
            .expect("at least one server")
    }

    #[test]
    fn bare_hostname_with_tls_derives_no_listener() {
        let server = first_server("example.com {\n    tls auto\n    file_server ./public\n}");
        assert!(
            server.listen.is_empty(),
            "a bare hostname must not pin a listener; got {:?}",
            server.listen
        );
        assert!(server.tls.is_some(), "tls auto must survive compilation");
        assert_eq!(server.name.as_deref(), Some("example.com"));
    }

    #[test]
    fn bare_hostname_without_tls_derives_no_listener() {
        let server = first_server("example.com {\n    file_server ./public\n}");
        assert!(
            server.listen.is_empty(),
            "a bare hostname must leave the listener to the runtime"
        );
        assert!(
            server.tls.is_some(),
            "a bare hostname must default to automatic HTTPS like Caddy"
        );
        assert!(
            server.tls.as_ref().unwrap().auto,
            "the default must be `tls auto`, not internal"
        );
    }

    #[test]
    fn auto_https_off_keeps_bare_hostname_plaintext() {
        let config =
            compile("{\n    auto_https off\n}\nexample.com {\n    file_server ./public\n}")
                .expect("compiles");
        assert!(
            config.servers[0].tls.is_none(),
            "auto_https off must suppress the automatic TLS default"
        );
    }

    #[test]
    fn explicit_schemes_still_create_listeners() {
        let https = first_server("https://example.com {\n    respond \"x\"\n}");
        assert_eq!(https.listen, vec!["[::]:443".to_string()]);
        assert!(https.tls.is_some(), "https:// must imply TLS");

        let http = first_server("http://example.com {\n    respond \"x\"\n}");
        assert_eq!(http.listen, vec!["[::]:80".to_string()]);
        assert!(http.tls.is_none(), "http:// must stay plaintext");
    }

    #[test]
    fn a_port_without_a_scheme_is_not_a_plaintext_listener() {
        // 🔢 Upstream's automatic-HTTPS test is the port, not the scheme, so a
        // hostname on anything but the HTTP port is served over HTTPS. This
        // used to be decided by the scheme, which left `secure.example:8443`
        // with a `tls` block that turned TLS on and named no way to obtain a
        // certificate — a listener that could never complete a handshake.
        for address in ["secure.example:8443", "secure.example:8080"] {
            let server = first_server(&format!("{address} {{\n    respond \"x\"\n}}"));
            let tls = server
                .tls
                .unwrap_or_else(|| panic!("{address} must have a TLS policy, not a bare listener"));
            assert!(
                tls.auto,
                "{address} must reach automatic HTTPS, not an empty TLS block"
            );
            assert!(
                !tls.internal,
                "{address} is a public name, so the issuer must not be the local authority"
            );
        }

        // 📴 `http://` is what asks for plaintext, and it keeps doing so on a
        // port automatic HTTPS would otherwise claim.
        let plain = first_server("http://plain.example:8080 {\n    respond \"x\"\n}");
        assert!(
            plain.tls.is_none(),
            "an explicit http:// scheme must stay plaintext whatever port it names"
        );

        // 🔢 A site pinned to the HTTP port is the one case upstream skips.
        let on_http_port = first_server("example.com:80 {\n    respond \"x\"\n}");
        assert!(
            on_http_port.tls.is_none(),
            "a listener on the HTTP port must stay plaintext"
        );
    }

    #[test]
    fn explicit_listen_is_not_duplicated_or_augmented() {
        let server = first_server("example.com {\n    listen :80\n    tls auto\n}");
        assert_eq!(
            server.listen,
            vec!["[::]:80".to_string()],
            "the explicit listener must appear exactly once"
        );

        let server = first_server("example.com {\n    listen :8443\n    tls auto\n}");
        assert_eq!(
            server.listen,
            vec!["[::]:8443".to_string()],
            "an explicit non-standard port must not gain an implicit :80"
        );
    }

    #[test]
    fn multi_listener_site_keeps_its_hostname() {
        let server =
            first_server("example.com {\n    listen :80\n    listen :443\n    tls auto\n}");
        assert_eq!(
            server.name.as_deref(),
            Some("example.com"),
            "a multi-listener site must stay a named virtual host"
        );
        assert_eq!(server.names, vec!["example.com".to_string()]);
    }

    #[test]
    fn bare_https_port_implies_tls() {
        let server = first_server(":443 {\n    respond \"x\"\n}");
        assert_eq!(server.name.as_deref(), Some("_"));
        assert_eq!(server.listen, vec!["[::]:443".to_string()]);
        assert!(server.tls.is_some(), ":443 must imply TLS");
    }

    #[test]
    fn multi_address_block_registers_every_hostname() {
        let server = first_server("example.com, www.example.com {\n    respond \"shared\"\n}");
        assert_eq!(
            server.name.as_deref(),
            Some("example.com"),
            "the first address is the primary name"
        );
        assert_eq!(
            server.names,
            vec!["example.com".to_string(), "www.example.com".to_string()]
        );
    }

    #[test]
    fn catch_all_schemes_get_the_conventional_listener() {
        let https = first_server("https:// {\n    respond \"x\"\n}");
        assert_eq!(https.listen, vec!["[::]:443".to_string()]);
        assert!(https.tls.is_some());

        let http = first_server("http:// {\n    respond \"x\"\n}");
        assert_eq!(http.listen, vec!["[::]:80".to_string()]);
        assert!(http.tls.is_none());
    }

    #[test]
    fn global_http_and_https_ports_parse() {
        let config = compile(
            "{\n    http_port 8080\n    https_port 8443\n}\nlocalhost {\n    respond \"x\"\n}",
        )
        .expect("port overrides must compile");
        assert_eq!(config.global.http_port, 8080);
        assert_eq!(config.global.https_port, 8443);
    }

    #[test]
    fn ip_literal_site_binds_to_the_literal() {
        let server = first_server("127.0.0.1 {\n    respond \"x\"\n}");
        assert_eq!(server.listen, vec!["127.0.0.1:80".to_string()]);
    }

    #[test]
    fn bind_directive_is_carried_separately() {
        let server = first_server("example.com {\n    bind 127.0.0.1\n    tls auto\n}");
        assert_eq!(server.bind.as_deref(), Some("127.0.0.1"));
        assert!(
            server.listen.is_empty(),
            "bind names an interface, not a listener"
        );
    }

    /// 🛡️ `bind` governs the interface of an explicit address too: the site
    /// below is loopback-only, not reachable on every interface.
    #[test]
    fn bind_moves_an_explicit_address_onto_its_interface() {
        let server = first_server("http://x.test:8080 {\n    bind 127.0.0.1\n}");
        assert_eq!(
            (server.listen, server.plaintext_listen),
            (
                vec!["127.0.0.1:8080".to_string()],
                vec!["127.0.0.1:8080".to_string()]
            )
        );
    }

    /// 🌐 An IPv6 bind host is bracketed before the port is appended.
    #[test]
    fn an_ipv6_bind_host_is_bracketed() {
        let explicit = first_server("http://x.test:8080 {\n    bind ::1\n}");
        assert_eq!(explicit.listen, vec!["[::1]:8080".to_string()]);
        let derived = first_server("x.test {\n    bind ::1\n    tls internal\n}");
        assert_eq!(
            derived.listen_addresses(80, 443),
            vec!["[::1]:443".to_string()]
        );
    }
}
