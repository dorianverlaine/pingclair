// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧪 The adapter's end-to-end tests.
//!
//! These drive whole configurations through `compile`/`adapt` and assert on
//! the result, so they belong to no single layer. Tests that do belong to one
//! sit beside it — address semantics in [`super::addresses`], directive order
//! in [`super::sites`], the `log` block in [`super::logs`].

use super::*;

#[cfg(test)]
mod global_tests {
    use super::*;
    use crate::caddyfile::parser::parse;

    #[test]
    fn test_global_block_parsing() {
        let source = r#"{
            email admin@example.com
            auto_https off
            debug
        }"#;
        let directives = parse(source).unwrap();
        let ast = adapt(directives).unwrap();

        let global = ast.global.unwrap().inner;
        assert_eq!(global.email, Some("admin@example.com".to_string()));
        assert_eq!(global.auto_https, Some(AutoHttpsMode::Off));
        assert_eq!(global.debug, Some(true));
    }

    #[test]
    fn test_multi_listener_adaptation() {
        // 🧾 A block opens at the end of its line; the one-line form is refused
        // by the format too. The subject here is multi-listener addresses.
        let source = ":8080 :8081 {\n    respond \"Hello\"\n}";
        let directives = parse(source).unwrap();
        let ast = adapt(directives).unwrap();

        assert_eq!(ast.servers.len(), 1);
        let server = &ast.servers[0].inner;
        assert_eq!(server.listens.len(), 2);
        assert_eq!(server.listens[0].port, Some(8080));
        assert_eq!(server.listens[1].port, Some(8081));
    }

    #[test]
    fn mixed_site_schemes_split_before_host_matchers_are_built() {
        // 🧾 Written across lines because a block opens at the end of its line;
        // the one-line form this used to use is refused by the format too
        // (`Unexpected '}' because no matching opening brace`, v2.11.4). The
        // subject here is scheme splitting, not brace placement.
        let directives =
            parse("http://plain.example, https://secure.example {\n    respond \"shared\"\n}")
                .unwrap();
        let ast = adapt(directives).unwrap();

        assert_eq!(ast.servers.len(), 2);
        let plain = ast
            .servers
            .iter()
            .find(|server| server.inner.names == ["plain.example"])
            .expect("plaintext group");
        assert_eq!(plain.inner.listens.len(), 1);
        assert!(plain.inner.listens[0].force_plaintext);
        assert_eq!(plain.inner.listens[0].scheme, Scheme::Http);

        let secure = ast
            .servers
            .iter()
            .find(|server| server.inner.names == ["secure.example"])
            .expect("HTTPS group");
        assert_eq!(secure.inner.listens.len(), 1);
        assert!(!secure.inner.listens[0].force_plaintext);
        assert_eq!(secure.inner.listens[0].scheme, Scheme::Https);
    }

    #[test]
    fn test_snippet_expansion() {
        let source = r#"
            (security_headers) {
                header -Server
                header X-Content-Type-Options "nosniff"
            }

            example.com {
                listen :80
                import security_headers
                respond "Hello"
            }
        "#;
        let directives = parse(source).unwrap();
        let ast = adapt(directives).unwrap();

        assert_eq!(ast.servers.len(), 1);
        let server = &ast.servers[0].inner;
        // After expansion, the server should have handler directives from the snippet
        assert!(server.routes.is_some());
    }

    #[test]
    fn test_respond_with_status_code() {
        let source = r#"
            example.com {
                listen :80
                respond "Access Denied" 403
            }
        "#;
        let directives = parse(source).unwrap();
        let ast = adapt(directives).unwrap();

        let server = &ast.servers[0].inner;
        let routes = server.routes.as_ref().unwrap();
        let handler = &routes.inner.arms[0].inner.handler;
        if let Handler::Respond(cfg) = handler {
            assert_eq!(cfg.status, Some(403));
        } else {
            panic!("Expected Respond handler");
        }
    }

    #[test]
    fn test_reverse_proxy_block_parsing() {
        let source = r#"
            api.example.com {
                listen :80
                reverse_proxy 127.0.0.1:3000 {
                    header_up X-Forwarded-Proto https
                    header_up X-Real-IP {http.request.header.CF-Connecting-IP}
                    flush_interval -1
                    transport http {
                        read_timeout 300s
                        write_timeout 300s
                    }
                }
            }
        "#;
        let directives = parse(source).unwrap();
        let ast = adapt(directives).unwrap();

        let server = &ast.servers[0].inner;
        let routes = server.routes.as_ref().unwrap();
        let handler = &routes.inner.arms[0].inner.handler;
        if let Handler::Proxy(proxy) = handler {
            assert_eq!(proxy.upstreams, vec!["127.0.0.1:3000"]);
            assert!(proxy.header_up.set.contains_key("X-Forwarded-Proto"));
            assert!(proxy.header_up.set.contains_key("X-Real-IP"));
            assert!(matches!(
                proxy.flush_interval,
                Some(FlushInterval::Immediate)
            ));
            assert!(proxy.transport.is_some());
            let t = proxy.transport.as_ref().unwrap();
            assert_eq!(t.read_timeout, Some(300_000));
            assert_eq!(t.write_timeout, Some(300_000));
        } else {
            panic!("Expected Proxy handler");
        }
    }

    #[test]
    fn reverse_proxy_bare_path_is_a_matcher_not_an_upstream() {
        // 🧭 Caddy treats any leading `/` in the matcher position as a path
        // matcher: `/ws` proxies exactly that path (exact match, no `*`),
        // while every other request falls through to the file server.
        let routes = compiled_routes(
            r#"
            example.com {
                reverse_proxy /ws 127.0.0.1:9001
                file_server /var/www/html
            }
        "#,
        );

        let proxy = routes
            .iter()
            .find(|r| {
                matches!(
                    &r.handler,
                    pingclair_core::config::HandlerConfig::ReverseProxy(_)
                )
            })
            .expect("proxy route should exist");
        assert_eq!(proxy.path, "/ws", "bare /ws must scope the proxy route");
        match &proxy.handler {
            pingclair_core::config::HandlerConfig::ReverseProxy(proxy) => {
                assert_eq!(proxy.upstreams, vec!["127.0.0.1:9001".to_string()]);
            }
            other => panic!("expected a proxy handler, got {other:?}"),
        }

        let fs = routes
            .iter()
            .find(|r| {
                matches!(
                    &r.handler,
                    pingclair_core::config::HandlerConfig::FileServer { .. }
                )
            })
            .expect("file server route should exist");
        assert_eq!(
            fs.path, "/*",
            "file_server /var/www/html stays the catch-all"
        );
    }

    #[test]
    fn reverse_proxy_bare_path_matcher_works_with_to_block() {
        let routes = compiled_routes(
            r#"
            example.com {
                reverse_proxy /ws {
                    to 127.0.0.1:9001
                }
            }
        "#,
        );
        assert_eq!(routes.len(), 1, "only the /ws route should be emitted");
        assert_eq!(routes[0].path, "/ws");
        match &routes[0].handler {
            pingclair_core::config::HandlerConfig::ReverseProxy(proxy) => {
                assert_eq!(proxy.upstreams, vec!["127.0.0.1:9001".to_string()]);
            }
            other => panic!("expected a proxy handler, got {other:?}"),
        }
    }

    #[test]
    fn reverse_proxy_wildcard_token_stays_a_matcher() {
        // 🌐 `reverse_proxy * 127.0.0.1:9000` is Caddy's explicit spelling
        // of the default matcher; the `*` must not be dialed as an upstream.
        let routes = compiled_routes(
            r#"
            example.com {
                reverse_proxy * 127.0.0.1:9000
            }
        "#,
        );
        assert_eq!(
            routes.len(),
            1,
            "only the catch-all route should be emitted"
        );
        assert_eq!(routes[0].path, "/*");
        match &routes[0].handler {
            pingclair_core::config::HandlerConfig::ReverseProxy(proxy) => {
                assert_eq!(proxy.upstreams, vec!["127.0.0.1:9000".to_string()]);
            }
            other => panic!("expected a proxy handler, got {other:?}"),
        }
    }

    /// 🧪 Adapts one `reverse_proxy` source and returns its proxy handler.
    fn proxy_from(source: &str) -> ProxyConfig {
        let directives = parse(source).expect("parses");
        let ast = adapt(directives).expect("adapts");
        let routes = ast.servers[0].inner.routes.as_ref().expect("routes");
        match &routes.inner.arms[0].inner.handler {
            Handler::Proxy(proxy) => (**proxy).clone(),
            other => panic!("expected a Proxy handler, got {other:?}"),
        }
    }

    #[test]
    fn upstream_tls_directives_reach_the_transport_block() {
        // Setup scenarios
        let proxy = proxy_from(
            r#"
            api.example.com {
                listen :80
                reverse_proxy https://backend.internal:8443 {
                    transport http {
                        tls
                        tls_server_name origin.internal
                        tls_trusted_ca_certs /etc/pingclair/internal-ca.pem
                        tls_client_auth /etc/pingclair/client.crt /etc/pingclair/client.key
                    }
                }
            }
        "#,
        );

        // Verification
        let tls = &proxy.transport.as_ref().expect("transport").tls;
        assert!(tls.enable);
        assert_eq!(tls.server_name.as_deref(), Some("origin.internal"));
        assert_eq!(tls.trusted_ca_certs, vec!["/etc/pingclair/internal-ca.pem"]);
        assert_eq!(
            tls.client_cert.as_deref(),
            Some("/etc/pingclair/client.crt")
        );
        assert_eq!(tls.client_key.as_deref(), Some("/etc/pingclair/client.key"));
        assert!(
            !tls.insecure_skip_verify,
            "verification must stay on unless it is asked for by name"
        );
    }

    #[test]
    fn several_trusted_ca_bundles_accumulate_in_order() {
        // Setup scenarios
        let proxy = proxy_from(
            r#"
            :80 {
                reverse_proxy https://backend:8443 {
                    transport http {
                        tls_trusted_ca_certs /a.pem /b.pem
                        tls_trusted_ca_certs /c.pem
                    }
                }
            }
        "#,
        );

        // Verification
        assert_eq!(
            proxy
                .transport
                .as_ref()
                .expect("transport")
                .tls
                .trusted_ca_certs,
            vec!["/a.pem", "/b.pem", "/c.pem"]
        );
    }

    /// 🧪 Adapts a source expected to be rejected, returning the error.
    fn adapt_error(source: &str) -> AdapterError {
        let directives = parse(source).expect("parses");
        adapt(directives).expect_err("must be rejected")
    }

    #[test]
    fn a_lone_client_certificate_is_rejected_at_config_time() {
        // Setup scenarios & Verification
        //
        // Accepting this would produce an anonymous handshake, and the
        // upstream's rejection would arrive as an opaque TLS alert at the
        // first request rather than as a message about the config.
        let error = adapt_error(
            r#"
            :80 {
                reverse_proxy https://backend:8443 {
                    transport http {
        tls_client_auth /only.crt
    }
                }
            }
        "#,
        );
        assert!(
            matches!(&error, AdapterError::ArgumentCount(name, 2, 1) if name == "tls_client_auth"),
            "unexpected error: {error:?}"
        );
    }

    #[test]
    fn skipping_verification_cannot_be_combined_with_pinned_roots() {
        // Setup scenarios & Verification
        let error = adapt_error(
            r#"
            :80 {
                reverse_proxy https://backend:8443 {
                    transport http {
                        tls_trusted_ca_certs /internal-ca.pem
                        tls_insecure_skip_verify
                    }
                }
            }
        "#,
        );
        let message = format!("{error}");
        assert!(
            message.contains("tls_trusted_ca_certs"),
            "the diagnostic must name the directive being cancelled: {message}"
        );
    }

    #[test]
    fn skipping_verification_cannot_be_combined_with_an_sni_override() {
        // Setup scenarios & Verification
        let error = adapt_error(
            r#"
            :80 {
                reverse_proxy https://backend:8443 {
                    transport http {
                        tls_server_name origin.internal
                        tls_insecure_skip_verify
                    }
                }
            }
        "#,
        );
        let message = format!("{error}");
        assert!(
            message.contains("tls_server_name"),
            "the diagnostic must name the directive being cancelled: {message}"
        );
    }

    #[test]
    fn a_bare_tls_flag_rejects_stray_arguments() {
        // Setup scenarios & Verification
        //
        // Caddy's `tls` inside `transport http` takes no arguments. Dropping
        // an argument silently would let a typo such as `tls off` read as
        // "enable TLS".
        let error = adapt_error(
            r#"
            :80 {
                reverse_proxy backend:8443 {
                    transport http {
        tls off
    }
                }
            }
        "#,
        );
        assert!(
            matches!(&error, AdapterError::ArgumentCount(name, 0, 1) if name == "tls"),
            "unexpected error: {error:?}"
        );
    }

    #[test]
    fn test_http_url_address_parsing() {
        let source = r#"
            http://ai.408timeout.com:20615 {
                bind 127.0.0.1
                respond "OK"
            }
        "#;
        let directives = parse(source).unwrap();
        let ast = adapt(directives).unwrap();

        let server = &ast.servers[0].inner;
        assert_eq!(server.name, "ai.408timeout.com");
        assert_eq!(server.bind, Some("127.0.0.1".to_string()));
    }

    #[test]
    fn test_hostname_address_binds_wildcard_not_hostname() {
        // A named site address must not be bound literally: the listener
        // goes on all interfaces and the hostname is used for Host-header
        // routing (Caddy/nginx semantics). Binding the hostname itself
        // crashed startup for any name that doesn't resolve locally.
        let source = r#"
            bench.local:8080 {
                respond "OK"
            }
        "#;
        let directives = parse(source).unwrap();
        let ast = adapt(directives).unwrap();

        let server = &ast.servers[0].inner;
        assert_eq!(server.name, "bench.local");
        assert_eq!(server.listens.len(), 1);
        assert_eq!(server.listens[0].host, "[::]");
        assert_eq!(server.listens[0].port, Some(8080));
    }

    #[test]
    fn test_ip_literal_address_binds_to_that_ip() {
        // An IP literal *is* a bind address — only hostnames get the
        // bind-wildcard treatment.
        for (source, expected) in [
            ("127.0.0.1:8080 {\n    respond \"OK\"\n}", "127.0.0.1"),
            ("192.168.1.10 {\n    respond \"OK\"\n}", "192.168.1.10"),
        ] {
            let directives = parse(source).unwrap();
            let ast = adapt(directives).unwrap();
            let server = &ast.servers[0].inner;
            assert_eq!(
                server.listens[0].host, expected,
                "IP literal must stay the bind host"
            );
        }
    }

    #[test]
    fn test_servers_nested_global() {
        let source = r#"{
            servers {
                protocols h1 h2
            }
        }"#;
        let directives = parse(source).unwrap();
        let ast = adapt(directives).unwrap();
        let global = ast.global.unwrap().inner;
        assert_eq!(global.protocols.len(), 2);
        assert!(global.protocols.contains(&Protocol::H1));
        assert!(global.protocols.contains(&Protocol::H2));
    }

    #[test]
    fn test_nested_import() {
        let source = r#"
            (inner) {
                header X-Inner "true"
            }
            (outer) {
                import inner
                header X-Outer "true"
            }
            example.com {
                listen :80
                import outer
            }
        "#;
        let directives = parse(source).unwrap();
        let ast = adapt(directives).unwrap();
        assert_eq!(ast.servers.len(), 1);
    }

    #[test]
    fn test_header_deletion_syntax() {
        let source = r#"
            example.com {
                listen :80
                header {
                    -Server
                    X-Content-Type-Options "nosniff"
                }
            }
        "#;
        let directives = parse(source).unwrap();
        let ast = adapt(directives).unwrap();
        let server = &ast.servers[0].inner;
        let routes = server.routes.as_ref().unwrap();
        let handler = &routes.inner.arms[0].inner.handler;
        if let Handler::Headers(cfg) = handler {
            assert!(cfg.remove.contains(&"Server".to_string()));
            assert!(cfg.set.contains_key("X-Content-Type-Options"));
        } else {
            panic!("Expected Headers handler, got {handler:?}");
        }
    }

    #[test]
    fn test_header_wildcard_matcher() {
        // Caddy: `header Cf-Access-Jwt-Assertion *` means header exists
        let source = r#"
            example.com {
                listen :80
                @cf_access {
                    header Cf-Access-Jwt-Assertion *
                }
                handle @cf_access {
                    respond "OK"
                }
            }
        "#;
        let directives = parse(source).unwrap();
        let ast = adapt(directives).unwrap();
        let server = &ast.servers[0].inner;
        assert!(server.matchers.contains_key("@cf_access"));
    }

    // ---- Regression: `handle`/`route` with an inline path matcher ----
    //
    // `handle /api/*` and `route "/api/*"` must keep their path. The old
    // adapter only recognised `@name` matchers, so an inline path was
    // dropped and the block collapsed into the server's catch-all — every
    // request matched it regardless of URL. These use the full public
    // `compile()` pipeline so they assert the final RouteConfig.path, which
    // is what the runtime router actually keys on.

    fn compiled_routes(source: &str) -> Vec<pingclair_core::config::RouteConfig> {
        crate::compile(source).unwrap().servers.remove(0).routes
    }

    #[test]
    fn handle_with_inline_path_keeps_its_path() {
        let routes = compiled_routes(
            r#"
            :8080 {
                handle /proxy/* {
                    reverse_proxy 127.0.0.1:9000
                }
                file_server /var/www/html
            }
        "#,
        );

        // The proxy route must be keyed on /proxy/*, NOT collapsed to /*.
        let proxy = routes
            .iter()
            .find(|r| {
                matches!(
                    &r.handler,
                    pingclair_core::config::HandlerConfig::ReverseProxy(_)
                        | pingclair_core::config::HandlerConfig::FirstMatch { .. }
                        | pingclair_core::config::HandlerConfig::Pipeline { .. }
                )
            })
            .expect("proxy route should exist");
        assert_eq!(proxy.path, "/proxy/*", "handle /proxy/* lost its path");

        // The bare file_server is the catch-all.
        let fs = routes
            .iter()
            .find(|r| {
                matches!(
                    &r.handler,
                    pingclair_core::config::HandlerConfig::FileServer { .. }
                )
            })
            .expect("file_server route should exist");
        assert_eq!(fs.path, "/*");
    }

    #[test]
    fn route_with_quoted_path_keeps_its_path() {
        let routes = compiled_routes(
            r#"
            example.com {
                route "/api/*" {
                    respond "api" 200
                }
                route "/health" {
                    respond "ok" 200
                }
            }
        "#,
        );
        let paths: Vec<_> = routes.iter().map(|r| r.path.as_str()).collect();
        assert!(
            paths.contains(&"/api/*"),
            "route \"/api/*\" lost its path; got {paths:?}"
        );
        assert!(
            paths.contains(&"/health"),
            "route \"/health\" lost its path; got {paths:?}"
        );
    }

    #[test]
    fn bare_file_server_root_is_not_mistaken_for_a_matcher() {
        // `file_server /var/www/html` at server level: the leading-'/' arg
        // is the ROOT, not a path matcher. It must stay the catch-all and
        // keep its root — the scoped fix must not leak into this branch.
        let routes = compiled_routes(
            r#"
            :8080 {
                file_server /var/www/html
            }
        "#,
        );
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].path, "/*");
        match &routes[0].handler {
            pingclair_core::config::HandlerConfig::FileServer { root, .. } => {
                assert_eq!(
                    root, "/var/www/html",
                    "file_server root was swallowed as a matcher"
                );
            }
            other => panic!("expected FileServer, got {other:?}"),
        }
    }

    /// 🚫 A misspelled matcher on `file_server` must fail the whole
    /// configuration, not widen what the file server serves.
    ///
    /// 🤡 `file_server @nope` used to be accepted with empty stderr and a
    /// matcher-less file server, which is the unsafe direction: the operator
    /// believes one subtree is handled and the whole site is. A `@`-prefixed
    /// token cannot be a filesystem path, so there is no ambiguity to preserve
    /// here — it is a matcher, and an undefined one is an error.
    #[test]
    fn file_server_with_an_undefined_matcher_is_refused() {
        let message = crate::compile(":8080 {\n\troot * /srv\n\tfile_server @nope\n}")
            .expect_err("`file_server @nope` must be refused")
            .to_string();
        assert!(
            message.contains("nope") && message.contains("not defined"),
            "the refusal must name the undefined matcher: {message}"
        );
    }

    /// 🧭 The scope check applies to a matcher that *is* defined, so the arm
    /// above narrowed the first argument rather than removing the ability to
    /// match at all: `file_server @files` still compiles with its path matcher
    /// intact and its root untouched.
    #[test]
    fn file_server_with_a_defined_matcher_keeps_both() {
        let routes = compiled_routes(
            r#"
            :8080 {
                @files path /downloads/*
                file_server @files
            }
        "#,
        );
        let matched = routes
            .iter()
            .find(|route| route.path.contains("downloads"))
            .expect("the matcher must survive as the route path");
        assert_eq!(matched.path, "/downloads/*");
    }

    // ---- tls server directive ----

    #[test]
    fn test_tls_cert_key() {
        let source = r#"
            example.com {
                listen :443
                tls /etc/ssl/cert.pem /etc/ssl/key.pem
            }
        "#;
        let directives = parse(source).unwrap();
        let ast = adapt(directives).unwrap();

        let tls = ast.servers[0].inner.tls.as_ref().expect("tls directive");
        assert_eq!(tls.cert.as_deref(), Some("/etc/ssl/cert.pem"));
        assert_eq!(tls.key.as_deref(), Some("/etc/ssl/key.pem"));
        assert!(!tls.auto);
    }

    #[test]
    fn test_tls_auto() {
        let source = r#"
            example.com {
                listen :443
                tls auto
            }
        "#;
        let directives = parse(source).unwrap();
        let ast = adapt(directives).unwrap();

        let tls = ast.servers[0].inner.tls.as_ref().expect("tls directive");
        assert!(tls.auto);
        assert!(tls.cert.is_none());
    }

    #[test]
    fn test_tls_internal() {
        let source = r#"
            example.com {
                listen :443
                tls internal
            }
        "#;
        let directives = parse(source).unwrap();
        let ast = adapt(directives).unwrap();

        let tls = ast.servers[0].inner.tls.as_ref().expect("tls directive");
        assert!(tls.internal);
        assert!(!tls.auto);
        assert!(tls.cert.is_none());
    }

    #[test]
    fn test_tls_internal_block_can_disable_http3() {
        let source = r#"
            example.com {
                listen :443
                tls {
                    internal
                    http3 off
                }
            }
        "#;
        let directives = parse(source).unwrap();
        let ast = adapt(directives).unwrap();

        let tls = ast.servers[0].inner.tls.as_ref().expect("tls directive");
        assert!(tls.internal);
        assert_eq!(tls.http3, Some(false));
    }

    #[test]
    fn test_tls_internal_rejects_public_or_manual_issuers() {
        for source in [
            "example.com {\n tls {\n internal auto\n }\n}",
            "example.com {\n tls {\n internal acme_email admin@example.com\n }\n}",
            "example.com {\n tls {\n internal cert cert.pem key key.pem\n }\n}",
        ] {
            let directives = parse(source).unwrap();
            assert!(matches!(
                adapt(directives),
                Err(AdapterError::InvalidArgument(..))
            ));
        }
    }

    /// 🚫 `tls off` is refused, as the reference refuses it; plaintext is
    /// spelled with an `http://` address.
    #[test]
    fn test_tls_off_is_refused() {
        let source = r#"
            example.com:8080 {
                tls off
            }
        "#;
        let directives = parse(source).unwrap();
        let error = adapt(directives).expect_err("tls off is not a tls argument");
        assert!(
            error.to_string().contains("`off` is not a tls argument"),
            "{error}"
        );
    }

    #[test]
    fn test_tls_block_form() {
        let source = r#"
            example.com {
                listen :443
                tls {
                    cert /etc/ssl/cert.pem
                    key /etc/ssl/key.pem
                    acme_email admin@example.com
                    http3
                }
            }
        "#;
        let directives = parse(source).unwrap();
        let ast = adapt(directives).unwrap();

        let tls = ast.servers[0].inner.tls.as_ref().expect("tls directive");
        assert_eq!(tls.cert.as_deref(), Some("/etc/ssl/cert.pem"));
        assert_eq!(tls.key.as_deref(), Some("/etc/ssl/key.pem"));
        assert_eq!(tls.acme_email.as_deref(), Some("admin@example.com"));
        assert_eq!(tls.http3, Some(true));
    }

    #[test]
    fn test_tls_cert_without_key_is_an_error() {
        let source = r#"
            example.com {
                listen :443
                tls /etc/ssl/cert.pem
            }
        "#;
        let directives = parse(source).unwrap();
        let result = adapt(directives);
        assert!(matches!(result, Err(AdapterError::InvalidArgument(..))));
    }

    // ---- Global admin directive ----

    #[test]
    fn test_admin_listen() {
        let source = r#"{
            admin 127.0.0.1:2019
        }"#;
        let directives = parse(source).unwrap();
        let ast = adapt(directives).unwrap();

        let admin = ast.global.unwrap().inner.admin.expect("admin directive");
        assert_eq!(admin.listen, "127.0.0.1:2019");
        assert!(admin.enabled);
    }

    #[test]
    fn test_admin_off() {
        let source = r#"{
            admin off
        }"#;
        let directives = parse(source).unwrap();
        let ast = adapt(directives).unwrap();

        let admin = ast.global.unwrap().inner.admin.expect("admin directive");
        assert!(!admin.enabled);
    }

    /// 🌐 `admin` with a block but no address keeps the default endpoint,
    /// the way Caddy parses it — an origin allowlist is not a reason to
    /// demand an address the format does not.
    #[test]
    fn test_admin_without_an_address_uses_the_default_listen() {
        let source = r#"{
            admin {
                origins localhost:2019
            }
        }"#;
        let directives = parse(source).unwrap();
        let ast = adapt(directives).unwrap();

        let admin = ast.global.unwrap().inner.admin.expect("admin directive");
        assert_eq!(admin.listen, "127.0.0.1:2019");
        assert!(admin.enabled);
        assert_eq!(admin.origins, ["localhost:2019"]);
    }
}

// MARK: - P1 Fail-Closed Tests

/// 🛡️ Every P1 regression: a config that used to compile while silently
/// dropping part of what the operator asked for must now fail loudly.
#[cfg(test)]
mod fail_closed_tests {
    use pingclair_core::config::HandlerConfig;

    fn compile_err(source: &str) -> String {
        match crate::compile(source) {
            Ok(_) => panic!("config unexpectedly compiled:\n{source}"),
            Err(e) => e.to_string(),
        }
    }

    /// 🧭 Every handler in a route's tree, flattened.
    ///
    /// A site with more than one directive compiles to a pipeline, so a test
    /// that matched the route's handler directly would only ever see the
    /// wrapper — and would pass or fail for reasons that have nothing to do
    /// with the directive it is about.
    fn handlers_of(handler: &HandlerConfig) -> Vec<&HandlerConfig> {
        match handler {
            HandlerConfig::Pipeline { handlers }
            | HandlerConfig::FirstMatch { handlers }
            | HandlerConfig::HandlePath { handlers, .. } => handlers
                .iter()
                .flat_map(|element| handlers_of(&element.handler))
                .collect(),
            other => vec![other],
        }
    }

    #[test]
    fn log_block_rejects_unknown_subdirectives() {
        let error = compile_err(
            r#"example.com {
                log {
                    rotate 7d
                }
            }"#,
        );
        assert!(
            error.contains("log: rotate"),
            "unknown log subdirective must be named; got {error}"
        );
    }

    /// 🔄 Caddy puts rotation on the destination: `output file <path> { … }`.
    ///
    /// This block used to be parsed and discarded, so the configuration below
    /// validated green and then never rotated anything — the log grew until
    /// the device filled. Day 26 measured it against Caddy 2.11.4, which
    /// compiles the same source to `roll_size_mb: 1, roll_keep: 3`.
    #[test]
    fn caddy_style_roll_settings_reach_the_rotation_config() {
        let config = crate::compile(
            r#"example.com {
                log {
                    output file /var/log/access.log {
                        roll_size 1mb
                        roll_keep 3
                    }
                }
            }"#,
        )
        .expect("Caddy's own rotation syntax must compile");
        let rotation = config.servers[0]
            .log
            .as_ref()
            .expect("log block")
            .rotation
            .clone();
        // 🔢 `1mb` parses as a million bytes — `mb` is SI in this format, the
        // upstream parser being `humanize.ParseBytes` — and rotation then
        // rounds *up* to a whole mebibyte, because that is the resolution a
        // roll threshold has. So the stored value is 1 MiB by two steps, not
        // by the one that used to produce it: this assertion once read
        // 1,048,576 because our size parser treated `mb` as binary, which was
        // the wrong reason for the right number. Both steps corrected
        // 2026-08-12, and `roll_size 1500kb` is what tells them apart.
        assert_eq!(rotation.max_size_bytes, Some(1024 * 1024));
        assert_eq!(rotation.keep, Some(3));
        // 📌 Caddy compresses rotated files unless told not to, so a `roll_`
        // block without `roll_uncompressed` means compression on.
        assert!(rotation.compress, "Caddy compresses unless opted out");
    }

    /// 🚫 The same block must not swallow a typo. Caddy answers
    /// `unrecognized subdirective … at <file>:<line>`; silence here would put
    /// the setting back in the category this whole path exists to leave.
    #[test]
    fn caddy_style_roll_block_rejects_unknown_subdirectives() {
        let error = compile_err(
            r#"example.com {
                log {
                    output file /var/log/access.log {
                        roll_sizes 1mb
                    }
                }
            }"#,
        );
        assert!(
            error.contains("roll_sizes"),
            "the offending subdirective must be named; got {error}"
        );
    }

    /// 🎯 `header /path Field value` scopes the header to that path.
    ///
    /// The exact-path form used to *compile* into nonsense: the path stayed in
    /// the argument list, where the field name is read from, producing a header
    /// literally named `/exact` with the field name as its value and the real
    /// value dropped. That name is not a legal header name, so the request got
    /// no response at all — a configuration that validated cleanly and then
    /// could not serve.
    ///
    /// No argument-count condition disambiguates this, and none is needed: an
    /// HTTP field name cannot contain `/`.
    #[test]
    fn header_takes_an_exact_path_matcher() {
        let config = crate::compile(
            r#"example.com {
                header /exact X-Test scoped
                respond "body"
            }"#,
        )
        .expect("must compile");
        let scoped = config.servers[0]
            .routes
            .iter()
            .find(|r| r.matcher.is_some())
            .expect("the path must become a matcher, not a field name");
        let rendered = format!("{:?}", scoped.handler);
        assert!(
            rendered.contains("X-Test") && rendered.contains("scoped"),
            "the field and its value must both survive: {rendered}"
        );
        assert!(
            !rendered.contains("\"/exact\""),
            "the path must not become a header name: {rendered}"
        );
    }

    #[test]
    fn log_block_rejects_unknown_format() {
        let error = compile_err(
            r#"example.com {
                log {
                    format jsno
                }
            }"#,
        );
        assert!(
            error.contains("jsno"),
            "`format jsno` must name the unknown format; got {error}"
        );
    }

    #[test]
    fn log_block_rejects_output_file_without_path() {
        let error = compile_err(
            r#"example.com {
                log {
                    output file
                }
            }"#,
        );
        assert!(
            error.contains("log output file"),
            "`output file` without a path must fail; got {error}"
        );
    }

    /// 🗜️ `precompressed` is implemented now, so the fail-closed rule it used
    /// to be tested for moved: an *encoding* this build cannot read must still
    /// be refused rather than quietly dropped, which would leave the operator
    /// with a sidecar list missing an entry they wrote.
    #[test]
    fn file_server_rejects_a_precompressed_encoding_it_cannot_read() {
        let error = compile_err(
            r#"example.com {
                file_server /downloads/* {
                    precompressed lz4
                }
            }"#,
        );
        assert!(
            error.contains("lz4"),
            "the rejection must name the encoding; got {error}"
        );

        // 🎯 The mirror case, so this cannot degrade into "precompressed is an
        // error".
        crate::compile(
            r#"example.com {
                file_server /downloads/* {
                    precompressed zstd gzip
                }
            }"#,
        )
        .expect("a supported encoding list compiles");
    }

    #[test]
    fn filesystem_and_fs_validate_declared_backends_and_modules() {
        // Declared local backend works both statically and via `fs` / `vars fs`.
        crate::compile(
            r#"{
                filesystem site_assets local {
                    root /srv/assets
                }
                filesystem positional local /srv/other
            }
            example.com {
                fs /pos/* positional
                vars /alt/* fs site_assets
                file_server /static/* {
                    fs site_assets
                }
                file_server
            }"#,
        )
        .expect("declared local filesystems compile");

        // Extra argument on `file_server fs` is refused.
        let arg_error = compile_err(
            r#"example.com {
                file_server /database/* {
                    fs sqlite data.sql
                }
            }"#,
        );
        assert!(arg_error.contains("1 argument"), "got {arg_error}");

        // Unknown static backend name fails load-time validation and names built-in modules.
        let missing_error = compile_err(
            r#"{
                filesystem known local /srv
            }
            example.com {
                file_server {
                    fs nope
                }
            }"#,
        );
        assert!(
            missing_error.contains("nope")
                && missing_error.contains("known")
                && missing_error.contains("local"),
            "got {missing_error}"
        );

        // Declared S3 backend compiles when bucket is provided.
        crate::compile(
            r#"{
                filesystem remote s3 {
                    bucket demo
                }
            }
            example.com {
                file_server {
                    fs remote
                }
            }"#,
        )
        .expect("declared s3 filesystem compiles");

        // Unknown module fails validation naming built-in modules.
        let module_error = compile_err(
            r#"{
                filesystem remote gcs {
                    bucket demo
                }
            }
            example.com {
                file_server {
                    fs remote
                }
            }"#,
        );
        assert!(
            module_error.contains("gcs")
                && module_error.contains("local")
                && module_error.contains("s3"),
            "got {module_error}"
        );

        // Duplicate backend names are refused.
        let dup_error = compile_err(
            r#"{
                filesystem dup local /a
                filesystem dup local /b
            }
            example.com {
                file_server
            }"#,
        );
        assert!(dup_error.contains("declared twice"), "got {dup_error}");

        // General placeholders are refused on `file_server { fs ... }` except `{http.vars.fs}`.
        crate::compile(
            r#"example.com {
                file_server {
                    fs {http.vars.fs}
                }
            }"#,
        )
        .expect("{http.vars.fs} is allowed on file_server fs");

        let placeholder_err = compile_err(
            r#"example.com {
                file_server {
                    fs {http.request.header.X-Fs}
                }
            }"#,
        );
        assert!(
            placeholder_err.contains("{http.vars.fs}"),
            "got {placeholder_err}"
        );

        // Site-level `fs <unknown>` fails validation too.
        let site_fs_err = compile_err(
            r#"example.com {
                fs /a/* missing
                file_server
            }"#,
        );
        assert!(site_fs_err.contains("missing"), "got {site_fs_err}");
    }

    /// 🗄️ `header_down` reaches the compiled proxy, in all four of Caddy's
    /// shapes.
    ///
    /// 🚩 The assertion is on the four flat fields rather than on "it compiles",
    /// because that is exactly how this went wrong before: the fields existed,
    /// the JSON configuration and `--header-down` filled them, and the DSL
    /// branch wrote them empty — so a test that only checked the config loaded
    /// would have passed while the option did nothing at all.
    #[test]
    fn reverse_proxy_header_down_reaches_the_compiled_proxy() {
        let config = crate::compile(
            r#"example.com {
                reverse_proxy localhost:8080 {
                    header_down X-Set set-by-caddy
                    header_down +X-Add added
                    header_down -X-Remove
                    header_down ?X-Default only-if-absent
                    header_down X-Replace find found
                }
            }"#,
        )
        .expect("every header_down shape must be accepted");
        let pingclair_core::config::HandlerConfig::ReverseProxy(proxy) =
            &config.servers[0].routes[0].handler
        else {
            panic!(
                "expected a reverse proxy, got {:?}",
                config.servers[0].routes[0].handler
            );
        };
        assert_eq!(
            proxy.headers_down.get("X-Set"),
            Some(&"set-by-caddy".into())
        );
        assert_eq!(
            proxy.headers_down_add.get("X-Add"),
            Some(&vec!["added".into()])
        );
        assert_eq!(proxy.headers_down_remove, vec!["X-Remove".to_string()]);
        assert_eq!(
            proxy.headers_down_default.get("X-Default"),
            Some(&"only-if-absent".into())
        );
        assert_eq!(proxy.headers_down_replace.len(), 1);
        assert_eq!(proxy.headers_down_replace[0].field, "X-Replace");
        assert_eq!(proxy.headers_down_replace[0].search_regexp, "find");
        assert_eq!(proxy.headers_down_replace[0].replace, "found");
    }

    /// 🚫 A bare `header_down X-Foo` is refused, as it is for `header`.
    ///
    /// 📌 A deliberate divergence, carried over from the `header` directive: a
    /// response header whose value is empty is almost always a removal typed
    /// without its `-`. Caddy sets an empty value here.
    #[test]
    fn reverse_proxy_header_down_refuses_a_bare_field() {
        let error = compile_err(
            r#"example.com {
                reverse_proxy localhost:8080 {
                    header_down X-Bare
                }
            }"#,
        );
        assert!(error.contains("header_down"), "{error}");
    }

    #[test]
    fn reverse_proxy_with_a_dynamic_source_needs_no_static_upstreams() {
        let config = crate::compile(
            r#"example.com {
                reverse_proxy /api/* {
                    dynamic srv _api._tcp.example.com
                }
            }"#,
        )
        .expect("a dynamic-only reverse_proxy must compile");
        match &config.servers[0].routes[0].handler {
            pingclair_core::config::HandlerConfig::ReverseProxy(proxy) => {
                assert!(
                    proxy.dynamic_upstream.is_some(),
                    "the dynamic source must survive compilation"
                );
            }
            other => panic!("expected a proxy handler, got {other:?}"),
        }
    }

    #[test]
    fn reverse_proxy_rejects_unknown_subdirectives() {
        let error = compile_err(
            r#"example.com {
                reverse_proxy localhost:8080 {
                    lb_try_duratoin 10s
                }
            }"#,
        );
        assert!(
            error.contains("lb_try_duratoin") && error.contains("Unknown"),
            "a typo must be named and read as a typo; got {error}"
        );
    }

    /// 🚫 A reverse-proxy option the format defines but this proxy does not
    /// implement must not read as a typo.
    ///
    /// The two need different things from the operator — one is a misspelling
    /// to correct, the other a feature to work around — and until this
    /// distinction existed both arrived as "unknown".
    #[test]
    fn reverse_proxy_names_options_it_recognises_but_lacks() {
        let error = compile_err(
            r#"example.com {
                reverse_proxy localhost:8080 {
                    stream_buffer_size 4KB
                }
            }"#,
        );
        assert!(
            error.contains("stream_buffer_size") && error.contains("does not implement"),
            "a real option must be reported as missing, not unknown; got {error}"
        );
    }

    /// 🛣️ `handle_path` strips the matched prefix before its handlers run.
    ///
    /// The runtime has done this the whole time, on both transports — only the
    /// adapter arm was missing, so a directive this server could already
    /// execute was reported as unimplemented. That is the shape the milestone's
    /// grading pass was looking for: a type existing is not a feature existing,
    /// and a feature existing is not a feature reachable.
    #[test]
    fn handle_path_strips_the_prefix_it_matched() {
        let config = crate::compile(
            "example.com {\n    handle_path /api/* {\n        respond \"stripped\" 200\n    }\n                 respond \"root\"\n}",
        )
        .expect("handle_path must compile");
        let route = config.servers[0]
            .routes
            .iter()
            .find(|route| route.path == "/api/*")
            .expect("the matched route");
        match &route.handler {
            pingclair_core::config::HandlerConfig::HandlePath { prefix, handlers } => {
                // 🧭 The glob is not part of the prefix: stripping `/api/*`
                // would leave a prefix nothing starts with.
                assert_eq!(prefix, "/api");
                assert_eq!(handlers.len(), 1);
            }
            other => panic!("expected a handle_path handler, got {other:?}"),
        }
    }

    /// 🚫 Without a path there is nothing to strip, and `handle` already means
    /// "group these without stripping".
    #[test]
    fn handle_path_without_a_path_is_refused() {
        let error =
            compile_err("example.com {\n    handle_path {\n        respond \"x\"\n    }\n}");
        assert!(error.contains("handle_path"), "got {error}");
    }

    /// 🔤 `header_regexp` matches a header against a regular expression and
    /// keeps the matcher's optional name so captures become placeholders.
    #[test]
    fn header_regexp_compiles_into_a_regex_matcher() {
        let config = crate::compile(
            "example.com {\n    @mobile header_regexp User-Agent (?i)android\n                 respond @mobile \"mobile\" 200\n    respond \"desktop\"\n}",
        )
        .expect("header_regexp must compile");
        let matched = config.servers[0]
            .routes
            .iter()
            .find(|route| route.matcher.is_some())
            .expect("a matched route");
        match matched.matcher.as_ref().expect("a matcher") {
            pingclair_core::config::Matcher::HeaderRegexp {
                name,
                field,
                pattern,
            } => {
                assert_eq!(name, &None);
                assert_eq!(field, "User-Agent");
                assert_eq!(pattern, "(?i)android");
            }
            other => panic!("expected a header regexp matcher, got {other:?}"),
        }
    }

    /// 🚫 A pattern that cannot compile is refused while the operator is still
    /// looking at the line they wrote. Left alone it would load green and then
    /// match nothing for the lifetime of the server — a route that silently
    /// never fires.
    #[test]
    fn an_unparseable_header_regexp_is_refused() {
        let error = compile_err(
            "example.com {\n    @x header_regexp User-Agent \"(unclosed\"\n                 respond @x \"y\"\n}",
        );
        assert!(
            error.contains("not a valid regular expression"),
            "got {error}"
        );
    }

    /// 🔍 The three-argument form names the capture groups so they can be
    /// read back as `{re.<name>.N}` placeholders.
    #[test]
    fn a_named_capture_group_compiles_with_its_name() {
        let config = crate::compile(
            "example.com {\n    @x header_regexp mobile User-Agent android\n                 respond @x \"y\"\n}",
        )
        .expect("a named header_regexp must compile");
        let matched = config.servers[0]
            .routes
            .iter()
            .find(|route| route.matcher.is_some())
            .expect("a matched route");
        assert!(matches!(
            matched.matcher.as_ref().expect("a matcher"),
            pingclair_core::config::Matcher::HeaderRegexp {
                name: Some(name),
                field,
                ..
            } if name == "mobile" && field == "User-Agent"
        ));
    }

    /// 🔤 `path_regexp [<name>] <pattern>` matches the path against a regular
    /// expression, with an optional name for capture placeholders.
    #[test]
    fn path_regexp_compiles_with_and_without_a_name() {
        let config = crate::compile(
            "example.com {\n    @id path_regexp item ^/item/([0-9]+)$\n    respond @id \"{re.item.1}\"\n    @any path_regexp ^/public$\n    respond @any \"public\"\n}",
        )
        .expect("path_regexp must compile");
        let matchers: Vec<_> = config.servers[0]
            .routes
            .iter()
            .filter_map(|route| route.matcher.clone())
            .collect();
        assert_eq!(matchers.len(), 2);
        assert!(matches!(
            &matchers[0],
            pingclair_core::config::Matcher::PathRegexp {
                name: Some(name),
                pattern,
            } if name == "item" && pattern == "^/item/([0-9]+)$"
        ));
        assert!(matches!(
            &matchers[1],
            pingclair_core::config::Matcher::PathRegexp {
                name: None,
                pattern,
            } if pattern == "^/public$"
        ));
    }

    /// 🚫 A path regexp that cannot compile is refused, and so is a matcher
    /// with the wrong argument count.
    #[test]
    fn malformed_path_regexp_is_refused() {
        for source in [
            "example.com {\n    @x path_regexp \"(unclosed\"\n    respond @x \"y\"\n}",
            "example.com {\n    @x path_regexp a b c\n    respond @x \"y\"\n}",
            "example.com {\n    @x path_regexp\n    respond @x \"y\"\n}",
        ] {
            compile_err(source);
        }
    }

    /// 🚫 Two `path_regexp` directives in one matcher block are refused, and
    /// the refusal names the block and shows the alternative.
    ///
    /// Caddy's JSON matcher holds one pattern, so upstream keeps the last one
    /// silently (caddyserver/caddy#5028 asked for a loud answer); this proxy
    /// used to AND them, so a block that reads as "either path" matched
    /// nothing at all. Neither reading is what the block says.
    #[test]
    fn test_a_second_path_regexp_in_one_block_is_refused() {
        let message = compile_err(
            "example.com {\n    @and {\n        path_regexp ^/a\n        path_regexp b$\n    }\n    respond @and \"matched\"\n}",
        );
        assert!(
            message.contains("path_regexp") && message.contains("@and"),
            "the refusal names the directive and the block: {message}"
        );
        assert!(
            message.contains('|'),
            "the refusal shows the alternative: {message}"
        );

        // 🔤 One pattern that says "either" is what compiles.
        crate::compile(
            "example.com {\n    @either path_regexp ^/a|b$\n    respond @either \"matched\"\n}",
        )
        .expect("one alternation pattern is the supported spelling");
    }

    /// 🚫 The same rule covers `header_regexp` for one field, while two
    /// different fields still AND — that is the reading Caddy's JSON map gives
    /// them.
    #[test]
    fn test_repeated_header_regexp_for_one_field_is_refused() {
        let message = compile_err(
            "example.com {\n    @both {\n        header_regexp X-Env ^prod$\n        header_regexp X-Env ^staging$\n    }\n    respond @both \"matched\"\n}",
        );
        assert!(
            message.contains("header_regexp") && message.contains("X-Env"),
            "the refusal names the field: {message}"
        );

        crate::compile(
            "example.com {\n    @both {\n        header_regexp X-Env ^prod$\n        header_regexp X-Tier ^gold$\n    }\n    respond @both \"matched\"\n}",
        )
        .expect("different fields still AND");
    }

    /// 🩺 Health checking spelled flat, which is how the format spells it.
    #[test]
    fn flat_health_options_configure_the_health_check() {
        let config = crate::compile(
            r#"example.com {
                reverse_proxy localhost:8080 {
                    health_uri /healthz
                    health_interval 10s
                    health_timeout 2s
                    health_status 2xx
                    health_passes 3
                    health_fails 2
                    lb_retries 5
                }
            }"#,
        )
        .expect("the flat spelling must compile");
        match &config.servers[0].routes[0].handler {
            pingclair_core::config::HandlerConfig::ReverseProxy(proxy) => {
                let check = proxy.health_check.as_ref().expect("a health check");
                assert_eq!(check.path, "/healthz");
                assert_eq!(check.interval, 10);
                assert_eq!(check.timeout, 2);
                assert_eq!(check.consecutive_success, 3);
                assert_eq!(check.consecutive_failure, Some(2));
                // 🧭 `2xx` stands for the whole hundred, so an operator can say
                // "any success" without listing five codes.
                assert!(check.expected_statuses.contains(&200));
                assert!(check.expected_statuses.contains(&204));
                assert!(!check.expected_statuses.contains(&301));
                assert_eq!(proxy.retry.max_attempts, 5);
            }
            other => panic!("expected a proxy handler, got {other:?}"),
        }
    }

    /// 🩹 `max_fails` and `fail_duration` configure passive health instead of
    /// being refused. `fail_duration 0` keeps Caddy's meaning — failures are
    /// not remembered — and `max_fails` keeps its `>= 1` bound.
    #[test]
    fn passive_health_options_are_configured_not_refused() {
        let config = crate::compile(
            "example.com {\n    reverse_proxy 127.0.0.1:9000 {\n        max_fails 3\n        fail_duration 30s\n    }\n}",
        )
        .expect("passive health options compile");
        match &config.servers[0].routes[0].handler {
            pingclair_core::config::HandlerConfig::ReverseProxy(proxy) => {
                assert_eq!(proxy.max_fails, Some(3));
                assert_eq!(proxy.fail_duration_ms, Some(30_000));
            }
            other => panic!("expected a proxy handler, got {other:?}"),
        }

        let off = crate::compile(
            "example.com {\n    reverse_proxy 127.0.0.1:9000 {\n        fail_duration 0\n    }\n}",
        )
        .expect("`fail_duration 0` is Caddy's \"do not remember failures\"");
        match &off.servers[0].routes[0].handler {
            pingclair_core::config::HandlerConfig::ReverseProxy(proxy) => {
                assert_eq!(proxy.fail_duration_ms, Some(0));
            }
            other => panic!("expected a proxy handler, got {other:?}"),
        }

        // 🔢 Zero failures before marking down is not a number Caddy accepts,
        // and it would make `max_fails` mean "never mark down".
        compile_err(
            "example.com {\n    reverse_proxy 127.0.0.1:9000 {\n        max_fails 0\n    }\n}",
        );
    }

    /// 🧭 `dynamic a` and `dynamic srv` compile into their DNS source, with
    /// every block option preserved for the runtime refresher.
    #[test]
    fn dynamic_upstream_sources_compile_with_their_options() {
        let config = crate::compile(
            r#":8884 {
                reverse_proxy {
                    dynamic a foo 9000
                }
            }
            :8885 {
                reverse_proxy {
                    dynamic srv _api._tcp.example.com
                }
            }
            :8886 {
                reverse_proxy {
                    dynamic a {
                        name bar
                        port 9001
                        refresh 5m
                        resolvers 8.8.8.8 8.8.4.4
                        dial_timeout 2s
                        versions ipv6
                    }
                }
            }
            :8887 {
                reverse_proxy {
                    dynamic srv {
                        service api
                        proto tcp
                        name example.com
                        refresh 5m
                        resolvers 8.8.8.8
                        dial_timeout 1s
                        grace_period 5s
                    }
                }
            }"#,
        )
        .expect("dynamic sources must compile");
        let handlers: Vec<_> = config
            .servers
            .iter()
            .flat_map(|server| server.routes.iter())
            .map(|route| route.handler.clone())
            .collect();
        assert_eq!(handlers.len(), 4);

        let proxy = |index: usize| match &handlers[index] {
            pingclair_core::config::HandlerConfig::ReverseProxy(proxy) => proxy,
            other => panic!("expected a proxy handler, got {other:?}"),
        };

        let compact_a = proxy(0).dynamic_upstream.as_ref().expect("an A source");
        assert!(matches!(
            &**compact_a,
            pingclair_core::config::DynamicUpstreamConfig::A(source)
                if source.name == "foo" && source.port == 9000
        ));

        let compact_srv = proxy(1).dynamic_upstream.as_ref().expect("an SRV source");
        assert!(matches!(
            &**compact_srv,
            pingclair_core::config::DynamicUpstreamConfig::Srv(source)
                if source.name == "_api._tcp.example.com" && source.service.is_none()
        ));

        let block_a = proxy(2).dynamic_upstream.as_ref().expect("an A source");
        let pingclair_core::config::DynamicUpstreamConfig::A(block_a) = &**block_a else {
            panic!("expected an A source");
        };
        assert_eq!(block_a.name, "bar");
        assert_eq!(block_a.port, 9001);
        assert_eq!(block_a.refresh_secs, Some(300));
        assert_eq!(block_a.resolvers, ["8.8.8.8", "8.8.4.4"]);
        assert_eq!(block_a.dial_timeout_ms, Some(2_000));
        assert_eq!(block_a.fallback_delay_ms, None);
        assert_eq!(block_a.versions.as_deref(), Some("ipv6"));

        let block_srv = proxy(3).dynamic_upstream.as_ref().expect("an SRV source");
        let pingclair_core::config::DynamicUpstreamConfig::Srv(block_srv) = &**block_srv else {
            panic!("expected an SRV source");
        };
        assert_eq!(block_srv.service.as_deref(), Some("api"));
        assert_eq!(block_srv.proto.as_deref(), Some("tcp"));
        assert_eq!(block_srv.name, "example.com");
        assert_eq!(block_srv.refresh_secs, Some(300));
        assert_eq!(block_srv.fallback_delay_ms, None);
        assert_eq!(block_srv.grace_period_ms, Some(5_000));
    }

    /// 🚫 A malformed dynamic source is refused instead of degrading to a
    /// static peer list that never matches the operator's intent.
    #[test]
    fn malformed_dynamic_sources_are_refused() {
        for source in [
            "example.com {\n    reverse_proxy {\n        dynamic cname app\n    }\n}",
            "example.com {\n    reverse_proxy {\n        dynamic srv {\n            service api\n            name example.com\n        }\n    }\n}",
            "example.com {\n    reverse_proxy {\n        dynamic a {\n            name app\n            resolvers not-an-ip\n        }\n    }\n}",
            "example.com {\n    reverse_proxy {\n        dynamic a {\n            name app\n            versions tcp\n        }\n    }\n}",
            "example.com {\n    reverse_proxy {\n        dynamic a {\n            name app\n            dial_fallback_delay 300ms\n        }\n    }\n}",
            "example.com {\n    reverse_proxy {\n        dynamic srv {\n            name _api._tcp.example.com\n            dial_fallback_delay -1s\n        }\n    }\n}",
        ] {
            compile_err(source);
        }
    }

    /// 🔁 Each `lb_retry_match` is its own alternative, and its contents are
    /// joined with AND.
    ///
    /// 🤡 This test used to assert the opposite, and passed. It pinned
    /// `methods == ["POST","PUT"]` and `path_patterns == ["/foo*","/bar*"]`
    /// from a configuration whose six blocks are six *independent* reasons to
    /// retry — so it was recording, as correct, a policy that demanded a POST
    /// **and** a `/foo*` path **and** a 5xx all at once, and that would have
    /// let a later block's method line overwrite an earlier one's. The shape
    /// below is what upstream compiles the same text into: a list of matcher
    /// sets, any of which is enough.
    #[test]
    fn each_lb_retry_match_is_an_independent_alternative() {
        use pingclair_core::config::RetryPredicate;
        let config = crate::compile(
            r#":8884 {
                reverse_proxy 127.0.0.1:65535 {
                    lb_retries 5
                    lb_retry_match {
                        method POST PUT
                    }
                    lb_retry_match {
                        method GET
                        path /foo*
                    }
                    lb_retry_match `{rp.is_transport_error} || {rp.status_code} == 502`
                }
            }"#,
        )
        .expect("retry matches must compile");
        let pingclair_core::config::HandlerConfig::ReverseProxy(proxy) =
            &config.servers[0].routes[0].handler
        else {
            panic!("expected a proxy handler");
        };
        let matchers = &proxy.retry.retry_match;
        assert_eq!(matchers.len(), 3, "three blocks, three alternatives");

        assert_eq!(
            matchers[0],
            RetryPredicate::Method {
                any_of: vec!["POST".into(), "PUT".into()]
            }
        );
        // 🧭 Two conditions in one block are AND'd — the only place AND comes
        // from, and the difference this test exists to hold.
        assert_eq!(
            matchers[1],
            RetryPredicate::All {
                of: vec![
                    RetryPredicate::Method {
                        any_of: vec!["GET".into()]
                    },
                    RetryPredicate::Path {
                        any_of: vec!["/foo*".into()]
                    },
                ]
            }
        );
        assert_eq!(
            matchers[2],
            RetryPredicate::Any {
                of: vec![
                    RetryPredicate::TransportError,
                    RetryPredicate::Status { any_of: vec![502] },
                ]
            }
        );
    }

    /// 🚫 An expression this server cannot evaluate stops the configuration
    /// loading instead of being stored and ignored.
    ///
    /// The old behaviour logged one line at startup and retried anyway, which
    /// is the worst answer available for a directive whose job is to *limit*
    /// retries: someone writing it to protect non-idempotent requests got a
    /// server that kept duplicating them.
    #[test]
    fn an_unevaluatable_retry_expression_is_refused_at_load() {
        let error = compile_err(
            r#":8884 {
                reverse_proxy 127.0.0.1:65535 {
                    lb_retry_match `remote_ip('10.0.0.0/8')`
                }
            }"#,
        );
        assert!(
            error.contains("remote_ip") && error.contains("lb_retry_match"),
            "the refusal must name the condition and the directive; got {error}"
        );

        let error = compile_err(
            r#":8884 {
                reverse_proxy 127.0.0.1:65535 {
                    lb_retry_match `path_regexp('([')`
                }
            }"#,
        );
        assert!(
            error.contains("regex"),
            "an invalid pattern must fail at load, not on the first failed attempt; got {error}"
        );
    }

    /// ⚖️ `weighted_round_robin` carries one inline weight per upstream and
    /// the weights land on the per-upstream options the runtime selects with.
    #[test]
    fn weighted_round_robin_assigns_inline_weights() {
        let config = crate::compile(
            r#":8884 {
                reverse_proxy 127.0.0.1:65535 127.0.0.1:35535 {
                    lb_policy weighted_round_robin 10 1
                }
            }"#,
        )
        .expect("weighted round robin must compile");
        let pingclair_core::config::HandlerConfig::ReverseProxy(proxy) =
            &config.servers[0].routes[0].handler
        else {
            panic!("expected a proxy handler");
        };
        assert_eq!(proxy.load_balance.strategy, "round_robin");
        assert_eq!(
            proxy
                .upstream_options
                .iter()
                .map(|upstream| upstream.weight)
                .collect::<Vec<_>>(),
            [10, 1]
        );
    }

    /// 🧭 `method`/`rewrite` mutate the upstream request; buffer ceilings stay
    /// visible in the compiled configuration.
    #[test]
    fn method_rewrite_and_buffer_ceilings_compile() {
        let config = crate::compile(
            r#"example.com {
                reverse_proxy https://localhost:54321 {
                    method GET
                    rewrite /rewritten?uri={uri}
                    request_buffers 4KB
                    response_buffers unlimited
                }
            }"#,
        )
        .expect("the options must compile");
        let pingclair_core::config::HandlerConfig::ReverseProxy(proxy) =
            &config.servers[0].routes[0].handler
        else {
            panic!("expected a proxy handler");
        };
        assert_eq!(proxy.rewrite_method.as_deref(), Some("GET"));
        assert_eq!(proxy.rewrite_uri.as_deref(), Some("/rewritten?uri={uri}"));
        assert_eq!(proxy.request_buffer_bytes, Some(4_000));
        assert_eq!(proxy.response_buffer_bytes, Some(-1));
    }

    /// 🔢 `KB` is a thousand bytes and `KiB` is 1,024, and a buffer ceiling has
    /// to know the difference for the same reason a size limit does: the
    /// operator wrote a number, and 4.86 % more than that number is not it.
    ///
    /// This is the third place in this codebase where the two were confused
    /// (`request_body max_size` in `18e63ad`, `log roll_size` in `e327d03`).
    /// It stayed wrong longest because nothing read the value — so this test
    /// exists as much to hold the third fix as to prove it.
    #[test]
    fn buffer_sizes_split_si_from_iec() {
        let cases = [
            ("1KB", 1_000),
            ("1KiB", 1_024),
            ("1MB", 1_000_000),
            ("1MiB", 1_048_576),
            ("2048", 2_048),
            ("unlimited", -1),
        ];
        for (written, expected) in cases {
            let config = crate::compile(&format!(
                r#"example.com {{
                    reverse_proxy 127.0.0.1:65535 {{
                        request_buffers {written}
                    }}
                }}"#
            ))
            .expect("the buffer ceiling must compile");
            let pingclair_core::config::HandlerConfig::ReverseProxy(proxy) =
                &config.servers[0].routes[0].handler
            else {
                panic!("expected a proxy handler");
            };
            assert_eq!(
                proxy.request_buffer_bytes,
                Some(expected),
                "`request_buffers {written}` was read as the wrong number of bytes"
            );
        }
    }

    /// 🚫 A unit nobody defined must fail the load rather than parse as its
    /// leading digits — `100mbb` is a typo, and a server that reads it as 100
    /// bytes has silently made the ceiling ten million times too small.
    #[test]
    fn an_unknown_buffer_unit_fails_the_load() {
        let error = crate::compile(
            r#"example.com {
                reverse_proxy 127.0.0.1:65535 {
                    request_buffers 100mbb
                }
            }"#,
        )
        .expect_err("an unknown unit must not compile");
        assert!(
            format!("{error}").contains("mbb"),
            "the error must name the unit it rejected: {error}"
        );
    }

    /// 🩺 A health probe may set the Host header: that is how an operator asks
    /// a different virtual host on the same origin.
    #[test]
    fn health_headers_may_set_host() {
        let config = crate::compile(
            r#"example.com {
                reverse_proxy 127.0.0.1:65535 {
                    health_headers {
                        Host example.com
                        X-Probe probe
                    }
                    health_uri /health
                }
            }"#,
        )
        .expect("Host must be allowed in health-check headers");
        let pingclair_core::config::HandlerConfig::ReverseProxy(proxy) =
            &config.servers[0].routes[0].handler
        else {
            panic!("expected a proxy handler");
        };
        let headers = proxy
            .health_check
            .as_ref()
            .expect("a health check")
            .headers
            .clone();
        assert_eq!(headers.get("Host"), Some(&vec!["example.com".to_string()]));
        assert_eq!(headers.get("X-Probe"), Some(&vec!["probe".to_string()]));
    }

    /// 🧾 `health_headers { <field> [<values...>] }` — every part of that
    /// signature, taken from the upstream fixture that names all four shapes.
    ///
    /// The old reading kept `args[0]` and put it in a one-value-per-name map,
    /// so three of the four shapes lost data and the configuration still
    /// compiled. That is why this is written against the fixture rather than
    /// invented: the shapes that break are the ones nobody thinks to test.
    #[test]
    fn health_headers_keeps_every_value_written_for_a_name() {
        let config = crate::compile(
            r#":8884
            reverse_proxy 127.0.0.1:65535 {
                health_headers {
                    Host example.com
                    X-Header-Key 95ca39e3cbe7
                    X-Header-Keys VbG4NZwWnipo 335Q9/MhqcNU3s2TO
                    X-Empty-Value
                    Same-Key 1
                    Same-Key 2
                }
                health_uri /health
            }"#,
        )
        .expect("the upstream fixture must compile");
        let pingclair_core::config::HandlerConfig::ReverseProxy(proxy) =
            &config.servers[0].routes[0].handler
        else {
            panic!("expected a proxy handler");
        };
        let headers = &proxy.health_check.as_ref().expect("a health check").headers;

        let expect = |name: &str, values: &[&str]| {
            let want: Vec<String> = values.iter().map(|v| v.to_string()).collect();
            assert_eq!(headers.get(name), Some(&want), "header `{name}`");
        };
        expect("Host", &["example.com"]);
        expect("X-Header-Key", &["95ca39e3cbe7"]);
        // 🎯 Several values on one line: `args[1..]` used to be dropped.
        expect("X-Header-Keys", &["VbG4NZwWnipo", "335Q9/MhqcNU3s2TO"]);
        // 🎯 A bare name is an empty value, not an absent header.
        expect("X-Empty-Value", &[""]);
        // 🎯 A repeated name accumulates; it used to be last-one-wins.
        expect("Same-Key", &["1", "2"]);
    }

    /// 🧾 A JSON configuration written before multi-value support still loads.
    ///
    /// The single-string spelling is what every exported config says today, so
    /// refusing it would turn a fix into an upgrade that stops the server. Both
    /// spellings have to mean the same thing.
    #[test]
    fn legacy_single_valued_probe_headers_still_deserialize() {
        let one: pingclair_core::config::HealthCheckConfig =
            serde_json::from_str(r#"{"path":"/health","headers":{"X-Probe":"yes"}}"#).unwrap();
        let many: pingclair_core::config::HealthCheckConfig =
            serde_json::from_str(r#"{"path":"/health","headers":{"X-Probe":["yes"]}}"#).unwrap();
        assert_eq!(one.headers, many.headers);
        assert_eq!(one.headers.get("X-Probe"), Some(&vec!["yes".to_string()]));

        // 🚫 A value that is neither must still be refused by name rather than
        // silently becoming an empty list.
        let error = serde_json::from_str::<pingclair_core::config::HealthCheckConfig>(
            r#"{"path":"/health","headers":{"X-Probe":7}}"#,
        )
        .expect_err("a number is not a header value");
        assert!(
            error.to_string().contains("header value"),
            "the message must say what was expected; got {error}"
        );
    }

    /// 🧭 `handle_response` and `intercept` compile into the response-handler
    /// configuration the runtime evaluates before the client sees a byte.
    #[test]
    fn handle_response_and_intercept_compile() {
        let config = crate::compile(
            r#"example.com {
                reverse_proxy localhost:8080 {
                    @err status 401 403
                    handle_response @err {
                        copy_response_headers {
                            include X-Retry
                        }
                        respond "denied" 403
                    }
                    @ok status 2xx
                    handle_response @ok {
                        copy_response 202
                    }
                }
            }
            intercept.example {
                intercept {
                    @500 status 500
                    replace_status @500 400
                    handle_response {
                        respond "any" 418
                    }
                }
                respond "wrapped"
            }"#,
        )
        .expect("response handlers must compile");

        let example = config
            .servers
            .iter()
            .find(|server| server.name.as_deref() == Some("example.com"))
            .expect("the example.com server");
        let proxy = match &example.routes[0].handler {
            pingclair_core::config::HandlerConfig::ReverseProxy(proxy) => proxy,
            other => panic!("expected a proxy handler, got {other:?}"),
        };
        assert_eq!(proxy.handle_response.len(), 2);
        let pingclair_core::config::ResponseHandlerConfig {
            matcher: Some(matcher),
            status_code: None,
            handlers,
        } = &proxy.handle_response[0]
        else {
            panic!("the first entry must carry a matcher and handlers");
        };
        assert_eq!(matcher.status_codes, [401, 403]);
        assert!(matches!(
            handlers[0],
            pingclair_core::config::HandlerConfig::CopyResponseHeaders { .. }
        ));
        assert!(matches!(
            handlers[1],
            pingclair_core::config::HandlerConfig::Respond {
                status: Some(403),
                ..
            }
        ));
        assert!(matches!(
            proxy.handle_response[1].handlers[0],
            pingclair_core::config::HandlerConfig::CopyResponse {
                status_code: Some(202)
            }
        ));

        let intercept_site = config
            .servers
            .iter()
            .find(|server| server.name.as_deref() == Some("intercept.example"))
            .expect("the intercept.example server");
        let pingclair_core::config::HandlerConfig::Pipeline { handlers } =
            &intercept_site.routes[0].handler
        else {
            panic!("expected a pipeline with intercept and respond");
        };
        let pingclair_core::config::HandlerConfig::Intercept {
            handlers: intercept,
        } = &handlers[0].handler
        else {
            panic!("expected an intercept handler");
        };
        assert_eq!(intercept.len(), 2);
        assert_eq!(
            intercept[0].status_code.as_deref(),
            Some("400"),
            "replace_status folds into the first entry"
        );
        assert!(intercept[1].matcher.is_none());
    }

    /// 🔐 `forward_auth` compiles into a GET proxy subrequest ahead of the backend.
    #[test]
    fn forward_auth_compiles_with_copy_header_renames() {
        let config = crate::compile(
            r#":8881 {
                forward_auth localhost:9000 {
                    uri /auth
                    copy_headers A>1 B C>3 {
                        D
                        E>5
                    }
                }
                reverse_proxy localhost:8080
            }"#,
        )
        .expect("forward_auth must compile");

        let found = config
            .servers
            .iter()
            .flat_map(|server| server.routes.iter())
            .find_map(|route| match &route.handler {
                pingclair_core::config::HandlerConfig::Pipeline { handlers } => {
                    handlers.first().map(|element| &element.handler)
                }
                _ => None,
            })
            .expect("a pipeline");
        let pingclair_core::config::HandlerConfig::ReverseProxy(config) = found else {
            panic!("forward_auth must compile into the leading reverse proxy");
        };
        assert_eq!(config.upstreams, ["localhost:9000"]);
        assert_eq!(config.rewrite_method.as_deref(), Some("GET"));
        assert_eq!(config.rewrite_uri.as_deref(), Some("/auth"));
        assert_eq!(
            config
                .headers_up
                .get("X-Forwarded-Method")
                .and_then(|text| text.as_static_str()),
            Some("{http.request.method}")
        );
        assert_eq!(
            config
                .headers_up
                .get("X-Forwarded-Uri")
                .and_then(|text| text.as_static_str()),
            Some("{http.request.uri}")
        );
        let subrequest = config
            .subrequest
            .as_ref()
            .expect("forward_auth must carry a continuation policy");
        assert_eq!(subrequest.continue_status_classes, [2]);
        let maps: Vec<(&str, Option<&str>)> = config
            .subrequest
            .as_ref()
            .unwrap()
            .copy_headers
            .iter()
            .map(|mapping| (mapping.from.as_str(), mapping.to.as_deref()))
            .collect();
        assert_eq!(
            maps,
            [
                ("A", Some("1")),
                ("B", None),
                ("C", Some("3")),
                ("D", None),
                ("E", Some("5"))
            ]
        );
    }

    /// 🗄️ `header_up` takes the same shapes `header_down` does.
    ///
    /// A three-argument line is the rewrite form — the reference compiles
    /// `header_up X-Foo a b` into a replace without requiring the `>` prefix
    /// — and `?`, which the reference refuses on requests because a default
    /// cannot be decided without the message, is refused here too. Before
    /// this the request half knew only set and delete: `+Name` went upstream
    /// as a literal header name, `?Name` turned every request into a 500 (an
    /// invalid field name the transport rejected, with the client paying for
    /// it), and the three-argument form was refused (#311).
    #[test]
    fn reverse_proxy_header_up_takes_the_same_shapes_as_header_down() {
        use crate::caddyfile::parser::{Handler, adapt, parse};
        let source = r#"
            example.com {
                reverse_proxy 127.0.0.1:3000 {
                    header_up X-Set one
                    header_up +X-Append two
                    header_up -X-Remove
                    header_up X-Rewrite old new
                }
            }
        "#;
        let ast = adapt(parse(source).unwrap()).unwrap();
        let Handler::Proxy(proxy) = &ast.servers[0].inner.routes.as_ref().unwrap().inner.arms[0]
            .inner
            .handler
        else {
            panic!("Expected Proxy handler");
        };
        assert_eq!(
            proxy.header_up.set.get("X-Set").map(String::as_str),
            Some("one")
        );
        assert_eq!(
            proxy
                .header_up
                .add
                .get("X-Append")
                .map(|values| values.as_slice()),
            Some(&["two".to_string()][..])
        );
        assert_eq!(proxy.header_up.remove, vec!["X-Remove".to_string()]);
        assert_eq!(
            (
                proxy.header_up.replace.len(),
                proxy.header_up.replace[0].field.as_str(),
                proxy.header_up.replace[0].search_regexp.as_str(),
                proxy.header_up.replace[0].replace.as_str(),
            ),
            (1, "X-Rewrite", "old", "new"),
            "a three-argument line is the rewrite form on requests too"
        );

        let error = compile_err(
            r#"example.com {
                reverse_proxy localhost:8080 {
                    header_up ?X-Keep kept
                }
            }"#,
        );
        assert!(
            error.contains("response headers only"),
            "the reference refuses `?` on requests; got {error}"
        );
    }

    /// 🏗️ Unix-socket upstreams keep their dial string so the proxy can build
    /// a Unix-domain peer; `unix+h2c//` additionally carries the h2c scheme.
    #[test]
    fn reverse_proxy_accepts_unix_socket_upstreams() {
        for (source, expected) in [
            (
                "example.com {\n    reverse_proxy unix//run/php/php.sock\n}",
                "unix//run/php/php.sock",
            ),
            (
                "example.com {\n    reverse_proxy unix+h2c//run/app.sock\n}",
                "unix+h2c//run/app.sock",
            ),
        ] {
            let config = crate::compile(source)
                .unwrap_or_else(|error| panic!("{source} must compile: {error}"));
            match &config.servers[0].routes[0].handler {
                pingclair_core::config::HandlerConfig::ReverseProxy(proxy) => {
                    assert_eq!(proxy.upstreams, vec![expected.to_string()]);
                }
                other => panic!("expected a proxy handler, got {other:?}"),
            }
        }
    }

    #[test]
    fn reverse_proxy_path_matcher_inside_handle_compiles_scoped() {
        let config = crate::compile(
            r#"example.com {
                handle /ws {
                    reverse_proxy /ws 127.0.0.1:9001
                }
            }"#,
        )
        .expect("a matcher on a directive inside handle must compile");
        let route = &config.servers[0].routes[0];
        assert_eq!(
            route.path, "/ws",
            "the container matcher must stay on the route"
        );
        let pingclair_core::config::HandlerConfig::Pipeline { handlers } = &route.handler else {
            panic!("a handle block compiles to a sequential group");
        };
        let element = handlers
            .iter()
            .find(|element| {
                matches!(
                    &element.handler,
                    pingclair_core::config::HandlerConfig::ReverseProxy(_)
                )
            })
            .expect("reverse proxy element");
        assert!(
            matches!(
                &element.matcher,
                Some(pingclair_core::config::Matcher::Path { patterns })
                    if patterns == &["/ws".to_string()]
            ),
            "the inner /ws must become the element matcher, got {:?}",
            element.matcher
        );
    }

    #[test]
    fn site_address_rejects_port_range() {
        let error = compile_err("localhost:8080-8085 {\n    respond \"x\"\n}");
        assert!(
            error.contains("port range") || error.contains("not supported"),
            "a port-range site address must fail; got {error}"
        );
    }

    #[test]
    fn site_address_rejects_network_prefix() {
        let error = compile_err("tcp/localhost:8080 {\n    respond \"x\"\n}");
        assert!(
            error.contains("network prefix") || error.contains("not supported"),
            "a tcp/ site address must fail; got {error}"
        );
    }

    #[test]
    fn debug_rejects_arguments() {
        let error = compile_err("{\n    debug fales\n}\nexample.com {\n    respond \"x\"\n}");
        assert!(
            error.contains("debug"),
            "`debug fales` must fail; got {error}"
        );
    }

    #[test]
    fn auto_https_requires_an_argument() {
        let error = compile_err("{\n    auto_https\n}\nexample.com {\n    respond \"x\"\n}");
        assert!(
            error.contains("auto_https"),
            "bare auto_https must fail; got {error}"
        );
    }

    /// ⏭️ `header { defer X-Foo bar }` is the block spelling of
    /// `header defer X-Foo bar`, and both compile to the same header operation.
    ///
    /// 🤡 Only the bare `defer` was accepted inside a block, so the spelling
    /// Caddy's own `header` documentation uses was refused as `Directive
    /// 'header defer' expects 0 arguments, got 2` — a message that sends the
    /// reader to count arguments, when the mistake was putting a working form
    /// in the wrong place. `defer` means "apply this once the response is
    /// finished", which is when every response header here is applied anyway,
    /// so it changes nothing and the block form is accepted for the same reason
    /// the top-level one is.
    #[test]
    fn header_defer_is_accepted_inside_a_block() {
        for (source, want_set, want_removed) in [
            (
                ":8080 {\n\theader {\n\t\tdefer X-Foo bar\n\t}\n}",
                Some(("X-Foo", "bar")),
                None,
            ),
            (
                ":8080 {\n\theader {\n\t\tdefer -X-Foo\n\t}\n}",
                None,
                Some("X-Foo"),
            ),
            // 👍 The bare form keeps working, and so does a block that mixes
            // the two spellings.
            (
                ":8080 {\n\theader {\n\t\tdefer\n\t\tX-Foo bar\n\t}\n}",
                Some(("X-Foo", "bar")),
                None,
            ),
            (
                ":8080 {\n\theader {\n\t\tdefer X-Foo bar\n\t\tX-Baz qux\n\t}\n}",
                Some(("X-Foo", "bar")),
                None,
            ),
        ] {
            let config = crate::compile(source).unwrap_or_else(|error| panic!("{source}: {error}"));
            let headers = config
                .servers
                .iter()
                .flat_map(|server| server.routes.iter())
                .filter_map(|route| match &route.handler {
                    HandlerConfig::Headers { set, remove, .. } => {
                        Some((set.clone(), remove.clone()))
                    }
                    _ => None,
                })
                .next()
                .unwrap_or_else(|| panic!("{source} must compile to a header handler"));
            if let Some((name, value)) = want_set {
                assert_eq!(
                    headers.0.get(name).and_then(|text| text.as_static_str()),
                    Some(value),
                    "{source} must set {name}"
                );
            }
            if let Some(name) = want_removed {
                assert!(
                    headers.1.iter().any(|removed| removed == name),
                    "{source} must remove {name}"
                );
            }
        }
    }

    /// 🏷️ A `servers { … }` sub-option this build does not have is refused by
    /// name, not as an unknown word.
    ///
    /// 🤡 `expand_servers_block` lifts the block's children to the global
    /// level, where no arm knew them and the fallback found them in neither
    /// list — so `listener_wrappers` and `timeouts`, both of which Caddy loads,
    /// came back as `Unknown directive 'global: …'`. That is the message this
    /// adapter uses for a misspelling, and it sends the reader looking for the
    /// right spelling of an option that exists upstream.
    #[test]
    fn servers_suboptions_are_refused_by_name() {
        // 📌 `listener_wrappers` left this list when `proxy_protocol` was
        // implemented; the wrappers it cannot honour have their own test below,
        // and the option's own block has one after that.
        let name = "timeouts";
        let message = crate::compile(&format!(
            "{{\n    servers {{\n        {name} {{\n            read_body 30s\n        }}\n    }}\n}}\n\
             :8080 {{\n    respond \"ok\"\n}}"
        ))
        .expect_err("an unimplemented sub-option must be refused")
        .to_string();
        assert!(
            message.contains(name) && message.contains("not supported"),
            "`{name}` must be refused by name rather than as a typo: {message}"
        );
        assert!(
            !message.contains("Unknown directive"),
            "`{name}` is part of the format: {message}"
        );
    }

    /// 🧢 `servers { listener_wrappers { proxy_protocol } }` asks every listener
    /// of every server for a PROXY protocol header.
    ///
    /// 📌 The addressless block is the one spelling that means "every listener"
    /// — in Caddy as well — so the compiled config marks each server's own
    /// listeners and nothing else.
    ///
    /// 🔐 `trusted_proxies` is required of any configuration that asks for the
    /// header, here as everywhere: with no trusted source every peer would be
    /// rejected, so the rule that refuses it is the existing one, reached
    /// through the list this option writes.
    #[test]
    fn listener_wrappers_require_the_header_on_every_listener() {
        let global = "{\n    trusted_proxies static 10.0.0.0/8\n    servers {\n        \
                      listener_wrappers {\n            proxy_protocol\n        }\n    }\n}";
        let config = crate::compile(&format!(
            "{global}\nexample.com:8443 {{\n    respond \"ok\"\n}}\n:8080 {{\n    respond \"ok\"\n}}"
        ))
        .expect("`listener_wrappers { proxy_protocol }` must load");

        assert_eq!(config.servers.len(), 2, "both sites must survive");
        for server in &config.servers {
            assert_eq!(
                server.proxy_protocol_listen, server.listen,
                "site {:?} must require the header on exactly the listeners it declares",
                server.name
            );
            assert!(
                !server.listen.is_empty(),
                "the test is vacuous if the site declares no listener"
            );
        }

        // 🚫 And the request is still governed by the rule that makes it
        // meaningful: no trusted source, no header requirement.
        let message = crate::compile(
            "{\n    servers {\n        listener_wrappers {\n            proxy_protocol\n        }\n    }\n}\n\
             :8080 {\n    respond \"ok\"\n}",
        )
        .expect_err("requiring the header without a trusted source must be refused")
        .to_string();
        assert!(
            message.contains("trusted_proxies"),
            "the refusal must name what is missing: {message}"
        );
    }

    /// 🎯 The behaviour here is upstream's `fallback_policy require`, so that
    /// spelling is accepted — and every other policy is refused, because each
    /// of them names a server that answers a client which never sent the
    /// header.
    ///
    /// 📌 The distinction is measured, not assumed: `caddy v2.11.4` with a bare
    /// `proxy_protocol` answers a request with no header `200`, while this
    /// build refuses the connection. An operator moving a configuration that
    /// relied on that permissiveness has to hear about it, and writing
    /// `fallback_policy require` is how they say what they want either way.
    #[test]
    fn proxy_protocol_options_are_read_only_for_the_policy_this_build_implements() {
        let config = crate::compile(
            "{\n    servers {\n        trusted_proxies static 10.0.0.0/8\n        \
             listener_wrappers {\n            proxy_protocol {\n                \
             fallback_policy require\n            }\n        }\n    }\n}\n\
             :8080 {\n    respond \"ok\"\n}",
        )
        .expect("`fallback_policy require` names the behaviour this build has");
        assert!(
            config.servers[0].proxy_protocol_listen == config.servers[0].listen,
            "the accepted block must still require the header"
        );

        for (option, needle) in [
            ("fallback_policy ignore", "require"),
            ("fallback_policy use", "require"),
            ("fallback_policy reject", "require"),
            ("fallback_policy skip", "require"),
            ("allow 10.0.0.0/8", "trusted_proxies"),
            ("deny 10.0.0.0/8", "trusted_proxies"),
            ("timeout 2s", "deadline"),
        ] {
            let message = crate::compile(&format!(
                "{{\n    servers {{\n        trusted_proxies static 10.0.0.0/8\n        \
                 listener_wrappers {{\n            proxy_protocol {{\n                \
                 {option}\n            }}\n        }}\n    }}\n}}\n\
                 :8080 {{\n    respond \"ok\"\n}}"
            ))
            .expect_err("an option this build cannot honour must be refused")
            .to_string();
            assert!(
                message.contains(needle),
                "refusing `{option}` must say why, mentioning `{needle}`: {message}"
            );
        }
    }

    /// 🚫 The wrappers this build cannot honour are refused by name, with the
    /// reason — never accepted into a listener that would not do what the name
    /// says, and never reported as a misspelling.
    ///
    /// 🤡 `proxy_protocol` is the only wrapper with a meaning here. `http_redirect`
    /// is the tempting one: this server does redirect HTTP to HTTPS, but from
    /// automatic HTTPS on the companion port it creates, not from a wrapper a
    /// listener can select — so a plaintext site declared with `listen` would
    /// never redirect, and accepting the name would promise one.
    #[test]
    fn listener_wrappers_this_build_cannot_honour_are_refused_by_name() {
        for name in ["tls", "http_redirect", "reticulate"] {
            let message = crate::compile(&format!(
                "{{\n    servers {{\n        listener_wrappers {{\n            {name}\n        }}\n    }}\n}}\n\
                 :8080 {{\n    respond \"ok\"\n}}"
            ))
            .expect_err("a wrapper this build cannot honour must be refused")
            .to_string();
            assert!(
                message.contains(name) && message.contains("not supported"),
                "`{name}` must be refused by name: {message}"
            );
            assert!(
                !message.contains("Unknown directive"),
                "the wrapper set is open to plugins upstream, so a name this build \
                 does not know is not evidence of a typo: {message}"
            );
        }
    }

    /// 🚫 A `servers <address>` block names one listener, and this build applies
    /// a `servers` block's options to every listener. For the PROXY protocol
    /// that is not a harmless approximation: the header would be demanded on a
    /// port whose clients never send one, and a connection without it is
    /// rejected — a working site would stop answering.
    ///
    /// 🔌 An addressed block asks for the PROXY header on *its* listener.
    ///
    /// 🤡 The address used to be dropped when the children were lifted, so the
    /// header would have been demanded on every listener — a connection without
    /// it is rejected, so a working site would have stopped answering. The
    /// block is refused outright when its address names no listener, which is
    /// the one shape that cannot be scoped and would otherwise do nothing.
    #[test]
    fn an_addressed_servers_block_scopes_the_proxy_header() {
        let config = crate::compile(
            "{\n    servers :8080 {\n        listener_wrappers {\n            proxy_protocol\n        }\n    }\n    \
             servers {\n        trusted_proxies static 10.0.0.0/8\n    }\n}\n\
             :8080 {\n    respond \"ok\"\n}\n\
             :9090 {\n    respond \"other\"\n}",
        )
        .expect("an addressed `servers` block must compile");
        assert_eq!(
            config.servers[0].proxy_protocol_listen,
            ["[::]:8080"],
            "only the named listener requires the header"
        );
        assert!(
            config.servers[1].proxy_protocol_listen.is_empty(),
            "the other listener must not have been marked"
        );
    }

    /// 🌐 An addressed block's `protocols` decides HTTP/3 for that listener.
    #[test]
    fn an_addressed_servers_block_scopes_http3() {
        let config = crate::compile(
            "{\n    servers :8443 {\n        protocols h1 h2\n    }\n}\n\
             :8443 {\n    respond \"ok\"\n}\n\
             :9443 {\n    respond \"other\"\n}",
        )
        .expect("an addressed `protocols` must compile");
        assert!(
            config.global.http3,
            "the process-wide setting is untouched by one listener's block"
        );
        let options = config
            .global
            .listener_options
            .get(":8443")
            .expect("the addressed block must be carried");
        assert_eq!(options.http3, Some(false));
        assert!(
            !config.global.listener_options.contains_key(":9443"),
            "a listener the operator said nothing about has no entry"
        );
    }

    /// 🛡️ An addressed block's `trusted_proxies` replaces the global list for
    /// that listener — the case the address exists to separate: two deployments
    /// behind different load balancers.
    #[test]
    fn an_addressed_servers_block_scopes_trusted_proxies() {
        let config = crate::compile(
            "{\n    trusted_proxies static 10.0.0.0/8\n    servers :8080 {\n        \
             trusted_proxies static 192.168.0.0/16\n    }\n}\n\
             :8080 {\n    respond \"ok\"\n}",
        )
        .expect("an addressed `trusted_proxies` must compile");
        assert_eq!(config.global.trusted_proxies, ["10.0.0.0/8"]);
        assert_eq!(
            config.global.listener_options[":8080"]
                .trusted_proxies
                .as_deref(),
            Some(["192.168.0.0/16".to_string()].as_slice())
        );
    }

    /// 🚫 A block whose address names no listener is refused.
    ///
    /// 📌 A deliberate divergence: Caddy ignores it silently
    /// (`serveroptions.go` looks for a matching listener and `continue`s), so
    /// the operator gets a server that behaves as though the block were never
    /// written. This build refuses and lists the listeners it does have.
    #[test]
    fn an_addressed_servers_block_that_names_no_listener_is_refused() {
        let message = crate::compile(
            "{\n    servers :9999 {\n        protocols h1 h2\n    }\n}\n\
             :8080 {\n    respond \"ok\"\n}",
        )
        .expect_err("an address no listener has must be refused")
        .to_string();
        assert!(
            message.contains("servers :9999") && message.contains("[::]:8080"),
            "the refusal must name the address and the listeners that exist: {message}"
        );
    }

    /// 🚫 A process-wide option under an address is refused, and the message
    /// says which options can be scoped.
    #[test]
    fn an_addressed_servers_block_refuses_process_wide_options() {
        let message = crate::compile(
            "{\n    servers :8080 {\n        admin off\n    }\n}\n\
             :8080 {\n    respond \"ok\"\n}",
        )
        .expect_err("a process-wide option under an address must be refused")
        .to_string();
        assert!(
            message.contains("servers :8080 { admin }")
                && message.contains("`listener_wrappers`, `protocols`, `trusted_proxies`"),
            "the refusal must name the option and the ones that do work there: {message}"
        );
    }

    /// 🚫 The same address twice is a conflict, not a merge.
    #[test]
    fn an_address_may_only_be_declared_once() {
        let message = crate::compile(
            "{\n    servers :8080 {\n        protocols h1 h2\n    }\n    \
             servers :8080 {\n        protocols h1\n    }\n}\n\
             :8080 {\n    respond \"ok\"\n}",
        )
        .expect_err("a duplicate address must be refused")
        .to_string();
        assert!(
            message.contains("servers :8080") && message.contains("twice"),
            "the refusal must name the address: {message}"
        );
    }

    /// 📊 `metrics` is the one option an addressed block keeps, because it is
    /// app-wide wherever it is written; the addressless block keeps the rest.
    #[test]
    fn an_addressed_servers_block_keeps_metrics_and_the_addressless_block_keeps_the_rest() {
        let config = crate::compile(
            "{\n    servers :80 {\n        metrics\n    }\n    \
             servers {\n        protocols h1 h2\n    }\n}\n\
             :8080 {\n    respond \"ok\"\n}",
        )
        .expect("metrics under an address and options without one both compile");
        assert!(config.global.metrics);
    }

    /// 📴 `ocsp_stapling off` is accepted and names behaviour this build already
    /// has; every other spelling is refused, because this build staples no OCSP
    /// response and `on` would read as though it did.
    ///
    /// 📌 Caddy refuses `on` and the bare option too (`invalid argument 'on'`
    /// and a wrong-argument-count error, verified against v2.11.4), so nothing
    /// that loads upstream is turned away here.
    #[test]
    fn ocsp_stapling_off_is_the_only_spelling_that_describes_this_build() {
        let config =
            crate::compile("{\n    ocsp_stapling off\n}\nexample.com {\n    respond \"ok\"\n}")
                .expect("`ocsp_stapling off` must load");
        assert!(config.global.ocsp_stapling_off);

        // `on` asks for stapling outright, so the message says there is none.
        let on = crate::compile("{\n    ocsp_stapling on\n}\nexample.com {\n    respond \"ok\"\n}")
            .expect_err("`on` must be refused")
            .to_string();
        assert!(
            on.contains("stapling") && on.contains("off"),
            "the refusal must say what this build does instead: {on}"
        );

        // The bare option is a missing argument rather than a request for
        // anything, and it is refused as one — which is upstream's own answer
        // too ("wrong argument count or unexpected line ending").
        let bare = crate::compile("{\n    ocsp_stapling\n}\nexample.com {\n    respond \"ok\"\n}")
            .expect_err("the bare option must be refused")
            .to_string();
        assert!(
            bare.contains("ocsp_stapling") && bare.contains("expects 1 argument"),
            "the bare option must be refused as a missing argument: {bare}"
        );
    }

    /// 🗄️ `storage file_system <path>` names the store; other backends are
    /// refused by name.
    ///
    /// 🤡 The option was refused outright, so the only ways to relocate the
    /// store were an environment variable and a platform convention — a
    /// configuration could not say where its own state lives, and two
    /// configurations on one host could not be pointed at two stores.
    #[test]
    fn the_global_storage_option_names_the_file_backed_store() {
        let config = crate::compile(
            "{\n    storage file_system /srv/pingclair-store\n}\n\
             example.com {\n    respond \"ok\"\n}",
        )
        .expect("`storage file_system <path>` must load");
        assert_eq!(
            config.global.storage_path.as_deref(),
            Some("/srv/pingclair-store")
        );

        // 🗄️ Block form for `file_system`, plus native `s3` and `redis` blocks.
        let fs_block = crate::compile(
            "{\n    storage file_system {\n        root /srv/block-store\n    }\n}\n\
             example.com {\n    respond \"ok\"\n}",
        )
        .expect("`storage file_system { root ... }` must load");
        assert!(matches!(
            fs_block.global.storage,
            Some(pingclair_core::config::TlsStorageConfig::FileSystem(ref fs))
                if fs.root == "/srv/block-store"
        ));

        let s3 = crate::compile(
            "{\n    storage s3 acme-bucket {\n        region us-west-2\n        endpoint http://127.0.0.1:9000\n        prefix pingclair\n        access_key ak\n        secret_key sk\n        use_path_style true\n        timeout 15s\n    }\n}\n\
             example.com {\n    respond \"ok\"\n}",
        )
        .expect("`storage s3` must load");
        assert!(matches!(
            s3.global.storage,
            Some(pingclair_core::config::TlsStorageConfig::S3(ref cfg))
                if cfg.bucket == "acme-bucket"
                    && cfg.region.as_deref() == Some("us-west-2")
                    && cfg.prefix.as_deref() == Some("pingclair")
                    && cfg.use_path_style == Some(true)
                    && cfg.timeout_secs == Some(15)
        ));

        let redis = crate::compile(
            "{\n    storage redis 127.0.0.1:6379 {\n        db 2\n        key_prefix tls\n        password secret\n        timeout 10s\n    }\n}\n\
             example.com {\n    respond \"ok\"\n}",
        )
        .expect("`storage redis` must load");
        assert!(matches!(
            redis.global.storage,
            Some(pingclair_core::config::TlsStorageConfig::Redis(ref cfg))
                if cfg.address.as_deref() == Some("127.0.0.1:6379")
                    && cfg.db == 2
                    && cfg.prefix.as_deref() == Some("tls")
                    && cfg.timeout_secs == Some(10)
        ));

        // 🚫 An unimplemented backend is refused by name, listing the built-in ones.
        let message =
            crate::compile("{\n    storage consul\n}\nexample.com {\n    respond \"ok\"\n}")
                .expect_err("an unimplemented backend must be refused")
                .to_string();
        assert!(
            message.contains("consul")
                && message.contains("file_system")
                && message.contains("s3")
                && message.contains("redis"),
            "the refusal must name the module and the supported backends: {message}"
        );

        // 🚫 Redis clustering / unsupported knobs fail closed.
        for bad in [
            "{\n    storage redis {\n        cluster true\n    }\n}\nexample.com { respond \"ok\" }",
            "{\n    storage redis {\n        encryption_key abc\n    }\n}\nexample.com { respond \"ok\" }",
            "{\n    storage redis {\n        tls_insecure true\n    }\n}\nexample.com { respond \"ok\" }",
            "{\n    storage redis {\n        address 127.0.0.1:6379\n        host 127.0.0.1\n    }\n}\nexample.com { respond \"ok\" }",
            "{\n    storage s3 b {\n        endpoint https://s3.example.test\n        insecure true\n    }\n}\nexample.com { respond \"ok\" }",
            "{\n    storage s3 b {\n        endpoint http://minio.internal:9000\n    }\n}\nexample.com { respond \"ok\" }",
        ] {
            assert!(crate::compile(bad).is_err(), "expected refusal for:\n{bad}");
        }
    }

    /// 📤 `cert_export_dir <path>` sets the export directory, refuses malformed
    /// spellings and duplicate declarations across imported files, and rejects
    /// empty/NUL/overlapping paths inside `validate_config` (Admin JSON path).
    #[test]
    fn cert_export_dir_parses_merges_and_validates_for_both_config_paths() {
        let config = crate::compile(
            "{\n    storage file_system /srv/pingclair-store\n    cert_export_dir /srv/exported-certs\n}\n\
             example.com {\n    respond \"ok\"\n}",
        )
        .expect("`cert_export_dir <path>` must compile");
        assert_eq!(
            config.global.cert_export_dir.as_deref(),
            Some("/srv/exported-certs")
        );

        for invalid in [
            "{\n    cert_export_dir\n}\nexample.com {\n    respond \"ok\"\n}",
            "{\n    cert_export_dir /a /b\n}\nexample.com {\n    respond \"ok\"\n}",
            "{\n    cert_export_dir /a {\n        foo bar\n    }\n}\nexample.com {\n    respond \"ok\"\n}",
            "{\n    cert_export_dir /a\n    cert_export_dir /b\n}\nexample.com {\n    respond \"ok\"\n}",
        ] {
            assert!(
                crate::compile(invalid).is_err(),
                "expected refusal for:\n{invalid}"
            );
        }

        // 🔀 Two files merged with `compile_multiple_files` declaring
        // `cert_export_dir` must conflict cleanly.
        let temp = tempfile::tempdir().expect("temp dir");
        let a = temp.path().join("a.pingclair");
        let b = temp.path().join("b.pingclair");
        std::fs::write(&a, "{\n    cert_export_dir /srv/export-a\n}\n").unwrap();
        std::fs::write(
            &b,
            "{\n    cert_export_dir /srv/export-b\n}\nexample.com {\n    respond \"ok\"\n}\n",
        )
        .unwrap();
        let conflict = crate::compile_multiple_files(&[&a, &b])
            .expect_err("conflicting multi-file cert_export_dir must be refused")
            .to_string();
        assert!(conflict.contains("cert_export_dir"), "{conflict}");

        // 🛡️ Direct `compiler::validate_config` checks match the Admin JSON path.
        for bad_export in [
            "",
            "   ",
            "/srv/bad\0dir",
            "/srv/store",
            "/../srv/store",
            "/srv",
            "/srv/store/certificates",
            "/srv/store/sub/../certificates/local",
            "/srv/store/pki",
            "/srv/store/acme",
        ] {
            let mut candidate = config.clone();
            candidate.global.storage_path = Some("/srv/store".to_string());
            candidate.global.cert_export_dir = Some(bad_export.to_string());
            assert!(
                crate::compiler::validate_config(&candidate).is_err(),
                "expected validate_config refusal for cert_export_dir={bad_export:?}"
            );
        }

        let mut sibling = config;
        sibling.global.storage_path = Some("/srv/store".to_string());
        sibling.global.cert_export_dir = Some("/srv/store-export".to_string());
        crate::compiler::validate_config(&sibling)
            .expect("sibling prefix directory must not falsely collide with storage_path");
    }

    /// 🌐 Caddy 2.11 reads the first `trusted_proxies` token as the name of an
    /// ip_source module, so `static` must be stripped and its ranges kept.
    ///
    /// 🤡 Before this, `static` was read as an address and the whole
    /// configuration was refused with "invalid IP or CIDR `static`" — a
    /// message pointing at the one token a migrating operator copied from the
    /// current documentation, and the workaround (dropping `static`) produced
    /// a file Caddy 2.11 itself refuses. There was no spelling that loaded on
    /// both.
    #[test]
    fn trusted_proxies_accepts_the_static_module() {
        let config = crate::compile(
            "{\n    servers {\n        trusted_proxies static 12.34.56.0/24 2001:db8::/32\n    }\n}\n\
             example.com {\n    listen :80 proxy_protocol\n    respond \"x\"\n}",
        )
        .expect("`trusted_proxies static <cidr…>` must load");
        assert_eq!(
            config.global.trusted_proxies,
            ["12.34.56.0/24", "2001:db8::/32"]
        );
    }

    /// 🌐 `remote_ip private_ranges` and `client_ip private_ranges` expand to
    /// Caddy's own six prefixes at load time — the same list
    /// `trusted_proxies static private_ranges` uses (#195).
    #[test]
    fn ip_matchers_expand_private_ranges() {
        for directive in ["remote_ip", "client_ip"] {
            let config = crate::compile(&format!(
                "example.com {{\n    @local {directive} private_ranges\n    respond @local \"local\"\n}}"
            ))
            .unwrap_or_else(|error| panic!("`{directive} private_ranges` must load: {error}"));
            let matcher = config.servers[0]
                .routes
                .iter()
                .find_map(|route| route.matcher.as_ref())
                .expect("the fixture route has a matcher");
            let json = serde_json::to_value(matcher).expect("a matcher serializes");
            let expanded: Vec<&str> = json[directive]
                .as_array()
                .unwrap_or_else(|| panic!("`{directive}` must carry the ranges: {json}"))
                .iter()
                .map(|range| range.as_str().expect("a range is a string"))
                .collect();
            assert_eq!(
                expanded,
                pingclair_core::config::PRIVATE_RANGES.to_vec(),
                "`{directive} private_ranges` must expand to Caddy's list, in its order"
            );
        }
    }

    /// 🚫 A bare `tls` names nothing, and Caddy refuses it; this server used to
    /// accept it as "automatic HTTPS on", which meant a file Caddy rejects
    /// would start here (#147).
    #[test]
    fn a_bare_site_tls_is_refused_with_the_spellings_that_work() {
        let error = crate::compile("example.com {\n    tls\n    respond \"hi\"\n}")
            .expect_err("a bare `tls` must not load");
        let message = error.to_string();
        for expected in [
            "names nothing",
            "tls internal",
            "tls <cert_file> <key_file>",
            "tls { … }",
            "already gets automatic HTTPS",
        ] {
            assert!(
                message.contains(expected),
                "missing {expected:?} in: {message}"
            );
        }

        // 📌 The spellings that do say something still load, so the refusal is
        // about the empty form rather than about `tls` itself.
        for accepted in [
            "example.com {\n    tls internal\n    respond \"hi\"\n}",
            "example.com {\n    tls admin@example.com\n    respond \"hi\"\n}",
        ] {
            crate::compile(accepted)
                .unwrap_or_else(|error| panic!("`{accepted}` must load: {error}"));
        }

        // 🚧 And a `tls` block option this build has not implemented is still
        // refused by name, which is the other half of #147's `tls` row.
        let unimplemented = crate::compile(
            "example.com {\n    tls {\n        protocols tls1.3\n    }\n    respond \"hi\"\n}",
        )
        .expect_err("an unimplemented TLS option must not load");
        assert!(
            unimplemented.to_string().contains("protocols"),
            "the refusal must name the option: {unimplemented}"
        );
    }

    /// 🧭 `private_ranges` is a keyword inside `static` rather than a module of
    /// its own, and it expands to Caddy's own six prefixes — `127.0.0.1/8` and
    /// `::1` included, because loopback counts as private upstream.
    #[test]
    fn trusted_proxies_static_expands_private_ranges() {
        let config = crate::compile(
            "{\n    servers {\n        trusted_proxies static private_ranges\n    }\n}\n\
             example.com {\n    listen :80 proxy_protocol\n    respond \"x\"\n}",
        )
        .expect("`trusted_proxies static private_ranges` must load");
        assert_eq!(
            config.global.trusted_proxies,
            [
                "192.168.0.0/16",
                "172.16.0.0/12",
                "10.0.0.0/8",
                "127.0.0.1/8",
                "fd00::/8",
                "::1"
            ]
        );
    }

    /// 🚫 A module this build does not implement is refused by name rather than
    /// reported as a malformed address, so the operator is not sent to look for
    /// a typo in a token that is spelled correctly.
    #[test]
    fn trusted_proxies_refuses_an_unimplemented_ip_source_by_name() {
        let error = compile_err(
            "{\n    servers {\n        trusted_proxies fastly\n    }\n}\n\
             example.com {\n    respond \"x\"\n}",
        );
        assert!(
            error.contains("fastly") && error.contains("ip_source"),
            "an unimplemented ip_source must be named as such; got {error}"
        );
    }

    #[test]
    fn trusted_proxies_cloudflare_loads_bare_and_with_options() {
        let bare = crate::compile(
            "{\n    servers {\n        trusted_proxies cloudflare\n    }\n}\n\
             example.com {\n    respond \"x\"\n}",
        )
        .expect("trusted_proxies cloudflare must load");
        assert_eq!(
            bare.global.trusted_proxy_sources,
            [pingclair_core::config::TrustedProxySource::Cloudflare {
                interval_ms: pingclair_core::config::default_cloudflare_ip_interval_ms(),
                timeout_ms: pingclair_core::config::default_cloudflare_ip_timeout_ms(),
            }]
        );

        let tuned = crate::compile(
            "{\n    servers :8443 {\n        trusted_proxies cloudflare {\n            interval 30m\n            timeout 5s\n        }\n    }\n}\n\
             :8443 {\n    respond \"x\"\n}",
        )
        .expect("addressed servers cloudflare trusted_proxies must load");
        let per_listener = tuned
            .global
            .listener_options
            .get(":8443")
            .expect(":8443 options recorded");
        assert_eq!(
            per_listener.trusted_proxy_sources.as_deref(),
            Some(
                [pingclair_core::config::TrustedProxySource::Cloudflare {
                    interval_ms: 1_800_000,
                    timeout_ms: 5_000,
                }]
                .as_slice()
            )
        );
    }

    #[test]
    fn trusted_proxies_cloudflare_refuses_invalid_arguments_and_options() {
        for bad in [
            "{\n    servers {\n        trusted_proxies cloudflare extra\n    }\n}\nexample.com {\n    respond \"x\"\n}",
            "{\n    servers {\n        trusted_proxies cloudflare {\n            interval 0s\n        }\n    }\n}\nexample.com {\n    respond \"x\"\n}",
            "{\n    servers {\n        trusted_proxies cloudflare {\n            timeout 0ms\n        }\n    }\n}\nexample.com {\n    respond \"x\"\n}",
            "{\n    servers {\n        trusted_proxies cloudflare {\n            unknown 10s\n        }\n    }\n}\nexample.com {\n    respond \"x\"\n}",
            "{\n    servers {\n        trusted_proxies cloudflare {\n            interval 1m\n            interval 2m\n        }\n    }\n}\nexample.com {\n    respond \"x\"\n}",
            "{\n    servers {\n        trusted_proxies cloudflare {\n            interval 1h\n        }\n    }\n    servers :8443 {\n        trusted_proxies cloudflare {\n            interval 5m\n        }\n    }\n}\n:8443 {\n    respond \"x\"\n}",
        ] {
            assert!(crate::compile(bad).is_err(), "expected refusal for:\n{bad}");
        }

        // Identical schedule across scopes deduplicates cleanly into one shared feed.
        assert!(
            crate::compile(
                "{\n    servers {\n        trusted_proxies cloudflare {\n            interval 15m\n        }\n    }\n    servers :8443 {\n        trusted_proxies cloudflare {\n            interval 15m\n        }\n    }\n}\n:8443 {\n    respond \"x\"\n}"
            )
            .is_ok()
        );
    }

    /// 📌 The bare address list is this build's own top-level option, which
    /// Caddy does not have, and it keeps loading there on purpose. Inside
    /// `servers {}` Caddy's module spelling is required instead (#142, see
    /// `trusted_proxies_tests`). Asserted so neither can flip silently.
    #[test]
    fn trusted_proxies_bare_address_list_still_loads() {
        let config = crate::compile(
            "{\n    trusted_proxies 10.0.0.0/8\n}\n\
             example.com {\n    listen :80 proxy_protocol\n    respond \"x\"\n}",
        )
        .expect("the top-level bare spelling must keep loading");
        assert_eq!(config.global.trusted_proxies, ["10.0.0.0/8"]);
    }

    #[test]
    fn auto_https_disable_certs_is_reported_as_unsupported() {
        let error =
            compile_err("{\n    auto_https disable_certs\n}\nexample.com {\n    respond \"x\"\n}");
        assert!(
            error.contains("not supported by Pingclair"),
            "disable_certs must be reported as unsupported Caddy syntax; got {error}"
        );
    }

    /// 🔐 `auto_https ignore_loaded_certs` loads, and loads as itself.
    ///
    /// 🚩 It used to be refused alongside `disable_certs` — one arm for two
    /// spellings that mean different things. The assertion is on the mode that
    /// reaches the compiled configuration rather than on the absence of an
    /// error, because the cheaper regression is not "it stops loading": it is
    /// that the spelling keeps loading while being mapped onto `On`, which
    /// drops the one thing the operator asked for and looks like success.
    #[test]
    fn auto_https_ignore_loaded_certs_loads_as_its_own_mode() {
        let config = crate::compile(
            "{\n    auto_https ignore_loaded_certs\n}\nexample.com {\n    respond \"x\"\n}",
        )
        .expect("ignore_loaded_certs must be accepted");
        assert_eq!(
            config.global.auto_https,
            pingclair_core::config::AutoHttpsMode::IgnoreLoadedCerts,
            "the spelling has to survive compilation as its own mode, not as `on`"
        );
    }

    #[test]
    fn method_matcher_rejects_unknown_verbs() {
        let error =
            compile_err("example.com {\n    @x method FOO\n    handle @x {\n respond \"x\"\n }\n}");
        assert!(
            error.contains("FOO"),
            "unknown method must be named; got {error}"
        );
    }

    #[test]
    fn method_matcher_accepts_every_standard_verb() {
        let config = crate::compile(
            r#"example.com {
                @x method GET POST PUT DELETE PATCH HEAD OPTIONS
                handle @x {
        respond "x"
    }
            }"#,
        )
        .expect("all standard verbs must compile");
        assert_eq!(config.servers[0].routes.len(), 1);
    }

    #[test]
    fn header_matcher_rejects_extra_arguments() {
        let error = compile_err(
            "example.com {\n    @x header Foo bar baz\n    handle @x {\n respond \"x\"\n }\n}",
        );
        assert!(
            error.contains("header"),
            "a third header-matcher argument must fail; got {error}"
        );
    }

    #[test]
    fn header_directive_rejects_key_without_value() {
        let error = compile_err("example.com {\n    header X-Only\n}");
        assert!(
            error.contains("header"),
            "`header X-Only` without a value must fail; got {error}"
        );
    }

    /// 🔁 `header <field> <find> <replace>` is a search-and-replace.
    ///
    /// It used to compile to `set <field> <find>` with the third argument read
    /// and discarded — a configuration that loaded, started, and did something
    /// else. The regression this test guards is that silence, not the feature.
    /// 📏 The two steps `roll_size` takes, in a case where they disagree.
    ///
    /// 1,500,000 bytes is what `1500kb` parses to under the SI reading, and a
    /// rotation threshold has mebibyte resolution, so it rounds up to 2 MiB.
    /// A binary-reading parser would have produced 1,536,000 and a version
    /// that skipped the rounding would have kept 1,500,000 — three different
    /// answers, and only one of them matches what the configuration means.
    #[test]
    fn roll_size_parses_as_si_then_rounds_up_to_whole_mebibytes() {
        let config = crate::compile(
            "example.com {\n log {\n output file /tmp/x.log {\n roll_size 1500kb\n }\n }\n              respond \"x\"\n}",
        )
        .unwrap();
        let rotation = config.servers[0]
            .log
            .as_ref()
            .expect("log config")
            .rotation
            .clone();
        assert_eq!(rotation.max_size_bytes, Some(2 * 1024 * 1024));
    }

    #[test]
    fn header_three_arguments_are_a_replacement_not_a_dropped_argument() {
        let config =
            crate::compile("example.com {\n    header X-Foo ^old$ new\n    respond \"x\"\n}")
                .unwrap();
        let route = &config.servers[0].routes[0];
        let found = handlers_of(&route.handler).into_iter().any(|handler| {
            matches!(handler, HandlerConfig::Headers { set, replace, .. }
                if set.is_empty()
                    && replace.len() == 1
                    && replace[0].field == "X-Foo"
                    && replace[0].search_regexp == "^old$"
                    && replace[0].replace == "new")
        });
        assert!(found, "the third argument is the replacement");
    }

    /// 🧭 The prefix wins over the argument count on the response side too,
    /// because both directives read a line through the same function.
    #[test]
    fn header_inline_plus_appends_rather_than_naming_a_header_plus_foo() {
        let config =
            crate::compile("example.com {\n    header +X-Foo bar\n    respond \"x\"\n}").unwrap();
        let route = &config.servers[0].routes[0];
        let found = handlers_of(&route.handler).into_iter().any(|handler| {
            matches!(handler, HandlerConfig::Headers { add, set, .. }
                if add
                    .get("X-Foo")
                    .is_some_and(|values| values.iter().any(|value| value == "bar"))
                    && set.is_empty())
        });
        assert!(
            found,
            "`+X-Foo bar` appends, and does not name a header `+X-Foo`"
        );
    }

    /// ❓ `?X-Foo bar` sets the header only if the response lacks one.
    #[test]
    fn header_question_mark_is_a_conditional_default() {
        let config =
            crate::compile("example.com {\n    header ?X-Foo bar\n    respond \"x\"\n}").unwrap();
        let route = &config.servers[0].routes[0];
        let found = handlers_of(&route.handler).into_iter().any(|handler| {
            matches!(handler, HandlerConfig::Headers { default_set, set, .. }
                if default_set.get("X-Foo").is_some_and(|value| value == "bar") && set.is_empty())
        });
        assert!(found, "`?X-Foo` is a default, not an unconditional set");
    }

    /// 🚫 …and on a request it is refused, because "already there" needs a
    /// response to look at. Upstream refuses it for the same reason.
    #[test]
    fn request_header_question_mark_is_refused() {
        let error = compile_err("example.com {\n request_header ?X-Foo bar\n}");
        assert!(error.contains("request_header"), "got {error}");
    }

    /// ⏭️ `>` and `defer` ask for the operation to happen after the handler
    /// chain, which is the only moment this server applies response headers
    /// anyway. Accepted, and the prefix must not end up in the header's name.
    #[test]
    fn header_defer_spellings_are_accepted_and_do_not_rename_the_header() {
        let config = crate::compile(
            "example.com {\n    header >X-Foo bar\n    header {\n        defer\n        \
             X-Baz qux\n    }\n    respond \"x\"\n}",
        )
        .unwrap();
        let route = &config.servers[0].routes[0];
        let sets: Vec<_> = handlers_of(&route.handler)
            .into_iter()
            .filter_map(|handler| match handler {
                HandlerConfig::Headers { set, .. } => Some(set),
                _ => None,
            })
            .collect();
        assert!(
            sets.iter().any(|set| set.contains_key("X-Foo")),
            "`>X-Foo` sets `X-Foo`, not `>X-Foo`"
        );
        assert!(
            sets.iter().any(|set| set.contains_key("X-Baz")),
            "a `defer` line must not swallow the rest of its block"
        );
    }

    #[test]
    fn header_names_the_shapes_it_cannot_express() {
        for source in [
            // 🚩 Both at once has no defined order, so upstream refuses it.
            "example.com {\n header X-Foo bar {\n X-Baz qux\n }\n}",
            // 🚩 One block has one gate: a second `match` would silently
            // replace the first, which is what upstream refuses it for.
            "example.com {\n header {\n match {\n status 2xx\n }\n match {\n \
             status 404\n }\n }\n}",
            // 🚩 Upstream knows two response matchers, `status` and `header`.
            // A third must be named rather than ignored, or the block would
            // apply to every response while reading as though it did not.
            "example.com {\n header {\n match {\n body foo\n }\n X-Foo bar\n }\n}",
        ] {
            let error = compile_err(source);
            assert!(
                error.contains("header") || error.contains("match"),
                "must be named rather than mangled; got {error} for {source}"
            );
        }
    }

    /// 🚫 A response subroute's `header` block cannot carry a gate.
    ///
    /// Upstream judges such a matcher against the response the subroute itself
    /// produces (`runtime/41/caddy/case-inner-status502`), which this build
    /// does not compose at that point — so the shape is refused rather than
    /// accepted with the gate dropped.
    #[test]
    fn a_gated_header_block_inside_handle_response_is_refused() {
        let error = compile_err(
            "example.com {\n reverse_proxy localhost:8080 {\n @err status 500\n \
             handle_response @err {\n header {\n match {\n status 500\n }\n \
             X-Gated yes\n }\n }\n }\n}",
        );
        assert!(
            error.contains("handle_response"),
            "the refusal has to name the shape that is not implemented; got {error}"
        );
    }

    /// 🔤 `method` is a rewrite of one field, not a handler of its own.
    #[test]
    fn method_directive_sets_the_request_method() {
        let config = crate::compile("example.com {\n    method FOO\n    respond \"x\"\n}").unwrap();
        let route = &config.servers[0].routes[0];
        let found = handlers_of(&route.handler).into_iter().any(|handler| {
            matches!(
                handler,
                HandlerConfig::Rewrite {
                    method: Some(verb),
                    ..
                } if verb == "FOO"
            )
        });
        assert!(found, "`method FOO` must compile to a method rewrite");
    }

    #[test]
    fn method_directive_needs_exactly_one_verb() {
        for source in [
            "example.com {\n    method\n}",
            "example.com {\n    method GET POST\n}",
        ] {
            let error = compile_err(source);
            assert!(error.contains("method"), "got {error}");
        }
    }

    /// 🏷️ The three operations `request_header` offers, in one site.
    #[test]
    fn request_header_directive_sets_adds_and_removes() {
        let config = crate::compile(
            "example.com {\n    request_header Denis Ritchie\n    \
             request_header +Edsger Dijkstra\n    request_header -Wolfram\n    respond \"x\"\n}",
        )
        .unwrap();
        let route = &config.servers[0].routes[0];
        let mut saw_set = false;
        let mut saw_add = false;
        let mut saw_remove = false;
        for handler in handlers_of(&route.handler) {
            if let HandlerConfig::RequestHeaders {
                set, add, remove, ..
            } = handler
            {
                saw_set |= set.get("Denis").is_some_and(|value| value == "Ritchie");
                saw_add |= add
                    .get("Edsger")
                    .is_some_and(|values| values.iter().any(|value| value == "Dijkstra"));
                saw_remove |= remove.iter().any(|name| name == "Wolfram");
            }
        }
        assert!(saw_set && saw_add && saw_remove, "all three forms compile");
    }

    /// 📌 A field with no value sets it to the empty string, which is what a
    /// configuration written for the upstream format means by it. Refusing
    /// would make a working configuration stop working on the way over.
    #[test]
    fn request_header_without_a_value_sets_an_empty_one() {
        let config =
            crate::compile("example.com {\n    request_header X-Trace\n    respond \"x\"\n}")
                .unwrap();
        let route = &config.servers[0].routes[0];
        let found = handlers_of(&route.handler).into_iter().any(|handler| {
            matches!(handler, HandlerConfig::RequestHeaders { set, .. }
                if set
                    .get("X-Trace")
                    .is_some_and(|text| text.as_static_str().unwrap_or_default().is_empty()))
        });
        assert!(found, "`request_header X-Trace` sets an empty value");
    }

    /// 🧭 The prefix wins over the argument count, because that is the order
    /// the upstream parser tests them in. Deciding by arity instead would turn
    /// this line into a search-and-replace and silently change what it does.
    #[test]
    fn request_header_prefix_beats_a_third_argument() {
        let config =
            crate::compile("example.com {\n    request_header +Foo bar baz\n    respond \"x\"\n}")
                .unwrap();
        let route = &config.servers[0].routes[0];
        let found = handlers_of(&route.handler).into_iter().any(|handler| {
            matches!(handler, HandlerConfig::RequestHeaders { add, replace, .. }
                if add
                    .get("Foo")
                    .is_some_and(|values| values.iter().any(|value| value == "bar"))
                    && replace.is_empty())
        });
        assert!(found, "`+Foo bar baz` appends `bar` and ignores `baz`");
    }

    #[test]
    fn request_header_three_arguments_are_a_replacement() {
        let config =
            crate::compile("example.com {\n    request_header Foo ^old$ new\n    respond \"x\"\n}")
                .unwrap();
        let route = &config.servers[0].routes[0];
        let found = handlers_of(&route.handler).into_iter().any(|handler| {
            matches!(handler, HandlerConfig::RequestHeaders { replace, .. }
                if replace.len() == 1
                    && replace[0].field == "Foo"
                    && replace[0].search_regexp == "^old$"
                    && replace[0].replace == "new")
        });
        assert!(found, "three arguments are a search-and-replace");
    }

    /// 🛡️ A bad pattern is refused while compiling, not on the request path.
    #[test]
    fn request_header_rejects_an_invalid_replacement_pattern() {
        let error = compile_err("example.com {\n    request_header Foo ( new\n}");
        assert!(error.contains("request_header"), "got {error}");
    }

    /// 📥 `max_size` is a per-route override of the site's body limit.
    #[test]
    fn request_body_directive_sets_a_max_size() {
        let config =
            crate::compile("example.com {\n    request_body {\n        max_size 1MB\n    }\n}")
                .unwrap();
        let route = &config.servers[0].routes[0];
        let found = handlers_of(&route.handler).into_iter().any(|handler| {
            // 🔢 A million bytes, not a mebibyte: `MB` is SI in this format,
            // and rounding it up to 1,048,576 would grant a 4.9 % larger limit
            // than the author asked for.
            matches!(
                handler,
                HandlerConfig::RequestBody {
                    max_size: Some(1_000_000),
                    ..
                }
            )
        });
        assert!(found, "`max_size 1MB` is 1,000,000 bytes");
    }

    #[test]
    fn request_body_mebibytes_are_distinct_from_megabytes() {
        let config =
            crate::compile("example.com {\n    request_body {\n        max_size 1MiB\n    }\n}")
                .unwrap();
        let route = &config.servers[0].routes[0];
        let found = handlers_of(&route.handler).into_iter().any(|handler| {
            matches!(
                handler,
                HandlerConfig::RequestBody {
                    max_size: Some(1_048_576),
                    ..
                }
            )
        });
        assert!(found, "`max_size 1MiB` is 1,048,576 bytes");
    }

    /// ⏱️ The two deadlines and the replacement parse into the handler.
    ///
    /// 🤡 These three used to be refused by name — `request_body
    /// read_timeout` and friends — so every configuration that used them
    /// failed to load here while Caddy served it. Each is asserted with the
    /// value the format spells, because "it parsed" is not the property that
    /// was missing: the value reaching the handler is.
    #[test]
    fn request_body_deadlines_and_replacement_reach_the_handler() {
        let config = crate::compile(
            "example.com {\n    request_body {\n        read_timeout 5s\n        \
             write_timeout 1500ms\n        set \"hello\"\n    }\n}",
        )
        .unwrap();
        let route = &config.servers[0].routes[0];
        let found = handlers_of(&route.handler).into_iter().any(|handler| {
            matches!(
                handler,
                HandlerConfig::RequestBody {
                    read_timeout_ms: Some(5_000),
                    write_timeout_ms: Some(1_500),
                    set: Some(replacement),
                    ..
                } if replacement == "hello"
            )
        });
        assert!(
            found,
            "`read_timeout 5s`, `write_timeout 1500ms` and `set \"hello\"` must all \
             reach the handler with their values"
        );
    }

    /// 🧾 An empty replacement is the absence of one, which is what Caddy's
    /// `Set != ""` gate means.
    #[test]
    fn an_empty_request_body_replacement_is_no_replacement() {
        let config =
            crate::compile("example.com {\n    request_body {\n        set \"\"\n    }\n}")
                .unwrap();
        let route = &config.servers[0].routes[0];
        let found = handlers_of(&route.handler).into_iter().any(|handler| {
            matches!(
                handler,
                HandlerConfig::RequestBody {
                    set: None,
                    read_timeout_ms: None,
                    write_timeout_ms: None,
                    ..
                }
            )
        });
        assert!(
            found,
            "`set \"\"` must compile to the same thing as leaving `set` out"
        );
    }

    /// 🧾 An empty `request_body` block is a handler that does nothing, which
    /// is what Caddy adapts it to — so it loads rather than failing the route.
    #[test]
    fn an_empty_request_body_block_loads_as_a_no_op() {
        let config = crate::compile("example.com {\n    request_body {\n    }\n}").unwrap();
        let route = &config.servers[0].routes[0];
        let found = handlers_of(&route.handler).into_iter().any(|handler| {
            matches!(
                handler,
                HandlerConfig::RequestBody {
                    max_size: None,
                    read_timeout_ms: None,
                    write_timeout_ms: None,
                    set: None,
                }
            )
        });
        assert!(
            found,
            "an empty block adapts to a `request_body` that does nothing"
        );
    }

    /// 🚫 A misspelled subdirective is unknown, not silently ignored.
    #[test]
    fn request_body_unknown_subdirectives_are_refused() {
        let error =
            compile_err("example.com {\n    request_body {\n        max_bytes 1MB\n    }\n}");
        assert!(
            error.contains("request_body"),
            "the unknown name must be reported against `request_body`; got {error}"
        );
    }

    /// 🔪 `abort` takes nothing at all.
    #[test]
    fn abort_directive_compiles_and_takes_no_arguments() {
        let config = crate::compile("example.com {\n    abort\n}").unwrap();
        let route = &config.servers[0].routes[0];
        assert!(
            handlers_of(&route.handler)
                .into_iter()
                .any(|handler| matches!(handler, HandlerConfig::Abort)),
            "`abort` compiles to the abort handler"
        );
        let error = compile_err("example.com {\n    abort 503\n}");
        assert!(error.contains("abort"), "got {error}");
    }

    /// 📊 The path in `metrics /metrics` is a matcher, not an argument.
    ///
    /// Upstream's handler parser refuses every positional argument and lets the
    /// registration helper claim the matcher token first, so a route matched on
    /// `/metrics` is the only reading. Written down because the two spellings
    /// look identical and mean opposite things: a path *argument* would make
    /// this endpoint answer every request on the site.
    #[test]
    fn metrics_directive_takes_a_path_matcher_and_not_an_argument() {
        let config = crate::compile(":80 {\n    metrics /metrics\n}").unwrap();
        let route = &config.servers[0].routes[0];
        assert_eq!(route.path, "/metrics", "the path became the route matcher");
        assert!(
            handlers_of(&route.handler)
                .into_iter()
                .any(|handler| matches!(
                    handler,
                    HandlerConfig::Metrics {
                        disable_openmetrics: false
                    }
                )),
            "`metrics` compiles to the metrics handler"
        );

        let config =
            crate::compile(":80 {\n    metrics /metrics {\n        disable_openmetrics\n    }\n}")
                .unwrap();
        assert!(
            handlers_of(&config.servers[0].routes[0].handler)
                .into_iter()
                .any(|handler| matches!(
                    handler,
                    HandlerConfig::Metrics {
                        disable_openmetrics: true
                    }
                )),
            "the subdirective reaches the handler"
        );

        let error = compile_err(":80 {\n    metrics /metrics extra\n}");
        assert!(error.contains("metrics"), "got {error}");
        let error = compile_err(":80 {\n    metrics {\n        disable_open_metrics\n    }\n}");
        assert!(
            error.contains("disable_open_metrics"),
            "a misspelled subdirective is named, not dropped; got {error}"
        );
    }

    /// 📊 A `metrics` block written twice merges instead of replacing.
    ///
    /// The same option can be written globally and again inside `servers`, and
    /// they are read at different points. Merging is what makes the order they
    /// appear in irrelevant; last-one-wins would make the meaning depend on the
    /// layout. Both fixtures upstream ships for this expect one merged answer.
    #[test]
    fn metrics_options_merge_across_global_and_servers_blocks() {
        let config = crate::compile(
            "{\n    metrics\n    servers :80 {\n        metrics {\n            per_host\n\
                     }\n    }\n}\n:80 {\n    respond \"Hello\"\n}",
        )
        .unwrap();
        assert!(config.global.metrics, "bare `metrics` still means collect");
        assert!(
            config.global.metrics_options.per_host,
            "the nested block's answer survived the flattening"
        );

        // 🧩 `adapt`, not `compile`: `otlp` is parsed and merged here, and
        // ``validate_config`` is what refuses it — a document this build cannot
        // provision is still adapted, which is the whole adapt/validate split.
        let config = crate::adapt(
            "{\n    metrics {\n        observe_catchall_hosts\n        otlp\n    }\n}\n\
             :80 {\n    respond \"Hello\"\n}",
        )
        .unwrap();
        assert!(config.global.metrics_options.observe_catchall_hosts);
        assert!(config.global.metrics_options.otlp);
        assert!(
            !config.global.metrics_options.per_host,
            "an option nobody wrote stays off"
        );
    }

    /// 🚫 Inside `servers`, only `per_host` exists — and saying so beats
    /// "unrecognized", which sends an operator hunting for a typo that is not
    /// there. Flattening is what destroys the distinction, so the check has to
    /// happen before it.
    #[test]
    fn nested_servers_metrics_block_accepts_only_per_host() {
        for option in ["otlp", "observe_catchall_hosts"] {
            let error = compile_err(&format!(
                "{{\n    servers :80 {{\n        metrics {{\n            {option}\n\
                         }}\n    }}\n}}\n:80 {{\n    respond \"x\"\n}}"
            ));
            assert!(
                error.contains(option) && error.contains("servers"),
                "`{option}` must be refused by name and by place; got {error}"
            );
        }
        let error = compile_err(
            "{\n    servers :80 {\n        metrics {\n            per_hosts\n        }\n    }\n}\n\
             :80 {\n    respond \"x\"\n}",
        );
        assert!(error.contains("per_hosts"), "got {error}");
    }

    #[test]
    fn admin_block_rejects_unknown_subdirectives() {
        // 🌐 `origins` and `enforce_origin` are implemented as of Day 24, so
        // this test no longer asserts the whole block is refused — it asserts
        // the fail-closed property that *survives* implementation: a
        // subdirective nobody implemented must still be named, not dropped.
        let error = compile_err(
            r#"{
                admin :2019 {
                    origins http://localhost:2019
                    orgins http://typo.example
                }
            }
            example.com {
                respond "x"
            }"#,
        );
        assert!(
            error.contains("orgins"),
            "an unknown admin subdirective must be named; got {error}"
        );
    }

    /// 🧭 A global option the format defines and this build does not have
    /// must say so, rather than reading as a typo.
    ///
    /// `default_bind` used to be the example here; it is implemented now, so
    /// the test moved to one that is still missing. Keeping a *live* example
    /// is the point — a test pinned to an option that later gets implemented
    /// stops testing the property it was written for.
    #[test]
    fn known_caddy_global_options_are_reported_as_unsupported() {
        let error =
            compile_err("{\n    shutdown_delay 10s\n}\nexample.com {\n    respond \"x\"\n}");
        assert!(
            error.contains("not supported by Pingclair"),
            "shutdown_delay must be reported as unsupported Caddy syntax; got {error}"
        );
    }

    /// 🌐 `default_bind` reaches the sites that named no bind of their own,
    /// and leaves alone the ones that did.
    #[test]
    fn default_bind_fills_in_only_the_sites_that_named_none() {
        let config = crate::compile(
            "{\n default_bind 127.0.0.1\n}\nexample.com {\n respond \"a\"\n}\n             other.example {\n bind 10.0.0.1\n respond \"b\"\n}",
        )
        .unwrap();
        let bind_of = |name: &str| {
            config
                .servers
                .iter()
                .find(|server| server.names.iter().any(|host| host == name))
                .and_then(|server| server.bind.clone())
        };
        assert_eq!(bind_of("example.com").as_deref(), Some("127.0.0.1"));
        assert_eq!(
            bind_of("other.example").as_deref(),
            Some("10.0.0.1"),
            "a site's own bind wins over the global default"
        );
    }

    /// 🔄 A renewal window is a fraction, and the ends of the range are not
    /// fractions anyone means: zero renews after expiry, one renews always.
    #[test]
    fn renewal_window_ratio_takes_a_fraction_and_refuses_the_ends() {
        let config =
            crate::compile("{\n renewal_window_ratio 0.1666\n}\nexample.com {\n respond \"x\"\n}")
                .unwrap();
        assert_eq!(config.global.renewal_window_ratio, Some(0.1666));
        for bad in ["0", "1", "-0.5", "1.5", "soon"] {
            let error = compile_err(&format!(
                "{{\n renewal_window_ratio {bad}\n}}\nexample.com {{\n respond \"x\"\n}}"
            ));
            assert!(
                error.contains("renewal_window_ratio"),
                "`{bad}` must be refused; got {error}"
            );
        }
    }

    /// 🔄 A site's renewal window reaches the compiled configuration, and the
    /// same range and message apply as in the global position.
    ///
    /// 🚩 This is the compat gap: the site-level spelling was refused as
    /// unimplemented while the global one worked, so a Caddyfile that moved the
    /// value one line up or down changed from loading to not loading. The
    /// assertion is on the compiled value rather than on the absence of an
    /// error, because the cheaper regression is a site block that parses and
    /// then drops the option on the floor.
    #[test]
    fn a_site_renewal_window_reaches_the_compiled_configuration() {
        let config = crate::compile(
            "example.com {\n tls {\n  renewal_window_ratio 0.25\n }\n respond \"x\"\n}",
        )
        .expect("a site-level renewal window must be accepted");
        assert_eq!(
            config.servers[0]
                .tls
                .as_ref()
                .expect("the site has TLS")
                .renewal_window_ratio,
            Some(0.25)
        );
        assert_eq!(
            config.global.renewal_window_ratio, None,
            "a site's policy is not the global one — the two decide different names"
        );

        for bad in ["0", "1", "-0.5", "1.5", "soon"] {
            let error = compile_err(&format!(
                "example.com {{\n tls {{\n  renewal_window_ratio {bad}\n }}\n respond \"x\"\n}}"
            ));
            assert!(
                error.contains("renewal_window_ratio"),
                "`{bad}` must be refused at site level too; got {error}"
            );
        }
    }

    /// 🔗 Well-formed `preferred_chains`, `acme_ca`, `acme_ca_root`, and per-site
    /// `tls { ca … ca_root … preferred_chains … }` compile cleanly, while
    /// contradictory forms, multi-file conflicts, and `on_demand*` stay refused.
    #[test]
    fn preferred_chains_compiles_valid_forms_and_refuses_contradictions() {
        use pingclair_core::config::PreferredChains;

        let smallest =
            crate::compile("{\n preferred_chains smallest\n}\nexample.com {\n respond \"x\"\n}")
                .expect("preferred_chains smallest must compile");
        assert_eq!(
            smallest.global.preferred_chains,
            Some(PreferredChains::Smallest)
        );

        let root_cn = crate::compile(
            "{\n preferred_chains {\n root_common_name \"ISRG Root X1\"\n }\n}\nexample.com {\n respond \"x\"\n}",
        )
        .expect("preferred_chains root_common_name must compile");
        assert_eq!(
            root_cn.global.preferred_chains,
            Some(PreferredChains::RootCommonName(vec![
                "ISRG Root X1".to_string()
            ]))
        );

        let any_cn = crate::compile(
            "{\n preferred_chains {\n any_common_name \"R11\"\n }\n}\nexample.com {\n respond \"x\"\n}",
        )
        .expect("preferred_chains any_common_name must compile");
        assert_eq!(
            any_cn.global.preferred_chains,
            Some(PreferredChains::AnyCommonName(vec!["R11".to_string()]))
        );

        let full = crate::compile(
            r#"{
                acme_ca https://acme-global.sandbox.test/directory
                acme_ca_root /etc/pingclair/global-root.pem
                preferred_chains smallest
            }
            example.com {
                tls {
                    ca https://acme-site.sandbox.test/directory
                    ca_root /etc/pingclair/site-root-1.pem
                    ca_root /etc/pingclair/site-root-2.pem
                    preferred_chains {
                        root_common_name "Custom Root"
                    }
                }
                respond "x"
            }"#,
        )
        .expect("global and per-site ACME issuer options must compile");
        assert_eq!(
            full.global.acme_ca.as_deref(),
            Some("https://acme-global.sandbox.test/directory")
        );
        assert_eq!(
            full.global.acme_ca_root.as_deref(),
            Some("/etc/pingclair/global-root.pem")
        );
        let site_tls = full.servers[0].tls.as_ref().expect("site tls");
        assert!(
            site_tls.auto,
            "tls {{ ca … }} must imply automatic issuance"
        );
        assert_eq!(
            site_tls.ca.as_deref(),
            Some("https://acme-site.sandbox.test/directory")
        );
        assert_eq!(
            site_tls.ca_roots,
            vec![
                "/etc/pingclair/site-root-1.pem".to_string(),
                "/etc/pingclair/site-root-2.pem".to_string(),
            ]
        );
        assert_eq!(
            site_tls.preferred_chains,
            Some(PreferredChains::RootCommonName(vec![
                "Custom Root".to_string()
            ]))
        );

        for contradictory in [
            "{\n preferred_chains largest\n}\nexample.com {\n respond \"x\"\n}",
            "{\n preferred_chains smallest {\n root_common_name X\n }\n}\nexample.com {\n respond \"x\"\n}",
            "{\n preferred_chains {\n root_common_name X\n any_common_name Y\n }\n}\nexample.com {\n respond \"x\"\n}",
            "{\n preferred_chains {\n }\n}\nexample.com {\n respond \"x\"\n}",
            "{\n preferred_chains {\n root_common_name X {\n bad\n }\n }\n}\nexample.com {\n respond \"x\"\n}",
            "{\n preferred_chains smallest\n preferred_chains smallest\n}\nexample.com {\n respond \"x\"\n}",
        ] {
            let error = compile_err(contradictory);
            assert!(
                error.contains("preferred_chains"),
                "must be refused with its own name; got {error}"
            );
        }

        // 🚫 Multi-file conflicting `acme_ca` and `acme_ca_root` must fail closed.
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.pingclair");
        let b = dir.path().join("b.pingclair");
        std::fs::write(&a, "{\n acme_ca https://acme-a.sandbox.test/dir\n}\n").unwrap();
        std::fs::write(
            &b,
            "{\n acme_ca https://acme-b.sandbox.test/dir\n}\nexample.com {\n respond \"ok\"\n}\n",
        )
        .unwrap();
        let ca_conflict = crate::compile_multiple_files(&[&a, &b])
            .expect_err("conflicting multi-file acme_ca must fail")
            .to_string();
        assert!(ca_conflict.contains("acme_ca"), "{ca_conflict}");

        std::fs::write(&a, "{\n acme_ca_root /etc/a.pem\n}\n").unwrap();
        std::fs::write(
            &b,
            "{\n acme_ca_root /etc/b.pem\n}\nexample.com {\n respond \"ok\"\n}\n",
        )
        .unwrap();
        let root_conflict = crate::compile_multiple_files(&[&a, &b])
            .expect_err("conflicting multi-file acme_ca_root must fail")
            .to_string();
        assert!(root_conflict.contains("acme_ca_root"), "{root_conflict}");

        // 🚫 On-demand issuance remains explicitly out of scope and refused by name.
        assert!(
            compile_err("{\n on_demand_tls {\n }\n}\nexample.com {\n respond \"x\"\n}")
                .contains("on_demand_tls")
        );
        assert!(
            compile_err("example.com {\n tls {\n on_demand\n }\n respond \"x\"\n}")
                .contains("on_demand")
        );
    }

    #[test]
    fn acme_eab_and_issuer_acme_compile_identically_and_fail_closed() {
        // Global `acme_eab` + flat `tls { eab }` + `tls { issuer acme { ... } }`.
        let global_cfg = crate::compile(
            r#"
{
    acme_ca https://acme.example.test/directory
    acme_eab {
        key_id global-kid
        mac_key dGVzdC1tYWMta2V5LWZvci1leGFtcGxl
    }
}
example.com {
    respond "ok"
}
"#,
        )
        .expect("global acme_eab must compile");
        let global_eab = global_cfg
            .global
            .acme_eab
            .as_ref()
            .expect("global acme_eab present");
        assert_eq!(global_eab.key_id, "global-kid");
        assert_eq!(
            global_eab.mac_key.expose(),
            "dGVzdC1tYWMta2V5LWZvci1leGFtcGxl"
        );
        assert!(!format!("{global_eab:?}").contains("dGVzdC1tYWMta2V5LWZvci1leGFtcGxl"));

        let flat_cfg = crate::compile(
            r#"
example.com {
    tls {
        ca https://acme.example.test/directory
        ca_root /etc/pingclair/root.pem
        email ops@example.test
        eab site-kid dGVzdC1zaXRlLW1hYy1rZXk
        preferred_chains smallest
    }
    respond "ok"
}
"#,
        )
        .expect("flat tls eab must compile");
        let issuer_cfg = crate::compile(
            r#"
example.com {
    tls {
        issuer acme {
            dir https://acme.example.test/directory
            trusted_roots /etc/pingclair/root.pem
            email ops@example.test
            eab site-kid dGVzdC1zaXRlLW1hYy1rZXk
            preferred_chains smallest
        }
    }
    respond "ok"
}
"#,
        )
        .expect("tls issuer acme must compile");

        let flat_tls = flat_cfg.servers[0].tls.as_ref().expect("flat tls");
        let issuer_tls = issuer_cfg.servers[0].tls.as_ref().expect("issuer tls");
        assert_eq!(
            serde_json::to_value(flat_tls).unwrap(),
            serde_json::to_value(issuer_tls).unwrap(),
            "flat tls options and `tls {{ issuer acme {{ ... }} }}` must compile identically"
        );
        assert!(
            flat_tls.auto,
            "tls eab implies automatic certificate management"
        );

        // Bare `tls { eab }` also implies `auto = true`, and `issuer acme` aliases (`ca`, `ca_root`) work.
        let alias_cfg = crate::compile(
            r#"
example.com {
    tls {
        issuer acme {
            ca https://acme.example.test/directory
            ca_root /etc/pingclair/root.pem
            eab alias-kid YWJjZA==
        }
    }
    respond "ok"
}
"#,
        )
        .expect("issuer acme aliases and padded base64url must compile");
        let alias_tls = alias_cfg.servers[0].tls.as_ref().expect("alias tls");
        assert!(alias_tls.auto);
        assert_eq!(
            alias_tls.ca.as_deref(),
            Some("https://acme.example.test/directory")
        );
        assert_eq!(alias_tls.ca_roots, vec!["/etc/pingclair/root.pem"]);
        assert_eq!(alias_tls.eab.as_ref().unwrap().key_id, "alias-kid");

        // Refusals: unknown issuer, unknown subdirective, duplicate/conflicting fields, internal, malformed global block.
        for (input, expected) in [
            (
                "example.com {\n tls {\n issuer zerossl\n }\n respond \"x\"\n}",
                "zerossl",
            ),
            (
                "example.com {\n tls {\n issuer\n }\n respond \"x\"\n}",
                "issuer",
            ),
            (
                "example.com {\n tls {\n issuer acme extra\n }\n respond \"x\"\n}",
                "issuer acme",
            ),
            (
                "example.com {\n tls {\n issuer acme {\n unknown_opt 1\n }\n }\n respond \"x\"\n}",
                "unknown_opt",
            ),
            (
                "example.com {\n tls {\n eab k1 YWJj\n issuer acme {\n eab k2 ZGVm\n }\n }\n respond \"x\"\n}",
                "eab",
            ),
            (
                "example.com {\n tls {\n ca https://a.test/dir\n issuer acme {\n dir https://b.test/dir\n }\n }\n respond \"x\"\n}",
                "ca",
            ),
            (
                "example.com {\n tls {\n ca_root /a.pem\n issuer acme {\n trusted_roots /b.pem\n }\n }\n respond \"x\"\n}",
                "ca_root",
            ),
            (
                "example.com {\n tls {\n email a@test\n issuer acme {\n email b@test\n }\n }\n respond \"x\"\n}",
                "email",
            ),
            (
                "example.com {\n tls {\n issuer acme\n issuer acme\n }\n respond \"x\"\n}",
                "issuer",
            ),
            (
                "example.com {\n tls internal {\n eab k1 YWJj\n }\n respond \"x\"\n}",
                "internal",
            ),
            (
                "example.com {\n tls internal {\n issuer acme\n }\n respond \"x\"\n}",
                "internal",
            ),
            (
                "example.com {\n tls internal {\n issuer acme {\n disable_http_challenge\n }\n }\n respond \"x\"\n}",
                "internal",
            ),
            (
                "example.com {\n tls {\n issuer acme {\n disable_http_challenge extra\n }\n }\n respond \"x\"\n}",
                "disable_http_challenge",
            ),
            (
                "example.com {\n tls {\n issuer acme {\n disable_tlsalpn_challenge extra\n }\n }\n respond \"x\"\n}",
                "disable_tlsalpn_challenge",
            ),
            (
                "example.com {\n tls {\n issuer acme {\n alt_tlsalpn_port 0\n }\n }\n respond \"x\"\n}",
                "alt_tlsalpn_port",
            ),
            (
                "example.com {\n tls {\n issuer acme {\n alt_tlsalpn_port notaport\n }\n }\n respond \"x\"\n}",
                "alt_tlsalpn_port",
            ),
            (
                "example.com {\n tls {\n issuer acme {\n alt_tlsalpn_port 8443\n alt_tlsalpn_port 9443\n }\n }\n respond \"x\"\n}",
                "alt_tlsalpn_port",
            ),
            (
                "example.com {\n tls {\n issuer acme {\n disable_http_challenge\n disable_tlsalpn_challenge\n }\n }\n respond \"x\"\n}",
                "DNS-01",
            ),
            (
                "{\n acme_eab {\n key_id only-id\n }\n}\nexample.com {\n respond \"x\"\n}",
                "mac_key",
            ),
            (
                "{\n acme_eab {\n mac_key YWJj\n }\n}\nexample.com {\n respond \"x\"\n}",
                "key_id",
            ),
            (
                "{\n acme_eab {\n key_id k\n mac_key YWJj\n }\n acme_eab {\n key_id k2\n mac_key ZGVm\n }\n}\nexample.com {\n respond \"x\"\n}",
                "acme_eab",
            ),
            (
                "{\n acme_eab k YWJj\n}\nexample.com {\n respond \"x\"\n}",
                "acme_eab",
            ),
            (
                "example.com {\n tls {\n eab k1 secret+with/std\n }\n respond \"x\"\n}",
                "base64url",
            ),
        ] {
            let err = compile_err(input);
            assert!(
                err.contains(expected),
                "expected `{expected}` in error for:\n{input}\ngot: {err}"
            );
            assert!(
                !err.contains("secret+with/std"),
                "error must never echo mac_key: {err}"
            );
        }

        // Multi-file conflicting `acme_eab` must fail closed.
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.pingclair");
        let b = dir.path().join("b.pingclair");
        std::fs::write(&a, "{\n acme_eab {\n key_id a\n mac_key YWJj\n }\n}\n").unwrap();
        std::fs::write(
            &b,
            "{\n acme_eab {\n key_id b\n mac_key ZGVm\n }\n}\nexample.com {\n respond \"ok\"\n}\n",
        )
        .unwrap();
        let eab_conflict = crate::compile_multiple_files(&[&a, &b])
            .expect_err("conflicting multi-file acme_eab must fail")
            .to_string();
        assert!(eab_conflict.contains("acme_eab"), "{eab_conflict}");
    }

    #[test]
    fn known_caddy_directives_are_reported_as_unsupported() {
        // 🧭 Driven from the registry rather than naming one directive, because
        // the hand-picked example goes stale the day it gets implemented — and
        // then this test proves nothing while still passing. It named `metrics`
        // until `metrics` was implemented, at which point it was asserting that
        // a working directive fails.
        for directive in crate::caddyfile::recognised_but_unimplemented() {
            let error = compile_err(&format!("example.com {{\n    {directive}\n}}"));
            assert!(
                error.contains("not supported by Pingclair") || error.contains("Unknown directive"),
                "`{directive}` is recognised but unimplemented, so writing it must be \
                 refused by name; got {error}"
            );
        }
    }

    #[test]
    fn typo_directives_stay_unknown_directive_errors() {
        let error = compile_err("example.com {\n    respnd \"x\"\n}");
        assert!(
            error.contains("Unknown directive 'respnd'"),
            "a typo must remain an unknown-directive error; got {error}"
        );
    }

    /// 🎯 A matcher on `encode` must be refused for the reason it is actually
    /// refused for.
    ///
    /// Compression here belongs to the server, so "compress only under this
    /// path" has nowhere to go. The failure was already correct; the *message*
    /// was not. It read `unknown coding /exact`, which points at the one thing
    /// in the line that is spelled exactly right and sends the operator hunting
    /// for a typo instead of restructuring the site.
    #[test]
    fn encode_with_a_matcher_explains_that_compression_is_per_server() {
        for source in [
            "example.com {\n    encode /exact gzip\n}",
            "example.com {\n    encode /assets/* gzip\n}",
            "example.com {\n    @static path /static/*\n    encode @static gzip\n}",
        ] {
            let error = compile_err(source);
            assert!(
                !error.contains("unknown coding"),
                "the matcher must not be reported as a coding; got {error}"
            );
            assert!(
                error.contains("per server"),
                "the error must say compression is a server property; got {error}"
            );
        }
    }

    /// 🌐 `*` is the matcher that matches everything, so it says nothing that
    /// the absence of a matcher does not already say. It compiles, and the
    /// codings after it are still read.
    #[test]
    fn encode_accepts_the_match_everything_token() {
        let config = crate::compile("example.com {\n    encode * zstd gzip\n}")
            .expect("`encode * zstd gzip` must compile");
        let encodings = &config.servers[0].encodings;
        assert_eq!(
            encodings,
            &[
                pingclair_core::config::Encoding::Zstd,
                pingclair_core::config::Encoding::Gzip
            ],
            "the codings after `*` must survive, in order"
        );
    }

    /// 🎯 A `respond` with nothing to respond with is refused, in all three
    /// spellings the matcher rule can produce.
    ///
    /// This used to compile to "200, empty body". The reason it must not is
    /// that `respond /health` has two readings and this project has shipped
    /// both: first the path became the response *text*, then it became a
    /// matcher with an empty body. Neither reading is more obviously right, so
    /// the config is ambiguous and the load is where that gets said.
    #[test]
    fn respond_without_a_status_or_body_is_refused() {
        for source in [
            "example.com {\n    respond\n}",
            "example.com {\n    respond /health\n}",
            "example.com {\n    @api path /api/*\n    respond @api\n}",
        ] {
            let error = compile_err(source);
            assert!(
                error.contains("status code") && error.contains("body"),
                "the error must say what is missing; got {error}"
            );
        }
    }

    /// 🎯 The first cursor-driven directive must agree with the string path it
    /// replaced, including where the two deliberately disagree.
    ///
    /// A snippet argument is that case. `import comp gzip` substitutes `gzip`
    /// into the directive's *text*, so the tokens in the file still say
    /// `{args[0]}` while `args` says `gzip`. A cursor that read the tokens here
    /// would report an unknown coding named `{args[0]}` — so a synthesised
    /// directive carries no token run, and the parser falls back. This test
    /// fails if that fallback is ever dropped.
    #[test]
    fn a_cursor_driven_directive_falls_back_for_substituted_arguments() {
        let config = crate::compile(
            "(comp) {\n    encode {args[0]}\n}\nexample.com {\n    import comp gzip\n}",
        )
        .expect("a snippet argument must reach `encode`");
        assert_eq!(
            config.servers[0].encodings,
            &[pingclair_core::config::Encoding::Gzip],
            "the substituted value must win over the token that spelled it"
        );
    }

    /// 🔢 `transport http { versions … }` reaches the upstream peer as a typed
    /// choice, and the versions this build cannot speak are refused by name.
    #[test]
    fn transport_versions_compile_to_a_typed_choice() {
        use pingclair_core::config::UpstreamHttpVersions as V;

        for (written, expected) in [
            ("1.1", V::Http11),
            ("2", V::H2),
            ("1.1 2", V::H2AndHttp11),
            ("2 1.1", V::H2AndHttp11),
        ] {
            let config = crate::compile(&format!(
                ":80\nreverse_proxy 127.0.0.1:9000 {{\n transport http {{\n versions {written}\n }}\n }}"
            ))
            .unwrap_or_else(|error| panic!("`versions {written}` must compile: {error}"));
            assert_eq!(
                proxy_versions(&config),
                Some(expected),
                "`versions {written}` compiled to the wrong choice"
            );
        }

        // 🚫 No HTTP/3 client exists in this build's upstream stack, so asking
        // for it must say so rather than quietly speaking HTTP/2.
        let error = compile_err(
            ":80\nreverse_proxy 127.0.0.1:9000 {\n transport http {\n versions 3\n }\n }",
        );
        assert!(error.contains("versions"), "got {error}");
        assert!(
            error.contains('3'),
            "the message must name what was asked for: {error}"
        );
    }

    /// 🚫 A transport knob with no precise equivalent is refused, not stored.
    ///
    /// 🤡 All thirteen used to be accepted into an untyped map and warned about
    /// once at startup. A warning in a log an operator reads at boot is not the
    /// same as a configuration that does what it says: the knob was still
    /// written down, still visible in the compiled config, and still did
    /// nothing. This project's rule is that a setting which cannot be honoured
    /// fails closed.
    #[test]
    fn transport_knobs_without_a_runtime_equivalent_are_refused() {
        for (knob, argument) in [
            ("read_buffer", "4096"),
            ("write_buffer", "4096"),
            ("max_response_header", "1MB"),
            ("dial_fallback_delay", "300ms"),
            ("expect_continue_timeout", "1s"),
            ("resolvers", "8.8.8.8"),
            ("compression", "off"),
            ("max_conns_per_host", "10"),
            ("keepalive_idle_conns_per_host", "4"),
            ("keepalive_interval", "30s"),
            ("tls_renegotiation", "freely"),
            ("tls_except_ports", "8080"),
        ] {
            let error = compile_err(&format!(
                ":80\nreverse_proxy 127.0.0.1:9000 {{\n transport http {{\n {knob} {argument}\n }}\n }}"
            ));
            assert!(
                error.contains(knob),
                "`{knob}` must be refused by name; got {error}"
            );
        }
    }

    /// 🪪 `transport http { proxy_protocol v1|v2 }` compiles for Stalwart-style
    /// HTTPS legs and refuses invalid versions, counts, blocks, or duplicates.
    #[test]
    fn transport_proxy_protocol_compiles_stalwart_config_and_fails_closed() {
        use pingclair_core::config::{HandlerConfig, ProxyProtocolVersion};

        let first_proxy = |config: &pingclair_core::config::PingclairConfig| {
            let route = &config.servers[0].routes[0];
            match &route.handler {
                HandlerConfig::ReverseProxy(proxy) => proxy.as_ref().clone(),
                other => panic!("expected reverse_proxy handler, got {other:?}"),
            }
        };

        let stalwart = crate::compile(
            "mail.example.com {\n\
             \treverse_proxy https://127.0.0.1:10443 {\n\
             \t\ttransport http {\n\
             \t\t\tproxy_protocol v2\n\
             \t\t\ttls_server_name mail.example.com\n\
             \t\t}\n\
             \t}\n\
             }",
        )
        .expect("Stalwart HTTPS transport block must compile");
        let proxy = first_proxy(&stalwart);
        assert_eq!(proxy.proxy_protocol, Some(ProxyProtocolVersion::V2));
        assert_eq!(
            proxy.upstream_tls.server_name.as_deref(),
            Some("mail.example.com")
        );

        let v1_cfg = crate::compile(
            ":80 {\n    reverse_proxy 127.0.0.1:9000 {\n        transport http {\n            proxy_protocol v1\n        }\n    }\n}",
        )
        .expect("proxy_protocol v1 must compile");
        assert_eq!(
            first_proxy(&v1_cfg).proxy_protocol,
            Some(ProxyProtocolVersion::V1)
        );

        for invalid in [
            ":80 {\n reverse_proxy 127.0.0.1:9000 {\n transport http {\n proxy_protocol\n }\n }\n}",
            ":80 {\n reverse_proxy 127.0.0.1:9000 {\n transport http {\n proxy_protocol v1 v2\n }\n }\n}",
            ":80 {\n reverse_proxy 127.0.0.1:9000 {\n transport http {\n proxy_protocol v3\n }\n }\n}",
            ":80 {\n reverse_proxy 127.0.0.1:9000 {\n transport http {\n proxy_protocol off\n }\n }\n}",
            ":80 {\n reverse_proxy 127.0.0.1:9000 {\n transport http {\n proxy_protocol v2 {\n extra\n }\n }\n }\n}",
            ":80 {\n reverse_proxy 127.0.0.1:9000 {\n transport http {\n proxy_protocol v1\n proxy_protocol v2\n }\n }\n}",
            ":80 {\n reverse_proxy 127.0.0.1:9000 {\n proxy_protocol v2\n }\n}",
        ] {
            let err = compile_err(invalid);
            assert!(
                err.contains("proxy_protocol"),
                "rejection must mention proxy_protocol for `{invalid}`: {err}"
            );
        }

        // 🚫 Duplicate or extra-argument `transport` blocks fail closed instead of dropping `proxy_protocol`.
        for invalid in [
            ":80 {\n reverse_proxy 127.0.0.1:9000 {\n transport http extra {\n proxy_protocol v2\n }\n }\n}",
            ":80 {\n reverse_proxy 127.0.0.1:9000 {\n transport http {\n proxy_protocol v2\n }\n transport http {\n read_timeout 5s\n }\n }\n}",
            ":80 {\n reverse_proxy 127.0.0.1:9000 {\n transport http {\n proxy_protocol v2\n }\n transport fastcgi {\n root /srv\n }\n }\n}",
        ] {
            let err = compile_err(invalid);
            assert!(
                err.contains("transport"),
                "rejection must mention transport for `{invalid}`: {err}"
            );
        }
    }

    /// 🔎 The compiled `versions` choice of the first reverse_proxy handler.
    fn proxy_versions(
        config: &pingclair_core::config::PingclairConfig,
    ) -> Option<pingclair_core::config::UpstreamHttpVersions> {
        fn find(
            handler: &pingclair_core::config::HandlerConfig,
        ) -> Option<pingclair_core::config::UpstreamHttpVersions> {
            use pingclair_core::config::HandlerConfig;
            match handler {
                HandlerConfig::ReverseProxy(proxy) => proxy.upstream_versions,
                HandlerConfig::Pipeline { handlers } | HandlerConfig::FirstMatch { handlers } => {
                    handlers.iter().find_map(|element| find(&element.handler))
                }
                _ => None,
            }
        }
        config
            .servers
            .iter()
            .flat_map(|server| server.routes.iter())
            .find_map(|route| find(&route.handler))
    }

    /// 🗜️ `file_server` compression must be turnable off from the DSL.
    ///
    /// 🤡 The adapter hardcoded `compress: true` and offered no subdirective, so
    /// on-the-fly compression could not be switched off from a Pingclairfile at
    /// all. That is a divergence from upstream — where `file_server` compresses
    /// nothing and `encode` is a separate directive — and it was one an operator
    /// could not opt out of. The benchmark configuration had to be written in
    /// JSON to set `compress: false`, which is how the divergence stayed hidden
    /// through a whole performance campaign.
    #[test]
    fn file_server_compression_can_be_turned_off() {
        let off = crate::compile(":80\nfile_server {\n    compress off\n}")
            .expect("`compress off` must be accepted inside file_server");
        assert!(
            !file_server_compress(&off),
            "`compress off` must disable it"
        );

        // 🎯 The default is now off, because the site has no codings: a bare
        // `file_server` on a bare site serves the bytes on disk. Whether the
        // flag defaults to true no longer decides anything on its own — see
        // `a_site_without_encode_serves_identity`.
        let default = crate::compile(":80\nfile_server").expect("a bare file_server compiles");
        assert!(
            !file_server_compress(&default),
            "a file server on a site with no `encode` must not compress"
        );

        // 📌 The subdirective still means what it says on a site that did ask
        // for a coding: it is the one-way pass that lowers this flag, so a
        // `compress` written explicitly there survives.
        let on = crate::compile(":80\nencode gzip\nfile_server {\n    compress\n}")
            .expect("a bare `compress` means on");
        assert!(
            file_server_compress(&on),
            "`compress` on a site with codings must leave compression on"
        );
    }

    /// 🚫 `encode off` is the site-level opt-out and must reach the file server.
    ///
    /// 🤡 The adapter's own comment calls `off` "the only way to opt a server
    /// out of response compression", and the file server gzipped anyway: its
    /// `compress` flag is a separate setting with its own default. The directive
    /// compiled, the operator saw `Content-Encoding: gzip`, and nothing said the
    /// two settings were unrelated.
    #[test]
    fn encode_off_reaches_the_file_server() {
        let off = crate::compile(":80\nencode off\nfile_server")
            .expect("`encode off` must be accepted at site level");
        assert!(
            !file_server_compress(&off),
            "`encode off` must turn the file server's compression off"
        );

        // 👍 A site that asked for a coding keeps compressing, so the fix is a
        // one-way pass rather than "compression is off whenever `encode` exists".
        let on = crate::compile(":80\nencode gzip zstd\nfile_server").expect("compiles");
        assert!(
            file_server_compress(&on),
            "a site with codings must still compress"
        );

        // 📌 A site with a coding still honours a file server that opted out on
        // its own — the pass lowers the flag and never raises it.
        let per_server = crate::compile(":80\nencode gzip\nfile_server {\n    compress off\n}")
            .expect("compiles");
        assert!(
            !file_server_compress(&per_server),
            "`file_server {{ compress off }}` must win over the site default"
        );
    }

    /// 🎯 A site compresses only where `encode` asks, which is what Caddy does.
    ///
    /// 🤡 The compiler used to fall back to gzip whenever a site had no `encode`
    /// directive, so the smallest possible static site — a root and a file
    /// server, nothing else — answered `Content-Encoding: gzip` to any client
    /// that mentioned gzip. Nothing in the Caddyfile said so, and the two
    /// settings that produced it (the site's coding list and the file server's
    /// `compress` flag) had no visible relationship. An operator migrating a
    /// deployment saw a `Content-Length`, an `ETag` and a stored copy that no
    /// longer matched what Caddy had been serving for the same file.
    #[test]
    fn a_site_without_encode_serves_identity() {
        let bare = crate::compile(":80\nroot * /srv\nfile_server").expect("a bare site compiles");
        assert!(
            bare.servers[0].encodings.is_empty(),
            "a site with no `encode` must end up with no codings, not with a default"
        );
        assert!(
            !file_server_compress(&bare),
            "and its file server must not compress either, or the two settings disagree"
        );

        // 👍 The other direction, so this cannot be satisfied by turning
        // compression off everywhere: asking for a coding still gets one.
        let asked = crate::compile(":80\nencode gzip\nroot * /srv\nfile_server").expect("compiles");
        assert_eq!(
            asked.servers[0].encodings,
            &[pingclair_core::config::Encoding::Gzip],
            "`encode gzip` must still produce gzip and only gzip"
        );
        assert!(
            file_server_compress(&asked),
            "a site that asked for a coding must let its file server use it"
        );
    }

    /// 🔎 The `compress` flag of the first `file_server` handler in a config.
    fn file_server_compress(config: &pingclair_core::config::PingclairConfig) -> bool {
        fn find(handler: &pingclair_core::config::HandlerConfig) -> Option<bool> {
            use pingclair_core::config::HandlerConfig;
            match handler {
                HandlerConfig::FileServer { compress, .. } => Some(*compress),
                HandlerConfig::Pipeline { handlers } | HandlerConfig::FirstMatch { handlers } => {
                    handlers.iter().find_map(|element| find(&element.handler))
                }
                _ => None,
            }
        }
        config
            .servers
            .iter()
            .flat_map(|server| server.routes.iter())
            .find_map(|route| find(&route.handler))
            .expect("the config must contain a file_server handler")
    }

    /// 🎯 The braceless shorthand takes directives that carry their own block.
    ///
    /// This one shape was a quarter of the format's own corpus. Nothing about a
    /// block makes something a site — the *name* does — but the classification
    /// read `block.is_some()` and called `file_server { … }` a second site, so
    /// the file was refused for a reason that had nothing to do with it.
    #[test]
    fn the_braceless_shorthand_takes_directives_with_blocks() {
        let config = crate::compile(":80\nfile_server {\n    index a.html\n}")
            .expect("a directive's own block is not a second site");
        assert_eq!(config.servers.len(), 1, "one site, not two");

        crate::compile(":80\nlog {\n    output stdout\n}\nfile_server {\n    index a.html\n}")
            .expect("several block-carrying directives are still one site");
    }

    /// 🚫 The same rule with the sign reversed, and the quieter of the two: a
    /// directive name at the top of a file is a forgotten site address, not a
    /// site named after a directive. This used to compile into a site called
    /// `handle` that served nothing at all.
    #[test]
    fn a_directive_name_is_not_a_site_address() {
        for name in ["handle", "map", "respond", "file_server"] {
            let error = compile_err(&format!("{name} {{\n    respond \"x\"\n}}"));
            assert!(
                error.contains("is a directive, not a site address"),
                "`{name}` must not become a site; got {error}"
            );
        }
        // 👍 A word that is not a directive is still an ordinary site address.
        crate::compile("localhost {\n    respond \"x\"\n}").expect("localhost is a site");
    }

    /// 🚫 Addresses that cannot mean anything are refused.
    ///
    /// All three were already covered by the corpus and all three were
    /// *passing* — the files were being rejected one layer up, by the
    /// misclassification above, rather than by any check on the address. Fixing
    /// that is what revealed these.
    #[test]
    fn impossible_site_addresses_are_refused() {
        for (address, expected) in [
            (":70000", "out of range"),
            ("foo://example.com", "unsupported URL scheme"),
            ("wss://example.com", "only exists in browsers"),
            ("ws://example.com", "only exists in browsers"),
        ] {
            let error = compile_err(&format!("{address} {{\n    respond \"x\"\n}}"));
            assert!(
                error.contains(expected),
                "`{address}` must be refused with `{expected}`; got {error}"
            );
        }
    }

    /// 📌 Port `0` means "let the operating system choose", which is a real
    /// request — so the range check must not swallow it.
    #[test]
    fn port_zero_and_the_top_of_the_range_still_compile() {
        crate::compile(":0\n    respond \"x\"").expect("port 0 is a real request");
        crate::compile(":65535\n    respond \"x\"").expect("65535 is in range");
    }

    /// 👍 The unambiguous forms still compile — an empty 200 is expressible,
    /// it just has to be asked for.
    #[test]
    fn respond_with_a_status_or_body_still_compiles() {
        for source in [
            "example.com {\n    respond 200\n}",
            "example.com {\n    respond \"ok\"\n}",
            "example.com {\n    respond /health 200\n}",
            "example.com {\n    respond /health \"ok\" 200\n}",
        ] {
            crate::compile(source).unwrap_or_else(|e| panic!("must compile:\n{source}\ngot {e}"));
        }
    }
}

// MARK: - Conditional response header groups (`header { match { … } }`)

/// 🧭 One `header` block's gate, from the Caddyfile to the compiled handler.
///
/// The gate is carried, not resolved: it is judged against the finished
/// response, which only the transports hold.
#[cfg(test)]
mod header_match_tests {
    use pingclair_core::config::HandlerConfig;

    /// 🧭 The `Headers` handlers of a route, flattened.
    fn headers_handlers<'a>(handler: &'a HandlerConfig, out: &mut Vec<&'a HandlerConfig>) {
        match handler {
            HandlerConfig::Pipeline { handlers }
            | HandlerConfig::FirstMatch { handlers }
            | HandlerConfig::HandlePath { handlers, .. } => {
                for element in handlers {
                    headers_handlers(&element.handler, out);
                }
            }
            HandlerConfig::Headers { .. } => out.push(handler),
            _ => {}
        }
    }

    fn only_headers_handler(source: &str) -> HandlerConfig {
        let config = crate::compile(source).unwrap();
        let mut found = Vec::new();
        for route in &config.servers[0].routes {
            headers_handlers(&route.handler, &mut found);
        }
        let mut found: Vec<HandlerConfig> = found.into_iter().cloned().collect();
        assert_eq!(found.len(), 1, "expected one header block in {source}");
        found.remove(0)
    }

    fn require_of(handler: &HandlerConfig) -> pingclair_core::config::ResponseMatcher {
        match handler {
            HandlerConfig::Headers { require, .. } => {
                require.clone().expect("the block wrote a `match`")
            }
            other => panic!("expected a header block, got {other:?}"),
        }
    }

    #[test]
    fn a_gated_block_compiles_with_its_gate_and_its_operations() {
        let handler = only_headers_handler(
            "example.com {\n header {\n match {\n status 404\n }\n X-Conditional yes\n }\n}",
        );
        let require = require_of(&handler);
        assert_eq!(require.status_codes, [404]);
        let HandlerConfig::Headers { set, .. } = &handler else {
            unreachable!()
        };
        assert_eq!(
            set.get("X-Conditional")
                .and_then(|text| text.as_static_str()),
            Some("yes")
        );
    }

    #[test]
    fn the_gate_covers_the_operations_written_above_it() {
        // 🧭 Upstream keeps the matcher and the operations as two fields of one
        // handler, so the `match` line's position inside the block does not
        // decide what it gates — measured in
        // `runtime/41/caddy/case-match-last/transcript.txt`, where the header
        // set above the matcher still appears only on 404.
        let handler = only_headers_handler(
            "example.com {\n header {\n X-After yes\n match {\n status 404\n }\n }\n}",
        );
        assert_eq!(require_of(&handler).status_codes, [404]);
        let HandlerConfig::Headers { set, .. } = &handler else {
            unreachable!()
        };
        assert_eq!(
            set.get("X-After").and_then(|text| text.as_static_str()),
            Some("yes")
        );
    }

    #[test]
    fn a_gate_may_be_the_whole_block() {
        // 🧩 No operations at all: upstream adapts this to a handler carrying
        // only a matcher, so it has to load rather than be refused as empty.
        let handler =
            only_headers_handler("example.com {\n header {\n match {\n status 2xx\n }\n }\n}");
        assert_eq!(require_of(&handler).status_codes, [2]);
    }

    #[test]
    fn a_gate_may_name_a_response_header() {
        let handler = only_headers_handler(
            "example.com {\n header {\n match {\n header X-Backend plain\n }\n \
             X-Gated yes\n }\n}",
        );
        let require = require_of(&handler);
        assert_eq!(
            require.headers.get("X-Backend"),
            Some(&vec!["plain".to_string()])
        );
    }

    #[test]
    fn a_route_matcher_and_a_gate_are_two_different_things() {
        // 🧭 The issue's own example is `header @images { … match { … } }`, and
        // the two matchers answer different questions: `@images` decides which
        // requests reach the block, `match` decides which responses it edits.
        // Collapsing them would silently widen a block to every request the
        // route serves.
        let config = crate::compile(
            "example.com {\n @images path /img/*\n header @images {\n \
             X-Images yes\n match {\n status 200\n }\n }\n}",
        )
        .unwrap();
        let route = &config.servers[0].routes[0];
        let mut found = Vec::new();
        headers_handlers(&route.handler, &mut found);
        assert!(
            !found.is_empty(),
            "the block under a route matcher must still compile to a handler"
        );
        for handler in found {
            assert_eq!(require_of(handler).status_codes, [200]);
        }
    }
}

// MARK: - P3 Syntax Tests

/// ✍️ P3 regressions: Caddy's single-site shorthand, environment-variable
/// expansion, glued placeholders, full durations, `root`, inline matchers
/// and the extended matcher vocabulary.
#[cfg(test)]
mod p3_syntax_tests {
    use crate::caddyfile::parser::{parse, tokenize};
    use crate::compile;
    use pingclair_core::config::HandlerConfig;

    fn routes(source: &str) -> Vec<pingclair_core::config::RouteConfig> {
        compile(source)
            .expect("config must compile")
            .servers
            .into_iter()
            .next()
            .expect("at least one server")
            .routes
    }

    #[test]
    fn single_site_shorthand_collects_following_directives() {
        let config = compile("localhost\n\nrespond \"Hello, world!\"").expect("shorthand compiles");
        assert_eq!(config.servers.len(), 1);
        assert_eq!(config.servers[0].name.as_deref(), Some("localhost"));
        assert_eq!(config.servers[0].routes.len(), 1);
    }

    #[test]
    fn shorthand_supports_snippets() {
        let config =
            compile("(common) {\n    header X-A b\n}\nlocalhost\n\nimport common\nrespond \"ok\"")
                .expect("snippet + shorthand compiles");
        assert_eq!(config.servers.len(), 1);
        let route = &config.servers[0].routes[0];
        match &route.handler {
            HandlerConfig::Pipeline { handlers } => {
                assert!(
                    handlers
                        .iter()
                        .any(|element| matches!(&element.handler, HandlerConfig::Headers { .. }))
                );
                assert!(
                    handlers
                        .iter()
                        .any(|element| matches!(&element.handler, HandlerConfig::Respond { .. }))
                );
            }
            other => panic!("expected a pipeline, got {other:?}"),
        }
    }

    /// 🏷️ `&(name)` defines a route that `invoke name` expands in place.
    #[test]
    fn invoke_expands_a_named_route() {
        let config = compile(
            "&(common) {\n\t@api path /api/*\n\theader X-Shared yes\n}\n\
             example.com {\n\tinvoke common\n\trespond \"ok\"\n}\n",
        )
        .expect("the named route compiles");
        let route = &config.servers[0].routes[0];
        match &route.handler {
            HandlerConfig::Pipeline { handlers } => {
                assert!(
                    handlers
                        .iter()
                        .any(|element| matches!(&element.handler, HandlerConfig::Headers { .. }))
                );
                assert!(
                    handlers
                        .iter()
                        .any(|element| matches!(&element.handler, HandlerConfig::Respond { .. }))
                );
            }
            other => panic!("expected an expanded pipeline, got {other:?}"),
        }
    }

    /// 🚫 An unknown or recursive named route is refused instead of ignored.
    #[test]
    fn invoke_refuses_unknown_and_recursive_names() {
        let unknown = compile("example.com {\n\tinvoke missing\n}\n")
            .expect_err("an unknown named route must fail")
            .to_string();
        assert!(unknown.contains("Undefined named route"), "{unknown}");

        let recursive = compile(
            "&(a) {\n\tinvoke b\n}\n&(b) {\n\tinvoke a\n}\n\
             example.com {\n\tinvoke a\n}\n",
        )
        .expect_err("a recursive named route must fail")
        .to_string();
        assert!(recursive.contains("Recursive named route"), "{recursive}");
    }

    #[test]
    fn shorthand_cannot_mix_with_braced_sites() {
        let error = compile("localhost\n\nrespond \"x\"\nexample.com {\n    respond \"y\"\n}")
            .expect_err("mixed shorthand and braced sites must fail");
        // 🧭 The shorthand runs to the end of the file, so the braced site was
        // read as a directive of the first one. The message has to name the
        // cause — a missing pair of braces — not the symptom.
        assert!(
            error.to_string().contains("looks like a second site")
                && error.to_string().contains("{ }"),
            "got {error}"
        );
    }

    /// 🔤 `map` parses literal and regex rows into one request-variable plan.
    #[test]
    fn map_parses_literal_regex_and_defaults() {
        let config = compile(
            "example.com {\n\
             \tmap {host} {mapped} {backup} {\n\
             \t\texample.com literal -\n\
             \t\t~^api\\.(.*)$ api-$1 fallback\n\
             \t\tdefault default-a default-b\n\
             \t}\n\
             \trespond \"{http.vars.mapped}\"\n\
             }\n",
        )
        .expect("map compiles");
        let handler = &config.servers[0].routes[0].handler;
        let map = find_map(handler).expect("the map handler survives adaptation");
        assert_eq!(map.source, "{host}");
        assert_eq!(map.destinations, ["mapped", "backup"]);
        assert_eq!(map.mappings.len(), 2);
        assert_eq!(map.mappings[0].input.as_deref(), Some("example.com"));
        assert_eq!(map.mappings[1].input_regex.as_deref(), Some("^api\\.(.*)$"));
        assert_eq!(map.defaults, ["default-a", "default-b"]);
    }

    /// 🚫 A malformed map is refused at load, not at the first request.
    #[test]
    fn map_refuses_invalid_rows_and_placeholders() {
        for source in [
            "example.com {\n map {host} {mapped} {\n ~[ bad\n }\n}\n",
            "example.com {\n map {host} {mapped} {\n a one\n a two\n }\n}\n",
            "example.com {\n map {host} not-a-placeholder {\n a one\n }\n}\n",
            "example.com {\n map {host} {mapped} {\n a one two\n }\n}\n",
        ] {
            let error = compile(source)
                .expect_err("an invalid map must not compile")
                .to_string();
            assert!(
                error.contains("map"),
                "the refusal must name the directive: {error}"
            );
        }
    }

    fn find_map(handler: &HandlerConfig) -> Option<&pingclair_core::config::MapConfig> {
        match handler {
            HandlerConfig::Map(config) => Some(config),
            HandlerConfig::Pipeline { handlers }
            | HandlerConfig::FirstMatch { handlers }
            | HandlerConfig::HandlePath { handlers, .. } => handlers
                .iter()
                .find_map(|element| find_map(&element.handler)),
            _ => None,
        }
    }

    /// 🪪 A top-level TLS option is named as one, not as a second site.
    ///
    /// `client_auth { … }` belongs inside `tls { … }`; written at the top of
    /// a site it is not a directive, and the second-site message sent the
    /// operator looking for a missing brace (#285).
    #[test]
    fn a_top_level_tls_option_names_its_scope() {
        let error = compile("example.com {\n\tclient_auth {\n\t\tmode require_and_verify\n\t}\n}")
            .expect_err("a top-level client_auth must be refused");
        assert!(
            error
                .to_string()
                .contains("`client_auth` is a `tls` option")
                && error.to_string().contains("tls { … }"),
            "got {error}"
        );
    }

    #[test]
    fn env_vars_expand_before_parsing() {
        // 🛡️ These tests run single-threaded; env mutation is sound here.
        unsafe {
            std::env::set_var("PINGCLAIR_TEST_SITE", "env.example");
            std::env::set_var("PINGCLAIR_TEST_UPSTREAMS", "127.0.0.1:9001 127.0.0.1:9002");
        }
        let config = compile("{$PINGCLAIR_TEST_SITE}\n\nrespond \"env\"").expect("env site");
        assert_eq!(config.servers[0].name.as_deref(), Some("env.example"));

        let config = compile("localhost {\n    reverse_proxy {$PINGCLAIR_TEST_UPSTREAMS}\n}")
            .expect("env upstreams");
        match &config.servers[0].routes[0].handler {
            HandlerConfig::ReverseProxy(proxy) => {
                assert_eq!(
                    proxy.upstreams,
                    vec!["127.0.0.1:9001".to_string(), "127.0.0.1:9002".to_string()]
                );
            }
            other => panic!("expected reverse proxy, got {other:?}"),
        }
    }

    #[test]
    fn env_vars_support_defaults() {
        // 🛡️ Single-threaded test; see env_vars_expand_before_parsing.
        unsafe {
            std::env::remove_var("PINGCLAIR_TEST_ABSENT_VAR");
        }
        let config =
            compile("{$PINGCLAIR_TEST_ABSENT_VAR:fallback.example} {\n    respond \"d\"\n}")
                .expect("default value expands");
        assert_eq!(config.servers[0].name.as_deref(), Some("fallback.example"));
    }

    #[test]
    fn placeholders_glued_to_words_stay_one_token() {
        let tokens = tokenize("redir https://www.{host}{uri}").unwrap();
        let words: Vec<String> = tokens
            .iter()
            .filter_map(|t| match &t.value {
                crate::caddyfile::parser::Token::Word(w) => Some(w.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(words, vec!["redir", "https://www.{host}{uri}"]);
    }

    #[test]
    fn glued_placeholder_redirect_compiles() {
        let config = compile("example.com {\n    redir https://www.{host}{uri}\n}")
            .expect("glued placeholders compile");
        match &config.servers[0].routes[0].handler {
            HandlerConfig::Redirect { to, .. } => {
                assert_eq!(to, "https://www.{host}{uri}");
            }
            other => panic!("expected redirect, got {other:?}"),
        }
    }

    #[test]
    fn full_duration_units_parse() {
        let config = compile(
            "example.com {\n    limits {\n        header_timeout 1.5h\n        body_timeout 2h45m\n        idle_timeout 90d\n    }\n}",
        )
        .expect("compound and fractional durations compile");
        let limits = &config.servers[0].limits;
        assert_eq!(limits.header_timeout_ms, Some(5_400_000));
        assert_eq!(limits.body_timeout_ms, Some(9_900_000));
        assert_eq!(limits.idle_timeout_ms, Some(7_776_000_000));
    }

    #[test]
    fn bare_duration_numbers_are_rejected() {
        let error = compile("example.com {\n    limits {\n        header_timeout 30\n    }\n}")
            .expect_err("a bare number must not silently mean milliseconds");
        assert!(error.to_string().contains("30"));
    }

    #[test]
    fn root_directive_reaches_bare_file_server() {
        let config = compile("example.com {\n    root /var/www\n    file_server\n}")
            .expect("root + file_server compile");
        match &config.servers[0].routes[0].handler {
            HandlerConfig::FileServer { root, .. } => {
                assert_eq!(root, "/var/www");
            }
            other => panic!("expected file server, got {other:?}"),
        }
    }

    /// 🏷️ `root @m /srv` names a matcher, so an undefined one must be reported
    /// as an undefined matcher — not as "expects 1 arguments, got 2", which
    /// points at the path and reads as "drop one of the two".
    ///
    /// 📌 The exit code is `1` either way, so only the message distinguishes
    /// the two worlds and only an assertion on the text can see the
    /// difference.
    #[test]
    fn root_with_an_undefined_matcher_names_the_matcher() {
        let message = compile(":8080 {\n\troot @nope /srv\n}")
            .expect_err("`root @nope /srv` must be refused")
            .to_string();
        assert!(
            message.contains("nope") && message.contains("not defined"),
            "the refusal must name the undefined matcher: {message}"
        );
        assert!(
            !message.contains("expects"),
            "an undefined matcher is not an argument-count mistake: {message}"
        );
    }

    /// 🚧 A matcher that *is* defined is still refused, because a root here is
    /// one value for the whole server and serving every path from it would
    /// widen what the matcher was written to narrow. The refusal says so
    /// rather than reporting a count.
    #[test]
    fn root_with_a_defined_matcher_is_refused_as_unimplemented() {
        let message = compile(":8080 {\n\t@html path *.html\n\troot @html /srv\n}")
            .expect_err("a matcher-scoped root must be refused until it is per-request")
            .to_string();
        assert!(
            message.contains("matcher-scoped root") || message.contains("not supported"),
            "the refusal must describe the missing feature: {message}"
        );
    }

    /// 🔢 The count refusal agrees with its own number, so the one-argument
    /// message that most mistakes produce does not read as careless.
    #[test]
    fn argument_count_refusal_agrees_with_its_number() {
        let message = compile(":8080 {\n\tbind\n}")
            .expect_err("`bind` takes one argument")
            .to_string();
        assert!(
            message.contains("1 argument,") || message.contains("1 argument "),
            "a count of one takes the singular noun: {message}"
        );
        assert!(
            !message.contains("1 arguments"),
            "`1 arguments` is the wording this fixes: {message}"
        );
    }

    #[test]
    fn file_server_browse_inline_enables_listings() {
        let config =
            compile("example.com {\n    file_server browse\n}").expect("inline browse compiles");
        match &config.servers[0].routes[0].handler {
            HandlerConfig::FileServer { browse, root, .. } => {
                assert!(*browse, "inline browse must enable directory listings");
                assert_eq!(root, ".", "browse must not be mistaken for a root");
            }
            other => panic!("expected file server, got {other:?}"),
        }
    }

    #[test]
    fn file_server_glob_argument_becomes_a_path_matcher() {
        let routes =
            routes("example.com {\n    file_server /downloads/* {\n        browse\n    }\n}");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].path, "/downloads/*");
    }

    #[test]
    fn header_matcher_understands_negation_and_single_stars() {
        let config = compile(
            "example.com {\n    @a header !Foo\n    @b header Foo *.example\n    @c header Foo example*\n    @d header Foo *bar*\n    handle @a {\n respond \"a\"\n }\n    handle @b {\n respond \"b\"\n }\n    handle @c {\n respond \"c\"\n }\n    handle @d {\n respond \"d\"\n }\n}",
        )
        .expect("header matcher forms compile");
        let routes = &config.servers[0].routes;
        assert_eq!(routes.len(), 4);
    }

    #[test]
    fn same_field_header_matchers_are_ored() {
        let config = compile(
            "example.com {\n    @foo {\n        header Foo bar\n        header Foo baz\n    }\n    handle @foo {\n respond \"hit\"\n }\n}",
        )
        .expect("same-field header matchers compile");
        let matcher = config.servers[0].routes[0]
            .matcher
            .as_ref()
            .expect("matcher must survive");
        let matcher = format!("{matcher:?}");
        assert!(
            matcher.contains("Or"),
            "same-field header matchers must be OR'ed, got {matcher}"
        );
    }

    #[test]
    fn multi_path_matcher_creates_one_route_per_pattern() {
        let routes = routes(
            "example.com {\n    @assets path /js/* /css/* /images/*\n    handle @assets {\n respond \"asset\"\n }\n}",
        );
        let paths: Vec<&str> = routes.iter().map(|r| r.path.as_str()).collect();
        assert!(paths.contains(&"/js/*"), "got {paths:?}");
        assert!(paths.contains(&"/css/*"), "got {paths:?}");
        assert!(paths.contains(&"/images/*"), "got {paths:?}");
    }

    #[test]
    fn extended_matcher_vocabulary_compiles() {
        let config = compile(
            "example.com {\n    @h host sub.example.com\n    @q query q=1\n    @p protocol https\n    @r remote_ip 10.0.0.0/8\n    @c client_ip 192.168.0.0/16\n    handle @h {\n respond \"h\"\n }\n    handle @q {\n respond \"q\"\n }\n    handle @p {\n respond \"p\"\n }\n    handle @r {\n respond \"r\"\n }\n    handle @c {\n respond \"c\"\n }\n}",
        )
        .expect("host/query/protocol/remote_ip/client_ip compile");
        assert_eq!(config.servers[0].routes.len(), 5);
    }

    #[test]
    fn not_inline_multi_value_is_negated_or() {
        // `not path /css/* /js/*` must mean NOT(/css/* OR /js/*).
        let config = compile(
            "example.com {\n    @na {\n        not path /css/* /js/*\n    }\n    handle @na {\n respond \"ok\"\n }\n}",
        )
        .expect("not path compiles");
        let matcher = format!(
            "{:?}",
            config.servers[0].routes[0]
                .matcher
                .as_ref()
                .expect("matcher")
        );
        assert!(
            matcher.contains("Not") && matcher.contains("Path"),
            "expected Not(Path[..]) semantics, got {matcher}"
        );
    }

    #[test]
    fn shorthand_parses_via_public_api() {
        let directives = parse("localhost\n\nrespond \"ok\"").expect("parse shorthand");
        // 🧭 One site carrying its directives, rather than a flat run the
        // adapter had to merge afterwards.
        assert_eq!(directives.len(), 1, "one site: {directives:#?}");
        assert_eq!(directives[0].name, "localhost");
        assert_eq!(
            directives[0].block.as_ref().expect("contents").directives[0].name,
            "respond"
        );
    }
}

// MARK: - uri and try_files

/// 🗂️ The two request-manipulation directives wired up on 2026-08-07.
///
/// Every source here is written the way the format's own documentation writes
/// it, verbatim where a documented example exists. That is the point of the
/// tests: the question is never "does our parser like this", it is "does the
/// configuration someone will actually paste in work".
#[cfg(test)]
mod uri_and_try_files_tests {
    use crate::compile;
    use pingclair_core::config::HandlerConfig;

    fn handlers(source: &str) -> Vec<HandlerConfig> {
        let config = compile(source).unwrap_or_else(|error| panic!("must compile: {error}"));
        match config
            .servers
            .into_iter()
            .next()
            .unwrap()
            .routes
            .remove(0)
            .handler
        {
            HandlerConfig::Pipeline { handlers } => handlers
                .into_iter()
                .map(|element| element.handler)
                .collect(),
            single => vec![single],
        }
    }

    /// 🗂️ One `try_files` group: the candidates its `file` matcher tries, the
    /// root they resolve under, the selection policy, and the URI the rewrite
    /// produces when that group is the one that matched.
    #[derive(Debug, PartialEq, Eq)]
    struct TryFilesGroup {
        candidates: Vec<String>,
        root: Option<String>,
        policy: Option<String>,
        rewrite_to: String,
    }

    /// 🗂️ Reads the groups back out of a compiled handler.
    ///
    /// `try_files` compiles to what upstream expands it into — a mutually
    /// exclusive `Handle` of `file`-matcher-guarded rewrites — so there is no
    /// `TryFiles` handler left to look for. Recognising it by *shape* is the
    /// price of having one implementation instead of two.
    fn try_files_groups(handler: &HandlerConfig) -> Option<Vec<TryFilesGroup>> {
        let HandlerConfig::FirstMatch { handlers } = handler else {
            return None;
        };
        handlers
            .iter()
            .map(|element| match (&element.matcher, &element.handler) {
                (
                    Some(pingclair_core::config::Matcher::File {
                        try_files,
                        root,
                        try_policy,
                        ..
                    }),
                    HandlerConfig::Rewrite {
                        replace: Some(target),
                        ..
                    },
                ) if target.starts_with("{http.matchers.file.relative}") => Some(TryFilesGroup {
                    candidates: try_files.clone(),
                    root: root.clone(),
                    policy: try_policy.clone(),
                    rewrite_to: target.clone(),
                }),
                _ => None,
            })
            .collect()
    }

    /// 🗂️ The single group a plain `try_files` line compiles to.
    fn only_try_files_group(source: &str) -> TryFilesGroup {
        let handlers = handlers(source);
        let mut groups = handlers
            .iter()
            .find_map(try_files_groups)
            .expect("try_files must survive into the compiled routes");
        assert_eq!(groups.len(), 1, "expected one group, got {groups:?}");
        groups.remove(0)
    }

    /// 🎯 The documented single-page-application pattern, pasted unchanged.
    /// Before this it did not compile at all: `try_files` was refused as an
    /// unimplemented directive, so the first page of the migration guide was
    /// also the first thing to fail.
    #[test]
    fn the_documented_spa_pattern_compiles() {
        let group = only_try_files_group(
            "example.com {\n\
             \troot * /srv\n\
             \tencode gzip\n\
             \ttry_files {path} /index.html\n\
             \tfile_server\n\
             }",
        );
        assert_eq!(
            group.candidates,
            ["{path}".to_string(), "/index.html".to_string()]
        );
        assert_eq!(
            group.root.as_deref(),
            Some("/srv"),
            "try_files must capture the site root, or every candidate is looked up at the \
             filesystem root and the pattern answers 404 for every application route"
        );
        assert_eq!(
            group.rewrite_to, "{http.matchers.file.relative}",
            "the rewrite target is whichever candidate the matcher picked"
        );
    }

    /// 🔢 `try_files` runs before `file_server` however the site is written,
    /// because the order is the format's, not the file's.
    #[test]
    fn try_files_is_ordered_before_the_file_server() {
        let handlers = handlers(
            "example.com {\n\
             \troot * /srv\n\
             \tfile_server\n\
             \ttry_files {path} /index.html\n\
             }",
        );
        let position = |name: &str| {
            handlers
                .iter()
                .position(|handler| match handler {
                    HandlerConfig::FileServer { .. } => name == "file_server",
                    other => name == "try_files" && try_files_groups(other).is_some(),
                })
                .unwrap_or_else(|| panic!("{name} missing from {handlers:?}"))
        };
        assert!(
            position("try_files") < position("file_server"),
            "try_files decides which path is asked for, so it cannot run after the handler \
             that reads it"
        );
    }

    #[test]
    fn uri_strip_prefix_and_suffix_become_rewrites() {
        let stripped_prefix =
            handlers("example.com {\n\turi strip_prefix /api\n\trespond \"ok\"\n}");
        assert!(
            matches!(
                &stripped_prefix[0],
                HandlerConfig::Rewrite { strip_prefix: Some(prefix), .. } if prefix == "/api"
            ),
            "got {:?}",
            stripped_prefix[0]
        );

        let stripped_suffix =
            handlers("example.com {\n\turi strip_suffix .php\n\trespond \"ok\"\n}");
        assert!(
            matches!(
                &stripped_suffix[0],
                HandlerConfig::Rewrite { strip_suffix: Some(suffix), .. } if suffix == ".php"
            ),
            "got {:?}",
            stripped_suffix[0]
        );
    }

    #[test]
    fn uri_path_regexp_becomes_a_regex_rewrite() {
        let handlers = handlers("example.com {\n\turi path_regexp /{2,} /\n\trespond \"ok\"\n}");
        assert!(
            matches!(
                &handlers[0],
                HandlerConfig::Rewrite {
                    regex: Some(pattern),
                    regex_replace: Some(replacement),
                    ..
                } if pattern == "/{2,}" && replacement == "/"
            ),
            "got {:?}",
            handlers[0]
        );
    }

    /// 🎯 The `*` matcher token is data-free: `rewrite * /new` must replace
    /// the path like the bare two-argument form, not reach the regex reader.
    #[test]
    fn rewrite_accepts_the_match_everything_token() {
        let handlers = handlers("example.com {\n\trewrite * /new\n\trespond \"ok\"\n}");
        assert!(
            matches!(
                &handlers[0],
                HandlerConfig::Rewrite {
                    replace: Some(target),
                    ..
                } if target == "/new"
            ),
            "got {:?}",
            handlers[0]
        );
    }

    /// 🎯 `rewrite <to>` with a single argument is the destination, not a
    /// matcher, and the format says so by argument count: one argument is the
    /// target, two are matcher-then-target.
    ///
    /// 🤡 Until this was fixed the leading `/` was read as a path matcher, the
    /// directive was left with no arguments, and the whole configuration was
    /// refused with "expected <replacement> or <regex> <replacement>" — an
    /// error naming two shapes, one of which the operator had written.
    #[test]
    fn rewrite_with_one_argument_is_a_destination_not_a_matcher() {
        // 📌 The placeholder form is the example Caddy's own `handle_errors`
        // documentation uses, so it is the spelling a reader is most likely to
        // copy — which is why it is asserted here rather than only the plain
        // path. The unresolved `{err.status_code}` is passed through verbatim;
        // expanding it is the request-time half of that story.
        for target in ["/index.html", "/", "/{err.status_code}.html"] {
            let handlers = handlers(&format!("example.com {{\n\trewrite {target}\n}}"));
            assert!(
                matches!(
                    &handlers[0],
                    HandlerConfig::Rewrite {
                        replace: Some(replace),
                        ..
                    } if replace == target
                ),
                "`rewrite {target}` must compile to a replacement of {target}, got {:?}",
                handlers[0]
            );
        }
    }

    /// 🧭 The two-argument form still reads its first argument as a matcher, so
    /// adding the one-argument rule above cannot have swallowed it: `rewrite
    /// /a /b` matches on `/a` and replaces with `/b`.
    #[test]
    fn rewrite_with_two_arguments_keeps_the_matcher() {
        let config = compile("example.com {\n\trewrite /a /b\n}").expect("must compile");
        let matched = config.servers[0]
            .routes
            .iter()
            .find(|route| route.matcher.is_some())
            .expect("`rewrite /a /b` must match on `/a`, so a matched route must exist");
        assert_eq!(
            matched.matcher,
            Some(pingclair_core::config::Matcher::Path {
                patterns: vec!["/a".into()]
            }),
            "the first of two arguments is the matcher"
        );
    }

    /// 🧭 The backtick spelling of the expression matcher is refused as the
    /// expression matcher, not as a directive that does not exist.
    ///
    /// 🤡 The expression lexes to a quoted string, and reading it as the
    /// matcher's *name* left `d.name` set to `{method} == "GET"` — so the
    /// refusal fell through to `Unknown directive 'matcher: {method} == "GET"'`
    /// and sent the reader looking for a spelling of a directive that no Caddy
    /// build has either. The keyword spelling of the same matcher, refused by
    /// the same code, already said the truth.
    ///
    /// 📌 Both spellings exit 1, so only an assertion on the message can see the
    /// difference.
    #[test]
    fn the_backtick_expression_matcher_is_refused_by_name() {
        for source in [
            ":8080 {\n\t@e `{method} == \"GET\"`\n\trespond @e \"get\"\n}",
            ":8080 {\n\t@e expression {method} == \"GET\"\n\trespond @e \"get\"\n}",
        ] {
            let message = compile(source)
                .expect_err("neither spelling of the expression matcher is implemented")
                .to_string();
            assert!(
                message.contains("expression matcher"),
                "the refusal must name the matcher, not a directive: {message}"
            );
            assert!(
                !message.contains("Unknown directive"),
                "the expression matcher is part of the format, so it must not read as a \
                 misspelling: {message}"
            );
        }
    }

    /// 🧭 …and a quoted *argument* is still an argument: the check reads the
    /// position where a matcher's name goes, so `path "/exact path"` compiles.
    #[test]
    fn a_quoted_matcher_argument_is_not_mistaken_for_an_expression() {
        let config = compile(":8080 {\n\t@m path \"/exact path\"\n\trespond @m \"hit\"\n}")
            .expect("a quoted path pattern is ordinary");
        assert_eq!(config.servers.len(), 1);
    }

    /// 🚫 `uri replace` substitutes a substring; this crate's rewrite replaces
    /// the whole path. Accepting it would compile and silently serve a
    /// different URL than the operator wrote, which is the one outcome worse
    /// than an error.
    #[test]
    fn uri_replace_and_query_are_refused_by_name() {
        for (source, expected) in [
            ("uri replace /docs /documentation", "uri replace"),
            ("uri query +foo bar", "uri query"),
        ] {
            let message = compile(&format!("example.com {{\n\t{source}\n}}"))
                .expect_err(&format!("`{source}` must be refused"))
                .to_string();
            assert!(
                message.contains(expected),
                "`{source}` must be refused by name rather than as a typo: {message}"
            );
            assert!(
                !message.contains("Unknown directive"),
                "`{source}` is part of the format, so it must not read as a misspelling: \
                 {message}"
            );
        }
    }

    #[test]
    fn uri_rejects_an_unknown_operation_and_a_wrong_argument_count() {
        for source in [
            "uri",
            "uri sideways /a",
            "uri strip_prefix",
            "uri strip_prefix /a /b",
            "uri path_regexp /only-one",
        ] {
            compile(&format!("example.com {{\n\t{source}\n}}"))
                .expect_err(&format!("`{source}` must be refused"));
        }
    }

    /// 🛡️ Confinement is lexical and enforced once, at configuration time.
    #[test]
    fn try_files_refuses_a_candidate_that_leaves_the_root() {
        let message = compile("example.com {\n\troot * /srv\n\ttry_files ../../etc/passwd\n}")
            .expect_err("a `..` candidate must be refused")
            .to_string();
        assert!(message.contains(".."), "got {message}");
    }

    /// 🧭 A candidate may name anything the request can answer. `{uri}` was
    /// refused outright until the directive started expanding into the `file`
    /// matcher, which has resolved a wider set all along.
    #[test]
    fn try_files_accepts_the_placeholders_the_matcher_resolves() {
        for candidate in [
            "{uri}",
            "{host}",
            "{http.request.header.X-Tenant}",
            "{re.1}",
        ] {
            let group = only_try_files_group(&format!(
                "example.com {{\n\troot * /srv\n\ttry_files {candidate} /index.html\n}}"
            ));
            assert_eq!(
                group.candidates[0], candidate,
                "{candidate} must reach the matcher unchanged"
            );
        }
    }

    /// 🚫 A name the matcher cannot resolve would be looked up as a literal
    /// filename containing braces — a misconfiguration that behaves exactly
    /// like a missing file.
    #[test]
    fn try_files_refuses_a_placeholder_it_cannot_expand() {
        let message =
            compile("example.com {\n\troot * /srv\n\ttry_files {env.HOME} /index.html\n}")
                .expect_err("an unexpandable placeholder must be refused")
                .to_string();
        assert!(message.contains("{env.HOME}"), "got {message}");
    }

    /// 🧭 A candidate carrying a query string gets its own group, because the
    /// rewrite it produces is different: this candidate replaces the request's
    /// query, while the ones beside it leave it alone. The groups are mutually
    /// exclusive, so only the first matching rewrite runs.
    #[test]
    fn a_candidate_with_a_query_gets_its_own_rewrite_target() {
        let handlers = handlers(
            "example.com {\n\troot * /srv\n\ttry_files {path} /index.php?{query}\n\tfile_server\n}",
        );
        let groups = handlers
            .iter()
            .find_map(try_files_groups)
            .expect("try_files must survive into the compiled routes");
        assert_eq!(
            groups,
            vec![
                TryFilesGroup {
                    candidates: vec!["{path}".to_string()],
                    root: Some("/srv".to_string()),
                    policy: None,
                    rewrite_to: "{http.matchers.file.relative}".to_string(),
                },
                TryFilesGroup {
                    candidates: vec!["/index.php".to_string()],
                    root: Some("/srv".to_string()),
                    policy: None,
                    rewrite_to: "{http.matchers.file.relative}?{query}".to_string(),
                },
            ]
        );
    }

    /// 🎲 The `policy` block reaches the matcher that acts on it.
    #[test]
    fn try_files_carries_its_policy_to_the_matcher() {
        let group = only_try_files_group(
            "example.com {\n\
             \troot * /srv\n\
             \ttry_files {path} /index.php {\n\
             \t\tpolicy first_exist_fallback\n\
             \t}\n\
             }",
        );
        assert_eq!(group.policy.as_deref(), Some("first_exist_fallback"));
    }

    /// 🚫 An unrecognised policy matches nothing at all, which on a live site
    /// reads as "none of the candidates exist" — the symptom of a typo in a
    /// filename, not of a typo in the policy.
    #[test]
    fn try_files_refuses_an_unknown_policy() {
        compile("example.com {\n\troot * /srv\n\ttry_files {path} {\n\t\tpolicy newest\n\t}\n}")
            .expect_err("an unknown policy must be refused");
        compile("example.com {\n\troot * /srv\n\ttry_files {path} {\n\t\tsplit_path .php\n\t}\n}")
            .expect_err("an unknown subdirective must be refused");
    }

    /// 🔗 The directory-candidate form, which needs the lexer to keep
    /// `{path}/` as one word. It used to tokenize into `{path}` and `/`, and
    /// the stray `/` matched the site root on every request — so the site
    /// served its shell for every URL and looked like it worked.
    #[test]
    fn a_slashed_placeholder_candidate_stays_one_candidate() {
        let group = only_try_files_group(
            "example.com {\n\troot * /srv\n\ttry_files {path} {path}/ /index.html\n\tfile_server\n}",
        );
        assert_eq!(
            group.candidates,
            [
                "{path}".to_string(),
                "{path}/".to_string(),
                "/index.html".to_string()
            ],
            "`{{path}}/` is one candidate; splitting it adds a `/` that matches the site root \
             on every request"
        );
    }

    /// 🔍 A glob candidate compiles now that something expands it. It used to
    /// be refused, on the grounds that this crate would look for a file whose
    /// name really contained an asterisk.
    #[test]
    fn a_glob_candidate_reaches_the_matcher() {
        let group =
            only_try_files_group("example.com {\n\troot * /srv\n\ttry_files {path}*.html\n}");
        assert_eq!(group.candidates, ["{path}*.html".to_string()]);
    }

    #[test]
    fn try_files_requires_at_least_one_candidate() {
        compile("example.com {\n\troot * /srv\n\ttry_files\n}")
            .expect_err("try_files with no candidate must be refused");
    }
}

// MARK: - basic_auth grammar

/// 🔐 The `basic_auth` grammar, as the format defines it.
///
/// Every source here is written the way the documentation writes it. The whole
/// point of the 2026-08-07 rewrite was that the documented form did not work:
/// this crate read the arguments as inline credentials and the realm as a
/// subdirective, so `basic_auth bcrypt "Admin Area" { … }` was refused with
/// "cannot mix inline credentials with a block".
#[cfg(test)]
mod basic_auth_grammar_tests {
    use crate::compile;
    use pingclair_core::config::HandlerConfig;

    /// 🔑 bcrypt hash of `change-me`, cost 12.
    const HASH: &str = "$2y$12$iKzVHkDoCr2oz1DAOzX9wec0yf3A.FZM3SmsP9dYHmhE2O.3TSpSW";
    /// 🔒 Caddy's own argon2id fixture (`antitiming`, m=47104 t=1 p=1).
    const ARGON2ID: &str = "$argon2id$v=19$m=47104,t=1,p=1$P2nzckEdTZ3bxCiBCkRTyA$xQL3Z32eo5jKl7u5tcIsnEKObYiyNZQQf5/4sAau6Pg";

    fn basic_auth_of(
        source: &str,
    ) -> (
        String,
        Vec<(String, String)>,
        pingclair_core::config::BasicAuthAlgorithm,
    ) {
        let config = compile(source).unwrap_or_else(|error| panic!("must compile: {error}"));
        let handler = match config
            .servers
            .into_iter()
            .next()
            .unwrap()
            .routes
            .remove(0)
            .handler
        {
            HandlerConfig::Pipeline { handlers } => handlers
                .into_iter()
                .find(|element| matches!(&element.handler, HandlerConfig::BasicAuth { .. }))
                .map(|element| element.handler)
                .expect("a basic_auth handler"),
            single => single,
        };
        let HandlerConfig::BasicAuth { realm, credentials } = handler else {
            panic!("expected basic_auth");
        };
        let algorithm = credentials
            .first()
            .map(|credential| credential.algorithm)
            .expect("a basic_auth block has at least one credential");
        (
            realm,
            credentials
                .into_iter()
                .map(|credential| (credential.username, credential.password))
                .collect(),
            algorithm,
        )
    }

    #[test]
    fn the_documented_form_compiles() {
        let (realm, accounts, algorithm) = basic_auth_of(&format!(
            "example.com {{\n\tbasic_auth bcrypt \"Admin Area\" {{\n\t\tadmin {HASH}\n\t}}\n\trespond \"ok\"\n}}"
        ));
        assert_eq!(realm, "Admin Area");
        assert_eq!(accounts, vec![("admin".to_string(), HASH.to_string())]);
        assert_eq!(
            algorithm,
            pingclair_core::config::BasicAuthAlgorithm::Bcrypt
        );
    }

    #[test]
    fn the_algorithm_and_realm_are_both_optional() {
        for source in [
            format!(
                "example.com {{\n\tbasic_auth {{\n\t\tadmin {HASH}\n\t}}\n\trespond \"ok\"\n}}"
            ),
            format!(
                "example.com {{\n\tbasic_auth bcrypt {{\n\t\tadmin {HASH}\n\t}}\n\trespond \"ok\"\n}}"
            ),
        ] {
            let (_, accounts, algorithm) = basic_auth_of(&source);
            assert_eq!(accounts.len(), 1, "{source}");
            assert_eq!(
                algorithm,
                pingclair_core::config::BasicAuthAlgorithm::Bcrypt,
                "the default algorithm is bcrypt: {source}"
            );
        }
    }

    /// 🛡️ `realm` used to be a block line here. Under the real grammar a block
    /// line *is* an account, so silently accepting it would create a working
    /// login named `realm` whose password is the realm string — a credential
    /// the operator never wrote. The error names the replacement.
    #[test]
    fn a_realm_block_line_is_refused_rather_than_becoming_an_account() {
        let message = compile(&format!(
            "example.com {{\n\tbasic_auth {{\n\t\trealm \"Admin Area\"\n\t\tadmin {HASH}\n\t}}\n}}"
        ))
        .expect_err("a `realm` block line must be refused")
        .to_string();
        assert!(
            message.contains("second argument"),
            "the message must point at the replacement spelling: {message}"
        );
    }

    /// 🔒 `argon2id` is a declared algorithm, and the credential is verified
    /// against it rather than compared as literal text.
    #[test]
    fn argon2id_is_accepted_by_name() {
        let (realm, accounts, algorithm) = basic_auth_of(&format!(
            "example.com {{\n\tbasic_auth argon2id \"Admin Area\" {{\n\t\tadmin {ARGON2ID}\n\t}}\n\trespond \"ok\"\n}}"
        ));
        assert_eq!(realm, "Admin Area");
        assert_eq!(accounts, vec![("admin".to_string(), ARGON2ID.to_string())]);
        assert_eq!(
            algorithm,
            pingclair_core::config::BasicAuthAlgorithm::Argon2id
        );
    }

    /// 🚫 A credential that is not a valid hash of the declared algorithm is
    /// refused — including an argon2id hash under the bcrypt default, which
    /// would otherwise authenticate anyone who typed the hash.
    #[test]
    fn a_hash_of_the_wrong_algorithm_is_refused() {
        let message = compile(&format!(
            "example.com {{\n\tbasic_auth {{\n\t\tadmin {ARGON2ID}\n\t}}\n}}"
        ))
        .expect_err("an argon2id hash under the bcrypt default must be refused")
        .to_string();
        assert!(
            message.contains("bcrypt") && message.contains("admin"),
            "the error must name the algorithm and the account: {message}"
        );
    }

    #[test]
    fn malformed_shapes_are_refused() {
        for source in [
            // 🚫 More than `<hash_algorithm> <realm>`; upstream errors too.
            format!(
                "example.com {{\n\tbasic_auth bcrypt \"A\" extra {{\n\t\tadmin {HASH}\n\t}}\n}}"
            ),
            // 🚫 An algorithm the format does not define.
            format!("example.com {{\n\tbasic_auth md5 {{\n\t\tadmin {HASH}\n\t}}\n}}"),
            // 🚫 An account line with two passwords.
            format!("example.com {{\n\tbasic_auth {{\n\t\tadmin {HASH} extra\n\t}}\n}}"),
            // 🚫 No accounts at all would deny every request.
            "example.com {\n\tbasic_auth bcrypt \"A\" {\n\t}\n}".to_string(),
            // 🚫 Credentials as arguments: the old spelling, now read as an
            // algorithm named `alice`.
            "example.com {\n\tbasic_auth alice secret\n}".to_string(),
        ] {
            compile(&source).expect_err(&format!("must be refused:\n{source}"));
        }
    }
}

// MARK: - error directive

/// 🚨 The `error` directive grammar, as upstream parses it: a lone three-digit
/// number is the status, a lone word is the message with 500, two arguments
/// are message then status, and a block may add `message <text…>`.
#[cfg(test)]
mod error_directive_tests {
    use crate::compile;
    use pingclair_core::config::HandlerConfig;

    fn error_of(source: &str) -> (u16, Option<pingclair_core::config::ConfigText>) {
        let config = compile(source).unwrap_or_else(|error| panic!("must compile: {error}"));
        let handler = match config
            .servers
            .into_iter()
            .next()
            .unwrap()
            .routes
            .remove(0)
            .handler
        {
            HandlerConfig::Pipeline { handlers } => handlers
                .into_iter()
                .find(|element| matches!(&element.handler, HandlerConfig::Error { .. }))
                .map(|element| element.handler)
                .expect("an error handler"),
            single => single,
        };
        let HandlerConfig::Error { status, message } = handler else {
            panic!("expected error");
        };
        (status, message)
    }

    #[test]
    fn a_lone_three_digit_number_is_the_status() {
        let (status, message) = error_of("example.com {\n\terror 404\n}");
        assert_eq!(status, 404);
        assert_eq!(message, None);
    }

    #[test]
    fn a_lone_word_is_the_message_with_status_500() {
        let (status, message) = error_of("example.com {\n\terror \"oops\"\n}");
        assert_eq!(status, 500);
        assert_eq!(
            message.as_ref().and_then(|text| text.as_static_str()),
            Some("oops")
        );
    }

    #[test]
    fn message_and_status_are_two_arguments() {
        let (status, message) = error_of("example.com {\n\terror \"Unauthorized\" 403\n}");
        assert_eq!(status, 403);
        assert_eq!(
            message.as_ref().and_then(|text| text.as_static_str()),
            Some("Unauthorized")
        );
    }

    #[test]
    fn the_block_may_carry_the_message() {
        let (status, message) =
            error_of("example.com {\n\terror 404 {\n\t\tmessage \"not here\"\n\t}\n}");
        assert_eq!(status, 404);
        assert_eq!(
            message.as_ref().and_then(|text| text.as_static_str()),
            Some("not here")
        );
    }

    #[test]
    fn a_two_digit_number_is_a_message_not_a_status() {
        let (status, message) = error_of("example.com {\n\terror 99\n}");
        assert_eq!(status, 500);
        assert_eq!(
            message.as_ref().and_then(|text| text.as_static_str()),
            Some("99")
        );
    }

    #[test]
    fn malformed_shapes_are_refused() {
        for source in [
            // 🚫 A positional message plus a block message is contradictory.
            "example.com {\n\terror \"oops\" 404 {\n\t\tmessage \"again\"\n\t}\n}",
            // 🚫 The block's `message` needs a value.
            "example.com {\n\terror 404 {\n\t\tmessage\n\t}\n}",
            // 🚫 An unknown subdirective is a typo.
            "example.com {\n\terror 404 {\n\t\tbody \"x\"\n\t}\n}",
            // 🚫 The two-argument status must be numeric and in range.
            "example.com {\n\terror \"oops\" 12\n}",
            "example.com {\n\terror \"oops\" 999\n}",
            // 🚫 More than message + status has no reading.
            "example.com {\n\terror \"a\" 404 extra\n}",
        ] {
            compile(source).expect_err(&format!("must be refused:\n{source}"));
        }
    }
}

// MARK: - handle_errors

/// 🚨 `handle_errors [<codes…>] { … }` registers a status-selective error
/// route: three-digit statuses and `Nxx` ranges OR together, no codes means
/// every error, and the block is a route body with `handle` blocks keeping
/// their mutually exclusive semantics.
#[cfg(test)]
mod handle_errors_tests {
    use crate::compile;
    use pingclair_core::config::HandlerConfig;

    fn error_routes_of(source: &str) -> Vec<pingclair_core::config::ErrorRouteConfig> {
        let config = compile(source).unwrap_or_else(|error| panic!("must compile: {error}"));
        config
            .servers
            .into_iter()
            .next()
            .expect("one server")
            .error_routes
    }

    #[test]
    fn exact_codes_compile() {
        let routes =
            error_routes_of("example.com {\n\thandle_errors 404 410 {\n\t\trespond \"x\"\n\t}\n}");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].codes, vec![404, 410]);
        assert!(routes[0].hundreds.is_empty());
        assert_eq!(routes[0].handlers.len(), 1);
    }

    #[test]
    fn range_codes_compile() {
        let routes =
            error_routes_of("example.com {\n\thandle_errors 4xx {\n\t\trespond \"x\"\n\t}\n}");
        assert_eq!(routes[0].hundreds, vec![4]);
    }

    #[test]
    fn codes_and_ranges_can_combine() {
        let routes =
            error_routes_of("example.com {\n\thandle_errors 500 3xx {\n\t\trespond \"x\"\n\t}\n}");
        assert_eq!(routes[0].codes, vec![500]);
        assert_eq!(routes[0].hundreds, vec![3]);
    }

    #[test]
    fn no_codes_is_the_catch_all() {
        let routes = error_routes_of("example.com {\n\thandle_errors {\n\t\trespond \"x\"\n\t}\n}");
        assert!(routes[0].codes.is_empty() && routes[0].hundreds.is_empty());
        assert!(routes[0].matches(404) && routes[0].matches(503));
    }

    /// 🧵 Nested `handle` blocks each become their own sequential group.
    ///
    /// They stay mutually exclusive with one another, but that comes from each
    /// block *answering* rather than from the block swallowing its own
    /// contents: the enclosing group stops at the first element that writes a
    /// response. Asserting the container variant here is what would catch a
    /// regression back to the first-match reading, which used to make a block
    /// whose first directive was non-terminal answer nothing at all.
    #[test]
    fn handle_blocks_inside_error_routes_are_sequential_groups() {
        let routes = error_routes_of(
            "example.com {\n\thandle_errors 404 {\n\t\thandle /en/* {\n\t\t\trespond \"en\"\n\t\t}\n\t\thandle {\n\t\t\trespond \"default\"\n\t\t}\n\t}\n}",
        );
        let [group] = routes[0].handlers.as_slice() else {
            panic!("sibling handles must form one group");
        };
        let HandlerConfig::FirstMatch { handlers } = &group.handler else {
            panic!("siblings must stop after the first match");
        };
        assert_eq!(handlers.len(), 2);
        assert!(
            handlers
                .iter()
                .all(|element| matches!(element.handler, HandlerConfig::Pipeline { .. }))
        );
    }

    #[test]
    fn malformed_shapes_are_refused() {
        for source in [
            "example.com {\n\thandle_errors abc {\n\t\trespond \"x\"\n\t}\n}",
            "example.com {\n\thandle_errors 40 {\n\t\trespond \"x\"\n\t}\n}",
            "example.com {\n\thandle_errors 404\n}",
            "example.com {\n\thandle_errors {\n\t}\n}",
        ] {
            compile(source).expect_err(&format!("must be refused:\n{source}"));
        }
    }
}

// MARK: - vars

/// 🧰 `vars` gives the request a place to store values: inline and block
/// forms, optional matchers (with `*` meaning "every request"), and rules
/// sorted least specific first so the most specific value wins.
#[cfg(test)]
mod vars_tests {
    use crate::compile;
    use pingclair_core::config::Matcher;

    fn vars_routes_of(source: &str) -> Vec<pingclair_core::config::VarsRule> {
        let config = compile(source).unwrap_or_else(|error| panic!("must compile: {error}"));
        config
            .servers
            .into_iter()
            .next()
            .expect("one server")
            .vars_routes
    }

    #[test]
    fn inline_and_block_forms_compile() {
        let routes = vars_routes_of(
            "example.com {\n\tvars foo bar\n\tvars {\n\t\tabc true\n\t\tdef 1\n\t}\n}",
        );
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].values.get("foo").map(String::as_str), Some("bar"));
        assert_eq!(routes[1].values.len(), 2);
        assert_eq!(
            routes[1].values.get("abc").map(String::as_str),
            Some("true")
        );
    }

    #[test]
    fn matchers_and_the_wildcard_compile() {
        let routes = vars_routes_of("example.com {\n\tvars /foo foo middle\n\tvars * foo first\n}");
        assert_eq!(routes.len(), 2);
        let path_rule = routes
            .iter()
            .find(|rule| rule.matcher.is_some())
            .expect("a path-scoped rule");
        assert!(matches!(path_rule.matcher, Some(Matcher::Path { .. })));
        let catch_all = routes
            .iter()
            .find(|rule| rule.matcher.is_none())
            .expect("a catch-all rule");
        assert!(
            catch_all.matcher.is_none(),
            "the `*` matcher is the same as no matcher"
        );
    }

    #[test]
    fn rules_sort_least_specific_first() {
        let routes = vars_routes_of(
            "example.com {\n\tvars /foobar foo last\n\tvars /foo foo middle-last\n\t\
             vars /foo* foo middle-first\n\tvars * foo first\n}",
        );
        assert!(routes[0].matcher.is_none(), "the catch-all runs first");
        assert!(
            matches!(&routes[1].matcher, Some(Matcher::Path { patterns }) if patterns[0] == "/foo*"),
            "then the shorter glob: {:?}",
            routes[1].matcher
        );
        assert!(
            matches!(&routes[2].matcher, Some(Matcher::Path { patterns }) if patterns[0] == "/foo"),
            "then the exact path: {:?}",
            routes[2].matcher
        );
        assert!(
            matches!(&routes[3].matcher, Some(Matcher::Path { patterns }) if patterns[0] == "/foobar"),
            "the most specific runs last: {:?}",
            routes[3].matcher
        );
    }

    #[test]
    fn malformed_shapes_are_refused() {
        for source in [
            "example.com {\n\tvars\n}",
            "example.com {\n\tvars foo\n}",
            "example.com {\n\tvars foo bar baz\n}",
            "example.com {\n\tvars {\n\t\tabc\n\t}\n}",
            "example.com {\n\tvars {\n\t\tabc 1 2\n\t}\n}",
        ] {
            compile(source).expect_err(&format!("must be refused:\n{source}"));
        }
    }

    #[test]
    fn the_vars_matcher_compiles_to_a_variable_lookup() {
        let config = compile("example.com {\n\t@m vars foo bar\n\trespond @m \"hit\"\n}")
            .expect("a vars matcher must compile");
        let route = &config.servers[0].routes[0];
        assert!(matches!(
            &route.matcher,
            Some(Matcher::Vars { name, values })
                if name == "foo" && values == &["bar".to_string()]
        ));
    }

    /// 🧰 A `{placeholder}` key is a key like any other, and survives as written.
    ///
    /// 🚩 The braces are the whole point, so the assertion is on them: a matcher
    /// that stored the stripped name would look identical at this layer and
    /// then read the request's `vars` map for a key spelled
    /// `http.request.method`, which nothing ever sets — a matcher that compiles,
    /// loads, and never matches. Caddy carries the braces through its adapted
    /// JSON for the same reason (`modules/caddyhttp/vars.go:187-193` decides by
    /// looking at them at match time).
    #[test]
    fn the_vars_matcher_keeps_a_placeholder_key_as_written() {
        let config = compile(
            "example.com {\n\t@m vars \"{http.request.uri}\" \"/x\"\n\trespond @m \"hit\"\n}",
        )
        .expect("a placeholder key must be accepted");
        assert!(
            matches!(
                &config.servers[0].routes[0].matcher,
                Some(Matcher::Vars { name, values })
                    if name == "{http.request.uri}" && values == &["/x".to_string()]
            ),
            "the key has to keep its braces: {:?}",
            config.servers[0].routes[0].matcher
        );
    }

    /// 🛡️ A placeholder key outside the resolvable set is refused, by name.
    ///
    /// Accepting it would be worse than refusing: the resolver answers the
    /// empty string for a name it does not know, so the matcher would load and
    /// then never match, which reads to the operator as "this route is never
    /// taken" rather than "this name is wrong".
    #[test]
    fn a_vars_matcher_key_naming_an_unresolvable_placeholder_is_refused() {
        let error =
            compile("example.com {\n\t@m vars \"{env.HOME}\" \"/x\"\n\trespond @m \"hit\"\n}")
                .expect_err("a name no matcher can resolve must be refused")
                .to_string();
        assert!(error.contains("env.HOME"), "{error}");
        assert!(error.contains("http.request.method"), "{error}");
    }
}

// MARK: - Matcher tokens inside route/handle

/// 🧭 Per-element matchers inside `route`/`handle`/`handle_path` blocks.
///
/// These used to be refused by the A1 blockade; C2 implements them, so every
/// former refusal becomes a "must compile and gate" assertion.
#[cfg(test)]
mod matcher_inside_route_body_tests {
    use crate::compile;
    use pingclair_core::config::{HandlerConfig, Matcher};

    fn route_handlers(source: &str) -> Vec<pingclair_core::config::HandlerElement> {
        let config = compile(source).unwrap_or_else(|error| panic!("must compile: {error}"));
        match &config.servers[0].routes[0].handler {
            HandlerConfig::Pipeline { handlers }
            | HandlerConfig::FirstMatch { handlers }
            | HandlerConfig::HandlePath { handlers, .. } => handlers.clone(),
            other => panic!("expected a container handler, got {other:?}"),
        }
    }

    fn path_matcher(element: &pingclair_core::config::HandlerElement) -> Option<&[String]> {
        match &element.matcher {
            Some(Matcher::Path { patterns }) => Some(patterns),
            _ => None,
        }
    }

    /// 🤡 The measured case: the token used to become the response body and
    /// every request got `@admin`; now it must gate the first element.
    #[test]
    fn a_named_matcher_on_respond_gates_the_element() {
        let handlers = route_handlers(
            "example.com {\n\
             \t@admin path /admin/*\n\
             \troute {\n\
             \t\trespond @admin \"SECRET\" 200\n\
             \t\trespond \"public\" 200\n\
             \t}\n\
             }",
        );
        assert_eq!(handlers.len(), 2);
        assert_eq!(
            path_matcher(&handlers[0]),
            Some(&["/admin/*".to_string()][..])
        );
        assert!(handlers[0].matcher.is_some(), "first element must be gated");
        let HandlerConfig::Respond { body, .. } = &handlers[0].handler else {
            panic!("expected respond");
        };
        assert_eq!(
            body.as_ref().and_then(|text| text.as_static_str()),
            Some("SECRET"),
            "the token must not become the body"
        );
        assert!(handlers[1].matcher.is_none());
    }

    /// 🛡️ The fail-open direction: the token used to be filtered out and the
    /// proxy ran unconditionally; now it must stay on the element.
    #[test]
    fn a_named_matcher_on_reverse_proxy_is_not_dropped() {
        let handlers = route_handlers(
            "example.com {\n\
             \t@api path /api/*\n\
             \troute {\n\
             \t\treverse_proxy @api 127.0.0.1:9000\n\
             \t}\n\
             }",
        );
        assert_eq!(
            path_matcher(&handlers[0]),
            Some(&["/api/*".to_string()][..])
        );
        let HandlerConfig::ReverseProxy(proxy) = &handlers[0].handler else {
            panic!("expected reverse proxy");
        };
        assert_eq!(proxy.upstreams, vec!["127.0.0.1:9000".to_string()]);
    }

    #[test]
    fn a_matcher_token_works_in_handle_and_handle_path_too() {
        for container in [
            "handle {\n\t\trespond @admin \"x\" 200\n\t}",
            "handle_path /api/* {\n\t\trespond @admin \"x\" 200\n\t}",
        ] {
            let handlers = route_handlers(&format!(
                "example.com {{\n\t@admin path /admin/*\n\t{container}\n}}"
            ));
            assert_eq!(
                path_matcher(&handlers[0]),
                Some(&["/admin/*".to_string()][..]),
                "{container} must keep its matcher"
            );
        }
    }

    /// 🏷️ A matcher definition inside a block resolves locally and does not
    /// leak upward: the same name outside the block is still undefined.
    #[test]
    fn a_matcher_definition_inside_the_block_stays_local() {
        let handlers = route_handlers(
            "example.com {\n\
             \troute {\n\
             \t\t@admin path /admin/*\n\
             \t\trespond @admin \"x\"\n\
             \t}\n\
             }",
        );
        assert_eq!(
            path_matcher(&handlers[0]),
            Some(&["/admin/*".to_string()][..])
        );

        compile(
            "example.com {\n\
             \troute {\n\
             \t\t@admin path /admin/*\n\
             \t\trespond \"x\"\n\
             \t}\n\
             \theader @admin X-A b\n\
             }",
        )
        .expect_err("a block-local matcher must not be visible outside the block");
    }

    /// 🧭 `route` preserves file order; `handle` sorts by directive order.
    #[test]
    fn route_preserves_file_order_and_handle_sorts() {
        let route = route_handlers(
            "example.com {\n\
             \troute {\n\
             \t\trespond \"b\"\n\
             \t\theader X-A b\n\
             \t\trespond \"a\"\n\
             \t}\n\
             }",
        );
        let names = |handlers: &[pingclair_core::config::HandlerElement]| {
            handlers
                .iter()
                .map(|element| match &element.handler {
                    HandlerConfig::Respond { .. } => "respond",
                    HandlerConfig::Headers { .. } => "header",
                    other => panic!("unexpected {other:?}"),
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&route), vec!["respond", "header", "respond"]);

        let handle = route_handlers(
            "example.com {\n\
             \thandle {\n\
             \t\trespond \"b\"\n\
             \t\theader X-A b\n\
             \t\trespond \"a\"\n\
             \t}\n\
             }",
        );
        assert_eq!(names(&handle), vec!["header", "respond", "respond"]);
    }

    /// 🎯 A matcher on the container itself keeps working.
    #[test]
    fn a_matcher_on_the_container_still_compiles() {
        compile(
            "example.com {\n\
             \t@admin path /admin/*\n\
             \thandle @admin {\n\
             \t\trespond \"SECRET\" 200\n\
             \t}\n\
             \trespond \"public\" 200\n\
             }",
        )
        .expect("a matcher on the container is supported");
    }

    /// 🤡 A nested container carrying a matcher now compiles and gates.
    #[test]
    fn a_nested_container_carrying_a_matcher_works() {
        let handlers = route_handlers(
            "example.com {\n\
             \troute {\n\
             \t\thandle /foo/* {\n\
             \t\t\trespond \"Foo\"\n\
             \t\t}\n\
             \t\thandle {\n\
             \t\t\trespond \"Bar\"\n\
             \t\t}\n\
             \t}\n\
             }",
        );
        let [group] = handlers.as_slice() else {
            panic!("nested siblings must form one group");
        };
        let HandlerConfig::FirstMatch { handlers } = &group.handler else {
            panic!("nested siblings must stop after the first match");
        };
        assert_eq!(handlers.len(), 2);
        assert_eq!(
            path_matcher(&handlers[0]),
            Some(&["/foo/*".to_string()][..])
        );
        assert!(matches!(
            handlers[0].handler,
            HandlerConfig::Pipeline { .. }
        ));
        assert!(handlers[1].matcher.is_none());
        assert!(matches!(
            handlers[1].handler,
            HandlerConfig::Pipeline { .. }
        ));
    }

    /// 📌 A directive whose first argument merely looks like a matcher stays
    /// data — `file_server /var/www` is a root, not a path matcher.
    #[test]
    fn a_directive_whose_argument_is_data_is_not_caught() {
        compile("example.com {\n\troute {\n\t\tfile_server /var/www\n\t}\n}")
            .expect("a file server root is data, not a matcher");
    }
}

// MARK: - file_server browse options

/// 🔢 Upstream spells the directory-listing limit `file_limit`, inside a
/// `browse` block, and Caddy accepts that block in two places: after the
/// `browse` keyword and inside the `file_server` block. Both reach the same
/// compiled field — the one the JSON configuration already had, which is why
/// the DSL was the only way to *not* set it.
#[cfg(test)]
mod file_server_browse_tests {
    use crate::compile;
    use pingclair_core::config::HandlerConfig;

    fn file_server_from(source: &str) -> HandlerConfig {
        let config = compile(source).unwrap_or_else(|error| panic!("must compile: {error}"));
        config.servers[0].routes[0].handler.clone()
    }

    /// 🧭 `file_server browse { file_limit n }` — the keyword form.
    #[test]
    fn browse_keyword_takes_a_file_limit() {
        let HandlerConfig::FileServer {
            browse,
            browse_limit,
            ..
        } = file_server_from("example.com {\n\tfile_server browse {\n\t\tfile_limit 100\n\t}\n}")
        else {
            panic!("expected a file server");
        };
        assert!(browse, "the keyword form still turns listings on");
        assert_eq!(browse_limit, Some(100));
    }

    /// 🗂️ `file_server { browse { file_limit n } }` — the block form.
    #[test]
    fn browse_block_takes_a_file_limit() {
        let HandlerConfig::FileServer {
            browse,
            browse_limit,
            ..
        } = file_server_from(
            "example.com {\n\tfile_server {\n\t\tbrowse {\n\t\t\tfile_limit 25\n\t\t}\n\t}\n}",
        )
        else {
            panic!("expected a file server");
        };
        assert!(browse);
        assert_eq!(browse_limit, Some(25));
    }

    /// 🚫 A template file and the two unimplemented listing options are refused
    /// by name. Each of them changes what a listing looks like, so ignoring one
    /// would answer with something the operator did not ask for.
    #[test]
    fn unimplemented_browse_options_are_refused_by_name() {
        for (source, needle) in [
            (
                "example.com {\n\tfile_server browse custom.html\n}",
                "custom.html",
            ),
            (
                "example.com {\n\tfile_server browse {\n\t\tsort name desc\n\t}\n}",
                "sort",
            ),
            (
                "example.com {\n\tfile_server browse {\n\t\treveal_symlinks\n\t}\n}",
                "reveal_symlinks",
            ),
        ] {
            let error = compile(source).expect_err("must be refused");
            assert!(
                error.to_string().contains(needle),
                "the refusal has to name what was refused, expected `{needle}` in: {error}"
            );
        }
    }

    /// 🔢 A limit that is not a number fails the load rather than silently
    /// leaving the default in place.
    #[test]
    fn a_file_limit_must_be_a_number() {
        let error = compile("example.com {\n\tfile_server browse {\n\t\tfile_limit plenty\n\t}\n}")
            .expect_err("must be refused");
        assert!(error.to_string().contains("plenty"), "{error}");
    }
}

// MARK: - php_fastcgi

/// 🐘 `php_fastcgi` expands into the guarded pipeline upstream's shortcut
/// produces: canonical redirect, try_files rewrite, FastCGI proxy.
#[cfg(test)]
mod php_fastcgi_tests {
    use crate::compile;
    use pingclair_core::config::{HandlerConfig, Matcher};

    fn proxy_from(source: &str) -> HandlerConfig {
        let config = compile(source).unwrap_or_else(|error| panic!("must compile: {error}"));
        let handler = &config.servers[0].routes[0].handler;
        let HandlerConfig::Pipeline { handlers } = handler else {
            panic!("php_fastcgi must compile to a pipeline, got {handler:?}");
        };
        handlers
            .iter()
            .find_map(|element| match &element.handler {
                HandlerConfig::ReverseProxy(config) => {
                    Some(HandlerConfig::ReverseProxy(config.clone()))
                }
                _ => None,
            })
            .expect("the pipeline must contain a reverse proxy")
    }

    /// 🎯 The default expansion carries the three matcher-guarded elements.
    #[test]
    fn php_fastcgi_expands_into_three_guarded_elements() {
        let config = compile("example.com {\n\tphp_fastcgi localhost:9000\n}").unwrap();
        let HandlerConfig::Pipeline { handlers } = &config.servers[0].routes[0].handler else {
            panic!("expected a pipeline");
        };
        assert_eq!(handlers.len(), 3, "redirect, rewrite, and proxy");
        assert!(matches!(&handlers[0].matcher, Some(Matcher::And(_, _))));
        assert!(matches!(
            &handlers[0].handler,
            HandlerConfig::Redirect { code: 308, .. }
        ));
        assert!(matches!(&handlers[1].matcher, Some(Matcher::File { .. })));
        assert!(matches!(
            &handlers[1].handler,
            HandlerConfig::Rewrite {
                replace: Some(_),
                ..
            }
        ));
        assert!(matches!(
            &handlers[2].matcher,
            Some(Matcher::Path { patterns }) if patterns == &["*.php"]
        ));
    }

    /// 🎯 `index off` skips the redirect and rewrite, leaving only the proxy.
    #[test]
    fn php_fastcgi_index_off_keeps_only_the_proxy() {
        let config =
            compile("example.com {\n\tphp_fastcgi localhost:9000 {\n\t\tindex off\n\t}\n}")
                .unwrap();
        let HandlerConfig::Pipeline { handlers } = &config.servers[0].routes[0].handler else {
            panic!("expected a pipeline");
        };
        assert_eq!(handlers.len(), 1);
        assert!(matches!(
            handlers[0].handler,
            HandlerConfig::ReverseProxy(_)
        ));
    }

    /// 🧵 The shortcut's subdirectives reach the FastCGI transport.
    #[test]
    fn php_fastcgi_subdirectives_reach_the_transport() {
        let handler = proxy_from(
            "example.com {\n\tphp_fastcgi localhost:9000 localhost:9001 {\n\t\tsplit .php .php5\n\t\tenv FOO bar\n\t\troot /var/www\n\t\tdial_timeout 3s\n\t\theader_up X-Method {http.request.method}\n\t\tlb_policy round_robin\n\t}\n}",
        );
        let HandlerConfig::ReverseProxy(config) = handler else {
            panic!("expected a reverse proxy");
        };
        let fastcgi = config.fastcgi.expect("fastcgi transport");
        assert_eq!(fastcgi.split_path, [".php", ".php5"]);
        assert_eq!(fastcgi.env.get("FOO").map(String::as_str), Some("bar"));
        assert_eq!(fastcgi.root.as_deref(), Some("/var/www"));
        assert_eq!(fastcgi.dial_timeout_ms, Some(3_000));
        // 🧭 Both addresses have to survive into the compiled peer list, or
        // the load balancer below has only one peer to choose between.
        assert_eq!(config.upstreams, ["localhost:9000", "localhost:9001"]);
        assert_eq!(
            config
                .headers_up
                .get("X-Method")
                .and_then(|text| text.as_static_str()),
            Some("{http.request.method}")
        );
        assert_eq!(config.load_balance.strategy, "round_robin");
    }

    /// 🧵 `transport fastcgi` inside a plain reverse_proxy is parsed too.
    #[test]
    fn reverse_proxy_transport_fastcgi_is_parsed() {
        let config = compile(
            "example.com {\n\treverse_proxy localhost:9000 {\n\t\ttransport fastcgi {\n\t\t\tsplit .php\n\t\t\tenv FOO bar\n\t\t}\n\t}\n}",
        )
        .unwrap();
        let HandlerConfig::ReverseProxy(config) = &config.servers[0].routes[0].handler else {
            panic!("expected a reverse proxy");
        };
        let fastcgi = config.fastcgi.as_ref().expect("fastcgi transport");
        assert_eq!(fastcgi.split_path, [".php"]);
        assert_eq!(fastcgi.env.get("FOO").map(String::as_str), Some("bar"));
    }

    /// 🚫 A non-ASCII split delimiter is refused, not silently unmatched.
    #[test]
    fn fastcgi_split_path_refuses_non_ascii() {
        let error =
            compile("example.com {\n\tphp_fastcgi localhost:9000 {\n\t\tsplit .php 分割\n\t}\n}")
                .expect_err("non-ASCII split paths must be refused")
                .to_string();
        assert!(error.contains("non-ASCII"), "got {error}");
    }

    /// 🚫 FastCGI `split` refuses malformed and duplicate extensions in both
    /// `php_fastcgi` and `transport fastcgi`, as well as direct JSON configs.
    #[test]
    fn fastcgi_split_path_refuses_malformed_and_duplicate_extensions() {
        let invalid_cases = [
            ("php", "must start with `.`"),
            (".", "at least 2"),
            ("..", "not contain `..`"),
            ("...", "not contain `..`"),
            (".php.", "end with `.`"),
            (".inc..php", "not contain `..`"),
            (".php/x", "must not contain"),
            (".php\\x", "must not contain"),
            (".php*", "must not contain"),
            (".php?", "must not contain"),
            ("\".php 5\"", "must not contain"),
            (".php .php", "duplicate"),
            (".php .PHP", "duplicate"),
        ];
        for (args, expected) in invalid_cases {
            let php_cfg = format!(
                "example.com {{\n\tphp_fastcgi localhost:9000 {{\n\t\tsplit {args}\n\t}}\n}}"
            );
            let err = compile(&php_cfg)
                .expect_err(&format!("php_fastcgi split `{args}` must fail"))
                .to_string();
            assert!(err.contains("php_fastcgi split"), "got {err}");
            assert!(
                err.contains(expected),
                "php_fastcgi split `{args}` gave `{err}`, expected `{expected}`"
            );

            let proxy_cfg = format!(
                "example.com {{\n\treverse_proxy localhost:9000 {{\n\t\ttransport fastcgi {{\n\t\t\tsplit {args}\n\t\t}}\n\t}}\n}}"
            );
            let err = compile(&proxy_cfg)
                .expect_err(&format!("transport fastcgi split `{args}` must fail"))
                .to_string();
            assert!(err.contains("transport fastcgi split"), "got {err}");
            assert!(
                err.contains(expected),
                "transport fastcgi split `{args}` gave `{err}`, expected `{expected}`"
            );
        }

        // Control characters and whitespace that the Caddyfile lexer splits on
        // are still rejected by the shared validator (including via JSON).
        for raw in [".php\t", ".php\r", ".php\n", ".php\0", ".php 5"] {
            let err = crate::compiler::validate_fastcgi_split_path(&[raw.to_string()])
                .expect_err(&format!("raw split `{raw:?}` must fail"));
            assert!(err.contains("must not contain"), "got {err}");
        }

        // An invalid `split` line overridden by a later valid line must still fail.
        let overridden =
            "example.com {\n\tphp_fastcgi localhost:9000 {\n\t\tsplit php\n\t\tsplit .php\n\t}\n}";
        assert!(compile(overridden).is_err());

        // Legitimate compound and multiple extensions continue to compile.
        let ok = compile(
            "example.com {\n\tphp_fastcgi localhost:9000 {\n\t\tsplit .php .php5 .inc.php .phtml\n\t}\n}",
        )
        .expect("valid split extensions compile");
        assert_eq!(ok.servers.len(), 1);

        // JSON configs going straight to `validate_config` hit the same rules.
        let json_config: pingclair_core::config::PingclairConfig =
            serde_json::from_value(serde_json::json!({
                "servers": [{
                    "name": "example.com",
                    "listen": [":80"],
                    "routes": [{
                        "path": "/*",
                        "handler": {
                            "type": "reverse_proxy",
                            "upstreams": ["127.0.0.1:9000"],
                            "fastcgi": {
                                "split_path": [".php", ".PHP"]
                            }
                        }
                    }]
                }]
            }))
            .expect("json config deserializes");
        let err = crate::compiler::validate_config(&json_config)
            .expect_err("duplicate split_path in JSON must fail")
            .to_string();
        assert!(err.contains("duplicate"), "got {err}");
    }

    /// 🧭 `handle_response` accepts the root/rewrite/file_server shape the
    /// `php_fastcgi` error-page fixture uses.
    #[test]
    fn php_fastcgi_handle_response_accepts_an_error_page_subroute() {
        let handler = proxy_from(
            r#"example.com {
                php_fastcgi localhost:9000 {
                    @err status 4xx
                    handle_response @err {
                        root * /errors
                        rewrite * /{http.reverse_proxy.status_code}.html
                        file_server
                    }
                }
            }"#,
        );
        let HandlerConfig::ReverseProxy(config) = handler else {
            panic!("expected a reverse proxy");
        };
        let entry = config
            .handle_response
            .first()
            .expect("one handle_response entry");
        assert_eq!(
            entry
                .matcher
                .as_ref()
                .map(|matcher| matcher.status_codes.as_slice()),
            Some(&[4][..])
        );
        assert_eq!(entry.handlers.len(), 3);
        assert!(matches!(
            &entry.handlers[0],
            HandlerConfig::Vars { values } if values.get("root").is_some()
        ));
        assert!(matches!(
            &entry.handlers[1],
            HandlerConfig::Rewrite {
                replace: Some(_),
                ..
            }
        ));
        assert!(matches!(
            &entry.handlers[2],
            HandlerConfig::FileServer { .. }
        ));
    }

    /// 📂 A named `file` matcher parses at the site level.
    #[test]
    fn named_file_matcher_is_parsed() {
        let config = compile(
            "example.com {\n\t@php {\n\t\tfile {\n\t\t\ttry_files {path} index.php\n\t\t\tsplit_path .php\n\t\t}\n\t}\n\trespond @php \"x\"\n}",
        )
        .unwrap();
        let route = &config.servers[0].routes[0];
        assert!(matches!(&route.matcher, Some(Matcher::File { .. })));
    }

    #[test]
    fn maxmind_geolocation_matcher_parses_country_and_asn_variants() {
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../pingclair-core/tests/fixtures");
        let combined = fixtures.join("combined_primary.mmdb");
        let combined = combined.to_string_lossy();

        let source = format!(
            "example.com {{\n\
             \t@allowed {{\n\
             \t\tmaxmind_geolocation {{\n\
             \t\t\tdb_path \"{combined}\"\n\
             \t\t\tallow_countries us UNK\n\
             \t\t\tdeny_countries KP\n\
             \t\t\tallow_asn 64496 AS64512\n\
             \t\t\tdeny_asn as15169\n\
             \t\t}}\n\
             \t}}\n\
             \trespond @allowed \"ok\"\n\
             }}"
        );
        let config = compile(&source).expect("valid maxmind_geolocation block compiles");
        let Some(Matcher::MaxmindGeolocation(geo)) = &config.servers[0].routes[0].matcher else {
            panic!("expected compiled MaxmindGeolocation matcher");
        };
        assert_eq!(geo.allow_countries, vec!["US", "UNK"]);
        assert_eq!(geo.deny_countries, vec!["KP"]);
        assert_eq!(geo.allow_asn, vec![64496, 64512]);
        assert_eq!(geo.deny_asn, vec![15169]);

        // `not { maxmind_geolocation { ... } }` preserves negation cleanly
        let negated = format!(
            "example.com {{\n\
             \t@blocked {{\n\
             \t\tnot {{\n\
             \t\t\tmaxmind_geolocation {{\n\
             \t\t\t\tdb_path \"{combined}\"\n\
             \t\t\t\tdeny_countries RU\n\
             \t\t\t}}\n\
             \t\t}}\n\
             \t}}\n\
             \trespond @blocked 403\n\
             }}"
        );
        let cfg_neg = compile(&negated).expect("negated maxmind_geolocation compiles");
        assert!(matches!(
            &cfg_neg.servers[0].routes[0].matcher,
            Some(Matcher::Not(inner)) if matches!(inner.as_ref(), Matcher::MaxmindGeolocation(_))
        ));

        // Out-of-scope subdirectives (subdivisions, metro codes) and bad rules refuse cleanly
        for bad in [
            format!(
                "example.com {{\n\t@g {{\n\t\tmaxmind_geolocation {{\n\t\t\tdb_path \"{combined}\"\n\t\t\tallow_subdivisions CA\n\t\t}}\n\t}}\n\trespond @g 200\n}}"
            ),
            format!(
                "example.com {{\n\t@g {{\n\t\tmaxmind_geolocation {{\n\t\t\tdb_path \"{combined}\"\n\t\t\tdeny_metro_codes 501\n\t\t}}\n\t}}\n\trespond @g 200\n}}"
            ),
            format!(
                "example.com {{\n\t@g {{\n\t\tmaxmind_geolocation {{\n\t\t\tdb_path \"{combined}\"\n\t\t\tallow_asn AS-EXAMPLE\n\t\t}}\n\t}}\n\trespond @g 200\n}}"
            ),
            format!(
                "example.com {{\n\t@g {{\n\t\tmaxmind_geolocation {{\n\t\t\tdb_path \"{combined}\"\n\t\t}}\n\t}}\n\trespond @g 200\n}}"
            ),
        ] {
            assert!(compile(&bad).is_err(), "expected failure for:\n{bad}");
        }
    }

    #[test]
    fn geoip2_global_options_and_geoip2_vars_modes_compile_and_fail_closed() {
        let dir = tempfile::TempDir::new().unwrap();
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../pingclair-core/tests/fixtures");
        std::fs::copy(
            fixtures.join("city_primary.mmdb"),
            dir.path().join("GeoLite2-City.mmdb"),
        )
        .unwrap();
        std::fs::copy(
            fixtures.join("asn_primary.mmdb"),
            dir.path().join("GeoLite2-ASN.mmdb"),
        )
        .unwrap();
        let ipinfo = fixtures.join("ipinfo_lite_primary.mmdb");
        let dir_str = dir.path().display();

        // Standard `caddy-geoip2` spelling (`databaseDirectory`, comma `editionID`, `{ order geoip2_vars first }`)
        let caddyfile = format!(
            "{{\n\torder geoip2_vars first\n\tgeoip2 {{\n\t\tdatabaseDirectory \"{dir_str}\"\n\t\teditionID GeoLite2-City,GeoLite2-ASN\n\t\tdb_path \"{}\"\n\t}}\n}}\nexample.com {{\n\tgeoip2_vars strict\n\theader X-City {{geoip2.city_name}}\n\trespond \"ok\"\n}}\n",
            ipinfo.display()
        );
        let cfg = compile(&caddyfile).expect("geoip2 + geoip2_vars should compile");
        let vars = cfg.servers[0].geoip2_vars.as_ref().unwrap();
        assert_eq!(vars.mode, pingclair_core::config::Geoip2VarsMode::Strict);
        assert_eq!(vars.db_paths.len(), 3);

        // Bare `geoip2_vars` defaults to `trusted_proxies` and `databaseDirectory` alone defaults to `GeoLite2-City`.
        let defaulted = format!(
            "{{\n\tgeoip2 {{\n\t\tdatabaseDirectory \"{dir_str}\"\n\t}}\n}}\nexample.com {{\n\tgeoip2_vars\n\trespond \"ok\"\n}}\n"
        );
        let cfg_default = compile(&defaulted).expect("defaulted geoip2 should compile");
        let vars_default = cfg_default.servers[0].geoip2_vars.as_ref().unwrap();
        assert_eq!(
            vars_default.mode,
            pingclair_core::config::Geoip2VarsMode::TrustedProxies
        );
        assert_eq!(vars_default.db_paths.len(), 1);
        assert!(vars_default.db_paths[0].ends_with("GeoLite2-City.mmdb"));

        // Explicit `trusted_proxies` spelling matches default.
        let explicit_tp = format!(
            "{{\n\tgeoip2 {{\n\t\tdb_path \"{}\"\n\t}}\n}}\nexample.com {{\n\tgeoip2_vars trusted_proxies\n\trespond \"ok\"\n}}\n",
            fixtures.join("city_primary.mmdb").display()
        );
        assert!(compile(&explicit_tp).is_ok());

        // Refused options and modes fail closed cleanly.
        for bad in [
            format!(
                "{{\n\tgeoip2 {{\n\t\taccountId 12345\n\t\tdb_path \"{}\"\n\t}}\n}}\nexample.com {{\n\tgeoip2_vars\n\trespond \"ok\"\n}}\n",
                fixtures.join("city_primary.mmdb").display()
            ),
            format!(
                "{{\n\tgeoip2 {{\n\t\tlicenseKey secret\n\t\tdb_path \"{}\"\n\t}}\n}}\nexample.com {{\n\tgeoip2_vars\n\trespond \"ok\"\n}}\n",
                fixtures.join("city_primary.mmdb").display()
            ),
            format!(
                "{{\n\tgeoip2 {{\n\t\tlockFile /tmp/geo.lock\n\t\tdb_path \"{}\"\n\t}}\n}}\nexample.com {{\n\tgeoip2_vars\n\trespond \"ok\"\n}}\n",
                fixtures.join("city_primary.mmdb").display()
            ),
            format!(
                "{{\n\tgeoip2 {{\n\t\tupdateFrequency 24h\n\t\tdb_path \"{}\"\n\t}}\n}}\nexample.com {{\n\tgeoip2_vars\n\trespond \"ok\"\n}}\n",
                fixtures.join("city_primary.mmdb").display()
            ),
            format!(
                "{{\n\tgeoip2 {{\n\t\tdb_path \"{}\"\n\t}}\n}}\nexample.com {{\n\tgeoip2_vars wild\n\trespond \"ok\"\n}}\n",
                fixtures.join("city_primary.mmdb").display()
            ),
            "example.com {\n\tgeoip2_vars\n\trespond \"ok\"\n}\n".to_string(),
            "{\n\tgeoip2 {\n\t\teditionID GeoLite2-City\n\t}\n}\nexample.com {\n\tgeoip2_vars\n\trespond \"ok\"\n}\n".to_string(),
            "{\n\tgeoip2 {\n\t\tdb_path \"/no/such/file.mmdb\"\n\t}\n}\nexample.com {\n\tgeoip2_vars\n\trespond \"ok\"\n}\n".to_string(),
        ] {
            assert!(compile(&bad).is_err(), "expected failure for:\n{bad}");
        }
    }
}
