// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔐 Adapts the Pingclairfile `jwt { ... }` directive into [`JwtConfig`].

use pingclair_core::config::{JwtAlgorithm, JwtConfig, JwtSignerConfig, SecretString};

use super::AdapterError;
use super::args::{expect_one_argument, parse_duration_ms};
use crate::caddyfile::parser::ast::Handler;
use crate::caddyfile::parser::caddy_ast::Directive;

/// 🔐 Parses `jwt { ... }` inside a site or route block.
pub(super) fn adapt_jwt_directive(d: Directive) -> Result<Handler, AdapterError> {
    if !d.args.is_empty() {
        return Err(AdapterError::InvalidArgument(
            "jwt".into(),
            "unexpected positional arguments; configure options inside `jwt { ... }`".into(),
        ));
    }

    let Some(block) = d.block else {
        return Err(AdapterError::InvalidArgument(
            "jwt".into(),
            "expected a `jwt { ... }` block configuring `jwks_url`, `jwks_file`, `public_key`, `public_key_file`, or `secret`"
                .into(),
        ));
    };

    if block.directives.is_empty() {
        return Err(AdapterError::InvalidArgument(
            "jwt".into(),
            "`jwt` block must not be empty".into(),
        ));
    }

    let mut config = JwtConfig::default();

    for sub in block.directives {
        match sub.name.as_str() {
            "from_header" => {
                let header = expect_one_argument(&sub)?;
                config.from_header = header.to_string();
            }
            "jwks_url" => {
                if config.jwks_url.is_some() {
                    return Err(AdapterError::InvalidArgument(
                        "jwt jwks_url".into(),
                        "`jwks_url` may only be specified once per `jwt` block".into(),
                    ));
                }
                config.jwks_url = Some(expect_one_argument(&sub)?.to_string());
            }
            "jwks_file" => {
                if config.jwks_file.is_some() {
                    return Err(AdapterError::InvalidArgument(
                        "jwt jwks_file".into(),
                        "`jwks_file` may only be specified once per `jwt` block".into(),
                    ));
                }
                config.jwks_file = Some(expect_one_argument(&sub)?.to_string());
            }
            "public_key" => {
                let (pem, kid) = match sub.args.as_slice() {
                    [pem] => (pem.clone(), None),
                    [pem, kid] => (pem.clone(), Some(kid.clone())),
                    other => {
                        return Err(AdapterError::InvalidArgument(
                            "jwt public_key".into(),
                            format!(
                                "expected `public_key <pem> [<kid>]` (1 or 2 arguments, got {})",
                                other.len()
                            ),
                        ));
                    }
                };
                config.signers.push(JwtSignerConfig {
                    pem: Some(pem),
                    kid,
                    ..JwtSignerConfig::default()
                });
            }
            "public_key_file" => {
                let (path, kid) = match sub.args.as_slice() {
                    [path] => (path.clone(), None),
                    [path, kid] => (path.clone(), Some(kid.clone())),
                    other => {
                        return Err(AdapterError::InvalidArgument(
                            "jwt public_key_file".into(),
                            format!(
                                "expected `public_key_file <path> [<kid>]` (1 or 2 arguments, got {})",
                                other.len()
                            ),
                        ));
                    }
                };
                config.signers.push(JwtSignerConfig {
                    pem_file: Some(path),
                    kid,
                    ..JwtSignerConfig::default()
                });
            }
            "secret" => {
                let (alg_str, secret_b64, kid) = match sub.args.as_slice() {
                    [alg, secret] => (alg.as_str(), secret.clone(), None),
                    [alg, secret, kid] => (alg.as_str(), secret.clone(), Some(kid.clone())),
                    other => {
                        return Err(AdapterError::InvalidArgument(
                            "jwt secret".into(),
                            format!(
                                "expected `secret <HS256|HS384|HS512> <base64_secret> [<kid>]` (2 or 3 arguments, got {})",
                                other.len()
                            ),
                        ));
                    }
                };
                let alg = JwtAlgorithm::parse_jwa(alg_str)
                    .filter(|parsed| parsed.is_symmetric())
                    .ok_or_else(|| {
                        AdapterError::InvalidArgument(
                            "jwt secret".into(),
                            format!(
                                "`{alg_str}` is not a supported HMAC algorithm; expected `HS256`, `HS384`, or `HS512`"
                            ),
                        )
                    })?;
                config.signers.push(JwtSignerConfig {
                    secret_base64: Some(SecretString::from(secret_b64)),
                    alg: Some(alg),
                    kid,
                    ..JwtSignerConfig::default()
                });
            }
            "algorithms" => {
                if sub.args.is_empty() {
                    return Err(AdapterError::ArgumentCount("jwt algorithms".into(), 1, 0));
                }
                for raw in sub.args {
                    let alg = JwtAlgorithm::parse_jwa(&raw).ok_or_else(|| {
                        AdapterError::InvalidArgument(
                            "jwt algorithms".into(),
                            format!(
                                "unsupported JWT algorithm `{raw}`; allowed values are `HS256`, `HS384`, `HS512`, `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, and `EdDSA` (`none` is never permitted)"
                            ),
                        )
                    })?;
                    config.algorithms.push(alg);
                }
            }
            "issuer" => {
                if sub.args.is_empty() {
                    return Err(AdapterError::ArgumentCount("jwt issuer".into(), 1, 0));
                }
                config.issuers.extend(sub.args);
            }
            "audience" => {
                if sub.args.is_empty() {
                    return Err(AdapterError::ArgumentCount("jwt audience".into(), 1, 0));
                }
                config.audiences.extend(sub.args);
            }
            "clock_skew" => {
                let raw = expect_one_argument(&sub)?;
                config.clock_skew_ms = parse_duration_ms(raw).ok_or_else(|| {
                    AdapterError::InvalidArgument(
                        "jwt clock_skew".into(),
                        format!("`{raw}` is not a valid duration (for example `30s` or `0s`)"),
                    )
                })?;
            }
            "jwks_refresh_interval" => {
                let raw = expect_one_argument(&sub)?;
                config.jwks_refresh_interval_ms =
                    parse_positive_duration_ms("jwt jwks_refresh_interval", raw)?;
            }
            "jwks_timeout" => {
                let raw = expect_one_argument(&sub)?;
                config.jwks_timeout_ms = parse_positive_duration_ms("jwt jwks_timeout", raw)?;
            }
            "jwks_max_staleness" => {
                let raw = expect_one_argument(&sub)?;
                config.jwks_max_staleness_ms =
                    parse_positive_duration_ms("jwt jwks_max_staleness", raw)?;
            }
            // 🧭 Actionable migration guidance for third-party `ggicci/caddy-jwt` subdirectives.
            "from_query" | "from_cookies" => {
                return Err(AdapterError::UnsupportedFeature(
                    format!("jwt {}", sub.name),
                    "`jwt` reads request headers only (`from_header`, default `Authorization`) so bearer tokens cannot leak in query strings or bypass CSRF protections; use `forward_auth` for cookie-backed sessions".into(),
                ));
            }
            "sign_key" => {
                return Err(AdapterError::UnsupportedFeature(
                    "jwt sign_key".into(),
                    "use `secret <HS256|HS384|HS512> <base64>` for symmetric HMAC keys or `public_key` / `public_key_file` / `jwks_url` for asymmetric verification".into(),
                ));
            }
            "sign_alg" => {
                return Err(AdapterError::UnsupportedFeature(
                    "jwt sign_alg".into(),
                    "use `algorithms <alg...>` to pin allowed JWS verification algorithms".into(),
                ));
            }
            "jwk_url" => {
                return Err(AdapterError::UnsupportedFeature(
                    "jwt jwk_url".into(),
                    "use `jwks_url <url>` to poll a remote JWKS endpoint".into(),
                ));
            }
            "allow_any_issuer" => {
                if !sub.args.is_empty() {
                    return Err(AdapterError::InvalidArgument(
                        "jwt allow_any_issuer".into(),
                        "takes no arguments".into(),
                    ));
                }
                config.allow_any_issuer = true;
            }
            "allow_any_audience" => {
                if !sub.args.is_empty() {
                    return Err(AdapterError::InvalidArgument(
                        "jwt allow_any_audience".into(),
                        "takes no arguments".into(),
                    ));
                }
                config.allow_any_audience = true;
            }
            "issuer_whitelist" => {
                return Err(AdapterError::UnsupportedFeature(
                    "jwt issuer_whitelist".into(),
                    "use `issuer <iss...>` inside `jwt { ... }`".into(),
                ));
            }
            "audience_whitelist" => {
                return Err(AdapterError::UnsupportedFeature(
                    "jwt audience_whitelist".into(),
                    "use `audience <aud...>` inside `jwt { ... }`".into(),
                ));
            }
            other => {
                return Err(AdapterError::UnknownDirective(format!("jwt {other}")));
            }
        }
    }

    Ok(Handler::Jwt(config))
}

fn parse_positive_duration_ms(context: &str, raw: &str) -> Result<u64, AdapterError> {
    parse_duration_ms(raw).filter(|ms| *ms > 0).ok_or_else(|| {
        AdapterError::InvalidArgument(
            context.into(),
            format!("`{raw}` must be a positive duration (for example `15m` or `5s`)"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile;
    use pingclair_core::config::HandlerConfig;

    #[test]
    fn jwt_directive_adapts_jwks_options_and_runs_after_header_before_reverse_proxy() {
        let config = compile(
            r#"
            example.com {
                reverse_proxy 127.0.0.1:9000
                jwt {
                    from_header X-Assertion
                    jwks_url https://id.example.com/.well-known/jwks.json
                    algorithms RS256 EdDSA
                    issuer https://id.example.com/
                    audience my-api internal-api
                    clock_skew 45s
                    jwks_refresh_interval 10m
                    jwks_timeout 2s
                    jwks_max_staleness 12h
                }
                header X-Tenant {http.auth.claims.tenant}
            }
            "#,
        )
        .expect("compile valid jwks config");

        let HandlerConfig::Pipeline { handlers } = &config.servers[0].routes[0].handler else {
            panic!("expected pipeline");
        };
        assert!(matches!(handlers[0].handler, HandlerConfig::Headers { .. }));
        let HandlerConfig::Jwt(jwt) = &handlers[1].handler else {
            panic!(
                "expected jwt at handler slot 1, got {:?}",
                handlers[1].handler
            );
        };
        assert!(matches!(
            handlers[2].handler,
            HandlerConfig::ReverseProxy(_)
        ));
        assert_eq!(jwt.from_header, "X-Assertion");
        assert_eq!(
            jwt.jwks_url.as_deref(),
            Some("https://id.example.com/.well-known/jwks.json")
        );
        assert_eq!(
            jwt.algorithms,
            vec![JwtAlgorithm::Rs256, JwtAlgorithm::EdDsa]
        );
        assert_eq!(jwt.issuers, vec!["https://id.example.com/"]);
        assert_eq!(jwt.audiences, vec!["my-api", "internal-api"]);
        assert_eq!(jwt.clock_skew_ms, 45_000);
        assert_eq!(jwt.jwks_refresh_interval_ms, 600_000);
        assert_eq!(jwt.jwks_timeout_ms, 2_000);
        assert_eq!(jwt.jwks_max_staleness_ms, 43_200_000);
    }

    #[test]
    fn jwt_directive_supports_order_override_and_static_hmac_secret() {
        let config = compile(
            r#"
            {
                order jwt before header
            }
            example.com {
                header X-Tenant {http.auth.claims.tenant}
                jwt {
                    secret HS256 MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY= k1
                    issuer https://id.example.com/
                    audience my-api
                }
                respond "ok"
            }
            "#,
        )
        .expect("compile ordered hmac jwt config");

        let HandlerConfig::Pipeline { handlers } = &config.servers[0].routes[0].handler else {
            panic!("expected pipeline");
        };
        assert!(matches!(handlers[0].handler, HandlerConfig::Jwt(_)));
        assert!(matches!(handlers[1].handler, HandlerConfig::Headers { .. }));
        assert!(matches!(handlers[2].handler, HandlerConfig::Respond { .. }));
    }

    #[test]
    fn jwt_directive_gives_actionable_errors_for_caddy_jwt_and_invalid_inputs() {
        for (source, expected) in [
            (
                "example.com {\n jwt {\n from_cookies sid\n }\n}",
                "from_header",
            ),
            (
                "example.com {\n jwt {\n from_query token\n }\n}",
                "forward_auth",
            ),
            (
                "example.com {\n jwt {\n sign_key abc\n }\n}",
                "secret <HS256|HS384|HS512>",
            ),
            (
                "example.com {\n jwt {\n algorithms none\n }\n}",
                "unsupported JWT algorithm `none`",
            ),
            (
                "example.com {\n jwt {\n jwks_url https://id.example.com/jwks.json\n secret HS256 MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n }\n}",
                "cannot combine `jwks_url` with static verification keys",
            ),
            (
                "example.com {\n jwt {\n issuer https://id.example.com/\n }\n}",
                "requires either `jwks_url` or static verification keys",
            ),
            (
                "example.com {\n jwt {\n jwks_url https://id.example.com/jwks.json\n algorithms HS256\n }\n}",
                "remote JWKS endpoints cannot verify symmetric",
            ),
        ] {
            let err = compile(source)
                .expect_err("must reject invalid jwt config")
                .to_string();
            assert!(
                err.contains(expected),
                "expected `{expected}` in error `{err}` for:\n{source}"
            );
        }
    }
}
