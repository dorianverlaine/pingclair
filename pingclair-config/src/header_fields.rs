// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🚫 Configured header fields must be fields HTTP can carry.
//!
//! RFC 9110 §5.5 calls a field value containing CR, LF or NUL "invalid and
//! dangerous": a recipient has to reject the message or blank the bytes out.
//! `header X-Inject "legit\r\nInjected-Header: pwned"` used to validate, and
//! then each transport did something different with it — HTTP/1 and HTTP/2
//! cancelled the response, while HTTP/3 put the bytes on the wire, where a
//! strict client killed the connection and a lenient one silently dropped the
//! field. None of those is the configuration the operator meant, so the value
//! is refused here, where `pingclair validate`, the Admin API, a reload and a
//! JSON document all see it. A field *name* that is not a token is refused for
//! the same reason.
//!
//! 📌 This checks what the configuration says. A placeholder that resolves to
//! such a byte at request time is a separate question for the transports.

use crate::compiler::{CompileError, CompileResult};
use pingclair_core::config::{ConfigText, HandlerConfig, HeaderReplacement, TextSegment};
use std::collections::BTreeMap;

/// 🚫 Walks a handler tree and refuses any header field it would emit that
/// HTTP cannot carry.
pub(crate) fn validate_header_fields(handler: &HandlerConfig) -> CompileResult<()> {
    match handler {
        HandlerConfig::Headers {
            set,
            add,
            replace,
            default_set,
            ..
        } => {
            for fields in [set, default_set] {
                check_fields(fields)?;
            }
            // 📋 Every value a `+Name` line carries, not just the last: two
            // `+Set-Cookie` lines are two fields, and both have to be legal
            // (#276).
            for (name, values) in add {
                check_name(name)?;
                for value in values {
                    check_value(value)?;
                }
            }
            check_replacements(replace)
        }
        HandlerConfig::RequestHeaders {
            set, add, replace, ..
        } => {
            check_fields(set)?;
            // 📋 Every value of every `+Name` line, as on the response side.
            for (name, values) in add {
                check_name(name)?;
                for value in values {
                    check_value(value)?;
                }
            }
            check_replacements(replace)
        }
        HandlerConfig::Respond { headers, .. } => {
            for (name, value) in headers {
                check_name(name)?;
                check_static_value(value)?;
            }
            Ok(())
        }
        HandlerConfig::Redirect { to, .. } => check_value(to),
        HandlerConfig::CopyResponseHeaders { include, exclude } => include
            .iter()
            .chain(exclude)
            .try_for_each(|name| check_name(name)),
        HandlerConfig::ForwardAuth(cfg) => cfg.copy_headers.iter().try_for_each(|mapping| {
            check_name(&mapping.from)?;
            if let Some(to) = &mapping.to {
                check_name(to)?;
            }
            Ok(())
        }),
        HandlerConfig::Cors {
            allowed_origins,
            allowed_methods,
            allowed_headers,
            exposed_headers,
            ..
        } => allowed_origins
            .iter()
            .chain(allowed_methods)
            .chain(allowed_headers)
            .chain(exposed_headers)
            .try_for_each(|value| check_static_value(value)),
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => handlers
            .iter()
            .try_for_each(|element| validate_header_fields(&element.handler)),
        HandlerConfig::HandleErrors { errors } => errors
            .values()
            .flatten()
            .try_for_each(validate_header_fields),
        HandlerConfig::Intercept { handlers } => handlers
            .iter()
            .flat_map(|entry| &entry.handlers)
            .try_for_each(validate_header_fields),
        HandlerConfig::TryFiles { fallback, .. } => match fallback {
            Some(fallback) => validate_header_fields(fallback),
            None => Ok(()),
        },
        HandlerConfig::ReverseProxy(proxy) => {
            // 🧭 `header_up` and `header_down` write fields too; their names
            // carry the directive's own prefixes, so only values are checked.
            for fields in [
                &proxy.headers_up,
                &proxy.headers_down,
                &proxy.headers_down_default,
            ] {
                fields.values().try_for_each(check_value)?;
            }
            // 📋 `header_up +Name` and `header_down +Name` values are
            // multi-valued, so every one of them is checked (#276).
            proxy
                .headers_up_add
                .values()
                .flatten()
                .chain(proxy.headers_down_add.values().flatten())
                .try_for_each(check_value)?;
            for replacement in proxy
                .headers_up_replace
                .iter()
                .chain(&proxy.headers_down_replace)
            {
                check_static_value(&replacement.replace)?;
            }
            proxy
                .handle_response
                .iter()
                .flat_map(|entry| &entry.handlers)
                .try_for_each(validate_header_fields)
        }
        // Exhaustive list so new handler variants that carry headers or nested
        // handlers cannot bypass header-field validation via a wildcard arm.
        HandlerConfig::FileServer { .. }
        | HandlerConfig::AcmeServer(_)
        | HandlerConfig::Templates { .. }
        | HandlerConfig::CopyResponse { .. }
        | HandlerConfig::Jwt(_)
        | HandlerConfig::Trace(_)
        | HandlerConfig::ResponseReplace(_)
        | HandlerConfig::ResponseStatusReplace(_)
        | HandlerConfig::Rewrite { .. }
        | HandlerConfig::Abort
        | HandlerConfig::Metrics { .. }
        | HandlerConfig::RequestBody { .. }
        | HandlerConfig::Error { .. }
        | HandlerConfig::LogSkip
        | HandlerConfig::Vars { .. }
        | HandlerConfig::Map(_)
        | HandlerConfig::LogAppend(_)
        | HandlerConfig::LogName { .. }
        | HandlerConfig::BasicAuth { .. }
        | HandlerConfig::RateLimit { .. }
        | HandlerConfig::AccessControl(_) => Ok(()),
    }
}

/// 🏷️ Checks one map of field names to values.
fn check_fields(
    fields: &BTreeMap<String, pingclair_core::config::ConfigText>,
) -> CompileResult<()> {
    for (name, value) in fields {
        check_name(name)?;
        check_value(value)?;
    }
    Ok(())
}

/// 🔁 Checks the field and the replacement text of each search-and-replace.
fn check_replacements(replacements: &[HeaderReplacement]) -> CompileResult<()> {
    for replacement in replacements {
        check_name(&replacement.field)?;
        check_static_value(&replacement.replace)?;
    }
    Ok(())
}

fn check_name(name: &str) -> CompileResult<()> {
    if http::HeaderName::from_bytes(name.as_bytes()).is_err() {
        return Err(CompileError::InvalidRoute {
            message: format!("`{name}` is not a valid header field name"),
        });
    }
    Ok(())
}

fn check_value(value: &ConfigText) -> CompileResult<()> {
    match value.segments() {
        // 💬 Only the literal halves are known at load time. A source resolves
        // to request data, and a value that turns out to be unrepresentable
        // then is dropped by the transports, as the module doc says.
        Some(segments) => segments.iter().try_for_each(|segment| match segment {
            TextSegment::Literal(text) => check_static_value(text),
            TextSegment::Source(_) => Ok(()),
        }),
        None => check_static_value(value.as_static_str().unwrap_or_default()),
    }
}

fn check_static_value(value: &str) -> CompileResult<()> {
    if value.contains(['\r', '\n', '\0']) {
        return Err(CompileError::InvalidRoute {
            message: format!(
                "header value {value:?} contains CR, LF or NUL, which no HTTP field \
                 value may carry (RFC 9110 §5.5)"
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(name: &str, value: &str) -> HandlerConfig {
        HandlerConfig::Headers {
            set: BTreeMap::from([(name.to_string(), value.into())]),
            add: BTreeMap::new(),
            remove: Vec::new(),
            replace: Vec::new(),
            default_set: BTreeMap::new(),
            require: None,
        }
    }

    /// 🎯 The issue's own Pingclairfile is refused, and so are its siblings on
    /// the request side and in `header_down`. Before the fix all of them
    /// compiled; a tab and a placeholder still do.
    #[test]
    fn a_configured_field_carrying_cr_or_lf_is_refused_at_load() {
        let compiles = [
            r#"header X-Inject "legit\r\nInjected-Header: pwned""#,
            r#"header "X Bad" "value""#,
            r#"request_header X-Inject "a\nb""#,
            "reverse_proxy 127.0.0.1:9000 {\n header_down X-Inject \"a\\rb\"\n}",
            r#"header X-Ok "{http.request.host}	tabbed""#,
        ]
        .map(|directive| {
            crate::compile(&format!(
                "http://example.com {{\n    {directive}\n    respond \"ok\"\n}}"
            ))
            .is_ok()
        });
        assert_eq!(compiles, [false, false, false, false, true]);
    }

    /// 🧾 A JSON document reaches the same rule: the check runs on the
    /// compiled handler, not on the DSL text.
    #[test]
    fn field_bytes_are_judged_by_the_field_grammar() {
        let verdicts = [
            ("X-Ok", "{http.request.host}\tand text"),
            ("X-Cr", "a\rb"),
            ("X-Lf", "a\nb"),
            ("X-Nul", "a\0b"),
            ("X Bad", "value"),
        ]
        .map(|(name, value)| validate_header_fields(&headers(name, value)).is_ok());
        assert_eq!(verdicts, [true, false, false, false, false]);
    }

    /// 🚫 JSON `Respond.headers` reaches the same validator and refuses CR/LF
    /// and NUL instead of letting injected header lines past validation.
    #[test]
    fn respond_headers_carrying_crlf_or_nul_are_rejected() {
        for (name, value) in [
            ("X-Inject", "a\r\nInjected: yes"),
            ("X-Nul", "a\0b"),
            ("X Bad", "value"),
        ] {
            let handler = HandlerConfig::Respond {
                status: Some(200),
                body: Some("ok".into()),
                headers: BTreeMap::from([(name.to_string(), value.to_string())]),
            };
            assert!(
                validate_header_fields(&handler).is_err(),
                "expected ({name:?}, {value:?}) to be rejected"
            );
        }

        let valid = HandlerConfig::Respond {
            status: Some(200),
            body: Some("ok".into()),
            headers: BTreeMap::from([("X-Ok".to_string(), "value".to_string())]),
        };
        assert!(validate_header_fields(&valid).is_ok());
    }
}
