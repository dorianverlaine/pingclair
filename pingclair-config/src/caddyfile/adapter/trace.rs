// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔬 Adapts the Pingclairfile `trace` request/response inspector directive (#363).

use pingclair_core::config::{
    DEFAULT_TRACE_BODY_BYTES, MAX_TRACE_BODY_BYTES, TraceConfig, TraceLevel,
};

use super::AdapterError;
use super::args::expect_one_argument;
use super::logs::parse_byte_size;
use crate::caddyfile::parser::ast::Handler;
use crate::caddyfile::parser::caddy_ast::Directive;

/// 🔬 Parses `trace [tag=…] [level=…] [{ tag …; level …; body [size] }]`.
pub(super) fn adapt_trace_directive(d: Directive) -> Result<Handler, AdapterError> {
    let mut config = TraceConfig::default();

    for arg in &d.args {
        if let Some((key, value)) = arg.split_once('=') {
            match key {
                "tag" => {
                    if value.trim().is_empty() {
                        return Err(AdapterError::InvalidArgument(
                            "trace tag".into(),
                            "trace tag must not be empty".into(),
                        ));
                    }
                    config.tag = Some(value.to_string());
                }
                "level" => {
                    config.level = TraceLevel::parse_keyword(value)
                        .map_err(|msg| AdapterError::InvalidArgument("trace level".into(), msg))?;
                }
                "body" => {
                    config.body_bytes = parse_trace_body_arg(value)?;
                }
                other => {
                    return Err(AdapterError::InvalidArgument(
                        "trace".into(),
                        format!(
                            "unknown inline option `{other}` (expected tag=…, level=…, or body=…)"
                        ),
                    ));
                }
            }
        } else {
            return Err(AdapterError::InvalidArgument(
                "trace".into(),
                format!(
                    "unexpected positional argument `{arg}`; configure options as `tag=…` or inside `trace {{ ... }}`"
                ),
            ));
        }
    }

    if let Some(block) = d.block {
        for sub in block.directives {
            match sub.name.as_str() {
                "tag" => {
                    let value = expect_one_argument(&sub)?;
                    if value.trim().is_empty() {
                        return Err(AdapterError::InvalidArgument(
                            "trace tag".into(),
                            "trace tag must not be empty".into(),
                        ));
                    }
                    config.tag = Some(value.to_string());
                }
                "level" => {
                    let value = expect_one_argument(&sub)?;
                    config.level = TraceLevel::parse_keyword(value)
                        .map_err(|msg| AdapterError::InvalidArgument("trace level".into(), msg))?;
                }
                "body" => {
                    if sub.args.is_empty() {
                        config.body_bytes = DEFAULT_TRACE_BODY_BYTES;
                    } else if sub.args.len() == 1 {
                        let parsed = parse_byte_size(&sub)?;
                        config.body_bytes = bound_trace_body_size(parsed)?;
                    } else {
                        return Err(AdapterError::ArgumentCount(
                            "trace body".into(),
                            1,
                            sub.args.len(),
                        ));
                    }
                }
                other => {
                    return Err(AdapterError::UnknownDirective(format!("trace: {other}")));
                }
            }
        }
    }

    Ok(Handler::Trace(config))
}

fn parse_trace_body_arg(value: &str) -> Result<usize, AdapterError> {
    if matches!(value.to_ascii_lowercase().as_str(), "on" | "true") {
        return Ok(DEFAULT_TRACE_BODY_BYTES);
    }
    if matches!(value.to_ascii_lowercase().as_str(), "off" | "false" | "0") {
        return Ok(0);
    }
    let synthetic = Directive {
        name: "trace body".to_string(),
        args: vec![value.to_string()],
        block: None,
        tokens: Default::default(),
    };
    let parsed = parse_byte_size(&synthetic)?;
    bound_trace_body_size(parsed)
}

fn bound_trace_body_size(bytes: u64) -> Result<usize, AdapterError> {
    if bytes == 0 {
        return Err(AdapterError::InvalidArgument(
            "trace body".into(),
            "body prefix limit must be at least 1 byte (omit `body` to keep body capture off)"
                .into(),
        ));
    }
    if bytes > MAX_TRACE_BODY_BYTES as u64 {
        return Err(AdapterError::InvalidArgument(
            "trace body".into(),
            format!(
                "body prefix limit {bytes} bytes exceeds safety ceiling of {MAX_TRACE_BODY_BYTES} bytes (64 KiB)"
            ),
        ));
    }
    Ok(bytes as usize)
}

#[cfg(test)]
mod tests {
    #[test]
    fn trace_defaults_to_info_and_zero_body_bytes() {
        let compiled = crate::compile("example.com {\n    trace\n    respond \"ok\"\n}")
            .expect("bare trace compiles");
        let cfg = &compiled.servers[0].routes[0].handler;
        let serde_json::Value::Object(_) = serde_json::to_value(cfg).unwrap() else {
            panic!("expected handler object");
        };
        let rendered = format!("{cfg:?}");
        assert!(rendered.contains("Trace"), "{rendered}");
        assert!(rendered.contains("body_bytes: 0"), "{rendered}");
        assert!(rendered.contains("level: Info"), "{rendered}");
    }

    #[test]
    fn trace_parses_inline_and_block_options_and_enforces_body_ceiling() {
        let compiled = crate::compile(
            "example.com {\n    trace /api/* {\n        tag api-5xx\n        level debug\n        body 2kb\n    }\n    respond \"ok\"\n}",
        )
        .expect("trace block compiles");
        let rendered = format!("{:?}", compiled.servers[0].routes[0].handler);
        assert!(rendered.contains("tag: Some(\"api-5xx\")"), "{rendered}");
        assert!(rendered.contains("level: Debug"), "{rendered}");
        assert!(rendered.contains("body_bytes: 2000"), "{rendered}");

        let bare_body = crate::compile(
            "example.com {\n    trace {\n        body\n    }\n    respond \"ok\"\n}",
        )
        .expect("bare trace body uses small default");
        let bare_rendered = format!("{:?}", bare_body.servers[0].routes[0].handler);
        assert!(
            bare_rendered.contains("body_bytes: 1024"),
            "{bare_rendered}"
        );

        let err = crate::compile(
            "example.com {\n    trace {\n        body 1mb\n    }\n    respond \"ok\"\n}",
        )
        .expect_err("oversized trace body must be refused")
        .to_string();
        assert!(err.contains("65536") || err.contains("64 KiB"), "{err}");
    }
}
