// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌊 Adapts the Pingclairfile `replace` and `replace_status` response-body directives (#360).

use pingclair_core::config::{
    CompressedResponsePolicy, DEFAULT_REPLACE_STATUS_MAX_SIZE, MAX_LITERAL_SEARCH_BYTES,
    MAX_REPLACE_STATUS_BUFFER_BYTES, ReplaceRuleConfig, ResponseMatcher, ResponseReplaceConfig,
    ResponseStatusReplaceConfig,
};

use super::AdapterError;
use super::logs::parse_byte_size;
use super::reverse_proxy::parse_response_matcher;
use crate::caddyfile::parser::ast::Handler;
use crate::caddyfile::parser::caddy_ast::Directive;

/// 🌊 Parses `replace [<matcher>] [stream] [re] <search> <replacement> [{ ... }]`
/// and `replace [<matcher>] [stream] { ... }`.
pub(super) fn adapt_replace_directive(mut d: Directive) -> Result<Handler, AdapterError> {
    let mut args = d.args.as_slice();
    if args.first().map(String::as_str) == Some("stream") {
        // 🌊 Pingclair streams every replacement within a bounded carry window;
        // Caddy's `stream` flag is accepted as a compatible no-op.
        args = &args[1..];
    }

    let mut config = ResponseReplaceConfig::default();

    match args {
        [] => {
            if d.block.is_none() {
                return Err(AdapterError::ArgumentCount("replace".into(), 2, 0));
            }
        }
        [search, replace] => {
            push_rule(&mut config, search, replace, false)?;
        }
        [flag, search, replace] if flag == "re" => {
            push_rule(&mut config, search, replace, true)?;
        }
        _ => {
            return Err(AdapterError::InvalidArgument(
                "replace".into(),
                format!(
                    "expected `replace [stream] [re] <search> <replacement>` or `replace [stream] {{ ... }}`, got {} argument(s)",
                    args.len()
                ),
            ));
        }
    }

    if let Some(block) = d.block.take() {
        let mut seen_max_size = false;
        let mut seen_compressed = false;
        let mut seen_match = false;

        for sub in block.directives {
            match sub.name.as_str() {
                "stream" => {
                    if !sub.args.is_empty() || sub.block.is_some() {
                        return Err(AdapterError::InvalidArgument(
                            "replace stream".into(),
                            "`stream` takes no arguments or block".into(),
                        ));
                    }
                }
                "max_size" => {
                    if seen_max_size {
                        return Err(AdapterError::InvalidArgument(
                            "replace max_size".into(),
                            "duplicate `max_size` inside `replace`".into(),
                        ));
                    }
                    seen_max_size = true;
                    if sub.block.is_some() || sub.args.len() != 1 {
                        return Err(AdapterError::ArgumentCount(
                            "replace max_size".into(),
                            1,
                            sub.args.len(),
                        ));
                    }
                    let size = parse_byte_size(&sub)?;
                    if size == 0 {
                        return Err(AdapterError::InvalidArgument(
                            "replace max_size".into(),
                            "`max_size` must be greater than zero".into(),
                        ));
                    }
                    config.max_size = Some(size);
                }
                "compressed" => {
                    if seen_compressed {
                        return Err(AdapterError::InvalidArgument(
                            "replace compressed".into(),
                            "duplicate `compressed` inside `replace`".into(),
                        ));
                    }
                    seen_compressed = true;
                    config.on_compressed = parse_compressed_policy(&sub, "replace compressed")?;
                }
                "match" => {
                    if seen_match {
                        return Err(AdapterError::InvalidArgument(
                            "replace match".into(),
                            "duplicate `match` block inside `replace`".into(),
                        ));
                    }
                    seen_match = true;
                    config.matcher = Some(parse_inline_response_matcher(&sub, "replace match")?);
                }
                "re" => {
                    if sub.block.is_some() || sub.args.len() != 2 {
                        return Err(AdapterError::ArgumentCount(
                            "replace re".into(),
                            2,
                            sub.args.len(),
                        ));
                    }
                    push_rule(&mut config, &sub.args[0], &sub.args[1], true)?;
                }
                "literal" => {
                    if sub.block.is_some() || sub.args.len() != 2 {
                        return Err(AdapterError::ArgumentCount(
                            "replace literal".into(),
                            2,
                            sub.args.len(),
                        ));
                    }
                    push_rule(&mut config, &sub.args[0], &sub.args[1], false)?;
                }
                other => {
                    if sub.block.is_some() || sub.args.len() != 1 {
                        return Err(AdapterError::InvalidArgument(
                            "replace".into(),
                            format!(
                                "invalid rule or unknown option `{other}` inside `replace` (expected `<search> <replacement>`, `re <search> <replacement>`, `literal <search> <replacement>`, `stream`, `max_size`, `compressed`, or `match`)"
                            ),
                        ));
                    }
                    push_rule(&mut config, other, &sub.args[0], false)?;
                }
            }
        }
    }

    if config.replacements.is_empty() {
        return Err(AdapterError::InvalidArgument(
            "replace".into(),
            "at least one replacement rule is required".into(),
        ));
    }

    Ok(Handler::ResponseReplace(config))
}

/// 🔢 Parses `replace_status [<matcher>] [re] <search> <code> [{ ... }]`.
pub(super) fn adapt_replace_status_directive(mut d: Directive) -> Result<Handler, AdapterError> {
    let (search, replacement_code, is_regex) = match d.args.as_slice() {
        [search, code] => (search.as_str(), code.as_str(), false),
        [flag, search, code] if flag == "re" => (search.as_str(), code.as_str(), true),
        _ => {
            return Err(AdapterError::InvalidArgument(
                "replace_status".into(),
                format!(
                    "expected `replace_status [re] <search> <status>`, got {} argument(s)",
                    d.args.len()
                ),
            ));
        }
    };

    validate_search_pattern("replace_status", search, is_regex)?;

    let status_code: u16 = replacement_code.parse().map_err(|_| {
        AdapterError::InvalidArgument(
            "replace_status".into(),
            format!("`{replacement_code}` is not a valid HTTP status code"),
        )
    })?;
    if !(200..=599).contains(&status_code) {
        return Err(AdapterError::InvalidArgument(
            "replace_status".into(),
            format!("status code {status_code} must be between 200 and 599"),
        ));
    }

    let mut config = ResponseStatusReplaceConfig {
        search: search.to_string(),
        regex: is_regex,
        status_code,
        matcher: None,
        max_size: DEFAULT_REPLACE_STATUS_MAX_SIZE,
        on_compressed: CompressedResponsePolicy::BeforeEncode,
    };

    if let Some(block) = d.block.take() {
        let mut seen_max_size = false;
        let mut seen_compressed = false;
        let mut seen_match = false;

        for sub in block.directives {
            match sub.name.as_str() {
                "max_size" => {
                    if seen_max_size {
                        return Err(AdapterError::InvalidArgument(
                            "replace_status max_size".into(),
                            "duplicate `max_size` inside `replace_status`".into(),
                        ));
                    }
                    seen_max_size = true;
                    if sub.block.is_some() || sub.args.len() != 1 {
                        return Err(AdapterError::ArgumentCount(
                            "replace_status max_size".into(),
                            1,
                            sub.args.len(),
                        ));
                    }
                    let size = parse_byte_size(&sub)?;
                    if size == 0 || size > MAX_REPLACE_STATUS_BUFFER_BYTES {
                        return Err(AdapterError::InvalidArgument(
                            "replace_status max_size".into(),
                            format!(
                                "`max_size` {size} bytes must be between 1 and {MAX_REPLACE_STATUS_BUFFER_BYTES} bytes (8 MiB)"
                            ),
                        ));
                    }
                    config.max_size = size;
                }
                "compressed" => {
                    if seen_compressed {
                        return Err(AdapterError::InvalidArgument(
                            "replace_status compressed".into(),
                            "duplicate `compressed` inside `replace_status`".into(),
                        ));
                    }
                    seen_compressed = true;
                    config.on_compressed =
                        parse_compressed_policy(&sub, "replace_status compressed")?;
                }
                "match" => {
                    if seen_match {
                        return Err(AdapterError::InvalidArgument(
                            "replace_status match".into(),
                            "duplicate `match` block inside `replace_status`".into(),
                        ));
                    }
                    seen_match = true;
                    config.matcher =
                        Some(parse_inline_response_matcher(&sub, "replace_status match")?);
                }
                other => {
                    return Err(AdapterError::UnknownDirective(format!(
                        "replace_status: {other}"
                    )));
                }
            }
        }
    }

    Ok(Handler::ResponseStatusReplace(config))
}

fn push_rule(
    config: &mut ResponseReplaceConfig,
    search: &str,
    replace: &str,
    regex: bool,
) -> Result<(), AdapterError> {
    validate_search_pattern("replace", search, regex)?;
    config.replacements.push(ReplaceRuleConfig {
        search: search.to_string(),
        replace: replace.to_string(),
        regex,
    });
    Ok(())
}

fn validate_search_pattern(
    directive: &'static str,
    search: &str,
    regex: bool,
) -> Result<(), AdapterError> {
    if search.is_empty() {
        return Err(AdapterError::InvalidArgument(
            directive.into(),
            "search pattern must not be empty".into(),
        ));
    }
    if !regex && search.len() > MAX_LITERAL_SEARCH_BYTES {
        return Err(AdapterError::InvalidArgument(
            directive.into(),
            format!(
                "literal search pattern of {} bytes exceeds safety ceiling of {} bytes",
                search.len(),
                MAX_LITERAL_SEARCH_BYTES
            ),
        ));
    }
    Ok(())
}

fn parse_compressed_policy(
    sub: &Directive,
    directive: &'static str,
) -> Result<CompressedResponsePolicy, AdapterError> {
    if sub.block.is_some() || sub.args.len() != 1 {
        return Err(AdapterError::ArgumentCount(
            directive.into(),
            1,
            sub.args.len(),
        ));
    }
    match sub.args[0].as_str() {
        "before_encode" | "skip" => Ok(CompressedResponsePolicy::BeforeEncode),
        "refuse" => Ok(CompressedResponsePolicy::Refuse),
        other => Err(AdapterError::InvalidArgument(
            directive.into(),
            format!(
                "unknown compressed response mode `{other}`; expected `before_encode`, `skip`, or `refuse`"
            ),
        )),
    }
}

fn parse_inline_response_matcher(
    sub: &Directive,
    directive: &'static str,
) -> Result<ResponseMatcher, AdapterError> {
    if !sub.args.is_empty() {
        return Err(AdapterError::ArgumentCount(
            directive.into(),
            0,
            sub.args.len(),
        ));
    }
    if sub.block.is_none() {
        return Err(AdapterError::InvalidArgument(
            directive.into(),
            "response `match` requires a `{ ... }` block".into(),
        ));
    }
    parse_response_matcher(sub)
}

#[cfg(test)]
mod tests {
    use pingclair_core::config::{CompressedResponsePolicy, HandlerConfig};

    #[test]
    fn replace_parses_inline_block_regex_leading_slash_and_options() {
        let compiled = crate::compile(
            r#"
example.com {
    replace "/v1" "/v2"
    replace /api/* stream {
        max_size 256kb
        compressed refuse
        match {
            status 200
            header Content-Type text/html* application/json*
        }
        "http://internal" "https://public"
        re "foo([0-9]+)" "bar-$1"
        literal "max_size" "min_size"
    }
    respond "ok"
}
"#,
        )
        .expect("replace directives compile");

        let routes = &compiled.servers[0].routes;
        assert_eq!(routes.len(), 2);

        let HandlerConfig::Pipeline { handlers } = &routes[0].handler else {
            panic!("expected pipeline on /api/* route");
        };
        let Some(replace_block) = handlers.iter().find_map(|el| match &el.handler {
            HandlerConfig::ResponseReplace(cfg) => Some(cfg),
            _ => None,
        }) else {
            panic!("expected ResponseReplace in /api/* pipeline");
        };
        assert_eq!(replace_block.max_size, Some(256_000));
        assert_eq!(
            replace_block.on_compressed,
            CompressedResponsePolicy::Refuse
        );
        assert_eq!(replace_block.replacements.len(), 3);
        assert!(!replace_block.replacements[0].regex);
        assert!(replace_block.replacements[1].regex);
        assert_eq!(replace_block.replacements[2].search, "max_size");
        let matcher = replace_block.matcher.as_ref().expect("matcher");
        assert_eq!(matcher.status_codes, vec![200]);

        let HandlerConfig::Pipeline { handlers: fallback } = &routes[1].handler else {
            panic!("expected fallback pipeline");
        };
        let Some(leading_slash) = fallback.iter().find_map(|el| match &el.handler {
            HandlerConfig::ResponseReplace(cfg) => Some(cfg),
            _ => None,
        }) else {
            panic!("expected ResponseReplace for `/v1` literal");
        };
        assert_eq!(leading_slash.replacements[0].search, "/v1");
        assert_eq!(leading_slash.replacements[0].replace, "/v2");
    }

    #[test]
    fn replace_status_parses_top_level_and_preserves_handle_response_shorthand() {
        let compiled = crate::compile(
            r#"
example.com {
    replace_status "/err" 503 {
        max_size 32kb
        compressed refuse
    }
    reverse_proxy 127.0.0.1:9000 {
        @denied status 403
        replace_status @denied 401
    }
}
"#,
        )
        .expect("both top-level and reverse_proxy replace_status compile");

        let HandlerConfig::Pipeline { handlers } = &compiled.servers[0].routes[0].handler else {
            panic!("expected pipeline");
        };
        let status_cfg = handlers
            .iter()
            .find_map(|el| match &el.handler {
                HandlerConfig::ResponseStatusReplace(cfg) => Some(cfg),
                _ => None,
            })
            .expect("ResponseStatusReplace");
        assert_eq!(status_cfg.search, "/err");
        assert_eq!(status_cfg.status_code, 503);
        assert_eq!(status_cfg.max_size, 32_000);
        assert_eq!(status_cfg.on_compressed, CompressedResponsePolicy::Refuse);
    }

    #[test]
    fn replace_ordering_enforces_execution_after_encode() {
        crate::compile("{\n    order replace after encode\n}\nexample.com {\n    encode gzip\n    replace \"a\" \"b\"\n    respond \"a\"\n}")
            .expect("order replace after encode must succeed");

        for bad in [
            "{\n    order replace before encode\n}\nexample.com {\n    encode gzip\n    replace \"a\" \"b\"\n    respond \"a\"\n}",
            "{\n    order replace_status before encode\n}\nexample.com {\n    encode gzip\n    replace_status \"a\" 500\n    respond \"a\"\n}",
            "{\n    order encode last\n}\nexample.com {\n    encode gzip\n    replace \"a\" \"b\"\n    respond \"a\"\n}",
        ] {
            assert!(
                crate::compile(bad).is_err(),
                "must refuse order inverting replace before encode:\n{bad}"
            );
        }
    }

    #[test]
    fn replace_and_replace_status_fail_closed_in_dsl_and_json() {
        for bad_dsl in [
            "example.com {\n    replace\n    respond \"x\"\n}",
            "example.com {\n    replace \"\" \"x\"\n    respond \"x\"\n}",
            "example.com {\n    replace {\n        max_size 0\n        \"a\" \"b\"\n    }\n    respond \"x\"\n}",
            "example.com {\n    replace {\n        compressed bogus\n        \"a\" \"b\"\n    }\n    respond \"x\"\n}",
            "example.com {\n    replace re \"[unclosed\" \"x\"\n    respond \"x\"\n}",
            "example.com {\n    replace_status \"err\" 103\n    respond \"x\"\n}",
            "example.com {\n    replace_status \"err\" 500 {\n        max_size 16mb\n    }\n    respond \"x\"\n}",
        ] {
            assert!(
                crate::compile(bad_dsl).is_err(),
                "must fail closed:\n{bad_dsl}"
            );
        }

        let bad_json = serde_json::json!({
            "servers": [{
                "listen": [":8080"],
                "routes": [{
                    "path": "/*",
                    "handler": {
                        "type": "response_replace",
                        "replacements": [{
                            "search": "[unclosed",
                            "replace": "x",
                            "regex": true
                        }]
                    }
                }]
            }]
        });
        let cfg: pingclair_core::config::PingclairConfig =
            serde_json::from_value(bad_json).unwrap();
        assert!(crate::compiler::validate_config(&cfg).is_err());

        let bad_status_json = serde_json::json!({
            "servers": [{
                "listen": [":8080"],
                "routes": [{
                    "path": "/*",
                    "handler": {
                        "type": "response_status_replace",
                        "search": "err",
                        "status_code": 100
                    }
                }]
            }]
        });
        let cfg_status: pingclair_core::config::PingclairConfig =
            serde_json::from_value(bad_status_json).unwrap();
        assert!(crate::compiler::validate_config(&cfg_status).is_err());
    }
}
