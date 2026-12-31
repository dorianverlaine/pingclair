// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

use super::AdapterError;
use super::args::{
    expect_no_arguments, expect_one_argument, parse_duration_ms, parse_positive_u64,
    parse_positive_usize, parse_required_duration,
};
use super::logs::parse_byte_size;
use super::matchers::data_args;
use super::matchers::{
    parse_matcher_definition, parse_route_matcher_and_block, resolve_matcher_token,
};
use super::order::DirectiveOrder;
use super::reverse_proxy::adapt_intercept;
use super::reverse_proxy::adapt_reverse_proxy;
use super::reverse_proxy::validate_fastcgi_split_path;
use super::reverse_proxy::{parse_http_tls_option, parse_response_matcher, validate_upstream_tls};
use crate::caddyfile::parser::ast::*;
use crate::caddyfile::parser::caddy_ast::{Block, Directive, TokenRun};
use pingclair_core::config::BasicAuthAlgorithm;
use std::collections::{BTreeMap, HashMap};

// MARK: - Handler Adaptation

/// 🔢 Reads the options in a `browse` block, which is where Caddy's
/// `file_limit` lives.
///
/// `file_limit` is the one option this server implements, and it is the reason
/// the block is parsed at all: without it the only way to bound a directory
/// listing was to write the configuration in JSON. `reveal_symlinks` and
/// `sort` change what a listing shows or how it is ordered, so both are refused
/// by name rather than dropped — a listing that silently ignores its sort order
/// looks like a bug in the server, not in the configuration.
fn apply_browse_options(
    block: &Block,
    browse_limit: &mut Option<usize>,
) -> Result<(), AdapterError> {
    for sub in &block.directives {
        match sub.name.as_str() {
            "file_limit" => {
                let raw = super::args::expect_one_argument(sub)?;
                let limit = raw.parse::<usize>().map_err(|_| {
                    AdapterError::InvalidArgument(
                        "file_server browse file_limit".into(),
                        format!("`{raw}` is not a number of entries"),
                    )
                })?;
                *browse_limit = Some(limit);
            }
            "reveal_symlinks" | "sort" => {
                return Err(AdapterError::UnsupportedFeature(
                    format!("file_server browse {}", sub.name),
                    "this directory-listing option is not implemented yet".into(),
                ));
            }
            other => {
                return Err(AdapterError::UnknownDirective(format!(
                    "file_server browse: {other}"
                )));
            }
        }
    }
    Ok(())
}

pub(super) fn adapt_handler(
    // 🧭 One arm (file_server) takes the block apart, and the difference
    // between `file_server browse { … }` and `file_server { browse { … } }`
    // cannot be read without owning it.
    mut d: Directive,
    matchers: &HashMap<String, Matcher>,
    order: &DirectiveOrder,
) -> Result<Handler, AdapterError> {
    match d.name.as_str() {
        "reverse_proxy" => adapt_reverse_proxy(d),
        "php_fastcgi" => adapt_php_fastcgi(d),
        "intercept" => adapt_intercept(d),
        "forward_auth" => adapt_forward_auth(d),
        "jwt" => super::jwt::adapt_jwt_directive(d),
        "replace" => {
            order.validate_replace_after_encode()?;
            super::replace::adapt_replace_directive(d)
        }
        "replace_status" => {
            order.validate_replace_after_encode()?;
            super::replace::adapt_replace_status_directive(d)
        }
        "trace" => super::trace::adapt_trace_directive(d),
        "respond" => adapt_respond(d),
        "metrics" => adapt_metrics_directive(&d),
        "redir" | "redirect" => adapt_redirect(d),
        "file_server" => {
            let mut root = ".".to_string();
            let mut browse = false;
            // 🚫 Upstream's `browse` takes an optional template file, and its
            // block takes `reveal_symlinks` and `sort`. None of the three is
            // implemented; each is refused by name below rather than ignored,
            // because a listing that quietly ignores its template looks like a
            // broken one.
            let mut browse_limit = None;
            // 🧭 `file_server [<matcher>] [browse] [<template_file>]`: the
            // keyword can follow a matcher, and when it carries a block that
            // block belongs to `browse` rather than to `file_server` — the
            // parser cannot tell them apart, so this is where the difference is
            // decided.
            let mut block = d.block.take();
            match d.args.iter().position(|arg| arg == "browse") {
                Some(index) => {
                    browse = true;
                    if let Some(template) = d.args.get(index + 1) {
                        return Err(AdapterError::UnsupportedFeature(
                            "file_server browse".into(),
                            format!(
                                "the directory-listing template `{template}` is not implemented; \
                                 write `browse` without it"
                            ),
                        ));
                    }
                    if let Some(browse_block) = block.take() {
                        apply_browse_options(&browse_block, &mut browse_limit)?;
                    }
                }
                None => {
                    if let Some(arg) = d.args.iter().find(|arg| !arg.starts_with('@')) {
                        root = arg.clone();
                    }
                }
            }

            let mut config = FileServerConfig {
                root,
                index: vec!["index.html".into()],
                browse,
                browse_limit,
                compress: true,
                precompressed: Vec::new(),
                hide: Vec::new(),
                status: None,
                pass_thru: false,
                // 🔁 On unless `disable_canonical_uris` says otherwise, which
                // is upstream's default and the shape relative links need.
                canonical_uris: true,
                etag_file_extensions: Vec::new(),
                negotiate: Vec::new(),
                fs: None,
            };

            // Whatever is left is `file_server`'s own block; the `browse` form
            // took it above when that is where it belonged.
            if let Some(block) = block {
                for sub in block.directives {
                    match sub.name.as_str() {
                        "root" => {
                            if let Some(arg) = sub.args.first() {
                                config.root = arg.clone();
                            }
                        }
                        "index" => config.index = sub.args.clone(),
                        // 🗜️ On-the-fly compression. The site-level decision is
                        // the `encode` directive: no `encode` means no codings,
                        // and the compiler then lowers this flag to false while
                        // building the route tree. What this subdirective adds is
                        // the other direction — a file server may opt itself out
                        // on a site that did ask for a coding, for instance to
                        // stream a large file it does not want to buffer.
                        //
                        // 📌 In Caddy there is no such subdirective at all:
                        // `encode` alone decides. It exists here because a single
                        // site can hold several file servers, and `compress off`
                        // on one of them is the only way to say "not this one".
                        "compress" => {
                            config.compress = sub
                                .args
                                .first()
                                .map(|value| !matches!(value.as_str(), "off" | "false"))
                                .unwrap_or(true);
                        }
                        "browse" => {
                            config.browse =
                                browse || sub.args.first().map(|s| s == "true").unwrap_or(true);
                            if let Some(block) = &sub.block {
                                apply_browse_options(block, &mut config.browse_limit)?;
                            }
                        }
                        // 🗜️ Written with no arguments means upstream's own
                        // default order, and writing it at all is what turns
                        // sidecar lookup on: a stale `.gz` beside a file is a
                        // wrong response, so it has to be asked for.
                        "precompressed" => {
                            config.precompressed = if sub.args.is_empty() {
                                vec!["br".into(), "zstd".into(), "gzip".into()]
                            } else {
                                for format in &sub.args {
                                    if !matches!(format.as_str(), "br" | "zstd" | "gzip") {
                                        return Err(AdapterError::InvalidArgument(
                                            "file_server precompressed".into(),
                                            format!(
                                                "`{format}` is not an encoding this server \
                                                 reads; expected br, zstd or gzip"
                                            ),
                                        ));
                                    }
                                }
                                sub.args.clone()
                            };
                        }
                        // 🙈 Accumulates rather than replaces, so an imported
                        // snippet's hides compose with a site's own.
                        "hide" => {
                            if sub.args.is_empty() {
                                return Err(AdapterError::ArgumentCount(
                                    "file_server hide".into(),
                                    1,
                                    0,
                                ));
                            }
                            config.hide.extend(sub.args.iter().cloned());
                        }
                        "status" => {
                            let raw = super::args::expect_one_argument(&sub)?;
                            // 🔢 Upstream also accepts a `{placeholder}` here.
                            // Refused rather than half-read: a status resolved
                            // per request is a different feature, and silently
                            // treating the text as a number would answer with
                            // whatever `parse` happened to make of it.
                            let code = raw.parse::<u16>().ok().filter(|c| (100..=599).contains(c));
                            match code {
                                Some(code) => config.status = Some(code),
                                None => {
                                    return Err(AdapterError::InvalidArgument(
                                        "file_server status".into(),
                                        format!("`{raw}` is not a status code between 100 and 599"),
                                    ));
                                }
                            }
                        }
                        "pass_thru" => {
                            if !sub.args.is_empty() {
                                return Err(AdapterError::ArgumentCount(
                                    "file_server pass_thru".into(),
                                    0,
                                    sub.args.len(),
                                ));
                            }
                            config.pass_thru = true;
                        }
                        "disable_canonical_uris" => {
                            if !sub.args.is_empty() {
                                return Err(AdapterError::ArgumentCount(
                                    "file_server disable_canonical_uris".into(),
                                    0,
                                    sub.args.len(),
                                ));
                            }
                            config.canonical_uris = false;
                        }
                        "etag_file_extensions" => {
                            if sub.args.is_empty() {
                                return Err(AdapterError::ArgumentCount(
                                    "file_server etag_file_extensions".into(),
                                    1,
                                    0,
                                ));
                            }
                            config.etag_file_extensions.extend(sub.args.iter().cloned());
                        }
                        // 🧭 Serves a page's Markdown twin (`X.md`,
                        // `X/index.md`) to a client whose `Accept` prefers
                        // it. Neither reference server has this, so it sits
                        // where a file server's options already live.
                        "negotiate" => {
                            if sub.args.is_empty() {
                                return Err(AdapterError::ArgumentCount(
                                    "file_server negotiate".into(),
                                    1,
                                    0,
                                ));
                            }
                            for representation in &sub.args {
                                let negotiation = match representation.as_str() {
                                    "markdown" => pingclair_core::config::Negotiation::Markdown,
                                    other => {
                                        return Err(AdapterError::InvalidArgument(
                                            "file_server negotiate".into(),
                                            format!(
                                                "`{other}` is not a representation; expected `markdown`"
                                            ),
                                        ));
                                    }
                                };
                                if config.negotiate.contains(&negotiation) {
                                    return Err(AdapterError::InvalidArgument(
                                        "file_server negotiate".into(),
                                        format!("`{representation}` is listed twice"),
                                    ));
                                }
                                config.negotiate.push(negotiation);
                            }
                        }
                        // 🗂️ Selects a named filesystem backend declared in the
                        // global block, or `{http.vars.fs}` for per-request
                        // routing via `vars fs <name>` / `fs <name>`.
                        "fs" => {
                            if sub.block.is_some() {
                                return Err(AdapterError::InvalidArgument(
                                    "file_server fs".into(),
                                    "does not accept a block".into(),
                                ));
                            }
                            config.fs = Some(super::args::expect_one_argument(&sub)?.to_string());
                        }
                        other => {
                            return Err(AdapterError::UnknownDirective(format!(
                                "file_server: {other}"
                            )));
                        }
                    }
                }
            }
            Ok(Handler::FileServer(config))
        }
        "templates" => Ok(Handler::Templates),
        // 🏛️ Parsed here so `adapt` translates a configuration written for
        // upstream; `run.rs` refuses to start with one, because a server that
        // answers ACME requests and issues nothing is worse than one that says
        // so out loud.
        "acme_server" => Ok(Handler::AcmeServer(Box::new(
            super::tls::parse_acme_server(&d)?,
        ))),
        "header" => adapt_header_directive(&d),
        "request_header" => adapt_request_header_directive(&d),
        "request_body" => adapt_request_body_directive(&d),
        "method" => adapt_method_directive(&d),
        "abort" => adapt_abort_directive(&d),
        "log_skip" => Ok(Handler::LogSkip),
        "log_append" => adapt_log_append(&d),
        "log_name" => adapt_log_name(&d),
        "route" => adapt_subroute_block(&d, matchers, order, false),
        "handle" => adapt_subroute_block(&d, matchers, order, true),
        "handle_path" => adapt_handle_path(&d, matchers, order).map(|(_, handler)| handler),
        "basic_auth" | "basicauth" => adapt_basic_auth(d),
        "rate_limit" => adapt_rate_limit(d),
        "error" => adapt_error_directive(&d),
        "vars" => adapt_vars_directive(&d),
        "fs" => adapt_fs_directive(&d),
        "map" => adapt_map_directive(&d),
        "rewrite" => adapt_rewrite(d),
        "uri" => adapt_uri(d),
        "try_files" => adapt_try_files(d),
        "cors" => adapt_cors(d),
        "access_control" => adapt_access_control(d),
        // 🚫 Server push is a deliberate non-goal, not a missing feature:
        // major browsers removed support for it, so accepting the directive
        // would spend bandwidth on a response nobody can use.
        "push" => Err(AdapterError::UnsupportedFeature(
            "push".into(),
            "HTTP/2 server push is a non-goal because major browsers removed support for it; \
             serve the asset normally instead"
                .into(),
        )),
        // 🚫 A directive that exists in Caddy's standard set but has no
        // implementation here gets a message that says so, instead of being
        // indistinguishable from a typo.
        // 🚫 A name the registry knows gets a message saying the feature is
        // missing; anything else is a typo. One table decides, so the two can
        // never disagree about the same word.
        //
        // 🧭 The registry also separates "we do not have this" from "we have
        // this, but not here" — `root` is a site-level directive and lands in
        // this arm only when it was written inside a `route` or `handle` block.
        // Telling an operator to go implement a directive that already exists
        // would send them looking in the wrong place entirely.
        other => Err(
            if let Some(error) = super::plugin_or_misplaced_native_error(other) {
                error
            } else {
                match super::registry::directive(other) {
                    Some(spec) if spec.support == super::registry::Support::Implemented => {
                        AdapterError::UnsupportedFeature(
                            other.to_string(),
                            "this directive is not supported inside a route or handle block yet"
                                .into(),
                        )
                    }
                    Some(_) => AdapterError::UnsupportedFeature(
                        other.to_string(),
                        "this directive is not implemented yet".into(),
                    ),
                    None => AdapterError::UnknownDirective(other.to_string()),
                }
            },
        ),
    }
}

/// 🐘 Expands Caddy's `php_fastcgi` shortcut into a route pipeline.
///
/// The shortcut is exactly what upstream's parser produces: a canonical-path
/// redirect route, a try_files rewrite route, and a FastCGI reverse proxy
/// route, each guarded by its own matcher. Subdirectives the shortcut owns
/// (`split`, `env`, `index`, `try_files`, timeouts) are consumed here;
/// everything else is handed to the reverse_proxy parser so `lb_policy`,
/// `header_up`, `handle_response` and the rest keep working unchanged.
pub(super) fn adapt_php_fastcgi(d: Directive) -> Result<Handler, AdapterError> {
    let upstreams: Vec<String> = d
        .args
        .iter()
        .filter(|arg| !arg.starts_with('@') && !arg.starts_with('/'))
        .cloned()
        .collect();
    if upstreams.is_empty() {
        return Err(AdapterError::ArgumentCount(
            "php_fastcgi".into(),
            1,
            d.args.len(),
        ));
    }

    let mut fastcgi = pingclair_core::config::FastCgiTransportConfig {
        root: None,
        split_path: vec![".php".to_string()],
        env: BTreeMap::new(),
        resolve_root_symlink: false,
        dial_timeout_ms: None,
        read_timeout_ms: None,
        write_timeout_ms: None,
        capture_stderr: false,
    };
    let mut index_file = "index.php".to_string();
    let mut try_files: Option<Vec<String>> = None;
    let mut passthrough = Vec::new();
    if let Some(block) = &d.block {
        for sub in &block.directives {
            match sub.name.as_str() {
                "root" => {
                    fastcgi.root = Some(expect_one_argument(sub)?.to_string());
                }
                "split" => {
                    if sub.args.is_empty() {
                        return Err(AdapterError::ArgumentCount(
                            "php_fastcgi split".into(),
                            1,
                            0,
                        ));
                    }
                    validate_fastcgi_split_path("php_fastcgi split", &sub.args)?;
                    fastcgi.split_path = sub.args.clone();
                }
                "env" => match sub.args.as_slice() {
                    [key, value] => {
                        fastcgi.env.insert(key.clone(), value.clone());
                    }
                    _ => {
                        return Err(AdapterError::ArgumentCount(
                            "php_fastcgi env".into(),
                            2,
                            sub.args.len(),
                        ));
                    }
                },
                "index" => {
                    let [value] = sub.args.as_slice() else {
                        return Err(AdapterError::ArgumentCount(
                            "php_fastcgi index".into(),
                            1,
                            sub.args.len(),
                        ));
                    };
                    index_file = value.clone();
                }
                "try_files" => {
                    if sub.args.is_empty() {
                        return Err(AdapterError::ArgumentCount(
                            "php_fastcgi try_files".into(),
                            1,
                            0,
                        ));
                    }
                    try_files = Some(sub.args.clone());
                }
                "resolve_root_symlink" => {
                    expect_no_arguments(sub)?;
                    fastcgi.resolve_root_symlink = true;
                }
                "dial_timeout" => {
                    fastcgi.dial_timeout_ms = Some(parse_required_duration(sub)?);
                }
                "read_timeout" => {
                    fastcgi.read_timeout_ms = Some(parse_required_duration(sub)?);
                }
                "write_timeout" => {
                    fastcgi.write_timeout_ms = Some(parse_required_duration(sub)?);
                }
                "capture_stderr" => {
                    expect_no_arguments(sub)?;
                    fastcgi.capture_stderr = true;
                }
                // 🧭 Everything else belongs to the reverse_proxy syntax and
                // is passed through untouched.
                _ => passthrough.push(sub.clone()),
            }
        }
    }
    let reverse_proxy_d = Directive {
        name: "reverse_proxy".to_string(),
        args: upstreams,
        block: if passthrough.is_empty() {
            None
        } else {
            Some(Block {
                directives: passthrough,
            })
        },
        tokens: TokenRun::synthetic(),
    };
    let Handler::Proxy(mut proxy) = adapt_reverse_proxy(reverse_proxy_d)? else {
        unreachable!("the reverse_proxy adapter returns a Proxy handler")
    };
    proxy.fastcgi = Some(fastcgi.clone());

    let extensions = fastcgi.split_path.clone();
    let mut elements = Vec::new();
    if index_file != "off" {
        let dir_index = format!("{{http.request.uri.path}}/{index_file}");
        let (try_policy, dir_redir) = match &try_files {
            Some(overrides) => {
                let last_is_php = overrides.last().is_some_and(|last| last.ends_with(".php"));
                (
                    last_is_php.then_some("first_exist_fallback"),
                    overrides.contains(&dir_index),
                )
            }
            None => (Some("first_exist_fallback"), true),
        };
        let candidates = try_files.unwrap_or_else(|| {
            vec![
                "{http.request.uri.path}".to_string(),
                dir_index.clone(),
                index_file.clone(),
            ]
        });
        if dir_redir {
            elements.push(HandlerElement {
                matcher: Some(Matcher::And(
                    Box::new(Matcher::File {
                        try_files: vec![dir_index],
                        root: None,
                        try_policy: None,
                        split_path: Vec::new(),
                    }),
                    Box::new(Matcher::Not(Box::new(Matcher::Path(PathMatcher {
                        patterns: vec!["*/".to_string()],
                    })))),
                )),
                handler: Handler::Redirect(RedirectConfig {
                    to: "{http.request.orig_uri.path}/{http.request.orig_uri.prefixed_query}"
                        .to_string(),
                    code: 308,
                }),
            });
        }
        elements.push(HandlerElement {
            matcher: Some(Matcher::File {
                try_files: candidates,
                root: None,
                try_policy: try_policy.map(str::to_string),
                split_path: extensions.clone(),
            }),
            handler: Handler::Rewrite(RewriteConfig {
                replace: Some("{http.matchers.file.relative}".to_string()),
                ..Default::default()
            }),
        });
    }
    let path_patterns: Vec<String> = extensions
        .iter()
        .map(|extension| format!("*{extension}"))
        .collect();
    elements.push(HandlerElement {
        matcher: Some(Matcher::Path(PathMatcher {
            patterns: path_patterns,
        })),
        handler: Handler::Proxy(proxy),
    });
    Ok(Handler::Pipeline(elements))
}

/// 🔐 Adapts Caddy's `forward_auth` shortcut into a proxy subrequest description.
///
/// Caddy expands this into a reverse_proxy plus a `handle_response` block
/// whose 2xx branch copies response headers onto the request and then calls
/// `next`. Pingora's lifecycle cannot continue to the next handler after an
/// upstream response. The compiler normalizes this AST node into that same
/// reverse-proxy shape, and the runtime executes its bounded subrequest policy
/// for every downstream protocol. The grammar is the same as upstream's.
fn adapt_forward_auth(d: Directive) -> Result<Handler, AdapterError> {
    let upstream = d
        .args
        .first()
        .ok_or_else(|| AdapterError::ArgumentCount("forward_auth".into(), 1, 0))?;
    if d.args.len() > 1 {
        return Err(AdapterError::ArgumentCount(
            "forward_auth".into(),
            1,
            d.args.len(),
        ));
    }
    let block = d.block.as_ref().ok_or_else(|| {
        AdapterError::InvalidArgument("forward_auth".into(), "block required".into())
    })?;

    let mut uri: Option<String> = None;
    let mut copy_headers: Vec<pingclair_core::config::ForwardAuthHeaderMap> = Vec::new();
    let mut transport_tls: Option<UpstreamTlsConfig> = None;
    for sub in &block.directives {
        match sub.name.as_str() {
            "uri" => {
                if uri.is_some() {
                    return Err(AdapterError::InvalidArgument(
                        "forward_auth".into(),
                        "`uri` cannot be declared twice".into(),
                    ));
                }
                uri = Some(expect_one_argument(sub)?.to_string());
            }
            "copy_headers" => {
                let mut fields: Vec<String> = sub.args.clone();
                if let Some(header_block) = &sub.block {
                    fields.extend(
                        header_block
                            .directives
                            .iter()
                            .map(|header| header.name.clone()),
                    );
                }
                if fields.is_empty() {
                    return Err(AdapterError::ArgumentCount("copy_headers".into(), 1, 0));
                }
                for field in fields {
                    if let Some((from, to)) = field.split_once('>') {
                        copy_headers.push(pingclair_core::config::ForwardAuthHeaderMap {
                            from: from.to_string(),
                            to: Some(to.to_string()),
                        });
                    } else {
                        copy_headers.push(pingclair_core::config::ForwardAuthHeaderMap {
                            from: field,
                            to: None,
                        });
                    }
                }
            }
            "transport" => {
                if transport_tls.is_some() {
                    return Err(AdapterError::InvalidArgument(
                        "forward_auth".into(),
                        "`transport` cannot be declared twice".into(),
                    ));
                }
                if sub.args.as_slice() != ["http"] {
                    return Err(AdapterError::UnsupportedFeature(
                        "forward_auth transport".into(),
                        "only `transport http` with TLS options is supported".into(),
                    ));
                }
                let mut tls = UpstreamTlsConfig::default();
                if let Some(transport_block) = &sub.block {
                    for option in &transport_block.directives {
                        if !parse_http_tls_option(option, &mut tls)? {
                            return Err(AdapterError::UnsupportedFeature(
                                format!("forward_auth transport http {}", option.name),
                                "only TLS transport options are supported".into(),
                            ));
                        }
                    }
                }
                validate_upstream_tls(&tls)?;
                transport_tls = Some(tls);
            }
            other => {
                return Err(AdapterError::UnknownDirective(format!(
                    "forward_auth: {other}"
                )));
            }
        }
    }

    let uri = uri.ok_or_else(|| {
        AdapterError::InvalidArgument(
            "forward_auth".into(),
            "the `uri` subdirective is required".into(),
        )
    })?;
    Ok(Handler::ForwardAuth(
        pingclair_core::config::ForwardAuthConfig {
            upstream: upstream.clone(),
            uri,
            copy_headers,
            upstream_tls: transport_tls.map(|tls| {
                Box::new(pingclair_core::config::UpstreamTlsConfig {
                    enable: tls.enable,
                    server_name: tls.server_name,
                    trusted_ca_certs: tls.trusted_ca_certs,
                    client_cert: tls.client_cert,
                    client_key: tls.client_key,
                    insecure_skip_verify: tls.insecure_skip_verify,
                })
            }),
        },
    ))
}

/// 🛣️ Builds a `route` or `handle` block's elements.
///
/// `sorted` is the whole difference between the two directives: Caddy keeps
/// `route` contents in file order (`buildSubroute(..., false)`) and sorts
/// `handle` contents (`buildSubroute(..., true)`).
pub(super) fn adapt_subroute_block(
    d: &Directive,
    parent_matchers: &HashMap<String, Matcher>,
    order: &DirectiveOrder,
    sorted: bool,
) -> Result<Handler, AdapterError> {
    // 🚫 Nested blocks take their matcher elsewhere, but must refuse a token
    // that is not one just as a site-level block does, or `handle *.php`
    // inside a `route` answers everything.
    parse_route_matcher_and_block(d)?;
    let elements = match &d.block {
        Some(block) => collect_subroute_elements(block, parent_matchers, order, sorted)?,
        None => Vec::new(),
    };
    Ok(if sorted {
        Handler::Handle(elements)
    } else {
        Handler::Pipeline(elements)
    })
}

/// 🛣️ Builds a `handle_path` block, returning its matcher and handler so the
/// caller can attach the matcher to the surrounding route or element.
pub(super) fn adapt_handle_path(
    d: &Directive,
    parent_matchers: &HashMap<String, Matcher>,
    order: &DirectiveOrder,
) -> Result<(Option<Matcher>, Handler), AdapterError> {
    let (matcher, inner_block) = parse_route_matcher_and_block(d)?;
    let Some(Matcher::Path(path)) = matcher.clone() else {
        return Err(AdapterError::InvalidArgument(
            "handle_path".into(),
            "expected a path to match and strip, e.g. `handle_path /api/* { … }`".into(),
        ));
    };
    // 🧭 The prefix is the pattern without its glob: matching `/api/*`
    // strips `/api`. Stripping the `*` as well would leave a prefix nothing
    // starts with.
    let prefix = path
        .patterns
        .first()
        .map(|pattern| pattern.trim_end_matches('*').trim_end_matches('/'))
        .unwrap_or_default()
        .to_string();
    if prefix.is_empty() {
        return Err(AdapterError::InvalidArgument(
            "handle_path".into(),
            "the path to strip cannot be empty; use `handle` instead".into(),
        ));
    }
    let elements = match inner_block {
        Some(block) => collect_subroute_elements(block, parent_matchers, order, true)?,
        None => Vec::new(),
    };
    Ok((
        matcher,
        Handler::HandlePath {
            prefix,
            handlers: elements,
        },
    ))
}

/// 🧭 Turns one block's directives into matcher-guarded elements.
///
/// Caddy's three scope rules live here: named matcher definitions are copied
/// from the parent scope, additions stay local to this block, and nothing is
/// written back to the parent.
pub(super) fn collect_subroute_elements(
    block: &Block,
    parent_matchers: &HashMap<String, Matcher>,
    order: &DirectiveOrder,
    sorted: bool,
) -> Result<Vec<HandlerElement>, AdapterError> {
    let mut local = parent_matchers.clone();
    let mut elements = Vec::new();
    for inner_d in &block.directives {
        // 🏷️ A named matcher definition belongs to this block's scope.
        if inner_d.name.starts_with('@') {
            let matcher = parse_matcher_definition(inner_d)?;
            local.insert(inner_d.name.clone(), matcher);
            continue;
        }
        // 🛣️ `handle_path` owns its leading path: it is both the element's
        // matcher and the prefix to strip, so it must not go through the
        // generic matcher-token stripping.
        if inner_d.name == "handle_path" {
            let (matcher, handler) = adapt_handle_path(inner_d, &local, order)?;
            elements.push(HandlerElement { matcher, handler });
            continue;
        }
        // 🧩 Reject third-party module directives before matcher-token lookup so
        // an argument like `@policy` does not report an undefined matcher.
        if let Some(error) = super::plugin_or_misplaced_native_error(&inner_d.name) {
            return Err(error);
        }
        let matcher = resolve_matcher_token(inner_d, &local)?;
        let mut stripped = inner_d.clone();
        // 🌐 `*` is a matcher *token* that names no matcher: Caddy writes
        // `respond * "text"` to say "the next argument is my data". The
        // generic rule reads it as "no matcher", so the token itself still has
        // to be consumed here — it used to reach the handler and become the
        // body (#135).
        if matcher.is_some() || stripped.args.first().is_some_and(|arg| arg == "*") {
            stripped.drop_first_arg();
        }
        let handler = adapt_handler(stripped, &local, order)?;
        elements.push(HandlerElement { matcher, handler });
    }
    if sorted {
        sort_handle_elements(&mut elements, &local, order);
    }
    Ok(super::handle_groups::group_siblings(elements))
}

/// 🔢 Sorts `handle` elements the way the reference's `sortRoutes` does:
/// directive order first, then the path tie-break documented on
/// [`RouteOrderKey`](super::route_order::RouteOrderKey), then file order.
/// `route` never calls this.
fn sort_handle_elements(
    elements: &mut Vec<HandlerElement>,
    matchers: &HashMap<String, Matcher>,
    order: &DirectiveOrder,
) {
    let mut twins = super::route_order::Twins::default();
    let mut keyed: Vec<_> = std::mem::take(elements)
        .into_iter()
        .enumerate()
        .map(|(file_index, element)| {
            let key = super::route_order::RouteOrderKey::for_element(
                order, matchers, &mut twins, &element, file_index,
            );
            (key, element)
        })
        .collect();
    keyed.sort_by_key(|(key, _)| *key);
    elements.extend(keyed.into_iter().map(|(_, element)| element));
}

/// 🚦 Adapts an exact local rate-limit policy and rejects ambiguous options.
pub(super) fn adapt_rate_limit(directive: Directive) -> Result<Handler, AdapterError> {
    let [requests, window] = directive.args.as_slice() else {
        return Err(AdapterError::InvalidArgument(
            directive.name,
            "expected <requests> <window> followed by an optional block".into(),
        ));
    };
    let requests = requests
        .parse::<u64>()
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| AdapterError::InvalidArgument("rate_limit".into(), requests.clone()))?;
    let window_ms = parse_duration_ms(window)
        .filter(|value| *value >= 1_000 && value % 1_000 == 0)
        .ok_or_else(|| AdapterError::InvalidArgument("rate_limit".into(), window.clone()))?;
    let mut config = RateLimitConfig {
        requests,
        window_ms,
        burst: 0,
        key: RateLimitKey::Ip,
        dry_run: false,
    };

    if let Some(block) = directive.block {
        for option in block.directives {
            match option.name.as_str() {
                "burst" => {
                    let value = expect_one_argument(&option)?;
                    config.burst = value.parse::<u64>().map_err(|_| {
                        AdapterError::InvalidArgument(option.name.clone(), value.to_string())
                    })?;
                }
                "dry_run" => {
                    expect_no_arguments(&option)?;
                    config.dry_run = true;
                }
                "key" => {
                    config.key = match option.args.as_slice() {
                        [kind] if kind == "ip" => RateLimitKey::Ip,
                        [kind] if kind == "global" => RateLimitKey::Global,
                        [kind] if kind == "route" => RateLimitKey::Route,
                        [kind] if kind == "api_key" => RateLimitKey::ApiKey,
                        [kind] if kind == "tenant" => RateLimitKey::Tenant("X-Tenant-ID".into()),
                        [kind, name] if kind == "header" => RateLimitKey::Header(name.clone()),
                        [kind, name] if kind == "tenant" => RateLimitKey::Tenant(name.clone()),
                        _ => {
                            return Err(AdapterError::InvalidArgument(
                                option.name,
                                "expected ip, global, route, api_key, header <name>, or tenant [name]"
                                    .into(),
                            ));
                        }
                    };
                }
                _ => return Err(AdapterError::UnknownDirective(option.name)),
            }
        }
    }

    Ok(Handler::RateLimit(config))
}

pub(super) fn adapt_redirect(d: Directive) -> Result<Handler, AdapterError> {
    if d.block.is_some() {
        return Err(AdapterError::BlockNotAllowed(d.name));
    }

    let (to, code) = match d.args.as_slice() {
        [to] => (to.clone(), 302),
        [to, code] => {
            let code = match code.as_str() {
                "temporary" => 302,
                "permanent" => 301,
                value => value.parse::<u16>().map_err(|_| {
                    AdapterError::InvalidArgument(d.name.clone(), value.to_string())
                })?,
            };
            (to.clone(), code)
        }
        _ => {
            return Err(AdapterError::InvalidArgument(
                d.name,
                "expected <location> [3xx|temporary|permanent]".into(),
            ));
        }
    };

    if !(300..=399).contains(&code) {
        return Err(AdapterError::InvalidArgument(
            d.name,
            format!("status {code} is not a redirect code"),
        ));
    }

    Ok(Handler::Redirect(RedirectConfig { to, code }))
}

/// Adapt `rewrite <replacement>` or `rewrite <regex> <replacement>`.
///
/// The two-argument form is deliberately explicit: it keeps a plain
/// replacement from accidentally treating punctuation as a regex and maps
/// capture groups directly to Rust-regex's `$1` replacement syntax.
pub(super) fn adapt_rewrite(d: Directive) -> Result<Handler, AdapterError> {
    if d.block.is_some() {
        return Err(AdapterError::BlockNotAllowed("rewrite".into()));
    }
    // 🎯 Caddy's `*` matcher token matches every request and exists only to
    // disambiguate data from a path matcher; `rewrite * /new` means the same
    // as `rewrite /new` and must not reach the regex reader.
    let args = if d.args.first().is_some_and(|arg| arg == "*") {
        &d.args[1..]
    } else {
        &d.args[..]
    };
    match args {
        [replace] => Ok(Handler::Rewrite(RewriteConfig {
            replace: Some(replace.clone()),
            ..Default::default()
        })),
        [regex, replacement] => Ok(Handler::Rewrite(RewriteConfig {
            regex: Some(regex.clone()),
            regex_replace: Some(replacement.clone()),
            ..Default::default()
        })),
        _ => Err(AdapterError::InvalidArgument(
            "rewrite".into(),
            "expected <replacement> or <regex> <replacement>".into(),
        )),
    }
}

/// 🪚 Adapts `uri <operation> <args...>`, the path-surgery half of rewriting.
///
/// Three of the format's operations map onto the rewrite this crate already
/// performs. Two do not, and are refused by name rather than approximated:
///
/// - `replace` means *substring* replacement upstream, while this crate's
///   `replace` swaps the whole path. Accepting it would compile, run, and
///   quietly produce a different URL than the operator asked for — the one
///   outcome worse than an error, because nothing announces it.
/// - `query` edits the query string, which no handler here touches at all.
///
/// 📌 They are named in the message because an operator who wrote `uri replace`
/// spelled it correctly; sending them to hunt for a typo would be a second
/// wrong answer on top of the missing feature.
pub(super) fn adapt_uri(d: Directive) -> Result<Handler, AdapterError> {
    if d.block.is_some() {
        return Err(AdapterError::BlockNotAllowed("uri".into()));
    }
    let operation = d.args.first().map(String::as_str).ok_or_else(|| {
        AdapterError::InvalidArgument(
            "uri".into(),
            "expected strip_prefix, strip_suffix, or path_regexp".into(),
        )
    })?;
    let operands = &d.args[1..];

    match (operation, operands) {
        ("strip_prefix", [prefix]) => Ok(Handler::Rewrite(RewriteConfig {
            strip_prefix: Some(prefix.clone()),
            directive: "uri",
            ..Default::default()
        })),
        ("strip_suffix", [suffix]) => Ok(Handler::Rewrite(RewriteConfig {
            strip_suffix: Some(suffix.clone()),
            directive: "uri",
            ..Default::default()
        })),
        // 🧭 Both operands are required, matching the documented form. Making
        // the replacement optional here would accept a configuration the
        // format refuses, which is the direction of mistake that gets found
        // in production rather than at adapt time.
        ("path_regexp", [pattern, replacement]) => Ok(Handler::Rewrite(RewriteConfig {
            regex: Some(pattern.clone()),
            regex_replace: Some(replacement.clone()),
            directive: "uri",
            ..Default::default()
        })),
        ("strip_prefix" | "strip_suffix", operands) => Err(AdapterError::ArgumentCount(
            format!("uri {operation}"),
            1,
            operands.len(),
        )),
        ("path_regexp", operands) => Err(AdapterError::ArgumentCount(
            "uri path_regexp".into(),
            2,
            operands.len(),
        )),
        ("replace", _) => Err(AdapterError::UnsupportedFeature(
            "uri replace".into(),
            "`uri replace` substitutes a substring of the path, while Pingclair's rewrite \
             replaces the whole path; rather than silently produce a different URL, this is \
             refused until substring replacement exists"
                .into(),
        )),
        ("query", _) => Err(AdapterError::UnsupportedFeature(
            "uri query".into(),
            "Pingclair does not rewrite query strings yet".into(),
        )),
        (other, _) => Err(AdapterError::InvalidArgument(
            "uri".into(),
            format!(
                "unknown operation `{other}` (expected strip_prefix, strip_suffix, or path_regexp)"
            ),
        )),
    }
}

/// 🗂️ Adapts `try_files <candidate...> [{ policy … }]`.
///
/// `try_files` is not a handler of its own — it is shorthand for a `file`
/// matcher plus a rewrite to whichever candidate that matcher picked:
///
/// ```caddyfile
/// @try_files file {
///     try_files <candidate...>
///     try_policy <policy>
/// }
/// rewrite @try_files {http.matchers.file.relative}
/// ```
///
/// Expanding it that way rather than writing a second lookup is the whole
/// point. Until 2026-08-11 there *was* a second lookup, and it knew about
/// neither the five selection policies, nor `=404` candidates, nor globs, nor
/// any placeholder but `{path}` — every one of which the matcher beside it
/// already handled. One implementation cannot drift from itself.
///
/// 🧭 A candidate carrying a query string gets its own group, because the
/// rewrite target differs: `try_files {path} index.php?{query}` rewrites to
/// `index.php?<query>` when that candidate is the one that matched, and to the
/// bare path when an earlier one did. The groups are mutually exclusive so
/// only the first matching rewrite runs, which is what upstream's route
/// grouping is for (caddyserver/caddy#2891).
fn adapt_try_files(d: Directive) -> Result<Handler, AdapterError> {
    if d.args.is_empty() {
        return Err(AdapterError::InvalidArgument(
            "try_files".into(),
            "expected at least one candidate path".into(),
        ));
    }
    let mut policy: Option<String> = None;
    if let Some(block) = &d.block {
        for sub in &block.directives {
            match sub.name.as_str() {
                "policy" => {
                    if policy.is_some() {
                        return Err(AdapterError::InvalidArgument(
                            "try_files policy".into(),
                            "already configured".into(),
                        ));
                    }
                    let value = expect_one_argument(sub)?;
                    if !matches!(
                        value,
                        "first_exist"
                            | "first_exist_fallback"
                            | "largest_size"
                            | "smallest_size"
                            | "most_recently_modified"
                    ) {
                        return Err(AdapterError::InvalidArgument(
                            "try_files policy".into(),
                            value.to_string(),
                        ));
                    }
                    policy = Some(value.to_string());
                }
                other => {
                    return Err(AdapterError::UnknownDirective(format!(
                        "try_files: {other}"
                    )));
                }
            }
        }
    }

    let group = |candidates: Vec<String>, query: &str| HandlerElement {
        matcher: Some(Matcher::File {
            try_files: candidates,
            root: None,
            try_policy: policy.clone(),
            split_path: Vec::new(),
        }),
        handler: Handler::Rewrite(RewriteConfig {
            replace: Some(format!("{{http.matchers.file.relative}}{query}")),
            ..Default::default()
        }),
    };

    let mut elements = Vec::new();
    let mut plain: Vec<String> = Vec::new();
    for candidate in &d.args {
        match candidate.split_once('?') {
            Some((file, query)) => {
                if !plain.is_empty() {
                    elements.push(group(std::mem::take(&mut plain), ""));
                }
                elements.push(group(vec![file.to_string()], &format!("?{query}")));
            }
            None => plain.push(candidate.clone()),
        }
    }
    if !plain.is_empty() {
        elements.push(group(plain, ""));
    }
    Ok(Handler::TryFiles(elements))
}

/// Adapt the CORS directive. Inline arguments are allowed origins; block
/// subdirectives are `origins`, `methods`, `headers`, `expose_headers`,
/// `allow_credentials`, and `max_age`.
pub(super) fn adapt_cors(d: Directive) -> Result<Handler, AdapterError> {
    let mut config = CorsConfig {
        allowed_origins: d.args,
        ..Default::default()
    };
    if let Some(block) = d.block {
        for sub in block.directives {
            match sub.name.as_str() {
                "origins" => config.allowed_origins = sub.args,
                "methods" => config.allowed_methods = sub.args,
                "headers" => config.allowed_headers = sub.args,
                "expose_headers" => config.exposed_headers = sub.args,
                "allow_credentials" => {
                    config.allow_credentials = sub
                        .args
                        .first()
                        .map(|value| value == "true" || value == "on")
                        .unwrap_or(true);
                }
                "max_age" => {
                    let value = sub
                        .args
                        .first()
                        .ok_or_else(|| AdapterError::ArgumentCount("cors max_age".into(), 1, 0))?;
                    config.max_age = Some(value.parse().map_err(|_| {
                        AdapterError::InvalidArgument("cors max_age".into(), value.clone())
                    })?);
                }
                _ => {
                    return Err(AdapterError::UnknownDirective(format!(
                        "cors: {}",
                        sub.name
                    )));
                }
            }
        }
    }
    Ok(Handler::Cors(config))
}

/// Adapt route access control. Each subdirective accepts one or more values:
/// `allow_ip`, `deny_ip`, `allow_referer`, `deny_referer`, `allow_user_agent`,
/// and `deny_user_agent`.
pub(super) fn adapt_access_control(d: Directive) -> Result<Handler, AdapterError> {
    if !d.args.is_empty() || d.block.is_none() {
        return Err(AdapterError::InvalidArgument(
            "access_control".into(),
            "expected a block of allow_/deny_ rules".into(),
        ));
    }
    let mut config = AccessControlConfig::default();
    for sub in d.block.unwrap().directives {
        if sub.args.is_empty() {
            return Err(AdapterError::ArgumentCount(sub.name, 1, 0));
        }
        match sub.name.as_str() {
            "allow_ip" => config.allowed_ips.extend(sub.args),
            "deny_ip" => config.denied_ips.extend(sub.args),
            "allow_referer" => config.allowed_referers.extend(sub.args),
            "deny_referer" => config.denied_referers.extend(sub.args),
            "allow_user_agent" => config.allowed_user_agents.extend(sub.args),
            "deny_user_agent" => config.denied_user_agents.extend(sub.args),
            _ => {
                return Err(AdapterError::UnknownDirective(format!(
                    "access_control: {}",
                    sub.name
                )));
            }
        }
    }
    Ok(Handler::AccessControl(config))
}

// MARK: - basic_auth Directive Adapter

/// 🔐 Adapts the `basic_auth` directive.
///
/// The grammar is the format's own, read from `caddyauth/caddyfile.go` at
/// `ff6da121`:
///
/// ```text
/// basic_auth [<matcher>] [<hash_algorithm> [<realm>]] {
///     <username> <hashed_password>
///     ...
/// }
/// ```
///
/// The realm is the **second argument**, not a subdirective, and the block
/// holds nothing but accounts. With no arguments the algorithm is bcrypt.
///
/// 🤡 This crate used to read the arguments as inline `<user> <password>`
/// pairs and take `realm` as a subdirective — two spellings the format does
/// not have, both of which *collide* with the one it does. `basic_auth bcrypt
/// "Admin Area" { … }`, straight out of the documentation, was refused with
/// "cannot mix inline credentials with a block", so an authenticated site
/// failed on the first paste. The collision is why the old spellings could not
/// simply be kept alongside: under the real grammar, a block line reading
/// `realm "Admin Area"` is an *account* named `realm`.
pub(super) fn adapt_basic_auth(d: Directive) -> Result<Handler, AdapterError> {
    // 🔑 `[<hash_algorithm> [<realm>]]`, and nothing else, may precede the block.
    let (algorithm, realm) = match d.args.as_slice() {
        [] => ("bcrypt", None),
        [algorithm] => (algorithm.as_str(), None),
        [algorithm, realm] => (algorithm.as_str(), Some(realm.clone())),
        args => {
            return Err(AdapterError::InvalidArgument(
                "basic_auth".into(),
                format!(
                    "expected at most <hash_algorithm> <realm>, got {} arguments; credentials                      belong in the block, one `<username> <hashed_password>` per line",
                    args.len()
                ),
            ));
        }
    };

    // 🔑 The declared algorithm is stored, not guessed: a credential is only
    // ever verified against the algorithm this line names, so an `$argon2id$`
    // hash under `basic_auth argon2id` can never fall through to a literal
    // comparison again.
    let algorithm = match algorithm {
        "bcrypt" => BasicAuthAlgorithm::Bcrypt,
        "argon2id" => BasicAuthAlgorithm::Argon2id,
        other => {
            return Err(AdapterError::InvalidArgument(
                "basic_auth".into(),
                format!("unrecognized hash algorithm `{other}` (expected bcrypt or argon2id)"),
            ));
        }
    };

    let mut config = BasicAuthConfig {
        realm,
        algorithm,
        credentials: Vec::new(),
    };

    let Some(block) = &d.block else {
        return Err(AdapterError::InvalidArgument(
            "basic_auth".into(),
            "expected a block of `<username> <hashed_password>` lines".into(),
        ));
    };

    for account in &block.directives {
        // 🛡️ `realm` as the first word of a block line used to configure the
        // realm here and now names an account. Silently accepting it would
        // turn a line that configured nothing into a *working credential* —
        // username `realm`, password whatever the realm string was — which is
        // an account the operator never meant to create. The format would
        // allow a user genuinely called `realm`; refusing that is the price of
        // not creating one by accident, and it is the cheaper mistake.
        if account.name == "realm" {
            return Err(AdapterError::InvalidArgument(
                "basic_auth".into(),
                "`realm` is the second argument, not a block line: write                  `basic_auth bcrypt \"Your Realm\" { … }`. A block line named `realm` would                  otherwise define an account called `realm`"
                    .into(),
            ));
        }
        let [password] = account.args.as_slice() else {
            return Err(AdapterError::InvalidArgument(
                "basic_auth".into(),
                format!(
                    "account `{}` needs exactly one hashed password, got {}",
                    account.name,
                    account.args.len()
                ),
            ));
        };
        if account.name.is_empty() || password.is_empty() {
            return Err(AdapterError::InvalidArgument(
                "basic_auth".into(),
                "username and password cannot be empty".into(),
            ));
        }
        config
            .credentials
            .push((account.name.clone(), password.clone()));
    }

    if config.credentials.is_empty() {
        return Err(AdapterError::InvalidArgument(
            "basic_auth".into(),
            "at least one credential pair is required".into(),
        ));
    }

    Ok(Handler::BasicAuth(config))
}

// MARK: - respond Full Parsing

/// Adapt `respond` directive: `respond ["body"] [status_code]`
///
/// Caddy allows multiple forms:
///   respond "body" 403
///   respond 404
///   respond "body"
///
/// 💬 An omitted status stays omitted: inside `handle_errors` the response
/// then keeps the original error status, exactly as Caddy's own static
/// response defaulted it before this frontend ever existed.
pub(super) fn adapt_respond(d: Directive) -> Result<Handler, AdapterError> {
    let mut status: Option<u16> = None;
    let mut body: Option<Expr> = None;

    match d.args.len() {
        // 🚫 Nothing left to respond with. By the time this runs any matcher
        // token has been stripped, so this covers a bare `respond` and the
        // matcher-only forms `respond /health` and `respond @api` alike.
        //
        // It used to mean "200 with an empty body", which is a guess wearing a
        // default's clothes. `respond /health` has two readings — match
        // `/health` and answer empty, or answer with the text `/health` — and
        // this project has now shipped both of them. Refusing is the third
        // answer and the only honest one: an operator who wants an empty 200
        // says so with `respond 200`, and one who meant to type a body finds
        // out at load instead of in production.
        0 => {
            return Err(AdapterError::InvalidArgument(
                d.name,
                "needs a status code, a body, or both (`respond 200`, \
                 `respond \"ok\"`, `respond \"nope\" 403`)"
                    .into(),
            ));
        }
        1 => {
            let arg = &d.args[0];
            if let Ok(code) = arg.parse::<u16>() {
                status = Some(code);
            } else {
                body = Some(Expr::String(arg.clone()));
            }
        }
        2 => {
            // respond "body" 403  OR  respond 403 "body"
            if let Ok(code) = d.args[1].parse::<u16>() {
                body = Some(Expr::String(d.args[0].clone()));
                status = Some(code);
            } else if let Ok(code) = d.args[0].parse::<u16>() {
                status = Some(code);
                body = Some(Expr::String(d.args[1].clone()));
            } else {
                body = Some(Expr::String(d.args[0].clone()));
            }
        }
        _ => {
            // First arg is body, last arg might be status
            body = Some(Expr::String(d.args[0].clone()));
            if let Some(last) = d.args.last()
                && let Ok(code) = last.parse::<u16>()
            {
                status = Some(code);
            }
        }
    }

    Ok(Handler::Respond(ResponseConfig {
        status,
        body,
        headers: Default::default(),
    }))
}

// MARK: - error Directive Adapter

/// Adapt Caddy `error` directive: `error [<status> [<message>]]`.
///
/// The grammar is the one upstream parses: a lone three-digit number is the
/// status, a lone word is the message with status 500, and two arguments are
/// message then status. A block may add `message <text…>` when no positional
/// message was given.
pub(super) fn adapt_error_directive(d: &Directive) -> Result<Handler, AdapterError> {
    let mut status: u16 = 500;
    let mut message: Option<String> = None;

    match d.args.as_slice() {
        [] => {}
        [arg] => {
            if arg.len() == 3
                && let Ok(code) = arg.parse::<u16>()
                && (100..=599).contains(&code)
            {
                status = code;
            } else {
                message = Some(arg.clone());
            }
        }
        [message_arg, status_arg] => {
            let Ok(code) = status_arg.parse::<u16>() else {
                return Err(AdapterError::InvalidArgument(
                    "error".into(),
                    format!("`{status_arg}` is not a numeric status code"),
                ));
            };
            if !(100..=599).contains(&code) {
                return Err(AdapterError::InvalidArgument(
                    "error".into(),
                    format!("status code {code} is outside 100..=599"),
                ));
            }
            message = Some(message_arg.clone());
            status = code;
        }
        _ => {
            return Err(AdapterError::ArgumentCount("error".into(), 2, d.args.len()));
        }
    }

    if let Some(block) = &d.block {
        for sub in &block.directives {
            match sub.name.as_str() {
                "message" => {
                    if message.is_some() {
                        return Err(AdapterError::InvalidArgument(
                            "error".into(),
                            "message already specified".into(),
                        ));
                    }
                    if sub.args.is_empty() {
                        return Err(AdapterError::ArgumentCount("error message".into(), 1, 0));
                    }
                    message = Some(sub.args.join(" "));
                }
                other => {
                    return Err(AdapterError::UnknownDirective(format!("error: {other}")));
                }
            }
        }
    }

    Ok(Handler::Error(ErrorConfig { status, message }))
}

/// 🔇 `log_append [<]<key> <value>`.
fn adapt_log_append(d: &Directive) -> Result<Handler, AdapterError> {
    if d.block.is_some() {
        return Err(AdapterError::BlockNotAllowed("log_append".into()));
    }
    let [key, value] = d.args.as_slice() else {
        return Err(AdapterError::ArgumentCount(
            "log_append".into(),
            2,
            d.args.len(),
        ));
    };
    if key.starts_with('<') && key.len() > 1 {
        return Err(AdapterError::UnsupportedFeature(
            "log_append".into(),
            "the `<` (early) form is not implemented; the runtime evaluates every              append after the handler chain, so an early value would be recorded late"
                .into(),
        ));
    }
    let key = key.as_str();
    if key.is_empty() {
        return Err(AdapterError::InvalidArgument(
            "log_append".into(),
            "the log field name cannot be empty".into(),
        ));
    }
    Ok(Handler::LogAppend(
        pingclair_core::config::LogAppendConfig {
            key: key.to_string(),
            value: value.clone(),
            early: false,
        },
    ))
}

/// 🏷️ `log_name <names...>`.
fn adapt_log_name(d: &Directive) -> Result<Handler, AdapterError> {
    if d.block.is_some() {
        return Err(AdapterError::BlockNotAllowed("log_name".into()));
    }
    if d.args.is_empty() {
        return Err(AdapterError::ArgumentCount("log_name".into(), 1, 0));
    }
    Ok(Handler::LogName(d.args.clone()))
}

// MARK: - vars Directive Adapter

/// Adapt Caddy `vars` directive: an optional inline `<name> <value>` pair,
/// then block lines of the same shape. Names and values are templates and
/// stay literal here; they resolve per request against the request's own
/// placeholders and variables.
pub(super) fn adapt_vars_directive(d: &Directive) -> Result<Handler, AdapterError> {
    let mut values = BTreeMap::new();

    match d.args.as_slice() {
        [] => {}
        [name, value] => {
            values.insert(name.clone(), value.clone());
        }
        _ => {
            return Err(AdapterError::ArgumentCount("vars".into(), 2, d.args.len()));
        }
    }
    if let Some(block) = &d.block {
        for line in &block.directives {
            let [value] = line.args.as_slice() else {
                return Err(AdapterError::InvalidArgument(
                    "vars".into(),
                    format!(
                        "each block line needs exactly `<name> <value>`, got {} arguments \
                         for `{}`",
                        line.args.len(),
                        line.name
                    ),
                ));
            };
            values.insert(line.name.clone(), value.clone());
        }
    }
    if values.is_empty() {
        return Err(AdapterError::InvalidArgument(
            "vars".into(),
            "at least one `<name> <value>` pair is required".into(),
        ));
    }

    Ok(Handler::Vars(VarsConfig { values }))
}

/// 🗂️ `fs <name>` is the route-level shorthand for `vars fs <name>`.
fn adapt_fs_directive(d: &Directive) -> Result<Handler, AdapterError> {
    if d.block.is_some() {
        return Err(AdapterError::InvalidArgument(
            "fs".into(),
            "does not accept a block".into(),
        ));
    }
    let name = super::args::expect_one_argument(d)?;
    let mut values = BTreeMap::new();
    values.insert("fs".to_string(), name.to_string());
    Ok(Handler::Vars(VarsConfig { values }))
}

/// 🔤 `map [<matcher>] <source> <destinations...> { [~]<input> <outputs...> }`
fn adapt_map_directive(d: &Directive) -> Result<Handler, AdapterError> {
    let mut args = d.args.iter();
    let source = args
        .next()
        .cloned()
        .ok_or_else(|| AdapterError::ArgumentCount("map".into(), 2, d.args.len()))?;
    let destinations: Vec<String> = args
        .map(|destination| {
            let name = destination
                .strip_prefix('{')
                .and_then(|value| value.strip_suffix('}'))
                .filter(|name| !name.is_empty() && !name.contains(['{', '}']))
                .ok_or_else(|| {
                    AdapterError::InvalidArgument(
                        "map".into(),
                        format!(
                            "destination `{destination}` must be exactly one placeholder, as in `{{my_var}}`"
                        ),
                    )
                })?;
            Ok(name.to_string())
        })
        .collect::<Result<_, AdapterError>>()?;
    if destinations.is_empty() {
        return Err(AdapterError::ArgumentCount("map".into(), 2, d.args.len()));
    }
    let mut seen_destinations = std::collections::HashSet::new();
    for destination in &destinations {
        if !seen_destinations.insert(destination.clone()) {
            return Err(AdapterError::InvalidArgument(
                "map".into(),
                format!("destination `{{{destination}}}` is listed twice"),
            ));
        }
    }

    let mut mappings = Vec::new();
    let mut defaults = Vec::new();
    let mut seen_literals = std::collections::HashSet::new();
    let mut seen_regexes = std::collections::HashSet::new();
    if let Some(block) = &d.block {
        for line in &block.directives {
            if line.name == "default" {
                if !defaults.is_empty() {
                    return Err(AdapterError::InvalidArgument(
                        "map".into(),
                        "defaults may be declared only once".into(),
                    ));
                }
                if line.args.len() > destinations.len() {
                    return Err(AdapterError::InvalidArgument(
                        "map".into(),
                        format!(
                            "`default` has {} outputs but only {} destinations",
                            line.args.len(),
                            destinations.len()
                        ),
                    ));
                }
                defaults = line.args.clone();
                defaults.resize(destinations.len(), String::new());
                continue;
            }
            let (input, input_regex) = if let Some(regex) = line.name.strip_prefix('~') {
                if regex.is_empty() {
                    return Err(AdapterError::InvalidArgument(
                        "map".into(),
                        "a `~` mapping needs a regular expression".into(),
                    ));
                }
                if !seen_regexes.insert(regex.to_string()) {
                    return Err(AdapterError::InvalidArgument(
                        "map".into(),
                        format!("duplicate regular expression mapping `~{regex}`"),
                    ));
                }
                (None, Some(regex.to_string()))
            } else {
                if !seen_literals.insert(line.name.clone()) {
                    return Err(AdapterError::InvalidArgument(
                        "map".into(),
                        format!("duplicate input mapping `{}`", line.name),
                    ));
                }
                (Some(line.name.clone()), None)
            };
            if line.args.len() > destinations.len() {
                return Err(AdapterError::InvalidArgument(
                    "map".into(),
                    format!(
                        "mapping `{}` has {} outputs but only {} destinations",
                        line.name,
                        line.args.len(),
                        destinations.len()
                    ),
                ));
            }
            let mut outputs: Vec<Option<String>> = line
                .args
                .iter()
                .map(|output| (output != "-").then(|| output.clone()))
                .collect();
            outputs.resize(destinations.len(), None);
            mappings.push(pingclair_core::config::MapMapping {
                input,
                input_regex,
                outputs,
            });
        }
    }
    if mappings.is_empty() {
        return Err(AdapterError::InvalidArgument(
            "map".into(),
            "at least one mapping row is required".into(),
        ));
    }

    Ok(Handler::Map(pingclair_core::config::MapConfig {
        source,
        destinations,
        mappings,
        defaults,
    }))
}

// MARK: - header Directive Adapter

/// Adapt Caddy `header` directive which can be:
/// - `header @matcher Key "Value"` (set a header conditionally)
/// - `header { -Server; Key "Value" }` (block form with set/remove)
/// - `header -Server` (inline remove, prefix `-`)
pub(super) fn adapt_header_directive(d: &Directive) -> Result<Handler, AdapterError> {
    let mut config = HeadersConfig::default();
    let args = data_args(d);

    // 🚫 Upstream refuses a directive that writes headers both ways at once,
    // "because it would be weird" — and because the two would have no defined
    // order. Refusing is also what stops a block from being silently ignored.
    if !args.is_empty() && d.block.is_some() {
        return Err(AdapterError::InvalidArgument(
            "header".into(),
            "headers cannot be given both as arguments and in a block; pick one".into(),
        ));
    }

    if let Some(block) = &d.block {
        for sub in &block.directives {
            // ⏭️ `defer` means "apply this once the response is finished",
            // which is when every response header here is applied anyway, so it
            // changes nothing and is accepted rather than refused: a
            // configuration carried over from upstream must keep loading, and
            // it does here mean what it says.
            //
            // 🤡 It used to accept only the *bare* form inside a block, so
            // `header { defer X-Foo bar }` — the spelling Caddy's own `header`
            // documentation uses — was refused as `Directive 'header defer'
            // expects 0 arguments, got 2`, which sends the reader to count
            // arguments. The top-level `header defer X-Foo bar` worked on both
            // servers, so the mistake was the block, and that is the one thing
            // the message did not say.
            let deferred = sub.name == "defer";
            let sub = if deferred && !sub.args.is_empty() {
                // 🧭 The rest is an ordinary header operation, read from the
                // same place the block reads it: the field, then the value.
                &Directive {
                    name: sub.args[0].clone(),
                    args: sub.args[1..].to_vec(),
                    block: None,
                    tokens: TokenRun::synthetic(),
                }
            } else {
                sub
            };
            match sub.name.as_str() {
                "defer" => continue,
                // 🧭 A response matcher gating the whole block — every
                // operation written above it as well as below, because that is
                // what it does upstream: the matcher and the operations are two
                // fields of one handler, not one handler per group.
                "match" => {
                    // 🚫 Upstream refuses a second `match` in the same block
                    // ("matcher is defined more than once"), because the field
                    // holds one gate and a second would silently replace the
                    // first. Nothing else here needs a response-side check:
                    // `request_header` refuses a block outright, so this loop
                    // only ever sees response headers.
                    if config.require.is_some() {
                        return Err(AdapterError::InvalidArgument(
                            "header match".into(),
                            "the block already has a `match`; one block has one gate, so the \
                             second would quietly replace the first"
                                .into(),
                        ));
                    }
                    config.require = Some(parse_response_matcher(sub)?);
                    continue;
                }
                _ => {}
            }
            if sub.args.len() > 2 {
                return Err(AdapterError::ArgumentCount(
                    "header".into(),
                    2,
                    sub.args.len(),
                ));
            }
            apply_header_op(
                "header",
                &mut config,
                &sub.name,
                sub.args.first().cloned().unwrap_or_default(),
                sub.args.get(1),
                true,
            )?;
        }
        return Ok(Handler::Headers(config));
    }

    let Some(field) = args.first() else {
        return Err(AdapterError::ArgumentCount("header".into(), 1, 0));
    };
    if args.len() > 3 {
        return Err(AdapterError::ArgumentCount("header".into(), 3, args.len()));
    }
    // 🚩 `header X-Only` with no value stays refused on the response side, and
    // this is a deliberate divergence from upstream, which would set an empty
    // value. A response header whose value is empty is almost always a typo
    // for a removal, and the two are one keystroke apart. The request side
    // does accept it, because there the empty value is what the format's own
    // corpus relies on.
    if args.len() == 1 && !field.starts_with(['-', '+', '?', '>']) {
        return Err(AdapterError::ArgumentCount("header".into(), 2, 1));
    }
    apply_header_op(
        "header",
        &mut config,
        field,
        args.get(1).cloned().unwrap_or_default(),
        args.get(2),
        true,
    )?;
    Ok(Handler::Headers(config))
}

/// 🔤 Adapts `method <verb>`, which replaces the request's method.
///
/// It compiles to a rewrite rather than a handler of its own because that is
/// what it is: a setter for one field of the request every later handler
/// reads. The value stays a template — `method {http.request.header.X-Verb}`
/// is legal — and is upper-cased at request time, after resolution.
pub(super) fn adapt_method_directive(d: &Directive) -> Result<Handler, AdapterError> {
    if d.block.is_some() {
        return Err(AdapterError::BlockNotAllowed("method".into()));
    }
    let args = data_args(d);
    let [verb] = args else {
        return Err(AdapterError::ArgumentCount("method".into(), 1, args.len()));
    };
    Ok(Handler::Rewrite(RewriteConfig {
        method: Some(verb.clone()),
        // 🏷️ `method`, `rewrite` and `uri` all compile to a rewrite and rank
        // one apart in the shared directive order, so the handler alone cannot
        // say which position this one belongs at.
        directive: "method",
        ..Default::default()
    }))
}

/// 🏷️ Applies one header instruction — the shape both `header` and
/// `request_header` are written in — to an accumulating set of operations.
///
/// One function because the format has one grammar here: `header` and
/// `request_header` differ in *which message* they edit, never in how a line
/// is read. Two parsers would be two chances to disagree, and they already had
/// — the response side silently dropped a third argument, so
/// `header X-Foo old new` set `X-Foo: old` where the format means a regex
/// search-and-replace.
///
/// 🧭 The arm order is the semantics, not a style choice. Upstream tests the
/// `+`/`-`/`?` prefixes **before** it tests for a third argument, so a prefix
/// always wins and a replacement argument beside one is discarded:
/// `+Foo bar baz` appends `bar` and never reads `baz`
/// (`modules/caddyhttp/headers/caddyfile.go`, `applyHeaderOp`).
pub(super) fn apply_header_op(
    directive: &str,
    config: &mut HeadersConfig,
    field: &str,
    value: String,
    replacement: Option<&String>,
    response_side: bool,
) -> Result<(), AdapterError> {
    // 🖋️ A trailing colon is a habit carried over from writing curl commands,
    // and the format forgives it rather than producing a header whose name
    // ends in `:` — which no client would ever match.
    let field = field.strip_suffix(':').unwrap_or(field);

    match field.chars().next() {
        Some('+') => {
            // 📋 Appended, so two `+Set-Cookie` lines stay two cookies
            // (RFC 6265 §3 forbids folding them into one field line, #276).
            config
                .add
                .entry(field[1..].to_string())
                .or_default()
                .push(value);
        }
        Some('-') => {
            // 📌 A value beside a removal is ignored rather than refused, and
            // a configuration that loads upstream has to load here.
            config.remove.push(field[1..].to_string());
        }
        // ❓ "Set this only if it is not already there", which needs a message
        // to inspect — so it is a response operation, and upstream refuses it
        // on requests for the same reason.
        Some('?') => {
            if !response_side {
                return Err(AdapterError::InvalidArgument(
                    directive.into(),
                    "the `?` default modifier works on response headers only; use a \
                     matcher to set a request header conditionally"
                        .into(),
                ));
            }
            config.default_set.insert(field[1..].to_string(), value);
        }
        // ⏭️ `>` asks for the operation to be applied after the handler chain
        // rather than during it. This server has no other moment to apply
        // response headers in: the policy is collected while handlers run and
        // executed once, against the finished response, which is what deferral
        // asks for. So the prefix is honoured by being what already happens,
        // and is stripped rather than becoming part of the header's name.
        Some('>') => match replacement {
            Some(replacement) => {
                config
                    .replace
                    .push(pingclair_core::config::HeaderReplacement {
                        field: field[1..].to_string(),
                        search_regexp: value,
                        replace: replacement.clone(),
                    });
            }
            None => {
                config.set.insert(field[1..].to_string(), value);
            }
        },
        _ => match replacement {
            Some(replacement) => {
                config
                    .replace
                    .push(pingclair_core::config::HeaderReplacement {
                        field: field.to_string(),
                        search_regexp: value,
                        replace: replacement.clone(),
                    });
            }
            None => {
                config.set.insert(field.to_string(), value);
            }
        },
    }
    Ok(())
}

/// 🏷️ Adapts `request_header [<matcher>] [+|-]<field> [<value>]`.
///
/// The response-side sibling is `header`. They are different directives
/// because they act at different moments: a request header changes what the
/// rest of the pipeline sees and what the upstream is asked, while a response
/// header only changes what the client is told afterwards.
pub(super) fn adapt_request_header_directive(d: &Directive) -> Result<Handler, AdapterError> {
    // 🚫 Upstream registers this as a plain directive with no block form: one
    // field per line, and a block is a misunderstanding worth naming.
    if d.block.is_some() {
        return Err(AdapterError::BlockNotAllowed("request_header".into()));
    }
    let args = data_args(d);
    let Some(field) = args.first() else {
        return Err(AdapterError::ArgumentCount("request_header".into(), 1, 0));
    };
    if args.len() > 3 {
        return Err(AdapterError::ArgumentCount(
            "request_header".into(),
            3,
            args.len(),
        ));
    }
    let mut config = HeadersConfig::default();
    apply_header_op(
        "request_header",
        &mut config,
        field,
        // 📌 A missing value is an empty value, not an error. That is the
        // format's own reading, and a configuration written for it has to keep
        // meaning the same thing here.
        args.get(1).cloned().unwrap_or_default(),
        args.get(2),
        false,
    )?;
    Ok(Handler::RequestHeaders(config))
}

/// 📥 Adapts `request_body { max_size <size> }`.
///
/// This is the per-route exception to the site's `client_max_body_size`: the
/// site sets the floor once, and the one route that accepts uploads raises it
/// for itself. A matcher can narrow it further, which is the thing a per-site
/// number cannot express.
pub(super) fn adapt_request_body_directive(d: &Directive) -> Result<Handler, AdapterError> {
    if !data_args(d).is_empty() {
        return Err(AdapterError::ArgumentCount(
            "request_body".into(),
            0,
            data_args(d).len(),
        ));
    }
    let mut config = RequestBodyConfig::default();
    let Some(block) = &d.block else {
        return Err(AdapterError::InvalidArgument(
            "request_body".into(),
            "a block is required; `request_body { max_size <size> }`".into(),
        ));
    };
    for sub in &block.directives {
        match sub.name.as_str() {
            "max_size" => config.max_size = Some(parse_byte_size(sub)?),
            "read_timeout" => config.read_timeout_ms = Some(parse_required_duration(sub)?),
            "write_timeout" => config.write_timeout_ms = Some(parse_required_duration(sub)?),
            "set" => config.set = parse_body_replacement(sub)?,
            other => {
                return Err(AdapterError::UnknownDirective(format!(
                    "request_body: {other}"
                )));
            }
        }
    }
    // 📌 An empty block is accepted, and so is `set ""`. Both adapt to a
    // `request_body` handler that does nothing, which is what Caddy does with
    // them (`caddy adapt` returns the bare handler for `request_body { }`), and
    // a handler that does nothing is not a mistake worth failing a load over.
    // The refusal that used to be here said "the block sets nothing; `max_size`
    // is the only option this build implements" — true only while the other
    // three were refused, and the reason it named has since gone away.
    Ok(Handler::RequestBody(config))
}

/// 🧾 Reads `set <body>` inside a `request_body` block.
///
/// Caddy takes exactly one argument here, and its replacement branch is gated on
/// the string being non-empty (`Set != ""`), so `set ""` is a configuration that
/// parses and then replaces nothing. That is accepted rather than refused — it
/// is the same server behaviour as leaving `set` out, and refusing a
/// configuration Caddy loads is the gap this directive was meant to close — but
/// it is normalised to "no replacement" here so nothing downstream has to know
/// that an empty template means what an absent one means.
fn parse_body_replacement(sub: &Directive) -> Result<Option<String>, AdapterError> {
    if sub.args.len() != 1 {
        return Err(AdapterError::ArgumentCount(
            "request_body set".into(),
            1,
            sub.args.len(),
        ));
    }
    let body = sub.args[0].clone();
    Ok(if body.is_empty() { None } else { Some(body) })
}

/// 🔪 Adapts `abort`, which closes the connection without writing anything.
pub(super) fn adapt_abort_directive(d: &Directive) -> Result<Handler, AdapterError> {
    if d.block.is_some() {
        return Err(AdapterError::BlockNotAllowed("abort".into()));
    }
    let args = data_args(d);
    if !args.is_empty() {
        return Err(AdapterError::ArgumentCount("abort".into(), 0, args.len()));
    }
    Ok(Handler::Abort)
}

/// 📊 Adapts `metrics [<matcher>] { disable_openmetrics }`.
///
/// The path in `metrics /metrics` is an ordinary inline matcher, handled by
/// [`data_args`] before this runs — upstream's handler parser likewise rejects
/// every positional argument and lets the registration helper take the matcher
/// token first. So anything still here is a genuine surplus argument.
///
/// 📌 `disable_openmetrics` is accepted and truthful: this build writes
/// Prometheus text exposition (`text/plain; version=0.0.4; charset=utf-8`)
/// whatever the client asks for, so the option describes what already happens.
/// It is not a switch that turns anything off, and it must not become one
/// without an OpenMetrics encoder behind it (#45).
pub(super) fn adapt_metrics_directive(d: &Directive) -> Result<Handler, AdapterError> {
    let args = data_args(d);
    if !args.is_empty() {
        return Err(AdapterError::ArgumentCount("metrics".into(), 0, args.len()));
    }

    let mut disable_openmetrics = false;
    if let Some(block) = &d.block {
        for sub in &block.directives {
            match sub.name.as_str() {
                "disable_openmetrics" => {
                    if !sub.args.is_empty() {
                        return Err(AdapterError::ArgumentCount(
                            "metrics disable_openmetrics".into(),
                            0,
                            sub.args.len(),
                        ));
                    }
                    disable_openmetrics = true;
                }
                other => {
                    return Err(AdapterError::InvalidArgument(
                        "metrics".into(),
                        format!(
                            "`{other}` is not a metrics subdirective; expected \
                             `disable_openmetrics`"
                        ),
                    ));
                }
            }
        }
    }

    Ok(Handler::Metrics {
        disable_openmetrics,
    })
}

/// 🧱 Adapts one fail-closed downstream resource-limit block.
pub(super) fn adapt_resource_limits(
    directive: &Directive,
) -> Result<ResourceLimitsConfig, AdapterError> {
    if !directive.args.is_empty() {
        return Err(AdapterError::ArgumentCount(
            "limits".into(),
            0,
            directive.args.len(),
        ));
    }
    let block = directive
        .block
        .as_ref()
        .ok_or_else(|| AdapterError::InvalidArgument("limits".into(), "block required".into()))?;
    let mut limits = ResourceLimitsConfig::default();
    for sub in &block.directives {
        match sub.name.as_str() {
            "header_timeout" => {
                limits.header_timeout_ms = Some(parse_required_duration(sub)?);
            }
            "body_timeout" => {
                limits.body_timeout_ms = Some(parse_required_duration(sub)?);
            }
            "idle_timeout" => {
                limits.idle_timeout_ms = Some(parse_required_duration(sub)?);
            }
            "request_timeout" => {
                limits.request_timeout_ms = Some(parse_required_duration(sub)?);
            }
            "max_headers" => {
                limits.max_header_count = Some(parse_positive_usize(sub)?);
            }
            "max_header_bytes" => {
                limits.max_header_bytes = Some(parse_positive_usize(sub)?);
            }
            "max_connections" => {
                limits.max_connections = Some(parse_positive_usize(sub)?);
            }
            // 📮 nginx's name and reading: the longest pause between two
            // successive writes to the client, not a ceiling on the whole
            // response, so a slow download of a large file keeps going while
            // it makes progress. `0` turns the bound off.
            "send_timeout" => {
                let [value] = sub.args.as_slice() else {
                    return Err(AdapterError::ArgumentCount(
                        sub.name.clone(),
                        1,
                        sub.args.len(),
                    ));
                };
                // 📌 `0` is spelled bare, as nginx and Go durations both
                // accept it; the duration parser refuses anything under a
                // millisecond.
                let millis = (value == "0")
                    .then_some(0)
                    .or_else(|| parse_duration_ms(value))
                    .filter(|millis| *millis <= 31_536_000_000)
                    .ok_or_else(|| {
                        AdapterError::InvalidArgument(sub.name.clone(), value.clone())
                    })?;
                limits.send_timeout_ms = Some(millis);
            }
            // 🔁 nginx's name: how many requests one keepalive connection
            // serves before it is closed.
            "keepalive_requests" => {
                let requests = parse_positive_u64(sub)?;
                limits.keepalive_requests = Some(u32::try_from(requests).map_err(|_| {
                    AdapterError::InvalidArgument(sub.name.clone(), requests.to_string())
                })?);
            }
            "upload_bytes_per_sec" => {
                limits.upload_bytes_per_sec = Some(parse_positive_u64(sub)?);
            }
            "download_bytes_per_sec" => {
                limits.download_bytes_per_sec = Some(parse_positive_u64(sub)?);
            }
            "long_connections" => {
                limits.long_connections = adapt_long_connection_limits(sub)?;
            }
            _ => {
                return Err(AdapterError::UnknownDirective(format!(
                    "limits: {}",
                    sub.name
                )));
            }
        }
    }
    Ok(limits)
}

/// 🌊 Adapts long-connection overrides, where `off` deliberately removes a deadline.
pub(super) fn adapt_long_connection_limits(
    directive: &Directive,
) -> Result<LongConnectionLimits, AdapterError> {
    if !directive.args.is_empty() {
        return Err(AdapterError::ArgumentCount(
            "long_connections".into(),
            0,
            directive.args.len(),
        ));
    }
    let block = directive.block.as_ref().ok_or_else(|| {
        AdapterError::InvalidArgument("long_connections".into(), "block required".into())
    })?;
    let mut limits = LongConnectionLimits::default();
    for sub in &block.directives {
        let value = sub
            .args
            .first()
            .ok_or_else(|| AdapterError::ArgumentCount(sub.name.clone(), 1, sub.args.len()))?;
        if sub.args.len() != 1 {
            return Err(AdapterError::ArgumentCount(
                sub.name.clone(),
                1,
                sub.args.len(),
            ));
        }
        let millis = if matches!(value.as_str(), "off" | "none") {
            0
        } else {
            parse_duration_ms(value)
                .filter(|millis| *millis > 0 && *millis <= 31_536_000_000)
                .ok_or_else(|| AdapterError::InvalidArgument(sub.name.clone(), value.clone()))?
        };
        match sub.name.as_str() {
            "idle_timeout" => limits.idle_timeout_ms = Some(millis),
            "request_timeout" => limits.request_timeout_ms = Some(millis),
            _ => {
                return Err(AdapterError::UnknownDirective(format!(
                    "long_connections: {}",
                    sub.name
                )));
            }
        }
    }
    Ok(limits)
}
