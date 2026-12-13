// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

use super::AdapterError;
use super::args::expect_one_argument;
use crate::caddyfile::parser::ast::*;
use crate::caddyfile::parser::caddy_ast::{Block, Directive, TokenRun};
use crate::caddyfile::parser::lexer::Token;

// MARK: - Matchers

pub(super) fn parse_matcher_and_block(
    d: &Directive,
) -> Result<(Option<Matcher>, Option<&Block>), AdapterError> {
    Ok((matcher_token(d), d.block.as_ref()))
}

/// 🎯 Reads the optional matcher token in a directive's first argument.
///
/// There is one rule, and it applies to every directive:
///
/// | first argument | meaning |
/// | --- | --- |
/// | `*` | every request, which is the same as no matcher |
/// | starts with `/` | a path matcher |
/// | starts with `@` | a matcher defined elsewhere by that name |
/// | anything else | not a matcher; it is this directive's own data |
///
/// **No wildcard is required and no argument count is involved.** Both of those
/// were invented here, and both were wrong: until 2026-08-05 a leading slash
/// only counted as a matcher when it also carried a `*`, and only for the four
/// directives someone had remembered to list. The other four measured that day
/// each failed differently — `respond /first "x"` answered every request with
/// the text `/first`, `header /exact X-Test y` compiled a header named `/exact`,
/// and `encode` and `basic_auth` refused to load. One rule, so a directive
/// nobody thought about behaves like the rest.
///
/// 🧭 The single exception is named in [`takes_path_as_data`], with its reason.
pub(super) fn matcher_token(d: &Directive) -> Option<Matcher> {
    let arg = d.args.first()?;
    if first_argument_is_data(d) {
        return None;
    }
    match arg.chars().next()? {
        // 🌐 `*` exists only to say "this argument is not a matcher" for
        // directives whose data could otherwise be mistaken for one.
        '*' if arg.len() == 1 => None,
        '@' => Some(Matcher::Named(arg.clone())),
        '/' => Some(Matcher::Path(PathMatcher {
            patterns: vec![arg.clone()],
        })),
        _ => None,
    }
}

/// 🧭 A directive's own arguments, with a leading matcher token removed.
///
/// [`matcher_token`] answers *what* the matcher is; this answers *what is
/// left*. Directives that accept both a matcher and positional data need both
/// halves, and doing it by filtering out anything starting with `@` — which
/// some of the older adapters do — quietly removes a legitimate argument that
/// happens to begin with that character, anywhere in the list.
pub(super) fn data_args(d: &Directive) -> &[String] {
    // 🌐 A bare `*` is not a matcher and not data either: it exists purely to
    // say "the next argument is data", so it is consumed the same way.
    let leading_token = matcher_token(d).is_some()
        || (d.args.first().is_some_and(|arg| arg == "*") && !first_argument_is_data(d));
    if leading_token { &d.args[1..] } else { &d.args }
}

/// 🧭 Whether a directive's first argument is its own data despite looking like
/// a matcher.
///
/// A handful of directives take a path as their first *argument*, so for those
/// the argument count decides — which is how the format itself disambiguates,
/// inside each directive rather than in one global table.
///
/// 📌 What this is **not**: the old allowlist inverted for convenience. That one
/// had to name every directive wanting *normal* behaviour, so forgetting one
/// produced a silent misparse — `respond /first "x"` answering every request
/// with the text `/first`. This names the few that want *abnormal* behaviour, so
/// forgetting an entry produces ordinary matcher behaviour: the safe direction.
pub(super) fn first_argument_is_data(d: &Directive) -> bool {
    let Some(first) = d.args.first() else {
        return false;
    };
    match d.name.as_str() {
        // 🎯 `redir <target>` and `redir <target> <status>` put the target
        // first; `redir <matcher> <target>` puts a matcher there. The second
        // argument tells them apart: a redirect target is a path or carries a
        // scheme, and is never a status code.
        "redir" | "redirect" => {
            let target_follows = d.args.get(1).is_some_and(|next| {
                (next.starts_with('/') || next.contains("://")) && next.parse::<u16>().is_err()
            });
            !target_follows
        }
        // 📂 `root <path>` with one argument is the document root. The optional
        // `*` form (`root * /srv`) is how an operator says so explicitly.
        "root" => d.args.len() == 1,
        // 🪚 `rewrite <to>` with one argument is the destination; `rewrite
        // <matcher> <to>` puts a matcher first. The count is what tells them
        // apart, and upstream implements it the same way — `parseCaddyfileRewrite`
        // branches on `CountRemainingArgs() == 1` before extracting a matcher
        // (`modules/caddyhttp/rewrite/caddyfile.go` at `ff6da121`).
        //
        // 🤡 Without this the leading `/` of `rewrite /index.html` was read as a
        // path matcher, the directive was left with nothing, and the whole
        // configuration was refused with an error naming two shapes that the
        // operator had written one of. It is also the spelling Caddy's own
        // `handle_errors` example uses, so the form a reader copies from the
        // documentation was the one that would not load.
        "rewrite" => d.args.len() == 1,
        // 🚧 A conflict rather than a rule. `file_server /var/www` setting the
        // document root is an extension of ours, while the format it extends
        // reads that argument as a path matcher. Both cannot be true.
        //
        // Narrowed to the non-glob, non-named form, because `file_server
        // /downloads/*` has always been a matcher here and still is — so only
        // the shape that is genuinely ambiguous stays on the extension's side.
        // Until the conflict is decided, this is the place that records it.
        //
        // 📌 `@name` is excluded from the ambiguity rather than included in it:
        // a `@`-prefixed token cannot be a filesystem path, so nothing is lost
        // by reading it as a matcher, and the definition check then runs. The
        // alternative is what this used to do — drop the token, compile a
        // matcher-less file server, and serve every path in the site with
        // nothing in the log to say a typo had widened the scope.
        "file_server" => !first.contains('*') && !first.starts_with('@'),
        // 🗂️ `try_files` accepts no matcher token at all — upstream registers
        // it as a plain directive rather than a handler directive, so *every*
        // argument is a candidate ("notice no matcher tokens accepted",
        // `fileserver/caddyfile.go` at `ff6da121`).
        //
        // 🤡 Without this, `try_files /a.html /b.html` — the most ordinary
        // spelling there is — became a route matched on the path `/a.html`
        // that tried only `/b.html`, and dragged the rest of the site's
        // handlers under that matcher with it. It compiled, and it did
        // something the operator never wrote. `try_files /index.html` alone
        // failed closed with "expected at least one candidate path", which is
        // how this surfaced on 2026-08-11.
        // 🌊 `replace <search> <replacement>` and `replace_status <search> <code>`
        // accept leading-slash search literals such as `replace "/v1" "/v2"`.
        // Treat the first argument as data when there are two positional data
        // tokens, unless followed by a `stream { <rules...> }` block.
        "replace" => {
            let block_is_matcher_stream_form = d.args.get(1).map(String::as_str) == Some("stream")
                && d.block.as_ref().is_some_and(|block| {
                    block.directives.iter().any(|sub| {
                        !matches!(
                            sub.name.as_str(),
                            "max_size" | "compressed" | "match" | "stream"
                        )
                    })
                });
            d.args.len() == 2 && !block_is_matcher_stream_form
        }
        "replace_status" => d.args.len() == 2,
        "try_files" => true,
        _ => false,
    }
}

/// Parse the matcher for a `route`/`handle` directive.
///
/// Unlike the generic [`parse_matcher_and_block`], the first argument of a
/// `route`/`handle` block is *positionally* a matcher and accepts both
/// spellings Caddy allows:
///   - `@name`      → a named matcher defined elsewhere in the block
///   - `/some/path` → an inline path matcher (`handle /api/*`)
///
/// Historically only `@name` was recognised here, so `handle /api/*` (and
/// the equivalent `route "/api/*"`) silently dropped its path and collapsed
/// into the server's catch-all handler — every request matched it
/// regardless of URL. This dedicated helper keeps that leading-`/`
/// detection out of the generic branch, where a leading `/` is a real
/// argument (e.g. `file_server /var/www/html`), not a matcher.
pub(super) fn parse_route_matcher_and_block(
    d: &Directive,
) -> Result<(Option<Matcher>, Option<&Block>), AdapterError> {
    let block = d.block.as_ref();
    let matcher = match d.args.as_slice() {
        [] => None,
        [arg] if arg == "*" => None,
        [arg] if arg.starts_with('@') => Some(Matcher::Named(arg.clone())),
        [arg] if arg.starts_with('/') => Some(Matcher::Path(PathMatcher {
            patterns: vec![arg.clone()],
        })),
        // 🚫 Anything else used to be dropped, so `handle *.php { … }`
        // compiled into a block with no matcher that answered every request
        // on the site. A matcher token is `*`, a path starting with `/`, or a
        // `@name`, and a block directive takes at most one; the reference
        // refuses the rest the same way.
        _ => {
            return Err(AdapterError::InvalidArgument(
                d.name.clone(),
                format!(
                    "expected at most one matcher (`*`, a path starting with `/`, or \
                     `@name`) before the block, got `{}`",
                    d.args.join(" ")
                ),
            ));
        }
    };
    Ok((matcher, block))
}

/// 🎯 Reads a directive's matcher token and resolves a named reference
/// against the scope the surrounding `route`/`handle` block can see.
pub(super) fn resolve_matcher_token(
    d: &Directive,
    matchers: &std::collections::HashMap<String, Matcher>,
) -> Result<Option<Matcher>, AdapterError> {
    let Some(matcher) = matcher_token(d) else {
        return Ok(None);
    };
    Ok(Some(match matcher {
        Matcher::Named(name) => matchers.get(&name).cloned().ok_or_else(|| {
            AdapterError::InvalidArgument(
                d.name.clone(),
                format!(
                    "matcher `{}` is not defined in this scope; define it in the site \
                     block or in this route/handle block",
                    name.strip_prefix('@').unwrap_or(&name)
                ),
            )
        })?,
        other => other,
    }))
}

pub(super) fn parse_matcher_definition(d: &Directive) -> Result<Matcher, AdapterError> {
    if let Some(block) = &d.block {
        let mut matchers = Vec::new();
        for sub in &block.directives {
            matchers.push(parse_single_matcher(sub)?);
        }

        if matchers.is_empty() {
            return Err(AdapterError::InvalidArgument(
                d.name.clone(),
                "Empty matcher block".into(),
            ));
        }

        refuse_duplicate_regexp_matchers(&d.name, &matchers)?;
        Ok(merge_matcher_set(matchers))
    } else {
        // Inline matcher: @api path /v1/*
        if d.args.is_empty() {
            return Err(AdapterError::ArgumentCount(d.name.clone(), 1, 0));
        }
        // 🧭 The backtick spelling of the expression matcher, recognised here
        // because this is where the first argument is read as the matcher's
        // *name* — and the token it came from is still in view.
        //
        // 🤡 `@e `{method} == "GET"`` lexes the expression as a quoted string;
        // reading it as a name left `d.name` set to the expression text, which
        // no name table can contain, so the refusal fell through to
        // `Unknown directive 'matcher: {method} == "GET"'`. That sentence names
        // a *directive* that exists in neither server, sending the reader to
        // look for a spelling in the wrong half of the language. The keyword
        // spelling of the same matcher, refused by the very same code, already
        // says "the expression matcher is not implemented yet".
        //
        // 📌 The lexical form is the signal rather than the text: no matcher is
        // *named* with a quoted string, so the quoted arguments of `path`, `file`
        // and the rest cannot reach this branch.
        if matches!(
            // 🔢 The directive's own name is the first token, so the first
            // argument is the second.
            d.tokens.tokens().get(1).map(|token| &token.value),
            Some(Token::QuotedString(_))
        ) {
            return Err(AdapterError::UnsupportedFeature(
                "expression matcher".into(),
                "Pingclair does not implement this matcher yet".into(),
            ));
        }
        let sub_directive = Directive {
            name: d.args[0].clone(),
            args: d.args[1..].to_vec(),
            block: None,
            // 🧪 Re-dispatching one matcher's arguments as another directive.
            // There is no such directive in the file, so there are no tokens.
            tokens: TokenRun::synthetic(),
        };
        parse_single_matcher(&sub_directive)
    }
}

/// 🧩 Merges a named matcher set the way Caddy does: matchers of the same
/// kind are OR'ed (path values, method verbs, host names, header fields of
/// the same name, query keys of the same name, remote-IP ranges) while
/// different kinds are AND'ed. The old code AND'ed everything, which made
/// `@foo { header Foo bar; header Foo baz }` impossible to satisfy.
///
/// ⚠️ The regexp matchers are the exception, and they are refused rather than
/// merged — see [`refuse_duplicate_regexp_matchers`].
pub(super) fn merge_matcher_set(matchers: Vec<Matcher>) -> Matcher {
    use std::collections::HashMap;

    let mut header_groups: HashMap<String, Vec<HeaderMatcher>> = HashMap::new();
    let mut query_groups: HashMap<String, Vec<QueryMatcher>> = HashMap::new();
    let mut paths: Vec<String> = Vec::new();
    let mut methods: Vec<HttpMethod> = Vec::new();
    let mut hosts: Vec<String> = Vec::new();
    let mut remote_ips: Vec<String> = Vec::new();
    let mut client_ips: Vec<String> = Vec::new();
    let mut others: Vec<Matcher> = Vec::new();

    for matcher in matchers {
        match matcher {
            Matcher::Header(header) => {
                header_groups
                    .entry(header.name.clone())
                    .or_default()
                    .push(header);
            }
            Matcher::Query(query) => {
                query_groups
                    .entry(query.name.clone())
                    .or_default()
                    .push(query);
            }
            Matcher::Path(path) => paths.extend(path.patterns),
            Matcher::Method(m) => methods.extend(m),
            Matcher::Host(h) => hosts.extend(h),
            Matcher::RemoteIp(ips) => remote_ips.extend(ips),
            Matcher::ClientIp(ips) => client_ips.extend(ips),
            other => others.push(other),
        }
    }

    let mut parts: Vec<Matcher> = Vec::new();
    for headers in header_groups.into_values() {
        let group = headers
            .into_iter()
            .map(Matcher::Header)
            .reduce(|left, right| Matcher::Or(Box::new(left), Box::new(right)))
            .expect("a header group is never empty");
        parts.push(group);
    }
    for queries in query_groups.into_values() {
        let group = queries
            .into_iter()
            .map(Matcher::Query)
            .reduce(|left, right| Matcher::Or(Box::new(left), Box::new(right)))
            .expect("a query group is never empty");
        parts.push(group);
    }
    if !paths.is_empty() {
        parts.push(Matcher::Path(PathMatcher { patterns: paths }));
    }
    if !methods.is_empty() {
        parts.push(Matcher::Method(methods));
    }
    if !hosts.is_empty() {
        parts.push(Matcher::Host(hosts));
    }
    if !remote_ips.is_empty() {
        parts.push(Matcher::RemoteIp(remote_ips));
    }
    if !client_ips.is_empty() {
        parts.push(Matcher::ClientIp(client_ips));
    }
    parts.extend(others);

    let mut combined = parts.remove(0);
    for part in parts {
        combined = Matcher::And(Box::new(combined), Box::new(part));
    }
    combined
}

/// 🚫 Refuses a second `path_regexp`, or a second `header_regexp` for one
/// field, inside a single matcher block.
///
/// Caddy's JSON matcher holds one pattern per target, so a repeated directive
/// silently keeps the last one; this proxy used to AND them, which made a
/// block that reads as "either path" match nothing at all. Neither reading is
/// what the block says, and upstream asked for a loud answer
/// (caddyserver/caddy#5028), so the block is refused with the alternative the
/// operator can write instead: one pattern with `|` between the choices.
fn refuse_duplicate_regexp_matchers(block: &str, matchers: &[Matcher]) -> Result<(), AdapterError> {
    let mut path_regexps = 0usize;
    let mut header_fields: Vec<&str> = Vec::new();
    for matcher in matchers {
        match matcher {
            Matcher::PathRegexp { .. } => {
                path_regexps += 1;
                if path_regexps > 1 {
                    return Err(AdapterError::InvalidArgument(
                        "path_regexp".into(),
                        format!(
                            "`{block}` holds more than one path_regexp; Caddy keeps only the \
                             last one and this proxy will not guess between them — combine \
                             the alternatives into one pattern, for example `^/a|b$`"
                        ),
                    ));
                }
            }
            Matcher::HeaderRegexp { field, .. } => {
                if header_fields.contains(&field.as_str()) {
                    return Err(AdapterError::InvalidArgument(
                        "header_regexp".into(),
                        format!(
                            "`{block}` holds more than one header_regexp for field `{field}`; \
                             combine the alternatives into one pattern"
                        ),
                    ));
                }
                header_fields.push(field);
            }
            _ => {}
        }
    }
    Ok(())
}

/// 🕳️ Maximum matcher nesting accepted from a Pingclairfile.
///
/// Blocks are capped at 100 in the parser; matchers are a separate recursion
/// and were never capped, so `not not not …` deep enough exhausted the stack
/// and aborted the process. Nothing legitimate nests more than a few deep.
const MAX_MATCHER_NESTING: usize = 32;

fn parse_geo_rule_list<T>(
    subdirective: &str,
    args: &[String],
    out: &mut Vec<T>,
    parse: impl Fn(&str) -> Result<T, String>,
) -> Result<(), AdapterError> {
    if args.is_empty() {
        return Err(AdapterError::ArgumentCount(subdirective.to_string(), 1, 0));
    }
    for arg in args {
        let parsed = parse(arg)
            .map_err(|msg| AdapterError::InvalidArgument(subdirective.to_string(), msg))?;
        out.push(parsed);
    }
    Ok(())
}

fn parse_geoip_matcher(d: &Directive) -> Result<Matcher, AdapterError> {
    if !d.args.is_empty() {
        return Err(AdapterError::ArgumentCount(
            "maxmind_geolocation".into(),
            0,
            d.args.len(),
        ));
    }
    let Some(block) = &d.block else {
        return Err(AdapterError::InvalidArgument(
            "maxmind_geolocation".into(),
            "expected a block with `db_path` and at least one allow_* or deny_* rule".into(),
        ));
    };

    let mut db_path: Option<String> = None;
    let mut allow_countries = Vec::new();
    let mut deny_countries = Vec::new();
    let mut allow_asn = Vec::new();
    let mut deny_asn = Vec::new();

    for sub in &block.directives {
        if sub.block.is_some() {
            return Err(AdapterError::BlockNotAllowed(format!(
                "maxmind_geolocation {}",
                sub.name
            )));
        }
        match sub.name.as_str() {
            "db_path" => {
                if db_path.is_some() {
                    return Err(AdapterError::InvalidArgument(
                        "maxmind_geolocation db_path".into(),
                        "duplicate `db_path` subdirective".into(),
                    ));
                }
                let path = expect_one_argument(sub)?;
                if path.trim().is_empty() {
                    return Err(AdapterError::InvalidArgument(
                        "maxmind_geolocation db_path".into(),
                        "`db_path` must not be empty".into(),
                    ));
                }
                db_path = Some(path.to_string());
            }
            "allow_countries" => parse_geo_rule_list(
                "maxmind_geolocation allow_countries",
                &sub.args,
                &mut allow_countries,
                pingclair_core::geoip::validate_country_code,
            )?,
            "deny_countries" => parse_geo_rule_list(
                "maxmind_geolocation deny_countries",
                &sub.args,
                &mut deny_countries,
                pingclair_core::geoip::validate_country_code,
            )?,
            "allow_asn" => parse_geo_rule_list(
                "maxmind_geolocation allow_asn",
                &sub.args,
                &mut allow_asn,
                pingclair_core::geoip::parse_asn_token,
            )?,
            "deny_asn" => parse_geo_rule_list(
                "maxmind_geolocation deny_asn",
                &sub.args,
                &mut deny_asn,
                pingclair_core::geoip::parse_asn_token,
            )?,
            "allow_subdivisions" | "deny_subdivisions" | "allow_metro_codes"
            | "deny_metro_codes" | "allow_cities" | "deny_cities" => {
                return Err(AdapterError::UnsupportedFeature(
                    format!("maxmind_geolocation {}", sub.name),
                    "only country (`allow_countries`, `deny_countries`) and numeric ASN (`allow_asn`, `deny_asn`) rules are supported".into(),
                ));
            }
            other => {
                return Err(AdapterError::UnknownDirective(format!(
                    "maxmind_geolocation: {other}"
                )));
            }
        }
    }

    let Some(db_path) = db_path else {
        return Err(AdapterError::InvalidArgument(
            "maxmind_geolocation".into(),
            "`db_path` is required".into(),
        ));
    };
    if allow_countries.is_empty()
        && deny_countries.is_empty()
        && allow_asn.is_empty()
        && deny_asn.is_empty()
    {
        return Err(AdapterError::InvalidArgument(
            "maxmind_geolocation".into(),
            "at least one allow_* or deny_* rule is required".into(),
        ));
    }

    Ok(Matcher::MaxmindGeolocation(
        pingclair_core::config::MaxmindGeolocationMatcher {
            db_path,
            allow_countries,
            deny_countries,
            allow_asn,
            deny_asn,
        },
    ))
}

pub(super) fn parse_single_matcher(d: &Directive) -> Result<Matcher, AdapterError> {
    parse_single_matcher_at(d, 0)
}

pub(super) fn parse_single_matcher_at(
    d: &Directive,
    depth: usize,
) -> Result<Matcher, AdapterError> {
    if depth > MAX_MATCHER_NESTING {
        return Err(AdapterError::InvalidArgument(
            d.name.clone(),
            format!("matcher nesting exceeds the maximum depth of {MAX_MATCHER_NESTING}"),
        ));
    }
    match d.name.as_str() {
        "path" => Ok(Matcher::Path(PathMatcher {
            patterns: d.args.clone(),
        })),
        // 📂 `file <files…>` or `file { try_files …; split_path … }` matches
        // requests whose candidate exists on disk, publishing
        // `{http.matchers.file.*}` placeholders on a match.
        "file" => {
            let mut try_files = d.args.clone();
            let mut root = None;
            let mut try_policy = None;
            let mut split_path = Vec::new();
            if let Some(block) = &d.block {
                for sub in &block.directives {
                    match sub.name.as_str() {
                        "root" => {
                            root = Some(expect_one_argument(sub)?.to_string());
                        }
                        "try_files" => {
                            if sub.args.is_empty() {
                                return Err(AdapterError::ArgumentCount(
                                    "file try_files".into(),
                                    1,
                                    0,
                                ));
                            }
                            try_files.extend(sub.args.iter().cloned());
                        }
                        "try_policy" => {
                            let policy = expect_one_argument(sub)?;
                            if !matches!(
                                policy,
                                "first_exist"
                                    | "first_exist_fallback"
                                    | "largest_size"
                                    | "smallest_size"
                                    | "most_recently_modified"
                            ) {
                                return Err(AdapterError::InvalidArgument(
                                    "file try_policy".into(),
                                    policy.to_string(),
                                ));
                            }
                            try_policy = Some(policy.to_string());
                        }
                        "split_path" => {
                            if sub.args.is_empty() {
                                return Err(AdapterError::ArgumentCount(
                                    "file split_path".into(),
                                    1,
                                    0,
                                ));
                            }
                            split_path.extend(sub.args.iter().cloned());
                        }
                        other => {
                            return Err(AdapterError::UnknownDirective(format!("file: {other}")));
                        }
                    }
                }
            }
            if try_files.is_empty() {
                // 🧭 Upstream treats an omitted candidate list as the
                // request path itself.
                try_files.push("{path}".to_string());
            }
            Ok(Matcher::File {
                try_files,
                root,
                try_policy,
                split_path,
            })
        }
        "maxmind_geolocation" => parse_geoip_matcher(d),
        "not" => {
            let inner = if let Some(block) = &d.block {
                let mut matchers = block
                    .directives
                    .iter()
                    .map(|inner| parse_single_matcher_at(inner, depth + 1))
                    .collect::<Result<Vec<_>, _>>()?;
                if matchers.is_empty() {
                    return Err(AdapterError::InvalidArgument(
                        "not".into(),
                        "empty matcher block".into(),
                    ));
                }
                refuse_duplicate_regexp_matchers("not", &matchers)?;
                let mut combined = matchers.remove(0);
                for matcher in matchers {
                    combined = Matcher::And(Box::new(combined), Box::new(matcher));
                }
                combined
            } else {
                let Some(name) = d.args.first() else {
                    return Err(AdapterError::ArgumentCount("not".into(), 1, 0));
                };
                let nested = Directive {
                    name: name.clone(),
                    args: d.args[1..].to_vec(),
                    block: None,
                    tokens: TokenRun::synthetic(),
                };
                parse_single_matcher_at(&nested, depth + 1)?
            };
            Ok(Matcher::Not(Box::new(inner)))
        }
        "method" => {
            // 🚫 Unknown verbs used to be filtered out silently, so
            // `method HEAD` produced a matcher that could never match while
            // `method GET FOO` quietly matched only GET. Every standard verb
            // is supported and anything else is a config error.
            let mut methods = Vec::with_capacity(d.args.len());
            for m in &d.args {
                let method = match m.to_uppercase().as_str() {
                    "GET" => HttpMethod::Get,
                    "POST" => HttpMethod::Post,
                    "PUT" => HttpMethod::Put,
                    "DELETE" => HttpMethod::Delete,
                    "PATCH" => HttpMethod::Patch,
                    "HEAD" => HttpMethod::Head,
                    "OPTIONS" => HttpMethod::Options,
                    other => {
                        return Err(AdapterError::InvalidArgument(
                            "method".into(),
                            format!("unknown HTTP method `{other}`"),
                        ));
                    }
                };
                methods.push(method);
            }
            Ok(Matcher::Method(methods))
        }
        "host" => {
            if d.args.is_empty() {
                return Err(AdapterError::ArgumentCount("host".into(), 1, 0));
            }
            Ok(Matcher::Host(d.args.clone()))
        }
        "query" => {
            // 🧭 `query q=1` / `query q=*`; several lines for the same key are
            // OR'ed by the set merge, different keys are AND'ed. The bare
            // `query ""` (no query string at all) is deferred to v0.3.
            let Some(spec) = d.args.first() else {
                return Err(AdapterError::ArgumentCount("query".into(), 1, 0));
            };
            if d.args.len() != 1 {
                return Err(AdapterError::ArgumentCount("query".into(), 1, d.args.len()));
            }
            if spec.is_empty() {
                // TODO(v0.3): support `query ""` (requests with no query
                // string) via a dedicated condition.
                return Err(AdapterError::UnsupportedFeature(
                    "query".into(),
                    "the empty-query matcher (`query \"\"`) is not implemented yet".into(),
                ));
            }
            let Some((name, value)) = spec.split_once('=') else {
                return Err(AdapterError::InvalidArgument(
                    "query".into(),
                    format!("expected `key=value`, got `{spec}`"),
                ));
            };
            let condition = if value == "*" {
                HeaderCondition::Exists
            } else {
                HeaderCondition::Equals(value.to_string())
            };
            Ok(Matcher::Query(QueryMatcher {
                name: name.to_string(),
                condition,
            }))
        }
        "protocol" => {
            if d.args.is_empty() {
                return Err(AdapterError::ArgumentCount("protocol".into(), 1, 0));
            }
            // 🚫 Versioned forms like `http/2+` need range comparison that the
            // runtime does not implement yet; refuse them instead of treating
            // them as an exact protocol string.
            if d.args.iter().any(|p| p.contains('/')) {
                // TODO(v0.3): implement versioned protocol matchers.
                return Err(AdapterError::UnsupportedFeature(
                    "protocol".into(),
                    "versioned protocol matchers (http/2+, grpc) are not implemented yet".into(),
                ));
            }
            Ok(Matcher::Protocol(d.args.clone()))
        }
        "remote_ip" | "client_ip" => {
            if d.args.is_empty() {
                return Err(AdapterError::ArgumentCount(d.name.clone(), 1, 0));
            }
            // 🌐 `private_ranges` is Caddy's keyword for its own list of
            // private, loopback and link-local ranges (the same six
            // `trusted_proxies static private_ranges` expands to). Upstream
            // expands it while the matcher is read, so the configuration that
            // reaches the runtime carries ranges either way (#195).
            let ranges: Vec<String> = d
                .args
                .iter()
                .flat_map(|argument| {
                    if argument == "private_ranges" {
                        pingclair_core::config::PRIVATE_RANGES
                            .iter()
                            .map(|range| (*range).to_string())
                            .collect::<Vec<String>>()
                    } else {
                        vec![argument.clone()]
                    }
                })
                .collect();
            // 🌐 The two names read different addresses, as in Caddy: behind a
            // trusted load balancer `remote_ip` sees the balancer and
            // `client_ip` sees the client it vouches for.
            if d.name == "remote_ip" {
                Ok(Matcher::RemoteIp(ranges))
            } else {
                Ok(Matcher::ClientIp(ranges))
            }
        }
        "header" => {
            if d.args.is_empty() {
                return Err(AdapterError::ArgumentCount(
                    "header".into(),
                    1,
                    d.args.len(),
                ));
            }
            // 🚫 A third argument used to be silently dropped, so
            // `header Foo bar baz` matched only `bar`. Caddy matches one
            // field with one value per matcher line; write a second line for
            // an OR'ed value.
            if d.args.len() > 2 {
                return Err(AdapterError::ArgumentCount(
                    "header".into(),
                    2,
                    d.args.len(),
                ));
            }

            // 🚫 A `!` prefix means the field must NOT exist (`header !Foo`).
            let raw_name = &d.args[0];
            let negated = raw_name.starts_with('!');
            let name = raw_name.strip_prefix('!').unwrap_or(raw_name);

            let condition = if d.args.len() >= 2 {
                let val = &d.args[1];
                if val == "*" {
                    HeaderCondition::Exists
                } else if val.starts_with('*') && val.ends_with('*') && val.len() >= 2 {
                    HeaderCondition::Contains(val[1..val.len() - 1].to_string())
                } else if val.starts_with('*') {
                    // `*suffix` matches values ending with the rest.
                    HeaderCondition::EndsWith(val.strip_prefix('*').unwrap_or(val).to_string())
                } else if val.ends_with('*') {
                    // `prefix*` matches values starting with the rest.
                    HeaderCondition::StartsWith(val.strip_suffix('*').unwrap_or(val).to_string())
                } else {
                    HeaderCondition::Equals(val.clone())
                }
            } else {
                // Single arg: header exists
                HeaderCondition::Exists
            };

            let header = Matcher::Header(HeaderMatcher {
                name: name.to_string(),
                condition,
            });
            Ok(if negated {
                Matcher::Not(Box::new(header))
            } else {
                header
            })
        }
        // 🔤 `header_regexp <field> <pattern>` matches a header against a
        // regular expression. Everything below this line already existed —
        // the condition, its compilation, and the router's compiled-regex
        // cache — so this arm is the only thing that was missing.
        "header_regexp" => {
            let (field, pattern) = match d.args.as_slice() {
                [field, pattern] => (field, pattern),
                // 🔍 The three-argument form names the capture groups so
                // they can be read back as `{re.<name>.N}` placeholders.
                [name, field, pattern] => {
                    return Ok(Matcher::HeaderRegexp {
                        name: Some(name.clone()),
                        field: field.clone(),
                        pattern: pattern.clone(),
                    });
                }
                other => {
                    return Err(AdapterError::ArgumentCount(
                        "header_regexp".into(),
                        2,
                        other.len(),
                    ));
                }
            };

            // 🚫 An unparseable pattern would compile green and then match
            // nothing, for the lifetime of the server. Refuse it here, where
            // the operator is still looking at the line they wrote.
            if let Err(error) = regex::Regex::new(pattern) {
                return Err(AdapterError::InvalidArgument(
                    "header_regexp".into(),
                    format!("`{pattern}` is not a valid regular expression: {error}"),
                ));
            }

            Ok(Matcher::HeaderRegexp {
                name: None,
                field: field.clone(),
                pattern: pattern.clone(),
            })
        }
        // 🔤 `path_regexp [<name>] <pattern>` matches the request path
        // against a regular expression; the optional name makes capture
        // groups readable as `{re.<name>.N}` placeholders.
        "path_regexp" => {
            if d.block.is_some() {
                return Err(AdapterError::BlockNotAllowed("path_regexp".into()));
            }
            let (name, pattern) = match d.args.as_slice() {
                [pattern] => (None, pattern.clone()),
                [name, pattern] => (Some(name.clone()), pattern.clone()),
                other => {
                    return Err(AdapterError::ArgumentCount(
                        "path_regexp".into(),
                        2,
                        other.len(),
                    ));
                }
            };
            // 🚫 An unparseable pattern would compile green and then match
            // nothing, for the lifetime of the server.
            if let Err(error) = regex::Regex::new(&pattern) {
                return Err(AdapterError::InvalidArgument(
                    "path_regexp".into(),
                    format!("`{pattern}` is not a valid regular expression: {error}"),
                ));
            }
            Ok(Matcher::PathRegexp { name, pattern })
        }
        "vars" => {
            // 🧰 The `vars` matcher reads one request-scoped variable and
            // matches when its value equals any listed value.
            let [name, values @ ..] = d.args.as_slice() else {
                return Err(AdapterError::InvalidArgument(
                    "vars".into(),
                    "malformed vars matcher: expected a field name".into(),
                ));
            };
            if values.is_empty() {
                return Err(AdapterError::InvalidArgument(
                    "vars".into(),
                    "malformed vars matcher: expected at least one value".into(),
                ));
            }
            // 🧰 The key is stored exactly as written, braces and all, because
            // the braces are the instruction: `{http.request.method}` asks the
            // request's placeholder engine for a value, while a bare key names
            // an entry in the request's `vars` map. Upstream keeps the same
            // distinction in the same place — its matcher decides by looking at
            // the key's braces at match time (`modules/caddyhttp/vars.go:187-193`),
            // and its adapted JSON carries the braces through unchanged.
            //
            // 🚫 Whether the placeholder is one a matcher can actually resolve
            // is not decided here. It is a rule about the compiled router, so
            // it lives in `validate_config` where a JSON configuration reaches
            // it too — see `validate_vars_matcher_key`.
            Ok(Matcher::Vars {
                name: name.clone(),
                values: values.to_vec(),
            })
        }
        // 🚫 Matchers the format defines and this crate does not implement, or
        // matchers provided by third-party Caddy modules. Looked up in the
        // single registry table rather than keeping a second list here.
        name => match super::registry::matcher(name)
            .or_else(|| super::registry::plugin_anywhere(name))
        {
            Some(spec) if spec.support == super::registry::Support::Plugin => {
                Err(super::plugin_error_for_spec(name, spec)
                    .expect("Support::Plugin entry always carries module metadata"))
            }
            Some(spec) if spec.support == super::registry::Support::Recognised => {
                Err(AdapterError::UnsupportedFeature(
                    format!("{name} matcher"),
                    "Pingclair does not implement this matcher yet".into(),
                ))
            }
            _ => Err(AdapterError::UnknownDirective(format!(
                "matcher: {}",
                d.name
            ))),
        },
    }
}
