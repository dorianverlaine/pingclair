// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Adapter for converting Generic Caddyfile AST to Typed AST
//!
//! 🏗️ ARCHITECTURE: Two-pass adapter:
//!   Pass 1: Collect snippet definitions `(name) { ... }` and expand `import name`
//!   Pass 2: Convert the expanded generic directives into the Typed AST
//!
//! # 🗺️ Why this is a directory and not one file
//!
//! It was one file, and by 2026-08-05 that file was 5,643 lines. The cost was
//! not the length itself but the absence of any seam: a change to how a site
//! address is parsed and a change to how a matcher token is read looked like
//! neighbours, so both were made in the same place and neither had a boundary
//! to be checked against.
//!
//! The split follows the layering the format itself has, which is why it is a
//! step of the refactor rather than a tidy-up:
//!
//! | Module | Owns |
//! | --- | --- |
//! | [`sites`] | A site block becomes a server: routes, ordering, defaults. |
//! | [`route_order`] | 🧭 The order a site's routes are tried in, as one list. |
//! | [`options`] | The global block. |
//! | [`addresses`] | What a site address means. |
//! | [`matchers`] | The matcher token rule, and matcher definitions. |
//! | [`directives`] | One parsing function per directive. |
//! | [`error_routes`] | 🚨 `handle_errors` blocks become status-selective error routes. |
//! | [`root`] | 📂 The `root` directive, shared by the site and its error routes. |
//! | [`reverse_proxy`] | `reverse_proxy` alone, because its block is as large as most of the others combined. |
//! | [`logs`] | The `log` block and its destinations. |
//! | [`tls`] | The `tls` directive. |
//!
//! 📌 The seam that matters is the one *above* this module: everything here
//! maps a parsed configuration onto HTTP, and nothing here does any parsing.
//! Tokenizing, block structure, and `import` expansion live in
//! [`crate::caddyfile::parser`] and [`self::imports`], which know nothing about HTTP.

mod addresses;
mod args;
mod directives;
mod encode;
mod error_routes;
mod handle_groups;
mod imports;
mod jwt;
mod layer4;
mod listen_directive;
mod logs;
mod matchers;
mod options;
mod order;
mod ranges;
pub mod registry;
mod replace;
pub mod report;
mod retry_expr;
mod reverse_proxy;
mod root;
mod route_order;
mod scoped_middleware;
mod sites;
mod tls;
mod trace;
mod underscore_headers;

pub use ranges::expand_upstream_port_ranges;

#[cfg(test)]
mod block_matcher_tests;
#[cfg(test)]
mod error_routes_tests;
#[cfg(test)]
mod extension_tests;
#[cfg(test)]
mod forward_auth_tls_tests;
#[cfg(test)]
mod handle_groups_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod trusted_proxies_tests;

use options::adapt_global;
use registry::is_directive_name;
use sites::adapt_server;

use crate::caddyfile::parser::ast::*;
use crate::caddyfile::parser::caddy_ast::{Block, Directive};
use crate::caddyfile::parser::lexer::Location;
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("Unknown directive '{0}'")]
    UnknownDirective(String),

    /// 🚫 A Caddy-compatible feature that Pingclair deliberately does not
    /// implement yet. Failing loudly here beats compiling a config that
    /// silently ignores half of what the operator asked for.
    #[error("Caddy-compatible directive '{0}' is not supported by Pingclair yet: {1}")]
    UnsupportedFeature(String, String),

    /// 🧩 A directive, global option, or matcher provided by a third-party
    /// Caddy module. Reporting it as `UnknownDirective` would blame the
    /// operator for a spelling that is valid in a custom Caddy build.
    #[error("{}", plugin_directive_message(.directive, .package, .status))]
    PluginDirective {
        directive: String,
        package: &'static str,
        status: registry::ModuleStatus,
    },

    #[error("{}", argument_count_message(.0, *.1, *.2))]
    ArgumentCount(String, usize, usize),

    #[error("Invalid argument for '{0}': {1}")]
    InvalidArgument(String, String),

    #[error("Block not allowed for directive '{0}'")]
    BlockNotAllowed(String),

    #[error("Duplicate global block")]
    DuplicateGlobal,

    #[error("Undefined snippet '{0}'")]
    UndefinedSnippet(String),

    #[error("Recursive snippet import detected: '{0}'")]
    RecursiveSnippet(String),

    #[error("Undefined named route '{0}'")]
    UndefinedNamedRoute(String),

    #[error("Recursive named route invocation detected: '{0}'")]
    RecursiveNamedRoute(String),
}

/// 🔢 Renders the argument-count refusal with the noun agreeing with the
/// number.
///
/// 📌 `expects 1 arguments` was the wording for every one-argument mistake,
/// which is most of them — and a sentence that is visibly wrong about its own
/// subject is read as "this message was not written carefully", which is the
/// wrong frame for a message the operator has to act on.
fn argument_count_message(directive: &str, expected: usize, got: usize) -> String {
    let noun = if expected == 1 {
        "argument"
    } else {
        "arguments"
    };
    format!("Directive '{directive}' expects {expected} {noun}, got {got}")
}

/// 🧩 Renders a third-party Caddy module diagnostic naming the Go package and
/// Pingclair's concrete answer.
fn plugin_directive_message(
    directive: &str,
    package: &str,
    status: &registry::ModuleStatus,
) -> String {
    let answer = match status {
        registry::ModuleStatus::Native {
            directive: native,
            reason,
        } => format!("Pingclair covers this natively via `{native}`: {reason}"),
        registry::ModuleStatus::Tracked(issue) => format!(
            "This capability is planned in Pingclair, not implemented yet \
             (tracked in #{issue})."
        ),
        registry::ModuleStatus::OutOfProcess(recipe) => (*recipe).to_string(),
        registry::ModuleStatus::Refused { reason } => {
            format!("Pingclair will not implement this: {reason}")
        }
    };
    format!(
        "`{directive}` is provided by the third-party Caddy module {package}. \
         It is Go source compiled into a Caddy binary; there is nothing here that can load it.\n\n\
         {answer}"
    )
}

/// 🧩 Converts a registered plugin entry into its [`AdapterError::PluginDirective`].
fn plugin_error_for_spec(name: &str, spec: &registry::Spec) -> Option<AdapterError> {
    if spec.support != registry::Support::Plugin {
        return None;
    }
    spec.module.map(|module| AdapterError::PluginDirective {
        directive: name.to_string(),
        package: module.package,
        status: module.status,
    })
}

/// 🧩 Returns a third-party module diagnostic for a plugin name in any table,
/// or for a native global-block module (such as `layer4`) misplaced in a site.
fn plugin_or_misplaced_native_error(name: &str) -> Option<AdapterError> {
    if let Some(spec) = registry::plugin_anywhere(name) {
        return plugin_error_for_spec(name, spec);
    }
    if registry::directive(name).is_none()
        && let Some(spec) = registry::global_option(name)
        && let Some(module) = spec.module
        && matches!(module.status, registry::ModuleStatus::Native { .. })
    {
        return Some(AdapterError::PluginDirective {
            directive: name.to_string(),
            package: module.package,
            status: module.status,
        });
    }
    None
}

// MARK: - Snippet Expansion (Pass 1)

type SnippetMap = HashMap<String, Vec<Directive>>;
type SnippetCollection = (SnippetMap, Vec<Directive>);

/// Collect snippet `(name) { ... }` definitions from top-level directives
/// and return (snippets_map, remaining_directives).
pub(crate) fn collect_snippets(
    directives: Vec<Directive>,
) -> Result<SnippetCollection, AdapterError> {
    let mut snippets = SnippetMap::new();
    let mut remaining = Vec::new();

    for d in directives {
        if d.name.starts_with('(') && d.name.ends_with(')') {
            // Snippet definition: (name) { ... }
            let snippet_name = d.name[1..d.name.len() - 1].to_string();
            let body = d.block.map(|b| b.directives).unwrap_or_default();
            snippets.insert(snippet_name, body);
        } else {
            remaining.push(d);
        }
    }

    Ok((snippets, remaining))
}

/// 🏷️ Named routes defined at top level as `&(name) { … }`.
pub(crate) type NamedRouteMap = std::collections::HashMap<String, Vec<Directive>>;

/// 🏷️ Removes `&(name) { … }` definitions from the top-level stream.
fn collect_named_routes(
    directives: Vec<Directive>,
) -> Result<(NamedRouteMap, Vec<Directive>), AdapterError> {
    let mut named = NamedRouteMap::new();
    let mut remaining = Vec::new();
    for d in directives {
        if d.name.starts_with("&(") && d.name.ends_with(')') {
            let name = d.name[2..d.name.len() - 1].to_string();
            let body = d.block.map(|block| block.directives).unwrap_or_default();
            named.insert(name, body);
        } else {
            remaining.push(d);
        }
    }
    Ok((named, remaining))
}

/// 🔁 Replaces every `invoke name` with the named route's directives.
fn expand_named_routes(
    directives: Vec<Directive>,
    named: &NamedRouteMap,
    stack: &mut Vec<String>,
) -> Result<Vec<Directive>, AdapterError> {
    let mut expanded = Vec::new();
    for mut directive in directives {
        if directive.name == "invoke" {
            if directive.block.is_some() {
                return Err(AdapterError::BlockNotAllowed("invoke".into()));
            }
            let [name] = directive.args.as_slice() else {
                return Err(AdapterError::ArgumentCount(
                    "invoke".into(),
                    1,
                    directive.args.len(),
                ));
            };
            if stack.iter().any(|active| active == name) {
                return Err(AdapterError::RecursiveNamedRoute(name.clone()));
            }
            let Some(body) = named.get(name) else {
                return Err(AdapterError::UndefinedNamedRoute(name.clone()));
            };
            stack.push(name.clone());
            let replacement = expand_named_routes(body.clone(), named, stack)?;
            stack.pop();
            expanded.extend(replacement);
            continue;
        }
        if let Some(block) = directive.block.as_mut() {
            block.directives =
                expand_named_routes(std::mem::take(&mut block.directives), named, stack)?;
        }
        expanded.push(directive);
    }
    Ok(expanded)
}

// MARK: - Main Adapter (Pass 2)

/// Convert generic directives to Typed AST
pub fn adapt(directives: Vec<Directive>) -> Result<Ast, AdapterError> {
    adapt_from(directives, None)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SiteAddressGroup {
    Implicit,
    Listener {
        scheme: Scheme,
        host: String,
        port: Option<u16>,
        force_plaintext: bool,
    },
}

/// 🌐 Separates site addresses that Caddy assigns to different listeners.
///
/// One block may spell `http://plain.example, https://secure.example`. The
/// handlers are shared, but the host matchers and TLS policy are not: Caddy
/// emits one server per listener group. Keeping the block whole loses the
/// hostname-to-scheme relationship and lets one HTTP address suppress TLS for
/// every HTTPS address beside it.
fn split_site_address_groups(directive: Directive, global: &GlobalBlock) -> Vec<Directive> {
    let mut groups: Vec<(SiteAddressGroup, Vec<String>)> = Vec::new();
    let addresses =
        std::iter::once(directive.name.as_str()).chain(directive.args.iter().map(String::as_str));

    for raw in addresses {
        let address = raw.trim_end_matches(',').to_string();
        let group = match address.as_str() {
            "http://" => SiteAddressGroup::Listener {
                scheme: Scheme::Http,
                host: "[::]".to_string(),
                port: Some(global.http_port.unwrap_or(80)),
                force_plaintext: true,
            },
            "https://" => SiteAddressGroup::Listener {
                scheme: Scheme::Https,
                host: "[::]".to_string(),
                port: Some(global.https_port.unwrap_or(443)),
                force_plaintext: false,
            },
            _ => addresses::parse_server_address(&address, global).map_or(
                SiteAddressGroup::Implicit,
                |parsed| {
                    if parsed.explicit {
                        SiteAddressGroup::Listener {
                            scheme: parsed.listen.scheme,
                            host: parsed.listen.host,
                            // 🎧 Bare ports are one catch-all site with several
                            // listeners; they carry no hostname whose scope could
                            // leak across ports, so preserve that established shape.
                            port: (parsed.hostname != "[::]")
                                .then_some(parsed.listen.port)
                                .flatten(),
                            force_plaintext: parsed.listen.force_plaintext,
                        }
                    } else {
                        SiteAddressGroup::Implicit
                    }
                },
            ),
        };

        if let Some((_, grouped)) = groups.iter_mut().find(|(candidate, _)| *candidate == group) {
            grouped.push(address);
        } else {
            groups.push((group, vec![address]));
        }
    }

    if groups.len() <= 1 {
        return vec![directive];
    }

    groups
        .into_iter()
        .map(|(_, mut addresses)| {
            let name = addresses.remove(0);
            // 🧪 A split site is compiler-generated, so a synthetic token run
            // is the honest representation; its handlers retain their own
            // original token runs through the cloned block.
            let mut split = Directive::new(name).with_args(addresses);
            split.block = directive.block.clone();
            split
        })
        .collect()
}

/// 🔁 Collects named routes and snippets, expands `import`s and `invoke`s,
/// keeping the single preprocessing implementation shared with `adapt --report`.
pub(super) fn expand_directives(
    directives: Vec<Directive>,
    base: Option<&std::path::Path>,
) -> Result<Vec<Directive>, AdapterError> {
    expand_directives_with(directives, base, true)
}

fn expand_directives_with(
    directives: Vec<Directive>,
    base: Option<&std::path::Path>,
    allow_file_imports: bool,
) -> Result<Vec<Directive>, AdapterError> {
    let (named, directives) = collect_named_routes(directives)?;
    let (mut snippets, remaining) = collect_snippets(directives)?;
    // 📦 Snippets, files, globs, arguments and cycle detection all live in
    // `self::imports` now; the old expansion only knew about snippets, so
    // `import ./part.conf` failed with "undefined snippet" — a message about the
    // wrong concept entirely.
    let mut context = if allow_file_imports {
        self::imports::ImportContext::new(base)
    } else {
        self::imports::ImportContext::new_restricted()
    };
    let expanded = self::imports::expand(remaining, &mut snippets, &mut context)?;
    expand_named_routes(expanded, &named, &mut Vec::new())
}

/// 📦 Adapts directives, resolving relative `import` paths against `base`.
///
/// `base` is the directory of the file these directives were read from. `None`
/// means they did not come from a file, and a relative import then has nothing
/// to be relative to — which is refused rather than quietly resolved against
/// whatever directory the process happens to be in.
pub fn adapt_from(
    directives: Vec<Directive>,
    base: Option<&std::path::Path>,
) -> Result<Ast, AdapterError> {
    // Pass 1: Snippet collection + import expansion + single-site normalization
    let expanded = expand_directives(directives, base)?;
    let expanded = coalesce_bare_single_site(expanded)?;
    adapt_coalesced(expanded)
}

/// 🛡️ Adapts directives for untrusted callers with all filesystem `import`s disabled.
pub fn adapt_restricted(directives: Vec<Directive>) -> Result<Ast, AdapterError> {
    let expanded = expand_directives_with(directives, None, false)?;
    let expanded = coalesce_bare_single_site(expanded)?;
    adapt_coalesced(expanded)
}

/// 🏗️ Adapts already-expanded and single-site-coalesced directives into a
/// typed AST, shared between normal compilation and `adapt --report`.
pub(super) fn adapt_coalesced(expanded: Vec<Directive>) -> Result<Ast, AdapterError> {
    // Pass 2: Convert to typed AST
    let mut ast = Ast::default();

    // 🔢 The directive order is a property of the whole configuration, and the
    // global block can change it. So it is resolved before any site is
    // adapted — a site cannot be ordered by a rule that has not been read yet,
    // and the global block is not required to come first in the file.
    let mut order = order::DirectiveOrder::default();
    for d in &expanded {
        if d.name.is_empty() || d.name == "global" || d.name == "options" {
            // 🌐 Ports must be resolved before sites are grouped or adapted.
            if ast.global.is_some() {
                return Err(AdapterError::DuplicateGlobal);
            }
            ast.global = Some(Node::new(adapt_global(d.clone())?, Location::synthetic()));
            for sub in d.block.iter().flat_map(|block| &block.directives) {
                if sub.name == "order" {
                    order.apply(&sub.args)?;
                }
            }
        }
    }

    let global = ast
        .global
        .as_ref()
        .map(|node| node.inner.clone())
        .unwrap_or_default();
    for d in expanded {
        if d.name.is_empty() || d.name == "global" || d.name == "options" {
            continue;
        } else if d.name == "macro" {
            // 🐛 TODO: Support macros in Caddyfile?
            // Caddy uses snippets (import), which we now handle above.
        } else {
            for split in split_site_address_groups(d, &global) {
                let server = adapt_server(split, &order, &global)?;
                ast.servers.push(Node::new(server, Location::synthetic()));
            }
        }
    }

    Ok(ast)
}

/// 🏠 Caddy lets a single-site file omit its curly braces: the first line is
/// the site address and every following directive belongs to that site.
/// `localhost\n\nrespond "Hello"` must parse as `localhost { respond ... }`.
///
/// The shorthand is only legal when no other braced site exists — with two
/// sites the file must use explicit braces, otherwise the bare directives
/// have no unambiguous home.
fn coalesce_bare_single_site(directives: Vec<Directive>) -> Result<Vec<Directive>, AdapterError> {
    let mut globals = Vec::new();
    let mut bare = Vec::new();
    let mut braced_sites = Vec::new();

    for d in directives {
        if d.name.is_empty() || d.name == "global" || d.name == "options" {
            globals.push(d);
        } else if is_directive_name(&d.name) {
            // 🎯 A directive, whether or not it brought a block along.
            //
            // This used to read `d.block.is_some()`, which says "anything with
            // a block is a site" — so `:80` followed by `file_server { … }`
            // was read as two sites and refused. Nothing about a block makes
            // something a site; the *name* does, and this is the layer that
            // knows the names.
            bare.push(d);
        } else if d.block.is_some() {
            braced_sites.push(d);
        } else {
            bare.push(d);
        }
    }

    if bare.is_empty() {
        globals.extend(braced_sites);
        return Ok(globals);
    }

    if !braced_sites.is_empty() {
        return Err(AdapterError::InvalidArgument(
            "site address".into(),
            "bare (unbraced) directives cannot be mixed with braced site blocks; \
             wrap every site in { } when there is more than one"
                .into(),
        ));
    }

    // 🏠 The first bare directive is the site address; everything after it is
    // the site's content. A lone bare directive is an empty site.
    let mut site = bare.remove(0);
    // 🚫 …unless that first word is a directive, in which case the operator
    // forgot the site address rather than naming a site after a directive.
    // Accepting it produced a site called `handle` that served nothing, which
    // is the same defect as the one above wearing the opposite sign.
    if let Some(spec) = registry::directive(&site.name) {
        if let Some(error) = plugin_error_for_spec(&site.name, spec) {
            return Err(error);
        }
        return Err(AdapterError::InvalidArgument(
            "site address".into(),
            format!(
                "`{}` is a directive, not a site address; directives belong inside a \
                 site block",
                site.name
            ),
        ));
    }
    if !bare.is_empty() {
        site.block = Some(Block { directives: bare });
    }
    globals.push(site);
    Ok(globals)
}
