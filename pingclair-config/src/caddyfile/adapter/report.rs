// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 📋 Migration report for third-party Caddy module directives.
//!
//! `pingclair adapt` stops at the first error because partial configuration is
//! unsafe to emit as JSON. During a migration, though, an operator pasting a
//! real Caddyfile wants the whole inventory at once — which module directives
//! the file uses, which ones already work natively (`rate_limit`, `layer4`),
//! which ones have open tracking issues, and what to run out of process or
//! replace instead.
//!
//! 📌 This module reads [`super::registry`] directly and shares snippet,
//! import, named-route, and single-site normalization with [`super::adapt_from`]
//! so the report and `AdapterError` do not drift apart.
//!
//! ⚠️ Scope of the inventory walker: this pass inspects the known Pingclairfile
//! containers (`global`/`options`/`servers`, site blocks, `route`/`handle`/
//! `handle_path`/`handle_errors`, `intercept`/`reverse_proxy` `handle_response`,
//! `tls` `dns`, `log` `format`, and `@matcher` including `not` nesting). It is
//! an explicit block inventory rather than a catch-all traversal of unknown
//! nested directive bodies.

use std::fmt::Write as _;
use std::path::Path;

use pingclair_core::config::PingclairConfig;

use super::registry::{self, DirectiveScope, ModuleStatus, PluginDiagnosticEntry, Support};
use crate::FullCompileError;
use crate::caddyfile::parser::caddy_ast::{Directive, TokenRun};

/// Placeholder path substituted into `@matcher` definitions solely while
/// probing a stripped AST copy for non-plugin compile errors.
const STRIPPED_MATCHER_PATH: &str = "/__pingclair_report_stripped__";

/// 📊 One distinct third-party module entry observed in a configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportFinding {
    pub entry: PluginDiagnosticEntry,
    pub occurrences: usize,
}

/// 📊 Full third-party module inventory and overall readiness of a config.
#[derive(Debug, Clone)]
pub struct PluginDiagnosticReport {
    pub findings: Vec<ReportFinding>,
    /// Populated when the configuration compiles and validates cleanly.
    pub adapted: Option<PingclairConfig>,
    /// Non-plugin adaptation or validation failure, if any.
    pub other_error: Option<String>,
}

impl PluginDiagnosticReport {
    /// Total number of third-party module directives/options found across the input.
    pub fn total_occurrences(&self) -> usize {
        self.findings
            .iter()
            .map(|finding| finding.occurrences)
            .sum()
    }

    /// Count of directives/options mapped to a native Pingclair capability.
    pub fn native_count(&self) -> usize {
        self.count_matching(|status| matches!(status, ModuleStatus::Native { .. }))
    }

    /// Count of directives/options tracked in open issues.
    pub fn tracked_count(&self) -> usize {
        self.count_matching(|status| matches!(status, ModuleStatus::Tracked(_)))
    }

    /// Count of directives/options requiring an out-of-process component.
    pub fn out_of_process_count(&self) -> usize {
        self.count_matching(|status| matches!(status, ModuleStatus::OutOfProcess(_)))
    }

    /// Count of directives/options deliberately refused.
    pub fn refused_count(&self) -> usize {
        self.count_matching(|status| matches!(status, ModuleStatus::Refused { .. }))
    }

    /// Count of third-party module entries that block direct adaptation
    /// (`Support::Plugin`, including native alternatives whose directive syntax
    /// must still be rewritten to Pingclair's built-in spelling).
    pub fn blocking_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.entry.support == Support::Plugin)
            .map(|finding| finding.occurrences)
            .sum()
    }

    /// Whether the configuration still cannot adapt cleanly.
    pub fn has_blockers(&self) -> bool {
        self.blocking_count() > 0 || self.other_error.is_some()
    }

    fn count_matching(&self, predicate: impl Fn(ModuleStatus) -> bool) -> usize {
        self.findings
            .iter()
            .filter(|finding| predicate(finding.entry.module.status))
            .map(|finding| finding.occurrences)
            .sum()
    }

    /// 🧾 Formats the report for human operators on `pingclair adapt --report`.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let total = self.total_occurrences();
        if total == 0 {
            out.push_str("Module diagnostic report: 0 third-party module directives found.\n");
        } else {
            let _ = writeln!(
                out,
                "Module diagnostic report: {total} third-party module directive(s) found \
                 ({} native, {} tracked, {} out-of-process, {} refused)\n",
                self.native_count(),
                self.tracked_count(),
                self.out_of_process_count(),
                self.refused_count(),
            );
            for finding in &self.findings {
                let entry = finding.entry;
                let tag = match entry.module.status {
                    ModuleStatus::Native { .. } => "native",
                    ModuleStatus::Tracked(_) => "tracked",
                    ModuleStatus::OutOfProcess(_) => "out-of-process",
                    ModuleStatus::Refused { .. } => "refused",
                };
                if finding.occurrences > 1 {
                    let _ = writeln!(
                        out,
                        "  [{tag}] `{}` ({}) [{} occurrences]",
                        entry.name, entry.module.package, finding.occurrences
                    );
                } else {
                    let _ = writeln!(out, "  [{tag}] `{}` ({})", entry.name, entry.module.package);
                }
                let detail = match entry.module.status {
                    ModuleStatus::Native { directive, reason } => {
                        if entry.support == Support::Implemented {
                            format!(
                                "Native equivalent: `{directive}` (accepted directly in this build). {reason}"
                            )
                        } else {
                            format!(
                                "Native alternative: rewrite `{}` to `{directive}`. {reason}",
                                entry.name
                            )
                        }
                    }
                    ModuleStatus::Tracked(issue) => {
                        format!("Tracked in #{issue}; not implemented yet.")
                    }
                    ModuleStatus::OutOfProcess(recipe) => recipe.to_string(),
                    ModuleStatus::Refused { reason } => {
                        format!("Refused: {reason}")
                    }
                };
                let _ = writeln!(out, "    {detail}\n");
            }
        }

        let blockers = self.blocking_count();
        match (&self.other_error, blockers) {
            (None, 0) => out.push_str("Result: ready to adapt."),
            (Some(err), 0) => {
                let _ = write!(out, "Result: cannot adapt ({err}).");
            }
            (None, n) => {
                let _ = write!(
                    out,
                    "Result: cannot adapt ({n} unsupported third-party module directive(s) \
                     must be migrated or removed)."
                );
            }
            (Some(err), n) => {
                let _ = write!(
                    out,
                    "Result: cannot adapt ({n} unsupported third-party module directive(s); \
                     also: {err})."
                );
            }
        }
        out
    }
}

/// 🔎 Accumulates distinct module entries while preserving first-seen order.
#[derive(Default)]
struct FindingCollector {
    findings: Vec<ReportFinding>,
}

impl FindingCollector {
    fn record(&mut self, entry: PluginDiagnosticEntry) {
        if let Some(existing) = self
            .findings
            .iter_mut()
            .find(|item| item.entry.name == entry.name && item.entry.scope == entry.scope)
        {
            existing.occurrences += 1;
        } else {
            self.findings.push(ReportFinding {
                entry,
                occurrences: 1,
            });
        }
    }

    fn record_spec(
        &mut self,
        name: &'static str,
        scope: DirectiveScope,
        support: Support,
        module: registry::PluginModule,
    ) {
        self.record(PluginDiagnosticEntry {
            name,
            scope,
            support,
            module,
        });
    }

    fn has_finding(&self, name: &str) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.entry.name == name)
    }

    fn has_blocking_finding(&self) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.entry.support == Support::Plugin)
    }
}

/// 🔎 Parses and expands one source through the shared adapter preprocessor,
/// returning the expanded directives alongside the coalesced form (if valid).
fn preprocess_source(
    source: &str,
    base: Option<&Path>,
    collector: &mut FindingCollector,
) -> Result<Result<Vec<Directive>, String>, FullCompileError> {
    let directives = crate::caddyfile::parser::parse(source)
        .map_err(|error| FullCompileError::Analyze(error.into()))?;
    let expanded = super::expand_directives(directives, base)
        .map_err(|error| FullCompileError::Analyze(crate::AnalyzeError::Adapt(error)))?;

    match super::coalesce_bare_single_site(expanded.clone()) {
        Ok(coalesced) => {
            walk_top_level(&coalesced, collector);
            Ok(Ok(coalesced))
        }
        Err(error) => {
            walk_uncoalesced(&expanded, collector);
            let adapter_err = FullCompileError::Analyze(crate::AnalyzeError::Adapt(error));
            if is_plugin_error(&adapter_err) {
                Ok(Err(String::new()))
            } else {
                Ok(Err(adapter_err.to_string()))
            }
        }
    }
}

/// 🔎 Builds a full diagnostic report for one in-memory or named Pingclairfile
/// without parsing the input twice.
pub fn report_source(
    source: &str,
    name: Option<&Path>,
) -> Result<PluginDiagnosticReport, FullCompileError> {
    let mut collector = FindingCollector::default();
    let base = name.and_then(Path::parent);
    let prep = match preprocess_source(source, base, &mut collector) {
        Ok(prep) => prep,
        Err(error) => return Err(wrap_in_file(name, error)),
    };

    let (adapted, other_error) = match prep {
        Ok(coalesced) => {
            let backup = collector.has_blocking_finding().then(|| coalesced.clone());
            match adapt_and_validate_coalesced(coalesced) {
                Ok(config) => (Some(config), None),
                Err(error) => {
                    let error = wrap_in_file(name, error);
                    if is_suppressed_plugin_error(&error, &collector) {
                        match backup {
                            Some(coalesced) => probe_non_plugin_error(coalesced, name, &collector),
                            None => (None, None),
                        }
                    } else {
                        (None, Some(error.to_string()))
                    }
                }
            }
        }
        Err(msg) if msg.is_empty() => (None, None),
        Err(msg) => (None, Some(msg)),
    };

    Ok(PluginDiagnosticReport {
        findings: collector.findings,
        adapted,
        other_error,
    })
}

fn adapt_and_validate_coalesced(
    coalesced: Vec<Directive>,
) -> Result<PingclairConfig, FullCompileError> {
    let config = crate::compile_coalesced_unvalidated(coalesced)?;
    crate::compiler::validate_config(&config)?;
    Ok(config)
}

fn probe_non_plugin_error(
    mut coalesced: Vec<Directive>,
    name: Option<&Path>,
    collector: &FindingCollector,
) -> (Option<PingclairConfig>, Option<String>) {
    if !strip_blocking_plugins_top_level(&mut coalesced) {
        return (None, None);
    }
    match adapt_and_validate_coalesced(coalesced) {
        Ok(_) => (None, None),
        Err(error) => classify_compile_error(wrap_in_file(name, error), collector),
    }
}

fn is_suppressed_plugin_error(error: &FullCompileError, collector: &FindingCollector) -> bool {
    is_plugin_error(error) || is_covered_sub_option_error(error, collector)
}

fn classify_compile_error(
    error: FullCompileError,
    collector: &FindingCollector,
) -> (Option<PingclairConfig>, Option<String>) {
    if is_suppressed_plugin_error(&error, collector) {
        return (None, None);
    }
    (None, Some(error.to_string()))
}

fn is_covered_sub_option_error(error: &FullCompileError, collector: &FindingCollector) -> bool {
    match error {
        FullCompileError::Analyze(crate::AnalyzeError::Adapt(
            super::AdapterError::UnsupportedFeature(name, _),
        )) => collector.has_finding(name),
        FullCompileError::Compile(crate::CompileError::InvalidServer { message }) => {
            collector.has_finding("dns <provider>")
                && message.contains("is not built into Pingclair")
        }
        FullCompileError::InFile { source, .. } => is_covered_sub_option_error(source, collector),
        _ => false,
    }
}

/// 🔎 Builds a full diagnostic report for a directory of configuration files.
pub fn report_files(
    paths: &[impl AsRef<Path>],
) -> Result<PluginDiagnosticReport, FullCompileError> {
    let mut collector = FindingCollector::default();
    for path in paths {
        let path = path.as_ref();
        if path.extension().is_some_and(|ext| ext == "json") {
            continue;
        }
        let source = std::fs::read_to_string(path)
            .map_err(|error| FullCompileError::Io(error.to_string()))?;
        if let Err(error) = preprocess_source(&source, path.parent(), &mut collector) {
            return Err(wrap_in_file(Some(path), error));
        }
    }

    let (adapted, other_error) = match crate::compile_multiple_files(paths) {
        Ok(config) => (Some(config), None),
        Err(error) if is_suppressed_plugin_error(&error, &collector) => {
            if collector.has_blocking_finding() {
                probe_non_plugin_files_error(paths, &collector)
            } else {
                (None, None)
            }
        }
        Err(error) => (None, Some(error.to_string())),
    };

    Ok(PluginDiagnosticReport {
        findings: collector.findings,
        adapted,
        other_error,
    })
}

fn probe_non_plugin_files_error(
    paths: &[impl AsRef<Path>],
    collector: &FindingCollector,
) -> (Option<PingclairConfig>, Option<String>) {
    let mut stripped_any = false;
    let mut configs = Vec::with_capacity(paths.len());
    let mut discard = FindingCollector::default();
    for path in paths {
        let path = path.as_ref();
        let source = match std::fs::read_to_string(path) {
            Ok(source) => source,
            Err(error) => return (None, Some(error.to_string())),
        };
        if path.extension().is_some_and(|ext| ext == "json") {
            match crate::compile_source_unvalidated(&source, path) {
                Ok(config) => configs.push((path.to_path_buf(), config)),
                Err(error) => return classify_compile_error(error, collector),
            }
            continue;
        }
        let mut coalesced = match preprocess_source(&source, path.parent(), &mut discard) {
            Ok(Ok(coalesced)) => coalesced,
            Ok(Err(_)) => return (None, None),
            Err(error) => {
                return classify_compile_error(wrap_in_file(Some(path), error), collector);
            }
        };
        stripped_any |= strip_blocking_plugins_top_level(&mut coalesced);
        match crate::compile_coalesced_unvalidated(coalesced) {
            Ok(config) => configs.push((path.to_path_buf(), config)),
            Err(error) => {
                return classify_compile_error(wrap_in_file(Some(path), error), collector);
            }
        }
    }

    if !stripped_any {
        return (None, None);
    }
    match crate::merge_configs(configs, true) {
        Ok(_) => (None, None),
        Err(error) => classify_compile_error(error, collector),
    }
}

fn wrap_in_file(name: Option<&Path>, error: FullCompileError) -> FullCompileError {
    match name {
        Some(path) => FullCompileError::InFile {
            path: path.display().to_string(),
            source: Box::new(error),
        },
        None => error,
    }
}

fn is_plugin_error(error: &FullCompileError) -> bool {
    match error {
        FullCompileError::Analyze(crate::AnalyzeError::Adapt(
            super::AdapterError::PluginDirective { .. },
        )) => true,
        FullCompileError::InFile { source, .. } => is_plugin_error(source),
        _ => false,
    }
}

fn walk_top_level(directives: &[Directive], collector: &mut FindingCollector) {
    for directive in directives {
        if directive.name.is_empty() || directive.name == "global" || directive.name == "options" {
            if let Some(block) = &directive.block {
                walk_global_block(&block.directives, collector);
            }
        } else if let Some(block) = &directive.block {
            walk_site_block(&block.directives, collector);
        }
    }
}

fn walk_uncoalesced(directives: &[Directive], collector: &mut FindingCollector) {
    for directive in directives {
        if directive.name.is_empty() || directive.name == "global" || directive.name == "options" {
            if let Some(block) = &directive.block {
                walk_global_block(&block.directives, collector);
            }
            continue;
        }
        if let Some(spec) = registry::directive(&directive.name) {
            if let Some(module) = spec.module {
                collector.record_spec(spec.name, DirectiveScope::Directive, spec.support, module);
            }
            if let Some(block) = &directive.block
                && matches!(
                    directive.name.as_str(),
                    "route" | "handle" | "handle_path" | "handle_errors"
                )
            {
                walk_site_block(&block.directives, collector);
            }
        } else if let Some(block) = &directive.block {
            walk_site_block(&block.directives, collector);
        }
    }
}

fn walk_global_block(directives: &[Directive], collector: &mut FindingCollector) {
    for sub in directives {
        if sub.name == "servers" {
            if let Some(block) = &sub.block {
                walk_global_block(&block.directives, collector);
            }
            continue;
        }
        if let Some(spec) = registry::global_option(&sub.name) {
            if let Some(module) = spec.module {
                collector.record_spec(
                    spec.name,
                    DirectiveScope::GlobalOption,
                    spec.support,
                    module,
                );
            }
        } else if let Some(spec) = registry::plugin_anywhere(&sub.name)
            && let Some(module) = spec.module
        {
            collector.record_spec(
                spec.name,
                DirectiveScope::GlobalOption,
                spec.support,
                module,
            );
        }

        match sub.name.as_str() {
            "trusted_proxies" if sub.args.first().map(String::as_str) == Some("cloudflare") => {
                if let Some(entry) = registry::sub_option("trusted_proxies cloudflare") {
                    collector.record(*entry);
                }
            }
            "filesystem" if sub.args.get(1).map(String::as_str) == Some("s3") => {
                if let Some(entry) = registry::sub_option("filesystem s3") {
                    collector.record(*entry);
                }
            }
            "storage" => match sub.args.first().map(String::as_str) {
                Some("s3") => {
                    if let Some(entry) = registry::sub_option("storage s3") {
                        collector.record(*entry);
                    }
                }
                Some("redis") => {
                    if let Some(entry) = registry::sub_option("storage redis") {
                        collector.record(*entry);
                    }
                }
                _ => {}
            },
            "dns" | "acme_dns" => {
                if let Some(entry) = dns_sub_option_key(sub.args.first().map(String::as_str))
                    .and_then(registry::sub_option)
                {
                    collector.record(*entry);
                }
            }
            "log" => {
                if let Some(block) = &sub.block {
                    walk_log_block(&block.directives, collector);
                }
            }
            _ => {}
        }
    }
}

fn walk_site_block(directives: &[Directive], collector: &mut FindingCollector) {
    for sub in directives {
        if sub.name.starts_with('@') {
            walk_matcher_definition(sub, collector);
            continue;
        }
        if let Some(spec) = registry::directive(&sub.name) {
            if let Some(module) = spec.module {
                collector.record_spec(spec.name, DirectiveScope::Directive, spec.support, module);
            }
        } else if let Some(spec) = registry::plugin_anywhere(&sub.name)
            && let Some(module) = spec.module
        {
            let scope = if registry::matcher(&sub.name).is_some() {
                DirectiveScope::Matcher
            } else if registry::global_option(&sub.name).is_some() {
                DirectiveScope::GlobalOption
            } else {
                DirectiveScope::Directive
            };
            collector.record_spec(spec.name, scope, spec.support, module);
        }

        match sub.name.as_str() {
            "route" | "handle" | "handle_path" | "handle_errors" => {
                if let Some(block) = &sub.block {
                    walk_site_block(&block.directives, collector);
                }
            }
            "intercept" | "reverse_proxy" => {
                if let Some(block) = &sub.block {
                    for inner in &block.directives {
                        if inner.name == "handle_response"
                            && let Some(hr_block) = &inner.block
                        {
                            walk_site_block(&hr_block.directives, collector);
                        }
                    }
                }
            }
            "tls" => {
                if let Some(block) = &sub.block {
                    for inner in &block.directives {
                        if inner.name == "dns"
                            && let Some(entry) =
                                dns_sub_option_key(inner.args.first().map(String::as_str))
                                    .and_then(registry::sub_option)
                        {
                            collector.record(*entry);
                        }
                    }
                }
            }
            "log" => {
                if let Some(block) = &sub.block {
                    walk_log_block(&block.directives, collector);
                }
            }
            _ => {}
        }
    }
}

/// 📡 Maps a configured DNS provider name onto its third-party Caddy registry
/// diagnostic key, returning `None` for Pingclair-native drivers with no Caddy
/// plugin counterpart (such as `dns exec`).
fn dns_sub_option_key(provider: Option<&str>) -> Option<&'static str> {
    match provider {
        Some("alidns") => Some("dns alidns"),
        Some("cloudflare") => Some("dns cloudflare"),
        Some("desec") => Some("dns desec"),
        Some("digitalocean") => Some("dns digitalocean"),
        Some("dnspod") => Some("dns dnspod"),
        Some("duckdns") => Some("dns duckdns"),
        Some("hetzner") => Some("dns hetzner"),
        Some("rfc2136") => Some("dns rfc2136"),
        Some("route53") => Some("dns route53"),
        Some("exec") => None,
        Some(_) => Some("dns <provider>"),
        None => None,
    }
}

fn walk_matcher_definition(d: &Directive, collector: &mut FindingCollector) {
    if let Some(block) = &d.block {
        for sub in &block.directives {
            walk_single_matcher(sub, collector);
        }
    } else if let Some(first) = d.args.first() {
        if first == "not" {
            if let Some(inner) = d.args.get(1) {
                record_matcher_name(inner, collector);
            }
        } else {
            record_matcher_name(first, collector);
        }
    }
}

fn walk_single_matcher(d: &Directive, collector: &mut FindingCollector) {
    if d.name == "not" {
        if let Some(block) = &d.block {
            for inner in &block.directives {
                walk_single_matcher(inner, collector);
            }
        } else if let Some(first) = d.args.first() {
            record_matcher_name(first, collector);
        }
        return;
    }

    record_matcher_name(&d.name, collector);
}

fn record_matcher_name(name: &str, collector: &mut FindingCollector) {
    if let Some(spec) = registry::matcher(name)
        .or_else(|| registry::plugin_anywhere(name))
        .or_else(|| registry::global_option(name))
        .or_else(|| registry::directive(name))
        && let Some(module) = spec.module
    {
        collector.record_spec(spec.name, DirectiveScope::Matcher, spec.support, module);
    }
}

fn is_transform_format(sub: &Directive) -> bool {
    let is_direct_transform = sub.args.first().map(String::as_str) == Some("transform");
    let is_wrapped_transform = sub.args.first().map(String::as_str) == Some("filter")
        && sub.block.as_ref().is_some_and(|block| {
            block.directives.iter().any(|inner| {
                inner.name == "wrap" && inner.args.first().map(String::as_str) == Some("transform")
            })
        });
    is_direct_transform || is_wrapped_transform
}

fn walk_log_block(directives: &[Directive], collector: &mut FindingCollector) {
    for sub in directives {
        if sub.name != "format" {
            continue;
        }
        if is_transform_format(sub)
            && let Some(entry) = registry::sub_option("format transform")
        {
            collector.record(*entry);
        }
    }
}

fn is_blocking_sub_option(key: &str) -> bool {
    registry::sub_option(key).is_some_and(|entry| entry.support == Support::Plugin)
}

fn is_blocking_global_option(name: &str) -> bool {
    if let Some(spec) = registry::global_option(name) {
        return spec.support == Support::Plugin;
    }
    registry::plugin_anywhere(name).is_some_and(|spec| spec.support == Support::Plugin)
}

fn is_blocking_site_directive(name: &str) -> bool {
    if let Some(spec) = registry::directive(name) {
        return spec.support == Support::Plugin;
    }
    registry::plugin_anywhere(name).is_some_and(|spec| spec.support == Support::Plugin)
}

fn is_blocking_matcher_name(name: &str) -> bool {
    registry::matcher(name)
        .or_else(|| registry::plugin_anywhere(name))
        .or_else(|| registry::global_option(name))
        .or_else(|| registry::directive(name))
        .is_some_and(|spec| spec.support == Support::Plugin)
}

fn strip_blocking_plugins_top_level(directives: &mut [Directive]) -> bool {
    let mut stripped = false;
    for directive in directives {
        if directive.name.is_empty() || directive.name == "global" || directive.name == "options" {
            if let Some(block) = &mut directive.block {
                stripped |= strip_blocking_plugins_global(&mut block.directives);
            }
        } else if let Some(block) = &mut directive.block {
            stripped |= strip_blocking_plugins_site(&mut block.directives);
        }
    }
    stripped
}

fn strip_blocking_plugins_global(directives: &mut Vec<Directive>) -> bool {
    let mut stripped = false;
    directives.retain_mut(|sub| {
        if sub.name == "servers" {
            if let Some(block) = &mut sub.block {
                stripped |= strip_blocking_plugins_global(&mut block.directives);
            }
            return true;
        }
        if is_blocking_global_option(&sub.name) {
            stripped = true;
            return false;
        }
        let drop_sub = match sub.name.as_str() {
            "trusted_proxies" if sub.args.first().map(String::as_str) == Some("cloudflare") => {
                is_blocking_sub_option("trusted_proxies cloudflare")
            }
            "filesystem" if sub.args.get(1).map(String::as_str) == Some("s3") => {
                is_blocking_sub_option("filesystem s3")
            }
            "storage" => match sub.args.first().map(String::as_str) {
                Some("s3") => is_blocking_sub_option("storage s3"),
                Some("redis") => is_blocking_sub_option("storage redis"),
                _ => false,
            },
            "dns" | "acme_dns" => dns_sub_option_key(sub.args.first().map(String::as_str))
                .is_some_and(is_blocking_sub_option),
            "log" => {
                if let Some(block) = &mut sub.block {
                    stripped |= strip_blocking_plugins_log(&mut block.directives);
                }
                false
            }
            _ => false,
        };
        if drop_sub {
            stripped = true;
            return false;
        }
        true
    });
    stripped
}

fn strip_blocking_plugins_site(directives: &mut Vec<Directive>) -> bool {
    let mut stripped = false;
    directives.retain_mut(|sub| {
        if sub.name.starts_with('@') {
            stripped |= strip_blocking_matcher_definition(sub);
            return true;
        }
        if is_blocking_site_directive(&sub.name) {
            stripped = true;
            return false;
        }
        match sub.name.as_str() {
            "route" | "handle" | "handle_path" => {
                if let Some(block) = &mut sub.block {
                    stripped |= strip_blocking_plugins_site(&mut block.directives);
                }
            }
            "handle_errors" => {
                if let Some(block) = &mut sub.block {
                    let inner_stripped = strip_blocking_plugins_site(&mut block.directives);
                    stripped |= inner_stripped;
                    // `adapt_handle_errors` refuses an empty block, so drop it only
                    // when stripping removed its last directive.
                    if inner_stripped && block.directives.is_empty() {
                        return false;
                    }
                }
            }
            "intercept" | "reverse_proxy" => {
                if let Some(block) = &mut sub.block {
                    block.directives.retain_mut(|inner| {
                        if inner.name == "handle_response"
                            && let Some(hr_block) = &mut inner.block
                        {
                            let inner_stripped =
                                strip_blocking_plugins_site(&mut hr_block.directives);
                            stripped |= inner_stripped;
                            // `parse_handle_response` refuses an empty block, so drop it only
                            // when stripping removed its last directive.
                            if inner_stripped && hr_block.directives.is_empty() {
                                return false;
                            }
                        }
                        true
                    });
                }
            }
            "tls" => {
                if let Some(block) = &mut sub.block {
                    block.directives.retain(|inner| {
                        if inner.name == "dns"
                            && dns_sub_option_key(inner.args.first().map(String::as_str))
                                .is_some_and(is_blocking_sub_option)
                        {
                            stripped = true;
                            return false;
                        }
                        true
                    });
                }
            }
            "log" => {
                if let Some(block) = &mut sub.block {
                    stripped |= strip_blocking_plugins_log(&mut block.directives);
                }
            }
            _ => {}
        }
        true
    });
    stripped
}

fn strip_blocking_matcher_definition(d: &mut Directive) -> bool {
    let mut stripped = false;
    if let Some(block) = &mut d.block {
        for sub in &mut block.directives {
            stripped |= strip_blocking_single_matcher(sub);
        }
    } else if let Some(first) = d.args.first().map(String::as_str) {
        if first == "not" {
            if d.args
                .get(1)
                .is_some_and(|inner| is_blocking_matcher_name(inner))
            {
                d.args = vec!["not".into(), "path".into(), STRIPPED_MATCHER_PATH.into()];
                d.tokens = TokenRun::synthetic();
                stripped = true;
            }
        } else if is_blocking_matcher_name(first) {
            d.args = vec!["path".into(), STRIPPED_MATCHER_PATH.into()];
            d.tokens = TokenRun::synthetic();
            stripped = true;
        }
    }
    stripped
}

fn strip_blocking_single_matcher(d: &mut Directive) -> bool {
    if d.name == "not" {
        if let Some(block) = &mut d.block {
            let mut stripped = false;
            for inner in &mut block.directives {
                stripped |= strip_blocking_single_matcher(inner);
            }
            return stripped;
        } else if d
            .args
            .first()
            .is_some_and(|inner| is_blocking_matcher_name(inner))
        {
            d.args = vec!["path".into(), STRIPPED_MATCHER_PATH.into()];
            d.tokens = TokenRun::synthetic();
            return true;
        }
        return false;
    }

    if is_blocking_matcher_name(&d.name) {
        d.name = "path".into();
        d.args = vec![STRIPPED_MATCHER_PATH.into()];
        d.block = None;
        d.tokens = TokenRun::synthetic();
        return true;
    }
    false
}

fn strip_blocking_plugins_log(directives: &mut Vec<Directive>) -> bool {
    let mut stripped = false;
    directives.retain(|sub| {
        if sub.name == "format"
            && is_transform_format(sub)
            && is_blocking_sub_option("format transform")
        {
            stripped = true;
            return false;
        }
        true
    });
    stripped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_collects_all_module_directives_across_all_four_statuses() {
        let source = r#"
{
    layer4 {
        :9443 {
            route {
                proxy 127.0.0.1:5432
            }
        }
    }
}

example.com {
    s3browser
    rate_limit 20 1m
    security {
        local identity store localdb
    }
    coraza_waf {
        load_owasp_crs
    }
    respond 200
}
"#;
        let report = report_source(source, None).expect("report parses");
        assert_eq!(report.total_occurrences(), 5);
        assert_eq!(report.native_count(), 3);
        assert_eq!(report.tracked_count(), 0);
        assert_eq!(report.out_of_process_count(), 1);
        assert_eq!(report.refused_count(), 1);
        assert_eq!(report.blocking_count(), 3);
        assert!(report.has_blockers());
        assert!(report.adapted.is_none());
        assert!(report.other_error.is_none());

        let rendered = report.render();
        assert!(rendered.contains("5 third-party module directive(s) found"));
        assert!(rendered.contains("3 native, 0 tracked, 1 out-of-process, 1 refused"));
        assert!(rendered.contains("github.com/mholt/caddy-l4"));
        assert!(rendered.contains("github.com/mholt/caddy-ratelimit"));
        assert!(rendered.contains("github.com/techknowlogick/caddy-s3browser"));
        assert!(rendered.contains("github.com/greenpau/caddy-security"));
        assert!(rendered.contains("github.com/corazawaf/coraza-caddy/v2"));
        assert!(rendered.contains("Refused:"));
        assert!(!rendered.contains("decided"));
        assert!(!rendered.contains("(#364)"));
        assert!(rendered.contains("Result: cannot adapt (3 unsupported"));
    }

    #[test]
    fn report_succeeds_when_only_native_modules_are_used() {
        let source = r#"
{
    layer4 {
        :9443 {
            route {
                proxy 127.0.0.1:5432
            }
        }
    }
}

example.com {
    rate_limit 10 1m
    replace "old" "new"
    respond "ok"
}
"#;
        let report = report_source(source, None).expect("report succeeds");
        assert_eq!(report.total_occurrences(), 3);
        assert_eq!(report.native_count(), 3);
        assert_eq!(report.blocking_count(), 0);
        assert!(!report.has_blockers());
        assert!(report.adapted.is_some());
        assert!(
            report
                .render()
                .contains("github.com/caddyserver/replace-response")
        );
        assert!(report.render().contains("Result: ready to adapt."));
    }

    #[test]
    fn report_blocks_when_native_alternative_requires_rewrite() {
        let source = "example.com {\n    expires 1h\n    respond \"ok\"\n}\n";
        let report = report_source(source, None).expect("report parses");
        assert_eq!(report.native_count(), 1);
        assert_eq!(report.blocking_count(), 1);
        assert!(report.has_blockers());
        assert!(report.adapted.is_none());
        let rendered = report.render();
        assert!(rendered.contains("Native alternative: rewrite `expires` to `header`"));
        assert!(rendered.contains("Result: cannot adapt (1 unsupported"));
    }

    #[test]
    fn report_expands_snippets_and_imports() {
        let dir = tempfile::tempdir().expect("tempdir");
        let snippet_file = dir.path().join("waf.conf");
        std::fs::write(&snippet_file, "coraza_waf {\n    load_owasp_crs\n}\n")
            .expect("write imported file");
        let main_file = dir.path().join("Caddyfile");
        let source = "example.com {\n    import ./waf.conf\n    respond \"ok\"\n}\n";
        std::fs::write(&main_file, source).expect("write main file");

        let report = report_source(source, Some(&main_file)).expect("report scans imports");
        assert_eq!(report.refused_count(), 1);
        assert!(report.render().contains("coraza_waf"));
    }

    #[test]
    fn report_walker_pins_every_documented_nested_scope() {
        let mmdb = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../pingclair-core/tests/fixtures/combined_primary.mmdb");
        let mmdb = mmdb.to_string_lossy();
        let source = format!(
            r#"
{{
    filesystem assets s3 my-bucket
    storage s3 certs
    dns ovh token
    geoip2 {{
        db_path "{mmdb}"
    }}
    servers :443 {{
        trusted_proxies cloudflare
    }}
    log access {{
        format transform "{{common_log}}"
    }}
}}

example.com {{
    tls {{
        dns cloudflare cf-token
    }}
    @geo {{
        not {{
            maxmind_geolocation {{
                db_path "{mmdb}"
                allow_countries US
            }}
        }}
    }}
    @inline {{
        not {{
            maxmind_geolocation {{
                db_path "{mmdb}"
                allow_countries US
            }}
        }}
    }}
    route {{
        handle @geo {{
            jwt {{
                jwks_url https://id.example.com/.well-known/jwks.json
                issuer https://id.example.com
                audience https://example.com
            }}
        }}
        handle_path /legacy/* {{
            replace "old" "new"
        }}
    }}
    handle_errors {{
        webhook
    }}
    reverse_proxy 127.0.0.1:8080 {{
        handle_response {{
            vulcain
        }}
    }}
    intercept {{
        @500 status 500
        handle_response @500 {{
            s3browser
        }}
    }}
    log {{
        format transform "{{common_log}}"
    }}
    respond @inline 403
}}
"#
        );
        let report = report_source(&source, None).expect("report walks every documented scope");
        let rendered = report.render();
        for expected in [
            "github.com/sagikazarmark/caddy-fs-s3",
            "github.com/ss098/certmagic-s3",
            "github.com/caddy-dns",
            "dns exec <command>",
            "github.com/WeidiDeng/caddy-cloudflare-ip",
            "github.com/caddyserver/transform-encoder",
            "github.com/caddy-dns/cloudflare",
            "github.com/zhangjiayin/caddy-geoip2",
            "github.com/porech/caddy-maxmind-geolocation",
            "github.com/ggicci/caddy-jwt",
            "github.com/caddyserver/replace-response",
            "github.com/WingLim/caddy-webhook",
            "github.com/dunglas/vulcain/caddy",
            "github.com/techknowlogick/caddy-s3browser",
        ] {
            assert!(
                rendered.contains(expected),
                "walker missed `{expected}` in report:\n{rendered}"
            );
        }
        // `log { format transform }` appears both globally and per-site.
        let transform = report
            .findings
            .iter()
            .find(|finding| finding.entry.name == "format transform")
            .expect("format transform recorded");
        assert_eq!(transform.occurrences, 2);
        assert!(report.other_error.is_none(), "{:?}", report.other_error);
        assert!(report.has_blockers());
    }

    #[test]
    fn format_filter_wrap_transform_is_reported() {
        let source = r#"
:80 {
    log {
        format filter {
            fields {
                user_agent delete
            }
            wrap transform "{common_log}"
        }
    }
    respond "ok" 200
}
"#;
        let report = report_source(source, None).expect("report wrapped transform");
        let rendered = report.render();
        assert!(
            rendered.contains("github.com/caddyserver/transform-encoder"),
            "expected wrapped format transform in report:\n{rendered}"
        );
    }

    #[test]
    fn report_surfaces_unknown_directive_after_blocking_plugin() {
        let source = r#"
example.com {
    coraza_waf {
        load_owasp_crs
    }
    totally_unknown_directive
    respond 200
}
"#;
        let report = report_source(source, None).expect("report parses");
        assert_eq!(report.refused_count(), 1);
        assert_eq!(report.blocking_count(), 1);
        assert!(report.adapted.is_none());
        let other_error = report
            .other_error
            .as_deref()
            .expect("unknown directive must still be reported");
        assert!(
            other_error.contains("totally_unknown_directive"),
            "unexpected other_error: {other_error}"
        );
        let rendered = report.render();
        assert!(rendered.contains("coraza_waf"), "{rendered}");
        assert!(rendered.contains("totally_unknown_directive"), "{rendered}");
        assert!(rendered.contains("also:"), "{rendered}");
    }

    #[test]
    fn report_surfaces_unknown_directive_after_global_and_matcher_plugins() {
        let source = r#"
{
    tailscale
    dns ovh token
}

example.com {
    @blocked {
        not {
            coraza_waf {
                load_owasp_crs
            }
        }
    }
    respond @blocked 403
    bogus_after_matcher
}
"#;
        let report = report_source(source, None).expect("report parses");
        assert_eq!(report.blocking_count(), 3);
        let other_error = report
            .other_error
            .as_deref()
            .expect("unknown directive after global and matcher plugins must be reported");
        assert!(
            other_error.contains("bogus_after_matcher"),
            "unexpected other_error: {other_error}"
        );
    }

    #[test]
    fn report_files_surfaces_unknown_directive_in_another_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let plugin_file = dir.path().join("01-plugin.Caddyfile");
        let typo_file = dir.path().join("02-typo.Caddyfile");
        std::fs::write(
            &plugin_file,
            "one.example.com {\n    s3browser\n    respond 200\n}\n",
        )
        .expect("write plugin file");
        std::fs::write(
            &typo_file,
            "two.example.com {\n    typo_directive_in_second_file\n    respond 200\n}\n",
        )
        .expect("write typo file");

        let report = report_files(&[plugin_file, typo_file]).expect("report_files succeeds");
        assert_eq!(report.native_count(), 1);
        assert_eq!(report.blocking_count(), 1);
        assert!(report.adapted.is_none());
        let other_error = report
            .other_error
            .as_deref()
            .expect("non-plugin error in second file must be reported");
        assert!(
            other_error.contains("typo_directive_in_second_file"),
            "unexpected other_error: {other_error}"
        );
    }

    #[test]
    fn report_surfaces_validate_config_error_behind_blocking_plugin() {
        let source = r#"
{
    geoip2 {
        db_path /nonexistent/pingclair-missing.mmdb
    }
}

example.com {
    coraza_waf {
        load_owasp_crs
    }
    respond 200
}
"#;
        let report = report_source(source, None).expect("report parses");
        assert_eq!(report.blocking_count(), 1);
        let other_error = report
            .other_error
            .as_deref()
            .expect("validate_config error behind blocking plugin must be reported");
        assert!(
            other_error.contains("pingclair-missing.mmdb"),
            "unexpected other_error: {other_error}"
        );
    }
}
