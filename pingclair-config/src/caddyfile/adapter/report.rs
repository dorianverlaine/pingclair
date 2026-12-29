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
use crate::caddyfile::parser::caddy_ast::Directive;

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
        Ok(coalesced) => match adapt_and_validate_coalesced(coalesced) {
            Ok(config) => (Some(config), None),
            Err(error) => {
                let error = wrap_in_file(name, error);
                classify_compile_error(error, &collector)
            }
        },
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
    let ast = super::adapt_coalesced(coalesced)
        .map_err(|error| FullCompileError::Analyze(crate::AnalyzeError::Adapt(error)))?;
    let analyzed = crate::caddyfile::parser::SemanticAnalyzer::new()
        .analyze(ast)
        .map_err(|error| FullCompileError::Analyze(crate::AnalyzeError::Semantic(error)))?;
    let config = crate::compile_ast(&analyzed)?;
    crate::compiler::validate_config(&config)?;
    Ok(config)
}

fn classify_compile_error(
    error: FullCompileError,
    collector: &FindingCollector,
) -> (Option<PingclairConfig>, Option<String>) {
    if is_plugin_error(&error) || is_covered_sub_option_error(&error, collector) {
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
        Err(error) => classify_compile_error(error, &collector),
    };

    Ok(PluginDiagnosticReport {
        findings: collector.findings,
        adapted,
        other_error,
    })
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

fn walk_log_block(directives: &[Directive], collector: &mut FindingCollector) {
    for sub in directives {
        if sub.name != "format" {
            continue;
        }
        let is_direct_transform = sub.args.first().map(String::as_str) == Some("transform");
        let is_wrapped_transform = sub.args.first().map(String::as_str) == Some("filter")
            && sub.block.as_ref().is_some_and(|block| {
                block.directives.iter().any(|inner| {
                    inner.name == "wrap"
                        && inner.args.first().map(String::as_str) == Some("transform")
                })
            });
        if (is_direct_transform || is_wrapped_transform)
            && let Some(entry) = registry::sub_option("format transform")
        {
            collector.record(*entry);
        }
    }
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
        let source = r#"
{
    filesystem assets s3 my-bucket
    storage s3 certs
    dns ovh token
    geoip2 {
        db_path /tmp/GeoLite2.mmdb
    }
    servers :443 {
        trusted_proxies cloudflare
    }
    log {
        format transform "{common_log}"
    }
}

example.com {
    tls {
        dns cloudflare cf-token
    }
    @geo {
        not {
            maxmind_geolocation {
                db_path /tmp/GeoLite2.mmdb
                allow_countries US
            }
        }
    }
    @inline {
        not {
            maxmind_geolocation {
                db_path /tmp/GeoLite2.mmdb
                allow_countries US
            }
        }
    }
    route {
        handle @geo {
            jwt {
                jwks_url https://id.example.com/.well-known/jwks.json
            }
        }
        handle_path /legacy/* {
            replace "old" "new"
        }
    }
    handle_errors {
        webhook
    }
    reverse_proxy 127.0.0.1:8080 {
        handle_response {
            vulcain
        }
    }
    intercept {
        @500 status 500
        handle_response @500 {
            s3browser
        }
    }
    log {
        format transform "{common_log}"
    }
    respond @inline 403
}
"#;
        let report = report_source(source, None).expect("report walks every documented scope");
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
}
