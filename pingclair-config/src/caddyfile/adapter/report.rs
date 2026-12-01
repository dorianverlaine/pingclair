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
//! 📌 This module reads [`super::registry`] directly rather than keeping a
//! second list of modules, so the report and `AdapterError` always agree.

use std::fmt::Write as _;
use std::path::Path;

use pingclair_core::config::PingclairConfig;

use super::registry::{self, DirectiveScope, ModuleStatus, PluginDiagnosticEntry};
use super::{collect_named_routes, collect_snippets, expand_named_routes, imports};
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

    /// Count of directives/options answered natively by this build.
    pub fn native_count(&self) -> usize {
        self.count_matching(|status| matches!(status, ModuleStatus::Native(_)))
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

    /// Count of module directives that block `adapt` (`Tracked`, `OutOfProcess`, `Refused`).
    pub fn blocking_count(&self) -> usize {
        self.tracked_count() + self.out_of_process_count() + self.refused_count()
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
                    ModuleStatus::Native(_) => "native",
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
                    ModuleStatus::Native(native) => {
                        format!("Native equivalent: `{native}` (accepted directly in this build).")
                    }
                    ModuleStatus::Tracked(issue) => {
                        format!("Tracked in #{issue}; not implemented yet.")
                    }
                    ModuleStatus::OutOfProcess(recipe) => recipe.to_string(),
                    ModuleStatus::Refused { reason, decided } => {
                        format!("Refused (decided {decided}): {reason}")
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
        module: registry::PluginModule,
    ) {
        self.record(PluginDiagnosticEntry {
            name,
            scope,
            module,
        });
    }
}

/// 🔎 Scans a parsed Pingclairfile source for third-party Caddy module usage.
fn scan_source_directives(
    source: &str,
    base: Option<&Path>,
    collector: &mut FindingCollector,
) -> Result<(), FullCompileError> {
    let directives = crate::caddyfile::parser::parse(source)
        .map_err(|error| FullCompileError::Analyze(error.into()))?;
    let (named, remaining) = collect_named_routes(directives)
        .map_err(|error| FullCompileError::Analyze(crate::AnalyzeError::Adapt(error)))?;
    let (mut snippets, remaining) = collect_snippets(remaining)
        .map_err(|error| FullCompileError::Analyze(crate::AnalyzeError::Adapt(error)))?;
    let mut context = imports::ImportContext::new(base);
    let expanded = imports::expand(remaining, &mut snippets, &mut context)
        .map_err(|error| FullCompileError::Analyze(crate::AnalyzeError::Adapt(error)))?;
    let expanded = expand_named_routes(expanded, &named, &mut Vec::new())
        .map_err(|error| FullCompileError::Analyze(crate::AnalyzeError::Adapt(error)))?;

    match super::coalesce_bare_single_site(expanded.clone()) {
        Ok(coalesced) => walk_top_level(&coalesced, collector),
        Err(_) => walk_uncoalesced(&expanded, collector),
    }
    Ok(())
}

/// 🔎 Builds a full diagnostic report for one in-memory or named Pingclairfile.
pub fn report_source(
    source: &str,
    name: Option<&Path>,
) -> Result<PluginDiagnosticReport, FullCompileError> {
    let mut collector = FindingCollector::default();
    let base = name.and_then(Path::parent);
    if let Err(error) = scan_source_directives(source, base, &mut collector) {
        return Err(wrap_in_file(name, error));
    }

    let (adapted, other_error) = match crate::compile_named(source, name) {
        Ok(config) => (Some(config), None),
        Err(error) if is_plugin_error(&error) => (None, None),
        Err(error) => (None, Some(error.to_string())),
    };

    Ok(PluginDiagnosticReport {
        findings: collector.findings,
        adapted,
        other_error,
    })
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
        if let Err(error) = scan_source_directives(&source, path.parent(), &mut collector) {
            return Err(wrap_in_file(Some(path), error));
        }
    }

    let (adapted, other_error) = match crate::compile_multiple_files(paths) {
        Ok(config) => (Some(config), None),
        Err(error) if is_plugin_error(&error) => (None, None),
        Err(error) => (None, Some(error.to_string())),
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
                collector.record_spec(spec.name, DirectiveScope::Directive, module);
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
                collector.record_spec(spec.name, DirectiveScope::GlobalOption, module);
            }
        } else if let Some(spec) = registry::plugin_anywhere(&sub.name)
            && let Some(module) = spec.module
        {
            collector.record_spec(spec.name, DirectiveScope::GlobalOption, module);
        }

        match sub.name.as_str() {
            "trusted_proxies" if sub.args.first().map(String::as_str) == Some("cloudflare") => {
                if let Some(entry) = registry::sub_option("trusted_proxies cloudflare") {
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
            "dns" | "acme_dns" if sub.args.first().map(String::as_str) == Some("cloudflare") => {
                if let Some(entry) = registry::sub_option("dns cloudflare") {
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
                collector.record_spec(spec.name, DirectiveScope::Directive, module);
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
            collector.record_spec(spec.name, scope, module);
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
                            && inner.args.first().map(String::as_str) == Some("cloudflare")
                            && let Some(entry) = registry::sub_option("dns cloudflare")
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

fn walk_matcher_definition(d: &Directive, collector: &mut FindingCollector) {
    if let Some(block) = &d.block {
        for sub in &block.directives {
            walk_single_matcher(sub, collector);
        }
    } else if let Some(first) = d.args.first() {
        record_matcher_name(first, collector);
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
    if let Some(spec) = registry::matcher(name).or_else(|| registry::plugin_anywhere(name))
        && let Some(module) = spec.module
    {
        collector.record_spec(spec.name, DirectiveScope::Matcher, module);
    }
}

fn walk_log_block(directives: &[Directive], collector: &mut FindingCollector) {
    for sub in directives {
        if sub.name == "format"
            && sub.args.first().map(String::as_str) == Some("transform")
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
    @blocked {
        maxmind_geolocation {
            db_path /var/lib/GeoIP/GeoLite2-Country.mmdb
            deny_countries KP
        }
    }
    rate_limit 20 1m
    security {
        local identity store localdb
    }
    coraza_waf {
        load_owasp_crs
    }
    respond @blocked 403
}
"#;
        let report = report_source(source, None).expect("report parses");
        assert_eq!(report.total_occurrences(), 5);
        assert_eq!(report.native_count(), 2);
        assert_eq!(report.tracked_count(), 1);
        assert_eq!(report.out_of_process_count(), 1);
        assert_eq!(report.refused_count(), 1);
        assert_eq!(report.blocking_count(), 3);
        assert!(report.has_blockers());
        assert!(report.adapted.is_none());
        assert!(report.other_error.is_none());

        let rendered = report.render();
        assert!(rendered.contains("5 third-party module directive(s) found"));
        assert!(rendered.contains("2 native, 1 tracked, 1 out-of-process, 1 refused"));
        assert!(rendered.contains("github.com/mholt/caddy-l4"));
        assert!(rendered.contains("github.com/mholt/caddy-ratelimit"));
        assert!(rendered.contains("github.com/porech/caddy-maxmind-geolocation"));
        assert!(rendered.contains("github.com/greenpau/caddy-security"));
        assert!(rendered.contains("github.com/corazawaf/coraza-caddy/v2"));
        assert!(rendered.contains("decided 2026-12-01"));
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
    respond "ok"
}
"#;
        let report = report_source(source, None).expect("report succeeds");
        assert_eq!(report.total_occurrences(), 2);
        assert_eq!(report.native_count(), 2);
        assert_eq!(report.blocking_count(), 0);
        assert!(!report.has_blockers());
        assert!(report.adapted.is_some());
        assert!(report.render().contains("Result: ready to adapt."));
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
}
