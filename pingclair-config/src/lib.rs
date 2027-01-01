// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧩 Pingclair configuration parser.
//!
//! This crate parses and compiles the Pingclair configuration DSL.
//!
//! # Example
//!
//! ```rust,ignore
//! use pingclair_config::compile;
//!
//! let source = r#"
//!     server "example.com" {
//!         listen: "http://127.0.0.1:8080";
//!         route {
//!             _ => {
//!                 proxy "http://localhost:3000"
//!             }
//!         }
//!     }
//! "#;
//!
//! let config = compile(source).unwrap();
//! ```

pub mod caddyfile;
pub mod compiler;
pub mod dns_providers;
mod domains;
mod header_fields;
mod https_port;
mod layer4;
mod layer4_dynamic;
mod retired_placeholders;
mod shared_ports;
mod typed_text;
mod underscore_headers;
mod upstream_weights;

pub use caddyfile::parser::{
    Ast, CompileError as AnalyzeError, LexError, ParseError, SemanticAnalyzer, SemanticError,
    Token, compile as parse_and_analyze, parse, tokenize,
};

pub use compiler::{CompileError, compile_ast};

use pingclair_core::config::PingclairConfig;
use std::path::Path;

/// Full compilation pipeline: source -> PingclairConfig
pub fn compile(source: &str) -> Result<PingclairConfig, FullCompileError> {
    compile_named(source, None)
}

/// 🧩 Adapts a Pingclairfile into the JSON document **without validating it**.
///
/// `compile` is adapt *plus* validation, which is the right answer for anything
/// about to run and the wrong one for a converter. A document can be
/// structurally sound and still name something this build cannot provision —
/// an unimplemented DNS provider, `metrics { otlp }` — and refusing it here
/// would make `adapt` answer a question nobody asked it. Upstream draws the
/// same line: `caddy adapt` converts, it does not validate.
///
/// `validate` and `run` still refuse those documents, because they are the
/// paths that have to honour them.
pub fn adapt(source: &str) -> Result<PingclairConfig, FullCompileError> {
    compile_named_with(source, None, false, true)
}

/// 🛡️ Adapts a Pingclairfile for untrusted/API callers without validating it.
///
/// Disables `{$ENV}` environment variable expansion and all filesystem
/// `import`s (both relative and absolute).
pub fn adapt_restricted(source: &str) -> Result<PingclairConfig, FullCompileError> {
    compile_named_with(source, None, false, false)
}

/// 🛡️ Compiles and validates a Pingclairfile for untrusted/API callers.
///
/// Disables `{$ENV}` environment variable expansion and all filesystem
/// `import`s (both relative and absolute).
pub fn compile_restricted(source: &str) -> Result<PingclairConfig, FullCompileError> {
    compile_named_with(source, None, true, false)
}

/// 📄 The same, for a file: `.json` is parsed, anything else is adapted.
pub fn adapt_file(path: impl AsRef<Path>) -> Result<PingclairConfig, FullCompileError> {
    compile_file_with(path.as_ref(), false)
}

/// 🗂️ The same, for a directory of configuration files.
///
/// Merging is not validation: the files are folded together exactly as `run`
/// would fold them, and the result is handed back unchecked.
pub fn adapt_directory(dir_path: impl AsRef<Path>) -> Result<PingclairConfig, FullCompileError> {
    let paths = configuration_paths(dir_path.as_ref())?;
    merge_files(&paths, false)
}

/// 📋 Generates a migration report for a Pingclairfile source, listing all
/// third-party Caddy module directives without stopping at the first error.
pub fn adapt_report(source: &str) -> Result<caddyfile::PluginDiagnosticReport, FullCompileError> {
    caddyfile::adapter::report::report_source(source, None)
}

/// 📋 Generates a migration report for a configuration file.
pub fn adapt_report_file(
    path: impl AsRef<Path>,
) -> Result<caddyfile::PluginDiagnosticReport, FullCompileError> {
    let path = path.as_ref();
    if path.extension().is_some_and(|ext| ext == "json") {
        let (adapted, other_error) = match compile_file(path) {
            Ok(config) => (Some(config), None),
            Err(error) => (None, Some(error.to_string())),
        };
        return Ok(caddyfile::PluginDiagnosticReport {
            findings: Vec::new(),
            adapted,
            other_error,
        });
    }
    let source = std::fs::read_to_string(path).map_err(|e| FullCompileError::Io(e.to_string()))?;
    caddyfile::adapter::report::report_source(&source, Some(path))
}

/// 📋 Generates a migration report across all configuration files in a directory.
pub fn adapt_report_directory(
    dir_path: impl AsRef<Path>,
) -> Result<caddyfile::PluginDiagnosticReport, FullCompileError> {
    let paths = configuration_paths(dir_path.as_ref())?;
    caddyfile::adapter::report::report_files(&paths)
}

/// 📍 Compiles a configuration, naming the file it came from in any error.
///
/// The name is only ever used for error messages. Without it the compiler can
/// report `line 9:3` and nothing more, which is unhelpful the moment a
/// configuration is split across a directory: the operator gets a line number
/// and has to guess which of six files it belongs to.
///
/// `None` means the source did not come from a file — a string built by a test,
/// or a body posted to the admin API — and the error then carries the position
/// alone rather than inventing a filename for it.
pub fn compile_named(
    source: &str,
    name: Option<&Path>,
) -> Result<PingclairConfig, FullCompileError> {
    compile_named_with(source, name, true, true)
}

/// 🔧 One implementation, two axes: `compile*` validates (`adapt*` does not),
/// and `allow_unrestricted` enables `{$ENV}` expansion and filesystem imports.
fn compile_named_with(
    source: &str,
    name: Option<&Path>,
    validate: bool,
    allow_unrestricted: bool,
) -> Result<PingclairConfig, FullCompileError> {
    // 🧩 Parse and analyze the human-readable configuration. The file's own
    // directory goes with it, because a relative `import` resolves against the
    // importing file rather than the working directory — a configuration that
    // works when started from its own directory and fails from anywhere else is
    // worse than one that never worked.
    let ast = if allow_unrestricted {
        caddyfile::parser::compile_from(source, name.and_then(|p| p.parent()))
    } else {
        caddyfile::parser::compile_restricted(source)
    }
    .map_err(|error| match name {
        Some(path) => FullCompileError::InFile {
            path: path.display().to_string(),
            source: Box::new(error.into()),
        },
        None => error.into(),
    })?;

    // 🏗️ Compile the typed tree and enforce cross-field invariants.
    let config = compile_ast(&ast)?;
    if validate {
        compiler::validate_config(&config)?;
    }

    Ok(config)
}

/// 📄 Loads and compiles a supported configuration file from a path.
pub fn compile_file(path: impl AsRef<Path>) -> Result<PingclairConfig, FullCompileError> {
    compile_file_with(path.as_ref(), true)
}

/// 🔧 The file loader behind both `compile_file` and `adapt_file`.
fn compile_file_with(path: &Path, validate: bool) -> Result<PingclairConfig, FullCompileError> {
    let source = std::fs::read_to_string(path).map_err(|e| FullCompileError::Io(e.to_string()))?;

    if path.extension().is_some_and(|ext| ext == "json") {
        let mut config: PingclairConfig = serde_json::from_str(&source)
            .map_err(|e| FullCompileError::Io(format!("JSON parse error: {e}")))?;
        compiler::normalize_global_options(&mut config);
        if validate {
            compiler::validate_config(&config)?;
        }
        Ok(config)
    } else {
        compile_named_with(&source, Some(path), validate, true)
    }
}

/// Load and merge multiple configuration files
///
/// 🗂️ **Validation runs on the merged result, not on each file.** A directory
/// configuration is one configuration split across files, so a file is not
/// required to be independently valid: a site in `10-site.pingclair` may
/// reference a log channel declared in `00-logging.pingclair`, and checking
/// them separately would reject that with an error naming the wrong file.
pub fn compile_multiple_files(
    paths: &[impl AsRef<Path>],
) -> Result<PingclairConfig, FullCompileError> {
    merge_files(paths, true)
}

/// 🔧 Folds several files into one document, validating only when asked.
fn merge_files(
    paths: &[impl AsRef<Path>],
    validate: bool,
) -> Result<PingclairConfig, FullCompileError> {
    let mut configs = Vec::with_capacity(paths.len());
    for path in paths {
        let source = std::fs::read_to_string(path.as_ref())
            .map_err(|e| FullCompileError::Io(e.to_string()))?;
        let config = compile_source_unvalidated(&source, path.as_ref())?;
        configs.push((path.as_ref().to_path_buf(), config));
    }
    merge_configs(configs, validate)
}

/// 🗂️ Merges already-compiled per-file configs into one document, validating
/// the combined result when requested. Shared by [`merge_files`] and
/// `adapt --report` directory scanning.
pub(crate) fn merge_configs(
    configs: Vec<(std::path::PathBuf, PingclairConfig)>,
    validate: bool,
) -> Result<PingclairConfig, FullCompileError> {
    let mut final_config = pingclair_core::config::PingclairConfig::default();
    let mut claims = GlobalClaims::default();

    for (path, config) in configs {
        final_config.debug = final_config.debug || config.debug;
        // 🌐 One socket may be served by one listener, no matter how many
        // files declare it: two sites on `:8080` in two files
        // would race for the same address, and the runtime can only bind one.
        // Merging them would mean deciding how the *options* of two blocks
        // combine, which nothing here knows how to do.
        let mut claimed_addresses = std::collections::HashSet::new();
        for server in &config.servers {
            for address in server.listen.iter().chain(&server.plaintext_listen) {
                // 📌 One address, claimed once: `plaintext_listen` repeats what
                // `listen` already said for a site that terminates no TLS.
                if !claimed_addresses.insert(address.clone()) {
                    continue;
                }
                claims.claim(
                    // 📌 Leaked on purpose: the claims map outlives the loop
                    // and the set is as small as the number of listeners.
                    Box::leak(format!("listener {address}").into_boxed_str()),
                    &path,
                )?;
            }
        }
        final_config.servers.extend(config.servers);
        final_config.layer4.extend(config.layer4);

        // 🗂️ Two admin listeners is not a shape the runtime has, so a second
        // file naming one is refused rather than quietly replacing the first.
        if let Some(admin) = config.admin {
            claims.claim("admin", &path)?;
            final_config.admin = Some(admin);
        }

        merge_globals(&mut final_config.global, config.global, &path, &mut claims)?;
        merge_logging(&mut final_config.logging, config.logging, &path)?;
    }

    // 🧭 A global option in one file must lower into a site in another; the
    // per-file work happens before the merge, so repeat it on the merged tree.
    compiler::normalize_global_options(&mut final_config);

    // 🛡️ One validation pass, on what the runtime will actually receive —
    // skipped when the caller is adapting rather than provisioning.
    if validate {
        compiler::validate_config(&final_config)?;
    }
    Ok(final_config)
}

/// 🧩 Compiles expanded and coalesced directives without whole-configuration
/// validation, for `adapt --report` directory retries.
pub(crate) fn compile_coalesced_unvalidated(
    coalesced: Vec<caddyfile::parser::caddy_ast::Directive>,
) -> Result<PingclairConfig, FullCompileError> {
    let ast = caddyfile::adapter::adapt_coalesced(coalesced)
        .map_err(|error| FullCompileError::Analyze(AnalyzeError::Adapt(error)))?;
    let analyzed = caddyfile::parser::SemanticAnalyzer::new()
        .analyze(ast)
        .map_err(|error| FullCompileError::Analyze(AnalyzeError::Semantic(error)))?;
    compile_ast(&analyzed).map_err(Into::into)
}

/// 🧩 Compiles one file without the whole-configuration checks.
///
/// Only for the directory path, where the checks belong on the merged result.
/// Everything else must keep using [`compile_file`].
pub(crate) fn compile_source_unvalidated(
    source: &str,
    path: &Path,
) -> Result<PingclairConfig, FullCompileError> {
    if path.extension().is_some_and(|ext| ext == "json") {
        let mut config: PingclairConfig = serde_json::from_str(source)
            .map_err(|e| FullCompileError::Io(format!("JSON parse error: {e}")))?;
        compiler::normalize_global_options(&mut config);
        Ok(config)
    } else {
        compile_named_with(source, Some(path), false, true)
    }
}

/// 🗂️ Folds one file's global options into the accumulated set.
///
/// **Every field is bound by name and there is no `..` rest pattern.** That is
/// deliberate and it is the whole design: adding a field to `GlobalConfig` now
/// fails to compile until someone writes down how it merges. The previous
/// version named a handful of fields by hand and silently dropped the other
/// nine — a `blocked_ips` list that blocked nothing, a `metrics` toggle that
/// did nothing, an `http_port` override ignored — while reporting success.
///
/// A comment asking the next developer to remember is not a mechanism. This is.
/// 🗂️ Which file set which global option.
///
/// 📌 "The last file wins" is invisible from either file: nothing in the one
/// being overridden says the other exists. A global option belongs to one file,
/// and a second file naming it is refused with both names — across files the
/// mistake is harder to see than it is inside one.
#[derive(Default)]
struct GlobalClaims {
    owners: std::collections::HashMap<&'static str, String>,
}

impl GlobalClaims {
    /// 🗂️ Records that `path` set `key`, or refuses if an earlier file did.
    fn claim(&mut self, key: &'static str, path: &Path) -> Result<(), FullCompileError> {
        if let Some(previous) = self.owners.get(key) {
            return Err(FullCompileError::Compile(pingclair_config_compile_error(
                format!(
                    "`{key}` is declared in more than one file ({previous} and {}); write it \
                     once, in the file that owns it",
                    path.display()
                ),
            )));
        }
        self.owners.insert(key, path.display().to_string());
        Ok(())
    }
}

fn merge_globals(
    into: &mut pingclair_core::config::GlobalConfig,
    from: pingclair_core::config::GlobalConfig,
    path: &Path,
    claims: &mut GlobalClaims,
) -> Result<(), FullCompileError> {
    let default = pingclair_core::config::GlobalConfig::default();
    let pingclair_core::config::GlobalConfig {
        email,
        storage_path,
        storage,
        cert_export_dir,
        pki,
        skip_install_trust,
        ocsp_stapling_off,
        dns,
        acme_dns,
        tls_resolvers,
        http_port,
        https_port,
        metrics,
        metrics_options,
        auto_https,
        allow_empty,
        local_certs,
        blocked_ips,
        trusted_proxies,
        trusted_proxy_sources,
        client_ip_headers,
        expected_underscore_headers,
        listener_options,
        upstream_keepalive_pool_size,
        http3,
        worker_threads,
        dns_refresh_secs,
        grace_period_secs,
        renewal_window_ratio,
        default_bind,
        acme_ca,
        acme_eab,
        acme_ca_root,
        preferred_chains,
        geoip2,
        filesystems,
    } = from;

    // 📝 Scalars: a file that said something overrides one that did not. The
    // comparison against the default is how "said something" is detected for
    // the fields that are not `Option`.
    if email.is_some() {
        claims.claim("email", path)?;
        into.email = email;
    }
    if storage_path.is_some() {
        claims.claim("storage", path)?;
        into.storage_path = storage_path;
    }
    if storage.is_some() {
        claims.claim("storage", path)?;
        into.storage = storage;
    }
    if cert_export_dir.is_some() {
        claims.claim("cert_export_dir", path)?;
        into.cert_export_dir = cert_export_dir;
    }
    if !pki.is_empty() {
        claims.claim("pki", path)?;
        into.pki = pki;
    }
    if skip_install_trust {
        claims.claim("skip_install_trust", path)?;
        into.skip_install_trust = true;
    }
    if ocsp_stapling_off {
        claims.claim("ocsp_stapling_off", path)?;
        into.ocsp_stapling_off = true;
    }
    if dns.is_some() {
        claims.claim("dns", path)?;
        into.dns = dns;
    }
    if acme_dns.is_some() {
        claims.claim("acme_dns", path)?;
        into.acme_dns = acme_dns;
    }
    if !tls_resolvers.is_empty() {
        claims.claim("tls_resolvers", path)?;
        into.tls_resolvers = tls_resolvers;
    }
    if renewal_window_ratio.is_some() {
        claims.claim("renewal_window_ratio", path)?;
        into.renewal_window_ratio = renewal_window_ratio;
    }
    if !default_bind.is_empty() {
        claims.claim("default_bind", path)?;
        into.default_bind = default_bind;
    }
    if acme_ca.is_some() {
        claims.claim("acme_ca", path)?;
        into.acme_ca = acme_ca;
    }
    if acme_eab.is_some() {
        claims.claim("acme_eab", path)?;
        into.acme_eab = acme_eab;
    }
    if acme_ca_root.is_some() {
        claims.claim("acme_ca_root", path)?;
        into.acme_ca_root = acme_ca_root;
    }
    if preferred_chains.is_some() {
        claims.claim("preferred_chains", path)?;
        into.preferred_chains = preferred_chains;
    }
    if geoip2.is_some() {
        claims.claim("geoip2", path)?;
        into.geoip2 = geoip2;
    }
    if http_port != default.http_port {
        claims.claim("http_port", path)?;
        into.http_port = http_port;
    }
    if https_port != default.https_port {
        claims.claim("https_port", path)?;
        into.https_port = https_port;
    }
    if metrics != default.metrics {
        claims.claim("metrics", path)?;
        into.metrics = metrics;
    }
    // 📊 Merged rather than overridden, for the same reason two `metrics`
    // blocks in one file merge: each imported file states what *it* needs
    // observed, and a later file that happens not to mention `per_host` is not
    // asking for it to be switched off.
    into.metrics_options.merge(&metrics_options);
    if auto_https != default.auto_https {
        claims.claim("auto_https", path)?;
        into.auto_https = auto_https;
    }
    // 🚫 A deliberate empty configuration is a whole-document choice, so any
    // file saying so applies to the merged result rather than being lost when
    // that file contributed no site.
    if allow_empty {
        claims.claim("allow_empty", path)?;
        into.allow_empty = true;
    }
    if local_certs != default.local_certs {
        claims.claim("local_certs", path)?;
        into.local_certs = local_certs;
    }
    if upstream_keepalive_pool_size.is_some() {
        claims.claim("upstream_keepalive_pool_size", path)?;
        into.upstream_keepalive_pool_size = upstream_keepalive_pool_size;
    }
    if worker_threads.is_some() {
        claims.claim("worker_threads", path)?;
        into.worker_threads = worker_threads;
    }
    if dns_refresh_secs != default.dns_refresh_secs {
        claims.claim("dns_refresh_secs", path)?;
        into.dns_refresh_secs = dns_refresh_secs;
    }
    // 🚰 `None` means "wait forever", so it is a real choice rather than an
    // absent one — but a file that stays silent still must not overwrite a
    // bound that another file set.
    if grace_period_secs.is_some() {
        claims.claim("grace_period_secs", path)?;
        into.grace_period_secs = grace_period_secs;
    }

    // 🛡️ A restriction wins over permission. `protocols h1 h2` in any file
    // disables HTTP/3 for the whole configuration, because the operator asking
    // for a protocol to be off in one file and getting it on is the failure
    // that matters; the reverse is merely surprising.
    if !http3 {
        into.http3 = false;
    }

    // 🛡️ An ordered list, so it cannot accumulate the way the network lists
    // below do: two files naming different headers would produce an order
    // neither wrote. The second file to state one is refused instead.
    if !client_ip_headers.is_empty() {
        if !into.client_ip_headers.is_empty() && into.client_ip_headers != client_ip_headers {
            claims.claim("client_ip_headers", path)?;
        }
        into.client_ip_headers = client_ip_headers;
    }
    if !expected_underscore_headers.is_empty() {
        if !into.expected_underscore_headers.is_empty()
            && into.expected_underscore_headers != expected_underscore_headers
        {
            return Err(FullCompileError::Compile(pingclair_config_compile_error(
                format!(
                    "`expected_underscore_headers` is set differently in more than one file (seen again in {})",
                    path.display()
                ),
            )));
        }
        into.expected_underscore_headers = expected_underscore_headers;
    }

    // 🧭 One listener's options per address, accumulated like the channels in
    // `merge_logging`. An address declared in two files is refused for the same
    // reason it is refused twice in one file: the second declaration would
    // silently win and the first one's settings would vanish.
    for (address, options) in listener_options {
        if into.listener_options.contains_key(&address) {
            return Err(FullCompileError::Compile(pingclair_config_compile_error(
                format!(
                    "`servers {address} {{ … }}` is declared in more than one file (seen again \
                     in {})",
                    path.display()
                ),
            )));
        }
        into.listener_options.insert(address, options);
    }

    for (name, backend) in filesystems {
        if into.filesystems.contains_key(&name) {
            return Err(FullCompileError::Compile(pingclair_config_compile_error(
                format!(
                    "filesystem `{name}` is declared in more than one file (seen again in {})",
                    path.display()
                ),
            )));
        }
        into.filesystems.insert(name, backend);
    }

    // 🧩 Lists accumulate rather than replace. Two files each adding blocked
    // ranges must end up blocking both sets — last-one-wins would turn a split
    // configuration into a blocklist that silently forgot half its entries.
    into.blocked_ips.extend(blocked_ips);
    into.trusted_proxies.extend(trusted_proxies);
    into.blocked_ips.dedup();
    into.trusted_proxies.dedup();
    for source in trusted_proxy_sources {
        if !into.trusted_proxy_sources.contains(&source) {
            into.trusted_proxy_sources.push(source);
        }
    }
    Ok(())
}

/// 🪵 Folds one file's logging configuration into the accumulated set.
///
/// Channels accumulate; a name declared in two files is refused for the same
/// reason it is refused twice in one file — the second declaration would
/// silently win and the first output would vanish, and across files that is
/// even harder to see.
fn merge_logging(
    into: &mut pingclair_core::config::LoggingConfig,
    from: pingclair_core::config::LoggingConfig,
    path: &Path,
) -> Result<(), FullCompileError> {
    let pingclair_core::config::LoggingConfig { channels, default } = from;

    for (name, channel) in channels {
        if into.channels.contains_key(&name) {
            return Err(FullCompileError::Compile(pingclair_config_compile_error(
                format!(
                    "log channel `{name}` is declared in more than one file (seen again in {})",
                    path.display()
                ),
            )));
        }
        into.channels.insert(name, channel);
    }
    if let Some(default) = default {
        if into.default.is_some() {
            return Err(FullCompileError::Compile(pingclair_config_compile_error(
                "the default logger is declared more than once across merged files".to_string(),
            )));
        }
        into.default = Some(default);
    }
    Ok(())
}

/// 🧾 Builds a compile error carrying a plain message.
fn pingclair_config_compile_error(message: String) -> crate::compiler::CompileError {
    crate::compiler::CompileError::InvalidServer { message }
}

/// Load and merge configuration from directory (all .pingclair files)
pub fn compile_directory(dir_path: impl AsRef<Path>) -> Result<PingclairConfig, FullCompileError> {
    let paths = configuration_paths(dir_path.as_ref())?;
    compile_multiple_files(&paths)
}

/// 🗂️ Every configuration file a directory holds, in load order.
///
/// Shared by `compile_directory` and `adapt_directory`, so a converter and the
/// server agree about which files a directory configuration is.
fn configuration_paths(dir_path: &Path) -> Result<Vec<std::path::PathBuf>, FullCompileError> {
    use std::ffi::OsStr;
    use std::fs;

    let mut config_paths = Vec::new();
    for entry in fs::read_dir(dir_path).map_err(|e| FullCompileError::Io(e.to_string()))? {
        let entry = entry.map_err(|e| FullCompileError::Io(e.to_string()))?;
        let path = entry.path();

        if path.extension() == Some(OsStr::new("pingclair"))
            || path.extension() == Some(OsStr::new("caddyfile"))
            || path.extension() == Some(OsStr::new("json"))
            || path.file_stem() == Some(OsStr::new("Pingclairfile"))
            || path.file_stem() == Some(OsStr::new("Caddyfile"))
        {
            config_paths.push(path);
        }
    }

    // Sort paths to ensure consistent loading order
    config_paths.sort();
    Ok(config_paths)
}

/// Full compilation error
#[derive(Debug, thiserror::Error)]
pub enum FullCompileError {
    #[error("IO error: {0}")]
    Io(String),

    #[error("Parse/analyze error: {0}")]
    Analyze(#[from] AnalyzeError),

    #[error("Compile error: {0}")]
    Compile(#[from] CompileError),

    // 📍 Wraps another failure with the file it came from, so a directory
    // configuration says *which* file the line number belongs to.
    #[error("{path}: {source}")]
    InFile {
        path: String,
        source: Box<FullCompileError>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingclair_core::config::{HandlerConfig, LogFormat, LogOutput, Matcher, RetryPredicate};

    /// 🚫 A document this build cannot provision fails `validate`, and `adapt`
    /// still converts it.
    ///
    /// The refusal used to happen only at startup, so `pingclair validate`
    /// happily accepted a configuration the server would refuse to run with.
    /// Moving it into `validate_config` puts it where every configuring path
    /// meets — which is only possible because `adapt` no longer validates.
    #[test]
    fn unimplemented_provisioning_fails_validation_not_adaptation() {
        for source in [
            // 📡 Unimplemented DNS providers fail validation until added or delegated to `dns exec`.
            "example.com {\n\ttls {\n\t\tauto\n\t\tdns ovh token\n\t}\n}",
            // 📊 And there is no OTLP exporter behind the switch.
            "{\n\tmetrics {\n\t\totlp\n\t}\n}\nexample.com {\n\trespond \"ok\"\n}",
        ] {
            assert!(
                adapt(source).is_ok(),
                "`adapt` converts a document it cannot provision: {source}"
            );
            let error = compile(source).expect_err("`compile` must refuse it");
            assert!(
                error.to_string().contains("cloudflare") || error.to_string().contains("OTLP"),
                "the refusal has to say what is missing: {error}"
            );
        }
    }

    /// 📡 The three providers this build ships are accepted; a provider named
    /// with too few arguments is refused before startup.
    ///
    /// 📌 The second half is the one that saves an operator a restart loop: a
    /// `dns alidns <id>` line is structurally valid, and without this check the
    /// refusal would arrive when the first certificate is ordered.
    #[test]
    fn the_shipped_dns_providers_are_accepted_and_incomplete_ones_are_refused() {
        for source in [
            "example.com {
	tls {
		dns alidns access-key-id access-key-secret
	}
}",
            "example.com {
	tls {
		dns dnspod secret-id secret-key
	}
}",
        ] {
            assert!(compile(source).is_ok(), "{source}");
        }

        for source in [
            "example.com {
	tls {
		dns alidns only-the-id
	}
}",
            "example.com {
	tls {
		dns dnspod only-the-id
	}
}",
        ] {
            let error = compile(source).expect_err("the credential pair is required");
            let message = error.to_string();
            // 🧾 The message names the arguments the provider takes, so an
            // operator is told which credential is missing rather than only that
            // the count is wrong.
            assert!(
                message.contains("missing a credential") && message.contains("and got 1"),
                "the refusal has to name the missing credential: {message}"
            );
        }
    }

    /// 📡 The count is exact, and every argument has to be a credential.
    ///
    /// 📌 Only a count that was too *small* used to be refused, so
    /// `dns alidns id secret ignored-extra` loaded with the extra word dropped —
    /// an operator told nothing about a configuration that reads as if it does
    /// something it does not. A blank credential was refused only when the
    /// provider was built, which is minutes later at the first certificate order.
    #[test]
    fn a_dns_provider_is_refused_for_a_stray_argument_or_a_blank_credential() {
        let cases = [
            (
                "example.com {
	tls {
		dns alidns id secret ignored-extra
	}
}",
                "every extra argument",
            ),
            (
                "example.com {
	tls {
		dns cloudflare token another-token
	}
}",
                "the extra token",
            ),
            (
                "example.com {
	tls {
		dns cloudflare
	}
}",
                "the missing token",
            ),
            (
                "example.com {
	tls {
		dns alidns \"\" secret
	}
}",
                "the empty AccessKey ID",
            ),
            (
                "example.com {
	tls {
		dns dnspod id \"   \"
	}
}",
                "the blank SecretKey",
            ),
        ];
        for (source, reason) in cases {
            let error = compile(source).expect_err(reason);
            assert!(
                error.to_string().contains("DNS provider"),
                "{reason} must be refused by the shared validation: {error}"
            );
        }
    }

    /// 🧩 `adapt` converts; `compile` also validates.
    ///
    /// The distinction is the point. A document can be structurally sound and
    /// still name something this build cannot provision — an unimplemented DNS
    /// provider, `metrics { otlp }` — and a converter that refused it would be
    /// answering a question nobody asked it. Upstream draws the line in the
    /// same place: `caddy adapt` does not validate.
    #[test]
    fn adapt_converts_what_compile_refuses() {
        // 🔢 A retry bound the runtime will not honour: the adapter and the
        // compiler accept it, `validate_config` refuses it.
        let source = "example.com {\n\treverse_proxy 127.0.0.1:9000 {\n\t\tretry {\n\t\t\tmax_attempts 99\n\t\t}\n\t}\n}";

        let adapted = adapt(source).expect("adapt must convert it");
        assert_eq!(adapted.servers.len(), 1);
        assert!(
            compile(source).is_err(),
            "compile must still refuse what the runtime cannot honour"
        );
    }

    #[test]
    fn test_full_compile() {
        let source = r#"
            example.com {
                listen :8080
                
                reverse_proxy localhost:3000
                
                respond 404 "Not Found"
            }
        "#;

        let config = compile(source).unwrap();
        assert_eq!(config.servers.len(), 1);
        assert_eq!(config.servers[0].name, Some("example.com".to_string()));
        // Note: reverse_proxy and respond are grouped into a single default route (Pipeline)
        assert_eq!(config.servers[0].routes.len(), 1);
    }

    #[test]
    fn test_named_site_address_compiles_to_wildcard_listen() {
        // `bench.local:8080` must compile to a wildcard bind + hostname-based
        // vhost, not a literal `bench.local:8080` bind (which crashed startup
        // unless the name resolved to a local interface).
        let source = r#"
            bench.local:8080 {
                respond "OK"
            }
        "#;

        let config = compile(source).unwrap();
        assert_eq!(config.servers.len(), 1);
        assert_eq!(config.servers[0].name, Some("bench.local".to_string()));
        assert_eq!(config.servers[0].listen, vec!["[::]:8080".to_string()]);
    }

    #[test]
    fn test_compile_complex() {
        let source = r#"
            global {
                protocols H1 H2
                debug
            }

            ai.408timeout.com {
                listen :20615
                bind 127.0.0.1
                compress Gzip
                
                reverse_proxy http://127.0.0.1:3210
            }
        "#;

        let config = compile(source).unwrap();
        assert_eq!(config.servers.len(), 1);
        assert_eq!(config.servers[0].routes.len(), 1);
    }

    #[test]
    fn resource_limits_and_upstream_timeout_phases_compile() {
        let source = r#"
            :8080 {
                limits {
                    header_timeout 2s
                    body_timeout 3s
                    idle_timeout 4s
                    request_timeout 5s
                    max_headers 40
                    max_header_bytes 8192
                    max_connections 64
                    upload_bytes_per_sec 1000
                    download_bytes_per_sec 2000
                    long_connections {
                        idle_timeout 10m
                        request_timeout off
                    }
                }
                reverse_proxy 127.0.0.1:9000 {
                    retry {
                        max_attempts 4
                        total_timeout 2s
                        backoff 50ms
                        status_codes 429 502 503 504
                        methods GET HEAD PUT
                    }
                    overload {
                        max_in_flight 32
                        max_pending 8
                        pending_timeout 75ms
                        upstream_max_connections 16
                    }
                    circuit_breaker {
                        consecutive_failures 3
                        error_rate_percent 50
                        minimum_requests 4
                        window_requests 10
                        open_for 2s
                        half_open_requests 2
                        failure_statuses 429 502 503 504
                    }
                    transport http {
                        connect_timeout 100ms
                        first_byte_timeout 200ms
                        between_reads_timeout 300ms
                        write_timeout 400ms
                    }
                }
            }
        "#;

        let config = compile(source).expect("resource limits compile");
        let server = &config.servers[0];
        assert_eq!(server.limits.header_timeout_ms, Some(2_000));
        assert_eq!(server.limits.body_timeout_ms, Some(3_000));
        assert_eq!(server.limits.max_header_count, Some(40));
        assert_eq!(server.limits.max_header_bytes, Some(8_192));
        assert_eq!(server.limits.max_connections, Some(64));
        assert_eq!(
            server.limits.long_connections.idle_timeout_ms,
            Some(600_000)
        );
        assert_eq!(server.limits.long_connections.request_timeout_ms, Some(0));
        let HandlerConfig::ReverseProxy(proxy) = &server.routes[0].handler else {
            panic!("expected reverse proxy");
        };
        assert_eq!(proxy.connect_timeout, Some(100));
        assert_eq!(proxy.first_byte_timeout, Some(200));
        assert_eq!(proxy.between_reads_timeout, Some(300));
        assert_eq!(proxy.write_timeout, Some(400));
        assert_eq!(proxy.retry.max_attempts, 4);
        assert_eq!(proxy.retry.total_timeout_ms, Some(2_000));
        assert_eq!(proxy.retry.backoff_ms, 50);
        // 🔄 The flat `retry` block is translated into one predicate at load:
        // status **and** method, which is what those two lines used to mean.
        assert_eq!(
            proxy.retry.retry_match,
            vec![RetryPredicate::All {
                of: vec![
                    RetryPredicate::Status {
                        any_of: vec![429, 502, 503, 504],
                    },
                    RetryPredicate::Method {
                        any_of: vec!["GET".to_string(), "HEAD".to_string(), "PUT".to_string()],
                    },
                ],
            }]
        );
        assert_eq!(proxy.overload.max_in_flight, Some(32));
        assert_eq!(proxy.overload.max_pending, 8);
        assert_eq!(proxy.overload.pending_timeout_ms, 75);
        assert_eq!(proxy.overload.upstream_max_connections, Some(16));
        assert_eq!(proxy.circuit_breaker.consecutive_failures, Some(3));
        assert_eq!(proxy.circuit_breaker.error_rate_percent, Some(50));
        assert_eq!(proxy.circuit_breaker.minimum_requests, 4);
        assert_eq!(proxy.circuit_breaker.window_requests, 10);
        assert_eq!(proxy.circuit_breaker.open_duration_ms, 2_000);
        assert_eq!(proxy.circuit_breaker.half_open_requests, 2);
        assert_eq!(
            proxy.circuit_breaker.failure_statuses,
            vec![429, 502, 503, 504]
        );
    }

    #[test]
    fn resource_limit_typos_and_invalid_durations_fail_closed() {
        for source in [
            ":8080 { limits { max_conections 4 } respond \"ok\" }",
            ":8080 { limits { header_timeout nope } respond \"ok\" }",
            ":8080 { limits { max_headers 0 } respond \"ok\" }",
            ":8080 { limits { request_timeout 18446744073709551615m } respond \"ok\" }",
            ":8080 { reverse_proxy 127.0.0.1:9000 { transport http { first_byte_timeout nope } } }",
            ":8080 { reverse_proxy 127.0.0.1:9000 { retry { max_attempts 17 } } }",
            ":8080 { reverse_proxy 127.0.0.1:9000 { retry { methods POST POST } } }",
            ":8080 { reverse_proxy 127.0.0.1:9000 { retry { methods GET GET } } }",
            ":8080 { reverse_proxy 127.0.0.1:9000 { retry { status_codes 200 } } }",
            ":8080 { reverse_proxy 127.0.0.1:9000 { retry { status_codes 503 503 } } }",
            ":8080 { reverse_proxy 127.0.0.1:9000 { retry { total_timeout 10ms backoff 10ms } } }",
            ":8080 { reverse_proxy 127.0.0.1:9000 { retry { statu_codes 503 } } }",
            ":8080 { reverse_proxy 127.0.0.1:9000 { overload { max_pending 2 } } }",
            ":8080 { reverse_proxy 127.0.0.1:9000 { overload { max_in_flight 1 max_pending 1 pending_timeout 0ms } } }",
            ":8080 { reverse_proxy 127.0.0.1:9000 { overload { max_in_flight 0 } } }",
            ":8080 { reverse_proxy 127.0.0.1:9000 { overload { pending_timeout 1s } } }",
            ":8080 { reverse_proxy 127.0.0.1:9000 { overload { max_in_filght 1 } } }",
            ":8080 { reverse_proxy 127.0.0.1:9000 { circuit_breaker { open_for 1s } } }",
            ":8080 { reverse_proxy 127.0.0.1:9000 { circuit_breaker { error_rate_percent 101 } } }",
            ":8080 { reverse_proxy 127.0.0.1:9000 { circuit_breaker { consecutive_failures 2 minimum_requests 5 window_requests 4 } } }",
            ":8080 { reverse_proxy 127.0.0.1:9000 { circuit_breaker { consecutive_failures 2 failure_statuses 200 } } }",
            ":8080 { reverse_proxy 127.0.0.1:9000 { circuit_breaker { consecutive_failures 2 failure_statuses 503 503 } } }",
            ":8080 { reverse_proxy 127.0.0.1:9000 { circuit_breaker { consecuitive_failures 2 } } }",
        ] {
            assert!(compile(source).is_err(), "{source} must fail");
        }
    }

    #[test]
    fn legacy_json_keeps_connect_only_retry_and_unsafe_json_fails_closed() {
        let legacy_source = serde_json::json!({
            "servers": [{
                "listen": ["127.0.0.1:8080"],
                "routes": [{
                    "path": "/*",
                    "handler": {
                        "type": "reverse_proxy",
                        "upstreams": ["127.0.0.1:9000"]
                    }
                }]
            }]
        });
        let legacy: PingclairConfig = serde_json::from_value(legacy_source.clone()).unwrap();
        compiler::validate_config(&legacy).unwrap();
        let HandlerConfig::ReverseProxy(proxy) = &legacy.servers[0].routes[0].handler else {
            panic!("expected reverse proxy");
        };
        assert_eq!(proxy.retry.max_attempts, 16);
        assert!(proxy.retry.retry_match.is_empty());
        assert_eq!(
            *proxy.overload,
            pingclair_core::config::OverloadConfig::default()
        );
        assert_eq!(
            *proxy.circuit_breaker,
            pingclair_core::config::CircuitBreakerConfig::default()
        );

        let mut unsafe_source = legacy_source.clone();
        unsafe_source["servers"][0]["routes"][0]["handler"]["retry"] = serde_json::json!({
            "max_attempts": 2,
            "status_codes": [503],
            "methods": []
        });
        let unsafe_config: PingclairConfig = serde_json::from_value(unsafe_source).unwrap();
        assert!(compiler::validate_config(&unsafe_config).is_err());

        let mut unsafe_overload = legacy_source.clone();
        unsafe_overload["servers"][0]["routes"][0]["handler"]["overload"] =
            serde_json::json!({ "max_pending": 1 });
        let unsafe_config: PingclairConfig = serde_json::from_value(unsafe_overload).unwrap();
        assert!(compiler::validate_config(&unsafe_config).is_err());

        let mut unsafe_breaker = legacy_source;
        unsafe_breaker["servers"][0]["routes"][0]["handler"]["circuit_breaker"] =
            serde_json::json!({ "consecutive_failures": 0 });
        let unsafe_config: PingclairConfig = serde_json::from_value(unsafe_breaker).unwrap();
        assert!(compiler::validate_config(&unsafe_config).is_err());
    }

    #[test]
    fn upstream_tls_compiles_from_the_dsl_into_the_route_handler() {
        // Setup scenarios
        let source = r#"
            :8080 {
                reverse_proxy https://backend.internal:8443 {
                    transport http {
                        tls_server_name origin.internal
                        tls_trusted_ca_certs /etc/pingclair/internal-ca.pem
                        tls_client_auth /etc/pingclair/client.crt /etc/pingclair/client.key
                    }
                }
            }
        "#;

        // Verification
        let config = compile(source).expect("upstream tls compiles");
        let HandlerConfig::ReverseProxy(proxy) = &config.servers[0].routes[0].handler else {
            panic!("expected reverse proxy");
        };
        assert_eq!(
            proxy.upstream_tls.server_name.as_deref(),
            Some("origin.internal")
        );
        assert_eq!(
            proxy.upstream_tls.trusted_ca_certs,
            vec!["/etc/pingclair/internal-ca.pem"]
        );
        assert_eq!(
            proxy.upstream_tls.client_identity().expect("complete pair"),
            Some(("/etc/pingclair/client.crt", "/etc/pingclair/client.key"))
        );
        assert!(!proxy.upstream_tls.insecure_skip_verify);
    }

    #[test]
    fn a_route_without_a_tls_block_carries_the_verifying_default() {
        // Setup scenarios
        let config =
            compile(":8080 {\n    reverse_proxy https://backend:8443\n}").expect("compiles");

        // Verification
        let HandlerConfig::ReverseProxy(proxy) = &config.servers[0].routes[0].handler else {
            panic!("expected reverse proxy");
        };
        assert!(
            !proxy.upstream_tls.is_customized(),
            "an untouched route must not carry any TLS customisation"
        );
        assert!(
            !proxy.upstream_tls.insecure_skip_verify,
            "verification must never be off by default"
        );
    }

    #[test]
    fn contradictory_upstream_tls_fails_closed_in_the_dsl() {
        for source in [
            ":8080 { reverse_proxy https://b:8443 { transport http { tls_client_auth /a.crt } } }",
            ":8080 { reverse_proxy https://b:8443 { transport http { tls_client_auth /a.crt /a.key /extra } } }",
            ":8080 { reverse_proxy https://b:8443 { transport http { tls_trusted_ca_certs } } }",
            ":8080 { reverse_proxy https://b:8443 { transport http { tls_server_name } } }",
            ":8080 { reverse_proxy https://b:8443 { transport http { tls_server_name a b } } }",
            ":8080 { reverse_proxy https://b:8443 { transport http { tls_insecure_skip_verify yes } } }",
            ":8080 {\n reverse_proxy https://b:8443 {\n transport http {\n tls_trusted_ca_certs /ca.pem\n tls_insecure_skip_verify\n }\n }\n }",
            ":8080 {\n reverse_proxy https://b:8443 {\n transport http {\n tls_server_name x\n tls_insecure_skip_verify\n }\n }\n }",
            ":8080 { reverse_proxy https://b:8443 { transport http { tls_insecure_skip_verifyy } } }",
        ] {
            assert!(compile(source).is_err(), "{source} must fail");
        }
    }

    #[test]
    fn contradictory_upstream_tls_also_fails_closed_over_json() {
        // Setup scenarios
        //
        // The Admin API posts a configuration document straight into the core
        // types, so every rule the Pingclairfile adapter enforces has to be
        // enforced here too or it can simply be routed around.
        let base = serde_json::json!({
            "servers": [{
                "listen": ["127.0.0.1:8080"],
                "routes": [{
                    "path": "/*",
                    "handler": {
                        "type": "reverse_proxy",
                        "upstreams": ["https://127.0.0.1:9000"]
                    }
                }]
            }]
        });

        // Verification
        for upstream_tls in [
            serde_json::json!({ "client_cert": "/a.crt" }),
            serde_json::json!({ "client_key": "/a.key" }),
            serde_json::json!({
                "insecure_skip_verify": true,
                "trusted_ca_certs": ["/ca.pem"]
            }),
            serde_json::json!({
                "insecure_skip_verify": true,
                "server_name": "origin.internal"
            }),
            serde_json::json!({ "trusted_ca_certs": ["  "] }),
        ] {
            let mut document = base.clone();
            document["servers"][0]["routes"][0]["handler"]["upstream_tls"] = upstream_tls.clone();
            let parsed: PingclairConfig =
                serde_json::from_value(document).expect("document parses");
            assert!(
                compiler::validate_config(&parsed).is_err(),
                "{upstream_tls} must be rejected"
            );
        }
    }

    #[test]
    fn upstream_tls_survives_a_json_round_trip_and_legacy_documents_still_load() {
        // Setup scenarios
        let compiled = compile(
            r#"
            :8080 {
                reverse_proxy https://backend:8443 {
                    transport http {
                        tls
                        tls_server_name origin.internal
                        tls_trusted_ca_certs /ca.pem
                    }
                }
            }
        "#,
        )
        .expect("compiles");

        // Verification
        let encoded = serde_json::to_string(&compiled).expect("serialises");
        let decoded: PingclairConfig = serde_json::from_str(&encoded).expect("round-trips");
        let (HandlerConfig::ReverseProxy(before), HandlerConfig::ReverseProxy(after)) = (
            &compiled.servers[0].routes[0].handler,
            &decoded.servers[0].routes[0].handler,
        ) else {
            panic!("expected reverse proxy on both sides");
        };
        assert_eq!(before.upstream_tls, after.upstream_tls);
        assert!(after.upstream_tls.enable);

        // A 0.1.7 document has no `upstream_tls` key at all and must still load
        // into the verifying default rather than being rejected.
        let legacy: PingclairConfig = serde_json::from_value(serde_json::json!({
            "servers": [{
                "listen": ["127.0.0.1:8080"],
                "routes": [{
                    "path": "/*",
                    "handler": { "type": "reverse_proxy", "upstreams": ["127.0.0.1:9000"] }
                }]
            }]
        }))
        .expect("legacy document loads");
        compiler::validate_config(&legacy).expect("legacy document validates");
        let HandlerConfig::ReverseProxy(proxy) = &legacy.servers[0].routes[0].handler else {
            panic!("expected reverse proxy");
        };
        assert_eq!(
            *proxy.upstream_tls,
            pingclair_core::config::UpstreamTlsConfig::default()
        );
    }

    #[test]
    fn test_compile_tls_cert_key() {
        let source = r#"
            example.com {
                listen :443
                tls /etc/ssl/cert.pem /etc/ssl/key.pem
                respond "OK"
            }
        "#;

        let config = compile(source).unwrap();
        let tls = config.servers[0].tls.as_ref().expect("tls config");
        assert_eq!(tls.cert.as_deref(), Some("/etc/ssl/cert.pem"));
        assert_eq!(tls.key.as_deref(), Some("/etc/ssl/key.pem"));
        assert!(!tls.auto);
    }

    /// 🗄️ `cache { ttl }` survives the whole DSL → core pipeline.
    #[test]
    fn test_compile_reverse_proxy_cache() {
        let source = r#"
            example.com {
                reverse_proxy app:8080 {
                    cache {
                        ttl 60s
                    }
                }
            }
        "#;

        let config = compile(source).unwrap();
        let handler = &config.servers[0].routes[0].handler;
        let pingclair_core::config::HandlerConfig::ReverseProxy(proxy) = handler else {
            panic!("expected a reverse proxy, got {handler:?}");
        };
        let cache = proxy.cache.as_ref().expect("cache policy");
        assert_eq!(cache.ttl_secs, 60);
    }

    /// 🚫 No `ttl` means no cache, rather than a lifetime chosen for you.
    #[test]
    fn test_compile_cache_requires_a_ttl() {
        let error = compile(
            r#"
            example.com {
                reverse_proxy app:8080 {
                    cache {
                    }
                }
            }
            "#,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("ttl"), "unhelpful error: {error}");
    }

    /// 🛡️ The JSON document reaches the same rule, not just the Pingclairfile.
    ///
    /// A rule that only the DSL adapter runs is a rule the Admin API walks
    /// straight past: it deserializes JSON into the core types directly. So the
    /// check lives in `validate_config`, and this proves the JSON path reaches
    /// it — testing the function alone would prove nothing about the route.
    #[test]
    fn test_cache_ttl_bounds_apply_to_json_documents() {
        for ttl in [0u64, 99_999_999] {
            let document = format!(
                r#"{{"servers":[{{"listen":["127.0.0.1:8080"],"routes":[{{"path":"/*",
                   "handler":{{"type":"reverse_proxy","upstreams":["http://127.0.0.1:9"],
                   "cache":{{"ttl_secs":{ttl}}}}}}}]}}]}}"#
            );
            let parsed: pingclair_core::config::PingclairConfig =
                serde_json::from_str(&document).expect("document parses");
            let error = compiler::validate_config(&parsed)
                .expect_err("ttl {ttl} must be rejected")
                .to_string();
            assert!(error.contains("cache ttl"), "unhelpful error: {error}");
        }
    }

    #[test]
    fn test_compile_tls_auto() {
        let source = r#"
            example.com {
                listen :443
                tls auto
                respond "OK"
            }
        "#;

        let config = compile(source).unwrap();
        let tls = config.servers[0].tls.as_ref().expect("tls config");
        assert!(tls.auto);
    }

    #[test]
    fn test_compile_tls_internal() {
        let source = r#"
            https://example.com {
                tls internal
                respond "OK"
            }
        "#;

        let config = compile(source).unwrap();
        let tls = config.servers[0].tls.as_ref().expect("tls config");
        assert!(tls.internal);
        assert!(!tls.auto);
        assert!(tls.cert.is_none());
    }

    /// 🚫 A port-only site has no name to issue a certificate for.
    ///
    /// 🤡 The refusal used to say Caddy "picks a default name at handshake
    /// time, which the message now says" — an unverified claim that the runtime
    /// probe disproved: Caddy accepts the configuration and then fails every
    /// handshake with `tlsv1 alert internal error`, because it has no name to
    /// issue for either. The message had explained the difference between the
    /// two servers by inventing Caddy behaviour; it now states the reason and
    /// records that refusing is the decision.
    ///
    /// 📌 The refusal is deliberate (maintainer, 2026-09-24): issuing is per
    /// name, and choosing one here would invent a name every client's handshake
    /// then depends on. A listener that accepts connections and drops them is
    /// worse than a configuration that does not load.
    #[test]
    fn test_compile_tls_internal_requires_concrete_name() {
        let error = compile(
            r#"
                :8443 {
                    tls internal
                    respond "OK"
                }
            "#,
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("this site has no name"),
            "the refusal must say what is missing, in the operator's terms: {error}"
        );
        assert!(
            error.contains("nothing for the internal authority to issue for"),
            "…and why nothing can be issued, rather than only that a name is required: {error}"
        );
        assert!(
            error.contains("localhost:8443"),
            "…and show the shape that works, so the operator can act on it: {error}"
        );
        assert!(
            error.contains("Refusing is deliberate"),
            "…and say the refusal is the decision, so it does not read as a missing feature: {error}"
        );
        assert!(
            error.contains("fails every handshake"),
            "…and state what Caddy measurably does here, so nobody reopens it to 'match': {error}"
        );
    }

    #[test]
    fn test_compile_tls_internal_accepts_wildcard_names() {
        let config = compile(
            r#"
                *.sandbox.localhost {
                    tls internal
                    respond "OK"
                }
            "#,
        )
        .unwrap();
        assert!(config.servers[0].tls.as_ref().unwrap().internal);
    }

    #[test]
    fn test_compile_tls_internal_rejects_malformed_wildcards() {
        for source in [
            "*. {\n tls internal\n respond \"OK\"\n }",
            "foo.*.bar {\n tls internal\n respond \"OK\"\n }",
        ] {
            assert!(
                compile(source).is_err(),
                "{source} must not compile with internal TLS"
            );
        }
    }

    #[test]
    fn test_compile_tls_internal_rejects_conflicting_issuer() {
        let error = compile(
            r#"
                example.com {
                    tls {
                        internal
                        auto
                    }
                    respond "OK"
                }
            "#,
        )
        .unwrap_err();
        assert!(error.to_string().contains("internal"));
    }

    #[test]
    fn test_compile_tls_block_form() {
        let source = r#"
            example.com {
                listen :443
                tls {
                    cert /etc/ssl/cert.pem
                    key /etc/ssl/key.pem
                    acme_email admin@example.com
                    http3
                }
                respond "OK"
            }
        "#;

        let config = compile(source).unwrap();
        let tls = config.servers[0].tls.as_ref().expect("tls config");
        assert_eq!(tls.cert.as_deref(), Some("/etc/ssl/cert.pem"));
        assert_eq!(tls.key.as_deref(), Some("/etc/ssl/key.pem"));
        assert_eq!(tls.acme_email.as_deref(), Some("admin@example.com"));
        assert!(tls.http3);
    }

    #[test]
    fn test_compile_tls_merges_with_https_scheme_default() {
        // An https:// site address already yields a default TlsConfig; the
        // `tls` directive must merge into it, not be overwritten by it.
        let source = r#"
            https://example.com {
                tls /etc/ssl/cert.pem /etc/ssl/key.pem
                respond "OK"
            }
        "#;

        let config = compile(source).unwrap();
        let tls = config.servers[0].tls.as_ref().expect("tls config");
        assert_eq!(tls.cert.as_deref(), Some("/etc/ssl/cert.pem"));
        assert_eq!(tls.key.as_deref(), Some("/etc/ssl/key.pem"));
    }

    /// 🌐 Mixed schemes share handlers but retain independent host and TLS policy.
    #[test]
    fn mixed_http_and_https_site_addresses_compile_to_independent_servers() {
        let config = compile(
            r#"
                http://plain.example, https://secure.example {
                    respond "shared"
                }
            "#,
        )
        .expect("mixed schemes compile");

        assert_eq!(config.servers.len(), 2);
        let plain = config
            .servers
            .iter()
            .find(|server| server.names == ["plain.example"])
            .expect("plaintext site");
        assert_eq!(plain.listen, ["[::]:80"]);
        assert_eq!(plain.plaintext_listen, ["[::]:80"]);
        assert!(plain.tls.is_none());
        assert_eq!(plain.routes.len(), 1);

        let secure = config
            .servers
            .iter()
            .find(|server| server.names == ["secure.example"])
            .expect("HTTPS site");
        assert_eq!(secure.listen, ["[::]:443"]);
        assert!(secure.plaintext_listen.is_empty());
        assert!(secure.tls.as_ref().is_some_and(|tls| tls.auto));
        assert_eq!(secure.routes.len(), 1);
    }

    /// 🛡️ The same hostname may deliberately remain active on both schemes.
    #[test]
    fn mixed_schemes_for_one_hostname_keep_http_plain_and_https_automatic() {
        let config = compile(
            r#"
                http://mixed.example, https://mixed.example {
                    respond "shared"
                }
            "#,
        )
        .expect("same-host mixed schemes compile");

        assert_eq!(config.servers.len(), 2);
        let plain = config
            .servers
            .iter()
            .find(|server| !server.plaintext_listen.is_empty())
            .expect("plaintext half");
        let secure = config
            .servers
            .iter()
            .find(|server| server.plaintext_listen.is_empty())
            .expect("TLS half");
        assert_eq!(plain.names, ["mixed.example"]);
        assert!(plain.tls.is_none());
        assert_eq!(secure.names, ["mixed.example"]);
        assert!(secure.tls.as_ref().is_some_and(|tls| tls.auto));
    }

    #[test]
    fn mixed_schemes_preserve_auto_https_off_and_manual_certificates() {
        let automatic_off = compile(
            r#"
                {
                    auto_https off
                }
                http://plain.example, https://secure.example {
                    respond "shared"
                }
            "#,
        )
        .unwrap();
        let secure = automatic_off
            .servers
            .iter()
            .find(|server| server.names == ["secure.example"])
            .unwrap();
        assert!(
            secure.tls.is_some(),
            "an explicit https:// address still uses TLS"
        );
        assert!(!secure.tls.as_ref().unwrap().auto);

        let manual = compile(
            r#"
                http://plain.example, https://secure.example {
                    tls /run/cert.pem /run/key.pem
                    respond "shared"
                }
            "#,
        )
        .unwrap();
        let plain = manual
            .servers
            .iter()
            .find(|server| server.names == ["plain.example"])
            .unwrap();
        assert_eq!(plain.plaintext_listen, ["[::]:80"]);
        let secure = manual
            .servers
            .iter()
            .find(|server| server.names == ["secure.example"])
            .unwrap();
        let tls = secure.tls.as_ref().unwrap();
        assert_eq!(tls.cert.as_deref(), Some("/run/cert.pem"));
        assert_eq!(tls.key.as_deref(), Some("/run/key.pem"));
    }

    #[test]
    fn mixed_scheme_policy_survives_json_and_rejects_invalid_documents() {
        let compiled =
            compile("http://mixed.example, https://mixed.example {\n    respond \"ok\"\n}")
                .unwrap();
        let encoded = serde_json::to_string(&compiled).unwrap();
        let mut decoded: PingclairConfig = serde_json::from_str(&encoded).unwrap();
        assert_eq!(
            decoded.servers[0].plaintext_listen,
            compiled.servers[0].plaintext_listen
        );
        compiler::validate_config(&decoded).unwrap();

        // 🛡️ A legacy document defaults to no explicit plaintext override.
        let legacy: PingclairConfig = serde_json::from_value(serde_json::json!({
            "servers": [{ "listen": ["[::]:8080"], "routes": [] }]
        }))
        .unwrap();
        assert!(legacy.servers[0].plaintext_listen.is_empty());

        decoded.servers[0].plaintext_listen = vec!["[::]:8081".to_string()];
        assert!(compiler::validate_config(&decoded).is_err());

        let mut disagreement = PingclairConfig::default();
        disagreement.global.https_port = 9443;
        disagreement.servers = vec![
            pingclair_core::config::ServerConfig {
                listen: vec!["[::]:9443".to_string()],
                tls: Some(Default::default()),
                ..Default::default()
            },
            pingclair_core::config::ServerConfig {
                listen: vec![":9443".to_string()],
                plaintext_listen: vec![":9443".to_string()],
                ..Default::default()
            },
        ];
        let error = compiler::validate_config(&disagreement)
            .expect_err("one socket cannot be both TLS and plaintext");
        assert!(error.to_string().contains("disagree about TLS"), "{error}");
    }

    /// 📧 `tls <email>` is the ACME account shorthand, decided exactly as
    /// upstream decides it: a single argument containing `@` is an email,
    /// anything else on its own is refused.
    #[test]
    fn test_compile_tls_email_shorthand() {
        let source = r#"
            example.com {
                tls abc@example.com
                respond "OK"
            }
        "#;

        let config = compile(source).unwrap();
        let tls = config.servers[0].tls.as_ref().expect("tls config");
        assert_eq!(tls.acme_email.as_deref(), Some("abc@example.com"));
        assert!(tls.auto, "an email alone must keep automatic issuance");

        // 🚫 A single argument without `@` is not an email and has no other
        // reading here, so it is refused instead of becoming a certificate
        // path with a missing key.
        let error = compile("example.com {\n    tls not-an-email\n    respond \"OK\"\n}")
            .expect_err("a lone non-email argument must be refused");
        assert!(error.to_string().contains("email address"), "{error}");
    }

    /// 🔐 The global `local_certs` option moves default automation onto the
    /// built-in local authority, exactly as `tls internal` would.
    #[test]
    fn test_compile_local_certs_uses_the_internal_authority() {
        let source = r#"
            {
                local_certs
            }
            example.com {
                respond "OK"
            }
        "#;

        let config = compile(source).unwrap();
        let tls = config.servers[0].tls.as_ref().expect("tls config");
        assert!(
            tls.internal && !tls.auto,
            "local_certs must select the internal authority: {tls:?}"
        );
    }

    /// 🚩 `local_certs` is a bare flag, like `debug`; an argument would read
    /// like `off` disabled it while Caddy's parser ignores the word entirely,
    /// so both readings are refused.
    #[test]
    fn test_compile_local_certs_rejects_arguments() {
        let error = compile("{\n    local_certs off\n}\nexample.com {\n}")
            .expect_err("an argument to local_certs must be refused");
        assert!(error.to_string().contains("local_certs"), "{error}");
    }

    /// 💾 `persist_config off` is the only accepted spelling: this server
    /// never persists the admin config, so `off` is the behaviour it already
    /// has, and `on` or a bare option would claim something it does not do.
    #[test]
    fn test_compile_persist_config_accepts_off_and_refuses_everything_else() {
        compile("{\n    persist_config off\n}\n:8080 {\n}")
            .expect("persist_config off must compile");

        for source in [
            "{\n    persist_config on\n}\n:8080 {\n}",
            "{\n    persist_config\n}\n:8080 {\n}",
        ] {
            let error = compile(source).expect_err("only `off` may be accepted");
            assert!(
                error.to_string().contains("persist_config"),
                "the error must name the option: {error}"
            );
        }
    }

    /// 🎯 `https://host` must not be worth less than the bare hostname: it
    /// names a listener explicitly, but it still asks for the same automatic
    /// certificate management. Before 2026-08-07 the scheme-derived default
    /// left `auto` false, so the site listened on 443 with nothing to serve.
    #[test]
    fn test_https_scheme_gets_the_same_automatic_tls_as_a_bare_hostname() {
        let source = r#"
            https://example.com {
                respond "OK"
            }
        "#;

        let config = compile(source).unwrap();
        let tls = config.servers[0].tls.as_ref().expect("tls config");
        assert!(
            tls.auto,
            "https:// must default to automatic TLS like a bare hostname"
        );
        assert!(!tls.internal);
        assert_eq!(config.servers[0].listen, vec!["[::]:443".to_string()]);
    }

    #[test]
    fn test_https_scheme_localhost_keeps_the_internal_authority() {
        let config = compile("https://localhost {\n    respond \"OK\"\n}").unwrap();
        let tls = config.servers[0].tls.as_ref().expect("tls config");
        assert!(
            tls.internal,
            "https://localhost must use the internal CA, not ACME"
        );
        assert!(!tls.auto);
    }

    #[test]
    fn test_compile_admin_listen() {
        let source = r#"{
            admin 127.0.0.1:2019
        }

        example.com {
            listen :80
            respond "OK"
        }"#;

        let config = compile(source).unwrap();
        let admin = config.admin.as_ref().expect("admin config");
        assert_eq!(admin.listen, "127.0.0.1:2019");
        assert!(admin.enabled);
        assert!(admin.api_key.is_none());
    }

    #[test]
    fn test_compile_admin_off() {
        let source = r#"{
            admin off
        }

        example.com {
            listen :80
            respond "OK"
        }"#;

        let config = compile(source).unwrap();
        let admin = config.admin.as_ref().expect("admin config");
        assert!(!admin.enabled);
    }

    #[test]
    fn test_compile_admin_with_api_key() {
        let source = r#"{
            admin 127.0.0.1:2019 s3cret-token
        }

        example.com {
            listen :80
            respond "OK"
        }"#;

        let config = compile(source).unwrap();
        let admin = config.admin.as_ref().expect("admin config");
        assert_eq!(admin.listen, "127.0.0.1:2019");
        assert!(admin.enabled);
        assert_eq!(
            admin.api_key.as_ref().map(|key| key.expose()),
            Some("s3cret-token")
        );
    }

    #[test]
    fn test_compile_trusted_proxies() {
        let source = r#"{
            trusted_proxies 127.0.0.1 10.0.0.0/8 2001:db8::/32
        }

        example.com {
            listen :80 proxy_protocol
            respond "OK"
        }"#;

        let config = compile(source).unwrap();
        assert_eq!(
            config.global.trusted_proxies,
            ["127.0.0.1", "10.0.0.0/8", "2001:db8::/32"]
        );
        assert_eq!(config.servers[0].proxy_protocol_listen, ["[::]:80"]);
    }

    /// 🛡️ `client_ip_headers` keeps its order globally and per listener, and a
    /// name that is not a header is refused rather than dropped.
    #[test]
    fn client_ip_headers_compile_in_order_and_refuse_bad_names() {
        let config = compile(
            r#"{
                servers {
                    trusted_proxies static 10.0.0.0/8
                    client_ip_headers CF-Connecting-IP X-Forwarded-For
                }
                servers :8443 {
                    client_ip_headers X-Real-IP
                }
            }

            example.com:8443 {
                respond "OK"
            }"#,
        )
        .expect("client_ip_headers compiles");
        assert_eq!(
            (
                config.global.client_ip_headers,
                config.global.listener_options[":8443"]
                    .client_ip_headers
                    .clone()
            ),
            (
                vec![
                    "CF-Connecting-IP".to_string(),
                    "X-Forwarded-For".to_string()
                ],
                Some(vec!["X-Real-IP".to_string()])
            )
        );

        let refused = compile(
            r#"{
                servers {
                    client_ip_headers "Bad Header"
                }
            }

            example.com {
                respond "OK"
            }"#,
        )
        .expect_err("a name with a space is not a header");
        assert!(
            refused.to_string().contains("Bad Header"),
            "the refusal names the bad header: {refused}"
        );
    }

    #[test]
    fn proxy_protocol_is_declared_per_listener_not_globally() {
        // Setup scenarios
        //
        // nginx spells this `listen 443 proxy_protocol`. It has to be
        // per-listener: a deployment commonly has one port behind an L4
        // balancer and another reached directly, and a single switch would
        // make the direct one reject every connection.
        let config = compile(
            r#"{
                trusted_proxies 10.0.0.0/8
            }

            example.com {
                listen :80
                listen :8443 proxy_protocol
                respond "OK"
            }"#,
        )
        .expect("per-listener proxy_protocol compiles");

        // Verification
        let server = &config.servers[0];
        assert!(server.listen.contains(&"[::]:80".to_string()));
        assert!(server.listen.contains(&"[::]:8443".to_string()));
        assert_eq!(
            server.proxy_protocol_listen,
            ["[::]:8443"],
            "only the declared listener may require the header"
        );
    }

    #[test]
    fn proxy_protocol_survives_a_json_round_trip() {
        // Setup scenarios
        let compiled = compile(
            r#"{
                trusted_proxies 10.0.0.0/8
            }

            example.com {
                listen :8443 proxy_protocol
                respond "OK"
            }"#,
        )
        .expect("compiles");

        // Verification
        let encoded = serde_json::to_string(&compiled).expect("serialises");
        let decoded: PingclairConfig = serde_json::from_str(&encoded).expect("round-trips");
        assert_eq!(
            decoded.servers[0].proxy_protocol_listen,
            compiled.servers[0].proxy_protocol_listen
        );
        assert_eq!(decoded.servers[0].listen, compiled.servers[0].listen);
        compiler::validate_config(&decoded).expect("round-tripped document still validates");

        // A document written before this field existed loads as "no listener
        // requires the header" rather than failing.
        let legacy: PingclairConfig = serde_json::from_value(serde_json::json!({
            "servers": [{ "listen": ["[::]:8443"], "routes": [] }]
        }))
        .expect("legacy document loads");
        assert!(legacy.servers[0].proxy_protocol_listen.is_empty());
        compiler::validate_config(&legacy).expect("legacy document validates");
    }

    #[test]
    fn misdeclared_proxy_protocol_listeners_fail_closed() {
        for source in [
            // An unknown listener flag is a typo, not something to drop.
            r#"{ trusted_proxies 10.0.0.0/8 }
               a.example { listen :8443 proxy_protocolo
                           respond "OK" }"#,
            // Requiring the header with nothing trusted rejects every peer.
            r#"a.example { listen :8443 proxy_protocol
                           respond "OK" }"#,
            // One socket cannot both require and not require the header.
            r#"{ trusted_proxies 10.0.0.0/8 }
               a.example { listen :8443 proxy_protocol
                           respond "OK" }
               b.example { listen :8443
                           respond "OK" }"#,
        ] {
            assert!(compile(source).is_err(), "{source} must fail");
        }
    }

    #[test]
    fn an_undefined_matcher_name_is_refused_rather_than_matching_everything() {
        // Setup scenarios
        //
        // `compile_matcher` used to resolve an unknown name to `path /*`, so one
        // typo turned a restricted route into an open one — and the config
        // validated cleanly. Found 2026-07-30 while searching the parser on
        // purpose rather than bumping into it; evidence kept locally under
        // benchmarks/results/ (never committed to the repository).
        let source = r#"
            :8080 {
                @admin_only path /admin/*
                handle @admin_onlyy {
        respond "SECRET" 200
    }
                respond "public"
            }"#;

        // Verification
        let error = compile(source).expect_err("an undefined matcher must be refused");
        let message = error.to_string();
        assert!(
            message.contains("admin_onlyy"),
            "the diagnostic must name the matcher that does not resolve: {message}"
        );
        assert!(
            !message.contains("@@"),
            "the stored name already carries its @: {message}"
        );

        // The same config with the name spelled correctly still compiles.
        compile(&source.replace("@admin_onlyy", "@admin_only")).expect("the fixed name compiles");
    }

    #[test]
    fn matcher_nesting_is_bounded_rather_than_exhausting_the_stack() {
        // Setup scenarios
        //
        // Blocks were capped at 100 in the parser; matchers are a separate
        // recursion and were not capped at all, so this aborted the process
        // under a release profile that aborts on panic.
        for depth in [40usize, 5_000, 50_000] {
            let source = format!(
                ":8080 {{\n  @deep {}path /x\n  handle @deep {{ respond \"ok\" }}\n}}",
                "not ".repeat(depth)
            );
            assert!(
                compile(&source).is_err(),
                "matcher nesting {depth} deep must be refused, not accepted"
            );
        }

        // A realistic amount of nesting still works.
        compile(":8080 {\n  @x not path /admin/*\n  handle @x {\n respond \"ok\"\n }\n}")
            .expect("one level of negation is ordinary and must still compile");
    }

    #[test]
    fn test_compile_trusted_proxies_rejects_invalid_rule() {
        let source = r#"{
            trusted_proxies definitely-not-a-network
        }

        example.com {
            respond "OK"
        }"#;

        assert!(compile(source).is_err());
    }

    #[test]
    fn test_proxy_protocol_requires_a_trusted_transport_network() {
        // A listener that demands the header with nothing trusted would reject
        // every peer, so the configuration is refused rather than started.
        let source = r#"example.com {
            listen :8443 proxy_protocol
            respond "OK"
        }"#;

        assert!(compile(source).is_err());
    }

    #[test]
    fn test_compile_dns_refresh() {
        let with_directive = |value: &str| {
            let source = format!(
                r#"{{
                    dns_refresh {value}
                }}

                example.com {{
                    listen :80
                    respond "OK"
                }}"#
            );
            compile(&source)
        };

        assert_eq!(
            with_directive("10s").unwrap().global.dns_refresh_secs,
            10,
            "an explicit interval wins"
        );
        assert_eq!(with_directive("2m").unwrap().global.dns_refresh_secs, 120);
        assert_eq!(
            with_directive("off").unwrap().global.dns_refresh_secs,
            0,
            "`off` pins upstreams to their startup addresses"
        );

        // A bare number reads as milliseconds elsewhere in the grammar, so
        // accepting it here would turn `dns_refresh 30` into 30ms of lookups.
        assert!(with_directive("30").is_err());
        assert!(with_directive("500ms").is_err());
        assert!(with_directive("soon").is_err());

        let default = compile("example.com {\n listen :80\n respond \"OK\"\n}").unwrap();
        assert_eq!(
            default.global.dns_refresh_secs, 30,
            "the default must survive a config that never mentions dns_refresh"
        );
    }

    #[test]
    fn test_compile_basic_auth_accounts_in_a_block() {
        let alice = "$2y$04$BjuNmKvAV.mEi7.yFrazX.S6w6OO7H0BzQfyVVFZBq/qbVXCVNX4W";
        let bob = "$2y$04$EBGg0.PJo2Qi2WYiMUqXsuB9orpRrMXiABirLM33AHHNb5GzEcipS";
        let source = r#"
            example.com {
                listen :80
                basic_auth {
                    alice ALICE_HASH
                    bob BOB_HASH
                }
                respond "OK"
            }
        "#
        .replace("ALICE_HASH", alice)
        .replace("BOB_HASH", bob);

        let config = compile(&source).unwrap();
        let route = &config.servers[0].routes[0];
        let HandlerConfig::Pipeline { handlers } = &route.handler else {
            panic!("expected pipeline, got {:?}", route.handler);
        };
        let auth = handlers
            .iter()
            .find_map(|element| match &element.handler {
                HandlerConfig::BasicAuth { realm, credentials } => Some((realm, credentials)),
                _ => None,
            })
            .expect("basic_auth handler");
        assert_eq!(auth.0, "Restricted");
        assert_eq!(auth.1.len(), 2);
        assert_eq!(auth.1[0].username, "alice");
        assert_eq!(auth.1[0].password, alice);
        assert_eq!(
            auth.1[0].algorithm,
            pingclair_core::config::BasicAuthAlgorithm::Bcrypt
        );
        assert_eq!(auth.1[1].username, "bob");
    }

    #[test]
    fn test_compile_basic_auth_realm_is_the_second_argument() {
        let hash = "$2y$04$BjuNmKvAV.mEi7.yFrazX.S6w6OO7H0BzQfyVVFZBq/qbVXCVNX4W";
        let source = r#"
            example.com {
                listen :80
                basic_auth bcrypt "Admin Area" {
                    admin HASH
                }
                respond "OK"
            }
        "#
        .replace("HASH", hash);

        let config = compile(&source).unwrap();
        let route = &config.servers[0].routes[0];
        let HandlerConfig::Pipeline { handlers } = &route.handler else {
            panic!("expected pipeline, got {:?}", route.handler);
        };
        let auth = handlers
            .iter()
            .find_map(|element| match &element.handler {
                HandlerConfig::BasicAuth { realm, credentials } => Some((realm, credentials)),
                _ => None,
            })
            .expect("basic_auth handler");
        assert_eq!(auth.0, "Admin Area");
        assert_eq!(auth.1.len(), 1);
        assert_eq!(auth.1[0].username, "admin");
        assert_eq!(auth.1[0].password, hash);
    }

    #[test]
    fn test_compile_basic_auth_stores_the_declared_algorithm() {
        let source = r#"
            example.com {
                listen :80
                basic_auth {
                    alice "$2y$04$BjuNmKvAV.mEi7.yFrazX.S6w6OO7H0BzQfyVVFZBq/qbVXCVNX4W"
                }
                respond "OK"
            }
        "#;

        let config = compile(source).unwrap();
        let HandlerConfig::Pipeline { handlers } = &config.servers[0].routes[0].handler else {
            panic!("expected pipeline");
        };
        let credentials = handlers
            .iter()
            .find_map(|element| match &element.handler {
                HandlerConfig::BasicAuth { credentials, .. } => Some(credentials),
                _ => None,
            })
            .expect("basic_auth handler");
        assert_eq!(
            credentials[0].algorithm,
            pingclair_core::config::BasicAuthAlgorithm::Bcrypt
        );
    }

    #[test]
    fn test_compile_basic_auth_accepts_argon2id() {
        let hash = "$argon2id$v=19$m=47104,t=1,p=1$P2nzckEdTZ3bxCiBCkRTyA$xQL3Z32eo5jKl7u5tcIsnEKObYiyNZQQf5/4sAau6Pg";
        let source = r#"
            example.com {
                listen :80
                basic_auth argon2id "Admin Area" {
                    alice HASH
                }
                respond "OK"
            }
        "#
        .replace("HASH", hash);

        let config = compile(&source).unwrap();
        let HandlerConfig::Pipeline { handlers } = &config.servers[0].routes[0].handler else {
            panic!("expected pipeline");
        };
        let credentials = handlers
            .iter()
            .find_map(|element| match &element.handler {
                HandlerConfig::BasicAuth { credentials, .. } => Some(credentials),
                _ => None,
            })
            .expect("basic_auth handler");
        assert_eq!(
            credentials[0].algorithm,
            pingclair_core::config::BasicAuthAlgorithm::Argon2id
        );
    }

    /// 🚫 A plaintext password is refused for both declared algorithms — the
    /// configuration layer no longer has a literal-comparison branch at all.
    #[test]
    fn test_compile_basic_auth_rejects_plaintext_passwords() {
        for source in [
            r#"
                example.com {
                    listen :80
                    basic_auth {
                        alice secret1
                    }
                    respond "OK"
                }
            "#,
            r#"
                example.com {
                    listen :80
                    basic_auth argon2id {
                        alice secret1
                    }
                    respond "OK"
                }
            "#,
        ] {
            let error = compile(source).expect_err("plaintext must be refused");
            assert!(
                error.to_string().contains("plaintext"),
                "the error must name the refusal: {error}"
            );
        }
    }

    #[test]
    fn test_compile_basic_auth_rejects_invalid_bcrypt_hash() {
        let source = r#"
            example.com {
                listen :80
                basic_auth {
                    alice "$2b$04$not-a-valid-hash"
                }
                respond "OK"
            }
        "#;

        assert!(compile(source).is_err());
    }

    #[test]
    fn test_compile_basic_auth_rejects_excessive_bcrypt_cost() {
        let source = r#"
            example.com {
                listen :80
                basic_auth {
                    alice "$2y$15$BjuNmKvAV.mEi7.yFrazX.S6w6OO7H0BzQfyVVFZBq/qbVXCVNX4W"
                }
                respond "OK"
            }
        "#;

        assert!(compile(source).is_err());
    }

    #[test]
    fn test_compile_basic_auth_rejects_invalid_argon2id_hash() {
        let source = r#"
            example.com {
                listen :80
                basic_auth argon2id {
                    alice "$argon2id$v=19$m=65536,t=1,p=4$a$b"
                }
                respond "OK"
            }
        "#;

        let error = compile(source).expect_err("an invalid argon2id hash must be refused");
        assert!(
            error.to_string().contains("argon2id"),
            "the error must name the algorithm: {error}"
        );
    }

    #[test]
    fn test_compile_basic_auth_rejects_odd_args() {
        let source = r#"
            example.com {
                listen :80
                basic_auth alice
                respond "OK"
            }
        "#;

        assert!(compile(source).is_err());
    }

    #[test]
    fn test_compile_gzip_types() {
        let source = r#"
            example.com {
                listen :80
                gzip_types text/* application/problem+json
                respond "OK"
            }
        "#;

        let config = compile(source).unwrap();
        assert_eq!(
            config.servers[0].gzip_types,
            vec!["text/*", "application/problem+json"]
        );
    }

    #[test]
    fn test_compile_gzip_types_rejects_invalid_patterns() {
        let missing_type = r#"
            example.com {
                gzip_types json
                respond "OK"
            }
        "#;
        let misplaced_wildcard = r#"
            example.com {
                gzip_types application/json*
                respond "OK"
            }
        "#;

        assert!(compile(missing_type).is_err());
        assert!(compile(misplaced_wildcard).is_err());
    }

    /// 🗜️ The `encode` directive's argument order is the server's preference
    /// order, so it has to survive compilation intact rather than being
    /// normalized into some fixed ranking.
    #[test]
    fn test_compile_encode_preserves_argument_order() {
        use pingclair_core::config::Encoding;

        let zstd_first = compile(
            r#"
            example.com {
                encode zstd gzip
                respond "OK"
            }
        "#,
        )
        .unwrap();
        assert_eq!(
            zstd_first.servers[0].encodings,
            vec![Encoding::Zstd, Encoding::Gzip]
        );

        let gzip_first = compile(
            r#"
            example.com {
                encode gzip zstd
                respond "OK"
            }
        "#,
        )
        .unwrap();
        assert_eq!(
            gzip_first.servers[0].encodings,
            vec![Encoding::Gzip, Encoding::Zstd]
        );
    }

    #[test]
    fn test_compile_encode_defaults_and_off() {
        use pingclair_core::config::Encoding;

        // 🎯 No directive at all: no codings, which is what Caddy does.
        //
        // 🤡 Every release through 0.1.7 fell back to gzip here, so the smallest
        // possible site compressed any `text/*` response for a client that
        // mentioned gzip — with nothing in the Caddyfile saying so. The JSON
        // entry point keeps the old fallback, because a stored document that
        // predates the `encodings` field must keep behaving as written; a
        // Pingclairfile is read by someone who can see whether `encode` is there.
        let implicit = compile(
            r#"
            example.com {
                respond "OK"
            }
        "#,
        )
        .unwrap();
        assert!(
            implicit.servers[0].encodings.is_empty(),
            "a site with no `encode` must not compress"
        );

        // Bare `encode` is not the same thing: writing the directive is what
        // asks for a coding, and upstream defaults it to gzip.
        let bare = compile(
            r#"
            example.com {
                encode
                respond "OK"
            }
        "#,
        )
        .unwrap();
        assert_eq!(bare.servers[0].encodings, vec![Encoding::Gzip]);

        // `encode off` reaches the same empty list as saying nothing, and it is
        // still the spelling a site with other codings uses to stop.
        let off = compile(
            r#"
            example.com {
                encode off
                respond "OK"
            }
        "#,
        )
        .unwrap();
        assert!(off.servers[0].encodings.is_empty());
    }

    /// Brotli parses (Caddyfiles in the wild write it) but has no streaming
    /// encoder on the proxy path. It must fail loudly at compile time instead
    /// of quietly serving gzip under a config that asked for `br`.
    #[test]
    fn test_compile_encode_rejects_unsupported_and_unknown_codings() {
        for source in [
            r#"example.com { encode br
                respond "OK" }"#,
            r#"example.com { encode zstd br
                respond "OK" }"#,
            r#"example.com { encode gzipp
                respond "OK" }"#,
            // `off` is exclusive: mixing it with a coding is contradictory.
            r#"example.com { encode off gzip
                respond "OK" }"#,
        ] {
            assert!(
                compile(source).is_err(),
                "should have been rejected: {source}"
            );
        }
    }

    #[test]
    fn test_compile_encode_deduplicates() {
        use pingclair_core::config::Encoding;

        let config = compile(
            r#"
            example.com {
                encode zstd gzip zstd
                respond "OK"
            }
        "#,
        )
        .unwrap();
        assert_eq!(
            config.servers[0].encodings,
            vec![Encoding::Zstd, Encoding::Gzip]
        );
    }

    #[test]
    fn test_compile_error_page() {
        let source = r#"
            example.com {
                listen :80
                error_page 404 /var/www/404.html
                error_page 500 502 503 504 /var/www/50x.html
                respond "OK"
            }
        "#;

        let config = compile(source).unwrap();
        let pages = &config.servers[0].error_pages;
        assert_eq!(
            pages.get(&404).map(|s| s.as_str()),
            Some("/var/www/404.html")
        );
        assert_eq!(
            pages.get(&500).map(|s| s.as_str()),
            Some("/var/www/50x.html")
        );
        assert_eq!(
            pages.get(&502).map(|s| s.as_str()),
            Some("/var/www/50x.html")
        );
        assert_eq!(
            pages.get(&504).map(|s| s.as_str()),
            Some("/var/www/50x.html")
        );
        assert!(pages.get(&403).is_none());
    }

    #[test]
    fn test_compile_error_page_rejects_bad_input() {
        // Single argument (no page path)
        assert!(
            compile("example.com {\n listen :80\n error_page 404\n respond \"OK\"\n}").is_err()
        );
        // Non-error status code
        assert!(
            compile("example.com {\n listen :80\n error_page 200 /ok.html\n respond \"OK\"\n}")
                .is_err()
        );
        // Non-numeric code
        assert!(
            compile("example.com {\n listen :80\n error_page abc /x.html\n respond \"OK\"\n}")
                .is_err()
        );
    }

    #[test]
    fn test_compile_caddy_parity_directives() {
        let source = r#"
            example.com {
                listen :80
                handle /api/* {
                    cors https://app.example.com {
                        methods GET POST
                        headers Content-Type Authorization
                        expose_headers X-Request-Id
                        allow_credentials
                        max_age 600
                    }
                    access_control {
                        allow_ip 10.0.0.0/8 2001:db8::/32
                        deny_ip 10.1.2.3
                        allow_referer app.example.com *.trusted.example
                        deny_referer evil.example
                        allow_user_agent "^PingclairClient/"
                        deny_user_agent "(?i)bot"
                    }
                    rewrite "^/api/(.*)$" "/v1/$1"
                    reverse_proxy {
                        lb_policy least_conn
                        to 127.0.0.1:3000 {
                            weight 3
                        }
                        to 127.0.0.1:3001 {
                            backup
                        }
                    }
                }
            }
        "#;

        let config = compile(source).unwrap();
        let HandlerConfig::Pipeline { handlers } = &config.servers[0].routes[0].handler else {
            panic!("expected handler group");
        };
        assert!(handlers.iter().any(|element| matches!(&element.handler, HandlerConfig::Cors {
            allowed_origins,
            allowed_methods,
            allow_credentials: true,
            max_age: 600,
            ..
        } if allowed_origins == &["https://app.example.com"] && allowed_methods == &["GET", "POST"])));
        assert!(handlers.iter().any(
            |element| matches!(&element.handler, HandlerConfig::AccessControl(access)
            if access.allowed_ips.len() == 2 && access.denied_user_agents == ["(?i)bot"])
        ));
        assert!(handlers.iter().any(
            |element| matches!(&element.handler, HandlerConfig::Rewrite {
            regex: Some(pattern), regex_replace: Some(replacement), ..
        } if pattern == "^/api/(.*)$" && replacement == "/v1/$1")
        ));
        let proxy = handlers
            .iter()
            .find_map(|element| match &element.handler {
                HandlerConfig::ReverseProxy(proxy) => Some(proxy),
                _ => None,
            })
            .expect("reverse proxy handler");
        assert_eq!(proxy.load_balance.strategy, "least_conn");
        assert_eq!(proxy.upstream_options.len(), 2);
        assert_eq!(proxy.upstream_options[0].weight, 3);
        assert!(proxy.upstream_options[1].backup);
    }

    #[test]
    fn test_production_cache_matchers_compose_with_default_proxy() {
        let config = compile(
            r#"
            {
                admin off
            }

            https://portfolio.example.com:6688 {
                tls /run/secrets/origin.crt /run/secrets/origin.key

                log {
                    output stdout
                    format json
                }

                encode zstd gzip

                header {
                    Strict-Transport-Security "max-age=31536000; includeSubDomains"
                    X-Content-Type-Options "nosniff"
                    X-Frame-Options "DENY"
                    Referrer-Policy "strict-origin-when-cross-origin"
                    Content-Security-Policy "default-src 'self'; object-src 'none'"
                    -Server
                }

                @api path /api/*
                header @api Cache-Control "no-store"

                @hashed path /assets/*
                header @hashed Cache-Control "public, max-age=31536000, immutable"

                @rest {
                    not path /assets/*
                    not path /api/*
                }
                header @rest Cache-Control "no-cache"

                reverse_proxy app:8080
            }
        "#,
        )
        .unwrap();

        fn inspect_policy(handler: &HandlerConfig) -> (Option<String>, bool, bool, bool) {
            fn visit(
                handler: &HandlerConfig,
                cache_control: &mut Option<String>,
                has_security_header: &mut bool,
                removes_server: &mut bool,
                has_proxy: &mut bool,
            ) {
                match handler {
                    HandlerConfig::Pipeline { handlers }
                    | HandlerConfig::FirstMatch { handlers }
                    | HandlerConfig::HandlePath { handlers, .. } => {
                        // 🎯 A step with a matcher is another line's, carried
                        // along so it still runs when its own matcher matches
                        // too; only the unconditional steps are this route's.
                        for element in handlers.iter().filter(|element| element.matcher.is_none()) {
                            visit(
                                &element.handler,
                                cache_control,
                                has_security_header,
                                removes_server,
                                has_proxy,
                            );
                        }
                    }
                    HandlerConfig::Headers { set, remove, .. } => {
                        if let Some(value) = set.get("Cache-Control") {
                            *cache_control =
                                Some(value.as_static_str().unwrap_or_default().to_owned());
                        }
                        *has_security_header |= set
                            .get("X-Frame-Options")
                            .and_then(|text| text.as_static_str())
                            == Some("DENY");
                        *removes_server |= remove.iter().any(|name| name == "Server");
                    }
                    HandlerConfig::ReverseProxy(_) => *has_proxy = true,
                    _ => {}
                }
            }

            let mut cache_control = None;
            let mut has_security_header = false;
            let mut removes_server = false;
            let mut has_proxy = false;
            visit(
                handler,
                &mut cache_control,
                &mut has_security_header,
                &mut removes_server,
                &mut has_proxy,
            );
            (
                cache_control,
                has_security_header,
                removes_server,
                has_proxy,
            )
        }

        let server = &config.servers[0];
        assert_eq!(server.listen, ["[::]:6688"]);
        assert!(matches!(
            server.log.as_ref(),
            Some(log)
                if matches!(&log.output, LogOutput::Stdout)
                    && matches!(&log.format, LogFormat::Json)
        ));

        for (path, expected_cache) in [
            ("/api/*", "no-store"),
            ("/assets/*", "public, max-age=31536000, immutable"),
        ] {
            let route = server
                .routes
                .iter()
                .find(|route| route.path == path)
                .unwrap();
            assert_eq!(
                inspect_policy(&route.handler),
                (Some(expected_cache.to_string()), true, true, true)
            );
        }

        let rest = server
            .routes
            .iter()
            .find(|route| route.path == "/*" && route.matcher.is_some())
            .unwrap();
        assert!(matches!(
            rest.matcher.as_ref(),
            Some(Matcher::And(left, right))
                if matches!(left.as_ref(), Matcher::Not(_))
                    && matches!(right.as_ref(), Matcher::Not(_))
        ));
        assert_eq!(
            inspect_policy(&rest.handler),
            (Some("no-cache".to_string()), true, true, true)
        );
    }

    #[test]
    fn test_compile_upstream_protocol_schemes() {
        let config = compile(
            r#"
            example.com {
                reverse_proxy h2c://127.0.0.1:50051 h2://grpc.example.com:443 https://api.example.com
            }
        "#,
        )
        .unwrap();

        let HandlerConfig::ReverseProxy(proxy) = &config.servers[0].routes[0].handler else {
            panic!("expected reverse proxy handler");
        };
        assert_eq!(
            proxy.upstreams,
            [
                "h2c://127.0.0.1:50051",
                "h2://grpc.example.com:443",
                "https://api.example.com",
            ]
        );
    }

    #[test]
    fn test_compile_redirect_directive() {
        let config = compile(
            r#"
            example.com {
                redir /new-home
            }
        "#,
        )
        .unwrap();

        assert!(matches!(
            &config.servers[0].routes[0].handler,
            HandlerConfig::Redirect { to, code }
                if to == "/new-home" && *code == 302
        ));
    }

    #[test]
    fn test_compile_redirect_codes_and_named_matcher() {
        let config = compile(
            r#"
            example.com {
                @legacy path /old/*
                redir @legacy https://example.com/new permanent
                redirect /temporary 307
            }
        "#,
        )
        .unwrap();

        let routes = &config.servers[0].routes;
        assert!(matches!(
            &routes[0].handler,
            HandlerConfig::Redirect { to, code }
                if to == "https://example.com/new" && *code == 301
        ));
        assert!(routes[0].matcher.is_some());
        assert!(matches!(
            &routes[1].handler,
            HandlerConfig::Redirect { to, code }
                if to == "/temporary" && *code == 307
        ));
    }

    #[test]
    fn test_reject_invalid_redirect_directive() {
        assert!(compile("example.com { redir }").is_err());
        assert!(compile("example.com { redir /target 200 }").is_err());
        assert!(compile("example.com { redir /target forever }").is_err());
        assert!(compile("example.com { redir /target { respond 200 } }").is_err());
    }
}

#[cfg(test)]
mod directory_merge_tests {
    use super::*;

    fn write(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).expect("write fixture");
        path
    }

    /// 🗂️ **Every global option a file sets must survive the merge.**
    ///
    /// The merge used to name a handful of fields by hand, so the other nine
    /// were silently dropped — a `blocked_ips` list that blocked nothing, a
    /// `metrics` toggle that did nothing, an `http_port` override ignored. The
    /// configuration compiled and reported success either way, which is the
    /// shape this project fails closed on everywhere else.
    #[test]
    fn every_global_option_survives_a_directory_merge() {
        let dir = tempfile::tempdir().expect("tempdir");
        let globals = write(
            dir.path(),
            "00-globals.caddyfile",
            "{\n    http_port 8080\n    https_port 8443\n    metrics\n\
             \x20   trusted_proxies 10.0.0.0/8\n    dns_refresh 90s\n\
             \x20   servers {\n        protocols h1 h2\n\
             \x20       expected_underscore_headers X_Probe\n    }\n}\n",
        );
        let site = write(
            dir.path(),
            "10-site.caddyfile",
            "http://:9000 {\n    respond \"ok\"\n}\n",
        );

        let merged = compile_multiple_files(&[globals, site]).expect("merges");

        assert_eq!(merged.global.http_port, 8080, "http_port was dropped");
        assert_eq!(merged.global.https_port, 8443, "https_port was dropped");
        assert_eq!(
            merged.global.trusted_proxies,
            vec!["10.0.0.0/8".to_string()],
            "trusted_proxies was dropped"
        );
        assert_eq!(
            merged.global.dns_refresh_secs, 90,
            "dns_refresh was dropped"
        );
        assert!(
            !merged.global.http3,
            "`protocols h1 h2` was dropped, so HTTP/3 stayed on"
        );
        assert_eq!(
            merged.global.expected_underscore_headers,
            vec!["X_Probe".to_string()],
            "expected_underscore_headers was dropped"
        );
    }

    /// 🛡️ Two files disagreeing about the underscore allowlist are refused,
    /// the way `client_ip_headers` already is: a silent last-one-wins would
    /// drop the first file's names without saying so.
    #[test]
    fn two_files_disagreeing_about_the_underscore_allowlist_are_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let first = write(
            dir.path(),
            "00-allowlist.caddyfile",
            "{\n    servers {\n        expected_underscore_headers X_Probe\n    }\n}\n",
        );
        let second = write(
            dir.path(),
            "10-allowlist.caddyfile",
            "{\n    servers {\n        expected_underscore_headers X_Other\n    }\n}\n",
        );
        let site = write(
            dir.path(),
            "20-site.caddyfile",
            "http://:9000 {\n    respond \"ok\"\n}\n",
        );

        let error = compile_multiple_files(&[first, second, site])
            .expect_err("two allowlists must not merge silently");
        assert!(
            error
                .to_string()
                .contains("expected_underscore_headers` is set differently"),
            "unexpected error: {error}"
        );
    }

    /// 🛡️ A request-dependent rewrite cannot share a proxy with the response
    /// cache: the key is the client URL, so two tenants would share one entry.
    #[test]
    fn a_request_dependent_rewrite_cannot_be_cached() {
        let error = compile(
            "http://127.0.0.1:8080 {\n    reverse_proxy 127.0.0.1:9000 {\n        rewrite /tenant/{http.request.header.X-Tenant}/page\n        cache {\n            ttl 60s\n        }\n    }\n}",
        )
        .expect_err("the combination must be refused");
        assert!(
            error.to_string().contains("cache cannot be combined"),
            "{error}"
        );
    }

    /// 🛡️ The other half of the cache/tenant check: any `header_up` carrying a
    /// placeholder — including `{header.*}` shorthand and `{http.vars.*}` —
    /// changes what the origin returns while the key stays the client's URL,
    /// so one tenant's response would answer another's request.
    #[test]
    fn a_request_dependent_header_up_cannot_be_cached() {
        for value in [
            "\"{http.request.header.X-Tenant}\"",
            "\"{header.X-Org}\"",
            "\"{http.vars.tenant}\"",
            "\"{query.tenant}\"",
        ] {
            let config = format!(
                "http://127.0.0.1:8080 {{\n    reverse_proxy 127.0.0.1:9000 {{\n        header_up X-Tenant {value}\n        cache {{\n            ttl 60s\n        }}\n    }}\n}}"
            );
            let error = compile(&config).expect_err(&format!("{value} must be refused"));
            assert!(
                error.to_string().contains("cache cannot be combined"),
                "{value}: {error}"
            );
        }
    }

    /// 🛡️ `header_up` regex replacement mutates upstream headers based on
    /// client input, so it cannot share a cached proxy.
    #[test]
    fn header_up_replace_cannot_be_cached() {
        let error = compile(
            "http://127.0.0.1:8080 {\n    reverse_proxy 127.0.0.1:9000 {\n        header_up >X-Tenant alice bob\n        cache {\n            ttl 60s\n        }\n    }\n}",
        )
        .expect_err("the combination must be refused");
        assert!(
            error.to_string().contains("cache cannot be combined"),
            "{error}"
        );
    }

    /// 🛡️ `request_header` or `vars` + `header_up` before a cached proxy
    /// mutates upstream headers outside the cache key and must be refused.
    #[test]
    fn request_header_or_vars_before_cache_is_refused() {
        let cases = [
            "http://127.0.0.1:8080 {\n    request_header X-Tenant {http.request.header.X-Org}\n    reverse_proxy 127.0.0.1:9000 {\n        cache {\n            ttl 60s\n        }\n    }\n}",
            "http://127.0.0.1:8080 {\n    vars tenant {http.request.header.X-Org}\n    reverse_proxy 127.0.0.1:9000 {\n        header_up X-Tenant \"{http.vars.tenant}\"\n        cache {\n            ttl 60s\n        }\n    }\n}",
        ];
        for config in cases {
            let error = compile(config).expect_err("the combination must be refused");
            assert!(
                error.to_string().contains("cache cannot be combined"),
                "{error}"
            );
        }
    }

    /// ✅ A literal header value contains no placeholders and does not vary
    /// per client, so it may still share one cached entry.
    #[test]
    fn static_literal_header_up_value_may_be_cached() {
        let compiled = compile(
            "http://127.0.0.1:8080 {\n    reverse_proxy 127.0.0.1:9000 {\n        header_up X-Tenant \"fixed\"\n        cache {\n            ttl 60s\n        }\n    }\n}",
        );
        assert!(compiled.is_ok(), "{:?}", compiled.err());
    }

    /// 🔐 The access logger needs every header a JWT handler reads, including
    /// one nested in a `handle_path` block.
    #[test]
    fn jwt_from_headers_are_collected_from_nested_handlers() {
        let config = compile(
            "http://127.0.0.1:8080 {\n    handle_path /api/* {\n        jwt {\n            from_header X-Assertion\n            secret HS256 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n            issuer https://id.example.test\n            audience api\n        }\n        respond \"ok\"\n    }\n}",
        )
        .expect("the nested jwt configuration must compile");
        assert_eq!(
            crate::compiler::jwt_token_headers(&config),
            vec!["X-Assertion".to_string()]
        );
    }

    /// 🚫 M-15: `jwt` must declare `issuer` and `audience` explicitly unless
    /// opted out with `allow_any_issuer` / `allow_any_audience`.
    #[test]
    fn jwt_requires_issuer_and_audience_unless_opted_out() {
        let missing_both = compile(
            "http://127.0.0.1:8080 {\n    jwt {\n        secret HS256 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n    }\n    respond \"ok\"\n}",
        )
        .expect_err("jwt without issuer must fail closed");
        assert!(
            missing_both.to_string().contains("issuer"),
            "{missing_both}"
        );

        let missing_aud = compile(
            "http://127.0.0.1:8080 {\n    jwt {\n        secret HS256 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n        issuer https://id.example.test\n    }\n    respond \"ok\"\n}",
        )
        .expect_err("jwt without audience must fail closed");
        assert!(
            missing_aud.to_string().contains("audience"),
            "{missing_aud}"
        );

        let opted_out = compile(
            "http://127.0.0.1:8080 {\n    jwt {\n        secret HS256 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n        allow_any_issuer\n        allow_any_audience\n    }\n    respond \"ok\"\n}",
        );
        assert!(opted_out.is_ok(), "{:?}", opted_out.err());
    }

    /// 🚫 A plaintext listener cannot carry a mutual-TLS policy.
    ///
    /// The block used to load, start with TLS disabled, and serve the
    /// protected content in the clear while the configuration claimed
    /// `client_auth`. Refuse the contradiction rather than log a line.
    #[test]
    fn a_plaintext_listener_cannot_claim_client_auth() {
        let error = compile(
            "http://127.0.0.1:8080 {\n    tls {\n        client_auth {\n            mode require_and_verify\n        }\n    }\n    respond \"secret\"\n}",
        )
        .expect_err("a plaintext listener with client_auth must be refused");
        let message = error.to_string();
        assert!(
            message.contains("plaintext") && message.contains("client_auth"),
            "{message}"
        );
    }

    /// 🚫 H-10: `client_auth` on `http_port` or mixed plaintext+TLS listeners
    /// must be refused at compile time instead of skipping mTLS at runtime.
    #[test]
    fn http_port_or_mixed_listeners_cannot_claim_client_auth() {
        // Bare `:http_port` in Caddyfile.
        let error = compile(
            "{\n    admin off\n    http_port 19080\n    https_port 19081\n}\n:19080 {\n    tls {\n        client_auth {\n            mode require\n        }\n    }\n    respond \"PLAINTEXT-PROTECTED\"\n}",
        )
        .expect_err("http_port listener with client_auth must be refused");
        assert!(
            error.to_string().contains("client_auth") && error.to_string().contains("plaintext"),
            "{error}"
        );

        // JSON ServerConfig mixing plaintext `:18080` and HTTPS `:18443`.
        let value = serde_json::json!({
            "global": { "http_port": 18080, "https_port": 18443 },
            "servers": [{
                "name": "mixed.example",
                "names": ["mixed.example"],
                "listen": [":18080", ":18443"],
                "tls": {
                    "internal": true,
                    "client_auth": { "mode": "require" }
                },
                "routes": [{
                    "path": "/*",
                    "handler": { "type": "respond", "status": 200, "body": "secret" }
                }]
            }]
        });
        let config: PingclairConfig = serde_json::from_value(value).expect("valid JSON");
        let error = compiler::validate_config(&config)
            .expect_err("mixed plaintext+TLS server with client_auth must be refused");
        assert!(
            error.to_string().contains("client_auth") && error.to_string().contains("plaintext"),
            "{error}"
        );
    }

    /// 🚫 H-06: explicitly enabling HTTP/3 on a listener that requires inbound
    /// PROXY protocol must be refused at compile time.
    #[test]
    fn proxy_protocol_listener_cannot_explicitly_enable_http3() {
        let error = compile(
            "{\n    admin off\n    trusted_proxies static 127.0.0.1/32\n    servers :19443 {\n        protocols h1 h2 h3\n        listener_wrappers {\n            proxy_protocol\n        }\n    }\n}\n:19443 {\n    tls internal\n    respond \"ok\"\n}",
        )
        .expect_err("proxy_protocol + explicit h3 must be refused");
        assert!(
            error.to_string().contains("proxy_protocol") && error.to_string().contains("HTTP/3"),
            "{error}"
        );
    }

    /// 🛡️ A bad regex in a JSON matcher is refused, not silently non-matching.
    ///
    /// The DSL adapter compiles the pattern and reports the error; a JSON
    /// document reached `validate_config`, which did not check it, and the
    /// runtime then skipped the regex and left the guard permanently false.
    #[test]
    fn a_bad_json_matcher_regex_is_refused() {
        let value = serde_json::json!({
            "servers": [{
                "name": "app.test",
                "names": ["app.test"],
                "listen": ["127.0.0.1:8080"],
                "routes": [{
                    "path": "/*",
                    "matcher": {"path_regexp": {"pattern": "("}},
                    "handler": {"type": "respond", "status": 200, "body": "public"}
                }]
            }]
        });
        let config: PingclairConfig = serde_json::from_value(value).expect("parses");
        let error = compiler::validate_config(&config).expect_err("the regex must be refused");
        assert!(error.to_string().contains("regular expression"), "{error}");
    }

    /// 🙈 A hide prefix with `..` is refused instead of hiding nothing.
    #[test]
    fn a_hide_prefix_with_a_dot_segment_is_refused() {
        let error = compile(
            "http://127.0.0.1:8080 {\n    root * /srv\n    file_server {\n        hide sub/../private\n    }\n}",
        )
        .expect_err("a hide prefix containing .. must be refused");
        assert!(error.to_string().contains("`..` component"), "{error}");
    }

    /// 🪵 A log channel declared in one file must still exist after another
    /// file is merged in.
    ///
    /// The logging config was replaced wholesale whenever a later file had a
    /// non-empty level — and the level defaults to `info`, so *every* file
    /// replaced it. A channel declared in `00-logging.pingclair` vanished the
    /// moment a second file existed, and the site referencing it then failed
    /// validation for a reason that pointed at the wrong file.
    #[test]
    fn a_channel_declared_in_one_file_survives_another() {
        let dir = tempfile::tempdir().expect("tempdir");
        let channels = write(
            dir.path(),
            "00-logging.caddyfile",
            "{\n    log audit {\n        output stderr\n    }\n}\n",
        );
        let site = write(
            dir.path(),
            "10-site.caddyfile",
            "http://:9000 {\n    log audit\n    respond \"ok\"\n}\n",
        );

        let merged = compile_multiple_files(&[channels, site]).expect("merges");
        assert!(
            merged.logging.channels.contains_key("audit"),
            "the channel was wiped by the second file"
        );
    }
}
