// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🛠️ External command DNS-01 driver (`dns exec <command>`).
//!
//! Spawning a configured hook binary or script lets Pingclair reuse existing
//! ACME shell integrations (`acme.sh` DNS hooks, Certbot manual auth hooks, or
//! site-local scripts) without compiling per-vendor code into the proxy.
//!
//! 🔐 Challenge inputs and configured secrets travel exclusively through
//! process environment variables (`PINGCLAIR_DNS01_*` and `CERTBOT_*`), never
//! via `argv` or shell interpolation, because command arguments are readable by
//! other local users through `ps` and `/proc/<pid>/cmdline`.

use super::credentials::Credential;
use super::locks::KeyLocks;
use super::record::canonical_name;
use super::{DnsError, DnsProvider, RecordHandle};
use async_trait::async_trait;
use parking_lot::RwLock;
use std::collections::{BTreeMap, HashMap};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

/// ⏱️ Default per-hook deadline when `dns_request_timeout` is unset.
pub const DEFAULT_EXEC_TIMEOUT: Duration = Duration::from_secs(60);

/// 📦 Maximum stdout/stderr bytes buffered per hook execution.
const MAX_CAPTURE_BYTES: usize = 64 * 1024;

/// 📦 Maximum `present` stdout bytes kept for `CERTBOT_AUTH_OUTPUT`.
const MAX_AUTH_STDOUT_BYTES: usize = 4 * 1024;

/// ✂️ Maximum UTF-8 characters surfaced from stderr when a hook exits non-zero.
const MAX_ERROR_PREVIEW_CHARS: usize = 512;

/// 🔒 Minimum secret length scrubbed from stderr previews so single-digit flags
/// never corrupt ordinary error prose.
const MIN_SCRUB_SECRET_LEN: usize = 4;

/// 🔒 OS baseline variables safe to inherit into `dns exec` hook processes.
///
/// Clearing the parent environment before populating this allowlist prevents
/// unrelated service credentials (`EnvironmentFile=`) or dynamic-linker hooks
/// (`LD_PRELOAD`, `DYLD_*`) from reaching arbitrary DNS hook scripts.
const SAFE_INHERITED_ENV: [&str; 12] = [
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "TZ",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "SYSTEMROOT",
];

/// 🔍 Conservative default search path used if the parent process has no `PATH`.
const FALLBACK_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// 🛡️ Dynamic-linker variable prefixes that can inject or redirect shared
/// libraries inside a `dns exec` hook process.
const BLOCKED_LINKER_ENV_PREFIXES: [&str; 2] = ["LD_", "DYLD_"];

/// 🛡️ Shell, loader, resolver, and OpenSSL variables that alter command
/// lookup, word splitting, shell startup scripts, DNS overrides, or TLS module
/// loading inside a `dns exec` hook process.
const BLOCKED_SHELL_EXEC_ENV_NAMES: [&str; 16] = [
    "IFS",
    "CDPATH",
    "ENV",
    "BASH_ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "ZDOTDIR",
    "FPATH",
    "GCONV_PATH",
    "LOCPATH",
    "NLSPATH",
    "HOSTALIASES",
    "RESOLV_HOST_CONF",
    "OPENSSL_CONF",
    "OPENSSL_MODULES",
];

/// 🛡️ Runtime flags and module-search variables that inject code when a hook
/// runs under Perl, Python, Node.js, Ruby, Java, or Go.
const BLOCKED_INTERPRETER_ENV_NAMES: [&str; 17] = [
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "PERL5DB",
    "PERL5DB_THREADED",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "NODE_OPTIONS",
    "NODE_PATH",
    "RUBYOPT",
    "RUBYLIB",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "GOFLAGS",
];

/// 🛠️ Configuration for [`ExecProvider`].
#[derive(Debug, Clone)]
pub struct ExecOptions {
    /// 🧹 Optional separate executable invoked during `cleanup`.
    pub cleanup_program: Option<String>,
    /// 🔐 Secret environment variables forwarded to the child process.
    env: BTreeMap<String, Credential>,
    /// 🏢 Optional authoritative zone forwarded as `PINGCLAIR_DNS01_ZONE`.
    pub zone: Option<String>,
    /// ⏱️ Maximum duration one hook invocation may run before being killed.
    pub request_timeout: Duration,
}

impl Default for ExecOptions {
    fn default() -> Self {
        Self {
            cleanup_program: None,
            env: BTreeMap::new(),
            zone: None,
            request_timeout: DEFAULT_EXEC_TIMEOUT,
        }
    }
}

impl ExecOptions {
    /// 🧹 Sets an optional separate executable for cleanup hooks.
    pub fn with_cleanup_program(mut self, cleanup_program: Option<String>) -> Self {
        self.cleanup_program = cleanup_program;
        self
    }

    /// 🏢 Sets `PINGCLAIR_DNS01_ZONE` when configured via `dns_zone`.
    pub fn with_zone(mut self, zone: Option<String>) -> Self {
        self.zone = zone;
        self
    }

    /// ⏱️ Overrides the hook execution deadline when `dns_request_timeout` is set.
    pub fn with_request_timeout(mut self, timeout: Option<Duration>) -> Self {
        if let Some(timeout) = timeout {
            self.request_timeout = timeout;
        }
        self
    }

    /// 🔐 Adds environment variables passed to the hook process (`Debug`-redacted).
    pub fn with_env<I, K, V>(mut self, entries: I) -> Result<Self, DnsError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        for (raw_name, raw_value) in entries {
            let name = raw_name.into();
            validate_env_name(&name)?;
            let cred = Credential::allow_empty(raw_value.into(), &name)?;
            self.env.insert(name, cred);
        }
        Ok(self)
    }
}

/// 🧾 Recorded state for one deployed external TXT challenge.
struct ExecDeployment {
    fqdn: String,
    value: String,
    ttl_secs: u64,
    auth_stdout: String,
}

/// 🛠️ A [`DnsProvider`] that delegates TXT creation and removal to an external
/// executable with challenge state in environment variables.
pub struct ExecProvider {
    program: String,
    cleanup_program: Option<String>,
    env: BTreeMap<String, Credential>,
    zone_override: Option<String>,
    request_timeout: Duration,
    locks: KeyLocks,
    deployments: RwLock<HashMap<RecordHandle, ExecDeployment>>,
    by_challenge: RwLock<HashMap<(String, String), RecordHandle>>,
    next_id: AtomicU64,
}

impl ExecProvider {
    /// 🛠️ Constructs an external hook provider with default options.
    pub fn new(program: impl Into<String>) -> Result<Self, DnsError> {
        Self::with_options(program, ExecOptions::default())
    }

    /// 🛠️ Constructs an external hook provider from validated options.
    pub fn with_options(
        program: impl Into<String>,
        options: ExecOptions,
    ) -> Result<Self, DnsError> {
        let program = validate_program_path("command", program.into())?;
        let cleanup_program = options
            .cleanup_program
            .map(|path| validate_program_path("cleanup", path))
            .transpose()?;
        let zone_override = options.zone.as_deref().map(canonical_name).transpose()?;
        if options.request_timeout.is_zero() {
            return Err(DnsError::Config(
                "dns exec `request_timeout` cannot be zero".into(),
            ));
        }

        Ok(Self {
            program,
            cleanup_program,
            env: options.env,
            zone_override,
            request_timeout: options.request_timeout,
            locks: KeyLocks::default(),
            deployments: RwLock::new(HashMap::new()),
            by_challenge: RwLock::new(HashMap::new()),
            next_id: AtomicU64::new(1),
        })
    }

    /// 🏃 Spawns `executable` directly (no shell, empty `argv`) with sanitized
    /// challenge variables and enforces `self.request_timeout`.
    async fn run_hook(
        &self,
        executable: &str,
        action: &str,
        fqdn: &str,
        value: &str,
        ttl_secs: u64,
        auth_stdout: Option<&str>,
    ) -> Result<String, DnsError> {
        let certbot_domain = fqdn.strip_prefix("_acme-challenge.").unwrap_or(fqdn);

        let mut command = tokio::process::Command::new(executable);
        command
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        for key in SAFE_INHERITED_ENV {
            if let Some(val) = std::env::var_os(key) {
                command.env(key, val);
            } else if key == "PATH" {
                command.env(key, FALLBACK_PATH);
            }
        }

        // 🔐 Configured credentials run after the inherited baseline (and
        // `validate_env_name` blocks `PATH`, dynamic-linker, shell-injection,
        // and reserved challenge names), then runtime challenge variables are
        // set last so system state is always authoritative.
        for (name, secret) in &self.env {
            command.env(name, secret.expose());
        }

        command
            .env("PINGCLAIR_DNS01_ACTION", action)
            .env("PINGCLAIR_DNS01_FQDN", fqdn)
            .env("PINGCLAIR_DNS01_VALUE", value)
            .env("PINGCLAIR_DNS01_TTL", ttl_secs.to_string())
            .env("CERTBOT_DOMAIN", certbot_domain)
            .env("CERTBOT_VALIDATION", value);

        match &self.zone_override {
            Some(zone) => {
                command.env("PINGCLAIR_DNS01_ZONE", zone);
            }
            None => {
                command.env_remove("PINGCLAIR_DNS01_ZONE");
            }
        }

        match auth_stdout {
            Some(previous) => {
                command.env("CERTBOT_AUTH_OUTPUT", previous);
            }
            None => {
                command.env_remove("CERTBOT_AUTH_OUTPUT");
            }
        }

        let mut child = command.spawn().map_err(|error| {
            DnsError::Transport(format!(
                "failed to start `dns exec` `{executable}`: {error}"
            ))
        })?;

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let timed = tokio::time::timeout(self.request_timeout, async {
            tokio::join!(
                read_optional_bounded(stdout, MAX_CAPTURE_BYTES),
                read_optional_bounded(stderr, MAX_CAPTURE_BYTES),
                child.wait(),
            )
        })
        .await;

        let (stdout_res, stderr_res, status_res) = match timed {
            Ok(results) => results,
            Err(_) => {
                // 🧹 Terminate and reap the timed-out hook process so it cannot
                // linger after abandoning the challenge.
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(DnsError::Transport(format!(
                    "`dns exec` `{executable}` ({action}) timed out after {}ms",
                    self.request_timeout.as_millis()
                )));
            }
        };

        let status = status_res.map_err(|error| {
            DnsError::Transport(format!(
                "failed waiting for `dns exec` `{executable}`: {error}"
            ))
        })?;
        let captured_stdout = stdout_res.unwrap_or_default();
        let captured_stderr = stderr_res.unwrap_or_default();

        if !status.success() {
            let stderr_preview = scrub_and_truncate(
                &String::from_utf8_lossy(&captured_stderr),
                &self.env,
                MAX_ERROR_PREVIEW_CHARS,
            );
            let detail = match status.code() {
                Some(code) => format!("exit status {code}"),
                None => "terminated by signal".to_string(),
            };
            if stderr_preview.is_empty() {
                return Err(DnsError::Api(format!(
                    "`dns exec` `{executable}` ({action}) failed with {detail}"
                )));
            }
            return Err(DnsError::Api(format!(
                "`dns exec` `{executable}` ({action}) failed with {detail}: {stderr_preview}"
            )));
        }

        let text = String::from_utf8_lossy(&captured_stdout);
        let trimmed = text.trim_end_matches(['\r', '\n']);
        let boundary = floor_char_boundary(trimmed, MAX_AUTH_STDOUT_BYTES);
        Ok(trimmed[..boundary].to_string())
    }
}

#[async_trait]
impl DnsProvider for ExecProvider {
    fn name(&self) -> &'static str {
        "exec"
    }

    async fn upsert_txt(
        &self,
        fqdn: &str,
        value: &str,
        ttl_secs: u64,
    ) -> Result<RecordHandle, DnsError> {
        let fqdn = sanitize_fqdn(fqdn)?;
        sanitize_txt_value(value)?;

        let _guard = self.locks.acquire((fqdn.clone(), String::new())).await;
        if let Some(existing) = self
            .by_challenge
            .read()
            .get(&(fqdn.clone(), value.to_string()))
            .cloned()
        {
            return Ok(existing);
        }

        let auth_stdout = self
            .run_hook(&self.program, "present", &fqdn, value, ttl_secs, None)
            .await?;

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let handle = format!("exec:{id}");

        let deployment = ExecDeployment {
            fqdn: fqdn.clone(),
            value: value.to_string(),
            ttl_secs,
            auth_stdout,
        };
        self.deployments.write().insert(handle.clone(), deployment);
        self.by_challenge
            .write()
            .insert((fqdn, value.to_string()), handle.clone());

        Ok(handle)
    }

    async fn delete_txt(&self, handle: &RecordHandle) -> Result<(), DnsError> {
        let Some((fqdn, value, ttl_secs, auth_stdout)) =
            self.deployments.read().get(handle).map(|entry| {
                (
                    entry.fqdn.clone(),
                    entry.value.clone(),
                    entry.ttl_secs,
                    entry.auth_stdout.clone(),
                )
            })
        else {
            return Ok(());
        };

        let _guard = self.locks.acquire((fqdn.clone(), String::new())).await;
        // 🔎 Re-check inside the per-FQDN lock in case another cleanup ran first.
        if !self.deployments.read().contains_key(handle) {
            return Ok(());
        }

        let cleanup_bin = self.cleanup_program.as_deref().unwrap_or(&self.program);
        self.run_hook(
            cleanup_bin,
            "cleanup",
            &fqdn,
            &value,
            ttl_secs,
            Some(&auth_stdout),
        )
        .await?;

        self.deployments.write().remove(handle);
        self.by_challenge.write().remove(&(fqdn, value));
        Ok(())
    }
}

fn validate_program_path(label: &str, path: String) -> Result<String, DnsError> {
    if path.trim().is_empty() {
        return Err(DnsError::Config(format!(
            "dns exec `{label}` path cannot be blank"
        )));
    }
    if path.contains('\0') {
        return Err(DnsError::Config(format!(
            "dns exec `{label}` path cannot contain a NUL byte"
        )));
    }
    Ok(path)
}

/// 🚫 Returns the refusal reason for dangerous or reserved `dns exec`
/// environment variable names, or `None` when the name is permitted.
///
/// Re-exported through `pingclair_core::config` so configuration validation
/// and runtime hook execution enforce the exact same blocklist.
pub fn blocked_exec_env_reason(name: &str) -> Option<&'static str> {
    // 🛡️ Fold ASCII case so lowercase or mixed-case spellings (such as
    // `ld_preload` or `Path`) cannot slip past review or affect
    // case-insensitive environments.
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("PINGCLAIR_DNS01_") || upper.starts_with("CERTBOT_") {
        return Some("uses a reserved challenge prefix (`PINGCLAIR_DNS01_` or `CERTBOT_`)");
    }
    if upper == "PATH" {
        return Some(
            "cannot override `PATH` because it changes executable lookup for the hook and its \
             subprocesses; inherit `PATH` from the parent environment or pass absolute paths in \
             the hook command and scripts",
        );
    }
    if upper == "GLIBC_TUNABLES"
        || BLOCKED_LINKER_ENV_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix))
    {
        return Some(
            "is blocked because dynamic-linker variables (`LD_*`, `DYLD_*`, `GLIBC_TUNABLES`) \
             can alter loader behavior or inject code into the hook process",
        );
    }
    if BLOCKED_SHELL_EXEC_ENV_NAMES.contains(&upper.as_str()) {
        return Some(
            "is blocked because it can alter shell startup, word splitting, loader or resolver \
             lookup, or OpenSSL configuration in the hook process",
        );
    }
    if BLOCKED_INTERPRETER_ENV_NAMES.contains(&upper.as_str()) {
        return Some(
            "is blocked because it can inject flags or code into Perl, Python, Node.js, Ruby, \
             Java, or Go hook processes",
        );
    }
    None
}

fn validate_env_name(name: &str) -> Result<(), DnsError> {
    let mut chars = name.chars();
    let valid = chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_');
    if !valid {
        return Err(DnsError::Config(format!(
            "dns exec environment variable `{name}` must match ASCII `[A-Za-z_][A-Za-z0-9_]*`"
        )));
    }
    if let Some(reason) = blocked_exec_env_reason(name) {
        return Err(DnsError::Config(format!(
            "dns exec environment variable `{name}` {reason}"
        )));
    }
    Ok(())
}

fn sanitize_fqdn(fqdn: &str) -> Result<String, DnsError> {
    let canonical = canonical_name(fqdn)?;
    if !canonical
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(DnsError::Config(format!(
            "challenge domain `{canonical}` contains characters disallowed in a DNS record name"
        )));
    }
    Ok(canonical)
}

fn sanitize_txt_value(value: &str) -> Result<(), DnsError> {
    if value.is_empty() {
        return Err(DnsError::Config(
            "DNS-01 challenge value cannot be empty".into(),
        ));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'=' | b'+' | b'.'))
    {
        return Err(DnsError::Config(
            "DNS-01 challenge value contains disallowed characters".into(),
        ));
    }
    Ok(())
}

async fn read_optional_bounded<R: AsyncRead + Unpin>(
    reader: Option<R>,
    limit: usize,
) -> std::io::Result<Vec<u8>> {
    let Some(mut reader) = reader else {
        return Ok(Vec::new());
    };
    let mut captured = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let count = reader.read(&mut buf).await?;
        if count == 0 {
            break;
        }
        // 📦 Stop retaining bytes at `limit` while continuing to drain the pipe
        // so verbose hook scripts never deadlock on a full OS pipe buffer.
        if captured.len() < limit {
            let keep = (limit - captured.len()).min(count);
            captured.extend_from_slice(&buf[..keep]);
        }
    }
    Ok(captured)
}

fn scrub_and_truncate(raw: &str, env: &BTreeMap<String, Credential>, max_chars: usize) -> String {
    let mut cleaned = raw.to_string();
    // 🔒 Replace longer secret values before shorter ones so a prefix secret
    // cannot break matching and leave a longer token's suffix visible; scrub
    // before trimming so secrets with boundary whitespace are still caught.
    let mut secrets: Vec<&str> = env
        .values()
        .map(Credential::expose)
        .filter(|exposed| exposed.len() >= MIN_SCRUB_SECRET_LEN)
        .collect();
    secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    for exposed in secrets {
        if cleaned.contains(exposed) {
            cleaned = cleaned.replace(exposed, "[redacted]");
        }
    }
    let cleaned = cleaned.trim();
    let truncated: String = cleaned.chars().take(max_chars).collect();
    if cleaned.chars().count() > max_chars {
        format!("{truncated}...")
    } else {
        truncated
    }
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if s.len() <= max_bytes {
        return s.len();
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_env_blocks_loader_shell_interpreter_and_reserved_names() {
        for (name, needle) in [
            ("LD_PRELOAD", "dynamic-linker"),
            ("LD_LIBRARY_PATH", "dynamic-linker"),
            ("ld_preload", "dynamic-linker"),
            ("DYLD_INSERT_LIBRARIES", "dynamic-linker"),
            ("dyld_insert_libraries", "dynamic-linker"),
            ("GLIBC_TUNABLES", "dynamic-linker"),
            ("PATH", "absolute paths"),
            ("Path", "absolute paths"),
            ("IFS", "shell startup"),
            ("CDPATH", "shell startup"),
            ("ENV", "shell startup"),
            ("BASH_ENV", "shell startup"),
            ("SHELLOPTS", "shell startup"),
            ("BASHOPTS", "shell startup"),
            ("PS4", "shell startup"),
            ("ZDOTDIR", "shell startup"),
            ("FPATH", "shell startup"),
            ("GCONV_PATH", "shell startup"),
            ("LOCPATH", "shell startup"),
            ("NLSPATH", "shell startup"),
            ("HOSTALIASES", "shell startup"),
            ("RESOLV_HOST_CONF", "shell startup"),
            ("OPENSSL_CONF", "shell startup"),
            ("OPENSSL_MODULES", "shell startup"),
            ("PERL5OPT", "inject flags or code"),
            ("PERL5LIB", "inject flags or code"),
            ("PERLLIB", "inject flags or code"),
            ("PERL5DB", "inject flags or code"),
            ("PERL5DB_THREADED", "inject flags or code"),
            ("PYTHONSTARTUP", "inject flags or code"),
            ("PYTHONPATH", "inject flags or code"),
            ("PYTHONHOME", "inject flags or code"),
            ("PYTHONUSERBASE", "inject flags or code"),
            ("NODE_OPTIONS", "inject flags or code"),
            ("NODE_PATH", "inject flags or code"),
            ("RUBYOPT", "inject flags or code"),
            ("RUBYLIB", "inject flags or code"),
            ("JAVA_TOOL_OPTIONS", "inject flags or code"),
            ("_JAVA_OPTIONS", "inject flags or code"),
            ("JDK_JAVA_OPTIONS", "inject flags or code"),
            ("GOFLAGS", "inject flags or code"),
            ("PINGCLAIR_DNS01_ACTION", "reserved"),
            ("pingclair_dns01_zone", "reserved"),
            ("certbot_domain", "reserved"),
        ] {
            let error = ExecOptions::default()
                .with_env([(name, "secret-val-should-not-leak")])
                .expect_err(&format!("must refuse `{name}`"));
            assert!(
                matches!(error, DnsError::Config(_)),
                "unexpected error variant for `{name}`: {error:?}"
            );
            let message = error.to_string();
            assert!(
                message.to_ascii_lowercase().contains(needle),
                "expected `{needle}` for `{name}`, got `{message}`"
            );
            assert!(
                !message.contains("secret-val-should-not-leak"),
                "error leaked env value for `{name}`: `{message}`"
            );
        }

        // 👍 Ordinary credential, tuning, near-miss, and hook-context
        // variables remain accepted.
        let options = ExecOptions::default()
            .with_env([
                ("CF_API_TOKEN", "cf-token"),
                ("HOOK_TIMEOUT", "30"),
                ("API_ENV", "production"),
                ("ZONE_PATH", "/zones/example"),
                ("API_PATH", "/v1/dns"),
                ("MY_LD_MODE", "strict"),
                ("CERTBOTISH", "1"),
                ("HOME", "/var/lib/pingclair"),
                ("TMPDIR", "/tmp/pingclair"),
                ("SSL_CERT_FILE", "/etc/ssl/custom-ca.pem"),
                ("SSL_CERT_DIR", "/etc/ssl/certs"),
                ("XDG_CONFIG_HOME", "/etc/pingclair"),
            ])
            .expect("legitimate env vars must be accepted");
        assert_eq!(options.env.len(), 12);
    }
}
