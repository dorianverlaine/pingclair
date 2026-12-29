// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🗂️ Shared validation for named `filesystem` backends (`local` and `s3`).
//!
//! Keeping validation here gives `pingclair-config` (compile / Admin `/load`)
//! and `pingclair-static` (runtime registry construction) one authoritative
//! rule set so the two layers cannot drift apart.

use super::FilesystemBackendConfig;
use super::secret::SecretString;
use std::net::IpAddr;
use std::path::PathBuf;

/// 📦 Built-in filesystem backend module names compiled into this build.
pub const BUILTIN_FILESYSTEM_MODULES: &[&str] = &["local", "s3"];

const VALID_S3_OPTIONS: &str = "bucket, region, endpoint (or host), prefix, access_key (or access_id / access_key_id), secret_key (or secret_access_key), session_token, use_path_style (or force_path_style), insecure, ca_root, timeout";

/// 🧾 Validated S3-compatible read-only filesystem configuration.
#[derive(Debug, Clone)]
pub struct ValidatedS3FilesystemConfig {
    pub bucket: String,
    pub region: Option<String>,
    pub endpoint: Option<String>,
    pub prefix: Option<String>,
    pub access_key: Option<SecretString>,
    pub secret_key: Option<SecretString>,
    pub session_token: Option<SecretString>,
    pub use_path_style: Option<bool>,
    pub insecure: bool,
    pub ca_root: Option<String>,
    pub timeout_secs: Option<u64>,
}

/// 🗂️ Validated backend configuration ready for `FilesystemRegistry` construction.
#[derive(Debug, Clone)]
pub enum ValidatedFilesystemBackend {
    Local { root: Option<PathBuf> },
    S3(ValidatedS3FilesystemConfig),
}

/// 🛡️ Validates one named backend declared in `global.filesystems`.
pub fn validate_filesystem_backend_config(
    name: &str,
    cfg: &FilesystemBackendConfig,
) -> Result<ValidatedFilesystemBackend, String> {
    if name.is_empty()
        || name.contains(char::is_whitespace)
        || name.contains('{')
        || name.contains('}')
    {
        return Err(format!(
            "filesystem name `{name}` must be non-empty and contain no whitespace or braces"
        ));
    }

    match cfg.module.as_str() {
        "local" => validate_local_backend(name, cfg),
        "s3" => validate_s3_backend(name, cfg),
        other => Err(format!(
            "filesystem `{name}` uses unknown module `{other}`; built-in modules in this build: {}",
            BUILTIN_FILESYSTEM_MODULES.join(", ")
        )),
    }
}

fn validate_local_backend(
    name: &str,
    cfg: &FilesystemBackendConfig,
) -> Result<ValidatedFilesystemBackend, String> {
    if cfg.arguments.len() > 1 {
        return Err(format!(
            "filesystem `{name}` (module `local`) accepts at most 1 positional root argument, got {}",
            cfg.arguments.len()
        ));
    }
    let mut root_option: Option<String> = None;
    for (key, values) in &cfg.options {
        match key.as_str() {
            "root" => {
                let [value] = values.as_slice() else {
                    return Err(format!(
                        "filesystem `{name}` option `root` requires exactly 1 argument, got {}",
                        values.len()
                    ));
                };
                root_option = Some(value.clone());
            }
            other => {
                return Err(format!(
                    "filesystem `{name}` (module `local`) does not recognize option `{other}`; valid options: `root`"
                ));
            }
        }
    }
    if !cfg.arguments.is_empty() && root_option.is_some() {
        return Err(format!(
            "filesystem `{name}` (module `local`) sets `root` both positionally and inside the block; specify it once"
        ));
    }
    let raw_root = cfg.arguments.first().cloned().or(root_option);
    match raw_root {
        Some(root) if root.trim().is_empty() || root.contains('\0') => Err(format!(
            "filesystem `{name}` (module `local`) root path must be non-empty without NUL bytes"
        )),
        Some(root) => Ok(ValidatedFilesystemBackend::Local {
            root: Some(PathBuf::from(root)),
        }),
        None => Ok(ValidatedFilesystemBackend::Local { root: None }),
    }
}

fn validate_s3_backend(
    name: &str,
    cfg: &FilesystemBackendConfig,
) -> Result<ValidatedFilesystemBackend, String> {
    if cfg.arguments.len() > 1 {
        return Err(format!(
            "filesystem `{name}` (module `s3`) accepts at most 1 positional bucket argument, got {}",
            cfg.arguments.len()
        ));
    }

    let mut bucket: Option<String> = cfg.arguments.first().cloned();
    let mut region: Option<String> = None;
    let mut endpoint: Option<String> = None;
    let mut prefix: Option<String> = None;
    let mut access_key: Option<SecretString> = None;
    let mut secret_key: Option<SecretString> = None;
    let mut session_token: Option<SecretString> = None;
    let mut use_path_style: Option<bool> = None;
    let mut insecure = false;
    let mut ca_root: Option<String> = None;
    let mut timeout_secs: Option<u64> = None;

    for (key, values) in &cfg.options {
        match key.as_str() {
            "bucket" => {
                if bucket.is_some() {
                    return Err(format!(
                        "filesystem `{name}` (module `s3`) sets `bucket` more than once"
                    ));
                }
                bucket = Some(expect_one(name, "bucket", values)?.to_string());
            }
            "region" => {
                let value = expect_one(name, "region", values)?;
                if value.trim().is_empty() || value.chars().any(char::is_control) {
                    return Err(format!(
                        "filesystem `{name}` (module `s3`) `region` must be non-empty without control characters"
                    ));
                }
                region = Some(value.trim().to_string());
            }
            "endpoint" | "host" => {
                if endpoint.is_some() {
                    return Err(format!(
                        "filesystem `{name}` (module `s3`) cannot set both `endpoint` and `host`"
                    ));
                }
                let value = expect_one(name, key, values)?.trim();
                if value.chars().any(char::is_control) {
                    return Err(format!(
                        "filesystem `{name}` (module `s3`) `{key}` must not contain control characters"
                    ));
                }
                endpoint = Some(value.to_string());
            }
            "prefix" => {
                let raw = expect_one(name, "prefix", values)?;
                let trimmed = raw.trim().trim_matches('/');
                if !trimmed.is_empty() {
                    if trimmed.contains('\0') || trimmed.contains('\\') {
                        return Err(format!(
                            "filesystem `{name}` (module `s3`) `prefix` must not contain NUL bytes or backslashes"
                        ));
                    }
                    if trimmed
                        .split('/')
                        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
                    {
                        return Err(format!(
                            "filesystem `{name}` (module `s3`) `prefix` must not contain empty, `.`, or `..` segments"
                        ));
                    }
                    prefix = Some(trimmed.to_string());
                } else {
                    prefix = None;
                }
            }
            "access_key" | "access_id" | "access_key_id" => {
                if access_key.is_some() {
                    return Err(format!(
                        "filesystem `{name}` (module `s3`) sets `access_key` under more than one alias"
                    ));
                }
                let value = validate_secret_option(name, key, expect_one(name, key, values)?)?;
                access_key = Some(SecretString::from(value));
            }
            "secret_key" | "secret_access_key" => {
                if secret_key.is_some() {
                    return Err(format!(
                        "filesystem `{name}` (module `s3`) sets `secret_key` under more than one alias"
                    ));
                }
                let value = validate_secret_option(name, key, expect_one(name, key, values)?)?;
                secret_key = Some(SecretString::from(value));
            }
            "session_token" => {
                let value = validate_secret_option(
                    name,
                    "session_token",
                    expect_one(name, "session_token", values)?,
                )?;
                session_token = Some(SecretString::from(value));
            }
            "use_path_style" | "force_path_style" => {
                if use_path_style.is_some() {
                    return Err(format!(
                        "filesystem `{name}` (module `s3`) cannot set both `use_path_style` and `force_path_style`"
                    ));
                }
                use_path_style = Some(parse_bool_option(name, key, values)?);
            }
            "insecure" => {
                insecure = parse_bool_option(name, "insecure", values)?;
            }
            "ca_root" => {
                let value = expect_one(name, "ca_root", values)?;
                if value.trim().is_empty()
                    || value.contains('\0')
                    || value.chars().any(char::is_control)
                {
                    return Err(format!(
                        "filesystem `{name}` (module `s3`) `ca_root` must be a non-empty path without control characters"
                    ));
                }
                ca_root = Some(value.to_string());
            }
            "timeout" => {
                timeout_secs = Some(parse_timeout_secs(
                    name,
                    expect_one(name, "timeout", values)?,
                )?);
            }
            other => {
                return Err(format!(
                    "filesystem `{name}` (module `s3`) does not recognize option `{other}`; valid options: {VALID_S3_OPTIONS}"
                ));
            }
        }
    }

    let bucket = bucket
        .map(|b| b.trim().to_string())
        .filter(|b| !b.is_empty())
        .ok_or_else(|| {
            format!("filesystem `{name}` (module `s3`) requires a non-empty `bucket`")
        })?;
    if !bucket.is_ascii()
        || bucket.chars().any(|ch| {
            ch.is_control()
                || ch.is_whitespace()
                || matches!(ch, '/' | '\\' | '?' | '#' | '@' | ':' | '%')
        })
    {
        return Err(format!(
            "filesystem `{name}` (module `s3`) `bucket` must be an ASCII name without slashes, query/fragment delimiters, whitespace, or control characters"
        ));
    }

    validate_s3_endpoint(name, endpoint.as_deref(), insecure)?;

    let has_access = access_key
        .as_ref()
        .is_some_and(|s| !s.expose().trim().is_empty());
    let has_secret = secret_key
        .as_ref()
        .is_some_and(|s| !s.expose().trim().is_empty());
    if has_access != has_secret {
        return Err(format!(
            "filesystem `{name}` (module `s3`) requires both `access_key` and `secret_key` when either is set"
        ));
    }

    Ok(ValidatedFilesystemBackend::S3(
        ValidatedS3FilesystemConfig {
            bucket,
            region,
            endpoint,
            prefix,
            access_key,
            secret_key,
            session_token,
            use_path_style,
            insecure,
            ca_root,
            timeout_secs,
        },
    ))
}

fn validate_s3_endpoint(name: &str, endpoint: Option<&str>, insecure: bool) -> Result<(), String> {
    let Some(raw) = endpoint else {
        if insecure {
            return Err(format!(
                "filesystem `{name}` (module `s3`) `insecure` only applies to plaintext `http://` endpoints"
            ));
        }
        return Ok(());
    };
    if raw.is_empty()
        || raw.contains('?')
        || raw.contains('#')
        || raw.contains('\\')
        || raw.chars().any(char::is_whitespace)
    {
        return Err(format!(
            "filesystem `{name}` (module `s3`) `endpoint` must be a non-empty URL without query, fragment, backslashes, or whitespace"
        ));
    }
    let lower = raw.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("https://").map(|_| &raw[8..]) {
        if insecure {
            return Err(format!(
                "filesystem `{name}` (module `s3`) `insecure` cannot be combined with an `https://` endpoint; use `ca_root` for private CAs"
            ));
        }
        let authority = rest.split('/').next().unwrap_or("");
        validate_s3_authority(name, authority)?;
    } else if let Some(rest) = lower.strip_prefix("http://").map(|_| &raw[7..]) {
        let authority = rest.split('/').next().unwrap_or("");
        let host = validate_s3_authority(name, authority)?;
        let loopback = host.eq_ignore_ascii_case("localhost")
            || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        if !loopback && !insecure {
            return Err(format!(
                "filesystem `{name}` (module `s3`) non-loopback `http://` endpoint requires `insecure true`"
            ));
        }
    } else if lower.contains("://") {
        return Err(format!(
            "filesystem `{name}` (module `s3`) `endpoint` scheme must be `http://` or `https://`"
        ));
    } else {
        if insecure {
            return Err(format!(
                "filesystem `{name}` (module `s3`) `insecure` cannot be used with a schemeless endpoint (which defaults to `https://`)"
            ));
        }
        let authority = raw.split('/').next().unwrap_or("");
        validate_s3_authority(name, authority)?;
    }
    Ok(())
}

fn validate_s3_authority<'a>(name: &str, authority: &'a str) -> Result<&'a str, String> {
    if authority.is_empty() || authority.contains('@') {
        return Err(format!(
            "filesystem `{name}` (module `s3`) `endpoint` must have a host without embedded credentials"
        ));
    }
    if let Some(after) = authority.strip_prefix('[') {
        let (v6, tail) = after.split_once(']').ok_or_else(|| {
            format!("filesystem `{name}` (module `s3`) `endpoint` has an unclosed IPv6 bracket")
        })?;
        if v6.is_empty() {
            return Err(format!(
                "filesystem `{name}` (module `s3`) `endpoint` has an empty IPv6 host"
            ));
        }
        if !tail.is_empty() {
            let port_str = tail.strip_prefix(':').ok_or_else(|| {
                format!("filesystem `{name}` (module `s3`) `endpoint` has an invalid authority")
            })?;
            validate_s3_port(name, port_str)?;
        }
        Ok(v6)
    } else if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return Err(format!(
                "filesystem `{name}` (module `s3`) `endpoint` IPv6 host must be enclosed in brackets"
            ));
        }
        validate_s3_port(name, port_str)?;
        Ok(host)
    } else {
        Ok(authority)
    }
}

fn validate_s3_port(name: &str, raw: &str) -> Result<(), String> {
    let port = raw.parse::<u16>().map_err(|_| {
        format!("filesystem `{name}` (module `s3`) `endpoint` has invalid port `{raw}`")
    })?;
    if port == 0 {
        return Err(format!(
            "filesystem `{name}` (module `s3`) `endpoint` port must not be 0"
        ));
    }
    Ok(())
}

fn validate_secret_option<'a>(name: &str, option: &str, raw: &'a str) -> Result<&'a str, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "filesystem `{name}` (module `s3`) `{option}` must not be empty"
        ));
    }
    if trimmed == SecretString::REDACTED {
        return Err(format!(
            "filesystem `{name}` (module `s3`) `{option}` cannot be the redacted placeholder `{}`",
            SecretString::REDACTED
        ));
    }
    if raw.chars().any(char::is_control) {
        return Err(format!(
            "filesystem `{name}` (module `s3`) `{option}` must not contain control characters"
        ));
    }
    Ok(raw)
}

fn expect_one<'a>(name: &str, option: &str, values: &'a [String]) -> Result<&'a str, String> {
    match values {
        [value] => Ok(value.as_str()),
        other => Err(format!(
            "filesystem `{name}` option `{option}` requires exactly 1 argument, got {}",
            other.len()
        )),
    }
}

fn parse_bool_option(name: &str, option: &str, values: &[String]) -> Result<bool, String> {
    match values {
        [] => Ok(true),
        [raw] => match raw.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Ok(true),
            "false" | "0" | "no" | "off" => Ok(false),
            _ => Err(format!(
                "filesystem `{name}` option `{option}` expects a boolean, got `{raw}`"
            )),
        },
        other => Err(format!(
            "filesystem `{name}` option `{option}` accepts at most 1 boolean argument, got {}",
            other.len()
        )),
    }
}

fn parse_timeout_secs(name: &str, raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    let (num_str, multiplier) = if let Some(v) = trimmed.strip_suffix('s') {
        (v, 1u64)
    } else if let Some(v) = trimmed.strip_suffix('m') {
        (v, 60u64)
    } else if let Some(v) = trimmed.strip_suffix('h') {
        (v, 3600u64)
    } else {
        return Err(format!(
            "filesystem `{name}` option `timeout` expects a whole-second duration with unit (`s`, `m`, or `h`), got `{raw}`"
        ));
    };
    let value = num_str.parse::<u64>().map_err(|_| {
        format!("filesystem `{name}` option `timeout` has invalid duration `{raw}`")
    })?;
    let secs = value
        .checked_mul(multiplier)
        .filter(|&s| s >= 1)
        .ok_or_else(|| {
            format!("filesystem `{name}` option `timeout` must be at least 1s, got `{raw}`")
        })?;
    Ok(secs)
}
