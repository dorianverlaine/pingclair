// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 📡 Shared validation for DNS-01 providers and challenge settings.
//!
//! 📌 Checked during `validate_config` (both Pingclairfile compilation and
//! Admin `/load` JSON) so missing credentials, unknown settings, reserved or
//! blocked hook environment names, and unimplemented providers fail before
//! startup rather than at the first certificate order.

use crate::compiler::{CompileError, CompileResult};
use pingclair_core::config::{
    DnsChallengeConfig, DnsProviderConfig, SecretString, blocked_exec_env_reason,
    normalize_domain_host, normalize_host_or_hostport,
};
use std::collections::BTreeMap;

/// 📡 Built-in positional providers validated uniformly by credential count and
/// named block setting aliases.
struct PositionalProviderSpec {
    name: &'static str,
    credential_summary: &'static str,
    keys: &'static [&'static [&'static str]],
}

const POSITIONAL_PROVIDERS: [PositionalProviderSpec; 7] = [
    PositionalProviderSpec {
        name: "alidns",
        credential_summary: "the AccessKey ID and the AccessKey secret",
        keys: &[&["access_key_id"], &["access_key_secret"]],
    },
    PositionalProviderSpec {
        name: "cloudflare",
        credential_summary: "the API token",
        keys: &[&["api_token", "token"]],
    },
    PositionalProviderSpec {
        name: "desec",
        credential_summary: "the API token",
        keys: &[&["token", "api_token"]],
    },
    PositionalProviderSpec {
        name: "digitalocean",
        credential_summary: "the API token",
        keys: &[&["api_token", "auth_token", "token"]],
    },
    PositionalProviderSpec {
        name: "dnspod",
        credential_summary: "the SecretId and the SecretKey",
        keys: &[&["secret_id"], &["secret_key"]],
    },
    PositionalProviderSpec {
        name: "duckdns",
        credential_summary: "the API token",
        keys: &[&["api_token", "token"]],
    },
    PositionalProviderSpec {
        name: "hetzner",
        credential_summary: "the API token",
        keys: &[&["api_token", "token"]],
    },
];

/// 📡 Validates one DNS-01 provider configuration regardless of whether it came
/// from a Pingclairfile or raw Admin JSON.
///
/// 🔐 Credential values themselves are never included in error messages.
pub(crate) fn validate_dns_provider(provider: &DnsProviderConfig) -> CompileResult<()> {
    if provider.name.as_str() != "exec" && !provider.env.is_empty() {
        return Err(CompileError::InvalidServer {
            message: format!(
                "DNS provider `{}` does not accept `env` entries; `env` is only used by `dns exec`",
                provider.name
            ),
        });
    }

    if provider.name.as_str() == "exec" {
        return validate_exec_provider(provider);
    }
    if provider.name.as_str() == "rfc2136" {
        return validate_rfc2136_provider(provider);
    }
    if provider.name.as_str() == "route53" {
        return validate_route53_provider(provider);
    }

    let Some(spec) = POSITIONAL_PROVIDERS
        .iter()
        .find(|spec| spec.name == provider.name.as_str())
    else {
        let other = &provider.name;
        return Err(CompileError::InvalidServer {
            message: format!(
                "DNS provider `{other}` is not built into Pingclair; built-in providers are \
                 `cloudflare`, `alidns`, `dnspod`, `route53`, `digitalocean`, `hetzner`, \
                 `desec`, `duckdns`, `rfc2136`, and `exec` (use `dns exec <command>` for \
                 external ACME DNS hooks)"
            ),
        });
    };

    if provider.settings.is_empty() {
        return validate_positional_credentials(
            spec.name,
            spec.credential_summary,
            spec.keys.len(),
            &provider.arguments,
        );
    }

    if !provider.arguments.is_empty() {
        return Err(CompileError::InvalidServer {
            message: format!(
                "DNS provider `{}` cannot mix positional arguments with block settings; pass either {} positionally or inside `{}`",
                spec.name, spec.credential_summary, "{ ... }",
            ),
        });
    }

    // 🔎 Refuse any setting key that does not map to a credential slot so typos
    // cannot fail silently at issuance time.
    for key in provider.settings.keys() {
        if !spec
            .keys
            .iter()
            .any(|aliases| aliases.contains(&key.as_str()))
        {
            return Err(CompileError::InvalidServer {
                message: format!(
                    "DNS provider `{}` does not recognise setting `{key}`",
                    spec.name
                ),
            });
        }
    }

    for aliases in spec.keys {
        let matched: Vec<(&String, &SecretString)> = aliases
            .iter()
            .filter_map(|alias| provider.settings.get_key_value(*alias))
            .collect();
        match matched.as_slice() {
            [] => {
                return Err(CompileError::InvalidServer {
                    message: format!(
                        "DNS provider `{}` is missing a credential setting `{}` (it takes {})",
                        spec.name, aliases[0], spec.credential_summary
                    ),
                });
            }
            [(_, value)] => {
                let raw = value.expose();
                if raw.trim().is_empty() {
                    return Err(CompileError::InvalidServer {
                        message: format!(
                            "DNS provider `{}` has an empty credential for `{}`; none may be blank",
                            spec.name, aliases[0]
                        ),
                    });
                }
                if raw.chars().any(char::is_control) {
                    return Err(CompileError::InvalidServer {
                        message: format!(
                            "DNS provider `{}` credential `{}` cannot contain control or newline \
                             characters",
                            spec.name, aliases[0]
                        ),
                    });
                }
            }
            _ => {
                return Err(CompileError::InvalidServer {
                    message: format!(
                        "DNS provider `{}` received conflicting alias settings ({})",
                        spec.name,
                        aliases.join(", ")
                    ),
                });
            }
        }
    }

    Ok(())
}

/// 📡 Resolves the single executable path for `dns exec` from either the first
/// positional argument or `settings["command"]`.
pub fn exec_command_path(provider: &DnsProviderConfig) -> Option<&str> {
    provider
        .arguments
        .first()
        .or_else(|| provider.settings.get("command"))
        .map(|secret| secret.expose())
}

/// 🛡️ Resolves the credential settings for a positional provider from either
/// `arguments` or named block `settings`.
pub fn resolve_provider_credentials(
    provider: &DnsProviderConfig,
    keys: &[&[&str]],
) -> Result<Vec<String>, String> {
    if provider.settings.is_empty() {
        return Ok(provider
            .arguments
            .iter()
            .map(|value| value.expose().to_string())
            .collect());
    }
    let mut resolved = Vec::with_capacity(keys.len());
    for aliases in keys {
        let value = aliases
            .iter()
            .find_map(|alias| provider.settings.get(*alias))
            .ok_or_else(|| {
                format!(
                    "DNS provider `{}` is missing `{}`",
                    provider.name, aliases[0]
                )
            })?;
        resolved.push(value.expose().to_string());
    }
    Ok(resolved)
}

fn validate_positional_credentials(
    name: &str,
    what: &str,
    required: usize,
    arguments: &[SecretString],
) -> CompileResult<()> {
    let actual = arguments.len();
    if actual != required {
        let problem = if actual < required {
            format!("is missing a credential: it takes {what}, and got {actual}")
        } else {
            format!(
                "takes {what}, and got {actual}; the extra ones would be ignored, so they \
                 are refused instead"
            )
        };
        return Err(CompileError::InvalidServer {
            message: format!("DNS provider `{name}` {problem}; see `docs/dns01-providers.md`"),
        });
    }
    if arguments
        .iter()
        .any(|argument| argument.expose().trim().is_empty())
    {
        return Err(CompileError::InvalidServer {
            message: format!(
                "DNS provider `{name}` has an empty credential; it takes {what}, and none \
                 may be blank (see `docs/dns01-providers.md`)"
            ),
        });
    }
    if arguments
        .iter()
        .any(|argument| argument.expose().chars().any(char::is_control))
    {
        return Err(CompileError::InvalidServer {
            message: format!(
                "DNS provider `{name}` credential cannot contain control or newline characters"
            ),
        });
    }
    Ok(())
}

fn validate_exec_provider(provider: &DnsProviderConfig) -> CompileResult<()> {
    for key in provider.settings.keys() {
        if !matches!(key.as_str(), "command" | "cleanup") {
            return Err(CompileError::InvalidServer {
                message: format!(
                    "DNS provider `exec` does not recognise setting `{key}`; supported settings \
                     are `command`, `cleanup`, and `env <NAME> <VALUE>`"
                ),
            });
        }
    }

    if provider.arguments.len() > 1 {
        return Err(CompileError::InvalidServer {
            message: format!(
                "DNS provider `exec` accepts only the executable path, got {} arguments; pass \
                 credentials via `env <NAME> <VALUE>` instead of argv (which is visible via `ps`)",
                provider.arguments.len()
            ),
        });
    }

    let positional = provider.arguments.first().map(|value| value.expose());
    let setting_cmd = provider.settings.get("command").map(|value| value.expose());
    if positional.is_some() && setting_cmd.is_some() {
        return Err(CompileError::InvalidServer {
            message: "DNS provider `exec` specifies both a positional command path and a \
                      `command` setting; keep only one"
                .into(),
        });
    }

    let Some(command) = positional.or(setting_cmd) else {
        return Err(CompileError::InvalidServer {
            message: "DNS provider `exec` requires a hook executable path: `dns exec <command>`"
                .into(),
        });
    };
    validate_exec_program_path("command", command)?;

    if let Some(cleanup) = provider.settings.get("cleanup") {
        validate_exec_program_path("cleanup", cleanup.expose())?;
    }

    validate_exec_env(&provider.env)?;
    Ok(())
}

fn validate_rfc2136_provider(provider: &DnsProviderConfig) -> CompileResult<()> {
    if !provider.arguments.is_empty() {
        return Err(CompileError::InvalidServer {
            message: format!(
                "DNS provider `rfc2136` takes named settings inside `{{ server …; key_name …; \
                 key_alg …; key … }}` rather than positional arguments (got {})",
                provider.arguments.len()
            ),
        });
    }

    for key in provider.settings.keys() {
        if !matches!(
            key.as_str(),
            "server" | "key_name" | "key_alg" | "key" | "transport"
        ) {
            return Err(CompileError::InvalidServer {
                message: format!(
                    "DNS provider `rfc2136` does not recognise setting `{key}`; supported \
                     settings are `server`, `key_name`, `key_alg`, `key`, and `transport`"
                ),
            });
        }
    }

    let server = required_rfc2136_setting(provider, "server")?;
    let normalized_server =
        normalize_host_or_hostport(server).map_err(|error| CompileError::InvalidServer {
            message: format!("DNS provider `rfc2136` `server` is invalid: {error}"),
        })?;
    if has_zero_port(&normalized_server) {
        return Err(CompileError::InvalidServer {
            message: "DNS provider `rfc2136` `server` port cannot be 0".into(),
        });
    }

    let key_name = required_rfc2136_setting(provider, "key_name")?;
    normalize_domain_host(key_name).map_err(|error| CompileError::InvalidServer {
        message: format!("DNS provider `rfc2136` `key_name` has {error}"),
    })?;

    let key_alg = required_rfc2136_setting(provider, "key_alg")?;
    if !matches!(
        key_alg
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .as_str(),
        "hmac-sha256" | "hmac-sha384" | "hmac-sha512"
    ) {
        return Err(CompileError::InvalidServer {
            message: format!(
                "DNS provider `rfc2136` `key_alg` `{key_alg}` is unsupported; use `hmac-sha256`, \
                 `hmac-sha384`, or `hmac-sha512`"
            ),
        });
    }

    let key = required_rfc2136_setting(provider, "key")?;
    if !is_valid_nonempty_base64(key.trim()) {
        return Err(CompileError::InvalidServer {
            message: "DNS provider `rfc2136` `key` must be valid non-empty Base64 key material"
                .into(),
        });
    }

    if let Some(transport) = provider.settings.get("transport") {
        let lower = transport.expose().trim().to_ascii_lowercase();
        if !matches!(lower.as_str(), "udp" | "tcp") {
            return Err(CompileError::InvalidServer {
                message: format!(
                    "DNS provider `rfc2136` `transport` `{}` must be `udp` or `tcp`",
                    transport.expose()
                ),
            });
        }
    }

    Ok(())
}

fn validate_route53_provider(provider: &DnsProviderConfig) -> CompileResult<()> {
    if provider.settings.is_empty() {
        validate_positional_credentials(
            "route53",
            "the AWS AccessKey ID and Secret Access Key",
            2,
            &provider.arguments,
        )?;
        for (idx, label) in ["access_key_id", "secret_access_key"].iter().enumerate() {
            if provider.arguments[idx]
                .expose()
                .chars()
                .any(char::is_control)
            {
                return Err(CompileError::InvalidServer {
                    message: format!(
                        "DNS provider `route53` `{label}` cannot contain control or newline \
                         characters"
                    ),
                });
            }
        }
        return Ok(());
    }

    if !provider.arguments.is_empty() {
        return Err(CompileError::InvalidServer {
            message: "DNS provider `route53` cannot mix positional arguments with block \
                      settings; pass either the AWS AccessKey ID and Secret Access Key \
                      positionally or inside `{ ... }`"
                .into(),
        });
    }

    for key in provider.settings.keys() {
        if !matches!(
            key.as_str(),
            "access_key_id" | "secret_access_key" | "region" | "session_token" | "hosted_zone_id"
        ) {
            return Err(CompileError::InvalidServer {
                message: format!(
                    "DNS provider `route53` does not recognise setting `{key}`; supported \
                     settings are `access_key_id`, `secret_access_key`, `region`, \
                     `session_token`, and `hosted_zone_id`"
                ),
            });
        }
    }

    for key in ["access_key_id", "secret_access_key"] {
        let Some(value) = provider.settings.get(key) else {
            return Err(CompileError::InvalidServer {
                message: format!("DNS provider `route53` is missing required setting `{key}`"),
            });
        };
        let raw = value.expose();
        if raw.trim().is_empty() {
            return Err(CompileError::InvalidServer {
                message: format!("DNS provider `route53` setting `{key}` cannot be blank"),
            });
        }
        if raw.chars().any(char::is_control) {
            return Err(CompileError::InvalidServer {
                message: format!(
                    "DNS provider `route53` setting `{key}` cannot contain control or newline \
                     characters"
                ),
            });
        }
    }

    if let Some(token) = provider.settings.get("session_token") {
        let raw = token.expose();
        if raw.trim().is_empty() {
            return Err(CompileError::InvalidServer {
                message: "DNS provider `route53` setting `session_token` cannot be blank".into(),
            });
        }
        if raw.chars().any(char::is_control) {
            return Err(CompileError::InvalidServer {
                message: "DNS provider `route53` setting `session_token` cannot contain control \
                          or newline characters"
                    .into(),
            });
        }
    }

    if let Some(region) = provider.settings.get("region") {
        let trimmed = region.expose().trim();
        if trimmed.is_empty()
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(CompileError::InvalidServer {
                message: "DNS provider `route53` `region` must contain only ASCII letters, \
                          digits, and hyphens"
                    .into(),
            });
        }
    }

    if let Some(zone_id) = provider.settings.get("hosted_zone_id") {
        let trimmed = zone_id.expose().trim();
        let id = trimmed.strip_prefix("/hostedzone/").unwrap_or(trimmed);
        if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(CompileError::InvalidServer {
                message: "DNS provider `route53` `hosted_zone_id` must be ASCII alphanumeric \
                          (for example `Z123456ABCDEF`)"
                    .into(),
            });
        }
    }

    Ok(())
}

fn has_zero_port(authority: &str) -> bool {
    if authority.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    if let Some((_, rest)) = authority.strip_prefix('[').and_then(|s| s.split_once("]:")) {
        return rest.parse::<u16>().is_ok_and(|port| port == 0);
    }
    authority
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .is_some_and(|port| port == 0)
}

fn required_rfc2136_setting<'a>(
    provider: &'a DnsProviderConfig,
    key: &str,
) -> CompileResult<&'a str> {
    let Some(secret) = provider.settings.get(key) else {
        return Err(CompileError::InvalidServer {
            message: format!("DNS provider `rfc2136` is missing required setting `{key}`"),
        });
    };
    let value = secret.expose();
    if value.trim().is_empty() {
        return Err(CompileError::InvalidServer {
            message: format!("DNS provider `rfc2136` setting `{key}` cannot be empty"),
        });
    }
    Ok(value)
}

fn is_valid_nonempty_base64(input: &str) -> bool {
    if input.is_empty() || input.len() % 4 == 1 {
        return false;
    }
    let bytes = input.as_bytes();
    let pad = if bytes.ends_with(b"==") && input.len().is_multiple_of(4) {
        2
    } else if bytes.ends_with(b"=") && input.len().is_multiple_of(4) {
        1
    } else {
        0
    };
    let data = &bytes[..bytes.len() - pad];
    !data.is_empty()
        && data
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
}

fn validate_exec_program_path(label: &str, value: &str) -> CompileResult<()> {
    if value.trim().is_empty() {
        return Err(CompileError::InvalidServer {
            message: format!("DNS provider `exec` `{label}` path cannot be blank"),
        });
    }
    if value.contains('\0') {
        return Err(CompileError::InvalidServer {
            message: format!("DNS provider `exec` `{label}` path cannot contain a NUL byte"),
        });
    }
    Ok(())
}

fn validate_exec_env(env: &BTreeMap<String, SecretString>) -> CompileResult<()> {
    for (name, value) in env {
        let mut chars = name.chars();
        let valid_name = chars
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
            && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_');
        if !valid_name {
            return Err(CompileError::InvalidServer {
                message: format!(
                    "DNS provider `exec` has invalid environment variable name `{name}`; use \
                     ASCII `[A-Za-z_][A-Za-z0-9_]*`"
                ),
            });
        }
        if let Some(reason) = blocked_exec_env_reason(name) {
            return Err(CompileError::InvalidServer {
                message: format!("dns exec environment variable `{name}` {reason}"),
            });
        }
        if value.expose().contains('\0') {
            return Err(CompileError::InvalidServer {
                message: format!(
                    "DNS provider `exec` environment variable `{name}` cannot contain a NUL byte"
                ),
            });
        }
    }
    Ok(())
}

/// 🏢 Refuses the challenge settings that would make every provider unusable.
pub(crate) fn validate_dns_challenge(challenge: &DnsChallengeConfig) -> CompileResult<()> {
    if challenge
        .zone
        .as_deref()
        .is_some_and(|zone| zone.trim().is_empty())
    {
        return Err(CompileError::InvalidServer {
            message: "`dns_zone` names no zone; name the zone the challenge record lives \
                      in, or remove the setting so the provider discovers it"
                .to_string(),
        });
    }
    if challenge.request_timeout_secs == Some(0) {
        return Err(CompileError::InvalidServer {
            message: concat!(
                "`dns_request_timeout` is zero, which abandons every provider API call ",
                "before it is sent; set a real deadline or remove the setting"
            )
            .to_string(),
        });
    }
    const MAX_PROPAGATION_SECS: u64 = 31_536_000;
    if let Some(secs) = challenge.propagation_delay_secs
        && secs > MAX_PROPAGATION_SECS
    {
        return Err(CompileError::InvalidServer {
            message: format!(
                "`propagation_delay` ({secs}s) exceeds maximum {MAX_PROPAGATION_SECS}s"
            ),
        });
    }
    if let Some(secs) = challenge.propagation_timeout_secs
        && secs > MAX_PROPAGATION_SECS
    {
        return Err(CompileError::InvalidServer {
            message: format!(
                "`propagation_timeout` ({secs}s) exceeds maximum {MAX_PROPAGATION_SECS}s"
            ),
        });
    }
    for resolver in &challenge.resolvers {
        let valid = match resolver.parse::<std::net::SocketAddr>() {
            Ok(addr) => addr.port() != 0,
            Err(_) => resolver.parse::<std::net::IpAddr>().is_ok(),
        };
        if !valid {
            return Err(CompileError::InvalidServer {
                message: format!(
                    "DNS-01 resolver `{resolver}` must be an IP address or IP:port endpoint with a nonzero port"
                ),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::caddyfile::adapter::report::report_source;
    use crate::compiler::validate_config;
    use crate::{adapt, compile};
    use pingclair_core::config::PingclairConfig;

    #[test]
    fn dns_exec_inline_and_block_forms_compile_across_scopes() {
        for source in [
            "example.com {\n    tls {\n        dns exec /usr/local/bin/hook.sh\n    }\n    respond \"ok\"\n}\n",
            "example.com {\n    tls {\n        dns exec /usr/local/bin/present.sh {\n            cleanup /usr/local/bin/cleanup.sh\n            env OVH_AK my-ak\n            env OVH_AS my-secret\n        }\n    }\n    respond \"ok\"\n}\n",
            "{\n    dns exec {\n        command /usr/local/bin/present.sh\n        env CLOUDDNS_TOKEN my-tok\n    }\n    acme_dns\n}\nexample.com {\n    respond \"ok\"\n}\n",
            "example.com {\n    tls {\n        dns cloudflare {\n            api_token cf-block-token\n        }\n    }\n    respond \"ok\"\n}\n",
        ] {
            let compiled = compile(source).unwrap_or_else(|e| panic!("failed `{source}`: {e}"));
            let serialized = serde_json::to_value(&compiled).expect("serialize");
            assert!(
                serialized.to_string().contains("exec")
                    || serialized.to_string().contains("cloudflare"),
                "{serialized}"
            );
        }
    }

    #[test]
    fn dns_exec_refuses_argv_credentials_reserved_env_and_redacted_maps() {
        for (source, needle) in [
            (
                "example.com {\n    tls {\n        dns exec /bin/hook secret-arg\n    }\n}\n",
                "ps",
            ),
            (
                "example.com {\n    tls {\n        dns exec /bin/hook {\n            env CERTBOT_DOMAIN override.example\n        }\n    }\n}\n",
                "reserved",
            ),
            (
                "example.com {\n    tls {\n        dns exec /bin/hook {\n            env 9INVALID value\n        }\n    }\n}\n",
                "invalid environment variable",
            ),
            (
                "example.com {\n    tls {\n        dns cloudflare tok {\n            env EXTRA secret\n        }\n    }\n}\n",
                "dns exec",
            ),
            (
                "example.com {\n    tls {\n        dns exec /bin/hook {\n            unknown_key value\n        }\n    }\n}\n",
                "does not recognise",
            ),
        ] {
            let error = compile(source).expect_err(&format!("must fail: {source}"));
            let message = error.to_string();
            assert!(
                message.contains(needle),
                "missing `{needle}` in `{message}`"
            );
        }

        // 🔐 A masked `[redacted]` placeholder inside `env` or `settings` over
        // Admin JSON must be refused by `validate_config`.
        let masked_json: PingclairConfig = serde_json::from_value(serde_json::json!({
            "servers": [{
                "name": "example.com",
                "listen": [":443"],
                "tls": {
                    "auto": true,
                    "dns_challenge": {
                        "provider": {
                            "name": "exec",
                            "arguments": ["/bin/hook"],
                            "env": { "OVH_AK": "[redacted]" }
                        }
                    }
                }
            }]
        }))
        .expect("parse json");
        let err = validate_config(&masked_json).expect_err("masked env must be refused");
        assert!(err.to_string().contains("[redacted]"), "{err}");

        // 🔎 `adapt --report` treats `dns exec` as native with no plugin
        // blocker across site `tls`, global `dns`, and global `acme_dns`.
        for source in [
            "example.com {\n    tls {\n        dns exec /usr/local/bin/hook.sh\n    }\n    respond \"ok\"\n}\n",
            "{\n    dns exec /usr/local/bin/hook.sh\n    acme_dns\n}\nexample.com {\n    respond \"ok\"\n}\n",
            "{\n    acme_dns exec /usr/local/bin/hook.sh\n}\nexample.com {\n    respond \"ok\"\n}\n",
        ] {
            let report = report_source(source, None).expect("report succeeds");
            assert_eq!(
                report.findings.len(),
                0,
                "dns exec is not a third-party plugin blocker: {source}"
            );
            assert!(adapt(source).is_ok());
        }
    }

    #[test]
    fn dns_exec_refuses_loader_shell_and_interpreter_injection_env_vars() {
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
            let source = format!(
                "example.com {{\n    tls {{\n        dns exec /usr/local/bin/hook.sh {{\n            env {name} secret-val-should-not-leak\n        }}\n    }}\n}}\n"
            );
            let error = compile(&source).expect_err(&format!("must refuse `{name}`"));
            let message = error.to_string();
            assert!(
                message.to_ascii_lowercase().contains(needle),
                "expected `{needle}` for `{name}`, got `{message}`"
            );
            assert!(
                !message.contains("secret-val-should-not-leak"),
                "error leaked env value for `{name}`: `{message}`"
            );

            // 🛡️ Verify the Admin JSON path enforces the same blocklist.
            let json_cfg: PingclairConfig = serde_json::from_value(serde_json::json!({
                "servers": [{
                    "name": "example.com",
                    "listen": [":443"],
                    "tls": {
                        "auto": true,
                        "dns_challenge": {
                            "provider": {
                                "name": "exec",
                                "arguments": ["/usr/local/bin/hook.sh"],
                                "env": { (name): "secret-val-should-not-leak" }
                            }
                        }
                    }
                }]
            }))
            .expect("parse json");
            let json_err =
                validate_config(&json_cfg).expect_err(&format!("JSON must refuse `{name}`"));
            let json_message = json_err.to_string();
            assert!(
                json_message.to_ascii_lowercase().contains(needle),
                "expected `{needle}` for JSON `{name}`, got `{json_message}`"
            );
            assert!(
                !json_message.contains("secret-val-should-not-leak"),
                "JSON error leaked env value for `{name}`: `{json_message}`"
            );
        }

        // 👍 Ordinary credential, tuning, near-miss, and hook-context
        // variables remain accepted.
        let ok_source = "example.com {\n    tls {\n        dns exec /usr/local/bin/hook.sh {\n            env CF_API_TOKEN cf-token\n            env HOOK_TIMEOUT 30\n            env API_ENV production\n            env ZONE_PATH /zones/example\n            env API_PATH /v1/dns\n            env MY_LD_MODE strict\n            env CERTBOTISH 1\n            env HOME /var/lib/pingclair\n            env TMPDIR /tmp/pingclair\n            env SSL_CERT_FILE /etc/ssl/custom-ca.pem\n            env SSL_CERT_DIR /etc/ssl/certs\n            env XDG_CONFIG_HOME /etc/pingclair\n        }\n    }\n    respond \"ok\"\n}\n";
        assert!(compile(ok_source).is_ok());
    }

    #[test]
    fn dns_rfc2136_validates_settings_normalizes_idn_and_refuses_invalid_inputs() {
        let compiled = compile(
            "example.com {\n\
                 tls {\n\
                     dns rfc2136 {\n\
                         server 例子.测试:5353\n\
                         key_name tsig.例子.测试\n\
                         key_alg hmac-sha256\n\
                         key c2VjcmV0LWtleS1mb3ItdGVzdGluZw==\n\
                         transport tcp\n\
                     }\n\
                 }\n\
                 respond \"ok\"\n\
             }\n",
        )
        .expect("valid rfc2136 config compiles");
        let provider = compiled.servers[0]
            .tls
            .as_ref()
            .unwrap()
            .dns_challenge
            .as_ref()
            .unwrap()
            .provider
            .as_ref()
            .unwrap();
        assert_eq!(
            provider.settings.get("server").unwrap().expose(),
            "xn--fsqu00a.xn--0zwm56d:5353"
        );
        assert_eq!(
            provider.settings.get("key_name").unwrap().expose(),
            "tsig.xn--fsqu00a.xn--0zwm56d"
        );

        for (source, needle) in [
            (
                "example.com {\n    tls {\n        dns rfc2136 positional\n    }\n}\n",
                "positional",
            ),
            (
                "example.com {\n    tls {\n        dns rfc2136 {\n            server 127.0.0.1:53\n            key_name k.example\n            key_alg hmac-md5\n            key YQ==\n        }\n    }\n}\n",
                "hmac-sha256",
            ),
            (
                "example.com {\n    tls {\n        dns rfc2136 {\n            server 127.0.0.1:00\n            key_name k.example\n            key_alg hmac-sha256\n            key YQ==\n        }\n    }\n}\n",
                "port cannot be 0",
            ),
            (
                "example.com {\n    tls {\n        dns rfc2136 {\n            server 127.0.0.1:53\n            key_name k.example\n            key_alg hmac-sha256\n            key !!!not-base64!!!\n        }\n    }\n}\n",
                "Base64",
            ),
            (
                "example.com {\n    tls {\n        dns rfc2136 {\n            server 127.0.0.1:53\n            key_name k.example\n            key_alg hmac-sha256\n            key YQ==\n            transport quic\n        }\n    }\n}\n",
                "udp` or `tcp",
            ),
        ] {
            let err = compile(source).expect_err(&format!("must refuse: {source}"));
            let msg = err.to_string();
            assert!(msg.contains(needle), "expected `{needle}` in `{msg}`");
            assert!(
                !msg.contains("!!!not-base64!!!"),
                "leaked invalid key: {msg}"
            );
        }
        // 🛡️ Admin JSON `/load` normalization + validation enforces the same
        // IDN host normalization and `:00` port refusal on `rfc2136`.
        let mut json_cfg: PingclairConfig = serde_json::from_value(serde_json::json!({
            "global": {
                "dns": {
                    "name": "rfc2136",
                    "settings": {
                        "server": "例子.测试:5353",
                        "key_name": "tsig.例子.测试",
                        "key_alg": "hmac-sha256",
                        "key": "c2VjcmV0LWtleS1mb3ItdGVzdGluZw=="
                    }
                }
            },
            "servers": [{ "name": "example.com", "listen": [":443"], "tls": { "auto": true } }]
        }))
        .expect("parse rfc2136 json");
        crate::domains::normalize(&mut json_cfg);
        validate_config(&json_cfg).expect("normalized rfc2136 json validates");
        assert_eq!(
            json_cfg
                .global
                .dns
                .as_ref()
                .unwrap()
                .settings
                .get("server")
                .unwrap()
                .expose(),
            "xn--fsqu00a.xn--0zwm56d:5353"
        );
    }

    #[test]
    fn dns_route53_validates_positional_and_block_forms_across_scopes() {
        for source in [
            "example.com {\n    tls {\n        dns route53 AKIAIOSFODNN7EXAMPLE secret-key-value\n    }\n    respond \"ok\"\n}\n",
            "example.com {\n    tls {\n        dns route53 {\n            access_key_id AKIAIOSFODNN7EXAMPLE\n            secret_access_key secret-key-value\n            region us-west-2\n            session_token sts-token-value\n            hosted_zone_id /hostedzone/Z123456ABCDEF\n        }\n    }\n    respond \"ok\"\n}\n",
            "{\n    dns route53 {\n        access_key_id AKIAIOSFODNN7EXAMPLE\n        secret_access_key secret-key-value\n    }\n    acme_dns\n}\nexample.com {\n    respond \"ok\"\n}\n",
            "{\n    acme_dns route53 AKIAIOSFODNN7EXAMPLE secret-key-value\n}\nexample.com {\n    respond \"ok\"\n}\n",
        ] {
            let compiled = compile(source).unwrap_or_else(|e| panic!("failed `{source}`: {e}"));
            let serialized = serde_json::to_string(&compiled).expect("serialize");
            assert!(serialized.contains("route53"), "{serialized}");

            let report = report_source(source, None).expect("report succeeds");
            assert_eq!(report.findings.len(), 1, "{source}");
            assert_eq!(report.native_count(), 1, "{source}");
            assert_eq!(report.blocking_count(), 0, "{source}");
            assert!(
                report.render().contains("github.com/caddy-dns/route53"),
                "{}",
                report.render()
            );
        }

        for (source, needle) in [
            (
                "example.com {\n    tls {\n        dns route53 only-one-arg\n    }\n}\n",
                "is missing a credential",
            ),
            (
                "example.com {\n    tls {\n        dns route53 AKIA123 SECRET456 {\n            region us-east-1\n        }\n    }\n}\n",
                "cannot mix positional arguments",
            ),
            (
                "example.com {\n    tls {\n        dns route53 {\n            access_key_id AKIA123\n            secret_access_key SECRET456\n            bogus nope\n        }\n    }\n}\n",
                "does not recognise setting `bogus`",
            ),
            (
                "example.com {\n    tls {\n        dns route53 {\n            access_key_id AKIA123\n            secret_access_key SECRET456\n            session_token \"   \"\n        }\n    }\n}\n",
                "session_token` cannot be blank",
            ),
            (
                "example.com {\n    tls {\n        dns route53 {\n            access_key_id AKIA123\n            secret_access_key SECRET456\n            hosted_zone_id ../bad\n        }\n    }\n}\n",
                "hosted_zone_id` must be ASCII alphanumeric",
            ),
            (
                "example.com {\n    tls {\n        dns route53 {\n            access_key_id AKIA123\n            secret_access_key SECRET456\n            hosted_zone_id /hostedzone//hostedzone/Z123\n        }\n    }\n}\n",
                "hosted_zone_id` must be ASCII alphanumeric",
            ),
            (
                "example.com {\n    tls {\n        dns route53 {\n            access_key_id AKIA123\n            secret_access_key SECRET456\n            region us/evil\n        }\n    }\n}\n",
                "region` must contain only ASCII letters",
            ),
        ] {
            let err = compile(source).expect_err(&format!("must fail: {source}"));
            let msg = err.to_string();
            assert!(msg.contains(needle), "expected `{needle}` in `{msg}`");
            assert!(!msg.contains("SECRET456"), "secret leaked: {msg}");
        }

        // 🛡️ Admin JSON `/load` must refuse `[redacted]` placeholders in `route53`
        // credentials and optional block secrets before startup.
        let masked_json: PingclairConfig = serde_json::from_value(serde_json::json!({
            "servers": [{
                "name": "example.com",
                "listen": [":443"],
                "tls": {
                    "auto": true,
                    "dns_challenge": {
                        "provider": {
                            "name": "route53",
                            "settings": {
                                "access_key_id": "AKIA123",
                                "secret_access_key": "REAL_SECRET",
                                "session_token": "[redacted]"
                            }
                        }
                    }
                }
            }]
        }))
        .expect("parse json");
        let err = validate_config(&masked_json).expect_err("masked session_token must fail");
        assert!(err.to_string().contains("[redacted]"), "{err}");
    }

    #[test]
    fn dns_table_providers_validate_and_unknown_providers_report_out_of_process() {
        for (source, provider_name, caddy_pkg) in [
            (
                "example.com {\n    tls {\n        dns digitalocean do-tok\n    }\n    respond \"ok\"\n}\n",
                "digitalocean",
                "github.com/caddy-dns/digitalocean",
            ),
            (
                "example.com {\n    tls {\n        dns hetzner {\n            api_token hcloud-tok\n        }\n    }\n    respond \"ok\"\n}\n",
                "hetzner",
                "github.com/caddy-dns/hetzner",
            ),
            (
                "example.com {\n    tls {\n        dns desec {\n            token desec-tok\n        }\n    }\n    respond \"ok\"\n}\n",
                "desec",
                "github.com/caddy-dns/desec",
            ),
            (
                "example.com {\n    tls {\n        dns duckdns duck-tok\n    }\n    respond \"ok\"\n}\n",
                "duckdns",
                "github.com/caddy-dns/duckdns",
            ),
        ] {
            let compiled = compile(source).unwrap_or_else(|e| panic!("failed `{source}`: {e}"));
            let serialized = serde_json::to_string(&compiled).expect("serialize");
            assert!(serialized.contains(provider_name), "{serialized}");

            let report = report_source(source, None).expect("report succeeds");
            assert_eq!(report.findings.len(), 1, "{source}");
            assert_eq!(report.native_count(), 1, "{source}");
            assert_eq!(report.blocking_count(), 0, "{source}");
            assert!(report.render().contains(caddy_pkg), "{}", report.render());
        }

        // 🚫 Unsupported providers refuse load while advertising all 10 built-in
        // drivers and classify as OutOfProcess in `adapt --report`.
        let unknown = "example.com {\n    tls {\n        dns ovh secret-token\n    }\n    respond \"ok\"\n}\n";
        let err = compile(unknown).expect_err("unknown provider must fail");
        let msg = err.to_string();
        for expected in [
            "is not built into Pingclair",
            "cloudflare",
            "alidns",
            "dnspod",
            "route53",
            "digitalocean",
            "hetzner",
            "desec",
            "duckdns",
            "rfc2136",
            "exec",
        ] {
            assert!(msg.contains(expected), "missing `{expected}` in `{msg}`");
        }
        let report = report_source(unknown, None).expect("report parses");
        assert_eq!(report.out_of_process_count(), 1);
        assert_eq!(report.tracked_count(), 0);
        assert!(report.render().contains("dns exec <command>"));

        // 🛡️ Control characters in positional credentials fail at validate_config.
        let ctrl_json: PingclairConfig = serde_json::from_value(serde_json::json!({
            "servers": [{
                "name": "example.com",
                "listen": [":443"],
                "tls": {
                    "auto": true,
                    "dns_challenge": {
                        "provider": {
                            "name": "hetzner",
                            "arguments": ["bad\rtoken"]
                        }
                    }
                }
            }]
        }))
        .expect("parse json");
        let err = validate_config(&ctrl_json).expect_err("control char must fail");
        assert!(err.to_string().contains("control"), "{err}");
    }
}
