// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 📡 Shared validation for DNS-01 providers and challenge settings.
//!
//! 📌 Checked during `validate_config` (both Pingclairfile compilation and
//! Admin `/load` JSON) so missing credentials, unknown settings, reserved hook
//! environment names, and unimplemented providers fail before startup rather
//! than at the first certificate order.

use crate::compiler::{CompileError, CompileResult};
use pingclair_core::config::{DnsChallengeConfig, DnsProviderConfig, SecretString};
use std::collections::BTreeMap;

/// 📡 Built-in positional providers validated uniformly by credential count and
/// named block setting aliases.
struct PositionalProviderSpec {
    name: &'static str,
    credential_summary: &'static str,
    keys: &'static [&'static [&'static str]],
}

const POSITIONAL_PROVIDERS: [PositionalProviderSpec; 3] = [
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
        name: "dnspod",
        credential_summary: "the SecretId and the SecretKey",
        keys: &[&["secret_id"], &["secret_key"]],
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

    let Some(spec) = POSITIONAL_PROVIDERS
        .iter()
        .find(|spec| spec.name == provider.name.as_str())
    else {
        let other = &provider.name;
        return Err(CompileError::InvalidServer {
            message: format!(
                "DNS provider `{other}` is not implemented yet (tracked in #357); this build ships `cloudflare`, `alidns`, `dnspod` and `exec`"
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
                if value.expose().trim().is_empty() {
                    return Err(CompileError::InvalidServer {
                        message: format!(
                            "DNS provider `{}` has an empty credential for `{}`; none may be blank",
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
        if name.starts_with("PINGCLAIR_DNS01_") || name.starts_with("CERTBOT_") {
            return Err(CompileError::InvalidServer {
                message: format!(
                    "DNS provider `exec` environment variable `{name}` uses a reserved challenge \
                     prefix (`PINGCLAIR_DNS01_` or `CERTBOT_`)"
                ),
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
}
