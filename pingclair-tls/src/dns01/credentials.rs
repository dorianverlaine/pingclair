// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔐 A credential that cannot be printed by accident.
//!
//! 🎯 The two newer DNS providers each hold a pair of cloud credentials, and
//! each pair travels into request signatures, error messages, and whatever
//! `#[derive(Debug)]` a future containing struct reaches for. Wrapping the
//! strings here means a log line has to ask for the value by name — the rule
//! `docs/guardrails/config.md` states for configuration secrets, applied to the
//! provider side of the same boundary.

use super::DnsError;

/// 🔐 One credential value, redacted in `Debug`.
#[derive(Clone)]
pub(super) struct Credential(String);

impl std::fmt::Debug for Credential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 🙈 Not even the length: a key's length identifies its kind, and it is
        // never the thing being debugged.
        formatter.write_str("Credential(<redacted>)")
    }
}

impl Credential {
    /// 🏷️ What the configuration calls this credential, for the refusal below.
    pub(super) fn checked(value: String, label: &str, syntax: &str) -> Result<Self, DnsError> {
        if value.trim().is_empty() {
            return Err(DnsError::Config(format!(
                "the {label} is required and was empty: {syntax}"
            )));
        }
        if value.chars().any(char::is_control) {
            return Err(DnsError::Config(format!(
                "the {label} cannot contain control or newline characters"
            )));
        }
        Ok(Self(value))
    }

    /// 🔐 Stores an explicit environment variable value that may be empty, while
    /// still refusing NUL bytes that cannot cross `execve`.
    pub(super) fn allow_empty(value: String, name: &str) -> Result<Self, DnsError> {
        if value.contains('\0') {
            return Err(DnsError::Config(format!(
                "the credential `{name}` cannot contain a NUL byte"
            )));
        }
        Ok(Self(value))
    }

    /// 🔓 The value itself, for the code that has to sign with it.
    ///
    /// 🔎 Named for grepping: every place a credential leaves this process is a
    /// call to this method, so `rg expose\(\)` is the audit.
    pub(super) fn expose(&self) -> &str {
        &self.0
    }
}
