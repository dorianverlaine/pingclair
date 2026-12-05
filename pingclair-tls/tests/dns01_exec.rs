// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🛠️ Loopback fixture tests for the `dns exec` DNS-01 driver.
//!
//! 📌 Every test runs a real temporary script executable so process spawning,
//! empty-`argv` delivery, pipe capture ceilings, secret scrubbing, and timeout
//! cancellation are exercised end to end without network access.

#![cfg(unix)]

use pingclair_tls::acme::{ChallengeHandler, ChallengeResponse, ChallengeType};
use pingclair_tls::dns01::exec::{ExecOptions, ExecProvider};
use pingclair_tls::dns01::{Dns01Handler, DnsError, DnsProvider, PropagationPolicy};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

fn write_executable(dir: &Path, name: &str, script: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, script).expect("write fixture script");
    let mut perms = fs::metadata(&path).expect("script metadata").permissions();
    perms.set_mode(0o700);
    fs::set_permissions(&path, perms).expect("chmod +x script");
    path
}

#[tokio::test]
async fn exec_passes_challenge_in_env_never_argv_and_chains_cleanup() {
    let dir = tempfile::tempdir().expect("tempdir");
    let log_file = dir.path().join("calls.log");
    let present_script = write_executable(
        dir.path(),
        "present.sh",
        &format!(
            "#!/bin/sh\n\
             set -eu\n\
             printf 'PRESENT|argc=%d|action=%s|fqdn=%s|val=%s|ttl=%s|zone=%s|cd=%s|cv=%s|auth=%s|api=%s|cargo=%s\\n' \\\n\
               \"$#\" \"$PINGCLAIR_DNS01_ACTION\" \"$PINGCLAIR_DNS01_FQDN\" \\\n\
               \"$PINGCLAIR_DNS01_VALUE\" \"$PINGCLAIR_DNS01_TTL\" \\\n\
               \"${{PINGCLAIR_DNS01_ZONE:-}}\" \"$CERTBOT_DOMAIN\" \\\n\
               \"$CERTBOT_VALIDATION\" \"${{CERTBOT_AUTH_OUTPUT:-}}\" \\\n\
               \"${{CUSTOM_API_KEY:-}}\" \"${{CARGO_PKG_NAME:-}}\" >> '{}'\n\
             [ -n \"${{PATH:-}}\" ]\n\
             printf 'opaque-record-token\\n'\n",
            log_file.display()
        ),
    );
    let cleanup_script = write_executable(
        dir.path(),
        "cleanup.sh",
        &format!(
            "#!/bin/sh\n\
             set -eu\n\
             printf 'CLEANUP|argc=%d|action=%s|fqdn=%s|val=%s|auth=%s|api=%s\\n' \\\n\
               \"$#\" \"$PINGCLAIR_DNS01_ACTION\" \"$PINGCLAIR_DNS01_FQDN\" \\\n\
               \"$PINGCLAIR_DNS01_VALUE\" \"${{CERTBOT_AUTH_OUTPUT:-}}\" \\\n\
               \"${{CUSTOM_API_KEY:-}}\" >> '{}'\n",
            log_file.display()
        ),
    );

    let options = ExecOptions::default()
        .with_cleanup_program(Some(cleanup_script.display().to_string()))
        .with_zone(Some("Example.COM.".into()))
        .with_env([("CUSTOM_API_KEY", "super-secret-hook-value")])
        .expect("valid exec env");

    // 🙈 Debug formatting must never leak secret environment values.
    let debug_text = format!("{options:?}");
    assert!(
        !debug_text.contains("super-secret-hook-value"),
        "ExecOptions Debug leaked secret: {debug_text}"
    );

    let provider = ExecProvider::with_options(present_script.display().to_string(), options)
        .expect("build ExecProvider");

    let handle = provider
        .upsert_txt("_acme-challenge.app.example.com.", "token-value-1", 120)
        .await
        .expect("present succeeds");

    // 🔁 Duplicate upsert for the same `(fqdn, value)` must reuse the existing handle.
    let duplicate_handle = provider
        .upsert_txt("_acme-challenge.app.example.com", "token-value-1", 120)
        .await
        .expect("duplicate present returns existing handle");
    assert_eq!(handle, duplicate_handle);

    provider
        .delete_txt(&handle)
        .await
        .expect("cleanup succeeds");
    // 🧹 Second delete is a no-op once removed.
    provider
        .delete_txt(&handle)
        .await
        .expect("second delete is idempotent");

    let recorded = fs::read_to_string(&log_file).expect("read log");
    let lines: Vec<&str> = recorded.lines().collect();
    assert_eq!(lines.len(), 2, "expected 1 present + 1 cleanup: {recorded}");
    assert_eq!(
        lines[0],
        "PRESENT|argc=0|action=present|fqdn=_acme-challenge.app.example.com|val=token-value-1|ttl=120|zone=example.com|cd=app.example.com|cv=token-value-1|auth=|api=super-secret-hook-value|cargo="
    );
    assert_eq!(
        lines[1],
        "CLEANUP|argc=0|action=cleanup|fqdn=_acme-challenge.app.example.com|val=token-value-1|auth=opaque-record-token|api=super-secret-hook-value"
    );
}

#[tokio::test]
async fn exec_with_handler_isolates_apex_and_wildcard_orders() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_file = dir.path().join("records.txt");
    let hook = write_executable(
        dir.path(),
        "hook.sh",
        &format!(
            "#!/bin/sh\n\
             set -eu\n\
             STATE='{}'\n\
             touch \"$STATE\"\n\
             if [ \"$PINGCLAIR_DNS01_ACTION\" = present ]; then\n\
               printf '%s=%s\\n' \"$PINGCLAIR_DNS01_FQDN\" \"$PINGCLAIR_DNS01_VALUE\" >> \"$STATE\"\n\
             else\n\
               grep -vxF \"$PINGCLAIR_DNS01_FQDN=$PINGCLAIR_DNS01_VALUE\" \"$STATE\" > \"$STATE.tmp\" || true\n\
               mv \"$STATE.tmp\" \"$STATE\"\n\
             fi\n",
            state_file.display()
        ),
    );

    let provider = Arc::new(ExecProvider::new(hook.display().to_string()).expect("provider"));
    let handler = Dns01Handler::new(
        provider,
        PropagationPolicy {
            delay: Duration::ZERO,
            timeout: Duration::from_secs(5),
            resolvers: Vec::new(),
            ttl_secs: 60,
        },
    );

    let apex = ChallengeResponse {
        challenge_type: ChallengeType::Dns01,
        domain: "example.com".into(),
        token: String::new(),
        key_authorization: "apex_digest_value".into(),
    };
    let wildcard = ChallengeResponse {
        challenge_type: ChallengeType::Dns01,
        domain: "*.example.com".into(),
        token: String::new(),
        key_authorization: "wild_digest_value".into(),
    };

    handler.deploy(&apex).await.expect("deploy apex");
    handler.deploy(&wildcard).await.expect("deploy wildcard");
    let after_deploy = fs::read_to_string(&state_file).expect("read state");
    assert!(after_deploy.contains("_acme-challenge.example.com=apex_digest_value"));
    assert!(after_deploy.contains("_acme-challenge.example.com=wild_digest_value"));

    handler.cleanup(&apex).await.expect("cleanup apex");
    let after_apex_cleanup = fs::read_to_string(&state_file).expect("read state");
    assert!(!after_apex_cleanup.contains("apex_digest_value"));
    assert!(after_apex_cleanup.contains("_acme-challenge.example.com=wild_digest_value"));

    handler.cleanup(&wildcard).await.expect("cleanup wildcard");
    let after_all = fs::read_to_string(&state_file).expect("read state");
    assert!(after_all.trim().is_empty(), "leftover records: {after_all}");
}

#[tokio::test]
async fn exec_scrubs_secrets_from_stderr_and_handles_verbose_output() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secret_fail = write_executable(
        dir.path(),
        "fail.sh",
        "#!/bin/sh\n\
         echo \"error: rejected token $HOOK_SECRET with code 1\" >&2\n\
         exit 1\n",
    );

    let options = ExecOptions::default()
        .with_env([("HOOK_SECRET", "top-secret-credential"), ("FLAG", "1")])
        .expect("env");
    let fail_provider =
        ExecProvider::with_options(secret_fail.display().to_string(), options).expect("provider");

    let error = fail_provider
        .upsert_txt("_acme-challenge.example.com", "val1", 60)
        .await
        .expect_err("non-zero hook exit must fail");
    let message = error.to_string();
    assert!(
        matches!(error, DnsError::Api(_)),
        "unexpected variant: {error}"
    );
    assert!(
        !message.contains("top-secret-credential"),
        "stderr leaked secret: {message}"
    );
    assert!(
        message.contains("[redacted]"),
        "expected redaction marker: {message}"
    );
    assert!(
        message.contains("with code 1"),
        "short flag scrubbed integer prose: {message}"
    );

    // 📦 Exceed the 64 KiB pipe buffer to confirm draining avoids deadlocks and
    // caps `CERTBOT_AUTH_OUTPUT` cleanly.
    let verbose = write_executable(
        dir.path(),
        "verbose.sh",
        "#!/bin/sh\n\
         if [ \"$PINGCLAIR_DNS01_ACTION\" = present ]; then\n\
           dd if=/dev/zero bs=1024 count=160 2>/dev/null | tr '\\0' 'A'\n\
           dd if=/dev/zero bs=1024 count=96 2>/dev/null | tr '\\0' 'E' >&2\n\
         else\n\
           printf '%d' \"${#CERTBOT_AUTH_OUTPUT}\" > \"$(dirname \"$0\")/auth_len.txt\"\n\
         fi\n",
    );
    let verbose_provider = ExecProvider::new(verbose.display().to_string()).expect("provider");
    let handle = verbose_provider
        .upsert_txt("_acme-challenge.example.com", "val2", 60)
        .await
        .expect("verbose script succeeds without pipe deadlock");
    verbose_provider
        .delete_txt(&handle)
        .await
        .expect("cleanup succeeds");
    let len_str = fs::read_to_string(dir.path().join("auth_len.txt")).expect("auth_len");
    assert_eq!(len_str.trim(), "4096");
}

#[tokio::test]
async fn exec_kills_timed_out_hooks_and_refuses_unsafe_inputs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sleeper = write_executable(
        dir.path(),
        "sleep.sh",
        "#!/bin/sh\n\
         exec sleep 5\n",
    );
    let options = ExecOptions::default().with_request_timeout(Some(Duration::from_millis(120)));
    let provider =
        ExecProvider::with_options(sleeper.display().to_string(), options).expect("provider");

    let start = std::time::Instant::now();
    let error = provider
        .upsert_txt("_acme-challenge.example.com", "val3", 60)
        .await
        .expect_err("slow hook must time out");
    assert!(
        matches!(error, DnsError::Transport(_)),
        "expected Transport timeout error, got {error:?}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "timeout did not abort quickly: {:?}",
        start.elapsed()
    );

    let bad_val = provider
        .upsert_txt("_acme-challenge.example.com", "bad;rm -rf", 60)
        .await
        .expect_err("shell characters in token must be refused");
    assert!(matches!(bad_val, DnsError::Config(_)));
}
