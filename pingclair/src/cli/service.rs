// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🛠️ `pingclair service …`, managing systemd units and synchronous control reloads.
//!
//! `systemctl` exists only under systemd on Linux, so unit start/stop/restart/reload/status
//! fail cleanly outside Linux. `service apply-reload` speaks directly to the running
//! server's Unix control socket (`PINGCLAIR_CONTROL_SOCKET` or `$RUNTIME_DIRECTORY/control.sock`)
//! so `systemd`'s `ExecReload=` receives a real exit status on every Unix platform.

use super::ServiceAction;
#[cfg(any(target_os = "linux", test))]
use crate::systemd::{
    STATUS_RELOAD_FAILED_PREFIX, STATUS_RELOAD_IGNORED_MARKER, STATUS_RELOAD_REJECTED_PREFIX,
    STATUS_RELOAD_REJECTED_RESTART_PREFIX,
};

/// 🛠️ Runs one `pingclair service …` action against the control socket or `systemctl`.
pub(crate) fn manage_system_service(action: ServiceAction) -> anyhow::Result<()> {
    if let ServiceAction::ApplyReload { socket } = action {
        let path = crate::control::resolve_client_socket_path(socket.as_deref())?;
        let response = crate::control::send_reload_request(&path)?;
        return crate::control::render_and_check_response(&response);
    }

    #[cfg(target_os = "linux")]
    {
        let cmd = match action {
            ServiceAction::Start => "start",
            ServiceAction::Stop => "stop",
            ServiceAction::Restart => "restart",
            ServiceAction::Reload => "reload",
            ServiceAction::Status => "status",
            ServiceAction::ApplyReload { .. } => unreachable!("handled above"),
        };

        tracing::info!("🛠️ Managing service: {}", cmd);
        if matches!(action, ServiceAction::Stop) {
            // 🔌 Stop socket activation too so incoming traffic does not
            // immediately reactivate the service after `pc service stop`.
            let _ = std::process::Command::new("systemctl")
                .args(["stop", "pingclair.socket"])
                .status();
        }
        let status = std::process::Command::new("systemctl")
            .arg(cmd)
            .arg("pingclair")
            .status()
            .map_err(|e| anyhow::anyhow!("❌ Failed to execute systemctl: {e}"))?;

        if matches!(action, ServiceAction::Reload) {
            return linux::finish_systemctl_reload(status);
        }

        if status.success() {
            if matches!(action, ServiceAction::Stop)
                && let Ok(active) = std::process::Command::new("systemctl")
                    .args(["is-active", "--quiet", "pingclair.socket"])
                    .status()
                && active.success()
            {
                anyhow::bail!(
                    "❌ pingclair.socket remained active after stop and may reactivate pingclair.service"
                );
            }
            let past_tense = match action {
                ServiceAction::Start => "started",
                ServiceAction::Stop => "stopped",
                ServiceAction::Restart => "restarted",
                ServiceAction::Status => "queried",
                ServiceAction::Reload | ServiceAction::ApplyReload { .. } => {
                    unreachable!("handled above")
                }
            };
            println!("✅ Service {past_tense} successfully");
            Ok(())
        } else {
            anyhow::bail!("❌ Failed to {cmd} service (exit code: {status})");
        }
    }

    // 🚫 macOS and other non-Linux platforms have no systemctl; the systemd
    // unit shipped in scripts/ is the deployment contract instead.
    #[cfg(not(target_os = "linux"))]
    {
        let _ = action;
        anyhow::bail!("❌ Service management is only supported on Linux (systemd).");
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    pub(super) fn finish_systemctl_reload(status: std::process::ExitStatus) -> anyhow::Result<()> {
        if status.success() {
            let info = query_unit_properties();
            if exec_reload_uses_sync_control(info.exec_reload.as_deref()) {
                match info.status_text.as_deref() {
                    Some(text) if text.starts_with("Serving (reloaded") => {
                        println!("✅ Service reloaded successfully — {text}");
                    }
                    _ => println!("✅ Service reloaded successfully"),
                }
            } else {
                // 🔔 An existing installation may still carry the old unit file
                // with `kill -USR1`. Report honestly rather than claiming the
                // server accepted the file.
                println!("✅ Reload signal delivered to pingclair.service");
                println!(
                    "⚠️  `pingclair.service` still uses asynchronous `kill` in `ExecReload=`, \
                     so rejected reloads cannot be reported through systemctl."
                );
                println!(
                    "ℹ️  Update `/etc/systemd/system/pingclair.service` from \
                     `scripts/pingclair.service`, or inspect `systemctl status pingclair`."
                );
            }
            return Ok(());
        }

        // ⏳ Give PID 1 a brief moment to drain `NOTIFY_SOCKET` if `ExecReload=`
        // exited milliseconds before systemd processed the server's `STATUS=` datagram.
        let mut info = query_unit_properties();
        if info.active_state.as_deref() == Some("active")
            && !status_is_reload_verdict(info.status_text.as_deref())
        {
            for _ in 0..10 {
                std::thread::sleep(std::time::Duration::from_millis(20));
                info = query_unit_properties();
                if status_is_reload_verdict(info.status_text.as_deref()) {
                    break;
                }
            }
        }

        anyhow::bail!(
            "{}",
            classify_systemctl_reload_failure(
                info.active_state.as_deref(),
                info.status_text.as_deref(),
                &status.to_string(),
            )
        );
    }

    fn query_unit_properties() -> UnitProperties {
        let output = std::process::Command::new("systemctl")
            .args([
                "show",
                "-p",
                "ActiveState,StatusText,ExecReload",
                "pingclair",
            ])
            .output();
        match output {
            Ok(out) if out.status.success() => {
                parse_systemctl_show(&String::from_utf8_lossy(&out.stdout))
            }
            _ => UnitProperties::default(),
        }
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Default, PartialEq, Eq)]
struct UnitProperties {
    active_state: Option<String>,
    status_text: Option<String>,
    exec_reload: Option<String>,
}

#[cfg(any(target_os = "linux", test))]
fn parse_systemctl_show(output: &str) -> UnitProperties {
    let mut props = UnitProperties::default();
    for line in output.lines() {
        let Some((key, raw_value)) = line.split_once('=') else {
            continue;
        };
        let value = raw_value.trim();
        let non_empty = (!value.is_empty()).then(|| value.to_string());
        match key.trim() {
            "ActiveState" => props.active_state = non_empty,
            "StatusText" => props.status_text = non_empty,
            "ExecReload" => props.exec_reload = non_empty,
            _ => {}
        }
    }
    props
}

#[cfg(any(target_os = "linux", test))]
fn exec_reload_uses_sync_control(exec_reload: Option<&str>) -> bool {
    exec_reload.is_some_and(|cmd| {
        cmd.contains("apply-reload") && cmd.matches("path=").count() == 1 && !cmd.contains("kill")
    })
}

#[cfg(any(target_os = "linux", test))]
fn status_is_reload_verdict(status_text: Option<&str>) -> bool {
    status_text.is_some_and(|text| {
        text.starts_with(STATUS_RELOAD_REJECTED_RESTART_PREFIX)
            || text.starts_with(STATUS_RELOAD_REJECTED_PREFIX)
            || text.starts_with(STATUS_RELOAD_FAILED_PREFIX)
            || text.contains(STATUS_RELOAD_IGNORED_MARKER)
    })
}

#[cfg(any(target_os = "linux", test))]
fn classify_systemctl_reload_failure(
    active_state: Option<&str>,
    status_text: Option<&str>,
    exit_description: &str,
) -> String {
    if active_state == Some("active")
        && let Some(text) = status_text
    {
        if text.starts_with(STATUS_RELOAD_REJECTED_RESTART_PREFIX) {
            return format!(
                "❌ {text}\n\
                 💡 Previous configuration remains active, unchanged.\n\
                 🔁 Restart required: run `sudo systemctl restart pingclair` \
                 (or `sudo pc service restart`)"
            );
        }
        if text.starts_with(STATUS_RELOAD_REJECTED_PREFIX)
            || text.starts_with(STATUS_RELOAD_FAILED_PREFIX)
            || text.contains(STATUS_RELOAD_IGNORED_MARKER)
        {
            return format!(
                "❌ {text}\n\
                 💡 Previous configuration remains active, unchanged."
            );
        }
    }
    format!(
        "❌ Failed to reload service ({exit_description}); inspect `systemctl status pingclair` \
         or `journalctl -u pingclair -n 20`"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 🚫 On non-Linux platforms (including local macOS), the systemd unit
    /// subcommands must fail with a clear message instead of calling systemctl.
    #[test]
    #[cfg(not(target_os = "linux"))]
    fn service_management_reports_linux_only() {
        let error = manage_system_service(ServiceAction::Start)
            .expect_err("service management must fail outside Linux");
        assert!(
            error.to_string().contains("Linux"),
            "the message must explain the platform limit: {error}"
        );
    }

    #[test]
    fn systemctl_show_parser_extracts_properties_with_equals_signs() {
        let raw = "\
ActiveState=active
StatusText=Reload rejected (restart required): global options changed; restart Pingclair
ExecReload={ path=/usr/local/bin/pingclair ; argv[]=/usr/local/bin/pingclair service apply-reload ; ignore_errors=no ; }
";
        let props = parse_systemctl_show(raw);
        assert_eq!(props.active_state.as_deref(), Some("active"));
        assert_eq!(
            props.status_text.as_deref(),
            Some("Reload rejected (restart required): global options changed; restart Pingclair")
        );
        assert!(exec_reload_uses_sync_control(props.exec_reload.as_deref()));
        assert!(!exec_reload_uses_sync_control(Some(
            "{ path=/bin/kill ; argv[]=/bin/kill -USR1 $MAINPID ; }"
        )));
        // 🚫 A unit carrying both `apply-reload` and a fallback `kill` command
        // must still warn the operator.
        assert!(!exec_reload_uses_sync_control(Some(
            "{ path=/usr/local/bin/pingclair ; argv[]=/usr/local/bin/pingclair service apply-reload ; } { path=/usr/bin/kill ; argv[]=/usr/bin/kill -USR1 $MAINPID ; }"
        )));
    }

    #[test]
    fn systemctl_reload_failure_surfaces_rejection_and_restart_hint() {
        assert!(status_is_reload_verdict(Some(
            "Reload rejected (restart required): global options changed"
        )));
        assert!(status_is_reload_verdict(Some(
            "Reload rejected: invalid certificate file"
        )));
        assert!(status_is_reload_verdict(Some(
            "Reload failed: syntax error"
        )));
        assert!(status_is_reload_verdict(Some(
            "Serving (SIGUSR1 reload ignored: Admin owns it)"
        )));
        assert!(!status_is_reload_verdict(Some(
            "Serving (reloaded 1 listener(s) in 2ms)"
        )));
        assert!(!status_is_reload_verdict(Some("Serving")));

        let restart_message = classify_systemctl_reload_failure(
            Some("active"),
            Some("Reload rejected (restart required): global options changed; restart Pingclair"),
            "exit status: 1",
        );
        assert!(restart_message.contains("global options changed"));
        assert!(restart_message.contains("Restart required"));
        assert!(restart_message.contains("systemctl restart pingclair"));

        let invalid_message = classify_systemctl_reload_failure(
            Some("active"),
            Some("Reload rejected: manual certificate PEM could not be parsed"),
            "exit status: 1",
        );
        assert!(invalid_message.contains("manual certificate PEM could not be parsed"));
        assert!(invalid_message.contains("Previous configuration remains active, unchanged"));
        assert!(
            !invalid_message.contains("Restart required")
                && !invalid_message.contains("systemctl restart"),
            "restart_required=false rejections must not tell operators to restart:\n{invalid_message}"
        );

        let failed_message = classify_systemctl_reload_failure(
            Some("active"),
            Some("Reload failed: syntax error"),
            "exit status: 1",
        );
        assert!(failed_message.contains("Reload failed: syntax error"));
        assert!(!failed_message.contains("Restart required"));

        let inactive = classify_systemctl_reload_failure(
            Some("inactive"),
            Some("Reload rejected (restart required): stale"),
            "exit status: 1",
        );
        assert!(inactive.contains("Failed to reload service"));
        assert!(!inactive.contains("stale"));
    }
}
