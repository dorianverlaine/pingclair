// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔔 Disk-reload execution shared by `SIGUSR1` and the Unix control socket.
//!
//! A reload re-reads the configuration file the process started from and hands
//! the result to the same publisher the Admin API uses, so a signal, a synchronous
//! `ExecReload=` control request, and `/load` can never disagree about what
//! "the running configuration" means. The whole reload either lands or leaves
//! the previous generation serving; every outcome is logged, printed, reported
//! to systemd, and returned directly to synchronous control callers.

use crate::control::ControlResponse;
use crate::systemd::{
    STATUS_RELOAD_FAILED_PREFIX, STATUS_RELOAD_IGNORED_MARKER, STATUS_RELOAD_REJECTED_PREFIX,
    STATUS_RELOAD_REJECTED_RESTART_PREFIX, notify_systemd_status,
};
use pingclair_proxy::server::{ConfigApplyError, ConfigApplyErrorKind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// 🔔 The reload signals, claimed before readiness.
///
/// Claiming a stream is what registers the process-wide handler: the default
/// terminate-on-SIGHUP action is gone the moment [`ReloadSignals::claim`]
/// returns. The caller claims it *before* announcing readiness, because
/// spawning this listener alone orders nothing — the task may first run after
/// READY — and a SIGHUP delivered in that window kills the process with no
/// log line at all (#299).
pub(crate) struct ReloadSignals {
    /// SIGHUP: claimed only so the default action retires; never read.
    hup: tokio::signal::unix::Signal,
    usr1: tokio::signal::unix::Signal,
}

impl ReloadSignals {
    /// Claims both streams; must run inside the background runtime's context.
    pub(crate) fn claim() -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            hup: signal(SignalKind::hangup())?,
            usr1: signal(SignalKind::user_defined1())?,
        })
    }
}

/// 🔁 Serialized executor that turns a disk configuration file into a live
/// published generation and reports the typed verdict.
pub(crate) struct ReloadExecutor {
    config_path: String,
    adapter: Option<crate::cli::config::ConfigAdapter>,
    publisher: Arc<dyn pingclair_proxy::server::ConfigPublisher>,
    api_changed: Arc<AtomicBool>,
    /// 🔒 Serializes overlapping signal and control-socket reloads so two
    /// concurrent triggers publish and notify systemd in one clean order.
    reload_lock: tokio::sync::Mutex<()>,
}

impl ReloadExecutor {
    pub(crate) fn new(
        config_path: String,
        adapter: Option<crate::cli::config::ConfigAdapter>,
        publisher: Arc<dyn pingclair_proxy::server::ConfigPublisher>,
        api_changed: Arc<AtomicBool>,
    ) -> Self {
        Self {
            config_path,
            adapter,
            publisher,
            api_changed,
            reload_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// 🔁 Reloads the startup configuration file, updates logs and systemd status,
    /// and returns the structured outcome for synchronous control callers.
    pub(crate) async fn reload_from_disk(&self, trigger: &str) -> ControlResponse {
        let _guard = self.reload_lock.lock().await;

        if self.api_changed.load(Ordering::SeqCst) {
            let reason = "the Admin API changed the configuration after startup";
            tracing::warn!("🚫 {trigger} reload disabled: {reason} (Caddy semantics)");
            // 📣 An operator who triggered the reload deserves to know it was
            // ignored rather than inferring it from a status line that never moves.
            notify_systemd_status(&format!(
                "Serving ({trigger} {STATUS_RELOAD_IGNORED_MARKER} the Admin API owns the configuration since it last changed it)"
            ));
            return ControlResponse::Ignored {
                reason: format!("{reason}; reload through the Admin API or restart the service"),
            };
        }

        if self.config_path.is_empty() {
            let reason = "startup has no configuration file";
            tracing::warn!("🚫 {trigger} reload unavailable: {reason}");
            notify_systemd_status(&format!(
                "Serving ({trigger} {STATUS_RELOAD_IGNORED_MARKER} {reason})"
            ));
            return ControlResponse::Ignored {
                reason: reason.to_string(),
            };
        }

        let reload_start = std::time::Instant::now();
        tracing::info!(
            "🔔 Received {trigger}, reloading configuration from: {}",
            self.config_path
        );
        // 🧾 Reload through the startup loader so an explicit adapter still wins.
        tracing::info!("📋 Step 1/3: Validating configuration...");
        let result = crate::cli::config::load(&self.config_path, self.adapter);

        match result {
            Ok(new_config) => {
                tracing::info!("✅ Step 1/3: Configuration validation successful");
                tracing::info!("📋 Step 2/3: Preparing configuration update...");
                tracing::info!("📋 Step 3/3: Publishing prepared configuration...");
                match self.publisher.publish_config(&new_config, None, None) {
                    Ok(success_count) => {
                        let reload_duration = reload_start.elapsed();
                        let elapsed_ms =
                            u64::try_from(reload_duration.as_millis()).unwrap_or(u64::MAX);
                        tracing::info!(
                            "✅ Configuration reload completed successfully in {:?}",
                            reload_duration
                        );
                        tracing::info!("   📊 {} listener(s) updated", success_count);
                        println!(
                            "✅ Configuration reloaded successfully ({success_count} \
                             listeners updated in {reload_duration:?})"
                        );
                        // 📣 systemd sees the updated status alongside the synchronous
                        // control verdict so `systemctl status` always matches the exit code.
                        notify_systemd_status(&format!(
                            "Serving (reloaded {success_count} listener(s) in {reload_duration:?})"
                        ));
                        ControlResponse::Applied {
                            listeners: success_count,
                            elapsed_ms,
                        }
                    }
                    Err(error) => {
                        let reload_duration = reload_start.elapsed();
                        let kind = error.kind;
                        let (response, status_line) = classify_apply_error_verdict(
                            error,
                            trigger,
                            self.api_changed.load(Ordering::SeqCst),
                        );
                        match &response {
                            ControlResponse::Ignored { reason } => {
                                tracing::warn!("🚫 {trigger} reload ignored: {reason}");
                                eprintln!("🚫 Configuration reload ignored: {reason}");
                            }
                            ControlResponse::Rejected { message, .. } => {
                                tracing::error!(
                                    kind = ?kind,
                                    "❌ Configuration reload rejected after {:?}: {}",
                                    reload_duration,
                                    message
                                );
                                tracing::error!(
                                    "   💡 Previous configuration remains active, unchanged"
                                );
                                eprintln!("❌ Configuration reload rejected: {message}");
                                eprintln!("   💡 Previous configuration remains active, unchanged");
                            }
                            ControlResponse::Applied { .. } | ControlResponse::Failed { .. } => {
                                unreachable!("apply error classifies to Rejected or Ignored")
                            }
                        }
                        notify_systemd_status(&status_line);
                        response
                    }
                }
            }
            Err(e) => {
                let reload_duration = reload_start.elapsed();
                tracing::error!(
                    "❌ Configuration reload failed after {:?}: {}",
                    reload_duration,
                    e
                );
                tracing::error!("   💡 Previous configuration remains active");
                eprintln!("❌ Configuration reload failed: {e}");
                eprintln!("   💡 Previous configuration remains active");
                notify_systemd_status(&format!("{STATUS_RELOAD_FAILED_PREFIX} {e}"));
                ControlResponse::Failed {
                    message: e.to_string(),
                }
            }
        }
    }
}

/// 🧭 Translates a publisher error into both the synchronous control response and
/// the matching systemd `STATUS=` line so `restart_required` stays intact across
/// `systemctl reload` + `systemctl show`.
fn classify_apply_error_verdict(
    error: ConfigApplyError,
    trigger: &str,
    api_changed: bool,
) -> (ControlResponse, String) {
    match error.kind {
        ConfigApplyErrorKind::Unavailable if api_changed => {
            let status = format!(
                "Serving ({trigger} {STATUS_RELOAD_IGNORED_MARKER} {})",
                error.message
            );
            let response = ControlResponse::Ignored {
                reason: error.message,
            };
            (response, status)
        }
        ConfigApplyErrorKind::RestartRequired => {
            let status = format!("{STATUS_RELOAD_REJECTED_RESTART_PREFIX} {}", error.message);
            let response = ControlResponse::Rejected {
                restart_required: true,
                message: error.message,
            };
            (response, status)
        }
        ConfigApplyErrorKind::Invalid
        | ConfigApplyErrorKind::StaleAuthorization
        | ConfigApplyErrorKind::Unavailable => {
            let status = format!("{STATUS_RELOAD_REJECTED_PREFIX} {}", error.message);
            let response = ControlResponse::Rejected {
                restart_required: false,
                message: error.message,
            };
            (response, status)
        }
    }
}

/// 🔔 Waits for SIGUSR1 forever and runs [`ReloadExecutor::reload_from_disk`] on each one.
pub(crate) async fn listen_for_reload(signals: ReloadSignals, executor: Arc<ReloadExecutor>) {
    // 🚦 SIGUSR1 is Caddy's reload signal; SIGHUP is deliberately ignored,
    // matching Caddy's signal table. Both streams were claimed before the
    // readiness announcement, so the handler is already installed; holding
    // the HUP stream without polling it is the "ignored" part.
    let ReloadSignals {
        hup: _hup_ignored,
        usr1: mut usr1_stream,
    } = signals;

    tracing::info!(
        "📡 Reload listener active (SIGUSR1, Config: {})",
        executor.config_path
    );

    loop {
        tokio::select! {
            _ = usr1_stream.recv() => {
                let _ = executor.reload_from_disk("SIGUSR1").await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingclair_core::config::PingclairConfig;
    use pingclair_proxy::server::ConfigPublisher;
    use serde_json::Value;

    struct StaticErrorPublisher {
        kind: ConfigApplyErrorKind,
        message: &'static str,
    }

    impl ConfigPublisher for StaticErrorPublisher {
        fn publish_config(
            &self,
            _config: &PingclairConfig,
            _expected_admin_revision: Option<u64>,
            _document: Option<&Value>,
        ) -> Result<usize, ConfigApplyError> {
            Err(ConfigApplyError {
                kind: self.kind,
                message: self.message.to_string(),
            })
        }
    }

    #[test]
    fn classify_apply_error_preserves_restart_required_in_systemd_status() {
        let (restart_resp, restart_status) = classify_apply_error_verdict(
            ConfigApplyError::restart_required("global options changed"),
            "control socket",
            false,
        );
        assert_eq!(
            restart_resp,
            ControlResponse::Rejected {
                restart_required: true,
                message: "global options changed".to_string(),
            }
        );
        assert_eq!(
            restart_status,
            "Reload rejected (restart required): global options changed"
        );

        let (invalid_resp, invalid_status) = classify_apply_error_verdict(
            ConfigApplyError::invalid("manual certificate cannot be parsed"),
            "control socket",
            false,
        );
        assert_eq!(
            invalid_resp,
            ControlResponse::Rejected {
                restart_required: false,
                message: "manual certificate cannot be parsed".to_string(),
            }
        );
        assert_eq!(
            invalid_status,
            "Reload rejected: manual certificate cannot be parsed"
        );
        assert!(!invalid_status.starts_with(STATUS_RELOAD_REJECTED_RESTART_PREFIX));

        let (stale_resp, stale_status) = classify_apply_error_verdict(
            ConfigApplyError::stale_authorization("admin policy rotated"),
            "control socket",
            false,
        );
        assert_eq!(
            stale_resp,
            ControlResponse::Rejected {
                restart_required: false,
                message: "admin policy rotated".to_string(),
            }
        );
        assert_eq!(stale_status, "Reload rejected: admin policy rotated");

        let (unavail_resp, unavail_status) = classify_apply_error_verdict(
            ConfigApplyError::unavailable("runtime publisher missing"),
            "control socket",
            false,
        );
        assert_eq!(
            unavail_resp,
            ControlResponse::Rejected {
                restart_required: false,
                message: "runtime publisher missing".to_string(),
            }
        );
        assert_eq!(unavail_status, "Reload rejected: runtime publisher missing");

        let (ignored_resp, ignored_status) = classify_apply_error_verdict(
            ConfigApplyError::unavailable("Admin API owns configuration"),
            "SIGUSR1",
            true,
        );
        assert_eq!(
            ignored_resp,
            ControlResponse::Ignored {
                reason: "Admin API owns configuration".to_string(),
            }
        );
        assert!(ignored_status.contains(STATUS_RELOAD_IGNORED_MARKER));
    }

    #[tokio::test]
    async fn reload_executor_returns_non_restart_rejection_when_publisher_reports_invalid() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("Pingclairfile");
        std::fs::write(
            &config_path,
            "{\n admin off\n}\n:18080 {\n respond \"ok\"\n}\n",
        )
        .unwrap();

        let executor = ReloadExecutor::new(
            config_path.display().to_string(),
            None,
            Arc::new(StaticErrorPublisher {
                kind: ConfigApplyErrorKind::Invalid,
                message: "cannot read manual certificate",
            }),
            Arc::new(AtomicBool::new(false)),
        );

        let verdict = executor.reload_from_disk("control socket").await;
        assert_eq!(
            verdict,
            ControlResponse::Rejected {
                restart_required: false,
                message: "cannot read manual certificate".to_string(),
            }
        );
    }
}
