// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔌 Synchronous control socket for service management (`ExecReload=`).
//!
//! Sending `SIGUSR1` through `kill` tells systemd only that the signal was
//! queued, never whether the server accepted the reloaded file. When a global
//! setting or listener topology changes, the server keeps the previous
//! generation running and rejects the reload asynchronously — after
//! `systemctl reload` has already exited `0`.
//!
//! Binding one Unix domain socket inside the unit's runtime directory closes
//! that gap cleanly: `ExecReload=` connects here, triggers the exact same
//! disk-reload path `SIGUSR1` uses, waits for the verdict, and exits non-zero
//! whenever the configuration was not applied. Connections stay confined to
//! the service UID and root by both `0600` socket permissions and OS peer
//! credentials (`SO_PEERCRED` / `getpeereid`), completely independent of the
//! HTTP Admin API (`admin off`).

use serde_json::{Value, json};
use std::path::{Path, PathBuf};

// MARK: - Constants

/// 🔌 Explicit socket path override for supervisors and integration tests.
pub(crate) const CONTROL_SOCKET_ENV: &str = "PINGCLAIR_CONTROL_SOCKET";

/// 📁 systemd runtime directory (`RuntimeDirectory=pingclair`).
pub(crate) const RUNTIME_DIRECTORY_ENV: &str = "RUNTIME_DIRECTORY";

/// 📍 Canonical socket location created by systemd inside `RuntimeDirectory=`.
#[cfg(any(target_os = "linux", test))]
const SYSTEMD_DEFAULT_SOCKET: &str = "/run/pingclair/control.sock";

/// 🧱 Filename used inside `$RUNTIME_DIRECTORY`.
const CONTROL_SOCKET_FILENAME: &str = "control.sock";

#[cfg(unix)]
const MAX_REQUEST_BYTES: usize = 4096;
#[cfg(unix)]
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
#[cfg(unix)]
const SERVER_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
#[cfg(unix)]
const CLIENT_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
#[cfg(unix)]
const CLIENT_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

// MARK: - Wire Protocol

/// 📨 A control-plane operation requested over the Unix control socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ControlRequest {
    Reload,
}

impl ControlRequest {
    /// 🧾 Serializes a single-line JSON request frame.
    pub(crate) fn encode(self) -> String {
        match self {
            Self::Reload => json!({ "action": "reload" }).to_string(),
        }
    }

    /// 🔍 Parses an explicit, tagged control request.
    pub(crate) fn decode(raw: &str) -> anyhow::Result<Self> {
        let value: Value = serde_json::from_str(raw.trim())
            .map_err(|error| anyhow::anyhow!("malformed control request JSON: {error}"))?;
        let action = value
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("control request is missing string field `action`"))?;
        match action {
            "reload" => Ok(Self::Reload),
            other => anyhow::bail!("unsupported control action `{other}`"),
        }
    }
}

/// 📬 Structured verdict returned synchronously for one reload request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ControlResponse {
    Applied {
        listeners: usize,
        elapsed_ms: u64,
    },
    Rejected {
        restart_required: bool,
        message: String,
    },
    Failed {
        message: String,
    },
    Ignored {
        reason: String,
    },
}

impl ControlResponse {
    /// 🧾 Serializes the verdict as a tagged JSON line.
    pub(crate) fn encode(&self) -> String {
        match self {
            Self::Applied {
                listeners,
                elapsed_ms,
            } => json!({
                "status": "applied",
                "listeners": listeners,
                "elapsed_ms": elapsed_ms,
            })
            .to_string(),
            Self::Rejected {
                restart_required,
                message,
            } => json!({
                "status": "rejected",
                "restart_required": restart_required,
                "message": message,
            })
            .to_string(),
            Self::Failed { message } => json!({
                "status": "failed",
                "message": message,
            })
            .to_string(),
            Self::Ignored { reason } => json!({
                "status": "ignored",
                "reason": reason,
            })
            .to_string(),
        }
    }

    /// 🔍 Parses a tagged control verdict returned by the running server.
    pub(crate) fn decode(raw: &str) -> anyhow::Result<Self> {
        let value: Value = serde_json::from_str(raw.trim())
            .map_err(|error| anyhow::anyhow!("malformed control response JSON: {error}"))?;
        let status = value
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("control response is missing string field `status`"))?;
        match status {
            "applied" => {
                let listeners_u64 = value
                    .get("listeners")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| anyhow::anyhow!("applied response is missing `listeners`"))?;
                let listeners = usize::try_from(listeners_u64)
                    .map_err(|_| anyhow::anyhow!("applied response `listeners` overflows usize"))?;
                let elapsed_ms = value
                    .get("elapsed_ms")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| anyhow::anyhow!("applied response is missing `elapsed_ms`"))?;
                Ok(Self::Applied {
                    listeners,
                    elapsed_ms,
                })
            }
            "rejected" => {
                let restart_required = value
                    .get("restart_required")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| {
                        anyhow::anyhow!("rejected response is missing `restart_required`")
                    })?;
                let message = value
                    .get("message")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow::anyhow!("rejected response is missing `message`"))?
                    .to_string();
                Ok(Self::Rejected {
                    restart_required,
                    message,
                })
            }
            "failed" => {
                let message = value
                    .get("message")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow::anyhow!("failed response is missing `message`"))?
                    .to_string();
                Ok(Self::Failed { message })
            }
            "ignored" => {
                let reason = value
                    .get("reason")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow::anyhow!("ignored response is missing `reason`"))?
                    .to_string();
                Ok(Self::Ignored { reason })
            }
            other => anyhow::bail!("unknown control response status `{other}`"),
        }
    }
}

/// 📣 Prints a clear operator message for a control verdict and fails closed
/// whenever the requested disk configuration did not become active.
pub(crate) fn render_and_check_response(response: &ControlResponse) -> anyhow::Result<()> {
    match response {
        ControlResponse::Applied {
            listeners,
            elapsed_ms,
        } => {
            let duration = std::time::Duration::from_millis(*elapsed_ms);
            println!(
                "✅ Configuration reloaded successfully ({listeners} listener(s) updated in \
                 {duration:?})"
            );
            Ok(())
        }
        ControlResponse::Rejected {
            restart_required,
            message,
        } => {
            if *restart_required {
                anyhow::bail!(
                    "❌ Configuration reload rejected: {message}\n\
                     💡 Previous configuration remains active, unchanged\n\
                     🔁 Restart required: run `sudo systemctl restart pingclair` \
                     (or `sudo pc service restart`)"
                );
            }
            anyhow::bail!(
                "❌ Configuration reload rejected: {message}\n\
                 💡 Previous configuration remains active, unchanged"
            );
        }
        ControlResponse::Failed { message } => {
            anyhow::bail!(
                "❌ Configuration reload failed: {message}\n\
                 💡 Previous configuration remains active"
            );
        }
        ControlResponse::Ignored { reason } => {
            anyhow::bail!("❌ Configuration reload ignored: {reason}");
        }
    }
}

// MARK: - Socket Path Resolution

/// 📂 Resolves the control socket the server binds at startup, if any.
///
/// Standalone `pingclair run` processes (outside systemd or tests) do not bind a
/// shared socket automatically so unrelated instances cannot collide on one path.
pub(crate) fn resolve_server_socket_path() -> Option<PathBuf> {
    let explicit_env = std::env::var(CONTROL_SOCKET_ENV).ok();
    let runtime_dir_env = std::env::var(RUNTIME_DIRECTORY_ENV).ok();
    resolve_server_socket_path_from(explicit_env.as_deref(), runtime_dir_env.as_deref())
}

fn resolve_server_socket_path_from(
    explicit_env: Option<&str>,
    runtime_dir_env: Option<&str>,
) -> Option<PathBuf> {
    if let Some(raw) = explicit_env.map(str::trim).filter(|s| !s.is_empty()) {
        if raw.eq_ignore_ascii_case("off") || raw.eq_ignore_ascii_case("none") {
            return None;
        }
        return Some(PathBuf::from(raw));
    }
    first_runtime_dir_socket(runtime_dir_env)
}

/// 📂 Resolves the control socket a CLI reload client connects to.
pub(crate) fn resolve_client_socket_path(explicit: Option<&Path>) -> anyhow::Result<PathBuf> {
    let explicit_env = std::env::var(CONTROL_SOCKET_ENV).ok();
    let runtime_dir_env = std::env::var(RUNTIME_DIRECTORY_ENV).ok();
    resolve_client_socket_path_from(
        explicit,
        explicit_env.as_deref(),
        runtime_dir_env.as_deref(),
        cfg!(target_os = "linux"),
    )
}

fn resolve_client_socket_path_from(
    explicit: Option<&Path>,
    explicit_env: Option<&str>,
    runtime_dir_env: Option<&str>,
    linux_default: bool,
) -> anyhow::Result<PathBuf> {
    if let Some(path) = explicit {
        if path.as_os_str().is_empty() {
            anyhow::bail!("control socket path cannot be empty");
        }
        return Ok(path.to_path_buf());
    }
    if let Some(raw) = explicit_env.map(str::trim).filter(|s| !s.is_empty()) {
        if raw.eq_ignore_ascii_case("off") || raw.eq_ignore_ascii_case("none") {
            anyhow::bail!(
                "{CONTROL_SOCKET_ENV} is disabled (`{raw}`); pass `--socket <path>` to target \
                 a running control socket"
            );
        }
        return Ok(PathBuf::from(raw));
    }
    if let Some(path) = first_runtime_dir_socket(runtime_dir_env) {
        return Ok(path);
    }
    #[cfg(any(target_os = "linux", test))]
    if linux_default {
        return Ok(PathBuf::from(SYSTEMD_DEFAULT_SOCKET));
    }
    #[cfg(not(any(target_os = "linux", test)))]
    let _ = linux_default;

    anyhow::bail!(
        "no control socket configured: pass `--socket <path>` or set {CONTROL_SOCKET_ENV} \
         or {RUNTIME_DIRECTORY_ENV}"
    )
}

fn first_runtime_dir_socket(runtime_dir_env: Option<&str>) -> Option<PathBuf> {
    let dir = runtime_dir_env?
        .split(':')
        .map(str::trim)
        .find(|entry| !entry.is_empty())?;
    Some(PathBuf::from(dir).join(CONTROL_SOCKET_FILENAME))
}

// MARK: - Unix Socket Server & Client

#[cfg(unix)]
mod unix_impl {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
    use std::sync::{Arc, Mutex, OnceLock};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

    /// 🧹 Shutdown runs `std::process::exit(0)`, skipping destructors, so the
    /// active socket path is registered here and removed right before exit.
    static BOUND_SOCKET: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();

    fn bound_socket_slot() -> &'static Mutex<Option<PathBuf>> {
        BOUND_SOCKET.get_or_init(|| Mutex::new(None))
    }

    pub(crate) fn cleanup_bound_socket() {
        let Some(slot) = BOUND_SOCKET.get() else {
            return;
        };
        let Ok(mut guard) = slot.lock() else {
            return;
        };
        if let Some(path) = guard.take() {
            let _ = std::fs::remove_file(path);
        }
    }

    /// 🔌 Bound Unix control listener prepared synchronously before readiness.
    pub(crate) struct ControlSocketListener {
        listener: std::os::unix::net::UnixListener,
        path: PathBuf,
    }

    impl ControlSocketListener {
        /// 🔐 Binds the control socket synchronously so startup fails closed on
        /// conflicts and callers can connect as soon as `READY=1` is announced.
        pub(crate) fn bind(path: PathBuf) -> anyhow::Result<Self> {
            ensure_parent_dir(&path)?;
            prepare_socket_path(&path)?;

            let listener = std::os::unix::net::UnixListener::bind(&path).map_err(|error| {
                anyhow::anyhow!(
                    "failed to bind control socket `{}`: {error}",
                    path.display()
                )
            })?;
            // 🔐 Restrict filesystem access to the service account (`0600`) even
            // if the process inherited a permissive umask; peer_cred enforces UID
            // checks at accept time as defense in depth.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(
                |error| {
                    anyhow::anyhow!(
                        "failed to restrict permissions on control socket `{}`: {error}",
                        path.display()
                    )
                },
            )?;

            if let Ok(mut guard) = bound_socket_slot().lock() {
                *guard = Some(path.clone());
            }

            tracing::info!("🔌 Control socket listening at {}", path.display());
            Ok(Self { listener, path })
        }

        /// 🔁 Serves incoming control requests inside the background Tokio runtime.
        pub(crate) async fn serve(self, executor: Arc<crate::run::reload::ReloadExecutor>) {
            if let Err(error) = self.listener.set_nonblocking(true) {
                tracing::error!(
                    socket = %self.path.display(),
                    %error,
                    "❌ Failed to configure non-blocking control socket"
                );
                return;
            }
            let listener = match tokio::net::UnixListener::from_std(self.listener) {
                Ok(listener) => listener,
                Err(error) => {
                    tracing::error!(
                        socket = %self.path.display(),
                        %error,
                        "❌ Failed to register control socket on Tokio runtime"
                    );
                    return;
                }
            };

            let our_euid = current_euid();
            loop {
                match listener.accept().await {
                    Ok((stream, _addr)) => {
                        if !peer_is_authorized(&stream, our_euid) {
                            continue;
                        }
                        let executor = Arc::clone(&executor);
                        tokio::spawn(async move {
                            handle_connection(stream, executor).await;
                        });
                    }
                    Err(error) => {
                        tracing::error!(
                            socket = %self.path.display(),
                            %error,
                            "❌ Control socket accept error"
                        );
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }

    fn ensure_parent_dir(path: &Path) -> anyhow::Result<()> {
        let Some(parent) = path.parent() else {
            return Ok(());
        };
        if parent.as_os_str().is_empty() || parent.exists() {
            return Ok(());
        }
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|error| {
                anyhow::anyhow!(
                    "failed to create control socket directory `{}`: {error}",
                    parent.display()
                )
            })
    }

    fn prepare_socket_path(path: &Path) -> anyhow::Result<()> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if !meta.file_type().is_socket() {
                    anyhow::bail!(
                        "control socket path `{}` already exists and is not a Unix socket",
                        path.display()
                    );
                }
                match std::os::unix::net::UnixStream::connect(path) {
                    Ok(_) => anyhow::bail!(
                        "control socket `{}` is already active in another process",
                        path.display()
                    ),
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                        // 🧹 A stale socket file left by SIGKILL refuses connections.
                        std::fs::remove_file(path).map_err(|rm_err| {
                            anyhow::anyhow!(
                                "failed to remove stale control socket `{}`: {rm_err}",
                                path.display()
                            )
                        })?;
                    }
                    Err(error) => anyhow::bail!(
                        "cannot inspect existing control socket `{}`: {error}",
                        path.display()
                    ),
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => anyhow::bail!(
                "cannot inspect control socket path `{}`: {error}",
                path.display()
            ),
        }
        Ok(())
    }

    fn current_euid() -> u32 {
        // SAFETY: `geteuid()` has no preconditions and cannot trigger UB.
        unsafe { libc::geteuid() as u32 }
    }

    fn peer_is_authorized(stream: &tokio::net::UnixStream, server_euid: u32) -> bool {
        match stream.peer_cred() {
            Ok(cred) => {
                let peer_uid = cred.uid();
                if peer_uid == server_euid || peer_uid == 0 {
                    true
                } else {
                    tracing::warn!(
                        peer_uid,
                        server_euid,
                        "🚫 Rejected unauthorized control socket connection"
                    );
                    false
                }
            }
            Err(error) => {
                tracing::warn!(%error, "🚫 Rejected control socket connection without peer credentials");
                false
            }
        }
    }

    async fn handle_connection(
        mut stream: tokio::net::UnixStream,
        executor: Arc<crate::run::reload::ReloadExecutor>,
    ) {
        let (read_half, mut write_half) = stream.split();
        let mut reader = tokio::io::BufReader::new(read_half.take(MAX_REQUEST_BYTES as u64));
        let mut line = String::new();

        let read_result =
            tokio::time::timeout(SERVER_IO_TIMEOUT, reader.read_line(&mut line)).await;
        let response = match read_result {
            Ok(Ok(0)) => ControlResponse::Failed {
                message: "empty control request".to_string(),
            },
            Ok(Ok(_)) => match ControlRequest::decode(&line) {
                Ok(ControlRequest::Reload) => executor.reload_from_disk("control socket").await,
                Err(error) => ControlResponse::Failed {
                    message: error.to_string(),
                },
            },
            Ok(Err(error)) => ControlResponse::Failed {
                message: format!("failed to read control request: {error}"),
            },
            Err(_) => ControlResponse::Failed {
                message: "timed out reading control request".to_string(),
            },
        };

        let mut payload = response.encode();
        payload.push('\n');
        let _ =
            tokio::time::timeout(SERVER_IO_TIMEOUT, write_half.write_all(payload.as_bytes())).await;
        let _ = tokio::time::timeout(SERVER_IO_TIMEOUT, write_half.flush()).await;
    }

    /// 📡 Connects to a running Pingclair instance and triggers a synchronous disk reload.
    pub(crate) fn send_reload_request(socket_path: &Path) -> anyhow::Result<ControlResponse> {
        let mut stream = std::os::unix::net::UnixStream::connect(socket_path).map_err(|error| {
            anyhow::anyhow!(
                "❌ Cannot reach Pingclair control socket `{}`: {error}",
                socket_path.display()
            )
        })?;
        stream.set_write_timeout(Some(CLIENT_WRITE_TIMEOUT))?;
        stream.set_read_timeout(Some(CLIENT_READ_TIMEOUT))?;

        let mut frame = ControlRequest::Reload.encode();
        frame.push('\n');
        stream.write_all(frame.as_bytes())?;
        stream.flush()?;

        let mut reader = BufReader::new(stream.take(MAX_RESPONSE_BYTES as u64));
        let mut line = String::new();
        let bytes = reader.read_line(&mut line)?;
        if bytes == 0 {
            anyhow::bail!(
                "❌ Control socket `{}` closed without a reload response",
                socket_path.display()
            );
        }
        ControlResponse::decode(&line)
    }
}

#[cfg(not(unix))]
mod unix_impl {
    use super::*;
    use std::sync::Arc;

    pub(crate) fn cleanup_bound_socket() {}

    pub(crate) struct ControlSocketListener;

    impl ControlSocketListener {
        pub(crate) fn bind(_path: PathBuf) -> anyhow::Result<Self> {
            anyhow::bail!("control socket is only supported on Unix platforms")
        }

        pub(crate) async fn serve(self, _executor: Arc<crate::run::reload::ReloadExecutor>) {}
    }

    pub(crate) fn send_reload_request(_socket_path: &Path) -> anyhow::Result<ControlResponse> {
        anyhow::bail!("❌ Control socket reload is only supported on Unix platforms")
    }
}

pub(crate) use unix_impl::{ControlSocketListener, cleanup_bound_socket, send_reload_request};

// MARK: - Unit Tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_request_and_response_round_trip() {
        let req_wire = ControlRequest::Reload.encode();
        assert_eq!(
            ControlRequest::decode(&req_wire).unwrap(),
            ControlRequest::Reload
        );

        for verdict in [
            ControlResponse::Applied {
                listeners: 3,
                elapsed_ms: 12,
            },
            ControlResponse::Rejected {
                restart_required: true,
                message: "global options changed".into(),
            },
            ControlResponse::Failed {
                message: "syntax error".into(),
            },
            ControlResponse::Ignored {
                reason: "Admin API owns configuration".into(),
            },
        ] {
            let encoded = verdict.encode();
            let decoded = ControlResponse::decode(&encoded).unwrap();
            assert_eq!(decoded, verdict);
        }
    }

    #[test]
    fn wire_decoders_reject_invalid_tags_and_missing_fields() {
        assert!(ControlRequest::decode("{}").is_err());
        assert!(ControlRequest::decode(r#"{"action":"unknown"}"#).is_err());
        assert!(ControlResponse::decode("{}").is_err());
        assert!(ControlResponse::decode(r#"{"status":"weird"}"#).is_err());
        assert!(ControlResponse::decode(r#"{"status":"applied","listeners":1}"#).is_err());
        assert!(ControlResponse::decode(r#"{"status":"rejected","message":"no flag"}"#).is_err());
    }

    #[test]
    fn server_socket_resolution_requires_runtime_dir_or_explicit_env() {
        assert_eq!(resolve_server_socket_path_from(None, None), None);
        assert_eq!(
            resolve_server_socket_path_from(Some("off"), Some("/run/pingclair")),
            None
        );
        assert_eq!(
            resolve_server_socket_path_from(Some("  /tmp/pc.sock "), Some("/run/pingclair")),
            Some(PathBuf::from("/tmp/pc.sock"))
        );
        assert_eq!(
            resolve_server_socket_path_from(None, Some("/run/pingclair:/run/extra")),
            Some(PathBuf::from("/run/pingclair/control.sock"))
        );
    }

    #[test]
    fn client_socket_resolution_honors_precedence() {
        assert_eq!(
            resolve_client_socket_path_from(
                Some(Path::new("/tmp/override.sock")),
                Some("/tmp/env.sock"),
                Some("/run/pingclair"),
                true,
            )
            .unwrap(),
            PathBuf::from("/tmp/override.sock")
        );
        assert_eq!(
            resolve_client_socket_path_from(
                None,
                Some("/tmp/env.sock"),
                Some("/run/pingclair"),
                true,
            )
            .unwrap(),
            PathBuf::from("/tmp/env.sock")
        );
        assert_eq!(
            resolve_client_socket_path_from(None, None, Some("/run/pingclair"), true).unwrap(),
            PathBuf::from("/run/pingclair/control.sock")
        );
        assert_eq!(
            resolve_client_socket_path_from(None, None, None, true).unwrap(),
            PathBuf::from(SYSTEMD_DEFAULT_SOCKET)
        );
        assert!(resolve_client_socket_path_from(None, None, None, false).is_err());
        assert!(resolve_client_socket_path_from(None, Some("off"), None, true).is_err());
    }

    #[test]
    fn render_and_check_response_fails_closed_for_non_applied_verdicts() {
        render_and_check_response(&ControlResponse::Applied {
            listeners: 2,
            elapsed_ms: 4,
        })
        .expect("applied reload must succeed");

        let rejected = render_and_check_response(&ControlResponse::Rejected {
            restart_required: true,
            message: "global options changed".into(),
        })
        .expect_err("rejected reload must fail closed");
        let rejected_text = rejected.to_string();
        assert!(
            rejected_text.contains("global options changed"),
            "{rejected_text}"
        );
        assert!(
            rejected_text.contains("systemctl restart pingclair"),
            "{rejected_text}"
        );

        assert!(
            render_and_check_response(&ControlResponse::Rejected {
                restart_required: false,
                message: "invalid cert".into(),
            })
            .is_err()
        );
        assert!(
            render_and_check_response(&ControlResponse::Failed {
                message: "syntax error".into(),
            })
            .is_err()
        );
        assert!(
            render_and_check_response(&ControlResponse::Ignored {
                reason: "Admin API changed config".into(),
            })
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_socket_and_stale_socket_paths_are_handled_safely() {
        let dir = tempfile::Builder::new()
            .prefix("pcctl")
            .tempdir()
            .expect("tempdir");

        // 🛡️ A regular file at the socket path must never be unlinked or replaced.
        let file_path = dir.path().join("f.sock");
        std::fs::write(&file_path, b"not a socket").unwrap();
        let err = ControlSocketListener::bind(file_path.clone())
            .err()
            .expect("regular file must fail closed");
        assert!(err.to_string().contains("not a Unix socket"), "{err}");
        assert_eq!(std::fs::read(&file_path).unwrap(), b"not a socket");

        // 🧹 A stale socket (listener dropped, path left behind) is recovered cleanly.
        let stale_path = dir.path().join("s.sock");
        let stale = std::os::unix::net::UnixListener::bind(&stale_path).unwrap();
        drop(stale);
        assert!(stale_path.exists());
        let bound = ControlSocketListener::bind(stale_path.clone())
            .expect("stale socket must be cleaned and rebound");

        // 🚫 A live socket already owned by an active listener must refuse a second binder.
        let active_err = ControlSocketListener::bind(stale_path.clone())
            .err()
            .expect("active socket must refuse second binder");
        assert!(
            active_err.to_string().contains("already active"),
            "{active_err}"
        );

        drop(bound);
        cleanup_bound_socket();
        assert!(!stale_path.exists());
    }
}
