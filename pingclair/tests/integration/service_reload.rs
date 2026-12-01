// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔌 Synchronous control-socket reload tests (#349).
//!
//! Exercises the real compiled binary over Unix domain sockets and a temporary
//! `NOTIFY_SOCKET` datagram endpoint so compatible reloads, rejected global or
//! listener-topology edits, malformed configs, Admin API ownership, and clean
//! shutdown socket removal are all proven without systemd installed locally.

#![cfg(unix)]

use super::*;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixDatagram;
use std::path::Path;

struct ControlledServer {
    process: Child,
    watchdog: Option<Child>,
    listen_address: SocketAddr,
    admin_address: Option<SocketAddr>,
    readiness_path: String,
    readiness_token: String,
    config_path: PathBuf,
    control_socket_path: PathBuf,
    notify_socket: UnixDatagram,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
    _temp_dir: tempfile::TempDir,
}

impl ControlledServer {
    async fn start(config_template: &str, use_runtime_dir: bool) -> Self {
        for _attempt in 0..MAX_BIND_RACE_RESPAWNS {
            let temp_dir = tempfile::Builder::new()
                .prefix("pcsr")
                .tempdir()
                .expect("failed to create temp dir");
            let tls_dir = temp_dir.path().join("t");
            std::fs::create_dir(&tls_dir).unwrap();

            let control_socket_path = temp_dir.path().join("control.sock");
            let notify_socket_path = temp_dir.path().join("n.sock");
            let notify_socket = UnixDatagram::bind(&notify_socket_path).unwrap();
            notify_socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();

            let mut reservations = Vec::new();
            let listen_address = reserve_loopback_listener(&mut reservations);
            let admin_address = config_template
                .contains("__PINGCLAIR_TEST_ADMIN_LISTEN__")
                .then(|| reserve_loopback_listener(&mut reservations));
            let tls_address = config_template
                .contains("__PINGCLAIR_TEST_TLS_PORT__")
                .then(|| reserve_loopback_listener(&mut reservations));

            let readiness_id = uuid::Uuid::new_v4();
            let readiness_path = format!("/__pingclair_test_ready_{readiness_id}");
            let readiness_token = format!("pingclair-ready-{readiness_id}");

            let config = config_template
                .replace("__PINGCLAIR_TEST_LISTEN__", &listen_address.to_string())
                .replace(
                    "__PINGCLAIR_TEST_ADMIN_LISTEN__",
                    &admin_address
                        .map(|addr| addr.to_string())
                        .unwrap_or_else(|| "127.0.0.1:2019".to_string()),
                )
                .replace(
                    "__PINGCLAIR_TEST_TLS_PORT__",
                    &tls_address
                        .map(|addr| addr.port().to_string())
                        .unwrap_or_else(|| "8443".to_string()),
                )
                .replace("__PINGCLAIR_TEST_READINESS_PATH__", &readiness_path)
                .replace("__PINGCLAIR_TEST_READINESS_TOKEN__", &readiness_token);
            assert!(
                !config.contains("__PINGCLAIR_TEST_"),
                "unresolved placeholder in fixture"
            );

            let config_path = temp_dir.path().join("Pingclairfile");
            std::fs::write(&config_path, config).unwrap();

            let stdout_path = temp_dir.path().join("stdout.log");
            let stderr_path = temp_dir.path().join("stderr.log");
            let stdout = std::fs::File::create(&stdout_path).unwrap();
            let stderr = std::fs::File::create(&stderr_path).unwrap();

            let mut command = Command::new(env!("CARGO_BIN_EXE_pingclair"));
            command
                .arg("run")
                .arg(&config_path)
                .env("RUST_LOG", "info")
                .env("PINGCLAIR_TLS_STORE", &tls_dir)
                .env("NOTIFY_SOCKET", &notify_socket_path)
                .stdout(Stdio::from(stdout))
                .stderr(Stdio::from(stderr));

            if use_runtime_dir {
                command.env("RUNTIME_DIRECTORY", temp_dir.path());
                command.env_remove("PINGCLAIR_CONTROL_SOCKET");
            } else {
                command.env("PINGCLAIR_CONTROL_SOCKET", &control_socket_path);
                command.env_remove("RUNTIME_DIRECTORY");
            }

            {
                use std::os::unix::process::CommandExt;
                command.process_group(0);
            }

            drop(reservations);
            let mut process = command.spawn().expect("spawn pingclair");
            let watchdog = match spawn_parent_watchdog(process.id()) {
                Ok(watchdog) => watchdog,
                Err(error) => {
                    terminate_process_group(&mut process, "controlled server");
                    panic!("failed to spawn watchdog: {error}");
                }
            };

            let server = Self {
                process,
                watchdog,
                listen_address,
                admin_address,
                readiness_path,
                readiness_token,
                config_path,
                control_socket_path,
                notify_socket,
                stdout_path,
                stderr_path,
                _temp_dir: temp_dir,
            };

            if server.wait_ready().await {
                return server;
            }
            drop(server);
        }
        panic!("controlled server failed to start after {MAX_BIND_RACE_RESPAWNS} attempts");
    }

    async fn wait_ready(&self) -> bool {
        let client = no_proxy_client();
        let url = format!("http://{}{}", self.listen_address, self.readiness_path);
        for _ in 0..READINESS_ATTEMPTS {
            if self.stdout_text().contains(STARTUP_BANNER)
                && let Ok(resp) = client.get(&url).send().await
                && resp.status().is_success()
                && resp.text().await.ok().as_deref() == Some(self.readiness_token.as_str())
            {
                return true;
            }
            if !self.stdout_text().is_empty()
                && self.stderr_text().contains("Address already in use")
            {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        eprintln!(
            "❌ ControlledServer readiness timed out\nSTDOUT:\n{}\nSTDERR:\n{}",
            self.stdout_text(),
            self.stderr_text()
        );
        false
    }

    fn stdout_text(&self) -> String {
        std::fs::read_to_string(&self.stdout_path).unwrap_or_default()
    }

    fn stderr_text(&self) -> String {
        std::fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.listen_address, path)
    }

    fn recv_notify_until(&self, needle: &str) -> String {
        let mut seen = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut buf = [0u8; 4096];
        while std::time::Instant::now() < deadline {
            match self.notify_socket.recv(&mut buf) {
                Ok(n) => {
                    let msg = String::from_utf8_lossy(&buf[..n]).to_string();
                    let matched = msg.contains(needle);
                    seen.push(msg);
                    if matched {
                        return seen.last().unwrap().clone();
                    }
                }
                Err(_) => break,
            }
        }
        panic!("did not receive sd_notify datagram containing `{needle}`; saw: {seen:?}");
    }
}

impl Drop for ControlledServer {
    fn drop(&mut self) {
        terminate_process_group(&mut self.process, "controlled server");
        if let Some(watchdog) = &mut self.watchdog {
            terminate_process_group(watchdog, "controlled server watchdog");
        }
    }
}

fn run_apply_reload(socket: Option<&Path>, runtime_dir: Option<&Path>) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pingclair"));
    cmd.arg("service").arg("apply-reload");
    if let Some(socket) = socket {
        cmd.arg("--socket").arg(socket);
    }
    if let Some(dir) = runtime_dir {
        cmd.env("RUNTIME_DIRECTORY", dir);
    } else {
        cmd.env_remove("RUNTIME_DIRECTORY");
    }
    cmd.env_remove("PINGCLAIR_CONTROL_SOCKET");
    cmd.output().expect("execute apply-reload")
}

/// 🔌 Synchronous `service apply-reload` fails closed on rejected reloads,
/// reports systemd status accurately, and cleans up its socket on SIGTERM.
#[tokio::test]
async fn test_control_socket_reload_reports_outcome_and_updates_systemd_status() {
    let fixture = r#"
        {
            admin off
            email before@example.com
        }

        http://__PINGCLAIR_TEST_LISTEN__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "before-reload"
        }
    "#;
    let mut server = ControlledServer::start(fixture, false).await;
    let client = no_proxy_client();

    let ready_msg = server.recv_notify_until("READY=1");
    assert!(ready_msg.contains("STATUS=Serving"), "{ready_msg}");

    let mode = std::fs::metadata(&server.control_socket_path)
        .expect("control socket must exist")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "control socket must be 0600");

    assert_eq!(
        client
            .get(server.url("/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "before-reload"
    );

    // ✅ 1. Compatible route edit applies and exits 0.
    let updated_ok = std::fs::read_to_string(&server.config_path)
        .unwrap()
        .replace("before-reload", "after-reload");
    std::fs::write(&server.config_path, updated_ok).unwrap();

    let ok_out = run_apply_reload(Some(&server.control_socket_path), None);
    let ok_stdout = String::from_utf8_lossy(&ok_out.stdout);
    let ok_stderr = String::from_utf8_lossy(&ok_out.stderr);
    assert!(
        ok_out.status.success(),
        "compatible reload must exit 0:\nSTDOUT:\n{ok_stdout}\nSTDERR:\n{ok_stderr}"
    );
    assert!(
        ok_stdout.contains("Configuration reloaded successfully"),
        "{ok_stdout}"
    );
    assert_eq!(
        client
            .get(server.url("/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "after-reload"
    );
    let reloaded_msg = server.recv_notify_until("Serving (reloaded");
    assert!(reloaded_msg.contains("listener(s)"), "{reloaded_msg}");

    // 🚫 2. Changing a global option fails closed, exits non-zero twice in a
    // row (no status-equality stall), names restart guidance, and keeps v2 live.
    let updated_global = std::fs::read_to_string(&server.config_path)
        .unwrap()
        .replace("before@example.com", "after@example.com")
        .replace("after-reload", "leaked-global");
    std::fs::write(&server.config_path, updated_global).unwrap();

    for attempt in 1..=2 {
        let rej_out = run_apply_reload(Some(&server.control_socket_path), None);
        let rej_stderr = String::from_utf8_lossy(&rej_out.stderr);
        assert!(
            !rej_out.status.success(),
            "global-option rejection attempt {attempt} must exit non-zero"
        );
        assert!(
            rej_stderr.contains("global options changed")
                && rej_stderr.contains("systemctl restart pingclair"),
            "attempt {attempt} must name global rejection & restart:\n{rej_stderr}"
        );
        let rej_notify = server.recv_notify_until("Reload rejected (restart required):");
        assert!(
            rej_notify.contains("global options changed"),
            "{rej_notify}"
        );
        assert_eq!(
            client
                .get(server.url("/"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "after-reload"
        );
    }

    // 🚫 3. Adding a second listener port fails closed as restart-required.
    let mut extra_reservation = Vec::new();
    let extra_port = reserve_loopback_listener(&mut extra_reservation);
    drop(extra_reservation);
    let restored_with_extra_site = format!(
        "{}\nhttp://{extra_port} {{\n    respond \"extra\"\n}}\n",
        std::fs::read_to_string(&server.config_path)
            .unwrap()
            .replace("after@example.com", "before@example.com")
            .replace("leaked-global", "still-unapplied")
    );
    std::fs::write(&server.config_path, restored_with_extra_site).unwrap();

    let topo_out = run_apply_reload(Some(&server.control_socket_path), None);
    let topo_stderr = String::from_utf8_lossy(&topo_out.stderr);
    assert!(
        !topo_out.status.success(),
        "topology change must exit non-zero"
    );
    assert!(
        topo_stderr.contains("listener topology changed")
            && topo_stderr.contains("systemctl restart pingclair"),
        "{topo_stderr}"
    );
    let _ = server.recv_notify_until("Reload rejected (restart required):");
    assert_eq!(
        client
            .get(server.url("/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "after-reload"
    );

    // 🚫 4. Invalid syntax/directive fails closed and leaves previous config active.
    std::fs::write(&server.config_path, "not_a_valid_directive {\n").unwrap();
    let bad_out = run_apply_reload(Some(&server.control_socket_path), None);
    let bad_stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(
        !bad_out.status.success(),
        "broken config must exit non-zero"
    );
    assert!(
        bad_stderr.contains("Configuration reload failed"),
        "{bad_stderr}"
    );
    let _ = server.recv_notify_until("Reload failed:");
    assert_eq!(
        client
            .get(server.url("/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "after-reload"
    );

    // 🧹 5. Graceful SIGTERM removes the control socket cleanly before exit.
    let pid = server.process.id().to_string();
    let term_status = Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("send SIGTERM");
    assert!(term_status.success());

    let mut exited = None;
    for _ in 0..50 {
        if let Some(status) = server.process.try_wait().unwrap() {
            exited = Some(status);
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let exit_status = exited.expect("server must exit cleanly on SIGTERM");
    assert!(exit_status.success(), "expected exit 0, got {exit_status}");
    assert!(
        !server.control_socket_path.exists(),
        "graceful shutdown must remove control socket {}",
        server.control_socket_path.display()
    );
}

/// 📁 `$RUNTIME_DIRECTORY/control.sock` is discovered automatically without
/// `--socket`, and Admin API ownership refuses subsequent disk reloads non-zero.
#[tokio::test]
async fn test_control_socket_uses_runtime_directory_and_respects_admin_ownership() {
    let fixture = r#"
        {
            admin __PINGCLAIR_TEST_ADMIN_LISTEN__
        }

        http://__PINGCLAIR_TEST_LISTEN__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "runtime-before"
        }
    "#;
    let server = ControlledServer::start(fixture, true).await;
    let client = no_proxy_client();

    let updated = std::fs::read_to_string(&server.config_path)
        .unwrap()
        .replace("runtime-before", "runtime-reloaded");
    std::fs::write(&server.config_path, updated).unwrap();

    // 📁 Resolve via `RUNTIME_DIRECTORY` with no `--socket` flag (systemd behavior).
    let ok_out = run_apply_reload(None, Some(server._temp_dir.path()));
    assert!(
        ok_out.status.success(),
        "apply-reload via RUNTIME_DIRECTORY must succeed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert_eq!(
        client
            .get(server.url("/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "runtime-reloaded"
    );

    // 🔧 Admin API takes ownership via `/load`.
    let admin_addr = server.admin_address.expect("admin address");
    let mut doc: serde_json::Value = client
        .get(format!("http://{admin_addr}/config/"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let json_text = serde_json::to_string(&doc)
        .unwrap()
        .replace("runtime-reloaded", "admin-owned");
    doc = serde_json::from_str(&json_text).unwrap();

    let load_resp = client
        .post(format!("http://{admin_addr}/load"))
        .json(&doc)
        .send()
        .await
        .unwrap();
    assert_eq!(load_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        client
            .get(server.url("/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "admin-owned"
    );

    // 🚫 Disk reload must report ignored and exit non-zero instead of succeeding silently.
    std::fs::write(
        &server.config_path,
        std::fs::read_to_string(&server.config_path)
            .unwrap()
            .replace("runtime-reloaded", "disk-should-not-win"),
    )
    .unwrap();
    let ignored_out = run_apply_reload(None, Some(server._temp_dir.path()));
    let ignored_stderr = String::from_utf8_lossy(&ignored_out.stderr);
    assert!(
        !ignored_out.status.success(),
        "ignored reload must exit non-zero"
    );
    assert!(
        ignored_stderr.contains("ignored") && ignored_stderr.contains("Admin API"),
        "{ignored_stderr}"
    );
    assert_eq!(
        client
            .get(server.url("/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "admin-owned"
    );

    // 🚫 Calling apply-reload on a missing socket fails closed.
    let missing_out = run_apply_reload(Some(&server._temp_dir.path().join("absent.sock")), None);
    assert!(!missing_out.status.success());
    assert!(
        String::from_utf8_lossy(&missing_out.stderr).contains("Cannot reach"),
        "{}",
        String::from_utf8_lossy(&missing_out.stderr)
    );
}

/// 🚫 A fixable runtime rejection (`ConfigApplyErrorKind::Invalid`, such as a
/// corrupted manual certificate file) exits non-zero and updates systemd status
/// without telling operators to restart the service.
#[tokio::test]
async fn test_control_socket_invalid_manual_cert_omits_restart_required_status() {
    let cert_dir = tempfile::tempdir().expect("cert tempdir");
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("self-signed cert");
    let cert_path = cert_dir.path().join("site.crt");
    let key_path = cert_dir.path().join("site.key");
    std::fs::write(&cert_path, generated.cert.pem()).unwrap();
    std::fs::write(&key_path, generated.signing_key.serialize_pem()).unwrap();

    let fixture = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "http-active"
        }}

        https://localhost:__PINGCLAIR_TEST_TLS_PORT__ {{
            tls {cert} {key} {{
                http3 off
            }}
            respond "https-active"
        }}
        "#,
        cert = cert_path.display(),
        key = key_path.display(),
    );
    let server = ControlledServer::start(&fixture, false).await;
    let client = no_proxy_client();

    let ready_msg = server.recv_notify_until("READY=1");
    assert!(ready_msg.contains("STATUS=Serving"), "{ready_msg}");

    // 🧨 Corrupt the manual certificate on disk so compilation succeeds while
    // `publish_config` fails with `ConfigApplyErrorKind::Invalid`.
    std::fs::write(&cert_path, "not a valid PEM certificate\n").unwrap();

    let out = run_apply_reload(Some(&server.control_socket_path), None);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "invalid cert reload must exit non-zero"
    );
    assert!(
        stderr.contains("Configuration reload rejected:")
            && stderr.contains("Previous configuration remains active, unchanged"),
        "expected non-restart rejection details:\n{stderr}"
    );
    assert!(
        !stderr.contains("Restart required") && !stderr.contains("systemctl restart"),
        "invalid cert rejection must not tell operators to restart:\n{stderr}"
    );

    let status_msg = server.recv_notify_until("STATUS=Reload rejected:");
    assert!(
        !status_msg.contains("restart required"),
        "systemd STATUS must preserve restart_required=false: {status_msg}"
    );
    assert_eq!(
        client
            .get(server.url("/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "http-active"
    );
}
