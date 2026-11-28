// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧭 An absent default file starts an admin-only process, while explicit paths fail closed.

use std::process::{Command, Stdio};

struct ChildGuard(std::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// 🔒 Holds the machine-wide slot for the default Admin port across processes.
///
/// A config-less `pingclair run` binds `127.0.0.1:2019`, which is the contract
/// this test exists to check — and a port is a machine-wide resource, so the
/// documented reproduction for load-sensitive failures (several copies of this
/// binary at once, `CLAUDE.md`) makes five of six runs fail on `AddrInUse`
/// before the contract is ever exercised (#184). A file lock is what the port
/// needs: process-wide serialisation would not help when the collision is
/// between processes.
#[cfg(unix)]
struct DefaultAdminPortLock(std::fs::File);

#[cfg(unix)]
impl DefaultAdminPortLock {
    fn acquire() -> Self {
        use std::os::unix::io::AsRawFd as _;

        let path = std::env::temp_dir().join("pingclair-test-default-admin-2019.lock");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)
            .expect("the lock file for the default admin port");
        // SAFETY: `flock` on a descriptor this process owns; the lock outlives
        // the call and is released when the file is dropped (or explicitly).
        let locked = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        assert_eq!(locked, 0, "flock on the default admin port lock failed");
        Self(file)
    }
}

#[cfg(unix)]
impl Drop for DefaultAdminPortLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd as _;

        // SAFETY: the same descriptor, still owned by this process.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

#[cfg(unix)]
#[tokio::test]
async fn cli_run_without_config_starts_admin_only() {
    // 🔒 Before the port probe, so another copy of this test cannot take 2019
    // between the check and the child's bind.
    let _port_lock = DefaultAdminPortLock::acquire();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("notify.sock");
    let notify = std::os::unix::net::UnixDatagram::bind(&socket).unwrap();
    notify.set_nonblocking(true).unwrap();
    // 🧭 This contract uses the default admin port; refuse to probe another process.
    let held = std::net::TcpListener::bind("127.0.0.1:2019")
        .expect("the default admin port must be free for this test");
    drop(held);
    let mut child = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_pingclair"))
            .arg("run")
            .current_dir(dir.path())
            .env("PINGCLAIR_TLS_STORE", dir.path().join("store"))
            .env("NOTIFY_SOCKET", &socket)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut ready = false;
    for _ in 0..200 {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "empty startup exited"
        );
        let mut message = [0; 512];
        if let Ok(length) = notify.recv(&mut message)
            && String::from_utf8_lossy(&message[..length]).contains("READY=1")
        {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        ready,
        "the child never confirmed that its listeners were prepared"
    );
    let client = super::no_proxy_client();
    let document: serde_json::Value = client
        .get("http://127.0.0.1:2019/config/")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(document["servers"], serde_json::json!([]));
    assert_eq!(document["admin"]["enabled"], true);
    assert_eq!(document["admin"]["listen"], "127.0.0.1:2019");
    let port = super::free_port();
    let token = uuid::Uuid::new_v4().to_string();
    let source = |body: &str| {
        format!("{{\n admin 127.0.0.1:2019\n}}\nhttp://127.0.0.1:{port} {{\n respond {body}\n}}\n")
    };
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = held.local_addr().unwrap().port();
    let refused = client
        .post("http://127.0.0.1:2019/load")
        .header("Content-Type", "text/caddyfile")
        .body(format!(
            "{}http://127.0.0.1:{taken} {{\n respond taken\n}}\n",
            source(&token)
        ))
        .send()
        .await
        .unwrap();
    assert!(!refused.status().is_success());
    assert!(
        super::port_is_free(port),
        "failed bootstrap left a listener bound"
    );
    assert_eq!(
        client
            .get("http://127.0.0.1:2019/config/")
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap(),
        document
    );
    let loaded = client
        .post("http://127.0.0.1:2019/load")
        .header("Content-Type", "text/caddyfile")
        .body(source(&token))
        .send()
        .await
        .unwrap();
    let status = loaded.status();
    assert!(
        status.is_success(),
        "first HTTP load failed: {}",
        loaded.text().await.unwrap()
    );
    let url = format!("http://127.0.0.1:{port}/");
    assert_eq!(
        client.get(&url).send().await.unwrap().text().await.unwrap(),
        token
    );
    let h2 = reqwest::Client::builder()
        .no_proxy()
        .http2_prior_knowledge()
        .build()
        .unwrap();
    let response = h2.get(&url).send().await.unwrap();
    assert_eq!(response.version(), reqwest::Version::HTTP_2);
    assert_eq!(response.text().await.unwrap(), token);
    let updated = uuid::Uuid::new_v4().to_string();
    assert!(
        client
            .post("http://127.0.0.1:2019/load")
            .header("Content-Type", "text/caddyfile")
            .body(source(&updated))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    assert_eq!(
        client.get(&url).send().await.unwrap().text().await.unwrap(),
        updated
    );
    assert_eq!(
        h2.get(&url).send().await.unwrap().text().await.unwrap(),
        updated
    );
    for signal in ["-HUP", "-USR1"] {
        assert!(
            Command::new("kill")
                .args([signal, &child.0.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "empty startup terminated on {signal}"
        );
        assert!(
            client
                .get("http://127.0.0.1:2019/config/")
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );
    }
    drop(child);
    for args in [
        vec!["validate"],
        vec!["run", "missing.Pingclairfile"],
        vec!["run", "-c", "missing.Pingclairfile"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_pingclair"))
            .args(args)
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "an absent required file was accepted"
        );
    }
}

#[tokio::test]
async fn cli_run_resume_without_default_files_uses_autosave() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir(&store).unwrap();
    let port = super::free_port();
    let token = uuid::Uuid::new_v4().to_string();
    let source = format!("{{\n admin off\n}}\nhttp://127.0.0.1:{port} {{\n respond {token}\n}}\n");
    let document = pingclair_config::compile(&source).unwrap();
    // 💾 Autosave is the admin API's JSON document, even when its source was DSL.
    std::fs::write(
        store.join("autosave.json"),
        serde_json::to_vec(&document).unwrap(),
    )
    .unwrap();
    let mut child = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_pingclair"))
            .args(["run", "--resume"])
            .current_dir(dir.path())
            .env("PINGCLAIR_TLS_STORE", &store)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let client = super::no_proxy_client();
    let mut ready = false;
    for _ in 0..200 {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "resume exited before readiness"
        );
        if let Ok(response) = client.get(format!("http://127.0.0.1:{port}/")).send().await
            && response.text().await.unwrap() == token
        {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(ready, "resume never served its own readiness token");
}

#[cfg(unix)]
#[tokio::test]
async fn cli_stdin_startup_survives_reload_signals() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("notify.sock");
    let notify = std::os::unix::net::UnixDatagram::bind(&socket).unwrap();
    notify.set_nonblocking(true).unwrap();
    let port = super::free_port();
    let token = uuid::Uuid::new_v4().to_string();
    // 📓 The child's log is kept, not discarded: this test failed once on a
    // loaded postmerge shard with "terminated on -HUP" and nothing else, and a
    // panic that cannot say why is a flake nobody can fix (#184's first
    // lesson). It is read only when the child dies unexpectedly.
    let log_path = dir.path().join("stdin-startup.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let mut child = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_pingclair"))
            .args(["run", "-c", "-"])
            .env("PINGCLAIR_TLS_STORE", dir.path().join("store"))
            .env("NOTIFY_SOCKET", &socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap(),
    );
    child
        .0
        .stdin
        .take()
        .unwrap()
        .write_all(
            format!("{{\n admin off\n}}\nhttp://127.0.0.1:{port} {{\n respond {token}\n}}\n")
                .as_bytes(),
        )
        .unwrap();
    let mut ready = false;
    // 🔍 A fine poll keeps the readiness observation close to the instant the
    // announcement is written; a coarse one would give a not-yet-ordered
    // startup time to catch up and hide the ordering this test exists to pin.
    for _ in 0..2000 {
        assert!(child.0.try_wait().unwrap().is_none());
        let mut message = [0; 512];
        if let Ok(length) = notify.recv(&mut message)
            && String::from_utf8_lossy(&message[..length]).contains("READY=1")
        {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(ready);
    // 🛡️ Readiness must not precede the handlers. Claiming them is what
    // retires the default terminate actions, so the kernel's caught-signal
    // mask already names SIGINT (2), SIGQUIT (3), SIGHUP (1), SIGUSR1 (10)
    // and SIGTERM (15) the moment READY=1 is observable (#299).
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string(format!("/proc/{}/status", child.0.id()))
            .expect("the child's status");
        let caught = status
            .lines()
            .find_map(|line| line.strip_prefix("SigCgt:"))
            .expect("SigCgt in the child's status");
        let mask = u64::from_str_radix(caught.trim(), 16).expect("a hex mask");
        let wanted = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 9) | (1 << 14);
        assert_eq!(
            mask & wanted,
            wanted,
            "signal handlers must be claimed before READY=1:\n{status}"
        );
    }
    let client = super::no_proxy_client();
    for signal in ["-HUP", "-USR1"] {
        assert!(
            Command::new("kill")
                .args([signal, &child.0.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "stdin startup terminated on {signal}:\n{}",
            std::fs::read_to_string(&log_path).unwrap_or_default()
        );
        assert_eq!(
            client
                .get(format!("http://127.0.0.1:{port}/"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            token
        );
    }
}

/// 🚫 A configuration with nothing to serve is refused by both commands.
///
/// A Docker `restart: unless-stopped` restarted the old process forever while
/// systemd's `Restart=on-failure` treated its exit 0 as a clean stop, and
/// neither supervisor could see that the file named nothing. The refusal must
/// happen before a listener is attempted, and both commands must agree.
#[test]
fn cli_refuses_a_configuration_with_nothing_to_serve() {
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("empty.Pingclairfile");
    std::fs::write(&empty, "").unwrap();
    let store = dir.path().join("store");
    let bin = env!("CARGO_BIN_EXE_pingclair");

    let validate = Command::new(bin)
        .args(["validate", empty.to_str().unwrap()])
        .env("PINGCLAIR_TLS_STORE", &store)
        .output()
        .unwrap();
    assert!(
        !validate.status.success(),
        "`validate` accepted a configuration with no site, listener, or admin API"
    );
    let message = String::from_utf8_lossy(&validate.stderr);
    assert!(
        message.contains("serves nothing") && message.contains("allow_empty"),
        "the refusal must name the problem and the escape hatch: {message}"
    );

    let run = Command::new(bin)
        .args(["run", empty.to_str().unwrap()])
        .env("PINGCLAIR_TLS_STORE", &store)
        .output()
        .unwrap();
    assert!(
        !run.status.success(),
        "`run` exited successfully without ever listening"
    );
    let message = String::from_utf8_lossy(&run.stderr);
    assert!(
        message.contains("serves nothing"),
        "`run` must report the same refusal as `validate`: {message}"
    );
}

/// 🧯 `allow_empty` is the explicit opt-in for an idle process.
///
/// The escape hatch exists so an operator who really means "serve nothing"
/// gets a document that validates, and a process that exits 0 deliberately
/// rather than one a supervisor mistakes for a failed start.
#[test]
fn cli_allow_empty_accepts_an_explicitly_idle_process() {
    let dir = tempfile::tempdir().unwrap();
    let idle = dir.path().join("idle.Pingclairfile");
    std::fs::write(&idle, "{\n\tallow_empty\n}\n").unwrap();
    let store = dir.path().join("store");
    let bin = env!("CARGO_BIN_EXE_pingclair");

    let validate = Command::new(bin)
        .args(["validate", idle.to_str().unwrap()])
        .env("PINGCLAIR_TLS_STORE", &store)
        .output()
        .unwrap();
    assert!(
        validate.status.success(),
        "`allow_empty` must make an idle document valid: {}",
        String::from_utf8_lossy(&validate.stderr)
    );

    let run = Command::new(bin)
        .args(["run", idle.to_str().unwrap()])
        .env("PINGCLAIR_TLS_STORE", &store)
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "an explicitly idle process must exit 0: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}
