// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔌 Real-binary zero-drop restart tests for systemd `LISTEN_FDS` (#294).

#![cfg(unix)]

use std::ffi::CString;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn pingclair_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pingclair")
}

/// Binds a TCP + UDP pair on the exact same loopback port for HTTPS + H3.
fn bind_dual_loopback_port() -> (TcpListener, UdpSocket, SocketAddr) {
    for _ in 0..32 {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = tcp.local_addr().unwrap();
        if let Ok(udp) = UdpSocket::bind(addr) {
            return (tcp, udp, addr);
        }
    }
    panic!("failed to bind matching TCP+UDP loopback port");
}

enum ListenPidMode {
    SelfPid,
    Foreign(u32),
}

/// Spawns `pingclair run <config_path>` passing `fds` directly at `3..3+N`.
///
/// Avoids `/bin/sh -c` because macOS `/bin/sh` marks descriptors >= 3 as
/// `FD_CLOEXEC` before exec. Uses `F_DUPFD_CLOEXEC` + `dup2` + stack-formatted
/// `LISTEN_PID` + direct `libc::execve` inside `pre_exec`.
fn spawn_with_listen_fds(
    config_path: &Path,
    store_dir: &Path,
    fds: &[RawFd],
    listen_pid_mode: ListenPidMode,
    listen_fds_override: Option<&str>,
    fd_names: Option<&str>,
) -> Child {
    let bin = CString::new(pingclair_bin()).unwrap();
    let arg_run = CString::new("run").unwrap();
    let arg_cfg = CString::new(config_path.to_str().unwrap()).unwrap();

    let mut env_strings: Vec<CString> = std::env::vars()
        .filter(|(k, _)| {
            !matches!(
                k.as_str(),
                "LISTEN_PID" | "LISTEN_FDS" | "LISTEN_FDNAMES" | "PINGCLAIR_TLS_STORE"
            )
        })
        .map(|(k, v)| CString::new(format!("{k}={v}")).unwrap())
        .collect();
    env_strings.push(CString::new(format!("PINGCLAIR_TLS_STORE={}", store_dir.display())).unwrap());
    let fds_value = listen_fds_override
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| fds.len().to_string());
    env_strings.push(CString::new(format!("LISTEN_FDS={fds_value}")).unwrap());
    if let Some(names) = fd_names {
        env_strings.push(CString::new(format!("LISTEN_FDNAMES={names}")).unwrap());
    }
    let set_self_pid = match listen_pid_mode {
        ListenPidMode::Foreign(pid) => {
            env_strings.push(CString::new(format!("LISTEN_PID={pid}")).unwrap());
            false
        }
        ListenPidMode::SelfPid => true,
    };

    assert!(fds.len() <= 16, "too many test inherited descriptors");
    let fds_vec = fds.to_vec();
    let mut env_ptrs: Vec<usize> = Vec::with_capacity(env_strings.len() + 2);
    for entry in &env_strings {
        env_ptrs.push(entry.as_ptr() as usize);
    }
    let self_pid_slot = if set_self_pid {
        let slot = env_ptrs.len();
        env_ptrs.push(0);
        Some(slot)
    } else {
        None
    };
    env_ptrs.push(0);

    let mut cmd = Command::new(pingclair_bin());
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    // SAFETY: Runs between `fork` and `execve` in the child; uses only
    // async-signal-safe libc calls (`fcntl`, `dup2`, `getpid`, `execve`, `_exit`)
    // and pre-allocated buffers (no heap allocation, no panic, no `setenv`).
    unsafe {
        cmd.pre_exec(move || {
            let min_tmp = 3 + fds_vec.len() as RawFd + 4;
            let mut tmp_fds = [0 as RawFd; 16];
            for (idx, &src) in fds_vec.iter().enumerate() {
                let dup = libc::fcntl(src, libc::F_DUPFD_CLOEXEC, min_tmp);
                if dup < 0 {
                    libc::_exit(126);
                }
                tmp_fds[idx] = dup;
            }
            for (idx, &tmp) in tmp_fds[..fds_vec.len()].iter().enumerate() {
                let target = 3 + idx as RawFd;
                if libc::dup2(tmp, target) < 0 {
                    libc::_exit(126);
                }
                let flags = libc::fcntl(target, libc::F_GETFD);
                if flags < 0 {
                    libc::_exit(126);
                }
                if libc::fcntl(target, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    libc::_exit(126);
                }
            }

            let mut pid_buf = [0u8; 32];
            if let Some(slot) = self_pid_slot {
                let prefix = b"LISTEN_PID=";
                pid_buf[..prefix.len()].copy_from_slice(prefix);
                let mut pos = prefix.len();
                let mut pid = libc::getpid() as u32;
                let mut digits = [0u8; 16];
                let mut dlen = 0usize;
                if pid == 0 {
                    digits[0] = b'0';
                    dlen = 1;
                } else {
                    while pid > 0 {
                        digits[dlen] = b'0' + (pid % 10) as u8;
                        pid /= 10;
                        dlen += 1;
                    }
                }
                for i in (0..dlen).rev() {
                    pid_buf[pos] = digits[i];
                    pos += 1;
                }
                pid_buf[pos] = 0;
                env_ptrs[slot] = pid_buf.as_ptr() as usize;
            }

            let argv = [
                bin.as_ptr(),
                arg_run.as_ptr(),
                arg_cfg.as_ptr(),
                std::ptr::null(),
            ];
            libc::execve(
                bin.as_ptr(),
                argv.as_ptr(),
                env_ptrs.as_ptr().cast::<*const libc::c_char>(),
            );
            libc::_exit(127);
        });
    }

    cmd.spawn().expect("failed to spawn pingclair child")
}

async fn spawn_slow_origin(delay: Duration) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let hits = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                hits.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(delay).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nslow-done",
                    )
                    .await;
            });
        }
    });
    (addr, hits)
}

async fn wait_https_ready(client: &reqwest::Client, url: &str, expected: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(resp) = client.get(url).send().await
            && resp.status() == 200
            && resp.text().await.ok().as_deref() == Some(expected)
        {
            return;
        }
        if Instant::now() >= deadline {
            panic!("timed out waiting for {url} to return {expected:?}");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn sigterm_child(child: &Child) {
    let rc = unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    assert_eq!(rc, 0, "SIGTERM must succeed");
}

async fn wait_exit(mut child: Child, label: &str) -> std::process::ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("{label} did not exit in time");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn zero_drop_restart_over_inherited_h1_h2_and_http_companion() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("tls");
    let http_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_addr = http_tcp.local_addr().unwrap();
    let (https_tcp, https_udp, https_addr) = bind_dual_loopback_port();
    let (origin, origin_hits) = spawn_slow_origin(Duration::from_millis(600)).await;

    let write_cfg = |name: &str, generation: &str| {
        let path = dir.path().join(name);
        std::fs::write(
            &path,
            format!(
                r#"
                {{
                    admin off
                    grace_period 10s
                    http_port {http_port}
                    https_port {https_port}
                    servers {{
                        protocols h1 h2 h3
                    }}
                }}

                https://restart.test:{https_port} {{
                    bind 127.0.0.1
                    tls internal
                    handle /probe {{
                        respond "{generation}" 200
                    }}
                    handle /slow {{
                        reverse_proxy {origin}
                    }}
                }}
                "#,
                http_port = http_addr.port(),
                https_port = https_addr.port(),
            ),
        )
        .unwrap();
        path
    };

    let cfg1 = write_cfg("gen1.caddyfile", "gen-1");
    let cfg2 = write_cfg("gen2.caddyfile", "gen-2");
    let fds = [
        http_tcp.as_raw_fd(),
        https_tcp.as_raw_fd(),
        https_udp.as_raw_fd(),
    ];

    let child1 = spawn_with_listen_fds(
        &cfg1,
        &store,
        &fds,
        ListenPidMode::SelfPid,
        None,
        Some("http:https:quic"),
    );

    let build_client = |http1_only: bool| {
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .danger_accept_invalid_certs(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .resolve("restart.test", https_addr);
        if http1_only {
            builder = builder.http1_only();
        }
        builder.build().unwrap()
    };

    let h1 = build_client(true);
    let h2 = build_client(false);
    let probe_url = format!("https://restart.test:{}/probe", https_addr.port());
    let slow_url = format!("https://restart.test:{}/slow", https_addr.port());

    wait_https_ready(&h1, &probe_url, "gen-1").await;
    wait_https_ready(&h2, &probe_url, "gen-1").await;

    // Verify automatic HTTP->HTTPS companion works over the inherited HTTP socket.
    let companion_resp = h1
        .get(format!("http://127.0.0.1:{}/probe", http_addr.port()))
        .header("host", "restart.test")
        .send()
        .await
        .unwrap();
    assert_eq!(companion_resp.status(), 308);

    // Start continuous H1 and H2 probes using fresh connections across restart.
    let stop_probes = Arc::new(AtomicBool::new(false));
    let spawn_prober = |http1_only: bool| {
        let stop = Arc::clone(&stop_probes);
        let url = probe_url.clone();
        let seen_gen1 = Arc::new(AtomicBool::new(false));
        let seen_gen2 = Arc::new(AtomicBool::new(false));
        let failures = Arc::new(AtomicUsize::new(0));
        let s1 = Arc::clone(&seen_gen1);
        let s2 = Arc::clone(&seen_gen2);
        let fail = Arc::clone(&failures);
        let handle = tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                let mut builder = reqwest::Client::builder()
                    .no_proxy()
                    .danger_accept_invalid_certs(true)
                    .timeout(Duration::from_secs(10))
                    .resolve("restart.test", https_addr);
                if http1_only {
                    builder = builder.http1_only();
                }
                let client = builder.build().unwrap();
                match client.get(&url).send().await {
                    Ok(resp) if resp.status() == 200 => match resp.text().await.ok().as_deref() {
                        Some("gen-1") => s1.store(true, Ordering::Relaxed),
                        Some("gen-2") => s2.store(true, Ordering::Relaxed),
                        _ => {
                            fail.fetch_add(1, Ordering::Relaxed);
                        }
                    },
                    _ => {
                        fail.fetch_add(1, Ordering::Relaxed);
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        (handle, seen_gen1, seen_gen2, failures)
    };

    let (h1_task, h1_g1, h1_g2, h1_fail) = spawn_prober(true);
    let (h2_task, h2_g1, h2_g2, h2_fail) = spawn_prober(false);

    // Start an in-flight slow request on gen-1 and confirm origin received it.
    let in_flight = tokio::spawn({
        let c = h1.clone();
        let u = slow_url.clone();
        async move { c.get(u).send().await }
    });
    let wait_hit = Instant::now() + Duration::from_secs(10);
    while origin_hits.load(Ordering::SeqCst) == 0 {
        assert!(
            Instant::now() < wait_hit,
            "slow origin never received request"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Signal gen-1 to drain, wait for exit, then start gen-2 on the same inherited fds.
    sigterm_child(&child1);
    let status1 = wait_exit(child1, "gen-1").await;
    assert!(status1.success(), "gen-1 exited with {status1}");

    let child2 = spawn_with_listen_fds(
        &cfg2,
        &store,
        &fds,
        ListenPidMode::SelfPid,
        None,
        Some("http:https:quic"),
    );

    let slow_resp = in_flight.await.unwrap().expect("in-flight request failed");
    assert_eq!(slow_resp.status(), 200);
    assert_eq!(slow_resp.text().await.unwrap(), "slow-done");

    wait_https_ready(&h1, &probe_url, "gen-2").await;
    let wait_g2 = Instant::now() + Duration::from_secs(10);
    while !(h1_g2.load(Ordering::Relaxed) && h2_g2.load(Ordering::Relaxed)) {
        assert!(Instant::now() < wait_g2, "probes did not observe gen-2");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    stop_probes.store(true, Ordering::Relaxed);
    h1_task.await.unwrap();
    h2_task.await.unwrap();

    sigterm_child(&child2);
    let status2 = wait_exit(child2, "gen-2").await;
    assert!(status2.success(), "gen-2 exited with {status2}");

    assert_eq!(h1_fail.load(Ordering::Relaxed), 0, "H1 probes dropped");
    assert_eq!(h2_fail.load(Ordering::Relaxed), 0, "H2 probes dropped");
    assert!(h1_g1.load(Ordering::Relaxed) && h1_g2.load(Ordering::Relaxed));
    assert!(h2_g1.load(Ordering::Relaxed) && h2_g2.load(Ordering::Relaxed));
}

#[tokio::test]
async fn inherited_layer4_proxy_protocol_admin_and_unclaimed_fd_closure() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("tls");

    let l4_echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l4_echo_addr = l4_echo.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = l4_echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let _ = stream.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let http_proxy_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_proxy_addr = http_proxy_tcp.local_addr().unwrap();
    let l4_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let l4_addr = l4_tcp.local_addr().unwrap();
    let admin_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let admin_addr = admin_tcp.local_addr().unwrap();
    let unclaimed_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let unclaimed_addr = unclaimed_tcp.local_addr().unwrap();

    let cfg = dir.path().join("all.caddyfile");
    std::fs::write(
        &cfg,
        format!(
            r#"
            {{
                admin {admin_addr}
                auto_https off
                trusted_proxies 127.0.0.1/32
                servers {http_proxy_addr} {{
                    listener_wrappers {{
                        proxy_protocol
                    }}
                }}
                layer4 {{
                    {l4_addr} {{
                        route {{
                            proxy {l4_echo_addr}
                        }}
                    }}
                }}
            }}

            http://{http_proxy_addr} {{
                respond "proxy-ok-{{client_ip}}" 200
            }}
            "#
        ),
    )
    .unwrap();

    let fds = [
        http_proxy_tcp.as_raw_fd(),
        l4_tcp.as_raw_fd(),
        admin_tcp.as_raw_fd(),
        unclaimed_tcp.as_raw_fd(),
    ];
    let child = spawn_with_listen_fds(&cfg, &store, &fds, ListenPidMode::SelfPid, None, None);
    drop(unclaimed_tcp);

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Admin API answers over inherited socket.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(resp) = client
            .get(format!("http://{admin_addr}/config/"))
            .send()
            .await
            && resp.status() == 200
        {
            break;
        }
        assert!(Instant::now() < deadline, "admin socket never became ready");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Unclaimed inherited fd must have been closed before readiness.
    assert!(
        std::net::TcpStream::connect(unclaimed_addr).is_err(),
        "unclaimed inherited TCP listener stayed open"
    );

    // Layer 4 listener echoes over inherited socket.
    let mut l4_stream = tokio::net::TcpStream::connect(l4_addr).await.unwrap();
    l4_stream.write_all(b"ping").await.unwrap();
    let mut out = [0u8; 4];
    l4_stream.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"ping");

    // PROXY protocol HTTP ingress accepts PROXY v1 over inherited socket.
    let mut pp_stream = tokio::net::TcpStream::connect(http_proxy_addr)
        .await
        .unwrap();
    pp_stream
        .write_all(
            format!(
                "PROXY TCP4 203.0.113.10 127.0.0.1 55555 {}\r\nGET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                http_proxy_addr.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut resp = String::new();
    pp_stream.read_to_string(&mut resp).await.unwrap();
    assert!(
        resp.contains("200 OK") && resp.contains("proxy-ok-203.0.113.10"),
        "{resp}"
    );

    sigterm_child(&child);
    let status = wait_exit(child, "all-listeners").await;
    assert!(status.success(), "server exited with {status}");
}

#[tokio::test]
async fn foreign_listen_pid_ignored_and_malformed_inherited_fds_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("tls");
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let cfg = dir.path().join("plain.caddyfile");
    std::fs::write(
        &cfg,
        format!(
            "{{
                admin off
                auto_https off
            }}
            http://{addr} {{
                respond \"normal-bind\" 200
            }}"
        ),
    )
    .unwrap();

    // Foreign LISTEN_PID=1 with LISTEN_FDS=99 must be ignored cleanly.
    let foreign = spawn_with_listen_fds(
        &cfg,
        &store,
        &[],
        ListenPidMode::Foreign(1),
        Some("99"),
        None,
    );
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(resp) = client.get(format!("http://{addr}/")).send().await
            && resp.status() == 200
        {
            assert_eq!(resp.text().await.unwrap(), "normal-bind");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "foreign-PID server never started"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    sigterm_child(&foreign);
    assert!(wait_exit(foreign, "foreign-pid").await.success());

    // Matching LISTEN_PID with closed fd 3 (EBADF) fails closed.
    let ebadf = spawn_with_listen_fds(&cfg, &store, &[], ListenPidMode::SelfPid, Some("1"), None);
    let status = wait_exit(ebadf, "ebadf").await;
    assert!(!status.success(), "EBADF LISTEN_FDS must fail startup");

    // Matching LISTEN_PID with a regular file at fd 3 fails closed.
    let reg_file = std::fs::File::open(&cfg).unwrap();
    let non_sock = spawn_with_listen_fds(
        &cfg,
        &store,
        &[reg_file.as_raw_fd()],
        ListenPidMode::SelfPid,
        None,
        None,
    );
    let status = wait_exit(non_sock, "non-socket").await;
    assert!(
        !status.success(),
        "regular file LISTEN_FDS must fail startup"
    );

    // Matching LISTEN_PID with non-listening stream socket at fd 3 fails closed.
    let (stream_a, _stream_b) = UnixStream::pair().unwrap();
    let non_listen = spawn_with_listen_fds(
        &cfg,
        &store,
        &[stream_a.as_raw_fd()],
        ListenPidMode::SelfPid,
        None,
        None,
    );
    let status = wait_exit(non_listen, "non-listening").await;
    assert!(
        !status.success(),
        "non-listening stream LISTEN_FDS must fail startup"
    );
}
