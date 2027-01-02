// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔌 Real-binary TCP routing, reload snapshots, and graceful connection drain.

use super::*;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener as AsyncListener, TcpStream};
use tokio::time::timeout;

fn fixture(options: &str, routes: &str) -> String {
    // 🔌 Reuse the harness's second reserved port; automatic HTTP is disabled here.
    format!(
        r#"
{{
    auto_https off
    admin __PINGCLAIR_TEST_ADMIN_LISTEN__
    grace_period 5s
    layer4 {{
        :__PINGCLAIR_TEST_HTTP_PORT__ {{
            proxy_half_close on
            {options}
            {routes}
        }}
    }}
}}
http://__PINGCLAIR_TEST_LISTEN__ {{
    @ready path __PINGCLAIR_TEST_READINESS_PATH__
    respond @ready "__PINGCLAIR_TEST_READINESS_TOKEN__"
}}
"#
    )
}

fn hello() -> Vec<u8> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let mut client =
        rustls::ClientConnection::new(Arc::new(config), "example.test".try_into().unwrap())
            .unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    wire
}

#[tokio::test]
async fn tls_and_plaintext_reach_distinct_origins_without_losing_bytes() {
    timeout(Duration::from_secs(30), async {
        let tls = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let plain = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let routes = format!(
            "@secure {{\n tls {{\n sni EXAMPLE.test\n alpn h2\n }}\n remote_ip 127.0.0.0/8\n }}\n\
             route @secure {{\n proxy {}\n }}\n route {{\n proxy {}\n }}",
            tls.local_addr().unwrap(),
            plain.local_addr().unwrap()
        );
        let mut server = TestServer::new_pingclairfile(&fixture("proxy_buffer_size 1k", &routes));
        assert!(server.wait_until_ready().await);
        for (origin, mut payload) in [(tls, hello()), (plain, b"plain\0bytes".to_vec())] {
            payload.extend(std::iter::repeat_n(0x5a, 2 * 1024 * 1024));
            let expected = payload.clone();
            let backend = tokio::spawn(async move {
                let (mut stream, _) = origin.accept().await.unwrap();
                let mut received = Vec::new();
                stream.read_to_end(&mut received).await.unwrap();
                assert_eq!(received, expected);
                stream.write_all(b"after EOF").await.unwrap();
            });
            let mut stream = TcpStream::connect(server.listener_address(0, 1))
                .await
                .unwrap();
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"after EOF");
            backend.await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn server_first_tunnels_retain_routes_across_reload_and_drain_on_stop() {
    timeout(Duration::from_secs(30), async {
        let first = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let second = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let routes = format!("route {{\n proxy {}\n }}", first.local_addr().unwrap());
        let mut server = TestServer::new_pingclairfile(&fixture("", &routes));
        assert!(server.wait_until_ready().await);
        // 🔌 The harness probes every reserved socket; a server-first route also dials for that probe.
        let (mut probe, _) = first.accept().await.unwrap();
        let mut empty = Vec::new();
        probe.read_to_end(&mut empty).await.unwrap();
        assert!(empty.is_empty());
        drop(probe);
        let address = server.listener_address(0, 1);
        let mut old = TcpStream::connect(address).await.unwrap();
        let (mut old_origin, _) = first.accept().await.unwrap();
        old_origin.write_all(b"first").await.unwrap();
        let mut greeting = [0; 5];
        old.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"first");

        let client = no_proxy_client();
        let mut document = client
            .get(server.admin_url("/config/"))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap();
        document["layer4"][0]["routes"][0]["upstream"] =
            serde_json::json!(second.local_addr().unwrap().to_string());
        let applied = client
            .post(server.admin_url("/load"))
            .json(&document)
            .send()
            .await
            .unwrap();
        assert_eq!(applied.status(), 200, "{}", applied.text().await.unwrap());
        let mut new = TcpStream::connect(address).await.unwrap();
        let (mut new_origin, _) = second.accept().await.unwrap();
        new_origin.write_all(b"second").await.unwrap();
        let mut greeting = [0; 6];
        new.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"second");
        old_origin.write_all(b"still first").await.unwrap();
        let mut retained = [0; 11];
        old.read_exact(&mut retained).await.unwrap();
        assert_eq!(&retained, b"still first");

        let mut incompatible = document.clone();
        incompatible["layer4"][0]["proxy_buffer_size"] = serde_json::json!(512);
        let refused = client
            .post(server.admin_url("/load"))
            .json(&incompatible)
            .send()
            .await
            .unwrap();
        assert!(!refused.status().is_success());
        assert!(refused.text().await.unwrap().contains("restart_required"));
        let active = client
            .get(server.admin_url("/config/"))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap();
        assert_eq!(active, document);

        // 🛑 The real process must stay alive while either accepted tunnel owes data.
        let stopped = client.post(server.admin_url("/stop")).send().await.unwrap();
        assert!(stopped.status().is_success());
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(server.exit_status().is_none());
        old_origin.write_all(b"drain").await.unwrap();
        let mut drained = [0; 5];
        old.read_exact(&mut drained).await.unwrap();
        assert_eq!(&drained, b"drain");
        drop((old, old_origin, new, new_origin));
        timeout(Duration::from_secs(8), async {
            while server.exit_status().is_none() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn incomplete_and_oversized_hellos_close_without_fallback() {
    timeout(Duration::from_secs(20), async {
        let origin = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let routes = format!(
            "@tls tls\n route @tls {{\n proxy {0}\n }}\n route {{\n proxy {0}\n }}",
            origin.local_addr().unwrap()
        );
        let mut server = TestServer::new_pingclairfile(&fixture(
            "preread_timeout 100ms\n preread_buffer_size 32",
            &routes,
        ));
        assert!(server.wait_until_ready().await);
        for input in [&[22][..], &[22, 3, 3, 255, 255][..]] {
            let mut stream = TcpStream::connect(server.listener_address(0, 1))
                .await
                .unwrap();
            stream.write_all(input).await.unwrap();
            let mut byte = [0];
            match stream.read(&mut byte).await {
                Ok(length) => assert_eq!(length, 0),
                Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
            }
        }
        assert!(
            timeout(Duration::from_millis(200), origin.accept())
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}

#[path = "layer4_metrics.rs"]
mod metrics;

#[path = "layer4_logs.rs"]
mod logs;

#[path = "layer4_admission.rs"]
mod admission;

#[path = "layer4_route_order.rs"]
mod route_order;

#[path = "layer4_dynamic.rs"]
mod dynamic;

#[path = "layer4_proxy_protocol.rs"]
mod proxy_protocol;

#[path = "layer4_pools.rs"]
mod pools;

#[path = "layer4_health.rs"]
mod health;

#[path = "layer4_limits.rs"]
mod limits;

/// 🧯 A pure L4 relay starts without touching certificate storage.
///
/// The reported deployment ran on a read-only root filesystem with no
/// `PINGCLAIR_TLS_STORE`: no HTTP site, no TLS termination, one TCP relay, and
/// `auto_https off`. Startup still created the certificate store and failed
/// with `Read-only file system`, for a feature the configuration never used.
///
/// 📌 The store path here sits under a regular file, so any attempt to create
/// it fails exactly as the read-only mount did. The process must still reach
/// readiness and keep running.
#[cfg(unix)]
#[tokio::test]
async fn pure_l4_starts_without_certificate_storage() {
    use std::os::unix::net::UnixDatagram;

    struct ChildGuard(std::process::Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let backend = AsyncListener::bind("127.0.0.1:0").await.unwrap();
    let l4_port = free_port();
    // 🚫 A file where the store's parent directory would be: `create_dir_all`
    // and the write probe both fail, as they did on the read-only rootfs.
    let blocked = dir.path().join("blocked");
    std::fs::write(&blocked, b"not a directory").unwrap();
    let store = blocked.join("state");

    let socket = dir.path().join("notify.sock");
    let notify = UnixDatagram::bind(&socket).unwrap();
    notify.set_nonblocking(true).unwrap();

    let config_path = dir.path().join("Pingclairfile");
    std::fs::write(
        &config_path,
        format!(
            "{{\n    auto_https off\n    layer4 {{\n        :{l4_port} {{\n            \
             route {{\n                proxy {}\n            }}\n        }}\n    }}\n}}\n",
            backend.local_addr().unwrap()
        ),
    )
    .unwrap();

    // 🪵 The default process log is stdout; stderr is kept for the panic or
    // startup error that explains an early exit.
    let log_path = dir.path().join("startup.log");
    let stdout = std::fs::File::create(&log_path).unwrap();
    let stderr_path = dir.path().join("stderr.log");
    let stderr = std::fs::File::create(&stderr_path).unwrap();
    let mut child = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_pingclair"))
            .args(["run", config_path.to_str().unwrap()])
            .current_dir(dir.path())
            .env("RUST_LOG", "info")
            .env("PINGCLAIR_TLS_STORE", &store)
            .env("NOTIFY_SOCKET", &socket)
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .spawn()
            .unwrap(),
    );
    let logged = || {
        format!(
            "{}\n{}",
            std::fs::read_to_string(&log_path).unwrap_or_default(),
            std::fs::read_to_string(&stderr_path).unwrap_or_default()
        )
    };

    let mut ready = false;
    for _ in 0..200 {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "pure L4 startup exited before readiness:\n{}",
            logged()
        );
        let mut message = [0; 512];
        if let Ok(length) = notify.recv(&mut message)
            && String::from_utf8_lossy(&message[..length]).contains("READY=1")
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        ready,
        "the pure L4 process never announced readiness:\n{}",
        logged()
    );
    // 📌 The log is the interface an operator reads, and both halves are part
    // of the report: L4 loaded, and no certificate machinery was initialized.
    let log = logged();
    assert!(
        log.contains("Configured 0 HTTP site(s), 1 L4 listener(s)"),
        "startup did not report the L4 listener separately from HTTP sites:\n{log}"
    );
    assert!(
        log.contains("No listener terminates TLS; certificate store, ACME, and renewal are not"),
        "startup did not say why certificate storage was skipped:\n{log}"
    );
    for line in [
        "Initializing CertStore",
        "Initializing AutoHTTPS Manager",
        "Starting Renewal Daemon",
        "TLS store:",
    ] {
        assert!(
            !log.contains(line),
            "pure L4 startup initialized {line}:\n{log}"
        );
    }
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "pure L4 process exited after readiness:\n{log}"
    );
}
