// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! ☁️ Live `trusted_proxies cloudflare` startup fetch, refresh, failure
//! preservation, initial-failure fail-closed behavior, override guard, and
//! staleness visibility against the real `pingclair` binary.

use super::no_proxy_client;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct ProcessGuard {
    child: Child,
    #[cfg(unix)]
    pgid: i32,
}

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            // SAFETY: terminating our own isolated child process group.
            unsafe {
                libc::killpg(self.pgid, libc::SIGKILL);
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Clone)]
struct MockCloudflareFeeds {
    v4: Arc<RwLock<(u16, String)>>,
    v6: Arc<RwLock<(u16, String)>>,
}

async fn spawn_mock_cloudflare(feeds: MockCloudflareFeeds) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock cloudflare");
    let addr = listener.local_addr().expect("mock local addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let feeds = feeds.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let (status, body) = if first_line.starts_with("GET /ips-v4 ") {
                    feeds.v4.read().expect("v4 read").clone()
                } else if first_line.starts_with("GET /ips-v6 ") {
                    feeds.v6.read().expect("v6 read").clone()
                } else {
                    (404, "not found".to_string())
                };
                let reason = if status == 200 { "OK" } else { "Error" };
                let reply = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    format!("http://{addr}")
}

fn free_loopback_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr")
}

fn scrape_metric_value(metrics_body: &str, name: &str, required_labels: &[&str]) -> Option<u64> {
    for line in metrics_body.lines() {
        if line.starts_with('#') || !line.starts_with(name) {
            continue;
        }
        if required_labels.iter().all(|needle| line.contains(needle))
            && let Some(raw_val) = line.split_whitespace().last()
            && let Ok(val) = raw_val.parse::<u64>()
        {
            return Some(val);
        }
    }
    None
}

struct CloudflareHarness {
    _temp_dir: tempfile::TempDir,
    _guard: ProcessGuard,
    base_url: String,
    client: reqwest::Client,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
}

impl CloudflareHarness {
    async fn start(feeds: &MockCloudflareFeeds) -> Self {
        let mock_base = spawn_mock_cloudflare(feeds.clone()).await;
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let config_path = temp_dir.path().join("Pingclairfile");
        let tls_dir = temp_dir.path().join("tls");
        let stdout_path = temp_dir.path().join("stdout.log");
        let stderr_path = temp_dir.path().join("stderr.log");
        std::fs::create_dir(&tls_dir).expect("mkdir tls");

        let listen_addr = free_loopback_addr();
        let readiness_id = uuid::Uuid::new_v4();
        let readiness_path = format!("/ready-{readiness_id}");
        let readiness_token = format!("ready-{readiness_id}");

        let config = format!(
            r#"
{{
    admin off
    metrics
    servers {{
        trusted_proxies cloudflare {{
            interval 250ms
            timeout 500ms
        }}
    }}
}}

http://{listen_addr} {{
    route {{
        @readiness path {readiness_path}
        respond @readiness "{readiness_token}"

        metrics /metrics

        respond "{{client_ip}}"
    }}
}}
"#
        );
        std::fs::write(&config_path, config).expect("write config");

        let stdout_file = std::fs::File::create(&stdout_path).expect("stdout file");
        let stderr_file = std::fs::File::create(&stderr_path).expect("stderr file");
        let bin = env!("CARGO_BIN_EXE_pingclair");
        let mut command = Command::new(bin);
        command
            .arg("run")
            .arg(&config_path)
            .env("RUST_LOG", "info")
            .env("PINGCLAIR_TLS_STORE", &tls_dir)
            .env("PINGCLAIR_CLOUDFLARE_IPS_BASE_URL", &mock_base)
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file));
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }

        let child = command.spawn().expect("spawn pingclair");
        #[cfg(unix)]
        let pgid = child.id() as i32;
        let mut guard = ProcessGuard {
            child,
            #[cfg(unix)]
            pgid,
        };

        let client = no_proxy_client();
        let base_url = format!("http://{listen_addr}");
        let ready_deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = guard.child.try_wait().expect("poll child") {
                let err = std::fs::read_to_string(&stderr_path).unwrap_or_default();
                panic!("pingclair exited early with {status}: {err}");
            }
            if let Ok(resp) = client
                .get(format!("{base_url}{readiness_path}"))
                .send()
                .await
                && resp.text().await.ok().as_deref() == Some(readiness_token.as_str())
            {
                break;
            }
            assert!(
                Instant::now() < ready_deadline,
                "pingclair did not become ready within 10s"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        Self {
            _temp_dir: temp_dir,
            _guard: guard,
            base_url,
            client,
            stdout_path,
            stderr_path,
        }
    }

    async fn client_ip_for(&self, forwarded_for: &str) -> String {
        self.client
            .get(format!("{}/whoami", self.base_url))
            .header("X-Forwarded-For", forwarded_for)
            .send()
            .await
            .expect("client_ip request")
            .text()
            .await
            .expect("client_ip body")
    }

    async fn scrape_metrics(&self) -> String {
        self.client
            .get(format!("{}/metrics", self.base_url))
            .send()
            .await
            .expect("metrics request")
            .text()
            .await
            .expect("metrics body")
    }

    fn read_logs(&self) -> String {
        format!(
            "{}\n{}",
            std::fs::read_to_string(&self.stdout_path).unwrap_or_default(),
            std::fs::read_to_string(&self.stderr_path).unwrap_or_default(),
        )
    }
}

#[tokio::test]
async fn test_cloudflare_trusted_proxies_refresh_and_failure_preservation() {
    let feeds = MockCloudflareFeeds {
        v4: Arc::new(RwLock::new((200, "127.0.0.1/32\n".to_string()))),
        v6: Arc::new(RwLock::new((200, "2001:db8:cafe::/48\n".to_string()))),
    };
    let harness = CloudflareHarness::start(&feeds).await;

    // 1. Initial load completed before readiness: X-Forwarded-For from loopback
    // is believed immediately and staleness is 0.
    assert_eq!(
        harness.client_ip_for("198.51.100.55").await,
        "198.51.100.55"
    );

    let metrics_initial = harness.scrape_metrics().await;
    assert_eq!(
        scrape_metric_value(
            &metrics_initial,
            "pingclair_trusted_proxy_source_stale",
            &["provider=\"cloudflare\""]
        ),
        Some(0),
        "expected stale=0 after initial success:\n{metrics_initial}"
    );
    assert_eq!(
        scrape_metric_value(
            &metrics_initial,
            "pingclair_trusted_proxy_source_ranges",
            &["provider=\"cloudflare\""]
        ),
        Some(2),
        "expected 2 loaded ranges (1 v4 + 1 v6):\n{metrics_initial}"
    );

    // 2. Cause subsequent refreshes to fail (HTML error page on ips-v6 while
    // ips-v4 keeps answering 200 OK). Previous trusted set MUST remain live,
    // staleness metric turns 1, and each failed refresh emits one log line.
    *feeds.v6.write().expect("lock v6") = (503, "<html>edge busy</html>".to_string());

    let fail_deadline = Instant::now() + Duration::from_secs(5);
    let err_before_logs = loop {
        let metrics_text = harness.scrape_metrics().await;
        let stale = scrape_metric_value(
            &metrics_text,
            "pingclair_trusted_proxy_source_stale",
            &["provider=\"cloudflare\""],
        );
        let errors = scrape_metric_value(
            &metrics_text,
            "pingclair_trusted_proxy_source_refreshes_total",
            &["provider=\"cloudflare\"", "outcome=\"error\""],
        );
        if stale == Some(1) && errors.unwrap_or(0) >= 1 {
            assert_eq!(
                scrape_metric_value(
                    &metrics_text,
                    "pingclair_trusted_proxy_source_ranges",
                    &["provider=\"cloudflare\""]
                ),
                Some(2),
                "cached range count must stay 2 during refresh errors:\n{metrics_text}"
            );
            break errors.unwrap_or(0);
        }
        assert!(
            Instant::now() < fail_deadline,
            "stale metric did not turn 1 within 5s:\n{metrics_text}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    // Previously trusted loopback IP still decodes X-Forwarded-For across failure.
    assert_eq!(
        harness.client_ip_for("198.51.100.77").await,
        "198.51.100.77"
    );

    // Verify one warning log line was emitted per failed refresh.
    let log_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let logs = harness.read_logs();
        let warn_lines = logs
            .lines()
            .filter(|line| line.contains("Trusted proxy refresh failed; keeping cached ranges"))
            .count() as u64;
        let metrics_after = harness.scrape_metrics().await;
        let err_after_logs = scrape_metric_value(
            &metrics_after,
            "pingclair_trusted_proxy_source_refreshes_total",
            &["provider=\"cloudflare\"", "outcome=\"error\""],
        )
        .unwrap_or(0);
        if warn_lines >= err_before_logs && warn_lines <= err_after_logs {
            assert!(
                logs.contains(
                    "Overriding Cloudflare trusted-proxy IP feeds with loopback base URL"
                ),
                "expected startup warning for loopback URL override:\n{logs}"
            );
            break;
        }
        assert!(
            Instant::now() < log_deadline,
            "expected one warning log line per failed refresh (errors {err_before_logs}..={err_after_logs}, log lines {warn_lines}):\n{logs}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 3. Recovery publishes new CIDRs and drops loopback from trusted set.
    *feeds.v4.write().expect("lock v4") = (200, "198.51.100.0/24\n".to_string());
    *feeds.v6.write().expect("lock v6") = (200, "2001:db8:beef::/48\n".to_string());

    let recover_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let metrics_text = harness.scrape_metrics().await;
        if scrape_metric_value(
            &metrics_text,
            "pingclair_trusted_proxy_source_stale",
            &["provider=\"cloudflare\""],
        ) == Some(0)
        {
            break;
        }
        assert!(
            Instant::now() < recover_deadline,
            "stale metric did not clear within 5s:\n{metrics_text}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    assert_eq!(harness.client_ip_for("198.51.100.77").await, "127.0.0.1");
}

#[tokio::test]
async fn test_cloudflare_initial_fetch_failure_fails_closed_then_recovers() {
    let feeds = MockCloudflareFeeds {
        v4: Arc::new(RwLock::new((500, "down".to_string()))),
        v6: Arc::new(RwLock::new((500, "down".to_string()))),
    };
    let harness = CloudflareHarness::start(&feeds).await;

    // Initial fetch failed -> server starts ready, but empty dynamic set fails
    // closed (`{client_ip}` stays peer `127.0.0.1`) and stale=1, ranges=0.
    assert_eq!(harness.client_ip_for("198.51.100.88").await, "127.0.0.1");

    let metrics = harness.scrape_metrics().await;
    assert_eq!(
        scrape_metric_value(
            &metrics,
            "pingclair_trusted_proxy_source_stale",
            &["provider=\"cloudflare\""]
        ),
        Some(1),
        "expected stale=1 after failed initial fetch:\n{metrics}"
    );
    assert_eq!(
        scrape_metric_value(
            &metrics,
            "pingclair_trusted_proxy_source_ranges",
            &["provider=\"cloudflare\""]
        ),
        Some(0),
        "expected ranges=0 after failed initial fetch:\n{metrics}"
    );

    // Once Cloudflare responds, scheduled refresh loads ranges and clears stale.
    *feeds.v4.write().expect("lock v4") = (200, "127.0.0.1/32\n".to_string());
    *feeds.v6.write().expect("lock v6") = (200, "2001:db8:cafe::/48\n".to_string());

    let recover_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let metrics_text = harness.scrape_metrics().await;
        if scrape_metric_value(
            &metrics_text,
            "pingclair_trusted_proxy_source_stale",
            &["provider=\"cloudflare\""],
        ) == Some(0)
            && scrape_metric_value(
                &metrics_text,
                "pingclair_trusted_proxy_source_ranges",
                &["provider=\"cloudflare\""],
            ) == Some(2)
        {
            break;
        }
        assert!(
            Instant::now() < recover_deadline,
            "initial-failure instance did not recover within 5s:\n{metrics_text}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    assert_eq!(
        harness.client_ip_for("198.51.100.88").await,
        "198.51.100.88"
    );
}

#[test]
fn test_non_loopback_cloudflare_override_refused_at_startup() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let config_path = temp_dir.path().join("Pingclairfile");
    let tls_dir = temp_dir.path().join("tls");
    std::fs::create_dir(&tls_dir).expect("mkdir tls");
    let listen_addr = free_loopback_addr();
    std::fs::write(
        &config_path,
        format!(
            "{{\n    admin off\n    servers {{\n        trusted_proxies cloudflare\n    }}\n}}\nhttp://{listen_addr} {{\n    respond \"ok\"\n}}\n"
        ),
    )
    .expect("write config");

    let bin = env!("CARGO_BIN_EXE_pingclair");
    let output = Command::new(bin)
        .arg("run")
        .arg(&config_path)
        .env("PINGCLAIR_TLS_STORE", &tls_dir)
        .env("PINGCLAIR_CLOUDFLARE_IPS_BASE_URL", "https://evil.example")
        .output()
        .expect("run pingclair");
    assert!(
        !output.status.success(),
        "non-loopback PINGCLAIR_CLOUDFLARE_IPS_BASE_URL must refuse startup"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("PINGCLAIR_CLOUDFLARE_IPS_BASE_URL") && stderr.contains("loopback"),
        "expected loopback restriction error on stderr, got:\n{stderr}"
    );
}
