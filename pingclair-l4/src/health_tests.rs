// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! 🧪 Unit tests for Layer 4 active background health checks (#420).

use super::*;
use crate::metrics::{health_gauge_value, health_probe_count};
use crate::upstream::Upstream;
use std::sync::atomic::AtomicUsize;
use tokio::net::TcpListener;
use tokio::time::timeout;

fn member(addr: SocketAddr) -> Arc<PoolMember> {
    Arc::new(PoolMember::new(Upstream::from_addresses([addr]).unwrap(), 1, None).unwrap())
}

fn tcp_config(interval_ms: u64, timeout_ms: u64, rise: u32, fall: u32) -> Layer4HealthCheck {
    Layer4HealthCheck {
        interval_ms,
        timeout_ms,
        rise,
        fall,
        http: None,
        terminate_on_unhealthy: false,
    }
}

#[test]
fn state_machine_respects_rise_fall_and_resets_on_flap() {
    pingclair_runtime::metrics::configure(true);
    let listener_label = "hc-unit-flap";
    let addr: SocketAddr = "127.0.0.1:9999".parse().unwrap();
    let m = member(addr);
    let entry = RegisteredMember {
        member: Arc::clone(&m),
        config: tcp_config(500, 100, 2, 3),
        metrics: HealthMemberMetrics::prepare(listener_label, 0, 0),
    };
    entry.metrics.set_healthy(true);
    let mut state = MemberState::new(Instant::now());

    // 2 failures < fall(3) keeps member healthy.
    state.apply(&entry, ProbeOutcome::IoError);
    state.apply(&entry, ProbeOutcome::Timeout);
    assert!(m.is_healthy());
    assert_eq!(health_gauge_value(listener_label, "1", "1"), 1);

    // 1 success resets failure streak (flapping must not prematurely eject).
    state.apply(&entry, ProbeOutcome::Ok);
    state.apply(&entry, ProbeOutcome::IoError);
    state.apply(&entry, ProbeOutcome::IoError);
    assert!(m.is_healthy());

    // 3rd consecutive failure transitions healthy -> unhealthy.
    state.apply(&entry, ProbeOutcome::IoError);
    assert!(!m.is_healthy());
    assert_eq!(health_gauge_value(listener_label, "1", "1"), 0);

    // 1 success < rise(2) keeps member unhealthy, failure resets success streak.
    state.apply(&entry, ProbeOutcome::Ok);
    assert!(!m.is_healthy());
    state.apply(&entry, ProbeOutcome::StatusMismatch);
    state.apply(&entry, ProbeOutcome::Ok);
    assert!(!m.is_healthy());

    // 2nd consecutive success transitions unhealthy -> healthy.
    state.apply(&entry, ProbeOutcome::Ok);
    assert!(m.is_healthy());
    assert_eq!(health_gauge_value(listener_label, "1", "1"), 1);

    // Cancelled outcome neither flips state nor increments counters.
    let ok_before = health_probe_count(listener_label, "1", "1", "ok");
    state.apply(&entry, ProbeOutcome::Cancelled);
    assert_eq!(
        health_probe_count(listener_label, "1", "1", "ok"),
        ok_before
    );
    assert_eq!(health_probe_count(listener_label, "1", "1", "io_error"), 4);
    assert_eq!(health_probe_count(listener_label, "1", "1", "timeout"), 1);
    assert_eq!(
        health_probe_count(listener_label, "1", "1", "status_mismatch"),
        1
    );
}

#[test]
fn http_parser_handles_status_lines_and_ignores_header_matches_for_body() {
    assert_eq!(parse_http_status(b"HTTP/1.1 200 OK\r\n"), Some(Some(200)));
    assert_eq!(parse_http_status(b"HTTP/1.0 204\r\n"), Some(Some(204)));
    assert_eq!(parse_http_status(b"HTTP/1.1 200"), None);
    assert_eq!(parse_http_status(b"HTTP/1.1 2000 OK\r\n"), Some(None));
    assert_eq!(parse_http_status(b"HTTP/2 200 OK\r\n"), Some(None));
    assert_eq!(parse_http_status(b"SSH-2.0-OpenSSH\r\n"), Some(None));

    // Header value containing `ok` must NOT satisfy `expect_body: "ok"`.
    let resp = b"HTTP/1.1 200 OK\r\nX-Note: ok\r\n\r\nnope";
    assert_eq!(
        evaluate_http_final(resp, 200, Some(b"ok")),
        ProbeOutcome::BodyMismatch
    );
    assert_eq!(
        early_evaluate_http(resp, 200, Some(b"ok")),
        None,
        "early eval must keep reading until match or EOF"
    );
    assert_eq!(
        early_evaluate_http(b"HTTP/1.1 200 OK\r\n\r\nhello ok!", 200, Some(b"ok")),
        Some(ProbeOutcome::Ok)
    );
    assert_eq!(
        early_evaluate_http(b"HTTP/1.1 503 Err\r\n\r\nok", 200, Some(b"ok")),
        Some(ProbeOutcome::StatusMismatch)
    );

    // Incremental 1-byte feeding across CRLF, header end, and body needle boundaries.
    let stream = b"HTTP/1.1 200 OK\r\nX-Note: ok\r\n\r\nhello READY world";
    let mut scan = HttpScanState::default();
    let mut buf = Vec::new();
    let mut result = None;
    for &byte in stream {
        let prev = buf.len();
        buf.push(byte);
        if let Some(outcome) = scan.step(&buf, prev, 200, Some(b"READY")) {
            result = Some(outcome);
            break;
        }
    }
    assert_eq!(result, Some(ProbeOutcome::Ok));
    // Matches stop immediately once the needle completes instead of buffering the tail.
    assert_eq!(&buf[buf.len() - 5..], b"READY");
    // Empty needle guard succeeds once headers complete.
    let mut empty_scan = HttpScanState::default();
    assert_eq!(
        empty_scan.step(b"HTTP/1.1 200 OK\r\n\r\n", 0, 200, Some(b"")),
        Some(ProbeOutcome::Ok)
    );
}

#[tokio::test]
async fn http_probe_checks_status_body_timeout_and_bounds_oversized_response() {
    // Oversized >64 KiB body without needle terminates cleanly as BodyMismatch.
    let big_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let big_addr = big_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = big_listener.accept().await {
            let mut req = [0u8; 512];
            let _ = sock.read(&mut req).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 262144\r\n\r\n")
                .await;
            let chunk = vec![b'A'; 16 * 1024];
            for _ in 0..16 {
                if sock.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        }
    });
    let spec = Layer4HttpHealthProbe {
        path: "/health".into(),
        host: Some("probe.test".into()),
        expected_status: Some(200),
        expect_body: Some("READY".into()),
    };
    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let outcome = execute_probe(&[big_addr], Some(&spec), Duration::from_secs(2), cancel_rx).await;
    assert_eq!(outcome, ProbeOutcome::BodyMismatch);

    // Matching HTTP/1.1 response succeeds even if the server leaves the socket open.
    let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ok_addr = ok_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = ok_listener.accept().await {
            let mut req = [0u8; 512];
            let n = sock.read(&mut req).await.unwrap();
            let req_text = std::str::from_utf8(&req[..n]).unwrap();
            assert!(req_text.starts_with("GET /health HTTP/1.1\r\nHost: probe.test\r\n"));
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nREADY")
                .await;
            std::future::pending::<()>().await;
        }
    });
    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let outcome = execute_probe(&[ok_addr], Some(&spec), Duration::from_secs(1), cancel_rx).await;
    assert_eq!(outcome, ProbeOutcome::Ok);

    // Stalled server triggers Timeout within deadline.
    let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_addr = stall_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((_sock, _)) = stall_listener.accept().await {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let start = Instant::now();
    let outcome = execute_probe(
        &[stall_addr],
        Some(&spec),
        Duration::from_millis(120),
        cancel_rx,
    )
    .await;
    assert_eq!(outcome, ProbeOutcome::Timeout);
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn failed_draft_preserves_gauges_and_reload_and_shutdown_cancel_probes() {
    pingclair_runtime::metrics::configure(true);
    let listener_label = "hc-unit-reload";
    let runtime = Arc::new(HealthRuntime::default());
    let stop = Arc::new(Notify::new());
    let stop_wait = Arc::clone(&stop);
    let rt_task = Arc::clone(&runtime);
    let coordinator = tokio::spawn(async move {
        rt_task.run(stop_wait.notified()).await;
    });

    // Generation 1 probes a listener that accepts connections and counts them.
    let hits_gen1 = Arc::new(AtomicUsize::new(0));
    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a1 = l1.local_addr().unwrap();
    let h1 = Arc::clone(&hits_gen1);
    tokio::spawn(async move {
        while let Ok((sock, _)) = l1.accept().await {
            h1.fetch_add(1, Ordering::Relaxed);
            drop(sock);
        }
    });

    let m1 = member(a1);
    let mut draft1 = runtime.prepare();
    draft1.register(
        Arc::clone(&m1),
        tcp_config(500, 100, 1, 1),
        listener_label,
        0,
        0,
    );
    runtime.publish(draft1);
    assert_eq!(health_gauge_value(listener_label, "1", "1"), 1);

    // Wait for at least one probe hit on generation 1.
    timeout(Duration::from_secs(2), async {
        while hits_gen1.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    // Dropping an unpublished draft leaves live gauges untouched.
    let m_dropped = member("127.0.0.1:1".parse().unwrap());
    let mut failed_draft = runtime.prepare();
    failed_draft.register(m_dropped, tcp_config(500, 100, 1, 1), listener_label, 0, 1);
    drop(failed_draft);
    assert_eq!(health_gauge_value(listener_label, "1", "1"), 1);
    assert_eq!(health_gauge_value(listener_label, "1", "2"), 0);

    // Publishing an empty replacement generation cancels generation 1 and zeroes its gauge.
    runtime.publish(runtime.prepare());
    assert_eq!(health_gauge_value(listener_label, "1", "1"), 0);

    let hits_after_retire = hits_gen1.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(
        hits_gen1.load(Ordering::Relaxed),
        hits_after_retire,
        "retired generation continued probing after reload"
    );

    // Publish generation 2 and verify graceful shutdown zeroes its gauge and exits cleanly.
    let m2 = member(a1);
    let mut draft2 = runtime.prepare();
    draft2.register(m2, tcp_config(500, 100, 1, 1), listener_label, 1, 0);
    runtime.publish(draft2);
    assert_eq!(health_gauge_value(listener_label, "2", "1"), 1);

    stop.notify_one();
    timeout(Duration::from_secs(2), coordinator)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(health_gauge_value(listener_label, "2", "1"), 0);
}

#[tokio::test]
async fn terminate_on_unhealthy_wakes_guards_from_the_tripped_epoch_only() {
    let m = member("127.0.0.1:8080".parse().unwrap());
    let g1 = m.try_acquire().unwrap();
    let g2 = m.try_acquire().unwrap();

    let w1 = tokio::spawn(async move { g1.terminated().await });
    tokio::task::yield_now().await;
    assert!(!w1.is_finished());

    m.mark_unhealthy_and_terminate();
    timeout(Duration::from_secs(1), w1).await.unwrap().unwrap();
    timeout(Duration::from_secs(1), g2.terminated())
        .await
        .unwrap();
    assert!(!m.is_healthy());
    assert!(m.try_acquire().is_none());

    // Recovering admits a new session whose guard is NOT prematurely terminated.
    m.set_healthy(true);
    let g3 = m.try_acquire().unwrap();
    let w3 = tokio::spawn(async move { g3.terminated().await });
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(!w3.is_finished());
    m.mark_unhealthy_and_terminate();
    timeout(Duration::from_secs(1), w3).await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminate_on_unhealthy_has_no_lost_wakeup_under_concurrent_transitions() {
    for _ in 0..200 {
        let m = member("127.0.0.1:8080".parse().unwrap());
        let mut waiters = Vec::with_capacity(8);
        for _ in 0..8 {
            let member = Arc::clone(&m);
            waiters.push(tokio::spawn(async move {
                if let Some(guard) = member.try_acquire() {
                    guard.terminated().await;
                }
            }));
        }
        let tripper = Arc::clone(&m);
        let trip = tokio::spawn(async move {
            tokio::task::yield_now().await;
            tripper.mark_unhealthy_and_terminate();
        });
        timeout(Duration::from_secs(2), async {
            trip.await.unwrap();
            for waiter in waiters {
                waiter.await.unwrap();
            }
        })
        .await
        .expect("lost wakeup caused terminated() to hang");
    }
}

#[tokio::test]
async fn global_probe_semaphore_caps_concurrent_probes_at_32() {
    let runtime = Arc::new(HealthRuntime::default());
    let active_now = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let mut addrs = Vec::new();
    for _ in 0..40 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let active = Arc::clone(&active_now);
        let peak_ref = Arc::clone(&peak);
        tokio::spawn(async move {
            if let Ok((sock, _)) = listener.accept().await {
                let current = active.fetch_add(1, Ordering::AcqRel) + 1;
                peak_ref.fetch_max(current, Ordering::AcqRel);
                tokio::time::sleep(Duration::from_millis(120)).await;
                active.fetch_sub(1, Ordering::AcqRel);
                drop(sock);
            }
        });
        addrs.push(addr);
    }

    let mut draft = runtime.prepare();
    let spec = Layer4HttpHealthProbe {
        path: "/slow".into(),
        host: None,
        expected_status: Some(200),
        expect_body: None,
    };
    for (idx, addr) in addrs.into_iter().enumerate() {
        draft.register(
            member(addr),
            Layer4HealthCheck {
                interval_ms: 5_000,
                timeout_ms: 1_000,
                rise: 1,
                fall: 1,
                http: Some(spec.clone()),
                terminate_on_unhealthy: false,
            },
            "hc-unit-cap",
            0,
            idx,
        );
    }
    runtime.publish(draft);
    let stop = Arc::new(Notify::new());
    let stop_wait = Arc::clone(&stop);
    let rt_task = Arc::clone(&runtime);
    let coord = tokio::spawn(async move {
        rt_task.run(stop_wait.notified()).await;
    });
    tokio::time::sleep(Duration::from_millis(450)).await;
    stop.notify_one();
    timeout(Duration::from_secs(2), coord)
        .await
        .unwrap()
        .unwrap();
    let observed_peak = peak.load(Ordering::Acquire);
    assert!(
        (1..=MAX_CONCURRENT_PROBES).contains(&observed_peak),
        "expected peak probes in 1..={MAX_CONCURRENT_PROBES}, got {observed_peak}"
    );
}
