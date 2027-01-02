// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! 🩺 Active background health checks for Layer 4 upstream pools (#420).

use crate::metrics::HealthMemberMetrics;
use crate::upstream::PoolMember;
use arc_swap::ArcSwap;
use pingclair_core::config::{
    DEFAULT_LAYER4_HTTP_HEALTH_STATUS, Layer4HealthCheck, Layer4HttpHealthProbe,
};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout_at};

/// 🚦 Maximum concurrent active health probes across active and retiring generations.
const MAX_CONCURRENT_PROBES: usize = 32;

/// 📦 Strict upper bound on bytes buffered from an HTTP health probe response.
const MAX_HTTP_PROBE_RESPONSE_BYTES: usize = 64 * 1024;

/// 🩺 Fixed result classification for one probe attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeOutcome {
    Ok,
    Timeout,
    IoError,
    StatusMismatch,
    BodyMismatch,
    Cancelled,
}

impl ProbeOutcome {
    /// 🏷️ Index into `crate::metrics::HEALTH_OUTCOMES` for non-cancelled results.
    fn metric_index(self) -> Option<usize> {
        match self {
            Self::Ok => Some(0),
            Self::Timeout => Some(1),
            Self::IoError => Some(2),
            Self::StatusMismatch => Some(3),
            Self::BodyMismatch => Some(4),
            Self::Cancelled => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Timeout => "timeout",
            Self::IoError => "io_error",
            Self::StatusMismatch => "status_mismatch",
            Self::BodyMismatch => "body_mismatch",
            Self::Cancelled => "cancelled",
        }
    }

    /// ⚖️ Ranks failure outcomes when every resolved address of a member fails.
    fn severity(self) -> u8 {
        match self {
            Self::Ok => 4,
            Self::StatusMismatch | Self::BodyMismatch => 3,
            Self::IoError => 2,
            Self::Timeout => 1,
            Self::Cancelled => 0,
        }
    }
}

struct RegisteredMember {
    member: Arc<PoolMember>,
    config: Layer4HealthCheck,
    metrics: HealthMemberMetrics,
}

struct Generation {
    id: u64,
    members: Vec<RegisteredMember>,
    cancel: watch::Sender<bool>,
}

impl Generation {
    fn empty(id: u64) -> Self {
        let (cancel, _) = watch::channel(false);
        Self {
            id,
            members: Vec::new(),
            cancel,
        }
    }
}

/// 🏗️ Draft health-check set built during configuration preparation.
///
/// Dropping an unpublished draft starts no probes and mutates no published gauges.
pub struct HealthPreparation {
    members: Vec<RegisteredMember>,
}

impl HealthPreparation {
    pub(crate) fn register(
        &mut self,
        member: Arc<PoolMember>,
        config: Layer4HealthCheck,
        listener: &str,
        route_index: usize,
        member_index: usize,
    ) {
        let metrics = HealthMemberMetrics::prepare(listener, route_index, member_index);
        self.members.push(RegisteredMember {
            member,
            config,
            metrics,
        });
    }
}

/// 🩺 Process-owned active health-check coordinator shared across reloads.
pub struct HealthRuntime {
    active: ArcSwap<Generation>,
    next_generation: AtomicU64,
    semaphore: Arc<Semaphore>,
    changed: Notify,
    started: AtomicBool,
    stopped: AtomicBool,
    publication: Mutex<()>,
}

impl Default for HealthRuntime {
    fn default() -> Self {
        Self {
            active: ArcSwap::new(Arc::new(Generation::empty(0))),
            next_generation: AtomicU64::new(1),
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES)),
            changed: Notify::new(),
            started: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            publication: Mutex::new(()),
        }
    }
}

impl HealthRuntime {
    /// 🏗️ Starts an empty draft without touching live probes or Prometheus gauges.
    pub fn prepare(&self) -> HealthPreparation {
        HealthPreparation {
            members: Vec::new(),
        }
    }

    /// ♻️ Atomically replaces the active generation and cancels retiring probes.
    pub fn publish(&self, next: HealthPreparation) {
        let _publication = self.publication.lock().expect("health publication");
        let id = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let (cancel, _) = watch::channel(self.stopped.load(Ordering::Acquire));
        let next_gen = Arc::new(Generation {
            id,
            members: next.members,
            cancel,
        });
        let previous = self.active.swap(Arc::clone(&next_gen));
        let _ = previous.cancel.send(true);
        for entry in &previous.members {
            entry.metrics.set_healthy(false);
        }
        if !self.stopped.load(Ordering::Acquire) {
            for entry in &next_gen.members {
                entry.metrics.set_healthy(entry.member.is_healthy());
            }
        }
        self.changed.notify_one();
    }

    /// 🧹 Drives scheduled probes until `stop` resolves, then joins all active tasks.
    ///
    /// At most one invocation runs over the runtime's lifetime.
    pub async fn run(&self, stop: impl Future<Output = ()> + Send) {
        if self.started.swap(true, Ordering::AcqRel) {
            return;
        }
        run_coordinator(self, stop).await;
    }
}

struct ShutdownGuard<'a>(&'a HealthRuntime);

impl Drop for ShutdownGuard<'_> {
    fn drop(&mut self) {
        let _publication = self.0.publication.lock().expect("health publication");
        self.0.stopped.store(true, Ordering::Release);
        let active = self.0.active.load();
        let _ = active.cancel.send(true);
        for entry in &active.members {
            entry.metrics.set_healthy(false);
        }
    }
}

struct MemberState {
    next_probe: Instant,
    in_flight: bool,
    consecutive_ok: u32,
    consecutive_fail: u32,
}

impl MemberState {
    fn new(now: Instant) -> Self {
        Self {
            next_probe: now,
            in_flight: false,
            consecutive_ok: 0,
            consecutive_fail: 0,
        }
    }

    fn apply(&mut self, entry: &RegisteredMember, outcome: ProbeOutcome) {
        let Some(metric_idx) = outcome.metric_index() else {
            return;
        };
        entry.metrics.record_probe(metric_idx);
        match outcome {
            ProbeOutcome::Ok => {
                self.consecutive_fail = 0;
                self.consecutive_ok = self.consecutive_ok.saturating_add(1);
                if !entry.member.is_healthy() && self.consecutive_ok >= entry.config.rise {
                    entry.member.set_healthy(true);
                    entry.metrics.set_healthy(true);
                    tracing::info!(
                        listener = %entry.metrics.listener,
                        route = %entry.metrics.route,
                        member = %entry.metrics.member,
                        "🩺 L4 upstream member became healthy"
                    );
                }
            }
            ProbeOutcome::Timeout
            | ProbeOutcome::IoError
            | ProbeOutcome::StatusMismatch
            | ProbeOutcome::BodyMismatch => {
                self.consecutive_ok = 0;
                self.consecutive_fail = self.consecutive_fail.saturating_add(1);
                if entry.member.is_healthy() && self.consecutive_fail >= entry.config.fall {
                    if entry.config.terminate_on_unhealthy {
                        entry.member.mark_unhealthy_and_terminate();
                    } else {
                        entry.member.set_healthy(false);
                    }
                    entry.metrics.set_healthy(false);
                    tracing::warn!(
                        listener = %entry.metrics.listener,
                        route = %entry.metrics.route,
                        member = %entry.metrics.member,
                        outcome = outcome.as_str(),
                        terminate = entry.config.terminate_on_unhealthy,
                        "🩺 L4 upstream member became unhealthy"
                    );
                }
            }
            ProbeOutcome::Cancelled => {}
        }
    }
}

async fn run_coordinator(runtime: &HealthRuntime, stop: impl Future<Output = ()> + Send) {
    let shutdown = ShutdownGuard(runtime);
    tokio::pin!(stop);
    let mut jobs = JoinSet::new();
    let mut active = runtime.active.load_full();
    let mut states: Vec<MemberState> = active
        .members
        .iter()
        .map(|_| MemberState::new(Instant::now()))
        .collect();
    let mut cursor = 0usize;

    loop {
        let next = runtime.active.load_full();
        if !Arc::ptr_eq(&active, &next) {
            active = next;
            let now = Instant::now();
            states = active
                .members
                .iter()
                .map(|_| MemberState::new(now))
                .collect();
            cursor = 0;
        }

        let now = Instant::now();
        let count = active.members.len();
        if count > 0 {
            for offset in 0..count {
                let idx = (cursor + offset) % count;
                if states[idx].in_flight || states[idx].next_probe > now {
                    continue;
                }
                let Ok(permit) = Arc::clone(&runtime.semaphore).try_acquire_owned() else {
                    break;
                };
                let entry = &active.members[idx];
                let member = Arc::clone(&entry.member);
                let http = entry.config.http.clone();
                let timeout = Duration::from_millis(entry.config.timeout_ms);
                let cancel = active.cancel.subscribe();
                let generation_id = active.id;
                states[idx].in_flight = true;
                states[idx].next_probe = now + Duration::from_millis(entry.config.interval_ms);
                jobs.spawn(async move {
                    let _permit = permit;
                    let outcome =
                        execute_probe(member.addresses(), http.as_ref(), timeout, cancel).await;
                    (generation_id, idx, outcome)
                });
            }
            cursor = (cursor + 1) % count;
        }

        let wake = if runtime.semaphore.available_permits() > 0 {
            states
                .iter()
                .filter(|state| !state.in_flight)
                .map(|state| state.next_probe)
                .min()
                .unwrap_or(now + Duration::from_secs(3600))
        } else {
            now + Duration::from_secs(3600)
        };

        tokio::select! {
            biased;
            _ = &mut stop => break,
            _ = runtime.changed.notified() => {}
            job = jobs.join_next(), if !jobs.is_empty() => {
                match job {
                    Some(Ok((generation_id, idx, outcome))) => {
                        let _publication = runtime.publication.lock().expect("health publication");
                        let current = runtime.active.load();
                        if current.id == generation_id
                            && active.id == generation_id
                            && let Some(state) = states.get_mut(idx)
                        {
                            state.in_flight = false;
                            if let Some(entry) = current.members.get(idx) {
                                state.apply(entry, outcome);
                            }
                        }
                    }
                    Some(Err(error)) => {
                        tracing::error!(%error, "🚫 L4 health probe worker failed");
                        break;
                    }
                    None => {}
                }
            }
            _ = sleep_until(wake) => {}
        }
    }

    drop(shutdown);
    while jobs.join_next().await.is_some() {}
}

async fn wait_cancelled(cancel: &mut watch::Receiver<bool>) {
    while !*cancel.borrow_and_update() {
        if cancel.changed().await.is_err() {
            return;
        }
    }
}

async fn execute_probe(
    addresses: &[SocketAddr],
    http: Option<&Layer4HttpHealthProbe>,
    timeout: Duration,
    mut cancel: watch::Receiver<bool>,
) -> ProbeOutcome {
    tokio::select! {
        biased;
        () = wait_cancelled(&mut cancel) => ProbeOutcome::Cancelled,
        outcome = probe_addresses(addresses, http, timeout) => outcome,
    }
}

async fn probe_addresses(
    addresses: &[SocketAddr],
    http: Option<&Layer4HttpHealthProbe>,
    timeout: Duration,
) -> ProbeOutcome {
    if addresses.is_empty() {
        return ProbeOutcome::IoError;
    }
    let Some(deadline) = Instant::now().checked_add(timeout) else {
        return ProbeOutcome::Timeout;
    };
    let mut best_failure: Option<ProbeOutcome> = None;
    for (idx, &addr) in addresses.iter().enumerate() {
        let now = Instant::now();
        if now >= deadline {
            if best_failure.is_none() {
                best_failure = Some(ProbeOutcome::Timeout);
            }
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        let remaining_addrs = (addresses.len() - idx) as u32;
        // ⏱️ Share the total deadline across multiple resolved addresses so one
        // blackholed address cannot starve a healthy sibling.
        let addr_budget = if remaining_addrs == 1 {
            remaining
        } else {
            (remaining / remaining_addrs)
                .max(Duration::from_millis(50))
                .min(remaining)
        };
        let addr_deadline = deadline.min(now + addr_budget);
        let outcome = match http {
            None => probe_tcp(addr, addr_deadline).await,
            Some(spec) => probe_http(addr, spec, addr_deadline).await,
        };
        if outcome == ProbeOutcome::Ok {
            return ProbeOutcome::Ok;
        }
        let replace = best_failure.is_none_or(|prev| outcome.severity() > prev.severity());
        if replace {
            best_failure = Some(outcome);
        }
    }
    best_failure.unwrap_or(ProbeOutcome::IoError)
}

async fn probe_tcp(addr: SocketAddr, deadline: Instant) -> ProbeOutcome {
    match timeout_at(deadline, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => {
            drop(stream);
            ProbeOutcome::Ok
        }
        Ok(Err(_)) => ProbeOutcome::IoError,
        Err(_) => ProbeOutcome::Timeout,
    }
}

async fn probe_http(
    addr: SocketAddr,
    spec: &Layer4HttpHealthProbe,
    deadline: Instant,
) -> ProbeOutcome {
    let mut stream = match timeout_at(deadline, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) => return ProbeOutcome::IoError,
        Err(_) => return ProbeOutcome::Timeout,
    };
    let request = build_http_request(addr, spec);
    match timeout_at(deadline, stream.write_all(request.as_bytes())).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => return ProbeOutcome::IoError,
        Err(_) => return ProbeOutcome::Timeout,
    }

    let expected_status = spec
        .expected_status
        .unwrap_or(DEFAULT_LAYER4_HTTP_HEALTH_STATUS);
    let expect_body = spec.expect_body.as_deref().map(str::as_bytes);
    let mut buf = Vec::with_capacity(4096.min(MAX_HTTP_PROBE_RESPONSE_BYTES));
    let mut chunk = [0u8; 4096];
    let mut scan = HttpScanState::default();

    loop {
        if buf.len() >= MAX_HTTP_PROBE_RESPONSE_BYTES {
            break;
        }
        let limit = chunk.len().min(MAX_HTTP_PROBE_RESPONSE_BYTES - buf.len());
        match timeout_at(deadline, stream.read(&mut chunk[..limit])).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                let prev_len = buf.len();
                buf.extend_from_slice(&chunk[..n]);
                if let Some(outcome) = scan.step(&buf, prev_len, expected_status, expect_body) {
                    return outcome;
                }
            }
            Ok(Err(_)) => {
                if buf.is_empty() {
                    return ProbeOutcome::IoError;
                }
                break;
            }
            Err(_) => return ProbeOutcome::Timeout,
        }
    }

    evaluate_http_final(&buf, expected_status, expect_body)
}

fn build_http_request(addr: SocketAddr, spec: &Layer4HttpHealthProbe) -> String {
    match &spec.host {
        Some(host) => {
            format!(
                "GET {} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n",
                spec.path
            )
        }
        None => {
            format!(
                "GET {} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n",
                spec.path
            )
        }
    }
}

/// ⚡ Incremental HTTP/1.x probe scanner that stays O(N) even across 1-byte reads.
#[derive(Default)]
struct HttpScanState {
    status_checked: bool,
    header_end: Option<usize>,
    body_scanned_to: usize,
}

impl HttpScanState {
    fn step(
        &mut self,
        bytes: &[u8],
        prev_len: usize,
        expected_status: u16,
        expect_body: Option<&[u8]>,
    ) -> Option<ProbeOutcome> {
        if !self.status_checked {
            let start = prev_len.saturating_sub(1);
            let rel = bytes[start..].windows(2).position(|w| w == b"\r\n")?;
            let line_end = start + rel;
            let status = match parse_http_status_line(&bytes[..line_end]) {
                Some(code) => code,
                None => return Some(ProbeOutcome::IoError),
            };
            if status != expected_status {
                return Some(ProbeOutcome::StatusMismatch);
            }
            self.status_checked = true;
            if expect_body.is_none() {
                return Some(ProbeOutcome::Ok);
            }
        }
        let needle = expect_body?;
        if self.header_end.is_none() {
            let start = prev_len.saturating_sub(3);
            let rel = bytes[start..].windows(4).position(|w| w == b"\r\n\r\n")?;
            let body_start = start + rel + 4;
            self.header_end = Some(body_start);
            self.body_scanned_to = body_start;
        }
        let body_start = self.header_end?;
        if needle.is_empty() {
            return Some(ProbeOutcome::Ok);
        }
        let overlap = needle.len() - 1;
        let scan_from = self.body_scanned_to.saturating_sub(overlap).max(body_start);
        let found = bytes[scan_from..]
            .windows(needle.len())
            .any(|window| window == needle);
        self.body_scanned_to = bytes.len();
        found.then_some(ProbeOutcome::Ok)
    }
}

fn parse_http_status_line(line: &[u8]) -> Option<u16> {
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))?;
    if rest.len() < 3 {
        return None;
    }
    let digits = &rest[..3];
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if rest.len() > 3 && rest[3] != b' ' {
        return None;
    }
    let code = u16::from(digits[0] - b'0') * 100
        + u16::from(digits[1] - b'0') * 10
        + u16::from(digits[2] - b'0');
    (100..=599).contains(&code).then_some(code)
}

fn parse_http_status(bytes: &[u8]) -> Option<Option<u16>> {
    let line_end = bytes.windows(2).position(|w| w == b"\r\n")?;
    Some(parse_http_status_line(&bytes[..line_end]))
}

fn find_body(bytes: &[u8]) -> Option<&[u8]> {
    bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| &bytes[pos + 4..])
}

#[cfg(test)]
fn early_evaluate_http(
    bytes: &[u8],
    expected_status: u16,
    expect_body: Option<&[u8]>,
) -> Option<ProbeOutcome> {
    HttpScanState::default().step(bytes, 0, expected_status, expect_body)
}

fn evaluate_http_final(
    bytes: &[u8],
    expected_status: u16,
    expect_body: Option<&[u8]>,
) -> ProbeOutcome {
    if bytes.is_empty() {
        return ProbeOutcome::IoError;
    }
    let status = match parse_http_status(bytes) {
        Some(Some(code)) => code,
        _ => return ProbeOutcome::IoError,
    };
    if status != expected_status {
        return ProbeOutcome::StatusMismatch;
    }
    match expect_body {
        None | Some([]) => ProbeOutcome::Ok,
        Some(needle) => match find_body(bytes) {
            Some(body) if body.windows(needle.len()).any(|window| window == needle) => {
                ProbeOutcome::Ok
            }
            _ => ProbeOutcome::BodyMismatch,
        },
    }
}

#[cfg(test)]
#[path = "health_tests.rs"]
mod tests;
