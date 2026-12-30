// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! ☁️ Live trusted-proxy CIDR snapshots and background refreshers.
//!
//! Static `trusted_proxies` rules are compiled into networks once when a
//! configuration loads. Dynamic sources such as `trusted_proxies cloudflare`
//! fetch remote IPv4/IPv6 CIDR feeds at startup and on a bounded, jittered
//! schedule, validate every entry strictly before publishing, keep the previous
//! good snapshot intact when any part of a refresh fails, and publish updates
//! atomically through `ArcSwap` so request paths across HTTP/1.1, HTTP/2,
//! HTTP/3, and PROXY-protocol ingress read live ranges without locking.

use arc_swap::ArcSwap;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use pingclair_core::config::{PingclairConfig, TrustedProxySource};
pub use pingclair_runtime::trusted_proxy::TrustedProxySnapshot;
use pingclair_tls::http_fetch::BoundedHttpClient;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// ☁️ Official Cloudflare IPv4 edge CIDR list.
pub const CLOUDFLARE_IPS_V4_URL: &str = "https://www.cloudflare.com/ips-v4";
/// ☁️ Official Cloudflare IPv6 edge CIDR list.
pub const CLOUDFLARE_IPS_V6_URL: &str = "https://www.cloudflare.com/ips-v6";
/// 🧪 Optional loopback-only base URL override (`http://127.0.0.1:<port>` etc.)
/// serving `/ips-v4` and `/ips-v6` for local tests; non-loopback hosts are rejected.
pub const CLOUDFLARE_BASE_URL_ENV: &str = "PINGCLAIR_CLOUDFLARE_IPS_BASE_URL";
/// 🧱 Hard per-feed response size ceiling (64 KiB).
pub const MAX_FEED_BYTES: usize = 64 * 1024;
/// 🧱 Maximum CIDR ranges accepted from one feed.
pub const MAX_CIDRS_PER_FEED: usize = 4096;

/// 🛡️ Lock-free union of static CIDR rules and dynamic snapshots.
#[derive(Debug, Clone, Default)]
pub struct TrustedProxyNetworks {
    static_networks: Arc<[IpNet]>,
    dynamic_snapshots: Vec<TrustedProxySnapshot>,
}

impl TrustedProxyNetworks {
    /// Builds a matcher from static CIDR rules with no dynamic snapshots.
    pub fn new(static_networks: Vec<IpNet>) -> Self {
        Self {
            static_networks: static_networks.into(),
            dynamic_snapshots: Vec::new(),
        }
    }

    /// Parses string IP/CIDR rules once at configuration load time.
    pub fn from_rules(rules: &[String]) -> Self {
        let static_networks: Vec<IpNet> = rules
            .iter()
            .filter_map(|rule| {
                rule.parse::<IpNet>()
                    .or_else(|_| rule.parse::<IpAddr>().map(IpNet::from))
                    .map_err(|error| {
                        tracing::error!(
                            rule,
                            %error,
                            "❌ Invalid trusted proxy IP/CIDR; the rule is ignored"
                        );
                    })
                    .ok()
            })
            .collect();
        Self::new(static_networks)
    }

    /// Attaches live dynamic snapshots that are consulted alongside static rules.
    pub fn with_dynamic_snapshots(mut self, snapshots: Vec<TrustedProxySnapshot>) -> Self {
        self.dynamic_snapshots = snapshots;
        self
    }

    /// Returns whether `address` falls inside any static or currently loaded dynamic CIDR.
    pub fn contains(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        if self
            .static_networks
            .iter()
            .any(|network| network.contains(&address))
        {
            return true;
        }
        for snapshot in &self.dynamic_snapshots {
            if pingclair_runtime::trusted_proxy::snapshot_contains(snapshot, address) {
                return true;
            }
        }
        false
    }

    /// Returns whether neither static rules nor dynamic sources exist.
    pub fn is_empty(&self) -> bool {
        self.static_networks.is_empty() && self.dynamic_snapshots.is_empty()
    }
}

/// 🌐 Address family expected for a CIDR feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

/// 🔒 Parses a plaintext newline-separated Cloudflare CIDR list strictly.
///
/// Rejects empty responses, HTML/comment/prose lines, family mismatches (e.g.
/// IPv6 prefixes inside `ips-v4`), wildcard `/0` prefixes, and feeds exceeding
/// [`MAX_CIDRS_PER_FEED`].
pub fn parse_cloudflare_cidr_list(body: &str, family: IpFamily) -> Result<Vec<IpNet>, String> {
    let mut parsed = Vec::new();
    for (index, raw_line) in body.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if parsed.len() >= MAX_CIDRS_PER_FEED {
            return Err(format!(
                "Cloudflare CIDR feed exceeded ceiling of {MAX_CIDRS_PER_FEED} entries"
            ));
        }
        let network: IpNet = match family {
            IpFamily::V4 => line.parse::<Ipv4Net>().map(IpNet::V4).map_err(|error| {
                format!(
                    "invalid IPv4 CIDR on line {}: `{line}` ({error})",
                    index + 1
                )
            })?,
            IpFamily::V6 => line.parse::<Ipv6Net>().map(IpNet::V6).map_err(|error| {
                format!(
                    "invalid IPv6 CIDR on line {}: `{line}` ({error})",
                    index + 1
                )
            })?,
        };
        if network.prefix_len() == 0 {
            return Err(format!(
                "refusing wildcard /0 CIDR on line {}: `{line}`",
                index + 1
            ));
        }
        parsed.push(network.trunc());
    }

    if parsed.is_empty() {
        return Err("Cloudflare CIDR feed was empty".to_string());
    }
    parsed.sort_unstable();
    parsed.dedup();
    Ok(parsed)
}

/// ☁️ Stateful fetcher and atomic snapshot publisher for Cloudflare proxy CIDRs.
pub struct CloudflareIpFeed {
    v4_url: String,
    v6_url: String,
    interval: Duration,
    timeout: Duration,
    snapshot: TrustedProxySnapshot,
    client: BoundedHttpClient,
    stale: Arc<AtomicBool>,
    consecutive_failures: Arc<AtomicU64>,
    salt: u64,
}

impl CloudflareIpFeed {
    const PROVIDER: &'static str = "cloudflare";

    /// Builds a feed targeting official Cloudflare endpoints (or a validated
    /// loopback `PINGCLAIR_CLOUDFLARE_IPS_BASE_URL` test override when set).
    pub fn new(interval: Duration, timeout: Duration) -> Result<Self, String> {
        let (v4_url, v6_url) = match std::env::var(CLOUDFLARE_BASE_URL_ENV) {
            Ok(base) if !base.trim().is_empty() => {
                let validated = pingclair_tls::http_fetch::validate_loopback_base_url(&base)
                    .map_err(|error| format!("{CLOUDFLARE_BASE_URL_ENV}: {error}"))?;
                tracing::warn!(
                    env = CLOUDFLARE_BASE_URL_ENV,
                    base = %validated,
                    "🧪 Overriding Cloudflare trusted-proxy IP feeds with loopback base URL"
                );
                (format!("{validated}/ips-v4"), format!("{validated}/ips-v6"))
            }
            _ => (
                CLOUDFLARE_IPS_V4_URL.to_string(),
                CLOUDFLARE_IPS_V6_URL.to_string(),
            ),
        };
        Self::with_urls(v4_url, v6_url, interval, timeout)
    }

    /// Builds a feed with explicit `ips-v4` and `ips-v6` URLs.
    fn with_urls(
        v4_url: impl Into<String>,
        v6_url: impl Into<String>,
        interval: Duration,
        timeout: Duration,
    ) -> Result<Self, String> {
        let client = BoundedHttpClient::new()?;
        Ok(Self {
            v4_url: v4_url.into(),
            v6_url: v6_url.into(),
            interval,
            timeout,
            snapshot: Arc::new(ArcSwap::from_pointee(Vec::new())),
            client,
            stale: Arc::new(AtomicBool::new(false)),
            consecutive_failures: Arc::new(AtomicU64::new(0)),
            salt: unix_now_nanos(),
        })
    }

    /// Returns a lock-free snapshot handle shared across listeners.
    pub fn snapshot(&self) -> TrustedProxySnapshot {
        Arc::clone(&self.snapshot)
    }

    /// Returns whether the latest refresh attempt failed.
    pub fn is_stale(&self) -> bool {
        self.stale.load(Ordering::Acquire)
    }

    /// Returns how many consecutive refreshes have failed since the last success.
    pub fn consecutive_failures(&self) -> u64 {
        self.consecutive_failures.load(Ordering::Acquire)
    }

    /// Returns the number of CIDR ranges in the currently published snapshot.
    pub fn range_count(&self) -> usize {
        self.snapshot.load().len()
    }

    /// Fetches both `ips-v4` and `ips-v6`, parses strictly, and publishes atomically.
    ///
    /// On any error in either feed, the previous snapshot remains untouched,
    /// staleness metrics update, and **one** warning log line is emitted.
    pub async fn refresh_once(&self) -> Result<usize, String> {
        let result = self.fetch_and_parse_pair().await;
        match result {
            Ok(networks) => {
                let count = networks.len();
                let previous_count = self.snapshot.load().len();
                let first_load = previous_count == 0
                    && crate::metrics::TRUSTED_PROXY_SOURCE_LAST_SUCCESS_TIMESTAMP_SECONDS
                        .with_label_values(&[Self::PROVIDER])
                        .get()
                        == 0;
                let was_stale = self.stale.swap(false, Ordering::AcqRel);
                self.consecutive_failures.store(0, Ordering::Release);
                self.snapshot.store(Arc::new(networks));

                crate::metrics::TRUSTED_PROXY_SOURCE_REFRESHES_TOTAL
                    .with_label_values(&[Self::PROVIDER, "success"])
                    .inc();
                crate::metrics::TRUSTED_PROXY_SOURCE_STALE
                    .with_label_values(&[Self::PROVIDER])
                    .set(0);
                crate::metrics::TRUSTED_PROXY_SOURCE_RANGES
                    .with_label_values(&[Self::PROVIDER])
                    .set(count as i64);
                crate::metrics::TRUSTED_PROXY_SOURCE_LAST_SUCCESS_TIMESTAMP_SECONDS
                    .with_label_values(&[Self::PROVIDER])
                    .set(unix_now_secs());

                if first_load || was_stale || count != previous_count {
                    tracing::info!(
                        provider = Self::PROVIDER,
                        ranges = count,
                        "☁️ Loaded trusted proxy CIDR snapshot"
                    );
                } else {
                    tracing::debug!(
                        provider = Self::PROVIDER,
                        ranges = count,
                        "☁️ Trusted proxy CIDR snapshot unchanged"
                    );
                }
                Ok(count)
            }
            Err(error) => {
                let cached_ranges = self.snapshot.load().len();
                self.stale.store(true, Ordering::Release);
                let consecutive = self.consecutive_failures.fetch_add(1, Ordering::AcqRel) + 1;

                crate::metrics::TRUSTED_PROXY_SOURCE_REFRESHES_TOTAL
                    .with_label_values(&[Self::PROVIDER, "error"])
                    .inc();
                crate::metrics::TRUSTED_PROXY_SOURCE_STALE
                    .with_label_values(&[Self::PROVIDER])
                    .set(1);
                crate::metrics::TRUSTED_PROXY_SOURCE_RANGES
                    .with_label_values(&[Self::PROVIDER])
                    .set(cached_ranges as i64);

                // Emit one structured log line per failed refresh cycle so log
                // volume matches the refresh cadence while clearly surfacing staleness.
                tracing::warn!(
                    provider = Self::PROVIDER,
                    consecutive_failures = consecutive,
                    cached_ranges,
                    error = %error,
                    "☁️ Trusted proxy refresh failed; keeping cached ranges"
                );
                Err(error)
            }
        }
    }

    async fn fetch_and_parse_pair(&self) -> Result<Vec<IpNet>, String> {
        let (v4_res, v6_res) = tokio::join!(
            self.client
                .fetch_text(&self.v4_url, self.timeout, MAX_FEED_BYTES),
            self.client
                .fetch_text(&self.v6_url, self.timeout, MAX_FEED_BYTES),
        );
        let v4_body = v4_res.map_err(|error| format!("ips-v4 fetch failed: {error}"))?;
        let v6_body = v6_res.map_err(|error| format!("ips-v6 fetch failed: {error}"))?;

        let mut networks = parse_cloudflare_cidr_list(&v4_body, IpFamily::V4)
            .map_err(|error| format!("ips-v4 parse failed: {error}"))?;
        let v6_networks = parse_cloudflare_cidr_list(&v6_body, IpFamily::V6)
            .map_err(|error| format!("ips-v6 parse failed: {error}"))?;
        networks.extend(v6_networks);
        Ok(networks)
    }

    /// Chooses the next refresh delay. When no valid snapshot has ever loaded,
    /// retries use bounded backoff (`5s`..`60s`, capped by `interval`) so a brief
    /// startup outage recovers promptly without waiting a full `1h` cycle.
    fn next_refresh_delay(&self, tick: u64) -> Duration {
        let base = if self.snapshot.load().is_empty() && self.consecutive_failures() > 0 {
            let shift = self.consecutive_failures().saturating_sub(1).min(4);
            let backoff_secs = 5u64.saturating_mul(1u64 << shift).min(60);
            self.interval.min(Duration::from_secs(backoff_secs))
        } else {
            self.interval
        };
        jittered_delay(base, self.salt ^ tick)
    }

    /// Periodically refreshes this feed using jittered delays until `stop` triggers.
    pub async fn run_refresh_loop_until(&self, mut stop: tokio::sync::watch::Receiver<bool>) {
        let mut tick = 0u64;
        loop {
            if *stop.borrow() {
                break;
            }
            tick = tick.wrapping_add(1);
            let delay = self.next_refresh_delay(tick);
            tokio::select! {
                _ = tokio::time::sleep(delay) => {
                    let _ = self.refresh_once().await;
                }
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        break;
                    }
                }
            }
        }
    }

    /// Runs periodic refreshes forever until the process exits.
    pub async fn run_refresh_loop(&self) {
        let mut tick = 0u64;
        loop {
            tick = tick.wrapping_add(1);
            let delay = self.next_refresh_delay(tick);
            tokio::time::sleep(delay).await;
            let _ = self.refresh_once().await;
        }
    }
}

/// ☁️ Deduplicated set of dynamic trusted-proxy feeds active for one configuration.
#[derive(Clone, Default)]
pub struct TrustedProxyManager {
    feeds: Vec<(TrustedProxySource, Arc<CloudflareIpFeed>)>,
}

impl TrustedProxyManager {
    /// Builds and deduplicates dynamic trusted-proxy feeds across global,
    /// per-listener HTTP, and Layer 4 configuration blocks.
    ///
    /// Callers normally run `pingclair_config::compiler::validate_config`
    /// first; this constructor also enforces one shared schedule per
    /// Cloudflare feed so direct callers cannot create competing refreshers.
    pub fn from_config(config: &PingclairConfig) -> Result<Self, String> {
        let mut specs: Vec<TrustedProxySource> = Vec::new();
        let mut cloudflare_schedule: Option<(u64, u64)> = None;
        let mut push_source = |source: &TrustedProxySource| -> Result<(), String> {
            match source {
                TrustedProxySource::Cloudflare {
                    interval_ms,
                    timeout_ms,
                } => {
                    let schedule = (*interval_ms, *timeout_ms);
                    if let Some(previous) = cloudflare_schedule {
                        if previous != schedule {
                            return Err(
                                "conflicting trusted_proxies cloudflare schedules across scopes; use one shared interval and timeout"
                                    .to_string(),
                            );
                        }
                    } else {
                        cloudflare_schedule = Some(schedule);
                    }
                }
            }
            if !specs.contains(source) {
                specs.push(source.clone());
            }
            Ok(())
        };
        for source in &config.global.trusted_proxy_sources {
            push_source(source)?;
        }
        for options in config.global.listener_options.values() {
            if let Some(sources) = &options.trusted_proxy_sources {
                for source in sources {
                    push_source(source)?;
                }
            }
        }
        for server in &config.layer4 {
            if let Some(pp) = &server.proxy_protocol {
                for source in &pp.trusted_proxy_sources {
                    push_source(source)?;
                }
            }
        }

        let mut feeds = Vec::with_capacity(specs.len());
        for spec in specs {
            let feed = match &spec {
                TrustedProxySource::Cloudflare {
                    interval_ms,
                    timeout_ms,
                } => Arc::new(CloudflareIpFeed::new(
                    Duration::from_millis(*interval_ms),
                    Duration::from_millis(*timeout_ms),
                )?),
            };
            feeds.push((spec, feed));
        }

        Ok(Self { feeds })
    }

    /// Returns whether any dynamic trusted-proxy feed is configured.
    pub fn is_empty(&self) -> bool {
        self.feeds.is_empty()
    }

    /// Returns the number of deduplicated dynamic feeds managed.
    pub fn feed_count(&self) -> usize {
        self.feeds.len()
    }

    /// Resolves snapshots matching `sources`.
    pub fn snapshots_for(&self, sources: &[TrustedProxySource]) -> Vec<TrustedProxySnapshot> {
        sources
            .iter()
            .filter_map(|wanted| {
                self.feeds
                    .iter()
                    .find(|(spec, _)| spec == wanted)
                    .map(|(_, feed)| feed.snapshot())
            })
            .collect()
    }

    /// Resolves the unified static + dynamic trusted-proxy matcher for
    /// `address` (listener override replaces global settings when present).
    pub fn networks_for_listener(
        &self,
        config: &PingclairConfig,
        address: &str,
    ) -> TrustedProxyNetworks {
        if let Some(options) =
            pingclair_core::config::listener_options_for(&config.global.listener_options, address)
            && options.has_trusted_proxy_override()
        {
            let static_rules = options.trusted_proxies.as_deref().unwrap_or(&[]);
            let snapshots =
                self.snapshots_for(options.trusted_proxy_sources.as_deref().unwrap_or(&[]));
            return TrustedProxyNetworks::from_rules(static_rules)
                .with_dynamic_snapshots(snapshots);
        }
        TrustedProxyNetworks::from_rules(&config.global.trusted_proxies)
            .with_dynamic_snapshots(self.snapshots_for(&config.global.trusted_proxy_sources))
    }

    /// Resolves the dynamic snapshots effective for `address` (listener override
    /// replaces global sources cleanly when present).
    pub fn snapshots_for_listener(
        &self,
        config: &PingclairConfig,
        address: &str,
    ) -> Vec<TrustedProxySnapshot> {
        if let Some(options) =
            pingclair_core::config::listener_options_for(&config.global.listener_options, address)
            && options.has_trusted_proxy_override()
        {
            return self.snapshots_for(options.trusted_proxy_sources.as_deref().unwrap_or(&[]));
        }
        self.snapshots_for(&config.global.trusted_proxy_sources)
    }

    /// Resolves dynamic snapshots for the global configuration.
    pub fn global_snapshots(&self, config: &PingclairConfig) -> Vec<TrustedProxySnapshot> {
        self.snapshots_for(&config.global.trusted_proxy_sources)
    }

    /// Performs the bounded initial refresh across all feeds before readiness.
    pub async fn initial_refresh(&self) {
        futures::future::join_all(self.feeds.iter().map(|(_, feed)| feed.refresh_once())).await;
    }

    /// Spawns background refresh tasks on `handle` for every configured feed.
    pub fn spawn_background_refreshes(&self, handle: &tokio::runtime::Handle) {
        for (_, feed) in &self.feeds {
            let feed = Arc::clone(feed);
            handle.spawn(async move {
                feed.run_refresh_loop().await;
            });
        }
    }
}

/// Computes `interval` plus deterministic-seeded positive jitter up to +10% (capped at 60s).
pub fn jittered_delay(interval: Duration, salt: u64) -> Duration {
    let base_ms = interval.as_millis().min(u64::MAX as u128) as u64;
    let max_jitter_ms = (base_ms / 10).min(60_000);
    if max_jitter_ms == 0 {
        return interval;
    }
    let mixed = unix_now_nanos()
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add((std::process::id() as u64) ^ salt.wrapping_mul(1_442_695_040_888_963_407));
    let offset_ms = mixed % (max_jitter_ms + 1);
    Duration::from_millis(base_ms.saturating_add(offset_ms))
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn unix_now_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[derive(Clone)]
    struct MockResponses {
        v4: Arc<std::sync::RwLock<(u16, String)>>,
        v6: Arc<std::sync::RwLock<(u16, String)>>,
    }

    async fn spawn_mock_cloudflare(responses: MockResponses) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let responses = responses.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let (status, body) = if first_line.starts_with("GET /ips-v4 ") {
                        responses.v4.read().expect("read v4").clone()
                    } else if first_line.starts_with("GET /ips-v6 ") {
                        responses.v6.read().expect("read v6").clone()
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

    struct WarningCounter(Arc<AtomicUsize>);

    impl tracing::Subscriber for WarningCounter {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() <= tracing::Level::WARN
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() <= tracing::Level::WARN {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }

        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[test]
    fn parser_enforces_cidr_syntax_family_and_ceilings() {
        assert!(parse_cloudflare_cidr_list("", IpFamily::V4).is_err());
        assert!(parse_cloudflare_cidr_list("<html>502</html>", IpFamily::V4).is_err());
        assert!(parse_cloudflare_cidr_list("0.0.0.0/0\n", IpFamily::V4).is_err());
        assert!(parse_cloudflare_cidr_list("::/0\n", IpFamily::V6).is_err());
        assert!(parse_cloudflare_cidr_list("2400:cb00::/32\n", IpFamily::V4).is_err());
        assert!(parse_cloudflare_cidr_list("173.245.48.0/20\n", IpFamily::V6).is_err());
        assert!(parse_cloudflare_cidr_list("173.245.48.1", IpFamily::V4).is_err());

        let v4 = parse_cloudflare_cidr_list("173.245.48.0/20\r\n103.21.244.0/22\n", IpFamily::V4)
            .expect("valid v4");
        assert_eq!(v4.len(), 2);

        let v6 = parse_cloudflare_cidr_list("2400:cb00::/32\n2606:4700::/32\n", IpFamily::V6)
            .expect("valid v6");
        assert_eq!(v6.len(), 2);

        let too_many: String = (0..=MAX_CIDRS_PER_FEED)
            .map(|i| format!("10.{}.{}.0/24\n", i / 256, i % 256))
            .collect();
        assert!(parse_cloudflare_cidr_list(&too_many, IpFamily::V4).is_err());
    }

    #[tokio::test]
    async fn failed_refresh_preserves_last_good_snapshot_and_logs_once_per_failure() {
        let responses = MockResponses {
            v4: Arc::new(std::sync::RwLock::new((200, "198.51.100.0/24\n".into()))),
            v6: Arc::new(std::sync::RwLock::new((200, "2001:db8:1::/48\n".into()))),
        };
        let base = spawn_mock_cloudflare(responses.clone()).await;
        let feed = CloudflareIpFeed::with_urls(
            format!("{base}/ips-v4"),
            format!("{base}/ips-v6"),
            Duration::from_secs(60),
            Duration::from_secs(2),
        )
        .expect("feed");

        let count = feed.refresh_once().await.expect("initial load succeeds");
        assert_eq!(count, 2);
        assert!(!feed.is_stale());

        let matcher = TrustedProxyNetworks::default().with_dynamic_snapshots(vec![feed.snapshot()]);
        let old_v4: IpAddr = "198.51.100.7".parse().unwrap();
        let mapped_v4: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
        let old_v6: IpAddr = "2001:db8:1::42".parse().unwrap();
        let outside: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(matcher.contains(old_v4));
        assert!(matcher.contains(mapped_v4));
        assert!(matcher.contains(old_v6));
        assert!(!matcher.contains(outside));

        // Corrupt v6 response (HTML error page) while v4 stays 200 OK: atomic
        // all-or-nothing check must fail and keep BOTH previous ranges intact,
        // emitting exactly one warning log line for the failed refresh.
        *responses.v6.write().unwrap() = (200, "<html>error</html>".into());
        let warnings = Arc::new(AtomicUsize::new(0));
        let guard = tracing::subscriber::set_default(WarningCounter(Arc::clone(&warnings)));
        let err = feed.refresh_once().await.expect_err("HTML must fail");
        assert!(err.contains("ips-v6"), "{err}");
        assert!(feed.is_stale());
        assert_eq!(feed.consecutive_failures(), 1);
        assert_eq!(warnings.load(Ordering::Acquire), 1);

        // Both previous v4 and v6 ranges remain active.
        assert!(matcher.contains(old_v4));
        assert!(matcher.contains(old_v6));

        // Simulate a 500 on both endpoints -> still preserves old set, one more log line.
        *responses.v4.write().unwrap() = (500, "upstream down".into());
        *responses.v6.write().unwrap() = (500, "upstream down".into());
        let _ = feed.refresh_once().await.expect_err("500 must fail");
        assert!(feed.is_stale());
        assert_eq!(feed.consecutive_failures(), 2);
        assert_eq!(warnings.load(Ordering::Acquire), 2);
        assert!(matcher.contains(old_v4));
        assert!(matcher.contains(old_v6));
        drop(guard);

        // Recover with a rotated range and confirm old range retires cleanly.
        *responses.v4.write().unwrap() = (200, "203.0.113.0/24\n".into());
        *responses.v6.write().unwrap() = (200, "2001:db8:2::/48\n".into());
        let count = feed.refresh_once().await.expect("recovery succeeds");
        assert_eq!(count, 2);
        assert!(!feed.is_stale());
        assert_eq!(feed.consecutive_failures(), 0);
        assert!(!matcher.contains(old_v4));
        assert!(matcher.contains(outside));
    }

    #[test]
    fn jitter_bounds_stay_within_zero_to_ten_percent() {
        let base = Duration::from_secs(3600);
        for salt in 0..32 {
            let d = jittered_delay(base, salt);
            assert!(d >= base && d <= base + Duration::from_secs(60));
        }
        let short = Duration::from_millis(200);
        for salt in 0..32 {
            let d = jittered_delay(short, salt);
            assert!(d >= short && d <= Duration::from_millis(220));
        }
    }

    #[test]
    fn empty_initial_snapshot_uses_short_recovery_backoff() {
        let feed = CloudflareIpFeed::with_urls(
            "http://127.0.0.1:1/ips-v4",
            "http://127.0.0.1:1/ips-v6",
            Duration::from_secs(3600),
            Duration::from_secs(5),
        )
        .expect("feed");
        feed.consecutive_failures.store(1, Ordering::Release);
        let first_retry = feed.next_refresh_delay(1);
        assert!(
            first_retry >= Duration::from_secs(5) && first_retry <= Duration::from_secs(6),
            "empty snapshot should retry promptly (~5s), got {first_retry:?}"
        );

        feed.snapshot
            .store(Arc::new(vec!["127.0.0.1/32".parse().unwrap()]));
        let steady_retry = feed.next_refresh_delay(2);
        assert!(
            steady_retry >= Duration::from_secs(3600),
            "loaded snapshot keeps configured interval, got {steady_retry:?}"
        );
    }

    #[test]
    fn manager_deduplicates_cloudflare_feed_across_http_and_layer4() {
        let config = pingclair_config::compile(
            r#"{
                servers {
                    trusted_proxies cloudflare {
                        interval 30m
                        timeout 5s
                    }
                }
                layer4 {
                    :9443 proxy_protocol {
                        trusted_proxies cloudflare {
                            interval 30m
                            timeout 5s
                        }
                        route {
                            proxy 127.0.0.1:8443
                        }
                    }
                }
            }"#,
        )
        .expect("config compiles");
        let manager = TrustedProxyManager::from_config(&config).expect("manager");
        assert_eq!(manager.feed_count(), 1);
        let http_snaps = manager.global_snapshots(&config);
        let l4_snaps = manager.snapshots_for(
            &config.layer4[0]
                .proxy_protocol
                .as_ref()
                .unwrap()
                .trusted_proxy_sources,
        );
        assert_eq!(http_snaps.len(), 1);
        assert_eq!(l4_snaps.len(), 1);
        assert!(Arc::ptr_eq(&http_snaps[0], &l4_snaps[0]));

        // L4-only Cloudflare source is still collected without any HTTP source.
        let l4_only = pingclair_config::compile(
            r#"{
                layer4 {
                    :9443 proxy_protocol {
                        trusted_proxies cloudflare
                        route {
                            proxy 127.0.0.1:8443
                        }
                    }
                }
            }"#,
        )
        .expect("l4-only config compiles");
        let l4_manager = TrustedProxyManager::from_config(&l4_only).expect("l4 manager");
        assert_eq!(l4_manager.feed_count(), 1);
        assert!(l4_manager.global_snapshots(&l4_only).is_empty());

        // Direct callers bypassing validate_config also refuse conflicting schedules.
        let mut conflicting = config;
        conflicting.layer4[0]
            .proxy_protocol
            .as_mut()
            .unwrap()
            .trusted_proxy_sources = vec![TrustedProxySource::Cloudflare {
            interval_ms: 60_000,
            timeout_ms: 5_000,
        }];
        let err = match TrustedProxyManager::from_config(&conflicting) {
            Ok(_) => panic!("conflicting schedules must be refused"),
            Err(error) => error,
        };
        assert!(err.contains("conflicting trusted_proxies cloudflare schedules"));
    }
}
