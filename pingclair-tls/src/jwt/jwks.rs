// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! ☁️ Bounded, jittered background JWKS feed for in-process JWT verification.
//!
//! Fetches JWKS documents off the request path on a jittered cadence, preserves
//! previously validated keys across temporary IdP outages so a 5xx blip does not
//! trigger a 401 storm, and fails closed once the configured staleness ceiling
//! expires.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwapOption;
use hyper::Uri;

use super::JwtVerifyError;
use super::keys::{KeySet, parse_jwks_json};
use crate::http_fetch::BoundedHttpClient;

/// ⏱️ Default background JWKS refresh cadence (15 minutes).
pub const DEFAULT_JWKS_REFRESH_INTERVAL: Duration = Duration::from_secs(15 * 60);
/// ⏱️ Default per-fetch HTTP timeout when contacting a JWKS endpoint (5 seconds).
pub const DEFAULT_JWKS_TIMEOUT: Duration = Duration::from_secs(5);
/// 🛡️ Default maximum age a cached JWKS snapshot remains usable during IdP outages (24 hours).
///
/// Tolerates multi-hour identity-provider downtime under a standard >=24h signing-key
/// rotation policy without serving stale keys indefinitely after an outage or compromise.
pub const DEFAULT_JWKS_MAX_STALENESS: Duration = Duration::from_secs(24 * 60 * 60);
/// 📦 Maximum JWKS response payload accepted from a remote endpoint (256 KiB).
pub const MAX_JWKS_BYTES: usize = 256 * 1024;
/// ⏱️ Minimum interval accepted between scheduled JWKS refreshes.
pub const MIN_JWKS_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
/// ⏱️ Minimum HTTP timeout accepted for JWKS fetches.
pub const MIN_JWKS_TIMEOUT: Duration = Duration::from_millis(100);

/// ☁️ Validated configuration for a background JWKS fetcher; `Debug` masks any query string.
#[derive(Clone, PartialEq, Eq)]
pub struct JwksFeedConfig {
    pub url: String,
    pub refresh_interval: Duration,
    pub timeout: Duration,
    pub max_staleness: Duration,
}

impl fmt::Debug for JwksFeedConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwksFeedConfig")
            .field("url", &crate::http_fetch::safe_url_str(&self.url))
            .field("refresh_interval", &self.refresh_interval)
            .field("timeout", &self.timeout)
            .field("max_staleness", &self.max_staleness)
            .finish()
    }
}

impl JwksFeedConfig {
    /// 🛡️ Validates the endpoint URL scheme and timing invariants at load time.
    pub fn new(
        url: impl Into<String>,
        refresh_interval: Duration,
        timeout: Duration,
        max_staleness: Duration,
    ) -> Result<Self, String> {
        let url = url.into();
        let trimmed = url.trim();
        let redacted = crate::http_fetch::safe_url_str(trimmed);
        if trimmed.is_empty() {
            return Err("`jwks_url` must not be empty".to_string());
        }
        if trimmed.contains('#') {
            return Err("`jwks_url` must not contain a `#` fragment".to_string());
        }
        let uri: Uri = trimmed
            .parse()
            .map_err(|error| format!("invalid `jwks_url` `{redacted}`: {error}"))?;
        match uri.scheme_str() {
            Some("https") => {}
            Some("http") if crate::http_fetch::is_loopback_uri(&uri) => {}
            Some("http") => {
                return Err(format!(
                    "`jwks_url` `{redacted}` must use `https://` for non-loopback hosts"
                ));
            }
            other => {
                return Err(format!(
                    "`jwks_url` `{redacted}` uses unsupported scheme `{}`",
                    other.unwrap_or("")
                ));
            }
        }
        let Some(authority) = uri.authority() else {
            return Err(format!("`jwks_url` `{redacted}` is missing host authority"));
        };
        if authority.as_str().contains('@') {
            return Err("`jwks_url` must not contain userinfo credentials".to_string());
        }
        if refresh_interval < MIN_JWKS_REFRESH_INTERVAL {
            return Err(format!(
                "JWKS `refresh_interval` must be at least {}s (got {}ms)",
                MIN_JWKS_REFRESH_INTERVAL.as_secs(),
                refresh_interval.as_millis()
            ));
        }
        if timeout < MIN_JWKS_TIMEOUT {
            return Err(format!(
                "JWKS `timeout` must be at least {}ms (got {}ms)",
                MIN_JWKS_TIMEOUT.as_millis(),
                timeout.as_millis()
            ));
        }
        if max_staleness <= refresh_interval {
            return Err(format!(
                "JWKS `max_staleness` ({}s) must exceed `refresh_interval` ({}s)",
                max_staleness.as_secs(),
                refresh_interval.as_secs()
            ));
        }
        Ok(Self {
            url: trimmed.to_string(),
            refresh_interval,
            timeout,
            max_staleness,
        })
    }

    /// ☁️ Constructs a config targeting `url` with Pingclair's documented defaults.
    pub fn with_defaults(url: impl Into<String>) -> Result<Self, String> {
        Self::new(
            url,
            DEFAULT_JWKS_REFRESH_INTERVAL,
            DEFAULT_JWKS_TIMEOUT,
            DEFAULT_JWKS_MAX_STALENESS,
        )
    }
}

#[derive(Clone)]
struct JwksSnapshot {
    keys: Arc<KeySet>,
    fetched_at: Instant,
}

/// 🛑 Stops the background [`JwksFeed`] refresh task when dropped on config reload.
#[derive(Debug)]
pub struct JwksRefreshGuard {
    stop: tokio::sync::watch::Sender<bool>,
}

impl Drop for JwksRefreshGuard {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

/// ☁️ Lock-free atomic JWKS cache backed by a jittered background fetcher.
pub struct JwksFeed {
    config: JwksFeedConfig,
    client: BoundedHttpClient,
    snapshot: ArcSwapOption<JwksSnapshot>,
    stale: AtomicBool,
    consecutive_failures: AtomicU64,
    refresh_lock: tokio::sync::Mutex<()>,
    salt: u64,
}

impl fmt::Debug for JwksFeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwksFeed")
            .field("url", &safe_url(&self.config.url))
            .field("refresh_interval", &self.config.refresh_interval)
            .field("max_staleness", &self.config.max_staleness)
            .field("has_snapshot", &self.snapshot.load().is_some())
            .field("stale", &self.stale.load(Ordering::Acquire))
            .field("keys", &"[redacted]")
            .finish()
    }
}

impl JwksFeed {
    /// ☁️ Initializes a JWKS feed from validated configuration; call `refresh_once` before serving.
    pub fn new(config: JwksFeedConfig) -> Result<Self, String> {
        let client = BoundedHttpClient::new()?;
        Ok(Self {
            config,
            client,
            snapshot: ArcSwapOption::empty(),
            stale: AtomicBool::new(false),
            consecutive_failures: AtomicU64::new(0),
            refresh_lock: tokio::sync::Mutex::new(()),
            salt: unix_now_nanos(),
        })
    }

    /// 🧭 Returns the validated feed configuration for reload reuse checks.
    pub fn config(&self) -> &JwksFeedConfig {
        &self.config
    }

    /// 🔗 Returns the configured endpoint URL without any query string.
    pub fn safe_url(&self) -> &str {
        safe_url(&self.config.url)
    }

    /// ⏱️ Returns the documented maximum staleness duration for cached keys.
    pub fn max_staleness(&self) -> Duration {
        self.config.max_staleness
    }

    /// ⚠️ Reports whether the most recent refresh attempt failed.
    pub fn is_stale(&self) -> bool {
        self.stale.load(Ordering::Acquire)
    }

    /// 🔑 Reports whether at least one validated JWKS snapshot has loaded.
    pub fn has_snapshot(&self) -> bool {
        self.snapshot.load().is_some()
    }

    /// 🔢 Returns the count of consecutive failed refresh attempts since the last success.
    pub fn consecutive_failures(&self) -> u64 {
        self.consecutive_failures.load(Ordering::Acquire)
    }

    /// 🔒 Reads the active key set lock-free, failing closed if absent or past `max_staleness`.
    pub fn active_keys(&self) -> Result<Arc<KeySet>, JwtVerifyError> {
        self.active_keys_at(Instant::now())
    }

    /// 🧪 Deterministic clock variant of [`Self::active_keys`] for staleness-ceiling verification.
    pub fn active_keys_at(&self, now: Instant) -> Result<Arc<KeySet>, JwtVerifyError> {
        let Some(snap) = self.snapshot.load_full() else {
            return Err(JwtVerifyError::JwksUnavailable);
        };
        if now.saturating_duration_since(snap.fetched_at) > self.config.max_staleness {
            return Err(JwtVerifyError::JwksStale);
        }
        Ok(Arc::clone(&snap.keys))
    }

    /// ☁️ Warms the snapshot once before listeners bind, skipping if another task already loaded keys.
    pub async fn warm_once(&self) -> Result<usize, String> {
        let _guard = self.refresh_lock.lock().await;
        if let Some(snap) = self.snapshot.load_full() {
            return Ok(snap.keys.len());
        }
        self.refresh_locked_at(Instant::now()).await
    }

    /// 🔄 Fetches, validates, and atomically publishes the remote JWKS, preserving previous keys
    /// on any network, HTTP status, size, or JSON/key error.
    pub async fn refresh_once(&self) -> Result<usize, String> {
        self.refresh_once_at(Instant::now()).await
    }

    /// 🧪 Deterministic clock variant of [`Self::refresh_once`] for outage and recovery tests.
    pub async fn refresh_once_at(&self, now: Instant) -> Result<usize, String> {
        let _guard = self.refresh_lock.lock().await;
        self.refresh_locked_at(now).await
    }

    async fn refresh_locked_at(&self, now: Instant) -> Result<usize, String> {
        let result = self.fetch_and_parse().await;
        match result {
            Ok(key_set) => {
                let count = key_set.len();
                let previous = self.snapshot.load_full();
                let previous_count = previous.as_ref().map_or(0, |snap| snap.keys.len());
                let first_load = previous.is_none();
                let was_stale = self.stale.swap(false, Ordering::AcqRel);
                self.consecutive_failures.store(0, Ordering::Release);
                self.snapshot.store(Some(Arc::new(JwksSnapshot {
                    keys: Arc::new(key_set),
                    fetched_at: now,
                })));

                if first_load || was_stale || count != previous_count {
                    tracing::info!(
                        jwks_url = safe_url(&self.config.url),
                        keys = count,
                        "🔑 Loaded JWKS verification key snapshot"
                    );
                } else {
                    tracing::debug!(
                        jwks_url = safe_url(&self.config.url),
                        keys = count,
                        "🔑 Refreshed unchanged JWKS verification key snapshot"
                    );
                }
                Ok(count)
            }
            Err(error) => {
                let cached_keys = self.snapshot.load_full().map_or(0, |snap| snap.keys.len());
                self.stale.store(true, Ordering::Release);
                let consecutive = self.consecutive_failures.fetch_add(1, Ordering::AcqRel) + 1;
                let redacted_error = redact_query_tokens(&error, &self.config.url);
                tracing::warn!(
                    jwks_url = safe_url(&self.config.url),
                    consecutive_failures = consecutive,
                    cached_keys,
                    error = %redacted_error,
                    "⚠️ JWKS refresh failed; retaining previous key snapshot within staleness bound"
                );
                Err(redacted_error)
            }
        }
    }

    async fn fetch_and_parse(&self) -> Result<KeySet, String> {
        let body = self
            .client
            .fetch_text_with_accept(
                &self.config.url,
                "application/jwk-set+json, application/json",
                self.config.timeout,
                MAX_JWKS_BYTES,
            )
            .await?;
        parse_jwks_json(&body, false)
    }

    /// ⏱️ Computes the next refresh delay with bounded positive jitter, using rapid backoff before
    /// the first valid snapshot loads.
    fn next_refresh_delay(&self, tick: u64) -> Duration {
        let base = if self.snapshot.load().is_none() && self.consecutive_failures() > 0 {
            let shift = self.consecutive_failures().saturating_sub(1).min(6);
            let backoff_secs = (1u64 << shift).min(60);
            self.config
                .refresh_interval
                .min(Duration::from_secs(backoff_secs))
        } else {
            self.config.refresh_interval
        };
        jittered_delay(base, self.salt ^ tick)
    }

    /// 🔄 Spawns the bounded jittered background refresh task and returns a stop-on-drop guard.
    pub fn spawn_refresh_loop(
        self: &Arc<Self>,
        handle: &tokio::runtime::Handle,
    ) -> JwksRefreshGuard {
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let feed = Arc::clone(self);
        handle.spawn(async move {
            feed.run_refresh_loop_until(stop_rx).await;
        });
        JwksRefreshGuard { stop: stop_tx }
    }

    /// 🔄 Refreshes periodically using jittered delays until `stop` transitions to `true`.
    ///
    /// When no snapshot has loaded yet, the first refresh starts immediately so a caller
    /// launching a background loop does not wait a full interval before keys become ready.
    pub async fn run_refresh_loop_until(&self, mut stop: tokio::sync::watch::Receiver<bool>) {
        let mut tick = 0u64;
        if self.snapshot.load().is_none() && !*stop.borrow() {
            tokio::select! {
                _ = self.refresh_once() => {}
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return;
                    }
                }
            }
        }
        loop {
            if *stop.borrow() {
                break;
            }
            tick = tick.wrapping_add(1);
            let delay = self.next_refresh_delay(tick);
            tokio::select! {
                _ = tokio::time::sleep(delay) => {
                    tokio::select! {
                        _ = self.refresh_once() => {}
                        changed = stop.changed() => {
                            if changed.is_err() || *stop.borrow() {
                                break;
                            }
                        }
                    }
                }
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        break;
                    }
                }
            }
        }
    }
}

/// ⏱️ Adds +0..=10% positive jitter (capped at 60s) to avoid synchronized IdP thundering herds.
fn jittered_delay(interval: Duration, salt: u64) -> Duration {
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

fn safe_url(url: &str) -> &str {
    crate::http_fetch::safe_url_str(url)
}

fn redact_query_tokens(message: &str, url: &str) -> String {
    if let Some((_, query)) = url.split_once('?')
        && !query.is_empty()
    {
        let stripped = message
            .replace(url, safe_url(url))
            .replace(&format!("?{query}"), "");
        return stripped;
    }
    message.to_string()
}

fn unix_now_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0)
}
