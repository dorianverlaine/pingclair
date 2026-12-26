// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧊 Drives `pingora_cache::HttpCache` on the HTTP/3 reverse-proxy path.
//!
//! HTTP/1.1 and HTTP/2 rely on `pingora-proxy`'s `proxy_cache` lifecycle; HTTP/3
//! owns its upstream exchange in `quic.rs` and drives the exact same shared
//! [`MemCache`](pingora_cache::MemCache), eviction manager, predictor, lock,
//! scope keys, and [`crate::cache_policy`] rules from here.

use std::ops::Range;
use std::time::{Instant, SystemTime};

use bytes::{Bytes, BytesMut};
use http::StatusCode;
use pingora_cache::key::{CacheHashKey, CacheKey, HashBinary};
use pingora_cache::lock::LockWaitOutcome;
use pingora_cache::{HitStatus, HttpCache, NoCacheReason, RespCacheable};
use pingora_core::protocols::http::conditional_filter::{not_modified_filter, to_304};
use pingora_core::protocols::http::v1::common::header_value_content_length;
use pingora_http::{RequestHeader, ResponseHeader};
use pingora_proxy::{MultiRangeInfo, RangeType, range_header_filter};

use crate::cache_age::RevalidationHeaders;
use crate::cache_budget::CACHE_EVICTION;
use crate::cache_policy::{
    compute_variance, decide_response_cacheability, request_may_be_served_from_cache,
};
use crate::http_policy::{RequestVars, request_authority};
use crate::server::{
    ProxyState, response_cache_lock, response_cache_predictor, response_cache_storage,
};

/// 🔒 Matches `pingora-proxy`'s `DEFAULT_MAX_CACHE_LOCK_RETRIES`.
const DEFAULT_MAX_CACHE_LOCK_RETRIES: usize = 2;

/// 📏 Matches `pingora-proxy`'s default multipart range ceiling.
const DEFAULT_MAX_MULTIPART_RANGES: Option<usize> = Some(200);

/// 🧭 Result of consulting the shared cache before dialing an H3 upstream.
pub(crate) enum H3CacheLookup {
    /// Fresh cache hit; answer directly without opening an upstream connection.
    Hit(Box<H3CacheDriver>),
    /// Uncached route/request, cache miss, or expired entry needing origin I/O.
    ProceedUpstream(Option<Box<H3CacheDriver>>),
}

/// 🧭 Outcome of offering an upstream response header to [`H3CacheDriver`].
pub(crate) enum UpstreamHeaderOutcome {
    /// Normal upstream flow (miss fill may be streaming into storage, or disabled).
    /// When `sanitized_header` is `Some`, it holds Pingora's header copy with
    /// `private="..."` / `no-cache="..."` fields already removed.
    Continue {
        sanitized_header: Option<Box<ResponseHeader>>,
        ignore_downstream_range: bool,
    },
    /// Origin answered `304 Not Modified` (revalidated) or a `5xx` covered by
    /// `stale-if-error`; serve the stored entry through the hit path instead.
    ServeCachedHit,
}

/// 🗄️ Per-request state wrapping one `pingora_cache::HttpCache` on HTTP/3.
pub(crate) struct H3CacheDriver {
    cache: HttpCache,
    ttl_secs: u64,
    cache_upstream: Option<HashBinary>,
    request_started: Option<Instant>,
    revalidation_headers: Option<RevalidationHeaders>,
    upstream_headers_mutated: bool,
    predict_too_large_probe: bool,
    size_tracked: bool,
    miss_streaming: bool,
    host: String,
    route_label: String,
    completed: bool,
    metrics_recorded: bool,
}

impl Drop for H3CacheDriver {
    fn drop(&mut self) {
        // 🔒 Release any unfinished write permit on early returns or task
        // cancellation so debug builds never trip `Dangling cache lock` and
        // aborted fills are never recorded as completed misses.
        if !self.completed && self.cache.enabled() {
            self.cache.disable(NoCacheReason::UpstreamError);
        }
        if !self.metrics_recorded {
            self.metrics_recorded = true;
            crate::server::record_cache_phase(self.cache.phase(), &self.host, &self.route_label);
        }
    }
}

/// 🗄️ Checks all H1/H2 admission gates and runs the shared cache lookup loop.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn prepare_and_lookup(
    state: &ProxyState,
    route_index: usize,
    proxy_index: usize,
    client_header: &RequestHeader,
    effective_uri: &str,
    verified_client_ip: &str,
    immediate_stream: bool,
    request_vars: &RequestVars,
) -> H3CacheLookup {
    // 🚨 Error-route fallback proxies never read or write the primary cache.
    if state
        .proxy_slot(proxy_index)
        .and_then(|slot| slot.error_route)
        .is_some()
    {
        return H3CacheLookup::ProceedUpstream(None);
    }

    let Some(proxy_config) = state.proxy_config_at(proxy_index) else {
        return H3CacheLookup::ProceedUpstream(None);
    };
    let Some((ttl_secs, max_size_bytes)) = proxy_config
        .cache
        .as_deref()
        .map(|cache| (cache.ttl_secs, cache.max_size_bytes))
    else {
        return H3CacheLookup::ProceedUpstream(None);
    };

    if !request_may_be_served_from_cache(&client_header.method, &client_header.headers) {
        return H3CacheLookup::ProceedUpstream(None);
    }

    // 📤 Downstream rate pacing bypasses the cache, matching `server.rs`.
    if state.config.limits.download_bytes_per_sec.is_some() {
        tracing::debug!("🗄️ H3 cache bypassed because this route has a downstream download limit");
        return H3CacheLookup::ProceedUpstream(None);
    }

    // 🔍 `replace_status` inspects pre-header response bytes before status selection.
    if !request_vars.status_replaces().is_empty() {
        tracing::debug!(
            "🗄️ H3 cache bypassed because replace_status requires pre-header body inspection"
        );
        return H3CacheLookup::ProceedUpstream(None);
    }

    // 🌊 Immediate-flush routes bypass storage before upstream selection.
    if immediate_stream || state.is_route_streaming(route_index) {
        return H3CacheLookup::ProceedUpstream(None);
    }

    let Some(route_scope) = state.cache_scopes.get(route_index) else {
        return H3CacheLookup::ProceedUpstream(None);
    };

    // 🧭 Dynamic dial templates join variance so one URL can hold distinct
    // entries per resolved upstream while purge by URL still reaches all of them.
    // Match `quic.rs`'s slot lookup so sibling branches on one route never mix.
    let cache_upstream = match state
        .proxy_slot(proxy_index)
        .and_then(|slot| slot.dynamic_dial.as_ref())
    {
        None => None,
        Some(dial_plan) => {
            let Some(upstream) =
                dial_plan.resolve(client_header, Some(verified_client_ip), request_vars)
            else {
                return H3CacheLookup::ProceedUpstream(None);
            };
            Some(crate::cache_key::upstream_digest(&upstream))
        }
    };

    let Some(eviction) = CACHE_EVICTION.get() else {
        return H3CacheLookup::ProceedUpstream(None);
    };

    let host = request_authority(client_header).to_string();
    let path_and_query = if effective_uri.is_empty() {
        "/"
    } else {
        effective_uri
    };
    let route_label = state
        .config
        .routes
        .get(route_index)
        .map(|route| route.path.clone())
        .unwrap_or_else(|| "-".to_string());

    let mut cache = HttpCache::new();
    cache.enable(
        response_cache_storage(),
        Some(eviction),
        Some(response_cache_predictor()),
        Some(response_cache_lock()),
        None,
    );
    cache.set_cache_key(CacheKey::new(
        crate::cache_key::primary(&route_scope, &host, path_and_query),
        "",
    ));
    // 📏 Must follow `enable`: `set_max_file_size_bytes` panics while disabled.
    cache.set_max_file_size_bytes(max_size_bytes.min(eviction.weight_limit()));

    let mut driver = Box::new(H3CacheDriver {
        cache,
        ttl_secs,
        cache_upstream,
        request_started: None,
        revalidation_headers: None,
        upstream_headers_mutated: false,
        predict_too_large_probe: false,
        size_tracked: true,
        miss_streaming: false,
        host,
        route_label,
        completed: false,
        metrics_recorded: false,
    });

    if !driver.cache.cacheable_prediction() {
        driver.cache.bypass();
        return H3CacheLookup::ProceedUpstream(Some(driver));
    }

    let mut cache_lock_retries = 0usize;
    loop {
        match driver.cache.cache_lookup().await {
            Ok(res) => {
                let mut hit_status_opt = None;
                if let Some((meta, handler)) = res {
                    let cache_key = driver.cache.cache_key();
                    if let Some(variance) = cache_key.variance_bin() {
                        if Some(variance) != meta.variance() {
                            tracing::warn!(
                                "⚠️ H3 cache variance mismatch, {variance:?}, {cache_key:?}"
                            );
                            driver.cache.disable(NoCacheReason::InternalError);
                            driver.size_tracked = false;
                            return H3CacheLookup::ProceedUpstream(Some(driver));
                        }
                    } else if let Some(variance) =
                        compute_variance(&meta, &client_header.headers, driver.cache_upstream)
                        && !driver.cache.cache_vary_lookup(variance, &meta)
                    {
                        continue;
                    }

                    let is_fresh = meta.is_fresh(SystemTime::now());
                    let hit_status = if is_fresh {
                        HitStatus::Fresh
                    } else {
                        HitStatus::Expired
                    };
                    hit_status_opt = Some(hit_status);
                    driver.cache.cache_found(meta, handler, hit_status);
                }

                if hit_status_opt.is_none_or(HitStatus::is_treated_as_miss) {
                    if !driver.cache.enabled() {
                        driver.size_tracked = false;
                        return H3CacheLookup::ProceedUpstream(Some(driver));
                    }
                    if driver.cache.is_cache_locked() {
                        let outcome = driver.cache.cache_lock_wait().await;
                        if driver.handle_lock_wait_outcome(outcome)
                            && !driver.lock_retry_limit_exceeded(&mut cache_lock_retries)
                        {
                            continue;
                        }
                        driver.size_tracked = false;
                        return H3CacheLookup::ProceedUpstream(Some(driver));
                    }
                    driver.cache.cache_miss();
                    return H3CacheLookup::ProceedUpstream(Some(driver));
                }

                let hit_status = hit_status_opt.unwrap_or(HitStatus::Expired);
                if hit_status.is_fresh() {
                    return H3CacheLookup::Hit(driver);
                }

                // 🔁 Expired entry: wait behind an active writer, or proceed upstream to revalidate.
                if driver.cache.is_cache_locked() {
                    let outcome = driver.cache.cache_lock_wait().await;
                    if driver.handle_lock_wait_outcome(outcome)
                        && !driver.lock_retry_limit_exceeded(&mut cache_lock_retries)
                    {
                        continue;
                    }
                    driver.size_tracked = false;
                }
                return H3CacheLookup::ProceedUpstream(Some(driver));
            }
            Err(error) => {
                driver.cache.cache_miss();
                tracing::warn!(%error, "⚠️ H3 cache lookup failed; proceeding as miss");
                return H3CacheLookup::ProceedUpstream(Some(driver));
            }
        }
    }
}

impl H3CacheDriver {
    fn handle_lock_wait_outcome(&mut self, outcome: LockWaitOutcome) -> bool {
        match outcome {
            LockWaitOutcome::Done
            | LockWaitOutcome::TransientError
            | LockWaitOutcome::AgeTimeout => true,
            LockWaitOutcome::Dangling => {
                tracing::warn!("⚠️ Dangling H3 cache lock");
                true
            }
            LockWaitOutcome::GiveUp => {
                self.cache.disable(NoCacheReason::CacheLockGiveUp);
                false
            }
            LockWaitOutcome::Abandoned { reason, .. } => {
                self.cache.disable(reason);
                false
            }
            LockWaitOutcome::WaitTimeout => {
                tracing::warn!("⚠️ H3 cache lock wait timed out");
                self.cache.disable(NoCacheReason::CacheLockTimeout);
                false
            }
        }
    }

    fn lock_retry_limit_exceeded(&mut self, retries: &mut usize) -> bool {
        *retries += 1;
        let max_retries = self
            .cache
            .cache_lock_max_retries()
            .unwrap_or(DEFAULT_MAX_CACHE_LOCK_RETRIES);
        if *retries <= max_retries {
            return false;
        }
        tracing::warn!("⚠️ H3 cache lock retry limit exceeded");
        self.cache.disable(NoCacheReason::CacheLockRetryLimit);
        true
    }

    /// 📤 Prepares the upstream request for caching or revalidation, mirroring
    /// `pingora-proxy`'s `proxy_h2.rs` right before `upstream_request_filter`.
    pub(crate) fn prepare_upstream_request(&mut self, up_req: &mut RequestHeader) {
        self.request_started = Some(Instant::now());
        self.revalidation_headers = None;
        self.upstream_headers_mutated = false;
        if self.cache.enabled() {
            pingora_cache::filters::upstream::request_filter(up_req, self.cache.maybe_cache_meta());
            self.upstream_headers_mutated = true;
        }
    }

    /// 🛡️ Whether `prepare_upstream_request` rewrote conditional, range, or HEAD
    /// fields so downstream must apply conditional and range filtering locally.
    pub(crate) fn upstream_headers_mutated(&self) -> bool {
        self.upstream_headers_mutated
    }

    /// 🌊 Whether a miss writer is actively accepting upstream body chunks.
    pub(crate) fn is_miss_streaming(&self) -> bool {
        self.miss_streaming
    }

    /// 🧹 Releases any write lock when switching to a `handle_errors` proxy.
    pub(crate) fn disable_for_error_route(&mut self) {
        if self.cache.enabled() {
            self.cache.disable(NoCacheReason::DeclinedToUpstream);
        }
        self.size_tracked = false;
        self.miss_streaming = false;
    }

    /// 🛟 Handles a failed upstream attempt before response headers are sent.
    /// Returns `true` when a stale cached copy may be served instead.
    pub(crate) fn on_upstream_error(&mut self) -> bool {
        if self.cache.can_serve_stale_error() {
            self.cache.release_write_lock(NoCacheReason::UpstreamError);
            self.size_tracked = false;
            self.miss_streaming = false;
            return true;
        }
        if self.cache.enabled() {
            self.cache.disable(NoCacheReason::UpstreamError);
        }
        self.size_tracked = false;
        self.miss_streaming = false;
        false
    }

    /// 📥 Evaluates the upstream response header (with `Connection`-nominated
    /// fields already removed) against cache policy, revalidation, and stale-if-error.
    pub(crate) async fn on_upstream_response_header(
        &mut self,
        client_header: &RequestHeader,
        upstream_resp: &ResponseHeader,
        end_stream: bool,
    ) -> UpstreamHeaderOutcome {
        // 1. Revalidation (`304 Not Modified`) and `stale-if-error` (`5xx`).
        if self.cache.enabled() {
            if upstream_resp.status == StatusCode::NOT_MODIFIED {
                if self.cache.maybe_cache_meta().is_some() {
                    let reval = RevalidationHeaders::from_response(upstream_resp);
                    self.revalidation_headers = Some(reval);
                    let merged = self.cache.revalidate_merge_header(upstream_resp);
                    match decide_response_cacheability(
                        &merged,
                        self.ttl_secs,
                        self.request_started,
                        self.revalidation_headers.as_ref(),
                    ) {
                        RespCacheable::Cacheable(mut meta) => {
                            if let Some(old_variance) =
                                self.cache.maybe_cache_meta().and_then(|old| old.variance())
                            {
                                meta.set_variance(old_variance);
                            }
                            if let Err(error) = self.cache.revalidate_cache_meta(meta).await {
                                tracing::warn!(
                                    %error,
                                    "⚠️ H3 revalidate_cache_meta failed; serving validated entry"
                                );
                            }
                        }
                        RespCacheable::Uncacheable(reason) => {
                            self.cache.response_became_uncacheable(reason);
                            self.cache.revalidate_uncacheable(merged, reason);
                        }
                    }
                    self.size_tracked = false;
                    return UpstreamHeaderOutcome::ServeCachedHit;
                }
                let reason = NoCacheReason::Custom("304 on miss");
                self.cache.response_became_uncacheable(reason);
                self.cache.disable(reason);
                self.size_tracked = false;
                return UpstreamHeaderOutcome::Continue {
                    sanitized_header: None,
                    ignore_downstream_range: false,
                };
            }
            if upstream_resp.status.is_server_error() && self.cache.can_serve_stale_error() {
                self.cache.release_write_lock(NoCacheReason::UpstreamError);
                self.size_tracked = false;
                return UpstreamHeaderOutcome::ServeCachedHit;
            }
        }

        if !self.cache.enabled() && !self.cache.bypassing() {
            return UpstreamHeaderOutcome::Continue {
                sanitized_header: None,
                ignore_downstream_range: false,
            };
        }

        let mut ignore_downstream_range = false;
        let mut sanitized_header = None;

        // 2. Normal cache admission or predictor-bypass re-admission.
        match decide_response_cacheability(
            upstream_resp,
            self.ttl_secs,
            self.request_started,
            self.revalidation_headers.as_ref(),
        ) {
            RespCacheable::Cacheable(meta) => {
                let mut fill_cache = true;
                if self.cache.bypassing() {
                    let bypassed_over_size = match self.cache.predicted_uncacheable_reason() {
                        Some(reason) => reason == NoCacheReason::ResponseTooLarge,
                        None => true,
                    };
                    if bypassed_over_size
                        && self.cache.max_file_size_bytes().is_some()
                        && !meta.headers().contains_key(http::header::CONTENT_LENGTH)
                    {
                        self.cache.disable(NoCacheReason::PredictedResponseTooLarge);
                        self.predict_too_large_probe = true;
                        self.size_tracked = false;
                        return UpstreamHeaderOutcome::Continue {
                            sanitized_header: None,
                            ignore_downstream_range: false,
                        };
                    }

                    self.cache.response_became_cacheable();
                    if client_header.method == http::Method::GET
                        && meta.response_header().status == StatusCode::OK
                    {
                        self.cache.cache_miss();
                        if !self.cache.enabled() {
                            fill_cache = false;
                        }
                    } else {
                        fill_cache = false;
                        self.cache.disable(NoCacheReason::Deferred);
                    }
                }

                if self.cache.enabled()
                    && let Some(max_file_size) = self.cache.max_file_size_bytes()
                    && let Some(content_length) = header_value_content_length(
                        meta.headers().get(http::header::CONTENT_LENGTH),
                    )
                    && content_length > max_file_size
                {
                    fill_cache = false;
                    self.cache
                        .response_became_uncacheable(NoCacheReason::ResponseTooLarge);
                    self.cache.disable(NoCacheReason::ResponseTooLarge);
                    self.size_tracked = false;
                    ignore_downstream_range = true;
                }

                if fill_cache && self.cache.enabled() {
                    sanitized_header = Some(Box::new(meta.response_header_copy()));
                    let variance =
                        compute_variance(&meta, &client_header.headers, self.cache_upstream);
                    self.cache.set_cache_meta(meta);
                    self.cache.update_variance(variance);
                    match self.cache.set_miss_handler().await {
                        Ok(()) => {
                            self.miss_streaming = self.cache.miss_handler().is_some();
                            if end_stream {
                                if let Some(handler) = self.cache.miss_handler()
                                    && let Err(error) = handler.write_body(Bytes::new(), true).await
                                {
                                    tracing::warn!(
                                        %error,
                                        "⚠️ H3 cache miss empty-body write failed"
                                    );
                                    self.cache.disable(NoCacheReason::StorageError);
                                    self.miss_streaming = false;
                                    self.size_tracked = false;
                                }
                                if self.miss_streaming {
                                    self.finish_miss_best_effort().await;
                                }
                            }
                        }
                        Err(error) => {
                            tracing::warn!(
                                %error,
                                "⚠️ H3 cache set_miss_handler failed; streaming uncached"
                            );
                            self.cache.disable(NoCacheReason::StorageError);
                            self.miss_streaming = false;
                            self.size_tracked = false;
                        }
                    }
                }
            }
            RespCacheable::Uncacheable(reason) => {
                if !self.cache.bypassing() {
                    self.cache.response_became_uncacheable(reason);
                }
                self.cache.disable(reason);
                self.size_tracked = false;
            }
        }

        UpstreamHeaderOutcome::Continue {
            sanitized_header,
            ignore_downstream_range,
        }
    }

    /// 🌊 Feeds one raw (post-`response_buffers`, pre-range, pre-replace, pre-encode)
    /// response body chunk into the cache miss writer and size tracker.
    ///
    /// Exceeding `max_file_size_bytes` mid-stream disables caching for this
    /// response and lets the client continue receiving the uncached stream.
    pub(crate) async fn on_upstream_body_chunk(&mut self, chunk: &Bytes) {
        if self.predict_too_large_probe {
            let _ = self.cache.track_body_bytes_for_max_file_size(chunk.len());
            return;
        }
        if !self.cache.enabled() || !self.miss_streaming {
            return;
        }
        if self.size_tracked && !self.cache.track_body_bytes_for_max_file_size(chunk.len()) {
            tracing::debug!(
                "📏 H3 response exceeded cache max_size mid-stream; continuing uncached"
            );
            self.cache
                .response_became_uncacheable(NoCacheReason::ResponseTooLarge);
            self.cache.disable(NoCacheReason::ResponseTooLarge);
            self.size_tracked = false;
            self.miss_streaming = false;
            return;
        }
        if let Some(handler) = self.cache.miss_handler()
            && let Err(error) = handler.write_body(chunk.clone(), false).await
        {
            tracing::warn!(%error, "⚠️ H3 cache miss write failed; continuing uncached");
            self.cache.disable(NoCacheReason::StorageError);
            self.size_tracked = false;
            self.miss_streaming = false;
        }
    }

    /// 🏁 Commits a cleanly completed miss, or discards an incomplete stream so
    /// truncated bodies are never stored.
    pub(crate) async fn on_upstream_eof(&mut self, clean: bool) {
        if self.predict_too_large_probe {
            if clean && !self.cache.exceeded_max_file_size() {
                self.cache.response_became_cacheable();
            }
            self.predict_too_large_probe = false;
        }
        if !self.cache.enabled() || !self.miss_streaming {
            return;
        }
        if !clean {
            self.cache.disable(NoCacheReason::UpstreamError);
            self.miss_streaming = false;
            self.size_tracked = false;
            return;
        }
        if let Some(handler) = self.cache.miss_handler()
            && let Err(error) = handler.write_body(Bytes::new(), true).await
        {
            tracing::warn!(%error, "⚠️ H3 cache miss final write failed");
            self.cache.disable(NoCacheReason::StorageError);
            self.miss_streaming = false;
            self.size_tracked = false;
            return;
        }
        self.finish_miss_best_effort().await;
    }

    async fn finish_miss_best_effort(&mut self) {
        self.miss_streaming = false;
        self.size_tracked = false;
        if let Err(error) = self.cache.finish_miss_handler().await {
            tracing::warn!(%error, "⚠️ H3 finish_miss_handler failed");
            self.cache.disable(NoCacheReason::StorageError);
        }
        self.completed = true;
    }

    /// 🧾 Builds the `ResponseHeader` for a cache hit (or revalidated / stale hit),
    /// matching `pingora-proxy`'s `cache_hit_header` and applying `RevalidationHeaders`.
    pub(crate) fn hit_response_header(&self) -> ResponseHeader {
        let mut header = self.cache.cache_meta().response_header_copy();
        if !self.cache.upstream_used() {
            let age = self.cache.cache_meta().age().as_secs();
            let _ = header.insert_header(http::header::AGE, age);
        }
        if let Some(reval) = &self.revalidation_headers {
            reval.apply_to(&mut header);
        }
        header.set_version(http::Version::HTTP_11);
        header
    }

    /// Whether the underlying cache hit reader supports random-access byte seeking.
    pub(crate) fn can_seek_hit(&mut self) -> bool {
        self.cache.hit_handler().can_seek()
    }

    /// Whether the underlying cache hit reader supports multipart seeking.
    pub(crate) fn can_seek_hit_multipart(&mut self) -> bool {
        self.cache.hit_handler().can_seek_multipart()
    }

    /// Seeks the hit reader for a single byte range.
    pub(crate) fn seek_hit(&mut self, range: &Range<usize>) -> pingora_core::Result<()> {
        self.cache.hit_handler().seek(range.start, Some(range.end))
    }

    /// Seeks the hit reader for the next multipart byte range.
    pub(crate) fn seek_hit_multipart(&mut self, range: &Range<usize>) -> pingora_core::Result<()> {
        self.cache
            .hit_handler()
            .seek_multipart(range.start, Some(range.end))
    }

    /// Reads the next chunk from the hit reader.
    pub(crate) async fn read_hit_chunk(&mut self) -> pingora_core::Result<Option<Bytes>> {
        self.cache.hit_handler().read_body().await
    }

    /// Closes the hit reader once all bytes have been read.
    pub(crate) async fn finish_hit(&mut self) {
        if let Err(error) = self.cache.finish_hit_handler().await {
            tracing::warn!(%error, "⚠️ H3 finish_hit_handler failed");
        }
        self.completed = true;
    }
}

/// 🧾 Evaluates downstream conditional (`304`) and byte-range (`206`/`416`) headers
/// against `response`, returning `(header_only, range_plan)`.
pub(crate) fn apply_conditional_and_range(
    client_header: &RequestHeader,
    response: &mut ResponseHeader,
    allow_range: bool,
) -> (bool, RangePlan) {
    let original_length = response
        .headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let not_modified = not_modified_filter(client_header, response);
    if not_modified {
        to_304(response);
    }
    let range_type = if !not_modified && allow_range {
        range_header_filter(client_header, response, DEFAULT_MAX_MULTIPART_RANGES)
    } else {
        RangeType::None
    };
    let header_only = not_modified
        || client_header.method == http::Method::HEAD
        || matches!(range_type, RangeType::Invalid);
    (header_only, RangePlan::new(range_type, original_length))
}

/// 📐 Streaming byte-range slicer for H3 cache hits and `upstream_headers_mutated` misses.
pub(crate) struct RangePlan {
    range: RangeType,
    current: usize,
    multipart_idx: usize,
    original_length: usize,
    content_type: Option<String>,
    seek_multipart_idx: Option<usize>,
    done: bool,
}

impl RangePlan {
    pub(crate) fn new(range: RangeType, original_length: usize) -> Self {
        let content_type = match &range {
            RangeType::Multi(info) => info.content_type.clone(),
            _ => None,
        };
        Self {
            range,
            current: 0,
            multipart_idx: 0,
            original_length,
            content_type,
            seek_multipart_idx: None,
            done: false,
        }
    }

    /// Disables streaming slicing after a hit handler has already seeked a single range.
    pub(crate) fn clear_after_single_seek(&mut self) {
        self.range = RangeType::None;
    }

    pub(crate) fn single_range(&self) -> Option<&Range<usize>> {
        match &self.range {
            RangeType::Single(range) => Some(range),
            _ => None,
        }
    }

    pub(crate) fn is_multipart(&self) -> bool {
        matches!(self.range, RangeType::Multi(_))
    }

    pub(crate) fn next_multipart_range(&mut self) -> Option<Range<usize>> {
        let RangeType::Multi(info) = &self.range else {
            return None;
        };
        let next = self.seek_multipart_idx.map_or(0, |idx| idx + 1);
        let range = info.ranges.get(next).cloned()?;
        self.seek_multipart_idx = Some(next);
        self.current = range.start;
        Some(range)
    }

    pub(crate) fn should_seek_multipart_again(&self) -> bool {
        let RangeType::Multi(info) = &self.range else {
            return false;
        };
        self.seek_multipart_idx
            .is_some_and(|idx| idx + 1 < info.ranges.len())
    }

    /// Builds the RFC 9110 `multipart/byteranges` header for a seeked part.
    pub(crate) fn multipart_header_for(&self, range: &Range<usize>) -> Option<Bytes> {
        let RangeType::Multi(info) = &self.range else {
            return None;
        };
        Some(Bytes::from(multipart_part_header(
            info,
            range,
            self.original_length,
            self.content_type.as_deref(),
        )))
    }

    /// Slices one incoming chunk according to the active byte-range plan.
    pub(crate) fn filter_chunk(&mut self, data: Bytes) -> Option<Bytes> {
        match &self.range {
            RangeType::None => Some(data),
            RangeType::Invalid => None,
            RangeType::Single(range) => {
                let current = self.current;
                self.current += data.len();
                slice_for_range(range, current, data)
            }
            RangeType::Multi(info) => {
                let current = self.current;
                let data_len = data.len();
                self.current += data_len;
                if self.multipart_idx >= info.ranges.len() {
                    return None;
                }
                let mut out = BytesMut::new();
                while self.multipart_idx < info.ranges.len() {
                    let range = &info.ranges[self.multipart_idx];
                    if range.start >= current + data_len {
                        break;
                    }
                    if let Some(sliced) = slice_for_range(range, current, data.clone()) {
                        if range.start >= current && range.start < current + data_len {
                            out.extend_from_slice(&multipart_part_header(
                                info,
                                range,
                                self.original_length,
                                self.content_type.as_deref(),
                            ));
                        }
                        out.extend_from_slice(&sliced);
                        if range.end > current && range.end <= current + data_len {
                            self.multipart_idx += 1;
                            if self.multipart_idx == info.ranges.len() {
                                out.extend_from_slice(
                                    format!("\r\n--{}--\r\n", info.boundary).as_bytes(),
                                );
                                self.done = true;
                            }
                        } else {
                            break;
                        }
                    } else {
                        self.multipart_idx += 1;
                    }
                }
                (!out.is_empty()).then(|| out.freeze())
            }
        }
    }

    /// Emits the closing multipart boundary if the final part ended before EOF.
    pub(crate) fn finish(&mut self) -> Option<Bytes> {
        if self.done {
            return None;
        }
        self.done = true;
        if let RangeType::Multi(info) = &self.range {
            Some(Bytes::from(format!("\r\n--{}--\r\n", info.boundary)))
        } else {
            None
        }
    }
}

fn slice_for_range(range: &Range<usize>, current: usize, data: Bytes) -> Option<Bytes> {
    if current + data.len() <= range.start || current >= range.end {
        return None;
    }
    if current >= range.start && current + data.len() <= range.end {
        return Some(data);
    }
    let slice_start = range.start.saturating_sub(current);
    let slice_end = data.len().min(range.end - current);
    Some(data.slice(slice_start..slice_end))
}

fn multipart_part_header(
    info: &MultiRangeInfo,
    range: &Range<usize>,
    total: usize,
    content_type: Option<&str>,
) -> Vec<u8> {
    let ct = content_type.map_or(String::new(), |ct| format!("Content-Type: {ct}\r\n"));
    format!(
        "\r\n--{}\r\n{ct}Content-Range: bytes {}-{}/{total}\r\n\r\n",
        info.boundary,
        range.start,
        range.end - 1,
    )
    .into_bytes()
}
