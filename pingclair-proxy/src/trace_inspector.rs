// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔬 Request and response inspector (`trace` directive, #363).
//!
//! Masking of sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, API
//! keys, and `Referer` query strings) and URL query secrets comes from
//! `LogHeaders` and `RedactedTarget`'s `Debug` implementations, not from
//! ad-hoc filtering inside this module. Body capture is opt-in and capped at
//! the configured prefix limit so streams pass through without buffering.

use pingclair_core::config::{ErrorRouteConfig, HandlerConfig, TraceConfig, TraceLevel};
use pingclair_runtime::access_log::LogHeaders;
use pingclair_runtime::redaction::RedactedTarget;
use std::fmt;
use std::net::IpAddr;

/// 📏 Bounded prefix recorder that retains at most `limit` bytes of a stream.
#[derive(Clone)]
pub(crate) struct BoundedBodyPrefix {
    buf: Vec<u8>,
    limit: usize,
    total_bytes: u64,
}

impl BoundedBodyPrefix {
    /// 📏 Creates a prefix recorder with a hard byte ceiling.
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            buf: Vec::with_capacity(limit.min(1024)),
            limit,
            total_bytes: 0,
        }
    }

    /// 🌊 Appends up to the remaining prefix budget while counting all bytes.
    pub(crate) fn record_chunk(&mut self, chunk: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);
        let remaining = self.limit.saturating_sub(self.buf.len());
        if remaining > 0 {
            let take = remaining.min(chunk.len());
            self.buf.extend_from_slice(&chunk[..take]);
        }
    }

    /// 🪟 Raises the capture ceiling when another `trace` handler asks for more bytes.
    pub(crate) fn raise_limit(&mut self, limit: usize) {
        if limit > self.limit {
            self.limit = limit;
        }
    }

    /// 🎯 Borrows a slice capped to a single `trace` handler's configured limit.
    pub(crate) fn view(&self, limit: usize) -> BoundedBodyView<'_> {
        let len = self.buf.len().min(limit);
        BoundedBodyView {
            bytes: &self.buf[..len],
            total_bytes: self.total_bytes,
            truncated: self.total_bytes > len as u64,
        }
    }
}

/// 🔍 Masked/escaped `Debug` view of a bounded body prefix.
pub(crate) struct BoundedBodyView<'a> {
    bytes: &'a [u8],
    total_bytes: u64,
    truncated: bool,
}

impl fmt::Debug for BoundedBodyView<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = String::from_utf8_lossy(self.bytes);
        formatter
            .debug_struct("BoundedBody")
            .field("prefix", &text.as_ref())
            .field("captured_bytes", &self.bytes.len())
            .field("total_bytes", &self.total_bytes)
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// 🔬 Per-request inspector state shared across H1/H2 (`RequestContext`) and H3 (`emit`).
///
/// Leaves all fields empty until a matching `trace` handler runs, keeping
/// untraced traffic free of allocations.
#[derive(Default)]
pub(crate) struct TraceCapture {
    specs: Vec<TraceConfig>,
    req_body: Option<BoundedBodyPrefix>,
    resp_body: Option<BoundedBodyPrefix>,
}

impl TraceCapture {
    /// 🔬 Arms the inspector for one matching `trace` handler.
    pub(crate) fn arm(&mut self, config: &TraceConfig) {
        self.specs.push(config.clone());
        if config.body_bytes > 0 {
            self.preallocate_request_body(config.body_bytes);
            match &mut self.resp_body {
                Some(existing) => existing.raise_limit(config.body_bytes),
                None => self.resp_body = Some(BoundedBodyPrefix::new(config.body_bytes)),
            }
        }
    }

    /// 📥 Pre-reserves the bounded incoming request-body prefix buffer without arming
    /// any `trace` emission, so local H1/H2 handlers that drain the body before route
    /// execution still preserve the prefix when a matching `trace` handler runs later.
    pub(crate) fn preallocate_request_body(&mut self, limit: usize) {
        if limit == 0 {
            return;
        }
        match &mut self.req_body {
            Some(existing) => existing.raise_limit(limit),
            None => self.req_body = Some(BoundedBodyPrefix::new(limit)),
        }
    }

    /// 🔎 Whether at least one `trace` handler matched this request.
    pub(crate) fn is_armed(&self) -> bool {
        !self.specs.is_empty()
    }

    /// 📥 Records a chunk of the incoming request body up to the configured limit.
    pub(crate) fn record_request_chunk(&mut self, chunk: &[u8]) {
        if let Some(prefix) = &mut self.req_body {
            prefix.record_chunk(chunk);
        }
    }

    /// 📤 Records a chunk of the outgoing response body up to the configured limit.
    pub(crate) fn record_response_chunk(&mut self, chunk: &[u8]) {
        if let Some(prefix) = &mut self.resp_body {
            prefix.record_chunk(chunk);
        }
    }

    /// 📝 Emits structured trace logs for every armed `trace` handler on H1/H2.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn emit(
        &self,
        request_id: &str,
        protocol: &str,
        client_ip: IpAddr,
        method: &str,
        host: &str,
        raw_target: &str,
        req_headers: &http::HeaderMap,
        resp_headers: Option<&http::HeaderMap>,
        status: u16,
        response_bytes: u64,
        duration_ms: f64,
    ) {
        emit_trace_records(
            &self.specs,
            request_id,
            protocol,
            client_ip,
            method,
            host,
            raw_target,
            req_headers,
            resp_headers,
            status,
            response_bytes,
            duration_ms,
            self.req_body.as_ref(),
            self.resp_body.as_ref(),
        );
    }
}

/// 📝 Emits structured trace logs using shared type-level `Debug` masking across transports.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_trace_records(
    specs: &[TraceConfig],
    request_id: &str,
    protocol: &str,
    client_ip: IpAddr,
    method: &str,
    host: &str,
    raw_target: &str,
    req_headers: &http::HeaderMap,
    resp_headers: Option<&http::HeaderMap>,
    status: u16,
    response_bytes: u64,
    duration_ms: f64,
    req_body: Option<&BoundedBodyPrefix>,
    resp_body: Option<&BoundedBodyPrefix>,
) {
    let logged_target = RedactedTarget::new(raw_target);
    let logged_req_headers = LogHeaders::new(req_headers);
    let logged_resp_headers = resp_headers.map(LogHeaders::new);

    for spec in specs {
        let tag = spec.tag.as_deref().unwrap_or("-");
        let req_prefix = (spec.body_bytes > 0)
            .then(|| req_body.map(|body| body.view(spec.body_bytes)))
            .flatten();
        let resp_prefix = (spec.body_bytes > 0)
            .then(|| resp_body.map(|body| body.view(spec.body_bytes)))
            .flatten();

        macro_rules! emit_at {
            ($macro_name:ident) => {
                if spec.body_bytes > 0 {
                    tracing::$macro_name!(
                        target: "http.handlers.trace",
                        tag = tag,
                        request_id = request_id,
                        protocol = protocol,
                        client_ip = %client_ip,
                        method = method,
                        host = host,
                        uri = ?logged_target,
                        request_headers = ?logged_req_headers,
                        status = status,
                        response_bytes = response_bytes,
                        duration_ms = duration_ms,
                        response_headers = ?logged_resp_headers,
                        request_body = ?req_prefix,
                        response_body = ?resp_prefix,
                        "🔬 Traced request/response"
                    );
                } else {
                    tracing::$macro_name!(
                        target: "http.handlers.trace",
                        tag = tag,
                        request_id = request_id,
                        protocol = protocol,
                        client_ip = %client_ip,
                        method = method,
                        host = host,
                        uri = ?logged_target,
                        request_headers = ?logged_req_headers,
                        status = status,
                        response_bytes = response_bytes,
                        duration_ms = duration_ms,
                        response_headers = ?logged_resp_headers,
                        "🔬 Traced request/response"
                    );
                }
            };
        }

        match spec.level {
            TraceLevel::Trace => emit_at!(trace),
            TraceLevel::Debug => emit_at!(debug),
            TraceLevel::Info => emit_at!(info),
            TraceLevel::Warn => emit_at!(warn),
            TraceLevel::Error => emit_at!(error),
        }
    }
}

/// 🔎 Returns the largest `body` prefix limit declared by any `HandlerConfig::Trace` inside `handler`.
pub(crate) fn max_trace_body_in_handler(handler: &HandlerConfig) -> usize {
    match handler {
        HandlerConfig::Trace(trace) => trace.body_bytes,
        HandlerConfig::Pipeline { handlers }
        | HandlerConfig::FirstMatch { handlers }
        | HandlerConfig::HandlePath { handlers, .. } => handlers
            .iter()
            .map(|element| max_trace_body_in_handler(&element.handler))
            .max()
            .unwrap_or(0),
        HandlerConfig::HandleErrors { errors } => errors
            .values()
            .flat_map(|handlers| handlers.iter())
            .map(max_trace_body_in_handler)
            .max()
            .unwrap_or(0),
        HandlerConfig::TryFiles {
            fallback: Some(fallback),
            ..
        } => max_trace_body_in_handler(fallback),
        _ => 0,
    }
}

/// 🔎 Returns the largest `body` prefix limit across site `handle_errors` routes.
pub(crate) fn max_trace_body_in_error_routes(error_routes: &[ErrorRouteConfig]) -> usize {
    error_routes
        .iter()
        .flat_map(|route| route.handlers.iter())
        .map(|element| max_trace_body_in_handler(&element.handler))
        .max()
        .unwrap_or(0)
}

/// 🔎 Returns the largest `body` prefix limit reachable for a local route or its error routes.
pub(crate) fn max_trace_body_for_route(
    handler: &HandlerConfig,
    error_routes: &[ErrorRouteConfig],
) -> usize {
    max_trace_body_in_handler(handler).max(max_trace_body_in_error_routes(error_routes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_body_prefix_caps_capture_and_reports_truncation() {
        let mut prefix = BoundedBodyPrefix::new(10);
        prefix.record_chunk(b"hello ");
        prefix.record_chunk(b"world from pingclair");
        let view = prefix.view(10);
        let debug = format!("{view:?}");
        assert!(debug.contains("hello worl"), "{debug}");
        assert!(debug.contains("captured_bytes: 10"), "{debug}");
        assert!(debug.contains("total_bytes: 26"), "{debug}");
        assert!(debug.contains("truncated: true"), "{debug}");
        assert!(!debug.contains("pingclair"), "{debug}");
    }
}
