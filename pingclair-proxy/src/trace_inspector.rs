// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔬 Request and response inspector (`trace` directive, #363).
//!
//! Masking of sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, API
//! keys, JWT headers, and `Referer` query strings) and URL query secrets comes
//! from `LogHeaders::to_json_string` and `redact_target`, not from ad-hoc
//! filtering inside this module. Body capture is opt-in and capped at the
//! configured prefix limit so streams pass through without buffering.

use pingclair_core::config::{ErrorRouteConfig, HandlerConfig, TraceConfig, TraceLevel};
use pingclair_runtime::access_log::LogHeaders;
use pingclair_runtime::redaction::redact_target;
use std::borrow::Cow;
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

/// 🔍 Structured view of a bounded body prefix emitted as typed tracing fields.
pub(crate) struct BoundedBodyView<'a> {
    bytes: &'a [u8],
    total_bytes: u64,
    truncated: bool,
}

impl<'a> BoundedBodyView<'a> {
    fn prefix_text(&self) -> Cow<'a, str> {
        String::from_utf8_lossy(self.bytes)
    }

    fn captured_bytes(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    fn truncated(&self) -> bool {
        self.truncated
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

/// 📝 Emits structured trace logs with plain redacted strings and typed body fields across transports.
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
    if specs.is_empty() {
        return;
    }
    let logged_target = redact_target(raw_target);
    let logged_req_headers = LogHeaders::new(req_headers).to_json_string();
    let logged_resp_headers = resp_headers.map(|headers| LogHeaders::new(headers).to_json_string());

    for spec in specs {
        let tag = spec.tag.as_deref().unwrap_or("-");
        let req_prefix = (spec.body_bytes > 0)
            .then(|| req_body.map(|body| body.view(spec.body_bytes)))
            .flatten();
        let resp_prefix = (spec.body_bytes > 0)
            .then(|| resp_body.map(|body| body.view(spec.body_bytes)))
            .flatten();
        let req_prefix_text = req_prefix.as_ref().map(BoundedBodyView::prefix_text);
        let resp_prefix_text = resp_prefix.as_ref().map(BoundedBodyView::prefix_text);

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
                        uri = logged_target.as_ref(),
                        request_headers = logged_req_headers.as_str(),
                        status = status,
                        response_bytes = response_bytes,
                        duration_ms = duration_ms,
                        response_headers = logged_resp_headers.as_deref(),
                        request_body_prefix = req_prefix_text.as_deref(),
                        request_body_captured_bytes = req_prefix.as_ref().map(BoundedBodyView::captured_bytes),
                        request_body_total_bytes = req_prefix.as_ref().map(BoundedBodyView::total_bytes),
                        request_body_truncated = req_prefix.as_ref().map(BoundedBodyView::truncated),
                        response_body_prefix = resp_prefix_text.as_deref(),
                        response_body_captured_bytes = resp_prefix.as_ref().map(BoundedBodyView::captured_bytes),
                        response_body_total_bytes = resp_prefix.as_ref().map(BoundedBodyView::total_bytes),
                        response_body_truncated = resp_prefix.as_ref().map(BoundedBodyView::truncated),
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
                        uri = logged_target.as_ref(),
                        request_headers = logged_req_headers.as_str(),
                        status = status,
                        response_bytes = response_bytes,
                        duration_ms = duration_ms,
                        response_headers = logged_resp_headers.as_deref(),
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
        assert_eq!(view.prefix_text().as_ref(), "hello worl");
        assert_eq!(view.captured_bytes(), 10);
        assert_eq!(view.total_bytes(), 26);
        assert!(view.truncated());
        assert!(!view.prefix_text().contains("pingclair"));
    }

    #[test]
    fn emit_trace_records_writes_structured_typed_fields_with_redaction() {
        use std::sync::{Arc, Mutex};
        use tracing::field::{Field, Visit};

        #[derive(Default)]
        struct Collector(serde_json::Map<String, serde_json::Value>);

        impl Visit for Collector {
            fn record_str(&mut self, field: &Field, value: &str) {
                self.0
                    .insert(field.name().into(), serde_json::Value::from(value));
            }
            fn record_u64(&mut self, field: &Field, value: u64) {
                self.0
                    .insert(field.name().into(), serde_json::Value::from(value));
            }
            fn record_bool(&mut self, field: &Field, value: bool) {
                self.0
                    .insert(field.name().into(), serde_json::Value::from(value));
            }
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                self.0.insert(
                    field.name().into(),
                    serde_json::Value::from(format!("{value:?}")),
                );
            }
        }

        struct TestSub(Arc<Mutex<Vec<serde_json::Map<String, serde_json::Value>>>>);

        impl tracing::Subscriber for TestSub {
            fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
                meta.target() == "http.handlers.trace"
            }
            fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
            fn event(&self, event: &tracing::Event<'_>) {
                let mut collector = Collector::default();
                event.record(&mut collector);
                self.0.lock().unwrap().push(collector.0);
            }
            fn enter(&self, _: &tracing::span::Id) {}
            fn exit(&self, _: &tracing::span::Id) {}
        }

        let captured = Arc::new(Mutex::new(Vec::new()));
        let subscriber = TestSub(Arc::clone(&captured));
        let mut req_headers = http::HeaderMap::new();
        req_headers.insert("authorization", "Bearer super-secret".parse().unwrap());
        req_headers.insert("cookie", "sid=secret".parse().unwrap());
        req_headers.insert("cf-access-jwt-assertion", "eyJ.secret.jwt".parse().unwrap());
        req_headers.insert("x-trace-ok", "visible".parse().unwrap());
        let mut resp_headers = http::HeaderMap::new();
        resp_headers.insert("set-cookie", "s=secret".parse().unwrap());

        let mut resp_body = BoundedBodyPrefix::new(12);
        resp_body.record_chunk(b"HEAD-12-BYTE-AND-TAIL");

        tracing::subscriber::with_default(subscriber, || {
            emit_trace_records(
                &[TraceConfig {
                    tag: Some("unit".into()),
                    level: TraceLevel::Info,
                    body_bytes: 12,
                }],
                "req-1",
                "HTTP/1.1",
                "127.0.0.1".parse().unwrap(),
                "GET",
                "example.test",
                "/inspect/data?api_key=rawkey&ok=1",
                &req_headers,
                Some(&resp_headers),
                200,
                21,
                1.5,
                None,
                Some(&resp_body),
            );
        });

        let events = captured.lock().unwrap();
        assert_eq!(events.len(), 1);
        let fields = &events[0];
        assert_eq!(fields["uri"], "/inspect/data?api_key=REDACTED&ok=1");
        let parsed_req: serde_json::Value =
            serde_json::from_str(fields["request_headers"].as_str().unwrap()).unwrap();
        assert_eq!(parsed_req["authorization"], "REDACTED");
        assert_eq!(parsed_req["cookie"], "REDACTED");
        assert_eq!(parsed_req["cf-access-jwt-assertion"], "REDACTED");
        assert_eq!(parsed_req["x-trace-ok"], "visible");
        let parsed_resp: serde_json::Value =
            serde_json::from_str(fields["response_headers"].as_str().unwrap()).unwrap();
        assert_eq!(parsed_resp["set-cookie"], "REDACTED");
        assert!(!fields.contains_key("request_body_prefix"));
        assert_eq!(fields["response_body_prefix"], "HEAD-12-BYTE");
        assert_eq!(fields["response_body_captured_bytes"], 12);
        assert_eq!(fields["response_body_total_bytes"], 21);
        assert_eq!(fields["response_body_truncated"], true);
    }
}
