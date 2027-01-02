// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🪵 `format transform` access logs and `trace` request/response inspector parity over HTTP/3 (#363).

use super::*;
use std::fmt::Write as _;
use std::sync::{Mutex, OnceLock};
use tracing::field::{Field, Visit};
use tracing::span;

static TRACE_CAPTURE: OnceLock<Mutex<Vec<CapturedTraceEvent>>> = OnceLock::new();

#[derive(Clone, Debug)]
struct CapturedTraceEvent {
    target: String,
    level: tracing::Level,
    fields: String,
}

struct TraceRecorderSubscriber;

struct FieldCollector<'a>(&'a mut String);

impl Visit for FieldCollector<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if !self.0.is_empty() {
            self.0.push_str("; ");
        }
        let _ = write!(self.0, "{}={:?}", field.name(), value);
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if !self.0.is_empty() {
            self.0.push_str("; ");
        }
        let _ = write!(self.0, "{}={}", field.name(), value);
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        if !self.0.is_empty() {
            self.0.push_str("; ");
        }
        let _ = write!(self.0, "{}={}", field.name(), value);
    }
}

impl tracing::Subscriber for TraceRecorderSubscriber {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target() == "http.handlers.trace"
    }

    fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }

    fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}

    fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        if event.metadata().target() != "http.handlers.trace" {
            return;
        }
        let mut rendered = String::new();
        event.record(&mut FieldCollector(&mut rendered));
        let store = TRACE_CAPTURE.get_or_init(|| Mutex::new(Vec::new()));
        store.lock().unwrap().push(CapturedTraceEvent {
            target: event.metadata().target().to_string(),
            level: *event.metadata().level(),
            fields: rendered,
        });
    }

    fn enter(&self, _span: &span::Id) {}

    fn exit(&self, _span: &span::Id) {}
}

fn ensure_trace_subscriber() {
    let _ = TRACE_CAPTURE.get_or_init(|| Mutex::new(Vec::new()));
    let _ = tracing::subscriber::set_global_default(TraceRecorderSubscriber);
}

#[tokio::test]
async fn h3_transform_access_log_and_trace_inspector_enforce_masking_and_body_cap() {
    ensure_trace_subscriber();

    let log_dir = tempfile::tempdir().expect("tempdir for H3 access log");
    let log_path = log_dir.path().join("h3-transform.log");
    let source = format!(
        r#":443 {{
            log {{
                output file {log_path}
                format transform "{{request>proto}} {{status}} {{request>uri}} {{request>headers>Authorization>[0]}} {{request>headers>X-Tag>[0]}} {{resp_headers>Set-Cookie>[0]}}"
            }}
            route /inspect/* {{
                trace {{
                    tag h3-trace-363
                    level info
                    body 24
                }}
                header Set-Cookie "h3s=secret; HttpOnly"
                respond "0123456789abcdefghijklmnopqrstuvwxyz-H3-TAIL" 200
            }}
            respond /quiet "h3-quiet" 200
        }}"#,
        log_path = log_path.display()
    );
    let site = pingclair_config::compile(&source)
        .expect("compile H3 Pingclairfile")
        .servers
        .remove(0);
    let server = spawn_h3_server_with(|address| ServerConfig {
        listen: vec![address.to_string()],
        ..site
    })
    .await;

    let quiet = h3_get(server, "/quiet").await.expect("GET /quiet");
    assert_eq!(quiet.status, 200);
    assert_eq!(String::from_utf8_lossy(&quiet.body), "h3-quiet");

    let traced = h3_attempt(
        H3Attempt {
            method: "POST",
            body: b"H3-REQ-0123456789-ABCDEFGHIJK-REQ-TAIL",
            extra_headers: &[
                ("authorization", "Bearer h3bearer"),
                ("cookie", "h3c=cookieval"),
                ("x-tag", "h3-alpha"),
            ],
            ..H3Attempt::to(server, "/inspect/item?api_key=h3secret&ok=1")
        },
        None,
    )
    .await
    .expect("POST /inspect/item");
    assert_eq!(traced.status, 200);
    assert_eq!(
        String::from_utf8_lossy(&traced.body),
        "0123456789abcdefghijklmnopqrstuvwxyz-H3-TAIL"
    );

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let access_contents = loop {
        pingclair_runtime::access_log::flush_all(Duration::from_secs(2));
        let contents = std::fs::read_to_string(&log_path).unwrap_or_default();
        if contents.contains("/inspect/item") {
            break contents;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "missing /inspect/item in H3 transform log:\n{contents}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    let traced_access_line = access_contents
        .lines()
        .find(|line| line.contains("/inspect/item"))
        .unwrap_or_else(|| panic!("missing /inspect/item access log:\n{access_contents}"));
    assert_eq!(
        traced_access_line,
        "HTTP/3 200 /inspect/item?api_key=REDACTED&ok=1 REDACTED h3-alpha REDACTED"
    );
    assert!(
        !access_contents.contains("h3secret")
            && !access_contents.contains("h3bearer")
            && !access_contents.contains("cookieval"),
        "H3 access log leaked credentials:\n{access_contents}"
    );

    let events = TRACE_CAPTURE.get().expect("trace store").lock().unwrap();
    let h3_events: Vec<_> = events
        .iter()
        .filter(|ev| ev.fields.contains("tag=h3-trace-363"))
        .collect();
    assert_eq!(
        h3_events.len(),
        1,
        "expected single h3-trace-363 event, got: {h3_events:?}"
    );
    let event = h3_events[0];
    assert_eq!(event.target, "http.handlers.trace");
    assert_eq!(event.level, tracing::Level::INFO);
    assert!(
        event
            .fields
            .contains("uri=/inspect/item?api_key=REDACTED&ok=1")
            && event.fields.contains("\"authorization\":\"REDACTED\"")
            && event.fields.contains("\"cookie\":\"REDACTED\"")
            && event.fields.contains("\"set-cookie\":\"REDACTED\"")
            && event
                .fields
                .contains("request_body_prefix=H3-REQ-0123456789-ABCDEF")
            && event
                .fields
                .contains("response_body_prefix=0123456789abcdefghijklmn")
            && event.fields.contains("request_body_captured_bytes=24")
            && event.fields.contains("response_body_captured_bytes=24")
            && event.fields.contains("response_body_truncated=true"),
        "unexpected H3 trace fields: {}",
        event.fields
    );
    assert!(
        !event.fields.contains("h3secret")
            && !event.fields.contains("h3bearer")
            && !event.fields.contains("cookieval")
            && !event.fields.contains("H3-TAIL")
            && !event.fields.contains("REQ-TAIL"),
        "H3 trace event leaked secret or tail bytes: {}",
        event.fields
    );
}

#[tokio::test]
async fn h3_error_route_trace_captures_request_and_response_metadata() {
    ensure_trace_subscriber();

    // 🗂️ Use an empty `file_server` root so POST drains its body via `drain_local_h3_body`
    // and then raises a runtime error (`405`/`404`) into `h3_raise_status` -> `handle_errors`.
    let empty_root = tempfile::tempdir().expect("empty root for H3 error route test");
    let source = format!(
        r#":443 {{
            root * {}
            handle_errors {{
                trace {{
                    tag h3-err-trace-363
                    level info
                    body 16
                }}
                header Set-Cookie "err=secret"
                respond "H3-ERR-BODY-0123456789-TAIL" 503
            }}
            route /fail/* {{
                file_server
            }}
        }}"#,
        empty_root.path().display()
    );
    let site = pingclair_config::compile(&source)
        .expect("compile H3 error-route Pingclairfile")
        .servers
        .remove(0);
    let server = spawn_h3_server_with(|address| ServerConfig {
        listen: vec![address.to_string()],
        ..site
    })
    .await;

    let err_resp = h3_attempt(
        H3Attempt {
            method: "POST",
            body: b"H3-ERR-REQ-0123456789-TAIL",
            extra_headers: &[("authorization", "Bearer errtok")],
            ..H3Attempt::to(server, "/fail/test?token=errsecret")
        },
        None,
    )
    .await
    .expect("POST /fail/test");
    assert_eq!(err_resp.status, 503);
    assert_eq!(
        String::from_utf8_lossy(&err_resp.body),
        "H3-ERR-BODY-0123456789-TAIL"
    );

    let events = TRACE_CAPTURE.get().expect("trace store").lock().unwrap();
    let err_events: Vec<_> = events
        .iter()
        .filter(|ev| ev.fields.contains("tag=h3-err-trace-363"))
        .collect();
    assert_eq!(
        err_events.len(),
        1,
        "expected single h3-err-trace-363 event, got: {err_events:?}"
    );
    let fields = &err_events[0].fields;
    assert!(
        fields.contains("token=REDACTED")
            && fields.contains("\"authorization\":\"REDACTED\"")
            && fields.contains("\"set-cookie\":\"REDACTED\"")
            && fields.contains("request_body_prefix=H3-ERR-REQ-01234")
            && fields.contains("response_body_prefix=H3-ERR-BODY-0123")
            && fields.contains("request_body_captured_bytes=16")
            && fields.contains("response_body_captured_bytes=16")
            && fields.contains("response_body_truncated=true"),
        "unexpected H3 error trace fields: {fields}"
    );
    assert!(
        !fields.contains("errsecret") && !fields.contains("errtok") && !fields.contains("TAIL"),
        "H3 error trace leaked secret or tail bytes: {fields}"
    );
}
