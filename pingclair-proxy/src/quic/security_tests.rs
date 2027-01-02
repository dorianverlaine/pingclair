// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🛡️ HTTP/3 security regression tests extracted from `quic.rs` to keep the
//! transport file below the repository blob-size limit.

use super::tests::{h3_values, proxy_state};
use super::*;
use pingclair_core::config::ReverseProxyConfig;

#[test]
fn parse_h3_request_refuses_ows_padded_field_values() {
    let request = |name: &'static [u8], value: &'static [u8]| {
        vec![
            quiche::h3::Header::new(b":method", b"GET"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"example.com"),
            quiche::h3::Header::new(b":path", b"/"),
            quiche::h3::Header::new(name, value),
        ]
    };

    for padded in [
        b" secret".as_slice(),
        b"secret ",
        b"\tsecret",
        b"secret\t",
        b"   ",
    ] {
        assert!(
            parse_h3_request(&request(b"x-token", padded)).is_none(),
            "expected OWS-padded value {padded:?} to be refused"
        );
    }
    assert!(parse_h3_request(&request(b"te", b" trailers")).is_none());
    assert!(parse_h3_request(&request(b"x-token", b"a b")).is_some());
}

#[test]
fn parse_h3_request_refuses_non_utf8_invalid_or_duplicate_host() {
    let with_headers = |authority: &'static [u8], extra: Vec<quiche::h3::Header>| {
        let mut list = vec![
            quiche::h3::Header::new(b":method", b"GET"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", authority),
            quiche::h3::Header::new(b":path", b"/"),
        ];
        list.extend(extra);
        list
    };

    assert!(
        parse_h3_request(&with_headers(
            b"example.com",
            vec![quiche::h3::Header::new(b"host", b"\x80")],
        ))
        .is_none()
    );
    assert!(
        parse_h3_request(&with_headers(
            b"example.com",
            vec![quiche::h3::Header::new(b"host", b"bad host")],
        ))
        .is_none()
    );
    assert!(
        parse_h3_request(&with_headers(
            b"example.com",
            vec![quiche::h3::Header::new(b"host", b"")],
        ))
        .is_none()
    );
    assert!(
        parse_h3_request(&with_headers(
            b"example.com",
            vec![
                quiche::h3::Header::new(b"host", b"example.com"),
                quiche::h3::Header::new(b"host", b"example.com"),
            ],
        ))
        .is_none()
    );
    assert!(
        parse_h3_request(&with_headers(
            b"[::1]:8443",
            vec![quiche::h3::Header::new(b"host", b"[::1]:8443")],
        ))
        .is_some()
    );
}

#[test]
fn h3_element_matcher_verdict_falls_back_to_uri_authority() {
    let mut request_header = RequestHeader::build_no_case(http::Method::GET, b"/v1", None).unwrap();
    request_header.set_uri("https://api.example.com:8443/v1".parse().unwrap());
    assert!(request_header.headers.get(http::header::HOST).is_none());

    let matching = MatcherPrecompile {
        element_matcher: Some(pingclair_core::server::CompiledMatcher::compile(
            &pingclair_core::config::Matcher::Host(vec!["api.example.com".to_owned()]),
        )),
        children: Vec::new(),
    };
    let other = MatcherPrecompile {
        element_matcher: Some(pingclair_core::server::CompiledMatcher::compile(
            &pingclair_core::config::Matcher::Host(vec!["other.example.com".to_owned()]),
        )),
        children: Vec::new(),
    };
    let addresses = RequestAddresses {
        client_ip: None,
        remote_ip: None,
    };
    let mut vars = crate::http_policy::RequestVars::default();

    assert_eq!(
        h3_element_matcher_verdict(
            Some(&matching),
            &request_header,
            "/v1",
            addresses,
            &mut vars,
        ),
        MatcherVerdict::Match
    );
    assert_eq!(
        h3_element_matcher_verdict(Some(&other), &request_header, "/v1", addresses, &mut vars,),
        MatcherVerdict::NoMatch
    );
}

#[test]
fn h3_resolve_try_files_falls_back_to_uri_authority() {
    let mut request_header =
        RequestHeader::build_no_case(http::Method::GET, b"/missing", None).unwrap();
    request_header.set_uri("https://api.example.com:8443/missing".parse().unwrap());
    assert!(request_header.headers.get(http::header::HOST).is_none());

    let addresses = RequestAddresses {
        client_ip: None,
        remote_ip: None,
    };
    let mut vars = crate::http_policy::RequestVars::default();
    let files = vec!["/nonexistent-file".to_owned()];

    assert_eq!(
        h3_resolve_try_files(
            &files,
            Some("/tmp"),
            &request_header,
            "/missing",
            addresses,
            &mut vars,
        ),
        None
    );
    // `request_authority` resolves the URI authority when `Host` is absent,
    // matching `h3_element_matcher_verdict`.
    assert_eq!(
        crate::http_policy::request_host(crate::http_policy::request_authority(&request_header)),
        "api.example.com"
    );
}

#[test]
fn h3_file_matcher_and_try_files_canonicalize_authority_host() {
    let root = tempfile::tempdir().expect("temp root");
    let tenant_dir = root.path().join("api.example.com");
    std::fs::create_dir_all(&tenant_dir).expect("create canonical tenant dir");
    std::fs::write(tenant_dir.join("tenant.txt"), b"ok").expect("write tenant file");
    let root_str = root.path().to_str().expect("utf8 root").to_owned();

    let mut request_header =
        RequestHeader::build_no_case(http::Method::GET, b"/missing", None).unwrap();
    request_header.set_uri("https://API.EXAMPLE.COM.:8443/missing".parse().unwrap());
    let addresses = RequestAddresses {
        client_ip: None,
        remote_ip: None,
    };

    // 🧭 Pingclairfile `try_files` expands through the compiled `file` matcher.
    let element = MatcherPrecompile {
        element_matcher: Some(pingclair_core::server::CompiledMatcher::compile(
            &pingclair_core::config::Matcher::File {
                try_files: vec!["/{host}/tenant.txt".to_owned()],
                root: Some(root_str.clone()),
                try_policy: None,
                split_path: Vec::new(),
            },
        )),
        children: Vec::new(),
    };
    let mut element_vars = crate::http_policy::RequestVars::default();
    assert_eq!(
        h3_element_matcher_verdict(
            Some(&element),
            &request_header,
            "/missing",
            addresses,
            &mut element_vars,
        ),
        MatcherVerdict::Match
    );
    assert_eq!(
        element_vars.get("http.matchers.file.relative"),
        Some("/api.example.com/tenant.txt")
    );

    // 🗂️ JSON-only `try_files` uses the same canonicalized host.
    let mut try_vars = crate::http_policy::RequestVars::default();
    let files = vec!["/{host}/tenant.txt".to_owned()];
    assert_eq!(
        h3_resolve_try_files(
            &files,
            Some(&root_str),
            &request_header,
            "/missing",
            addresses,
            &mut try_vars,
        )
        .as_deref(),
        Some("/api.example.com/tenant.txt")
    );
}

#[test]
fn stream_needs_flush_includes_abort_requested() {
    let mut stream = StreamState::default();
    assert!(!stream_needs_flush(&stream));

    stream.abort_requested = Some(quiche::h3::WireErrorCode::RequestCancelled);
    assert!(stream_needs_flush(&stream));

    stream.dead = true;
    assert!(!stream_needs_flush(&stream));
}

#[test]
fn handle_consumed_stream_reset_cancels_and_terminates_stream() {
    let (body_tx, mut body_rx) = mpsc::channel::<Bytes>(1);
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let mut stream = StreamState {
        req_body_tx: Some(body_tx),
        cancel_tx: Some(cancel_tx),
        body_read_pending: true,
        ..Default::default()
    };

    handle_consumed_stream_reset(&mut stream);

    assert!(*cancel_rx.borrow());
    assert!(stream.req_body_tx.is_none());
    assert!(!stream.body_read_pending);
    assert!(stream.req_stream_finished);
    assert!(stream.handler_cancelled);
    assert!(stream.dead);
    assert_eq!(
        body_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Disconnected)
    );
}

#[test]
fn strip_connection_named_response_headers_removes_nominated_fields() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "connection",
        "close, X-Hop-Secret, X-Other".parse().unwrap(),
    );
    headers.insert("x-hop-secret", "sensitive".parse().unwrap());
    headers.insert("x-other", "drop-me".parse().unwrap());
    headers.insert("x-keep", "visible".parse().unwrap());

    strip_connection_named_response_headers(&mut headers);

    assert!(headers.get("x-hop-secret").is_none());
    assert!(headers.get("x-other").is_none());
    assert_eq!(headers.get("x-keep").unwrap(), "visible");
}

#[test]
fn build_h3_replacement_headers_resolves_validates_and_filters() {
    let mut request_header =
        RequestHeader::build_no_case(http::Method::GET, b"/item", None).unwrap();
    request_header
        .insert_header(http::header::HOST, "api.example.com")
        .unwrap();
    let mut vars = crate::http_policy::RequestVars::default();
    vars.set("tenant", "acme");

    let mut replacement_headers = BTreeMap::new();
    replacement_headers.insert("X-Tenant".to_owned(), "{http.vars.tenant}".to_owned());
    replacement_headers.insert("X-Injected-Crlf".to_owned(), "ok\r\nX-Evil: 1".to_owned());
    replacement_headers.insert("X-Injected-Nul".to_owned(), "ok\0bad".to_owned());
    replacement_headers.insert("Bad Name".to_owned(), "value".to_owned());
    replacement_headers.insert("Connection".to_owned(), "x-hop".to_owned());
    replacement_headers.insert("Keep-Alive".to_owned(), "timeout=5".to_owned());
    replacement_headers.insert("Proxy-Connection".to_owned(), "keep-alive".to_owned());
    replacement_headers.insert("Content-Length".to_owned(), "99999".to_owned());

    let built = build_h3_replacement_headers(
        403,
        b"denied".len(),
        &replacement_headers,
        &request_header,
        "198.51.100.10",
        &vars,
    );

    assert_eq!(h3_values(&built, ":status"), vec!["403"]);
    assert_eq!(h3_values(&built, "x-tenant"), vec!["acme"]);
    assert_eq!(h3_values(&built, "content-length"), vec!["6"]);
    assert!(h3_values(&built, "x-injected-crlf").is_empty());
    assert!(h3_values(&built, "x-injected-nul").is_empty());
    assert!(h3_values(&built, "bad name").is_empty());
    assert!(h3_values(&built, "connection").is_empty());
    assert!(h3_values(&built, "keep-alive").is_empty());
    assert!(h3_values(&built, "proxy-connection").is_empty());
}

#[test]
fn apply_h3_request_header_replacements_rewrites_existing_values() {
    let state = proxy_state(HandlerConfig::ReverseProxy(Box::new(ReverseProxyConfig {
        upstreams: vec!["127.0.0.1:9".to_owned()],
        headers_up_replace: vec![pingclair_core::config::HeaderReplacement {
            field: "X-Api".to_owned(),
            search_regexp: "old-([0-9]+)".to_owned(),
            replace: "{http.vars.env}-$1".to_owned(),
        }],
        ..Default::default()
    })));
    let replacements = match &state.config.routes[0].handler {
        HandlerConfig::ReverseProxy(cfg) => &cfg.headers_up_replace,
        other => panic!("expected ReverseProxy, got {other:?}"),
    };

    let mut target = RequestHeader::build_no_case(http::Method::GET, b"/", None).unwrap();
    target.append_header("X-Api", "old-1").unwrap();
    target.append_header("X-Api", "old-2").unwrap();
    target.append_header("X-Other", "unchanged").unwrap();

    let mut vars = crate::http_policy::RequestVars::default();
    vars.set("env", "prod");

    apply_h3_request_header_replacements(
        &mut target,
        replacements,
        &state,
        0,
        None,
        Some("198.51.100.10"),
        &vars,
    );

    let values: Vec<&str> = target
        .headers
        .get_all("x-api")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(values, vec!["prod-1", "prod-2"]);
    assert_eq!(target.headers.get("x-other").unwrap(), "unchanged");
}

#[test]
fn deferred_events_respects_event_and_byte_caps_and_cleans_streams() {
    let mut streams = HashMap::new();
    streams.insert(
        0,
        StreamState {
            pending_body_bytes: BODY_QUEUE_CAP,
            ..Default::default()
        },
    );
    streams.insert(
        4,
        StreamState {
            pending_body_bytes: BODY_QUEUE_CAP,
            ..Default::default()
        },
    );

    let hdr_event = RespEvent {
        stream_id: 0,
        msg: RespMsg::Headers(vec![quiche::h3::Header::new(b"x-test", b"value")], false),
    };
    assert_eq!(resp_event_bytes(&hdr_event), 11);
    assert_eq!(
        resp_event_bytes(&RespEvent {
            stream_id: 0,
            msg: RespMsg::HandlerDone,
        }),
        0
    );
    assert_eq!(
        resp_event_bytes(&RespEvent {
            stream_id: 0,
            msg: RespMsg::Abort(quiche::h3::WireErrorCode::RequestCancelled),
        }),
        0
    );

    // Event cap stops draining from `rx` once `DEFERRED_MAX_EVENTS` are parked.
    let (tx, mut rx) = mpsc::channel(DEFERRED_MAX_EVENTS + 4);
    for _ in 0..(DEFERRED_MAX_EVENTS + 2) {
        tx.try_send(RespEvent {
            stream_id: 0,
            msg: RespMsg::Body(Bytes::from_static(b"x"), false),
        })
        .unwrap();
    }
    let mut deferred = DeferredEvents::new();
    assert!(deferred.take_appliable(&mut rx, &streams).is_none());
    assert_eq!(deferred.len(), DEFERRED_MAX_EVENTS);
    assert_eq!(deferred.bytes(), DEFERRED_MAX_EVENTS);
    assert!(!deferred.can_defer());
    assert!(
        rx.try_recv().is_ok(),
        "events past DEFERRED_MAX_EVENTS must stay in resp_rx"
    );

    // Opening one stream releases only its first deferred event and updates byte count.
    streams.get_mut(&0).unwrap().pending_body_bytes = 0;
    let first = deferred.take_next_fitting(&streams).unwrap();
    assert_eq!(first.stream_id, 0);
    assert_eq!(deferred.len(), DEFERRED_MAX_EVENTS - 1);
    assert_eq!(deferred.bytes(), DEFERRED_MAX_EVENTS - 1);
    assert!(deferred.can_defer());

    // Dropping a dead stream clears its parked events and leaves sibling accounting exact.
    deferred.push(RespEvent {
        stream_id: 4,
        msg: RespMsg::Body(Bytes::from_static(b"keep"), false),
    });
    deferred.drop_stream(0);
    assert_eq!(deferred.len(), 1);
    assert_eq!(deferred.bytes(), 4);

    // Byte cap stops draining from `rx` once `DEFERRED_MAX_BYTES` is reached.
    let (tx, mut rx) = mpsc::channel(4);
    let chunk = Bytes::from(vec![b'a'; DEFERRED_MAX_BYTES / 2]);
    for _ in 0..3 {
        tx.try_send(RespEvent {
            stream_id: 4,
            msg: RespMsg::Body(chunk.clone(), false),
        })
        .unwrap();
    }
    let mut byte_capped = DeferredEvents::new();
    assert!(byte_capped.take_appliable(&mut rx, &streams).is_none());
    assert_eq!(byte_capped.len(), 2);
    assert_eq!(byte_capped.bytes(), DEFERRED_MAX_BYTES);
    assert!(!byte_capped.can_defer());
    assert!(
        rx.try_recv().is_ok(),
        "events past DEFERRED_MAX_BYTES must stay in resp_rx"
    );
    byte_capped.drop_stream(4);
    assert_eq!(byte_capped.len(), 0);
    assert_eq!(byte_capped.bytes(), 0);
    assert!(byte_capped.can_defer());
}

#[test]
fn h3_send_timeout_aborts_stalled_stream_and_spares_progressing_stream() {
    let start = tokio::time::Instant::now();
    let timeout = Duration::from_secs(5);
    let (stalled_cancel_tx, stalled_cancel_rx) = watch::channel(false);
    let (progressing_cancel_tx, progressing_cancel_rx) = watch::channel(false);
    let (disabled_cancel_tx, disabled_cancel_rx) = watch::channel(false);

    let mut stalled = StreamState {
        headers_sent: true,
        pending_body: VecDeque::from([Bytes::from_static(b"blocked")]),
        pending_body_bytes: 7,
        cancel_tx: Some(stalled_cancel_tx),
        send_timeout: Some(timeout),
        ..Default::default()
    };
    let mut progressing = StreamState {
        headers_sent: true,
        pending_body: VecDeque::from([Bytes::from_static(b"flowing")]),
        pending_body_bytes: 7,
        cancel_tx: Some(progressing_cancel_tx),
        send_timeout: Some(timeout),
        ..Default::default()
    };
    let mut disabled = StreamState {
        headers_sent: true,
        pending_body: VecDeque::from([Bytes::from_static(b"unlimited")]),
        pending_body_bytes: 9,
        cancel_tx: Some(disabled_cancel_tx),
        send_timeout: None,
        ..Default::default()
    };
    let mut idle = StreamState {
        headers_sent: true,
        send_timeout: Some(timeout),
        ..Default::default()
    };

    // Initial blocked flush arms stalled and progressing; disabled and idle stay unarmed.
    stalled.record_write_attempt(false, start);
    progressing.record_write_attempt(false, start);
    disabled.record_write_attempt(false, start);
    idle.record_write_attempt(false, start);
    assert_eq!(stalled.write_stall_deadline(), Some(start + timeout));
    assert_eq!(progressing.write_stall_deadline(), Some(start + timeout));
    assert_eq!(disabled.write_stall_deadline(), None);
    assert_eq!(idle.write_stall_deadline(), None);

    // Another blocked attempt on `stalled` preserves its original deadline,
    // while progress on `progressing` advances its deadline.
    let mid = start + Duration::from_secs(3);
    stalled.record_write_attempt(false, mid);
    progressing.record_write_attempt(true, mid);
    assert_eq!(stalled.write_stall_deadline(), Some(start + timeout));
    assert_eq!(progressing.write_stall_deadline(), Some(mid + timeout));

    let (resp_tx, resp_rx) = mpsc::channel(RESP_CHANNEL_CAPACITY);
    let mut app = H3App {
        proxy: Arc::new(PingclairProxy::new()),
        connector: Arc::new(pingora_core::connectors::http::Connector::new(None)),
        h3_config: Arc::new(quiche::h3::Config::new().unwrap()),
        h3: None,
        remote_addr: "127.0.0.1:443".parse().unwrap(),
        local_addr: "127.0.0.1:443".parse().unwrap(),
        streams: HashMap::from([(0, stalled), (4, progressing), (8, disabled), (12, idle)]),
        resp_tx,
        resp_rx,
        deferred: DeferredEvents::new(),
        response_write_pending: false,
        body_notify: Arc::new(Notify::new()),
        tls_identity: None,
        _slot: ConnectionSlot(Arc::new(AtomicUsize::new(1))),
        goaway_from: None,
        last_request_stream: None,
        lingering: Vec::new(),
        open: None,
        close_woken: false,
        pending_headers: crate::h3_header_deadline::PendingHeaders::new(Duration::from_secs(20)),
    };

    assert_eq!(app.next_write_stall_deadline(), Some(start + timeout));
    assert_eq!(app.abort_stalled_streams_at(start + timeout), 1);
    assert_eq!(
        app.streams[&0].abort_requested,
        Some(quiche::h3::WireErrorCode::RequestCancelled)
    );
    assert!(*stalled_cancel_rx.borrow());
    assert_eq!(app.streams[&4].abort_requested, None);
    assert!(!*progressing_cancel_rx.borrow());
    assert_eq!(app.streams[&8].abort_requested, None);
    assert!(!*disabled_cancel_rx.borrow());
    assert_eq!(app.streams[&12].abort_requested, None);
    assert_eq!(app.next_write_stall_deadline(), Some(mid + timeout));

    // Draining the final pending bytes clears the stall deadline on the progressing stream.
    let flowing = app.streams.get_mut(&4).unwrap();
    flowing.pending_body.clear();
    flowing.pending_body_bytes = 0;
    flowing.record_write_attempt(true, mid + Duration::from_secs(1));
    assert_eq!(flowing.write_stall_deadline(), None);
    assert_eq!(app.next_write_stall_deadline(), None);
}

#[test]
fn h3_apply_ops_supports_wildcard_deletes_and_preserves_pseudo_and_framing_headers() {
    let mut headers = vec![
        quiche::h3::Header::new(b":status", b"200"),
        quiche::h3::Header::new(b"content-length", b"12"),
        quiche::h3::Header::new(b"content-type", b"text/plain"),
        quiche::h3::Header::new(b"x-secret-one", b"a"),
        quiche::h3::Header::new(b"x-tail-secret", b"b"),
        quiche::h3::Header::new(b"x-mid-secret-v", b"c"),
        quiche::h3::Header::new(b"x-keep", b"d"),
    ];
    let mut policy = ResponseHeaderPolicy::default();
    for pattern in ["X-Secret-*", "*-Secret", "*Secret*", "X*K*p"] {
        policy.remove(pattern);
    }
    apply_h3_ops(&mut headers, &policy);
    let names = |list: &[quiche::h3::Header]| -> Vec<String> {
        list.iter()
            .map(|h| String::from_utf8_lossy(h.name()).into_owned())
            .collect()
    };
    assert_eq!(
        names(&headers),
        vec![":status", "content-length", "content-type", "x-keep"]
    );

    let mut all_policy = ResponseHeaderPolicy::default();
    all_policy.remove("*");
    assert!(all_policy.suppresses_server());
    assert!(all_policy.suppresses_via());
    apply_h3_ops(&mut headers, &all_policy);
    assert_eq!(names(&headers), vec![":status", "content-length"]);
}

#[test]
fn h3_send_timeout_abort_logs_at_warn_level() {
    struct WarnRecorder(Arc<std::sync::Mutex<Vec<tracing::Level>>>);

    impl tracing::Subscriber for WarnRecorder {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            self.0.lock().unwrap().push(*event.metadata().level());
        }
        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
    }

    let start = tokio::time::Instant::now();
    let timeout = Duration::from_secs(5);
    let (cancel_tx, _cancel_rx) = watch::channel(false);
    let mut stalled = StreamState {
        headers_sent: true,
        pending_body: VecDeque::from([Bytes::from_static(b"blocked")]),
        pending_body_bytes: 7,
        cancel_tx: Some(cancel_tx),
        send_timeout: Some(timeout),
        ..Default::default()
    };
    stalled.record_write_attempt(false, start);
    let (resp_tx, resp_rx) = mpsc::channel(RESP_CHANNEL_CAPACITY);
    let mut app = H3App {
        proxy: Arc::new(PingclairProxy::new()),
        connector: Arc::new(pingora_core::connectors::http::Connector::new(None)),
        h3_config: Arc::new(quiche::h3::Config::new().unwrap()),
        h3: None,
        remote_addr: "127.0.0.1:443".parse().unwrap(),
        local_addr: "127.0.0.1:443".parse().unwrap(),
        streams: HashMap::from([(0, stalled)]),
        resp_tx,
        resp_rx,
        deferred: DeferredEvents::new(),
        response_write_pending: false,
        body_notify: Arc::new(Notify::new()),
        tls_identity: None,
        _slot: ConnectionSlot(Arc::new(AtomicUsize::new(1))),
        goaway_from: None,
        last_request_stream: None,
        lingering: Vec::new(),
        open: None,
        close_woken: false,
        pending_headers: crate::h3_header_deadline::PendingHeaders::new(Duration::from_secs(20)),
    };

    let levels = Arc::new(std::sync::Mutex::new(Vec::new()));
    let subscriber = WarnRecorder(Arc::clone(&levels));
    tracing::subscriber::with_default(subscriber, || {
        assert_eq!(app.abort_stalled_streams_at(start + timeout), 1);
        assert_eq!(app.abort_stalled_streams_at(start + timeout), 0);
    });
    assert_eq!(*levels.lock().unwrap(), vec![tracing::Level::WARN]);
}
