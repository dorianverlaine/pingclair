// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

use super::*;
use pingclair_core::config::{
    BasicAuthCredential, HandlerElement, Matcher, RetryConfig, RetryPredicate, ReverseProxyConfig,
    RouteConfig, ServerConfig,
};

pub(super) fn proxy_state(handler: HandlerConfig) -> ProxyState {
    ProxyState::new(ServerConfig {
        routes: vec![RouteConfig {
            path: "/*".to_string(),
            handler,
            methods: None,
            matcher: None,
        }],
        ..Default::default()
    })
}

/// Generate a self-signed PEM cert+key for the given names.
fn self_signed_pem(names: &[&str]) -> (String, String) {
    let rcgen::CertifiedKey { cert, signing_key } = rcgen::generate_simple_self_signed(
        names.iter().map(|s| s.to_string()).collect::<Vec<String>>(),
    )
    .unwrap();
    (cert.pem(), signing_key.serialize_pem())
}

#[test]
fn cert_table_exact_lookup() {
    let table = CertTable::new();
    let (cert, key) = self_signed_pem(&["example.com"]);
    table.upsert_pem("example.com", &cert, &key).unwrap();

    assert!(table.lookup("example.com").is_some());
    // 🔐 An unrelated name cannot borrow the first site's certificate.
    assert!(table.lookup("other.test").is_none());
    assert_eq!(table.len(), 1);
}

#[test]
fn cert_table_wildcard_lookup() {
    let table = CertTable::new();
    let (cert, key) = self_signed_pem(&["*.example.com"]);
    table.upsert_pem("*.example.com", &cert, &key).unwrap();

    assert!(table.lookup("foo.example.com").is_some());
}

#[test]
fn cert_table_selects_the_named_entry() {
    let table = CertTable::new();
    let (cert_a, key_a) = self_signed_pem(&["a.example.com"]);
    let (cert_b, key_b) = self_signed_pem(&["b.example.com"]);
    table.upsert_pem("a.example.com", &cert_a, &key_a).unwrap();
    table.upsert_pem("b.example.com", &cert_b, &key_b).unwrap();

    let entry = table.lookup("b.example.com").unwrap();
    let expected = boring::x509::X509::from_pem(cert_b.as_bytes())
        .unwrap()
        .to_der()
        .unwrap();
    assert_eq!(entry.chain[0].to_der().unwrap(), expected);
}

#[test]
fn cert_table_miss_without_certificates() {
    // Empty table: nothing to serve, lookup must fail so the handshake
    // is rejected instead of silently serving the wrong certificate.
    let table = CertTable::new();
    assert!(table.lookup("example.com").is_none());
    assert!(table.is_empty());
}

/// 🚫 A site that turned HTTP/3 off must not be reachable over QUIC.
///
/// The option was documented and inert: the guide tells an operator
/// `tls { http3 off }` takes one site out of HTTP/3 without stopping the
/// listener, and the site answered over HTTP/3 anyway. The listener staying
/// up is the point — it serves the other names on the port — so the
/// exclusion is per name, including when `default_sni` names that site.
#[test]
fn cert_table_refuses_a_site_that_turned_http3_off() {
    let table = CertTable::new();
    let (cert, key) = self_signed_pem(&["kept.local", "opted-out.local"]);
    table.upsert_pem("kept.local", &cert, &key).unwrap();
    table.upsert_pem("opted-out.local", &cert, &key).unwrap();

    assert!(table.lookup("opted-out.local").is_some());
    table.set_excluded_names(["opted-out.local"]);

    assert!(
        table.lookup("opted-out.local").is_none(),
        "a site with `http3 off` must not resolve to a certificate"
    );
    // 🧭 The other site on the same listener remains available.
    assert!(table.lookup("kept.local").is_some());
}

/// 🃏 An exclusion follows the same name rule as the certificates it hides.
#[test]
fn cert_table_exclusion_covers_the_names_a_pattern_stands_for() {
    let table = CertTable::new();
    let (cert, key) = self_signed_pem(&["*.wild.local"]);
    table.upsert_pem("*.wild.local", &cert, &key).unwrap();
    table.set_excluded_names(["*.wild.local"]);

    assert!(table.lookup("a.wild.local").is_none());
}

/// 🔤 A site configured with a capital letter keeps its own certificate.
///
/// The table used to be keyed on the configured spelling while the
/// handshake asks with the canonical one, so `Mixed.Example` missed its own
/// entry and fell through to the default: another site's certificate.
#[test]
fn cert_table_keys_a_mixed_case_name_canonically() {
    let table = CertTable::new();
    let (cert_default, key_default) = self_signed_pem(&["first.example"]);
    let (cert_mixed, key_mixed) = self_signed_pem(&["mixed.example"]);
    table
        .upsert_pem("first.example", &cert_default, &key_default)
        .unwrap();
    table
        .upsert_pem("Mixed.Example.", &cert_mixed, &key_mixed)
        .unwrap();

    let entry = table.lookup("mixed.example").unwrap();
    let expected = boring::x509::X509::from_pem(cert_mixed.as_bytes())
        .unwrap()
        .to_der()
        .unwrap();
    assert_eq!(entry.chain[0].to_der().unwrap(), expected);
}

/// 🚫 An `http3 off` site spelled with a capital letter stays excluded.
///
/// The exclusion set was compared byte for byte, so a lowercase SNI walked
/// past `Opted-Out.local` and reached the default certificate.
#[test]
fn cert_table_exclusion_ignores_the_configured_spelling() {
    let table = CertTable::new();
    let (cert, key) = self_signed_pem(&["kept.local", "opted-out.local"]);
    table.upsert_pem("kept.local", &cert, &key).unwrap();
    table.set_excluded_names(["Opted-Out.local"]);

    assert!(table.lookup("opted-out.local").is_none());
    assert!(table.lookup("kept.local").is_some());
}

#[test]
fn cert_table_rejects_bad_pem() {
    let table = CertTable::new();
    assert!(
        table
            .upsert_pem("bad", "not a pem", "also not a pem")
            .is_err()
    );
    assert!(table.is_empty());
}

#[test]
fn cert_table_replacement_updates_lookup() {
    // Simulates an ACME renewal: same name, new material. The lookup
    // must return the replacement.
    let table = CertTable::new();
    let (cert1, key1) = self_signed_pem(&["example.com"]);
    table.upsert_pem("example.com", &cert1, &key1).unwrap();
    let first = table.lookup("example.com").unwrap();

    let (cert2, key2) = self_signed_pem(&["example.com"]);
    table.upsert_pem("example.com", &cert2, &key2).unwrap();
    let second = table.lookup("example.com").unwrap();

    assert!(!Arc::ptr_eq(&first, &second));
    assert_eq!(table.len(), 1);
}

#[test]
fn parse_h3_request_extracts_pseudo_headers() {
    let list = vec![
        quiche::h3::Header::new(b":method", b"POST"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"example.com:443"),
        quiche::h3::Header::new(b":path", b"/upload?x=1"),
        quiche::h3::Header::new(b"content-type", b"text/plain"),
    ];
    let req = parse_h3_request(&list).unwrap();
    assert_eq!(req.method, "POST");
    assert_eq!(req.path, "/upload?x=1");
    assert_eq!(req.authority, "example.com:443");
    assert_eq!(
        req.headers,
        vec![(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/plain")
        )]
    );
}

/// 🛡️ An underscore-named field is dropped before routing, exactly like
/// the H1/H2 filter drops it; the hyphenated spelling beside it survives,
/// which is what makes the two transports agree (#269).
/// 🚫 An invalid field name or value makes the request malformed.
///
/// The name used to be dropped with `from_utf8_lossy` and the value
/// repaired byte by byte, so a request RFC 9114 §4.1.2 makes malformed
/// was served — with the origin seeing different bytes than the client
/// sent (#236).
#[test]
fn parse_h3_request_refuses_invalid_field_bytes() {
    let request = |name: &'static [u8], value: &'static [u8]| {
        vec![
            quiche::h3::Header::new(b":method", b"GET"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"example.com"),
            quiche::h3::Header::new(b":path", b"/"),
            quiche::h3::Header::new(name, value),
        ]
    };

    // 🛡️ A name that is not a token, and a value carrying a control byte,
    // are both malformed — the reset is `H3_MESSAGE_ERROR`.
    assert!(parse_h3_request(&request(b"x bad", b"value")).is_none());
    assert!(parse_h3_request(&request(b"x-probe", b"bad\x01")).is_none());

    // 📋 Obs-text is legal in a field value (RFC 9110 §5.5) and has to
    // reach the origin as the bytes the client sent, not as U+FFFD.
    let parsed = parse_h3_request(&request(b"x-probe", b"caf\xe9")).unwrap();
    assert_eq!(parsed.headers[0].1.as_bytes(), b"caf\xe9");
}

#[test]
fn parse_h3_request_drops_underscore_named_fields() {
    let list = vec![
        quiche::h3::Header::new(b":method", b"GET"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"example.com"),
        quiche::h3::Header::new(b":path", b"/"),
        quiche::h3::Header::new(b"x_probe", b"present"),
        quiche::h3::Header::new(b"x-probe", b"present"),
    ];
    let req = parse_h3_request(&list).unwrap();
    assert_eq!(
        req.headers,
        vec![(
            http::header::HeaderName::from_static("x-probe"),
            http::HeaderValue::from_static("present")
        )],
        "the underscore spelling is dropped, the hyphenated one kept"
    );
}

/// 🌐 A request with no `:authority` takes its host from `Host`.
///
/// 📌 `:scheme` was added to this fixture when the parser started requiring
/// it. The subject here is the authority fallback, not scheme omission — the
/// original list happened to omit `:scheme` because nothing looked at it, and
/// a request without one is malformed per RFC 9114 §4.3.1 whatever else it
/// carries.
#[test]
fn parse_h3_request_falls_back_to_host_header() {
    let list = vec![
        quiche::h3::Header::new(b":method", b"GET"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":path", b"/"),
        quiche::h3::Header::new(b"host", b"fallback.example.com"),
    ];
    let req = parse_h3_request(&list).unwrap();
    assert_eq!(req.authority, "fallback.example.com");
}

/// 🔌 Extended CONNECT was never offered (no
/// SETTINGS_ENABLE_CONNECT_PROTOCOL), so `:protocol` is malformed.
#[test]
fn parse_h3_request_refuses_extended_connect_protocol() {
    let list = vec![
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":protocol", b"websocket"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"example.com"),
        quiche::h3::Header::new(b":path", b"/socket"),
    ];

    assert!(parse_h3_request(&list).is_none());
}

/// 🔌 A §4.4 `CONNECT` parses, with its authority standing in for the
/// path; one that also sends `:scheme` or `:path` is malformed.
#[test]
fn parse_h3_request_accepts_only_a_well_formed_connect() {
    let connect = parse_h3_request(&[
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":authority", b"example.com:443"),
    ])
    .expect("a well-formed CONNECT is not malformed");
    assert_eq!(
        (
            connect.method.as_str(),
            connect.path.as_str(),
            connect.authority.as_str()
        ),
        ("CONNECT", "example.com:443", "example.com:443")
    );
    for extra in [
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":path", b"/"),
    ] {
        assert!(
            parse_h3_request(&[
                quiche::h3::Header::new(b":method", b"CONNECT"),
                quiche::h3::Header::new(b":authority", b"example.com:443"),
                extra,
            ])
            .is_none()
        );
    }
    assert!(
        parse_h3_request(&[quiche::h3::Header::new(b":method", b"CONNECT")]).is_none(),
        "CONNECT without :authority names no destination"
    );
}

/// 🧭 `*` is a valid `:path` only for `OPTIONS`; any other path must be
/// origin-form.
#[test]
fn parse_h3_request_accepts_asterisk_only_for_options() {
    let request = |method: &'static [u8], path: &'static [u8]| {
        parse_h3_request(&[
            quiche::h3::Header::new(b":method", method),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"example.com"),
            quiche::h3::Header::new(b":path", path),
        ])
        .map(|req| req.path)
    };
    assert_eq!(request(b"OPTIONS", b"*"), Some("*".to_string()));
    assert_eq!(request(b"GET", b"*"), None);
    assert_eq!(request(b"GET", b"index.html"), None);
}

/// 🛡️ A duplicate pseudo-header is malformed (RFC 9114 §4.3.1) and must be
/// refused, not resolved.
///
/// The loop assigned into a slot, so the *last* copy won. Whether an
/// intermediary and an origin pick the same copy is exactly the ambiguity
/// request smuggling lives in, and the specification's answer is that nobody
/// picks: the request is malformed.
#[test]
fn parse_h3_request_refuses_duplicate_pseudo_headers() {
    for duplicate in [
        &b":method"[..],
        &b":path"[..],
        &b":authority"[..],
        &b":scheme"[..],
    ] {
        let mut list = vec![
            quiche::h3::Header::new(b":method", b"GET"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"example.com"),
            quiche::h3::Header::new(b":path", b"/"),
        ];
        list.push(quiche::h3::Header::new(duplicate, b"second"));
        assert!(
            parse_h3_request(&list).is_none(),
            "a duplicate {} was accepted",
            String::from_utf8_lossy(duplicate)
        );
    }
}

/// 🛡️ Pseudo-headers must precede the regular fields (RFC 9114 §4.3).
#[test]
fn parse_h3_request_refuses_a_pseudo_header_after_a_regular_one() {
    let list = vec![
        quiche::h3::Header::new(b":method", b"GET"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"example.com"),
        quiche::h3::Header::new(b"content-type", b"text/plain"),
        quiche::h3::Header::new(b":path", b"/late"),
    ];
    assert!(parse_h3_request(&list).is_none());
}

/// 🔐 `:scheme` is required, and on this transport it can only be `https`.
///
/// It used to be matched and thrown away, so a request could claim `http` on a
/// QUIC connection and every other part of the stack would treat it as
/// secure — the same disagreement about one request that the port-guessing
/// scheme bug produced on the TCP path.
#[test]
fn parse_h3_request_requires_an_https_scheme() {
    let base = |scheme: Option<&[u8]>| {
        let mut list = vec![quiche::h3::Header::new(b":method", b"GET")];
        if let Some(scheme) = scheme {
            list.push(quiche::h3::Header::new(b":scheme", scheme));
        }
        list.push(quiche::h3::Header::new(b":authority", b"example.com"));
        list.push(quiche::h3::Header::new(b":path", b"/"));
        list
    };

    assert!(
        parse_h3_request(&base(None)).is_none(),
        "a request with no :scheme was accepted"
    );
    assert!(
        parse_h3_request(&base(Some(b"http"))).is_none(),
        "a cleartext scheme was accepted on QUIC"
    );
    assert!(parse_h3_request(&base(Some(b"https"))).is_some());
    // 🔤 A scheme is case-insensitive per RFC 3986, so this is a real request
    // and refusing it would be stricter than the specification.
    assert!(parse_h3_request(&base(Some(b"HTTPS"))).is_some());
}

/// 🌐 `:authority` and `Host` must agree when both are present.
///
/// `:authority` silently won and `Host` stayed in the field list, so a handler
/// reading `Host` and the router reading `:authority` could disagree about
/// which site was addressed.
#[test]
fn parse_h3_request_refuses_a_host_that_contradicts_the_authority() {
    let conflicting = vec![
        quiche::h3::Header::new(b":method", b"GET"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"real.example.com"),
        quiche::h3::Header::new(b":path", b"/"),
        quiche::h3::Header::new(b"host", b"other.example.com"),
    ];
    assert!(parse_h3_request(&conflicting).is_none());

    // 👍 Agreeing is fine, including in a different case — a host name is
    // case-insensitive and refusing that would break real clients.
    let agreeing = vec![
        quiche::h3::Header::new(b":method", b"GET"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"real.example.com"),
        quiche::h3::Header::new(b":path", b"/"),
        quiche::h3::Header::new(b"host", b"REAL.example.com"),
    ];
    assert!(parse_h3_request(&agreeing).is_some());
}

/// 🔤 A field name must be lowercase (RFC 9114 §4.2); an uppercase one is
/// malformed, and treating it as data would let two parsers disagree about
/// whether a header was present.
#[test]
fn parse_h3_request_refuses_an_uppercase_field_name() {
    let list = vec![
        quiche::h3::Header::new(b":method", b"GET"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"example.com"),
        quiche::h3::Header::new(b":path", b"/"),
        quiche::h3::Header::new(b"Content-Type", b"text/plain"),
    ];
    assert!(parse_h3_request(&list).is_none());
}

/// 🛡️ A pseudo-header that is not valid UTF-8 is refused rather than
/// lossily repaired — these decide routing, and U+FFFD would route somewhere
/// nobody asked for.
#[test]
fn parse_h3_request_refuses_invalid_utf8_in_a_pseudo_header() {
    let list = vec![
        quiche::h3::Header::new(b":method", b"GET"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"example.com"),
        quiche::h3::Header::new(b":path", &[b'/', 0xff, 0xfe]),
    ];
    assert!(parse_h3_request(&list).is_none());
}

/// 🏷️ The transport-neutral view keeps no header case, because HTTP/3 has
/// none to keep — and because Pingora's own HTTP/2 sessions keep none
/// either, which is what makes the two transports hand an H1 upstream the
/// same bytes.
#[test]
fn h3_request_header_carries_no_case_table() {
    let req = H3Request {
        method: "GET".to_string(),
        path: "/resource?q=1".to_string(),
        authority: "example.test".to_string(),
        headers: vec![
            (
                http::header::USER_AGENT,
                http::HeaderValue::from_static("probe/1"),
            ),
            (
                http::header::HeaderName::from_static("x-custom-field"),
                http::HeaderValue::from_static("kept"),
            ),
        ],
    };

    let header = h3_request_header(&req, http::Method::GET).expect("valid request");

    assert!(
        !header.has_case(),
        "an HTTP/3 request has no field-name case to preserve, so building \
         the table only costs allocations"
    );
    assert_eq!(header.version, http::Version::HTTP_3);
    assert_eq!(header.uri.path(), "/resource");
    assert_eq!(
        header.headers.get("user-agent").map(|v| v.as_bytes()),
        Some(b"probe/1".as_slice())
    );
    // 🔤 A name outside `http`'s static table still round-trips; it is only
    // the allocation count that differs, never the value.
    assert_eq!(
        header.headers.get("x-custom-field").map(|v| v.as_bytes()),
        Some(b"kept".as_slice())
    );

    // 🌐 `:authority` becomes `Host` when the client sent no `host` field,
    // because everything downstream resolves the site by that name.
    assert_eq!(
        header.headers.get("host").map(|v| v.as_bytes()),
        Some(b"example.test".as_slice())
    );

    // 📌 The property an operator actually sees. Without a case table the H1
    // wire form goes through Pingora's own fallback, which title-cases the
    // twelve names it keeps a table for and leaves the rest lowercase. That
    // is not a rule this code chose — it is byte for byte what a request
    // arriving over HTTP/2 already produced, which is the whole point.
    let mut wire = bytes::BytesMut::new();
    header.header_to_h1_wire(&mut wire);
    let wire = String::from_utf8(wire.to_vec()).expect("valid UTF-8");
    assert!(wire.contains("Host: example.test"), "{wire}");
    assert!(wire.contains("user-agent: probe/1"), "{wire}");
    assert!(wire.contains("x-custom-field: kept"), "{wire}");
}

/// 🍪 A cookie split across several field lines arrives whole.
///
/// 🤡 It did not. Every field went in with `insert_header`, which replaces
/// rather than adds, so only the last line survived and the origin received
/// a truncated cookie with nothing reporting a problem. RFC 9114 §4.2.1
/// says a client MAY split `Cookie` — browsers do, because it compresses
/// better — and that the pieces MUST be rejoined with `"; "` before the
/// request reaches anything that is not HTTP/2 or HTTP/3. An HTTP/1
/// upstream is exactly that.
#[test]
fn a_cookie_split_across_field_lines_is_rejoined() {
    let req = H3Request {
        method: "GET".to_string(),
        path: "/".to_string(),
        authority: "example.test".to_string(),
        headers: vec![
            (http::header::COOKIE, http::HeaderValue::from_static("a=1")),
            (http::header::COOKIE, http::HeaderValue::from_static("b=2")),
            (http::header::COOKIE, http::HeaderValue::from_static("c=3")),
        ],
    };

    let header = h3_request_header(&req, http::Method::GET).expect("valid request");

    assert_eq!(
        header.headers.get_all("cookie").iter().count(),
        1,
        "the pieces must arrive as one field, not three"
    );
    assert_eq!(
        header.headers.get("cookie").map(|v| v.as_bytes()),
        Some(b"a=1; b=2; c=3".as_slice())
    );
}

/// 📋 A field that may legitimately repeat keeps every value.
///
/// `Accept-Encoding` and friends are lists; collapsing them to the last
/// line changes what the origin is told the client accepts.
#[test]
fn a_repeatable_field_keeps_every_value() {
    let req = H3Request {
        method: "GET".to_string(),
        path: "/".to_string(),
        authority: "example.test".to_string(),
        headers: vec![
            (
                http::header::ACCEPT_ENCODING,
                http::HeaderValue::from_static("gzip"),
            ),
            (
                http::header::ACCEPT_ENCODING,
                http::HeaderValue::from_static("br"),
            ),
        ],
    };

    let header = h3_request_header(&req, http::Method::GET).expect("valid request");

    let values: Vec<&[u8]> = header
        .headers
        .get_all("accept-encoding")
        .iter()
        .map(|v| v.as_bytes())
        .collect();
    assert_eq!(values, vec![b"gzip".as_slice(), b"br".as_slice()]);
}

/// 🌐 A client that sent its own `Host` keeps it; the `:authority` fallback
/// only fills a gap, and `parse_h3_request` already refused the case where
/// the two disagree.
#[test]
fn h3_request_header_keeps_a_client_sent_host() {
    let req = H3Request {
        method: "GET".to_string(),
        path: "/".to_string(),
        authority: "example.test".to_string(),
        headers: vec![(
            http::header::HOST,
            http::HeaderValue::from_static("example.test"),
        )],
    };

    let header = h3_request_header(&req, http::Method::GET).expect("valid request");

    assert_eq!(
        header.headers.get_all("host").iter().count(),
        1,
        "the fallback must not append a second Host"
    );
}

#[test]
fn parse_h3_request_rejects_missing_pseudo_headers() {
    let list = vec![quiche::h3::Header::new(b":method", b"GET")];
    assert!(parse_h3_request(&list).is_none());
}

#[test]
fn h3_request_trailers_cancel_handler_and_queue_clear_error() {
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let mut stream = StreamState {
        cancel_tx: Some(cancel_tx),
        req_body_tx: Some(mpsc::channel(1).0),
        pending_body: VecDeque::from([Bytes::from_static(b"stale")]),
        pending_body_bytes: 5,
        ..Default::default()
    };

    assert_eq!(
        reject_request_trailers(&mut stream),
        TrailerRejection::ResponseQueued
    );
    assert!(*cancel_rx.borrow());
    assert!(stream.handler_cancelled);
    assert!(stream.req_stream_finished);
    assert!(stream.req_body_tx.is_none());
    assert_eq!(
        stream
            .pending_body
            .iter()
            .flatten()
            .copied()
            .collect::<Vec<_>>(),
        b"Request Trailers Not Supported"
    );
    assert_eq!(
        stream.pending_body_bytes,
        b"Request Trailers Not Supported".len()
    );
    let (headers, fin) = stream.pending_headers.as_ref().unwrap();
    assert!(!fin);
    assert!(
        headers
            .iter()
            .any(|header| header.name() == b":status" && header.value() == b"501")
    );
}

#[test]
fn full_closed_body_channel_switches_to_discard_mode() {
    // 🧠 Regression: a handler that answered 413 for an oversized body can
    // leave its request-body channel full with its receiver dropped. The
    // drain loop must detect the closed channel and clear it even when
    // `capacity() == 0`, or the deferred drain never resumes and the
    // client's upload hangs forever on closed QUIC flow control.
    let (tx, rx) = mpsc::channel::<Bytes>(1);
    tx.try_send(Bytes::from_static(&[0x42])).unwrap();
    drop(rx);

    let mut stream = StreamState {
        req_body_tx: Some(tx),
        body_read_pending: true,
        ..Default::default()
    };

    assert!(drop_closed_handler_channel(&mut stream.req_body_tx));
    assert!(stream.req_body_tx.is_none());
    assert!(stream.body_read_pending, "cleared by the next drain pass");
}

#[test]
fn alive_full_body_channel_is_not_dropped() {
    // 🧠 A live handler may still be draining: dropping its channel now
    // would discard bytes the handler still needs. Only a closed
    // receiver may be cleared.
    let (tx, _rx) = mpsc::channel::<Bytes>(1);
    tx.try_send(Bytes::from_static(&[0x42])).unwrap();

    let mut stream = StreamState {
        req_body_tx: Some(tx),
        ..Default::default()
    };

    assert!(!drop_closed_handler_channel(&mut stream.req_body_tx));
    assert!(stream.req_body_tx.is_some());
}

#[test]
fn pending_drain_ids_only_include_deferred_streams() {
    // 🧠 The retry pass must resume exactly the streams whose drain
    // stopped on a full channel, leaving healthy streams untouched.
    let mut streams = HashMap::new();
    streams.insert(0, StreamState::default());
    streams.insert(
        4,
        StreamState {
            body_read_pending: true,
            ..Default::default()
        },
    );
    streams.insert(
        8,
        StreamState {
            body_read_pending: true,
            req_stream_finished: true,
            ..Default::default()
        },
    );

    let mut pending = pending_body_drain_ids(&streams);
    pending.sort_unstable();
    assert_eq!(pending, vec![4, 8]);
}

#[test]
fn body_event_fits_respects_the_per_stream_cap() {
    // 🧠 The backlog must defer body chunks that would push a stream over
    // `BODY_QUEUE_CAP`; unknown streams are treated as fitting so their
    // events drain to a harmless no-op. An empty queue always fits so a
    // single oversized chunk (e.g. one 512 KiB handler body) cannot be
    // stranded in the backlog forever.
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
            pending_body_bytes: BODY_QUEUE_CAP - 1,
            ..Default::default()
        },
    );
    streams.insert(12, StreamState::default());

    assert!(!H3App::body_event_fits(&streams, 0, 1));
    assert!(H3App::body_event_fits(&streams, 4, 1));
    assert!(!H3App::body_event_fits(&streams, 4, BODY_QUEUE_CAP));
    assert!(H3App::body_event_fits(&streams, 8, usize::MAX / 2));
    assert!(H3App::body_event_fits(&streams, 12, BODY_QUEUE_CAP * 4));
}

#[test]
fn h3_request_trailers_reset_a_committed_response() {
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let mut stream = StreamState {
        headers_sent: true,
        cancel_tx: Some(cancel_tx),
        ..Default::default()
    };

    assert_eq!(
        reject_request_trailers(&mut stream),
        TrailerRejection::ResetRequired
    );
    assert!(*cancel_rx.borrow());
    assert!(stream.dead);
}

#[tokio::test]
async fn h3_request_cancellation_preempts_handler_work() {
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    cancel_tx.send(true).unwrap();

    let result = run_until_request_cancelled(&mut cancel_rx, async { 7 }).await;

    assert_eq!(result, None);
}

#[tokio::test]
async fn h3_normal_stream_cleanup_does_not_cancel_completed_work() {
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    drop(cancel_tx);

    let result = run_until_request_cancelled(&mut cancel_rx, async { 7 }).await;

    assert_eq!(result, Some(7));
}

#[tokio::test]
async fn h3_bridge_retries_a_configured_bodyless_status() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        for attempt in 1..=2 {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut chunk).await.unwrap();
                assert!(read > 0, "H3 bridge request closed before its headers");
                request.extend_from_slice(&chunk[..read]);
            }
            let (status, body) = if attempt == 1 {
                ("503 Service Unavailable", "retry")
            } else {
                ("200 OK", "ok")
            };
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        }
    });

    let state = proxy_state(HandlerConfig::ReverseProxy(Box::new(ReverseProxyConfig {
        upstreams: vec![format!("http://{upstream_address}")],
        retry: Box::new(RetryConfig {
            max_attempts: 2,
            retry_match: vec![RetryPredicate::All {
                of: vec![
                    RetryPredicate::Status { any_of: vec![503] },
                    RetryPredicate::Method {
                        any_of: vec!["GET".to_string()],
                    },
                ],
            }],
            ..Default::default()
        }),
        ..Default::default()
    })));
    let proxy = PingclairProxy::new();
    let connector = pingora_core::connectors::http::Connector::new(Some(
        pingora_core::connectors::ConnectorOptions::new(16),
    ));
    let request = H3Request {
        method: "GET".to_string(),
        path: "/retry".to_string(),
        authority: "example.test".to_string(),
        headers: Vec::new(),
    };
    let client_header = RequestHeader::build(http::Method::GET, b"/retry", None).unwrap();
    let (body_tx, mut body_rx) = mpsc::channel(1);
    drop(body_tx);
    let (resp_tx, mut resp_rx) = mpsc::channel(8);
    // 🧪 Handlers write through the observing sink, so tests build one too.
    let resp_tx = ResponseSink::new(resp_tx, Instant::now());
    let body_notify = Arc::new(Notify::new());

    reverse_proxy_upstream(
        &proxy,
        &connector,
        &state,
        0,
        state.first_proxy_index(0).unwrap(),
        &request,
        &client_header,
        &request.path,
        "127.0.0.1".parse().unwrap(),
        crate::outbound_proxy_protocol::OutboundProxyEndpoints::resolve(None, None),
        "127.0.0.1",
        "retry-request-id",
        &ResponseHeaderPolicy::default(),
        0,
        None,
        None,
        0,
        &mut body_rx,
        &resp_tx,
        &body_notify,
        Instant::now(),
        &crate::http_policy::RequestVars::default(),
        None,
    )
    .await
    .unwrap();

    let response = resp_rx.recv().await.unwrap();
    let RespMsg::Headers(headers, false) = response.msg else {
        panic!("expected H3 response headers");
    };
    assert!(
        headers
            .iter()
            .any(|header| header.name() == b":status" && header.value() == b"200")
    );
    let body = resp_rx.recv().await.unwrap();
    assert!(matches!(
        body.msg,
        RespMsg::Body(ref bytes, false) if bytes.as_ref() == b"ok"
    ));
    upstream_task.await.unwrap();
}

/// 🌊 An H3 proxy response file streams independently of the upstream body.
#[tokio::test]
async fn h3_bridge_streams_response_subroute_file_to_completion() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut chunk).await.unwrap();
            assert!(read > 0, "H3 bridge request closed before its headers");
            request.extend_from_slice(&chunk[..read]);
        }
        stream
            .write_all(
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
    });

    let root = tempfile::tempdir().unwrap();
    let replacement = vec![b'x'; 512 * 1024];
    std::fs::write(root.path().join("500.html"), &replacement).unwrap();
    let handlers = vec![pingclair_core::config::ResponseHandlerConfig {
        matcher: Some(pingclair_core::config::ResponseMatcher {
            status_codes: vec![500],
            headers: BTreeMap::new(),
        }),
        status_code: None,
        handlers: vec![
            HandlerConfig::Rewrite {
                strip_prefix: None,
                strip_suffix: None,
                replace: Some("/500.html".to_string()),
                regex: None,
                regex_replace: None,
                method: None,
            },
            HandlerConfig::FileServer {
                root: root.path().to_string_lossy().into_owned(),
                index: Vec::new(),
                browse: false,
                browse_limit: None,
                compress: false,
                precompressed: Vec::new(),
                hide: Vec::new(),
                status: None,
                pass_thru: false,
                canonical_uris: true,
                etag_file_extensions: Vec::new(),
                negotiate: Vec::new(),
                fs: None,
            },
        ],
    }];
    let state = proxy_state(HandlerConfig::ReverseProxy(Box::new(ReverseProxyConfig {
        upstreams: vec![format!("http://{upstream_address}")],
        ..Default::default()
    })));
    let proxy = PingclairProxy::new();
    let connector = pingora_core::connectors::http::Connector::new(Some(
        pingora_core::connectors::ConnectorOptions::new(16),
    ));
    let request = H3Request {
        method: "GET".to_string(),
        path: "/probe".to_string(),
        authority: "example.test".to_string(),
        headers: Vec::new(),
    };
    let client_header = RequestHeader::build(http::Method::GET, b"/probe", None).unwrap();
    let (body_tx, mut body_rx) = mpsc::channel(1);
    drop(body_tx);
    let (resp_tx, mut resp_rx) = mpsc::channel(4);
    // 🧪 Handlers write through the observing sink, so tests build one too.
    let resp_tx = ResponseSink::new(resp_tx, Instant::now());
    let body_notify = Arc::new(Notify::new());
    let response_policy = ResponseHeaderPolicy::default();
    let request_vars = crate::http_policy::RequestVars::default();

    let bridge = reverse_proxy_upstream(
        &proxy,
        &connector,
        &state,
        0,
        state.first_proxy_index(0).unwrap(),
        &request,
        &client_header,
        &request.path,
        "127.0.0.1".parse().unwrap(),
        crate::outbound_proxy_protocol::OutboundProxyEndpoints::resolve(None, None),
        "127.0.0.1",
        "response-file-request-id",
        &response_policy,
        0,
        None,
        None,
        0,
        &mut body_rx,
        &resp_tx,
        &body_notify,
        Instant::now(),
        &request_vars,
        Some(&handlers),
    );
    let collect = async {
        let mut status = None;
        let mut body = Vec::new();
        while let Some(event) = resp_rx.recv().await {
            match event.msg {
                RespMsg::Headers(headers, _) => {
                    status = headers
                        .iter()
                        .find(|header| header.name() == b":status")
                        .map(|header| header.value().to_vec());
                }
                RespMsg::Body(bytes, fin) => {
                    body.extend_from_slice(&bytes);
                    if fin {
                        break;
                    }
                }
                RespMsg::Informational(_)
                | RespMsg::Trailers(_)
                | RespMsg::HandlerDone
                | RespMsg::Abort(_) => {}
            }
        }
        (status, body)
    };
    let (result, (status, body)) = tokio::join!(bridge, collect);

    result.unwrap();
    assert_eq!(status.as_deref(), Some(b"200".as_slice()));
    assert_eq!(body, replacement);
    upstream_task.await.unwrap();
}

/// 🏷️ The origin decides which site to serve by the name the client asked
/// for, so that name has to survive the proxy — on HTTP/3 exactly as it
/// does on HTTP/1.1 and HTTP/2.
///
/// 🤡 It did not. This path set `Host` to the upstream's own dial address,
/// so an origin doing virtual-host routing served the default site to every
/// HTTP/3 request while the identical request over HTTP/1.1 reached the
/// right one. Measured on a public host: the origin saw
/// `Host: 127.0.0.1`. Nothing reported an error — the status stayed 200,
/// which is why a matrix that checked only status codes never saw it.
#[tokio::test]
async fn h3_bridge_forwards_the_host_the_client_asked_for() {
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = upstream.accept().await.unwrap();
        let mut connection = h2::server::handshake(stream).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        // 🌐 An h2 upstream carries the name in `:authority`, which is
        // where Pingora puts the `Host` it was handed.
        let seen = request
            .uri()
            .authority()
            .map(|authority| authority.to_string())
            .or_else(|| {
                request
                    .headers()
                    .get("host")
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_string)
            })
            .unwrap_or_default();
        let _ = seen_tx.send(seen);
        let response = http::Response::builder().status(200).body(()).unwrap();
        respond.send_response(response, true).unwrap();
        while connection.accept().await.is_some() {}
    });

    let state = proxy_state(HandlerConfig::ReverseProxy(Box::new(ReverseProxyConfig {
        upstreams: vec![format!("h2c://{upstream_address}")],
        ..Default::default()
    })));
    let proxy = PingclairProxy::new();
    let connector = pingora_core::connectors::http::Connector::new(Some(
        pingora_core::connectors::ConnectorOptions::new(16),
    ));
    let request = H3Request {
        method: "GET".to_string(),
        path: "/resource".to_string(),
        authority: "shop.example.test".to_string(),
        headers: vec![(
            http::header::HOST,
            http::HeaderValue::from_static("shop.example.test"),
        )],
    };
    let client_header = h3_request_header(&request, http::Method::GET).unwrap();
    let (body_tx, mut body_rx) = mpsc::channel(1);
    drop(body_tx);
    let (resp_tx, mut resp_rx) = mpsc::channel(8);
    let resp_tx = ResponseSink::new(resp_tx, Instant::now());
    let body_notify = Arc::new(Notify::new());

    reverse_proxy_upstream(
        &proxy,
        &connector,
        &state,
        0,
        state.first_proxy_index(0).unwrap(),
        &request,
        &client_header,
        &request.path,
        "127.0.0.1".parse().unwrap(),
        crate::outbound_proxy_protocol::OutboundProxyEndpoints::resolve(None, None),
        "127.0.0.1",
        "test-request-id",
        &ResponseHeaderPolicy::default(),
        0,
        None,
        None,
        0,
        &mut body_rx,
        &resp_tx,
        &body_notify,
        Instant::now(),
        &crate::http_policy::RequestVars::default(),
        None,
    )
    .await
    .unwrap();

    let _ = resp_rx.recv().await;
    let seen = seen_rx.await.unwrap();
    assert_eq!(
        seen, "shop.example.test",
        "the origin must be told the site the client asked for, not the \
         address this proxy happened to dial"
    );
    upstream_task.abort();
}

#[tokio::test]
async fn h3_bridge_respects_an_open_upstream_circuit() {
    use pingclair_core::config::CircuitBreakerConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut chunk).await.unwrap();
            assert!(read > 0, "H3 bridge request closed before its headers");
            request.extend_from_slice(&chunk[..read]);
        }
        stream
            .write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 6\r\nConnection: close\r\n\r\nfailed",
            )
            .await
            .unwrap();
    });

    let state = proxy_state(HandlerConfig::ReverseProxy(Box::new(ReverseProxyConfig {
        upstreams: vec![format!("http://{upstream_address}")],
        retry: Box::new(RetryConfig {
            max_attempts: 1,
            ..Default::default()
        }),
        circuit_breaker: Box::new(CircuitBreakerConfig {
            consecutive_failures: Some(1),
            open_duration_ms: 30_000,
            ..Default::default()
        }),
        ..Default::default()
    })));
    let proxy = PingclairProxy::new();
    let connector = pingora_core::connectors::http::Connector::new(Some(
        pingora_core::connectors::ConnectorOptions::new(16),
    ));
    let request = H3Request {
        method: "GET".to_string(),
        path: "/circuit".to_string(),
        authority: "example.test".to_string(),
        headers: Vec::new(),
    };
    let client_header = RequestHeader::build(http::Method::GET, b"/circuit", None).unwrap();

    let (body_tx, mut body_rx) = mpsc::channel(1);
    drop(body_tx);
    let (resp_tx, _resp_rx) = mpsc::channel(8);
    // 🧪 Handlers write through the observing sink, so tests build one too.
    let resp_tx = ResponseSink::new(resp_tx, Instant::now());
    reverse_proxy_upstream(
        &proxy,
        &connector,
        &state,
        0,
        state.first_proxy_index(0).unwrap(),
        &request,
        &client_header,
        &request.path,
        "127.0.0.1".parse().unwrap(),
        crate::outbound_proxy_protocol::OutboundProxyEndpoints::resolve(None, None),
        "127.0.0.1",
        "circuit-request-id",
        &ResponseHeaderPolicy::default(),
        0,
        None,
        None,
        0,
        &mut body_rx,
        &resp_tx,
        &Arc::new(Notify::new()),
        Instant::now(),
        &crate::http_policy::RequestVars::default(),
        None,
    )
    .await
    .unwrap();
    upstream_task.await.unwrap();

    let (body_tx, mut body_rx) = mpsc::channel(1);
    drop(body_tx);
    let (resp_tx, _resp_rx) = mpsc::channel(8);
    // 🧪 Handlers write through the observing sink, so tests build one too.
    let resp_tx = ResponseSink::new(resp_tx, Instant::now());
    let result = reverse_proxy_upstream(
        &proxy,
        &connector,
        &state,
        0,
        state.first_proxy_index(0).unwrap(),
        &request,
        &client_header,
        &request.path,
        "127.0.0.1".parse().unwrap(),
        crate::outbound_proxy_protocol::OutboundProxyEndpoints::resolve(None, None),
        "127.0.0.1",
        "circuit-request-id",
        &ResponseHeaderPolicy::default(),
        0,
        None,
        None,
        4,
        &mut body_rx,
        &resp_tx,
        &Arc::new(Notify::new()),
        Instant::now(),
        &crate::http_policy::RequestVars::default(),
        None,
    )
    .await;
    assert_eq!(result, Err((503, "Upstream Overloaded")));
}

#[tokio::test]
async fn h3_bridge_preserves_h2c_grpc_response_trailers() {
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let (response_read_tx, response_read_rx) = tokio::sync::oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = upstream.accept().await.unwrap();
        let mut connection = h2::server::handshake(stream).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), http::Method::POST);
        assert_eq!(
            request.headers().get("te").unwrap(),
            http::HeaderValue::from_static("trailers")
        );

        let response = http::Response::builder()
            .status(200)
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .body(())
            .unwrap();
        let mut body = respond.send_response(response, false).unwrap();
        body.send_data(Bytes::from_static(b"\0\0\0\0\0"), false)
            .unwrap();
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
        trailers.insert("grpc-message", http::HeaderValue::from_static("healthy"));
        body.send_trailers(trailers).unwrap();

        tokio::select! {
            _ = async {
                while connection.accept().await.is_some() {}
            } => {}
            _ = response_read_rx => {}
        }
    });

    let state = proxy_state(HandlerConfig::ReverseProxy(Box::new(ReverseProxyConfig {
        upstreams: vec![format!("h2c://{upstream_address}")],
        ..Default::default()
    })));
    let proxy = PingclairProxy::new();
    let connector = pingora_core::connectors::http::Connector::new(Some(
        pingora_core::connectors::ConnectorOptions::new(16),
    ));
    let request = H3Request {
        method: "POST".to_string(),
        path: "/grpc.health.v1.Health/Check".to_string(),
        authority: "example.test".to_string(),
        headers: vec![
            (
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("application/grpc"),
            ),
            (http::header::TE, http::HeaderValue::from_static("trailers")),
        ],
    };
    let mut client_header =
        RequestHeader::build(http::Method::POST, b"/grpc.health.v1.Health/Check", None).unwrap();
    client_header
        .insert_header(http::header::CONTENT_TYPE, "application/grpc")
        .unwrap();
    client_header.insert_header("te", "trailers").unwrap();
    let (body_tx, mut body_rx) = mpsc::channel(1);
    drop(body_tx);
    let (resp_tx, mut resp_rx) = mpsc::channel(8);
    // 🧪 Handlers write through the observing sink, so tests build one too.
    let resp_tx = ResponseSink::new(resp_tx, Instant::now());
    let body_notify = Arc::new(Notify::new());

    reverse_proxy_upstream(
        &proxy,
        &connector,
        &state,
        0,
        state.first_proxy_index(0).unwrap(),
        &request,
        &client_header,
        &request.path,
        "127.0.0.1".parse().unwrap(),
        crate::outbound_proxy_protocol::OutboundProxyEndpoints::resolve(None, None),
        "127.0.0.1",
        "test-request-id",
        &ResponseHeaderPolicy::default(),
        0,
        None,
        None,
        0,
        &mut body_rx,
        &resp_tx,
        &body_notify,
        Instant::now(),
        &crate::http_policy::RequestVars::default(),
        None,
    )
    .await
    .unwrap();

    let headers = resp_rx.recv().await.unwrap();
    assert!(matches!(headers.msg, RespMsg::Headers(_, false)));
    let body = resp_rx.recv().await.unwrap();
    assert!(matches!(
        body.msg,
        RespMsg::Body(ref bytes, false) if bytes.as_ref() == b"\0\0\0\0\0"
    ));
    let trailers = resp_rx.recv().await.unwrap();
    let RespMsg::Trailers(trailers) = trailers.msg else {
        panic!("expected H3 response trailers");
    };
    assert!(
        trailers
            .iter()
            .any(|header| header.name() == b"grpc-status" && header.value() == b"0")
    );
    assert!(
        trailers
            .iter()
            .any(|header| header.name() == b"grpc-message" && header.value() == b"healthy")
    );

    response_read_tx.send(()).unwrap();
    upstream_task.await.unwrap();
}

#[tokio::test]
async fn h3_pipeline_applies_cors_regex_rewrite_and_terminal_response() {
    let handler = HandlerConfig::Pipeline {
        handlers: vec![
            HandlerElement::plain(HandlerConfig::Cors {
                allowed_origins: vec!["https://app.example".to_string()],
                allowed_methods: vec!["GET".to_string()],
                allowed_headers: vec!["content-type".to_string()],
                exposed_headers: vec!["x-request-id".to_string()],
                allow_credentials: true,
                max_age: 600,
            }),
            HandlerElement::plain(HandlerConfig::Rewrite {
                strip_prefix: None,
                strip_suffix: None,
                replace: None,
                regex: Some(r"^/old/(.*)$".to_string()),
                regex_replace: Some("/new/$1".to_string()),
                method: None,
            }),
            HandlerElement::plain(HandlerConfig::Respond {
                status: Some(200),
                body: Some(pingclair_core::config::ConfigText::Template(
                    "ok".to_string(),
                )),
                headers: BTreeMap::new(),
            }),
        ],
    };
    let state = proxy_state(handler.clone());
    let mut request = RequestHeader::build(http::Method::GET, b"/old/item?q=1", None).unwrap();
    request
        .insert_header("origin", "https://app.example")
        .unwrap();
    let mut uri = "/old/item?q=1".to_string();
    let mut policy = ResponseHeaderPolicy::default();

    let plan = plan_h3_handler(
        &state.config.routes[0].handler,
        &state,
        0,
        &mut request,
        &mut uri,
        &mut policy,
        "203.0.113.7",
        None,
        None,
        &mut crate::http_policy::RequestVars::default(),
        &mut None,
        &mut RequestBodyPlan::default(),
    )
    .await
    .unwrap();

    assert!(matches!(
        plan,
        H3Plan::Terminal(H3Terminal::Respond { status: 200, .. })
    ));
    assert_eq!(uri, "/new/item?q=1");
    assert_eq!(
        request.uri.path_and_query().unwrap().as_str(),
        "/new/item?q=1"
    );
    assert!(policy.set_headers().any(|(name, value)| {
        name == "access-control-allow-origin" && value == "https://app.example"
    }));
}

/// 🧭 A local body carries `text/plain; charset=utf-8` on HTTP/3 too.
///
/// `respond` and `error` build their own header maps on this path, and
/// the default Caddy applies to those bodies was only wired into the
/// HTTP/1.1 and HTTP/2 builders: one route carried the field on two
/// transports and no field at all on the third (#306). A configured
/// `Content-Type` still wins, exactly as it does on H1/H2.
#[tokio::test]
async fn h3_local_bodies_default_to_text_plain() {
    let default_expected = Some("text/plain; charset=utf-8");
    let cases = [
        (
            "respond",
            HandlerConfig::Respond {
                status: Some(200),
                body: Some(pingclair_core::config::ConfigText::Template(
                    "hello".to_string(),
                )),
                headers: BTreeMap::new(),
            },
        ),
        (
            "error",
            HandlerConfig::Error {
                status: 500,
                message: None,
            },
        ),
    ];

    for (name, handler) in cases {
        let state = proxy_state(handler.clone());
        let mut request = RequestHeader::build(http::Method::GET, b"/", None).unwrap();
        let mut uri = "/".to_string();
        let mut policy = ResponseHeaderPolicy::default();
        let plan = plan_h3_handler(
            &handler,
            &state,
            0,
            &mut request,
            &mut uri,
            &mut policy,
            "203.0.113.7",
            None,
            None,
            &mut crate::http_policy::RequestVars::default(),
            &mut None,
            &mut RequestBodyPlan::default(),
        )
        .await
        .unwrap();

        let H3Plan::Terminal(H3Terminal::Respond { headers, .. }) = plan else {
            panic!("{name} must terminate with a local response");
        };
        assert_eq!(
            headers.get("Content-Type").map(String::as_str),
            default_expected,
            "{name} must carry Caddy's default Content-Type on HTTP/3"
        );
    }

    // 🎛️ The operator's own type is the answer when they write one.
    let handler = HandlerConfig::Respond {
        status: Some(200),
        body: Some(pingclair_core::config::ConfigText::Template(
            "{}".to_string(),
        )),
        headers: BTreeMap::from([("content-type".to_string(), "application/json".to_string())]),
    };
    let state = proxy_state(handler.clone());
    let mut request = RequestHeader::build(http::Method::GET, b"/", None).unwrap();
    let mut uri = "/".to_string();
    let mut policy = ResponseHeaderPolicy::default();
    let plan = plan_h3_handler(
        &handler,
        &state,
        0,
        &mut request,
        &mut uri,
        &mut policy,
        "203.0.113.7",
        None,
        None,
        &mut crate::http_policy::RequestVars::default(),
        &mut None,
        &mut RequestBodyPlan::default(),
    )
    .await
    .unwrap();
    let H3Plan::Terminal(H3Terminal::Respond { headers, .. }) = plan else {
        panic!("a configured respond must terminate with a local response");
    };
    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("application/json"),
        "a configured Content-Type must not be replaced by the default"
    );
}

#[tokio::test]
async fn h3_preflight_rejects_before_terminal_handler() {
    let handler = HandlerConfig::Pipeline {
        handlers: vec![
            HandlerElement::plain(HandlerConfig::Cors {
                allowed_origins: vec!["https://app.example".to_string()],
                allowed_methods: vec!["GET".to_string()],
                allowed_headers: vec!["content-type".to_string()],
                exposed_headers: Vec::new(),
                allow_credentials: false,
                max_age: 600,
            }),
            HandlerElement::plain(HandlerConfig::Respond {
                status: Some(200),
                body: Some(pingclair_core::config::ConfigText::Template(
                    "must not run".to_string(),
                )),
                headers: BTreeMap::new(),
            }),
        ],
    };
    let state = proxy_state(handler.clone());
    let mut request = RequestHeader::build(http::Method::OPTIONS, b"/resource", None).unwrap();
    request
        .insert_header("origin", "https://app.example")
        .unwrap();
    request
        .insert_header("access-control-request-method", "DELETE")
        .unwrap();
    let mut uri = "/resource".to_string();
    let mut policy = ResponseHeaderPolicy::default();

    let plan = plan_h3_handler(
        &state.config.routes[0].handler,
        &state,
        0,
        &mut request,
        &mut uri,
        &mut policy,
        "203.0.113.7",
        None,
        None,
        &mut crate::http_policy::RequestVars::default(),
        &mut None,
        &mut RequestBodyPlan::default(),
    )
    .await
    .unwrap();

    assert!(matches!(
        plan,
        H3Plan::Respond(H3ImmediateResponse { status: 403, .. })
    ));
}

#[tokio::test]
async fn h3_vars_set_values_visible_to_later_placeholders() {
    let handler = HandlerConfig::Pipeline {
        handlers: vec![
            HandlerElement::plain(HandlerConfig::Vars {
                values: BTreeMap::from([("who".to_string(), "h3".to_string())]),
            }),
            HandlerElement::plain(HandlerConfig::Respond {
                status: Some(200),
                body: Some(pingclair_core::config::ConfigText::Template(
                    "{http.vars.who}".to_string(),
                )),
                headers: BTreeMap::new(),
            }),
        ],
    };
    let state = proxy_state(handler.clone());
    let mut request = RequestHeader::build(http::Method::GET, b"/", None).unwrap();
    let mut uri = "/".to_string();
    let mut policy = ResponseHeaderPolicy::default();

    let plan = plan_h3_handler(
        &handler,
        &state,
        0,
        &mut request,
        &mut uri,
        &mut policy,
        "203.0.113.7",
        None,
        None,
        &mut crate::http_policy::RequestVars::default(),
        &mut None,
        &mut RequestBodyPlan::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        plan,
        H3Plan::Terminal(H3Terminal::Respond {
            body: Some(ref body),
            ..
        }) if body == "h3"
    ));
}

#[tokio::test]
async fn h3_header_policy_survives_basic_auth_rejection() {
    let handler = HandlerConfig::Pipeline {
        handlers: vec![
            HandlerElement::plain(HandlerConfig::Headers {
                set: BTreeMap::from([("x-policy".to_string(), "active".into())]),
                add: BTreeMap::new(),
                remove: Vec::new(),
                replace: Vec::new(),
                default_set: Default::default(),
                require: None,
            }),
            HandlerElement::plain(HandlerConfig::BasicAuth {
                realm: "Restricted".to_string(),
                credentials: vec![BasicAuthCredential {
                    username: "alice".to_string(),
                    password: "$2y$04$BjuNmKvAV.mEi7.yFrazX.S6w6OO7H0BzQfyVVFZBq/qbVXCVNX4W"
                        .to_string(),
                    algorithm: pingclair_core::config::BasicAuthAlgorithm::Bcrypt,
                }],
            }),
        ],
    };
    let state = proxy_state(handler.clone());
    let mut request = RequestHeader::build(http::Method::GET, b"/private", None).unwrap();
    let mut uri = "/private".to_string();
    let mut policy = ResponseHeaderPolicy::default();

    let plan = plan_h3_handler(
        &handler,
        &state,
        0,
        &mut request,
        &mut uri,
        &mut policy,
        "203.0.113.7",
        None,
        None,
        &mut crate::http_policy::RequestVars::default(),
        &mut None,
        &mut RequestBodyPlan::default(),
    )
    .await
    .unwrap();

    assert!(matches!(
        plan,
        H3Plan::Respond(H3ImmediateResponse { status: 401, .. })
    ));
    assert!(
        policy
            .set_headers()
            .any(|(name, value)| name == "x-policy" && value == "active")
    );
}

/// 🧭 A `header` block gated by `match { … }` on the HTTP/3 side.
///
/// The two transports must not disagree about what one configuration
/// means, and this is the half the H1/H2 unit tests cannot see: H3's
/// response is a header list rather than a `ResponseHeader`, so the gate is
/// evaluated through `gate_header_view` instead.
#[test]
fn a_gated_header_block_applies_on_h3_only_to_the_response_it_names() {
    let mut policy = ResponseHeaderPolicy::default();
    let mut ops = ResponseHeaderPolicy::default();
    ops.set("x-conditional", "yes");
    policy.merge_block(
        Some(pingclair_core::config::ResponseMatcher {
            status_codes: vec![404],
            headers: std::collections::BTreeMap::new(),
        }),
        ops,
    );

    let mut not_found = vec![quiche::h3::Header::new(b":status", b"404")];
    apply_h3_response_policy(&mut not_found, &policy, "req-1", None);
    assert!(
        h3_values(&not_found, "x-conditional") == ["yes"],
        "the gate named 404, so the block applies: {not_found:?}"
    );

    let mut ok = vec![quiche::h3::Header::new(b":status", b"200")];
    apply_h3_response_policy(&mut ok, &policy, "req-1", None);
    assert!(
        h3_values(&ok, "x-conditional").is_empty(),
        "the same block on a 200 must do nothing: {ok:?}"
    );
}

/// 🧭 The `header` form of the gate, on the transport that reads it back.
#[test]
fn an_h3_gate_can_name_a_response_header() {
    let mut policy = ResponseHeaderPolicy::default();
    let mut ops = ResponseHeaderPolicy::default();
    ops.set("x-follows", "yes");
    policy.merge_block(
        Some(pingclair_core::config::ResponseMatcher {
            status_codes: Vec::new(),
            headers: [("x-backend".to_string(), vec!["plain".to_string()])]
                .into_iter()
                .collect(),
        }),
        ops,
    );

    let mut tagged = vec![
        quiche::h3::Header::new(b":status", b"200"),
        quiche::h3::Header::new(b"x-backend", b"plain"),
    ];
    apply_h3_response_policy(&mut tagged, &policy, "req-1", None);
    assert_eq!(h3_values(&tagged, "x-follows"), ["yes"]);

    let mut untagged = vec![quiche::h3::Header::new(b":status", b"200")];
    apply_h3_response_policy(&mut untagged, &policy, "req-1", None);
    assert!(
        h3_values(&untagged, "x-follows").is_empty(),
        "a response without the named header must not be edited: {untagged:?}"
    );
}

/// 🔎 The values one H3 header carries, in order.
pub(super) fn h3_values(headers: &[quiche::h3::Header], name: &str) -> Vec<String> {
    headers
        .iter()
        .filter(|header| header.name().eq_ignore_ascii_case(name.as_bytes()))
        .map(|header| String::from_utf8_lossy(header.value()).into_owned())
        .collect()
}

#[tokio::test]
async fn h3_handle_path_rewrites_the_terminal_uri() {
    let handler = HandlerConfig::HandlePath {
        prefix: "/api".to_string(),
        handlers: vec![HandlerElement::plain(HandlerConfig::ReverseProxy(
            Default::default(),
        ))],
    };
    let state = proxy_state(handler.clone());
    let mut request = RequestHeader::build(http::Method::GET, b"/api/users?q=1", None).unwrap();
    let mut uri = "/api/users?q=1".to_string();
    let mut policy = ResponseHeaderPolicy::default();

    let plan = plan_h3_handler(
        &state.config.routes[0].handler,
        &state,
        0,
        &mut request,
        &mut uri,
        &mut policy,
        "203.0.113.7",
        None,
        None,
        &mut crate::http_policy::RequestVars::default(),
        &mut None,
        &mut RequestBodyPlan::default(),
    )
    .await
    .unwrap();

    assert!(matches!(
        plan,
        H3Plan::Terminal(H3Terminal::ReverseProxy { .. })
    ));
    assert_eq!(uri, "/users?q=1");
}

/// 🔤 `handle_path /API/*` is chosen for `/api/users` because route paths
/// ignore case (#198), so HTTP/3 must strip that prefix too (#214).
#[tokio::test]
async fn h3_handle_path_strips_a_prefix_spelled_in_another_case() {
    let handler = HandlerConfig::HandlePath {
        prefix: "/API".to_string(),
        handlers: vec![HandlerElement::plain(HandlerConfig::ReverseProxy(
            Default::default(),
        ))],
    };
    let state = proxy_state(handler.clone());
    let mut request = RequestHeader::build(http::Method::GET, b"/api/users?q=1", None).unwrap();
    let mut uri = "/api/users?q=1".to_string();
    let mut policy = ResponseHeaderPolicy::default();

    let plan = plan_h3_handler(
        &state.config.routes[0].handler,
        &state,
        0,
        &mut request,
        &mut uri,
        &mut policy,
        "203.0.113.7",
        None,
        None,
        &mut crate::http_policy::RequestVars::default(),
        &mut None,
        &mut RequestBodyPlan::default(),
    )
    .await
    .unwrap();

    assert!(matches!(
        plan,
        H3Plan::Terminal(H3Terminal::ReverseProxy { .. })
    ));
    assert_eq!(
        (uri.as_str(), request.uri.to_string()),
        ("/users?q=1", "/users?q=1".to_string())
    );
}

/// 🧭 A standalone interceptor survives planning until the proxied response arrives.
#[tokio::test]
async fn h3_standalone_intercept_registers_response_handlers() {
    let response_handler = pingclair_core::config::ResponseHandlerConfig {
        matcher: Some(pingclair_core::config::ResponseMatcher {
            status_codes: vec![418],
            headers: BTreeMap::new(),
        }),
        status_code: Some("201".to_string()),
        handlers: Vec::new(),
    };
    let handler = HandlerConfig::Pipeline {
        handlers: vec![
            HandlerElement::plain(HandlerConfig::Intercept {
                handlers: vec![response_handler.clone()],
            }),
            HandlerElement::plain(HandlerConfig::ReverseProxy(Default::default())),
        ],
    };
    let state = proxy_state(handler.clone());
    let mut request = RequestHeader::build(http::Method::GET, b"/probe", None).unwrap();
    let mut uri = "/probe".to_string();
    let mut policy = ResponseHeaderPolicy::default();
    let mut registered = None;

    let plan = plan_h3_handler(
        &state.config.routes[0].handler,
        &state,
        0,
        &mut request,
        &mut uri,
        &mut policy,
        "203.0.113.7",
        None,
        None,
        &mut crate::http_policy::RequestVars::default(),
        &mut registered,
        &mut RequestBodyPlan::default(),
    )
    .await
    .unwrap();

    assert!(matches!(
        plan,
        H3Plan::Terminal(H3Terminal::ReverseProxy { .. })
    ));
    let registered = registered.expect("the intercept handlers must survive planning");
    assert_eq!(registered.len(), 1);
    assert_eq!(registered[0].status_code.as_deref(), Some("201"));
    assert_eq!(
        registered[0]
            .matcher
            .as_ref()
            .map(|matcher| matcher.status_codes.as_slice()),
        Some([418].as_slice())
    );
}

/// 🧭 A local H3 response enters the same standalone response decision.
#[tokio::test]
async fn h3_standalone_intercept_replaces_local_response() {
    let handlers = vec![pingclair_core::config::ResponseHandlerConfig {
        matcher: Some(pingclair_core::config::ResponseMatcher {
            status_codes: vec![418],
            headers: BTreeMap::new(),
        }),
        status_code: None,
        handlers: vec![HandlerConfig::Respond {
            status: Some(201),
            body: Some(pingclair_core::config::ConfigText::Template(
                "wrapped-local".to_string(),
            )),
            headers: BTreeMap::new(),
        }],
    }];
    let state = proxy_state(HandlerConfig::Respond {
        status: Some(418),
        body: Some(pingclair_core::config::ConfigText::Template(
            "original".to_string(),
        )),
        headers: BTreeMap::new(),
    });
    let request = RequestHeader::build(http::Method::GET, b"/probe", None).unwrap();
    let (resp_tx, mut resp_rx) = mpsc::channel(8);
    // 🧪 Handlers write through the observing sink, so tests build one too.
    let resp_tx = ResponseSink::new(resp_tx, Instant::now());

    send_h3_local_response(
        &resp_tx,
        0,
        &state,
        &request,
        "/probe",
        "203.0.113.7",
        &crate::http_policy::RequestVars::default(),
        Some(&handlers),
        418,
        http::HeaderMap::new(),
        H3LocalBody::Bytes(Bytes::from_static(b"original")),
        &ResponseHeaderPolicy::default(),
        "request-id",
        None,
        &mut None,
    )
    .await
    .unwrap();

    let headers = resp_rx.recv().await.unwrap();
    let RespMsg::Headers(headers, false) = headers.msg else {
        panic!("expected replacement response headers");
    };
    assert!(
        headers
            .iter()
            .any(|header| header.name() == b":status" && header.value() == b"201")
    );
    let body = resp_rx.recv().await.unwrap();
    assert!(matches!(
        body.msg,
        RespMsg::Body(ref bytes, true) if bytes.as_ref() == b"wrapped-local"
    ));
}

#[tokio::test]
async fn h3_respond_expands_placeholders_like_h1_h2() {
    let handler = HandlerConfig::Respond {
        status: Some(200),
        body: Some(pingclair_core::config::ConfigText::Template(
            "path={path} scheme={scheme} host={host} remote={client_ip}".to_string(),
        )),
        headers: BTreeMap::new(),
    };
    let state = proxy_state(handler.clone());
    let mut request = RequestHeader::build(http::Method::GET, b"/probe?q=1", None).unwrap();
    request.insert_header("host", "probe.example").unwrap();
    let mut uri = "/probe?q=1".to_string();
    let mut policy = ResponseHeaderPolicy::default();

    let plan = plan_h3_handler(
        &state.config.routes[0].handler,
        &state,
        0,
        &mut request,
        &mut uri,
        &mut policy,
        "203.0.113.7",
        None,
        None,
        &mut crate::http_policy::RequestVars::default(),
        &mut None,
        &mut RequestBodyPlan::default(),
    )
    .await
    .unwrap();

    match plan {
        H3Plan::Terminal(H3Terminal::Respond { body, .. }) => {
            assert_eq!(
                body.as_deref(),
                Some("path=/probe scheme=https host=probe.example remote=203.0.113.7")
            );
        }
        _ => panic!("expected a respond terminal"),
    }
}

#[tokio::test]
async fn h3_redirect_expands_the_verified_client_ip() {
    let handler = HandlerConfig::Redirect {
        to: pingclair_core::config::ConfigText::Template(
            "https://{host}/from/{client_ip}".to_string(),
        ),
        code: 302,
    };
    let state = proxy_state(handler.clone());
    let mut request = RequestHeader::build(http::Method::GET, b"/probe", None).unwrap();
    request.insert_header("host", "probe.example").unwrap();
    let mut uri = "/probe".to_string();
    let mut policy = ResponseHeaderPolicy::default();

    let plan = plan_h3_handler(
        &state.config.routes[0].handler,
        &state,
        0,
        &mut request,
        &mut uri,
        &mut policy,
        "203.0.113.9",
        None,
        None,
        &mut crate::http_policy::RequestVars::default(),
        &mut None,
        &mut RequestBodyPlan::default(),
    )
    .await
    .unwrap();

    match plan {
        H3Plan::Terminal(H3Terminal::Redirect { to, .. }) => {
            assert_eq!(to, "https://probe.example/from/203.0.113.9");
        }
        _ => panic!("expected a redirect terminal"),
    }
}

#[tokio::test]
async fn h3_pipeline_elements_respect_their_own_matchers() {
    let handler = HandlerConfig::Pipeline {
        handlers: vec![
            HandlerElement::with_matcher(
                Matcher::Path {
                    patterns: vec!["/admin/*".to_string()],
                },
                HandlerConfig::Respond {
                    status: Some(200),
                    body: Some(pingclair_core::config::ConfigText::Template(
                        "SECRET".to_string(),
                    )),
                    headers: BTreeMap::new(),
                },
            ),
            HandlerElement::plain(HandlerConfig::Respond {
                status: Some(200),
                body: Some(pingclair_core::config::ConfigText::Template(
                    "public".to_string(),
                )),
                headers: BTreeMap::new(),
            }),
        ],
    };
    let state = proxy_state(handler.clone());
    let precompile = state
        .router
        .compiled_route(0)
        .map(|route| &route.matcher_precompile);

    let mut request = RequestHeader::build(http::Method::GET, b"/admin/secrets", None).unwrap();
    let mut uri = "/admin/secrets".to_string();
    let mut policy = ResponseHeaderPolicy::default();
    let plan = plan_h3_handler(
        &state.config.routes[0].handler,
        &state,
        0,
        &mut request,
        &mut uri,
        &mut policy,
        "203.0.113.7",
        precompile,
        None,
        &mut crate::http_policy::RequestVars::default(),
        &mut None,
        &mut RequestBodyPlan::default(),
    )
    .await
    .unwrap();
    let H3Plan::Terminal(H3Terminal::Respond { body, .. }) = plan else {
        panic!("expected a respond terminal");
    };
    assert_eq!(body.as_deref(), Some("SECRET"));

    let mut request = RequestHeader::build(http::Method::GET, b"/public", None).unwrap();
    let mut uri = "/public".to_string();
    let mut policy = ResponseHeaderPolicy::default();
    let plan = plan_h3_handler(
        &state.config.routes[0].handler,
        &state,
        0,
        &mut request,
        &mut uri,
        &mut policy,
        "203.0.113.7",
        precompile,
        None,
        &mut crate::http_policy::RequestVars::default(),
        &mut None,
        &mut RequestBodyPlan::default(),
    )
    .await
    .unwrap();
    let H3Plan::Terminal(H3Terminal::Respond { body, .. }) = plan else {
        panic!("expected the second respond terminal");
    };
    assert_eq!(body.as_deref(), Some("public"));
}

/// 🔐 HTTP/3 is always encrypted, so the built-in HSTS value reaches a
/// site with no ACME or certificate policy (the `tls internal` shape),
/// and yields to a value the operator already set.
#[test]
fn h3_builtin_hsts_needs_no_tls_policy_and_yields_to_the_operator() {
    let state = ProxyState::new(ServerConfig {
        tls: None,
        security: pingclair_core::config::SecurityConfig {
            enabled: true,
            hsts: Some(pingclair_core::config::HstsConfig {
                max_age: 60,
                include_subdomains: false,
                preload: false,
            }),
            ..Default::default()
        },
        ..Default::default()
    });
    let sts = |headers: &[quiche::h3::Header]| -> Vec<Vec<u8>> {
        headers
            .iter()
            .filter(|header| header.name() == b"strict-transport-security")
            .map(|header| header.value().to_vec())
            .collect()
    };
    let policy = ResponseHeaderPolicy::default();
    let mut headers = vec![quiche::h3::Header::new(b":status", b"200")];
    apply_h3_response_policy(&mut headers, &policy, "request-123", Some(&state));
    assert_eq!(sts(&headers), [b"max-age=60".to_vec()]);

    let mut operator = ResponseHeaderPolicy::default();
    operator.set("Strict-Transport-Security", "max-age=5");
    let mut headers = vec![quiche::h3::Header::new(b":status", b"200")];
    apply_h3_response_policy(&mut headers, &operator, "request-123", Some(&state));
    assert_eq!(sts(&headers), [b"max-age=5".to_vec()]);
}

#[test]
fn h3_response_policy_replaces_removes_and_appends_headers() {
    let mut headers = vec![
        quiche::h3::Header::new(b":status", b"200"),
        quiche::h3::Header::new(b"x-old", b"remove-me"),
        quiche::h3::Header::new(b"x-set", b"old"),
    ];
    let mut policy = ResponseHeaderPolicy::default();
    policy.set("x-set", "new");
    policy.add("vary", "Origin");
    policy.remove("x-old");
    apply_h3_response_policy(&mut headers, &policy, "request-123", None);

    assert!(!headers.iter().any(|header| header.name() == b"x-old"));
    assert!(
        headers
            .iter()
            .any(|header| header.name() == b"x-set" && header.value() == b"new")
    );
    assert!(
        headers
            .iter()
            .any(|header| header.name() == b"vary" && header.value() == b"Origin")
    );
    assert!(
        headers
            .iter()
            .any(|header| { header.name() == b"x-request-id" && header.value() == b"request-123" })
    );
}

// MARK: - Cross-transport policy parity

/// 🔀 Renders a policy the way the HTTP/1.1 and HTTP/2 path renders it.
///
/// `via_hop` is `None` on purpose: H3 appends `Via` at its own call sites
/// rather than inside [`apply_h3_response_policy`], so including it here
/// would compare two things that were never meant to line up. Everything
/// else in the shared policy — replacements, appends, removals, the
/// `Server` decision and the request id — is common ground.
fn rendered_by_pingora(policy: &ResponseHeaderPolicy) -> Vec<(String, String)> {
    let mut response = pingora_http::ResponseHeader::build(200, None).unwrap();
    policy
        .apply_pingora(
            &mut response,
            &http::HeaderValue::from_static("request-123"),
            None,
        )
        .expect("the policy must apply cleanly");
    let mut rendered: Vec<(String, String)> = response
        .headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_ascii_lowercase(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect();
    rendered.sort();
    rendered
}

/// 🔀 Renders the same policy the way the HTTP/3 path renders it.
fn rendered_by_h3(policy: &ResponseHeaderPolicy) -> Vec<(String, String)> {
    let mut headers = vec![quiche::h3::Header::new(b":status", b"200")];
    apply_h3_response_policy(&mut headers, policy, "request-123", None);
    let mut rendered: Vec<(String, String)> = headers
        .iter()
        // 🚫 `:status` has no HeaderMap counterpart; it is framing, not a field.
        .filter(|header| !header.name().starts_with(b":"))
        .map(|header| {
            (
                String::from_utf8_lossy(header.name()).to_ascii_lowercase(),
                String::from_utf8_lossy(header.value()).into_owned(),
            )
        })
        .collect();
    rendered.sort();
    rendered
}

/// 🛡️ The shared policy layer must mean the same thing on both transports.
///
/// This exists because it keeps not being true. The most recent instance:
/// `apply_pingora` looked an appended header's precomputed value up by
/// name instead of by position, so a route with `header +Vary
/// Accept-Encoding` merged with CORS emitted `Vary: Accept-Encoding`
/// twice and dropped `Vary: Origin` — while H3, which reads the pairs
/// directly, stayed correct. Both transports had their own passing tests;
/// nothing compared them to each other.
///
/// Comparison is over the sorted multiset rather than the sequence,
/// because `set` is a `HashMap` and its iteration order is not stable.
/// A multiset still distinguishes the failure above: emitting one value
/// twice is not the same bag as emitting two different values once each.
#[test]
fn both_transports_render_the_same_policy_identically() {
    let cases: Vec<(&str, ResponseHeaderPolicy)> = vec![
        ("empty", ResponseHeaderPolicy::default()),
        ("one replacement", {
            let mut policy = ResponseHeaderPolicy::default();
            policy.set("x-set", "value");
            policy
        }),
        ("one append", {
            let mut policy = ResponseHeaderPolicy::default();
            policy.add("vary", "Origin");
            policy
        }),
        // 🚨 The regression that motivated this test.
        ("the same name appended twice", {
            let mut policy = ResponseHeaderPolicy::default();
            policy.add("vary", "Accept-Encoding");
            policy.add("vary", "Origin");
            policy
        }),
        ("the same name appended three times", {
            let mut policy = ResponseHeaderPolicy::default();
            policy.add("link", "</a.css>; rel=preload");
            policy.add("link", "</b.js>; rel=preload");
            policy.add("link", "</c.png>; rel=preload");
            policy
        }),
        // 🔗 The reachable shape: a route policy merged with a CORS decision.
        ("a merged route and CORS policy", {
            let mut route = ResponseHeaderPolicy::default();
            route.add("vary", "Accept-Encoding");
            route.set("cache-control", "public, max-age=60");
            let mut cors = ResponseHeaderPolicy::default();
            cors.add("vary", "Origin");
            cors.set("access-control-allow-origin", "https://example.test");
            route.merge(cors);
            route
        }),
        ("a replacement that is also removed", {
            let mut policy = ResponseHeaderPolicy::default();
            policy.set("x-temp", "value");
            policy.remove("x-temp");
            policy
        }),
        ("a suppressed Server header", {
            let mut policy = ResponseHeaderPolicy::default();
            policy.remove("server");
            policy
        }),
        ("appends and removals of unrelated names", {
            let mut policy = ResponseHeaderPolicy::default();
            policy.add("x-keep", "one");
            policy.add("x-keep", "two");
            policy.remove("x-gone");
            policy.set("x-set", "final");
            policy
        }),
    ];

    for (description, policy) in cases {
        assert_eq!(
            rendered_by_pingora(&policy),
            rendered_by_h3(&policy),
            "H1/H2 and H3 disagreed on the policy for: {description}"
        );
    }
}

#[test]
fn both_transports_resolve_geoip2_vars_and_modes_identically() {
    let fixtures =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../pingclair-core/tests/fixtures");
    let city = fixtures
        .join("city_primary.mmdb")
        .to_string_lossy()
        .into_owned();
    let asn = fixtures
        .join("asn_primary.mmdb")
        .to_string_lossy()
        .into_owned();

    let make_state = |mode| {
        ProxyState::new(ServerConfig {
            routes: vec![RouteConfig {
                path: "/*".to_string(),
                matcher: Some(pingclair_core::config::Matcher::Vars {
                    name: "{geoip2.city_name}".to_string(),
                    values: vec!["San Francisco".to_string()],
                }),
                handler: HandlerConfig::Respond {
                    status: Some(200),
                    body: Some(pingclair_core::config::ConfigText::Template(
                        "{geoip2.country_code}:{geoip2.city_name}:{geoip2.autonomous_system_number}"
                            .to_string(),
                    )),
                    headers: Default::default(),
                },
                methods: None,
            }],
            geoip2_vars: Some(pingclair_core::config::Geoip2VarsConfig {
                mode,
                db_paths: vec![city.clone(), asn.clone()],
            }),
            ..Default::default()
        })
    };

    let peer_ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let client_ip: std::net::IpAddr = "203.0.113.42".parse().unwrap();
    let req = pingora_http::RequestHeader::build("GET", b"/", None).unwrap();

    // TrustedProxies uses `verified_client_ip`, populates matcher vars, and resolves template placeholders identically across H1/H2 and H3.
    let trusted_state = make_state(pingclair_core::config::Geoip2VarsMode::TrustedProxies);
    let mut vars_h12 = crate::http_policy::RequestVars::default();
    trusted_state.init_request_geoip2(&mut vars_h12, peer_ip, client_ip);
    let mut vars_h3 = crate::http_policy::RequestVars::default();
    trusted_state.init_request_geoip2(&mut vars_h3, peer_ip, client_ip);

    assert_eq!(vars_h12.get("geoip2.city_name"), Some("San Francisco"));
    assert_eq!(vars_h3.get("geoip2.city_name"), Some("San Francisco"));
    assert_eq!(
        crate::server::resolve_caddy_placeholders(
            &pingclair_core::config::ConfigText::Template(
                "{geoip2.country_code}:{geoip2.city_name}:{geoip2.autonomous_system_number}"
                    .to_string(),
            ),
            &req,
            Some("203.0.113.42"),
            "https",
            &vars_h3,
        )
        .as_ref(),
        "US:San Francisco:64496"
    );

    // Strict mode ignores `verified_client_ip` and looks up `peer_ip` (`127.0.0.1`), returning empty.
    let strict_state = make_state(pingclair_core::config::Geoip2VarsMode::Strict);
    let mut strict_vars = crate::http_policy::RequestVars::default();
    strict_state.init_request_geoip2(&mut strict_vars, peer_ip, client_ip);
    assert_eq!(strict_vars.resolve_geoip2("geoip2.country_code"), "");
    assert_eq!(strict_vars.get("geoip2.city_name"), Some(""));
}

#[tokio::test]
async fn h3_bridge_emits_proxy_protocol_v2_before_tls_client_hello_and_disables_reuse() {
    use pingclair_core::config::{ProxyProtocolVersion, UpstreamTlsConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (cert_pem, key_pem) = self_signed_pem(&["mail.example.com"]);
    let staging = tempfile::tempdir().unwrap();
    let cert_path = staging.path().join("stalwart.crt");
    let key_path = staging.path().join("stalwart.key");
    std::fs::write(&cert_path, &cert_pem).unwrap();
    std::fs::write(&key_path, &key_pem).unwrap();

    let mut builder =
        pingora_core::tls::ssl::SslContext::builder(pingora_core::tls::ssl::SslMethod::tls())
            .unwrap();
    builder.set_certificate_chain_file(&cert_path).unwrap();
    builder
        .set_private_key_file(&key_path, pingora_core::tls::ssl::SslFiletype::PEM)
        .unwrap();
    let tls_ctx = builder.build();

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();

    let seen = Arc::new(tokio::sync::Mutex::new(Vec::<(u16, u16, [u8; 4])>::new()));
    let seen_clone = Arc::clone(&seen);
    let upstream_task = tokio::spawn(async move {
        let _staging = staging;
        for idx in 0..2usize {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let mut hdr = [0u8; 28];
            stream.read_exact(&mut hdr).await.unwrap();
            assert_eq!(&hdr[..12], b"\r\n\r\n\0\r\nQUIT\n");
            assert_eq!(hdr[12], 0x21);
            assert_eq!(hdr[13], 0x11);
            assert_eq!(&hdr[14..16], &[0x00, 0x0c]);
            let mut peek_ch = [0u8; 2];
            stream.peek(&mut peek_ch).await.unwrap();
            assert_eq!(
                peek_ch[0], 0x16,
                "TLS ClientHello handshake record must follow PROXY v2"
            );
            assert_eq!(peek_ch[1], 0x03);

            let src_ip: [u8; 4] = hdr[16..20].try_into().unwrap();
            let src_port = u16::from_be_bytes([hdr[24], hdr[25]]);
            let dst_port = u16::from_be_bytes([hdr[26], hdr[27]]);
            seen_clone.lock().await.push((src_port, dst_port, src_ip));

            let ssl = pingora_core::tls::ssl::Ssl::new(&tls_ctx).unwrap();
            let mut tls = pingora_core::tls::tokio_ssl::SslStream::new(ssl, stream).unwrap();
            std::pin::Pin::new(&mut tls).accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = tls.read(&mut buf).await.unwrap();
            assert!(n > 0);
            let body = format!("h3-proxy-ok-{idx}");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                body.len(),
                body
            );
            tls.write_all(response.as_bytes()).await.unwrap();
            tls.flush().await.unwrap();
        }
    });

    let state = proxy_state(HandlerConfig::ReverseProxy(Box::new(ReverseProxyConfig {
        upstreams: vec![format!("https://{upstream_address}")],
        proxy_protocol: Some(ProxyProtocolVersion::V2),
        upstream_tls: Box::new(UpstreamTlsConfig {
            server_name: Some("mail.example.com".to_string()),
            trusted_ca_certs: vec![cert_path.to_string_lossy().into_owned()],
            ..Default::default()
        }),
        ..Default::default()
    })));
    let proxy = PingclairProxy::new();
    let connector = pingora_core::connectors::http::Connector::new(Some(
        pingora_core::connectors::ConnectorOptions::new(16),
    ));

    let endpoints_one = crate::outbound_proxy_protocol::OutboundProxyEndpoints::resolve(
        Some("198.51.100.11:51001".parse().unwrap()),
        Some("127.0.0.1:8443".parse().unwrap()),
    );
    let endpoints_two = crate::outbound_proxy_protocol::OutboundProxyEndpoints::resolve(
        Some("203.0.113.22:51002".parse().unwrap()),
        Some("127.0.0.1:8443".parse().unwrap()),
    );

    for (idx, endpoints) in [(0, endpoints_one), (1, endpoints_two)] {
        let request = H3Request {
            method: "GET".to_string(),
            path: "/mail".to_string(),
            authority: "mail.example.com".to_string(),
            headers: Vec::new(),
        };
        let client_header = RequestHeader::build(http::Method::GET, b"/mail", None).unwrap();
        let (body_tx, mut body_rx) = mpsc::channel(1);
        drop(body_tx);
        let (resp_tx, mut resp_rx) = mpsc::channel(8);
        let resp_tx = ResponseSink::new(resp_tx, Instant::now());
        let body_notify = Arc::new(Notify::new());

        reverse_proxy_upstream(
            &proxy,
            &connector,
            &state,
            0,
            state.first_proxy_index(0).unwrap(),
            &request,
            &client_header,
            &request.path,
            endpoints.client.ip(),
            endpoints,
            &endpoints.client.ip().to_string(),
            "h3-proxy-v2",
            &ResponseHeaderPolicy::default(),
            0,
            None,
            None,
            idx,
            &mut body_rx,
            &resp_tx,
            &body_notify,
            Instant::now(),
            &crate::http_policy::RequestVars::default(),
            None,
        )
        .await
        .unwrap();

        let hdrs = resp_rx.recv().await.unwrap();
        assert!(matches!(hdrs.msg, RespMsg::Headers(_, false)));
        let body = resp_rx.recv().await.unwrap();
        let expected = format!("h3-proxy-ok-{idx}");
        assert!(matches!(
            body.msg,
            RespMsg::Body(ref bytes, false) if bytes.as_ref() == expected.as_bytes()
        ));
    }

    upstream_task.await.unwrap();
    let recorded = seen.lock().await;
    assert_eq!(
        recorded.as_slice(),
        &[
            (51001, 8443, [198, 51, 100, 11]),
            (51002, 8443, [203, 0, 113, 22]),
        ]
    );
}

#[tokio::test]
async fn h3_upstream_5xx_error_route_populates_err_status_code() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let primary_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary_addr = primary_listener.local_addr().unwrap();
    let primary_task = tokio::spawn(async move {
        let (mut socket, _) = primary_listener.accept().await.unwrap();
        let mut buf = [0u8; 2048];
        let _ = socket.read(&mut buf).await.unwrap();
        socket
            .write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad",
            )
            .await
            .unwrap();
    });

    let err_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let err_addr = err_listener.local_addr().unwrap();
    let err_task = tokio::spawn(async move {
        let (mut socket, _) = err_listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let n = socket.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]);
        let mut code = String::new();
        let mut text = String::new();
        let mut msg = String::from("unset");
        for line in req.lines() {
            let lower = line.to_ascii_lowercase();
            if let Some(v) = lower.strip_prefix("x-err-code:") {
                code = v.trim().to_string();
            } else if lower.starts_with("x-err-text:") {
                text = line[line.find(':').unwrap() + 1..].trim().to_string();
            } else if let Some(v) = lower.strip_prefix("x-err-msg:") {
                msg = v.trim().to_string();
            }
        }
        let body = format!("{code}|{text}|{msg}");
        let resp = format!(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(resp.as_bytes()).await.unwrap();
    });

    let state = Arc::new(ProxyState::new(ServerConfig {
        routes: vec![RouteConfig {
            path: "/up502".to_string(),
            handler: HandlerConfig::ReverseProxy(Box::new(ReverseProxyConfig {
                upstreams: vec![format!("http://{primary_addr}")],
                ..Default::default()
            })),
            methods: None,
            matcher: None,
        }],
        error_routes: vec![pingclair_core::config::ErrorRouteConfig {
            codes: vec![],
            hundreds: vec![5],
            handlers: vec![pingclair_core::config::HandlerElement {
                matcher: None,
                handler: HandlerConfig::ReverseProxy(Box::new(ReverseProxyConfig {
                    upstreams: vec![format!("http://{err_addr}")],
                    headers_up: BTreeMap::from([
                        (
                            "X-Err-Code".to_string(),
                            pingclair_core::config::ConfigText::Template(
                                "{err.status_code}".to_string(),
                            ),
                        ),
                        (
                            "X-Err-Text".to_string(),
                            pingclair_core::config::ConfigText::Template(
                                "{err.status_text}".to_string(),
                            ),
                        ),
                        (
                            "X-Err-Msg".to_string(),
                            pingclair_core::config::ConfigText::Template(
                                "{err.message}".to_string(),
                            ),
                        ),
                    ]),
                    ..Default::default()
                })),
            }],
        }],
        ..ServerConfig::default()
    }));
    let proxy = PingclairProxy::new();
    let connector = pingora_core::connectors::http::Connector::new(Some(
        pingora_core::connectors::ConnectorOptions::new(16),
    ));
    let request = H3Request {
        method: "GET".to_string(),
        path: "/up502".to_string(),
        authority: "example.test".to_string(),
        headers: Vec::new(),
    };
    let client_header = RequestHeader::build(http::Method::GET, b"/up502", None).unwrap();
    let (body_tx, mut body_rx) = mpsc::channel(1);
    drop(body_tx);
    let (resp_tx, mut resp_rx) = mpsc::channel(8);
    let resp_tx = ResponseSink::new(resp_tx, Instant::now());
    let body_notify = Arc::new(Notify::new());

    reverse_proxy_upstream(
        &proxy,
        &connector,
        &state,
        0,
        state.first_proxy_index(0).unwrap(),
        &request,
        &client_header,
        &request.path,
        "127.0.0.1".parse().unwrap(),
        crate::outbound_proxy_protocol::OutboundProxyEndpoints::resolve(None, None),
        "127.0.0.1",
        "err-502-request-id",
        &ResponseHeaderPolicy::default(),
        0,
        None,
        None,
        0,
        &mut body_rx,
        &resp_tx,
        &body_notify,
        Instant::now(),
        &crate::http_policy::RequestVars::default(),
        None,
    )
    .await
    .unwrap();

    let hdrs = resp_rx.recv().await.unwrap();
    assert!(matches!(hdrs.msg, RespMsg::Headers(_, false)));
    let body = resp_rx.recv().await.unwrap();
    assert!(matches!(
        body.msg,
        RespMsg::Body(ref bytes, _) if bytes.as_ref() == b"502|Bad Gateway|"
    ));
    primary_task.await.unwrap();
    err_task.await.unwrap();
}

#[tokio::test]
async fn h3_proxied_205_drops_fixed_and_chunked_bodies_and_keeps_upstream_pool_clean() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let upstream_conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits_clone = Arc::clone(&upstream_hits);
    let conns_clone = Arc::clone(&upstream_conns);
    let upstream_task = tokio::spawn(async move {
        let (mut sock, _) = upstream_listener.accept().await.unwrap();
        conns_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut buf = [0u8; 4096];
        loop {
            let n = match sock.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            hits_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let reply: &[u8] = if req.starts_with("GET /205-fixed ") {
                b"HTTP/1.1 205 Reset Content\r\nContent-Type: text/plain\r\nContent-Length: 16\r\nConnection: keep-alive\r\n\r\nillegal-205-body"
            } else if req.starts_with("GET /205-chunked ") {
                b"HTTP/1.1 205 Reset Content\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\nD\r\nillegal-chunk\r\n0\r\n\r\n"
            } else if req.starts_with("GET /ok ") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
            } else {
                panic!("unexpected upstream request: {req}");
            };
            sock.write_all(reply).await.unwrap();
            sock.flush().await.unwrap();
        }
    });

    let state = Arc::new(ProxyState::new(ServerConfig {
        encodings: vec![pingclair_core::config::Encoding::Gzip],
        routes: vec![RouteConfig {
            path: "/*".to_string(),
            handler: HandlerConfig::ReverseProxy(Box::new(ReverseProxyConfig {
                upstreams: vec![format!("http://{upstream_addr}")],
                ..Default::default()
            })),
            methods: None,
            matcher: None,
        }],
        ..ServerConfig::default()
    }));
    let proxy = PingclairProxy::new();
    let connector = pingora_core::connectors::http::Connector::new(Some(
        pingora_core::connectors::ConnectorOptions::new(16),
    ));

    for path in ["/205-fixed", "/205-chunked", "/ok"] {
        let request = H3Request {
            method: "GET".to_string(),
            path: path.to_string(),
            authority: "example.test".to_string(),
            headers: Vec::new(),
        };
        let mut client_header =
            RequestHeader::build(http::Method::GET, path.as_bytes(), None).unwrap();
        client_header
            .insert_header("Accept-Encoding", "gzip")
            .unwrap();
        let (body_tx, mut body_rx) = mpsc::channel(1);
        drop(body_tx);
        let (resp_tx, mut resp_rx) = mpsc::channel(8);
        let resp_tx = ResponseSink::new(resp_tx, Instant::now());
        let body_notify = Arc::new(Notify::new());

        reverse_proxy_upstream(
            &proxy,
            &connector,
            &state,
            0,
            state.first_proxy_index(0).unwrap(),
            &request,
            &client_header,
            &request.path,
            "127.0.0.1".parse().unwrap(),
            crate::outbound_proxy_protocol::OutboundProxyEndpoints::resolve(None, None),
            "127.0.0.1",
            "h3-205-request-id",
            &ResponseHeaderPolicy::default(),
            0,
            None,
            None,
            0,
            &mut body_rx,
            &resp_tx,
            &body_notify,
            Instant::now(),
            &crate::http_policy::RequestVars::default(),
            None,
        )
        .await
        .unwrap();

        let hdrs = resp_rx.recv().await.unwrap();
        let RespMsg::Headers(headers, false) = hdrs.msg else {
            panic!("{path}: expected H3 headers frame");
        };
        let mut body = Vec::new();
        while let Some(msg) = resp_rx.recv().await {
            match msg.msg {
                RespMsg::Body(bytes, fin) => {
                    body.extend_from_slice(&bytes);
                    if fin {
                        break;
                    }
                }
                _ => panic!("{path}: unexpected non-body H3 response event"),
            }
        }
        if path.starts_with("/205-") {
            assert_eq!(response_status(&headers), 205, "{path}");
            assert!(
                !headers
                    .iter()
                    .any(|h| h.name().eq_ignore_ascii_case(b"content-length")),
                "{path}: 205 must not carry content-length"
            );
            assert!(
                !headers
                    .iter()
                    .any(|h| h.name().eq_ignore_ascii_case(b"content-encoding")),
                "{path}: 205 must not carry content-encoding"
            );
            assert!(body.is_empty(), "{path}: 205 must emit zero body bytes");
        } else {
            assert_eq!(response_status(&headers), 200, "{path}");
            assert_eq!(body, b"ok");
        }
    }

    upstream_task.abort();
    assert_eq!(upstream_hits.load(std::sync::atomic::Ordering::SeqCst), 3);
    assert_eq!(upstream_conns.load(std::sync::atomic::Ordering::SeqCst), 1);
}
