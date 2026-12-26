// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌍 End-to-end HTTP/3 routing, TLS certificate selection, `host` matcher,
//! `default_sni`, and `client_auth` verification for Unicode (IDN) sites.

use super::*;
use pingclair_core::config::PingclairConfig;

/// 🎫 Issues a leaf signed by `authority` with distinct SANs and verifies via a
/// real `quiche` client that checks the CA + peer hostname (`verify_peer(true)`).
async fn verified_h3_request(
    server: SocketAddr,
    authority: &H3Authority,
    sni: &str,
    host: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
) -> Result<H3Response, String> {
    let mut store_builder =
        boring::x509::store::X509StoreBuilder::new().expect("X509 store builder");
    let ca_cert = boring::x509::X509::from_pem(authority.ca_pem.as_bytes()).expect("parse CA PEM");
    store_builder.add_cert(ca_cert).expect("add CA cert");

    let mut ssl = boring::ssl::SslContextBuilder::new(boring::ssl::SslMethod::tls()).unwrap();
    ssl.set_cert_store(store_builder.build());

    let mut config =
        quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, ssl).unwrap();
    config.verify_peer(true);
    config.set_application_protos(&[ALPN]).unwrap();
    config.set_max_idle_timeout(5_000);
    config.set_max_recv_udp_payload_size(1350);
    config.set_max_send_udp_payload_size(1350);
    config.set_initial_max_data(64 * 1024 * 1024);
    config.set_initial_max_stream_data_bidi_local(32 * 1024 * 1024);
    config.set_initial_max_stream_data_bidi_remote(32 * 1024 * 1024);
    config.set_initial_max_stream_data_uni(1_000_000);
    config.set_initial_max_streams_bidi(100);
    config.set_initial_max_streams_uni(100);

    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let local = socket.local_addr().unwrap();
    let mut scid = [0u8; quiche::MAX_CONN_ID_LEN];
    boring::rand::rand_bytes(&mut scid).unwrap();
    let scid = quiche::ConnectionId::from_ref(&scid);
    let mut conn = quiche::connect(Some(sni), &scid, local, server, &mut config)
        .map_err(|e| format!("connect: {e}"))?;

    let mut out = [0u8; 1350];
    let mut buf = vec![0u8; 65535];
    let mut h3: Option<quiche::h3::Connection> = None;
    let mut sent = false;
    let mut request_stream: Option<u64> = None;
    let mut status = None;
    let mut response_headers = Vec::new();
    let mut body = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

    macro_rules! flush {
        () => {
            while let Ok((write, info)) = conn.send(&mut out) {
                socket.send_to(&out[..write], info.to).await.unwrap();
            }
        };
    }

    flush!();

    loop {
        if conn.is_closed() {
            return Err(format!(
                "closed before response (peer_err={:?}, local_err={:?})",
                conn.peer_error(),
                conn.local_error()
            ));
        }

        if h3.is_none() && conn.is_established() {
            let h3_config = quiche::h3::Config::new().unwrap();
            h3 = Some(quiche::h3::Connection::with_transport(&mut conn, &h3_config).unwrap());
        }

        if let Some(h3_conn) = h3.as_mut()
            && !sent
        {
            let mut headers = vec![
                quiche::h3::Header::new(b":method", b"GET"),
                quiche::h3::Header::new(b":scheme", b"https"),
                quiche::h3::Header::new(b":authority", host.as_bytes()),
                quiche::h3::Header::new(b":path", path.as_bytes()),
            ];
            for (name, value) in extra_headers {
                headers.push(quiche::h3::Header::new(name.as_bytes(), value.as_bytes()));
            }
            let stream = h3_conn.send_request(&mut conn, &headers, true).unwrap();
            request_stream = Some(stream);
            sent = true;
            flush!();
        }

        if let Some(h3_conn) = h3.as_mut() {
            loop {
                match h3_conn.poll(&mut conn) {
                    Ok((stream_id, quiche::h3::Event::Headers { list, .. }))
                        if Some(stream_id) == request_stream =>
                    {
                        for header in list {
                            let name = String::from_utf8_lossy(header.name()).into_owned();
                            let value = String::from_utf8_lossy(header.value()).into_owned();
                            if name == ":status" {
                                status = value.parse().ok();
                            } else {
                                response_headers.push((name, value));
                            }
                        }
                    }
                    Ok((stream_id, quiche::h3::Event::Data))
                        if Some(stream_id) == request_stream =>
                    {
                        while let Ok(read) = h3_conn.recv_body(&mut conn, stream_id, &mut buf) {
                            body.extend_from_slice(&buf[..read]);
                        }
                    }
                    Ok((stream_id, quiche::h3::Event::Finished))
                        if Some(stream_id) == request_stream =>
                    {
                        let _ = conn.close(true, 0, b"done");
                        flush!();
                        return Ok(H3Response {
                            status: status.unwrap_or(0),
                            interim_statuses: Vec::new(),
                            headers: response_headers,
                            body,
                        });
                    }
                    Ok((stream_id, quiche::h3::Event::Reset(err)))
                        if Some(stream_id) == request_stream =>
                    {
                        return Err(format!("stream reset: {err}"));
                    }
                    Ok(_) => {}
                    Err(quiche::h3::Error::Done) => break,
                    Err(err) => return Err(format!("h3 poll error: {err:?}")),
                }
            }
        }

        flush!();
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err("timeout".to_string());
        }
        let wait = conn
            .timeout()
            .unwrap_or_else(|| Duration::from_millis(50))
            .min(deadline.saturating_duration_since(now));

        match tokio::time::timeout(wait, socket.recv_from(&mut buf)).await {
            Ok(Ok((read, from))) => {
                let recv_info = quiche::RecvInfo { from, to: local };
                let _ = conn.recv(&mut buf[..read], recv_info);
            }
            Ok(Err(err)) => return Err(format!("udp recv: {err}")),
            Err(_) => conn.on_timeout(),
        }
        flush!();
    }
}

#[tokio::test]
async fn h3_routes_and_verifies_certificates_for_unicode_sites_and_host_matchers() {
    let authority = H3Authority::new("IDN H3 CA");
    let client_ca = H3Authority::new("IDN H3 Client CA");
    let material = tempfile::tempdir().unwrap();
    let client_ca_path = material.path().join("client-ca.pem");
    std::fs::write(&client_ca_path, &client_ca.ca_pem).unwrap();

    let source = format!(
        r#"
        {{
            admin off
            default_sni 例子.测试
        }}

        https://例子.测试 {{
            tls internal
            cors https://例子.测试:443
            access_control {{
                deny_referer 坏.例子.测试
            }}
            @sub host 子.例子.测试 例子.测试
            handle @sub {{
                respond "zh-matched"
            }}
            respond "zh-fallback"
        }}

        https://*.例え.テスト {{
            tls internal
            @jp_wild host *.例え.テスト
            handle @jp_wild {{
                respond "jp-wildcard"
            }}
            respond "jp-fallback"
        }}

        https://실례.테스트 {{
            tls {{
                internal
                client_auth {{
                    mode require_and_verify
                    trusted_ca_cert_file {client_ca}
                }}
            }}
            respond "ko-mtls"
        }}
        "#,
        client_ca = client_ca_path.to_string_lossy()
    );

    let compiled: PingclairConfig =
        pingclair_config::compile(&source).expect("Unicode H3 compiles");

    let socket = bind_udp("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = socket.local_addr().unwrap();

    let mut auth_table = ClientAuthTable::default();
    for server in &compiled.servers {
        let names: Vec<&str> = server.site_names().iter().map(String::as_str).collect();
        if let Some(cfg) = server.tls.as_ref().and_then(|tls| tls.client_auth.as_ref()) {
            let policy = Arc::new(CompiledClientAuth::compile(cfg).unwrap());
            auth_table.insert(&names, policy);
        } else {
            auth_table.insert_without_client_auth(&names);
        }
    }

    let listener_policy = Arc::new(
        PublishedListenerPolicy::new(Arc::new(auth_table))
            .with_default_sni(Some("xn--fsqu00a.xn--0zwm56d")),
    );
    let proxy = PingclairProxy::with_published_listener_policy(Arc::clone(&listener_policy));
    proxy.update_config(compiled.servers.clone());

    let certs = Arc::new(CertTable::new());
    for (table_key, san) in [
        ("xn--fsqu00a.xn--0zwm56d", "xn--fsqu00a.xn--0zwm56d"),
        ("*.xn--r8jz45g.xn--zckzah", "*.xn--r8jz45g.xn--zckzah"),
        ("xn--9n2bp8q.xn--9t4b11yi5a", "xn--9n2bp8q.xn--9t4b11yi5a"),
    ] {
        let (cert, key) = authority.issue(san);
        certs.upsert_pem(table_key, &cert, &key).unwrap();
    }

    let server =
        QuicServer::new(address, Arc::new(proxy), certs, 8, 4, Vec::new()).with_socket(socket);
    tokio::spawn(async move {
        if let Err(err) = server.run().await {
            eprintln!("H3 IDN server stopped: {err}");
        }
    });

    // 1. Exact Unicode site queried by its xn-- SNI and :authority verifies the matching SAN cert,
    //    enforces `access_control` `deny_referer` (403 on punycode Referer), triggers the normalized
    //    `host` matcher, and reflects the normalized CORS origin (with `:443` stripped).
    let zh_blocked = verified_h3_request(
        address,
        &authority,
        "xn--fsqu00a.xn--0zwm56d",
        "xn--fsqu00a.xn--0zwm56d",
        "/",
        &[("referer", "https://xn--7es.xn--fsqu00a.xn--0zwm56d/")],
    )
    .await
    .expect("H3 request returns 403 for denied Unicode referer");
    assert_eq!(
        zh_blocked.status, 403,
        "H3 must enforce Unicode deny_referer"
    );

    let zh = verified_h3_request(
        address,
        &authority,
        "xn--fsqu00a.xn--0zwm56d",
        "xn--fsqu00a.xn--0zwm56d",
        "/",
        &[
            ("referer", "https://good.xn--fsqu00a.xn--0zwm56d/"),
            ("origin", "https://xn--fsqu00a.xn--0zwm56d"),
        ],
    )
    .await
    .expect("exact Unicode H3 site answers with verified A-label cert");
    assert_eq!((zh.status, zh.body.as_slice()), (200, &b"zh-matched"[..]));
    assert!(
        zh.headers
            .iter()
            .any(|(k, v)| k == "access-control-allow-origin"
                && v == "https://xn--fsqu00a.xn--0zwm56d"),
        "expected Unicode CORS Allow-Origin over H3: {:?}",
        zh.headers
    );

    // 2. Wildcard Unicode site verifies wildcard SAN `*.xn--r8jz45g.xn--zckzah` and routes.
    let jp = verified_h3_request(
        address,
        &authority,
        "sub.xn--r8jz45g.xn--zckzah",
        "sub.xn--r8jz45g.xn--zckzah",
        "/",
        &[],
    )
    .await
    .expect("wildcard Unicode H3 site answers with verified wildcard SAN cert");
    assert_eq!((jp.status, jp.body.as_slice()), (200, &b"jp-wildcard"[..]));

    // 3. `client_auth` configured on `실례.테스트` is enforced on `xn--9n2bp8q.xn--9t4b11yi5a`.
    let ko_unauth = h3_attempt(
        H3Attempt {
            sni: "xn--9n2bp8q.xn--9t4b11yi5a",
            authority: "xn--9n2bp8q.xn--9t4b11yi5a",
            ..H3Attempt::to(address, "/")
        },
        None,
    )
    .await;
    assert_handshake_refused(
        ko_unauth,
        "client without cert must be refused on Unicode mTLS H3 site",
    );

    let (client_cert, client_key) = client_ca.issue("client.test");
    let ko_auth = h3_attempt(
        H3Attempt {
            sni: "xn--9n2bp8q.xn--9t4b11yi5a",
            authority: "xn--9n2bp8q.xn--9t4b11yi5a",
            identity: Some((&client_cert, &client_key)),
            ..H3Attempt::to(address, "/")
        },
        None,
    )
    .await
    .expect("client with trusted cert reaches Unicode mTLS H3 site");
    assert_eq!(
        (ko_auth.status, ko_auth.body.as_slice()),
        (200, &b"ko-mtls"[..])
    );

    // 4. Unconfigured SNI fails closed instead of falling back to another site's cert.
    assert_handshake_refused(
        h3_attempt(
            H3Attempt {
                sni: "unconfigured.xn--0zwm56d",
                authority: "unconfigured.xn--0zwm56d",
                ..H3Attempt::to(address, "/")
            },
            None,
        )
        .await,
        "an unconfigured SNI must not receive a Unicode site certificate",
    );
}
