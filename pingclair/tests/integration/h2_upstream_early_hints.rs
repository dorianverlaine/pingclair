// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! 🌐 Real-binary integration tests for HTTP/2 upstream `103 Early Hints` (#466).
//!
//! Backed by `vendor/pingora-core/466-h2-client-informational-response.patch`
//! and `vendor/pingora-proxy/466-h2-client-informational-response.patch` until a
//! published Pingora release includes client-side `poll_informational` support.

use super::*;
use pingora_core::tls::ssl::{Ssl, SslContext, SslFiletype, SslMethod};
use pingora_core::tls::tokio_ssl::SslStream;
use std::pin::Pin;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;

/// 🔐 Generate a self-signed certificate for the local HTTP/2 test origin.
fn generate_origin_cert(cn: &str) -> (String, String) {
    let mut params = rcgen::CertificateParams::new(vec![cn.to_string()]).expect("cert params");
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    let key = rcgen::KeyPair::generate().expect("key pair");
    let cert = params.self_signed(&key).expect("self-signed cert");
    (cert.pem(), key.serialize_pem())
}

/// 🔐 Build a TLS acceptor context that negotiates HTTP/2 via ALPN.
fn h2_tls_acceptor_context(cert_path: &std::path::Path, key_path: &std::path::Path) -> SslContext {
    let mut builder = SslContext::builder(SslMethod::tls()).expect("ssl builder");
    builder
        .set_certificate_chain_file(cert_path)
        .expect("cert file");
    builder
        .set_private_key_file(key_path, SslFiletype::PEM)
        .expect("key file");
    builder.set_alpn_select_callback(|_, client| {
        pingora_core::tls::ssl::select_next_proto(b"\x02h2", client)
            .ok_or(pingora_core::tls::ssl::AlpnError::ALERT_FATAL)
    });
    builder.build()
}

/// 🧾 Pingclairfile proxying HTTP/1.1 or h2c downstream traffic to an HTTP/2 TLS origin.
fn h2_upstream_config(upstream_addr: std::net::SocketAddr, ca_path: &std::path::Path) -> String {
    format!(
        r#"
{{
    auto_https off
    admin off
}}
http://__PINGCLAIR_TEST_LISTEN__ {{
    @ready path __PINGCLAIR_TEST_READINESS_PATH__
    respond @ready "__PINGCLAIR_TEST_READINESS_TOKEN__"

    reverse_proxy https://{upstream_addr} {{
        transport http {{
            versions 2
            tls_server_name origin.example.com
            tls_trusted_ca_certs {ca}
        }}
    }}
}}
"#,
        ca = ca_path.display()
    )
}

/// 🚀 Spawn one-shot HTTP/2 TLS origin running `handler` for the accepted stream.
async fn spawn_h2_origin<F, Fut>(
    handler: F,
) -> (
    std::net::SocketAddr,
    tempfile::TempDir,
    std::path::PathBuf,
    tokio::task::JoinHandle<()>,
)
where
    F: FnOnce(h2::server::SendResponse<bytes::Bytes>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (cert_pem, key_pem) = generate_origin_cert("origin.example.com");
    let dir = tempfile::tempdir().unwrap();
    let cert_path = dir.path().join("origin.pem");
    let key_path = dir.path().join("origin.key");
    std::fs::write(&cert_path, &cert_pem).unwrap();
    std::fs::write(&key_path, &key_pem).unwrap();
    let ctx = Arc::new(h2_tls_acceptor_context(&cert_path, &key_path));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let ssl = Ssl::new(&ctx).unwrap();
        let mut tls = SslStream::new(ssl, stream).unwrap();
        Pin::new(&mut tls).accept().await.unwrap();
        assert_eq!(tls.ssl().selected_alpn_protocol(), Some(b"h2".as_slice()));

        let mut h2_conn = h2::server::handshake(tls).await.unwrap();
        let (_req, send_resp) = h2_conn.accept().await.unwrap().unwrap();
        // Drive the connection loop concurrently so queued 1xx frames flush while waiting.
        let (done_tx, mut done_rx) = oneshot::channel();
        let handler_task = tokio::spawn(async move {
            handler(send_resp).await;
            let _ = done_tx.send(());
        });
        loop {
            tokio::select! {
                next = h2_conn.accept() => {
                    if !matches!(next, Some(Ok(_))) {
                        break;
                    }
                }
                _ = &mut done_rx => {
                    h2_conn.graceful_shutdown();
                    while let Some(Ok(_)) = h2_conn.accept().await {}
                    break;
                }
            }
        }
        let _ = handler_task.await;
    });

    (addr, dir, cert_path, task)
}

#[tokio::test]
async fn h2_upstream_early_hints_reach_h1_client_before_final_response() {
    timeout(Duration::from_secs(20), async {
        let (hints_tx, hints_rx) = oneshot::channel();
        // 🚦 Hold the final 200 until both 103 headers are asserted so loaded CI cannot race.
        let (release_tx, release_rx) = oneshot::channel();
        let (origin_addr, _dir, cert_path, origin_task) =
            spawn_h2_origin(|mut send_resp| async move {
                for link in [
                    "</style.css>; rel=preload; as=style",
                    "</app.js>; rel=preload; as=script",
                ] {
                    let hint = http::Response::builder()
                        .status(http::StatusCode::EARLY_HINTS)
                        .header(http::header::LINK, link)
                        .body(())
                        .unwrap();
                    send_resp.send_informational(hint).unwrap();
                }
                hints_tx.send(()).unwrap();
                let _ = release_rx.await;
                let resp = http::Response::builder()
                    .status(http::StatusCode::OK)
                    .header(http::header::CONTENT_LENGTH, "2")
                    .body(())
                    .unwrap();
                let mut body = send_resp.send_response(resp, false).unwrap();
                body.send_data(bytes::Bytes::from_static(b"ok"), true)
                    .unwrap();
            })
            .await;

        let mut server =
            TestServer::new_pingclairfile(&h2_upstream_config(origin_addr, &cert_path));
        assert!(server.wait_until_ready().await, "server failed to start");
        let addr = server.listener_address(0, 0);

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(
                format!("GET /hints HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();

        hints_rx.await.unwrap();
        // Keep one buffer so back-to-back 103 blocks arriving in the same read are both checked.
        let mut received = Vec::new();
        let mut chunk = [0u8; 4096];
        timeout(Duration::from_secs(5), async {
            while received.windows(4).filter(|w| *w == b"\r\n\r\n").count() < 2 {
                let n = client.read(&mut chunk).await.expect("stream read failed");
                assert!(n > 0, "stream closed before both 103 headers arrived");
                received.extend_from_slice(&chunk[..n]);
            }
        })
        .await
        .expect("timed out waiting for both 103 headers before 200 OK");
        let early_text = String::from_utf8_lossy(&received);
        assert_eq!(
            early_text.matches("HTTP/1.1 103").count(),
            2,
            "{early_text}"
        );
        for expected_link in [
            "link: </style.css>; rel=preload; as=style",
            "link: </app.js>; rel=preload; as=script",
        ] {
            assert!(
                early_text.to_ascii_lowercase().contains(expected_link),
                "{early_text}"
            );
        }
        assert!(!early_text.contains("HTTP/1.1 200"), "{early_text}");

        release_tx.send(()).unwrap();
        timeout(Duration::from_secs(5), async {
            while !received.windows(6).any(|w| w == b"\r\n\r\nok") {
                let n = client.read(&mut chunk).await.expect("stream read failed");
                assert!(n > 0, "stream closed before final 200 OK body arrived");
                received.extend_from_slice(&chunk[..n]);
            }
        })
        .await
        .expect("timed out waiting for final 200 OK");
        assert!(String::from_utf8_lossy(&received).contains("HTTP/1.1 200"));
        server.stop();
        origin_task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_upstream_early_hints_reach_h2_client_before_final_response() {
    timeout(Duration::from_secs(20), async {
        let (hints_tx, hints_rx) = oneshot::channel();
        // 🚦 Hold the final 200 until both 103 headers are asserted so loaded CI cannot race.
        let (release_tx, release_rx) = oneshot::channel();
        let (origin_addr, _dir, cert_path, origin_task) =
            spawn_h2_origin(|mut send_resp| async move {
                for link in [
                    "</style.css>; rel=preload; as=style",
                    "</app.js>; rel=preload; as=script",
                ] {
                    let hint = http::Response::builder()
                        .status(http::StatusCode::EARLY_HINTS)
                        .header(http::header::LINK, link)
                        .body(())
                        .unwrap();
                    send_resp.send_informational(hint).unwrap();
                }
                hints_tx.send(()).unwrap();
                let _ = release_rx.await;
                let resp = http::Response::builder()
                    .status(http::StatusCode::OK)
                    .header(http::header::CONTENT_LENGTH, "2")
                    .body(())
                    .unwrap();
                let mut body = send_resp.send_response(resp, false).unwrap();
                body.send_data(bytes::Bytes::from_static(b"ok"), true)
                    .unwrap();
            })
            .await;

        let mut server =
            TestServer::new_pingclairfile(&h2_upstream_config(origin_addr, &cert_path));
        assert!(server.wait_until_ready().await, "server failed to start");
        let addr = server.listener_address(0, 0);

        let downstream = TcpStream::connect(addr).await.unwrap();
        let (mut client, connection) = h2::client::handshake(downstream).await.unwrap();
        let connection_task = tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = http::Request::builder()
            .method(http::Method::GET)
            .uri(format!("http://{addr}/hints"))
            .body(())
            .unwrap();
        let (mut response, _) = client.send_request(request, true).unwrap();

        hints_rx.await.unwrap();
        for expected_link in [
            "</style.css>; rel=preload; as=style",
            "</app.js>; rel=preload; as=script",
        ] {
            let interim = timeout(
                Duration::from_secs(5),
                std::future::poll_fn(|cx| response.poll_informational(cx)),
            )
            .await
            .expect("informational response must arrive before final response")
            .expect("informational stream ended unexpectedly")
            .expect("informational response must be well formed");
            assert_eq!(interim.status(), http::StatusCode::EARLY_HINTS);
            assert_eq!(
                interim.headers().get(http::header::LINK).unwrap(),
                expected_link
            );
        }

        release_tx.send(()).unwrap();
        let extra = timeout(
            Duration::from_secs(5),
            std::future::poll_fn(|cx| response.poll_informational(cx)),
        )
        .await
        .expect("informational stream must close before final response");
        assert!(extra.is_none(), "unexpected extra informational response");

        let mut final_response = response.await.unwrap();
        assert_eq!(final_response.status(), http::StatusCode::OK);
        let body = final_response
            .body_mut()
            .data()
            .await
            .expect("expected final response body")
            .expect("final response body failed");
        assert_eq!(&body[..], b"ok");
        connection_task.abort();
        let _ = connection_task.await;
        server.stop();
        origin_task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_upstream_forbidden_101_is_rejected_with_502() {
    timeout(Duration::from_secs(20), async {
        let (origin_addr, _dir, cert_path, origin_task) =
            spawn_h2_origin(|mut send_resp| async move {
                let switching = http::Response::builder()
                    .status(http::StatusCode::SWITCHING_PROTOCOLS)
                    .body(())
                    .unwrap();
                let _ = send_resp.send_informational(switching);
                tokio::time::sleep(Duration::from_millis(100)).await;
                let resp = http::Response::builder()
                    .status(http::StatusCode::OK)
                    .body(())
                    .unwrap();
                let _ = send_resp.send_response(resp, true);
            })
            .await;

        let mut server =
            TestServer::new_pingclairfile(&h2_upstream_config(origin_addr, &cert_path));
        assert!(server.wait_until_ready().await, "server failed to start");
        let addr = server.listener_address(0, 0);

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(
                format!("GET /bad-101 HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.starts_with("HTTP/1.1 502"),
            "expected 502 for forbidden H2 101, got: {text}"
        );
        server.stop();
        let _ = origin_task.await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_upstream_early_hints_with_content_length_is_rejected_with_502() {
    timeout(Duration::from_secs(20), async {
        let (origin_addr, _dir, cert_path, origin_task) =
            spawn_h2_origin(|mut send_resp| async move {
                let invalid_hint = http::Response::builder()
                    .status(http::StatusCode::EARLY_HINTS)
                    .header(http::header::CONTENT_LENGTH, "5")
                    .body(())
                    .unwrap();
                let _ = send_resp.send_informational(invalid_hint);
                tokio::time::sleep(Duration::from_millis(100)).await;
                let resp = http::Response::builder()
                    .status(http::StatusCode::OK)
                    .body(())
                    .unwrap();
                let _ = send_resp.send_response(resp, true);
            })
            .await;

        let mut server =
            TestServer::new_pingclairfile(&h2_upstream_config(origin_addr, &cert_path));
        assert!(server.wait_until_ready().await, "server failed to start");
        let addr = server.listener_address(0, 0);

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(
                format!("GET /bad-cl-103 HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.starts_with("HTTP/1.1 502"),
            "expected 502 for H2 103 with Content-Length, got: {text}"
        );
        server.stop();
        let _ = origin_task.await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_upstream_excessive_early_hints_stop_before_final_response() {
    timeout(Duration::from_secs(20), async {
        let (origin_addr, _dir, cert_path, origin_task) =
            spawn_h2_origin(|mut send_resp| async move {
                for _ in 0..=32 {
                    let hint = http::Response::builder()
                        .status(http::StatusCode::EARLY_HINTS)
                        .header(http::header::LINK, "</a.css>; rel=preload; as=style")
                        .body(())
                        .unwrap();
                    if send_resp.send_informational(hint).is_err() {
                        break;
                    }
                }
                let resp = http::Response::builder()
                    .status(http::StatusCode::OK)
                    .body(())
                    .unwrap();
                let _ = send_resp.send_response(resp, true);
            })
            .await;

        let mut server =
            TestServer::new_pingclairfile(&h2_upstream_config(origin_addr, &cert_path));
        assert!(server.wait_until_ready().await, "server failed to start");
        let addr = server.listener_address(0, 0);

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(
                format!("GET /flood-103 HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        let count_103 = text.matches("HTTP/1.1 103").count();
        // `try_join!` cancels downstream flushing as soon as the 33rd 1xx hits the ceiling,
        // so fewer than 32 queued 103 blocks may finish writing before teardown.
        assert!(
            (1..=32).contains(&count_103),
            "expected 1..=32 forwarded 103 responses before ceiling teardown, got {count_103}: {text}"
        );
        assert!(
            !text.contains("HTTP/1.1 200"),
            "final 200 must not follow exceeded 1xx ceiling: {text}"
        );
        server.stop();
        let _ = origin_task.await;
    })
    .await
    .unwrap();
}
