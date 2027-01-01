// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! 📨 Real-binary UDP relay: bidirectional datagrams, session reuse and idle
//! expiry, session caps, and fail-closed rejection of TCP-only options (#417).

use super::*;
use tokio::net::UdpSocket;
use tokio::time::timeout;

/// 🔌 The harness reserves one TCP port for the readiness site; the same port
/// number is free as a UDP socket, so the L4 listener reuses it.
fn fixture(options: &str, routes: &str) -> String {
    format!(
        r#"
{{
    auto_https off
    admin __PINGCLAIR_TEST_ADMIN_LISTEN__
    layer4 {{
        udp/127.0.0.1:__PINGCLAIR_TEST_PORT__ {{
            {options}
            {routes}
        }}
    }}
}}
http://__PINGCLAIR_TEST_LISTEN__ {{
    @ready path __PINGCLAIR_TEST_READINESS_PATH__
    respond @ready "__PINGCLAIR_TEST_READINESS_TOKEN__"
}}
"#
    )
}

/// 🔁 An origin that echoes every datagram prefixed with `echo:`.
async fn echo_origin() -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<SocketAddr>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let (sources, received) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        while let Ok((length, source)) = socket.recv_from(&mut buffer).await {
            let _ = sources.send(source);
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(&buffer[..length]);
            let _ = socket.send_to(&reply, source).await;
        }
    });
    (address, received)
}

async fn exchange(client: &UdpSocket, target: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    client.send_to(payload, target).await.unwrap();
    let mut buffer = [0u8; 2048];
    match timeout(Duration::from_millis(800), client.recv_from(&mut buffer)).await {
        Ok(Ok((length, _))) => Some(buffer[..length].to_vec()),
        _ => None,
    }
}

#[tokio::test]
async fn datagrams_relay_both_ways_and_sessions_follow_clients_and_idle_time() {
    timeout(Duration::from_secs(30), async {
        let (origin, mut sources) = echo_origin().await;
        let routes = format!("route {{\n proxy udp/{origin}\n }}");
        let mut server = TestServer::new_pingclairfile(&fixture("proxy_timeout 1s", &routes));
        assert!(server.wait_until_ready().await);
        let target = server.listener_address(0, 0);

        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert_eq!(exchange(&first, target, b"one").await.unwrap(), b"echo:one");
        assert_eq!(exchange(&first, target, b"two").await.unwrap(), b"echo:two");
        let upstream_source = sources.recv().await.unwrap();
        assert_eq!(
            sources.recv().await.unwrap(),
            upstream_source,
            "one client keeps one session"
        );

        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert_eq!(
            exchange(&second, target, b"other").await.unwrap(),
            b"echo:other"
        );
        assert_ne!(
            sources.recv().await.unwrap(),
            upstream_source,
            "each client gets its own session"
        );

        // 💤 Idle expiry ends the session; the next datagram opens a new upstream socket.
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert_eq!(
            exchange(&first, target, b"again").await.unwrap(),
            b"echo:again"
        );
        assert_ne!(
            sources.recv().await.unwrap(),
            upstream_source,
            "an expired session is replaced"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn session_cap_refuses_new_clients_until_a_session_expires() {
    timeout(Duration::from_secs(30), async {
        let (origin, _sources) = echo_origin().await;
        let routes = format!("route {{\n proxy udp/{origin}\n }}");
        let mut server = TestServer::new_pingclairfile(&fixture(
            "max_connections 1\n proxy_timeout 2s",
            &routes,
        ));
        assert!(server.wait_until_ready().await);
        let target = server.listener_address(0, 0);

        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(exchange(&first, target, b"a").await.is_some());
        assert!(
            exchange(&second, target, b"b").await.is_none(),
            "cap of one session"
        );
        assert!(
            exchange(&first, target, b"c").await.is_some(),
            "the admitted client is unaffected"
        );
        tokio::time::sleep(Duration::from_millis(3000)).await;
        assert!(
            exchange(&second, target, b"d").await.is_some(),
            "the slot is free after idle expiry"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn json_validation_refuses_tcp_only_options_on_a_udp_listener() {
    timeout(Duration::from_secs(30), async {
        let (origin, _sources) = echo_origin().await;
        let routes = format!("route {{\n proxy udp/{origin}\n }}");
        let mut server = TestServer::new_pingclairfile(&fixture("", &routes));
        assert!(server.wait_until_ready().await);
        let client = no_proxy_client();
        let document = client
            .get(server.admin_url("/config/"))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap();
        assert_eq!(document["layer4"][0]["network"], "udp");

        for (field, value, name) in [
            (
                "proxy_half_close",
                serde_json::json!(true),
                "proxy_half_close",
            ),
            (
                "preread_timeout_ms",
                serde_json::json!(1000),
                "preread_timeout",
            ),
        ] {
            let mut changed = document.clone();
            changed["layer4"][0][field] = value;
            let refused = client
                .post(server.admin_url("/load"))
                .json(&changed)
                .send()
                .await
                .unwrap();
            assert!(!refused.status().is_success());
            assert!(refused.text().await.unwrap().contains(name));
        }
        let mut tls = document.clone();
        tls["layer4"][0]["routes"][0]["matches"] =
            serde_json::json!([{ "tls": { "sni": ["example.test"] } }]);
        let refused = client
            .post(server.admin_url("/load"))
            .json(&tls)
            .send()
            .await
            .unwrap();
        assert!(!refused.status().is_success());
        assert!(refused.text().await.unwrap().contains("TCP-only"));
    })
    .await
    .unwrap();
}
