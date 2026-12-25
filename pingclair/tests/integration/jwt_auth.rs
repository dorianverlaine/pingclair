// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔐 End-to-end real-binary verification for in-process `jwt` auth (#359):
//! JWKS background warmup & outage staleness, algorithm allowlist enforcement,
//! deferred `header` placeholder resolution, `@vars {http.auth.claims.*}` routing,
//! HTTP/1.1 & HTTP/2 parity, static HMAC/PEM verification, and Admin API masking.

use super::*;
use boring::bn::BigNumContext;
use boring::ec::{EcGroup, EcKey, PointConversionForm};
use boring::ecdsa::EcdsaSig;
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::{PKey, Private};
use boring::sign::Signer;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn b64url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        out.push(TABLE[b0 >> 2] as char);
        out.push(TABLE[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((b1 & 0x0f) << 2) | (b2 >> 6)] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[b2 & 0x3f] as char);
        }
    }
    out
}

fn b64std(bytes: &[u8]) -> String {
    boring::base64::encode_block(bytes)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs()
}

struct EcTestKey {
    pkey: PKey<Private>,
    pem_public: String,
    jwk: Value,
}

impl EcTestKey {
    fn generate(kid: &str) -> Self {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256 group");
        let ec = EcKey::generate(&group).expect("generate P-256 key");
        let mut ctx = BigNumContext::new().expect("bn ctx");
        let uncompressed = ec
            .public_key()
            .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
            .expect("export uncompressed EC point");
        assert_eq!(uncompressed.len(), 65);
        let pkey = PKey::from_ec_key(ec).expect("PKey from EcKey");
        let spki_pem =
            String::from_utf8(pkey.public_key_to_pem().expect("SPKI PEM")).expect("UTF-8 PEM");
        let jwk = json!({
            "kty": "EC",
            "crv": "P-256",
            "use": "sig",
            "alg": "ES256",
            "kid": kid,
            "x": b64url(&uncompressed[1..33]),
            "y": b64url(&uncompressed[33..65]),
        });
        Self {
            pkey,
            pem_public: spki_pem,
            jwk,
        }
    }

    fn sign_es256(&self, kid: Option<&str>, claims: &Value) -> String {
        let header = match kid {
            Some(kid) => json!({ "alg": "ES256", "typ": "JWT", "kid": kid }),
            None => json!({ "alg": "ES256", "typ": "JWT" }),
        };
        let header_b64 = b64url(header.to_string().as_bytes());
        let payload_b64 = b64url(claims.to_string().as_bytes());
        let signing_input = format!("{header_b64}.{payload_b64}");

        let mut signer = Signer::new(MessageDigest::sha256(), &self.pkey).expect("ES256 signer");
        signer
            .update(signing_input.as_bytes())
            .expect("feed signing input");
        let der_sig = signer.sign_to_vec().expect("ECDSA DER signature");
        let ecdsa = EcdsaSig::from_der(&der_sig).expect("parse DER ECDSA signature");
        let r = ecdsa.r().to_vec_padded(32).expect("pad R");
        let s = ecdsa.s().to_vec_padded(32).expect("pad S");
        let mut raw_sig = Vec::with_capacity(64);
        raw_sig.extend_from_slice(&r);
        raw_sig.extend_from_slice(&s);
        format!("{signing_input}.{}", b64url(&raw_sig))
    }
}

fn sign_hs256(secret: &[u8], kid: Option<&str>, claims: &Value) -> String {
    let header = match kid {
        Some(kid) => json!({ "alg": "HS256", "typ": "JWT", "kid": kid }),
        None => json!({ "alg": "HS256", "typ": "JWT" }),
    };
    let header_b64 = b64url(header.to_string().as_bytes());
    let payload_b64 = b64url(claims.to_string().as_bytes());
    let signing_input = format!("{header_b64}.{payload_b64}");

    // 🧮 Standard RFC 2104 HMAC-SHA256 over BoringSSL's SHA-256 primitive.
    let mut k_block = [0u8; 64];
    if secret.len() > 64 {
        let hashed = boring::sha::sha256(secret);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..secret.len()].copy_from_slice(secret);
    }
    let mut inner = Vec::with_capacity(64 + signing_input.len());
    for byte in &k_block {
        inner.push(byte ^ 0x36);
    }
    inner.extend_from_slice(signing_input.as_bytes());
    let inner_hash = boring::sha::sha256(&inner);

    let mut outer = Vec::with_capacity(64 + 32);
    for byte in &k_block {
        outer.push(byte ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    let mac = boring::sha::sha256(&outer);
    format!("{signing_input}.{}", b64url(&mac))
}

fn unsigned_none_jwt(claims: &Value) -> String {
    let header_b64 = b64url(br#"{"alg":"none","typ":"JWT"}"#);
    let payload_b64 = b64url(claims.to_string().as_bytes());
    format!("{header_b64}.{payload_b64}.c2ln")
}

async fn spawn_jwks_mock(jwks_body: Arc<String>, healthy: Arc<AtomicBool>) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind JWKS mock");
    let addr = listener.local_addr().expect("JWKS addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let body = Arc::clone(&jwks_body);
            let healthy = Arc::clone(&healthy);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let reply = if healthy.load(Ordering::Acquire) {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/jwk-set+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndown"
                        .to_string()
                };
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

async fn spawn_counting_echo_upstream(hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream mock");
    let addr = listener.local_addr().expect("upstream addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                let req = String::from_utf8_lossy(&buf[..n]);
                let x_user = req
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("x-user").then(|| v.trim())
                    })
                    .unwrap_or("");
                let body = format!("upstream:user={x_user}");
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn jwt_jwks_verifies_routes_by_claims_sets_deferred_header_and_never_falls_through_401() {
    let k1 = EcTestKey::generate("k1");
    let k2 = EcTestKey::generate("k2");
    let rogue = EcTestKey::generate("rogue");
    let jwks_json = Arc::new(json!({ "keys": [k1.jwk, k2.jwk] }).to_string());
    let jwks_healthy = Arc::new(AtomicBool::new(true));
    let jwks_addr = spawn_jwks_mock(jwks_json, jwks_healthy).await;

    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let upstream_addr = spawn_counting_echo_upstream(Arc::clone(&upstream_hits)).await;

    let config = format!(
        r#"
{{
    admin off
}}

http://__PINGCLAIR_TEST_LISTEN__ {{
    @process_readiness path __PINGCLAIR_TEST_READINESS_PATH__
    respond @process_readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

    route /api/* {{
        header X-Tenant {{http.auth.claims.tenant}}
        jwt {{
            from_header Authorization
            jwks_url http://{jwks_addr}/jwks.json
            algorithms ES256
            issuer https://id.example.com/
            audience my-api
        }}
        @admin vars {{http.auth.claims.role}} admin
        handle @admin {{
            reverse_proxy {upstream_addr} {{
                header_up X-User {{http.auth.claims.sub}}
            }}
        }}
        handle {{
            respond "forbidden" 403
        }}
    }}
}}
"#
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let h1 = no_proxy_client();
    let h2 = reqwest::Client::builder()
        .no_proxy()
        .http2_prior_knowledge()
        .build()
        .expect("build H2 client");
    let now = unix_now();

    // 🚫 A missing `Authorization` header returns `401` with a `Bearer` challenge and never dials the upstream.
    let missing = h1.get(server.url(0, "/api/orders")).send().await.unwrap();
    assert_eq!(missing.status(), 401);
    assert_eq!(missing.headers().get("www-authenticate").unwrap(), "Bearer");
    assert_eq!(missing.headers().get("x-tenant").unwrap(), "");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

    // 🛡️ Over HTTP/2, `alg: none`, disallowed `HS256`, untrusted signatures, and invalid claims all fail closed with `401`.
    let none_tok = unsigned_none_jwt(&json!({
        "iss": "https://id.example.com/",
        "aud": "my-api",
        "sub": "alice",
        "role": "admin",
        "tenant": "acme",
        "exp": now + 300,
    }));
    let hs_tok = sign_hs256(
        b"0123456789abcdef0123456789abcdef",
        Some("k1"),
        &json!({
            "iss": "https://id.example.com/",
            "aud": "my-api",
            "sub": "alice",
            "role": "admin",
            "tenant": "acme",
            "exp": now + 300,
        }),
    );
    let expired_tok = k1.sign_es256(
        Some("k1"),
        &json!({
            "iss": "https://id.example.com/",
            "aud": "my-api",
            "sub": "alice",
            "role": "admin",
            "tenant": "acme",
            "exp": now.saturating_sub(120),
        }),
    );
    let wrong_aud_tok = k1.sign_es256(
        Some("k1"),
        &json!({
            "iss": "https://id.example.com/",
            "aud": "other-api",
            "sub": "alice",
            "role": "admin",
            "tenant": "acme",
            "exp": now + 300,
        }),
    );
    let wrong_key_tok = rogue.sign_es256(
        Some("k1"),
        &json!({
            "iss": "https://id.example.com/",
            "aud": "my-api",
            "sub": "alice",
            "role": "admin",
            "tenant": "acme",
            "exp": now + 300,
        }),
    );

    for (label, tok) in [
        ("alg=none", none_tok),
        ("disallowed HS256", hs_tok),
        ("expired", expired_tok),
        ("wrong audience", wrong_aud_tok),
        ("wrong key", wrong_key_tok),
    ] {
        let resp = h2
            .get(server.url(0, "/api/orders"))
            .header("Authorization", format!("Bearer {tok}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 401, "expected 401 over H2 for {label}");
        assert_eq!(
            resp.headers().get("www-authenticate").unwrap(),
            "Bearer error=\"invalid_token\""
        );
        assert_eq!(resp.headers().get("x-tenant").unwrap(), "");
    }
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

    // 🔐 A valid token without `role=admin` passes `jwt`, refreshes `X-Tenant`, and hits the `403` fallback handle.
    let viewer_tok = k2.sign_es256(
        Some("k2"),
        &json!({
            "iss": "https://id.example.com/",
            "aud": "my-api",
            "sub": "bob",
            "role": "viewer",
            "tenant": "beta",
            "exp": now + 300,
        }),
    );
    let viewer = h1
        .get(server.url(0, "/api/orders"))
        .header("Authorization", format!("Bearer {viewer_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(viewer.status(), 403);
    assert_eq!(viewer.headers().get("x-tenant").unwrap(), "beta");
    assert_eq!(viewer.text().await.unwrap(), "forbidden");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

    // 🎯 A valid admin token matches `@admin`, forwards `{http.auth.claims.sub}`, and sets `X-Tenant` on H1 and H2.
    let admin_tok = k1.sign_es256(
        Some("k1"),
        &json!({
            "iss": "https://id.example.com/",
            "aud": "my-api",
            "sub": "alice",
            "role": "admin",
            "tenant": "acme",
            "exp": now + 300,
        }),
    );
    let admin_h1 = h1
        .get(server.url(0, "/api/orders"))
        .header("Authorization", format!("Bearer {admin_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_h1.status(), 200);
    assert_eq!(admin_h1.headers().get("x-tenant").unwrap(), "acme");
    assert_eq!(admin_h1.text().await.unwrap(), "upstream:user=alice");

    let admin_h2 = h2
        .get(server.url(0, "/api/orders"))
        .header("Authorization", format!("Bearer {admin_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_h2.status(), 200);
    assert_eq!(admin_h2.headers().get("x-tenant").unwrap(), "acme");
    assert_eq!(admin_h2.text().await.unwrap(), "upstream:user=alice");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn jwt_jwks_outage_retains_cached_keys_until_max_staleness() {
    let k1 = EcTestKey::generate("k1");
    let jwks_json = Arc::new(json!({ "keys": [k1.jwk] }).to_string());
    let jwks_healthy = Arc::new(AtomicBool::new(true));
    let jwks_addr = spawn_jwks_mock(jwks_json, Arc::clone(&jwks_healthy)).await;

    let config = format!(
        r#"
{{
    admin off
}}

http://__PINGCLAIR_TEST_LISTEN__ {{
    @process_readiness path __PINGCLAIR_TEST_READINESS_PATH__
    respond @process_readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

    route /protected/* {{
        jwt {{
            jwks_url http://{jwks_addr}/jwks.json
            algorithms ES256
            jwks_refresh_interval 1s
            jwks_max_staleness 2s
            allow_any_issuer
            allow_any_audience
        }}
        respond "ok:{{http.auth.claims.sub}}" 200
    }}
}}
"#
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = no_proxy_client();
    let tok = k1.sign_es256(
        Some("k1"),
        &json!({ "sub": "alice", "exp": unix_now() + 300 }),
    );

    let ok_resp = client
        .get(server.url(0, "/protected/item"))
        .header("Authorization", format!("Bearer {tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), 200);
    assert_eq!(ok_resp.text().await.unwrap(), "ok:alice");

    // ☁️ Simulate IdP outage: refresh fails at ~1s, but keys must remain active inside 2s bound.
    jwks_healthy.store(false, Ordering::Release);
    tokio::time::sleep(Duration::from_millis(1_150)).await;
    let during_outage = client
        .get(server.url(0, "/protected/item"))
        .header("Authorization", format!("Bearer {tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(during_outage.status(), 200);

    // 🚫 Past `jwks_max_staleness` (2s), cached keys must expire and fail closed with 401.
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    let past_staleness = client
        .get(server.url(0, "/protected/item"))
        .header("Authorization", format!("Bearer {tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(past_staleness.status(), 401);
}

#[tokio::test]
async fn jwt_static_hmac_and_public_key_file_enforce_auth_and_redact_admin_config() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ec = EcTestKey::generate("p1");
    let pem_path = dir.path().join("signer.pem");
    std::fs::write(&pem_path, &ec.pem_public).expect("write SPKI PEM");

    let hmac_secret = b"0123456789abcdef0123456789abcdef";
    let hmac_b64 = b64std(hmac_secret);

    let config = format!(
        r#"
{{
    admin __PINGCLAIR_TEST_ADMIN_LISTEN__
}}

http://__PINGCLAIR_TEST_LISTEN__ {{
    @process_readiness path __PINGCLAIR_TEST_READINESS_PATH__
    respond @process_readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

    route /hmac/* {{
        jwt {{
            from_header X-Assertion
            secret HS256 {hmac_b64} h1
            allow_any_issuer
            allow_any_audience
        }}
        respond "hmac:{{http.auth.claims.sub}}" 200
    }}

    route /pem/* {{
        jwt {{
            public_key_file {pem} p1
            algorithms ES256
            allow_any_issuer
            allow_any_audience
        }}
        respond "pem:{{http.auth.claims.sub}}" 200
    }}
}}
"#,
        pem = pem_path.display()
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = no_proxy_client();
    let now = unix_now();

    let hs_tok = sign_hs256(
        hmac_secret,
        Some("h1"),
        &json!({ "sub": "svc-a", "exp": now + 300 }),
    );
    let ok_hmac = client
        .get(server.url(0, "/hmac/check"))
        .header("X-Assertion", &hs_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_hmac.status(), 200);
    assert_eq!(ok_hmac.text().await.unwrap(), "hmac:svc-a");

    let bad_hmac = client
        .get(server.url(0, "/hmac/check"))
        .header("Authorization", format!("Bearer {hs_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_hmac.status(), 401);

    let es_tok = ec.sign_es256(Some("p1"), &json!({ "sub": "svc-b", "exp": now + 300 }));
    let ok_pem = client
        .get(server.url(0, "/pem/check"))
        .header("Authorization", format!("Bearer {es_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_pem.status(), 200);
    assert_eq!(ok_pem.text().await.unwrap(), "pem:svc-b");

    // 🙈 Admin `/config/` masks `secret_base64` and `POST /load` with masked document succeeds.
    let exported: Value = client
        .get(server.admin_url("/config/"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let exported_text = exported.to_string();
    assert!(
        !exported_text.contains(&hmac_b64),
        "Admin /config leaked HMAC secret: {exported_text}"
    );
    assert!(
        exported_text.contains("\"[redacted]\""),
        "Admin /config must mask jwt signer secret: {exported_text}"
    );

    let reloaded = client
        .post(server.admin_url("/load"))
        .json(&exported)
        .send()
        .await
        .unwrap();
    assert_eq!(reloaded.status(), 200);

    let still_ok = client
        .get(server.url(0, "/hmac/check"))
        .header("X-Assertion", format!("Bearer {hs_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(still_ok.status(), 200);
    assert_eq!(still_ok.text().await.unwrap(), "hmac:svc-a");
}
