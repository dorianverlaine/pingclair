// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! 🔒 Real-binary Pingclairfile integration tests for ACME TLS-ALPN-01
//! (`acme-tls/1`, RFC 8737, #427).

use super::*;
use boring::sha::sha256;
use boring::ssl::{SslConnector, SslMethod, SslVerifyMode};
use boring::x509::X509;
use pingora_core::tls::ssl::{Ssl, SslContext, SslFiletype};
use pingora_core::tls::tokio_ssl::SslStream;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// DER prefix for critical `id-pe-acmeIdentifier` (`1.3.6.1.5.5.7.1.31`)
/// wrapping an `OCTET STRING` of 32 bytes (RFC 8737 §3).
const ACME_IDENTIFIER_CRITICAL_DER_PREFIX: &[u8] = &[
    0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f, // OID 1.3.6.1.5.5.7.1.31
    0x01, 0x01, 0xff, // critical = TRUE
    0x04, 0x22, // extnValue OCTET STRING (34 bytes)
    0x04, 0x20, // acmeIdentifier OCTET STRING (32 bytes)
];

fn make_root_ca(common_name: &str) -> (CertificateParams, KeyPair, rcgen::Certificate) {
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let now = SystemTime::now();
    params.not_before = (now - Duration::from_secs(60)).into();
    params.not_after = (now + Duration::from_secs(365 * 24 * 60 * 60)).into();
    let key = KeyPair::generate().expect("root key");
    let cert = params.self_signed(&key).expect("self-signed root");
    (params, key, cert)
}

fn make_acme_server_cert(root_params: &CertificateParams, root_key: &KeyPair) -> (String, String) {
    let root_issuer = Issuer::new(root_params.clone(), root_key);
    let mut params = CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("server SAN");
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "127.0.0.1");
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let now = SystemTime::now();
    params.not_before = (now - Duration::from_secs(60)).into();
    params.not_after = (now + Duration::from_secs(30 * 24 * 60 * 60)).into();
    let key = KeyPair::generate().expect("server key");
    let cert = params
        .signed_by(&key, &root_issuer)
        .expect("signed ACME server cert");
    (cert.pem(), key.serialize_pem())
}

fn make_client_cert(
    common_name: &str,
    root_params: &CertificateParams,
    root_key: &KeyPair,
) -> (String, String) {
    let root_issuer = Issuer::new(root_params.clone(), root_key);
    let mut params = CertificateParams::new(vec![common_name.to_string()]).expect("client SAN");
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let now = SystemTime::now();
    params.not_before = (now - Duration::from_secs(60)).into();
    params.not_after = (now + Duration::from_secs(30 * 24 * 60 * 60)).into();
    let key = KeyPair::generate().expect("client key");
    let cert = params
        .signed_by(&key, &root_issuer)
        .expect("signed client cert");
    (cert.pem(), key.serialize_pem())
}

fn base64url_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(input.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u8;
    for byte in input.bytes() {
        let val = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            b'=' => break,
            _ => return Err(format!("invalid base64url byte {byte}")),
        };
        acc = (acc << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            buf.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Ok(buf)
}

fn base64url_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i] as u32;
        let b1 = if i + 1 < bytes.len() {
            bytes[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < bytes.len() {
            bytes[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        }
        if i + 2 < bytes.len() {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        }
        i += 3;
    }
    out
}

fn compute_jwk_thumbprint(jwk: &serde_json::Value) -> String {
    let kty = jwk["kty"].as_str().expect("jwk kty");
    let canonical = match kty {
        "EC" => format!(
            r#"{{"crv":"{}","kty":"EC","x":"{}","y":"{}"}}"#,
            jwk["crv"].as_str().expect("crv"),
            jwk["x"].as_str().expect("x"),
            jwk["y"].as_str().expect("y"),
        ),
        "RSA" => format!(
            r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#,
            jwk["e"].as_str().expect("e"),
            jwk["n"].as_str().expect("n"),
        ),
        other => panic!("unexpected JWK key type {other}"),
    };
    let hash = sha256(canonical.as_bytes());
    base64url_encode(&hash)
}

fn decode_jws_protected(body: &[u8]) -> serde_json::Value {
    let envelope: serde_json::Value = serde_json::from_slice(body).expect("JWS JSON");
    let protected_b64 = envelope["protected"].as_str().expect("protected");
    let bytes = base64url_decode(protected_b64).expect("decode protected");
    serde_json::from_slice(&bytes).expect("protected JSON")
}

fn decode_jws_payload(body: &[u8]) -> Vec<u8> {
    let envelope: serde_json::Value = serde_json::from_slice(body).expect("JWS JSON");
    let payload_b64 = envelope["payload"].as_str().expect("payload");
    base64url_decode(payload_b64).expect("decode payload")
}

fn format_response(status: &str, content_type: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Replay-Nonce: test-nonce\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    )
}

struct OrderRecord {
    domain: String,
    token: String,
    status: String,
    cert_pem: String,
}

struct MockTlsAlpnAcmeServer {
    address: std::net::SocketAddr,
    root_pem: String,
    challenge_tls_port: Arc<AtomicU16>,
    client_alpn_wire: Arc<Mutex<Vec<u8>>>,
    verified_count: Arc<AtomicUsize>,
    _task: tokio::task::JoinHandle<()>,
}

impl MockTlsAlpnAcmeServer {
    async fn start() -> Self {
        let (ca_params, ca_key, ca_cert) = make_root_ca("Pingclair Test ACME Root");
        let (server_cert_pem, server_key_pem) = make_acme_server_cert(&ca_params, &ca_key);

        let dir = tempfile::tempdir().expect("acme tempdir");
        let cert_path = dir.path().join("server.pem");
        let key_path = dir.path().join("server.key");
        std::fs::write(&cert_path, &server_cert_pem).expect("write cert");
        std::fs::write(&key_path, &server_key_pem).expect("write key");

        let mut builder = SslContext::builder(SslMethod::tls()).expect("ssl ctx");
        builder
            .set_certificate_chain_file(&cert_path)
            .expect("load cert");
        builder
            .set_private_key_file(&key_path, SslFiletype::PEM)
            .expect("load key");
        let ctx = builder.build();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock ACME");
        let address = listener.local_addr().expect("addr");
        let base_url = format!("https://{address}");

        let challenge_tls_port = Arc::new(AtomicU16::new(0));
        let client_alpn_wire = Arc::new(Mutex::new(b"\x0aacme-tls/1".to_vec()));
        let verified_count = Arc::new(AtomicUsize::new(0));
        let thumbprint = Arc::new(Mutex::new(String::new()));
        let orders: Arc<Mutex<HashMap<String, OrderRecord>>> = Arc::new(Mutex::new(HashMap::new()));
        let next_id = Arc::new(AtomicUsize::new(1));

        let ca_params = Arc::new(ca_params);
        let ca_key = Arc::new(ca_key);
        let ca_pem = Arc::new(ca_cert.pem());

        let task_port = Arc::clone(&challenge_tls_port);
        let task_alpn = Arc::clone(&client_alpn_wire);
        let task_verified = Arc::clone(&verified_count);
        let task_thumb = Arc::clone(&thumbprint);

        let _task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let ctx = ctx.clone();
                let base_url = base_url.clone();
                let orders = Arc::clone(&orders);
                let next_id = Arc::clone(&next_id);
                let port = Arc::clone(&task_port);
                let client_alpn = Arc::clone(&task_alpn);
                let verified = Arc::clone(&task_verified);
                let thumb = Arc::clone(&task_thumb);
                let ca_params = Arc::clone(&ca_params);
                let ca_key = Arc::clone(&ca_key);
                let ca_pem = Arc::clone(&ca_pem);

                tokio::spawn(async move {
                    let Ok(ssl) = Ssl::new(&ctx) else {
                        return;
                    };
                    let Ok(mut tls) = SslStream::new(ssl, stream) else {
                        return;
                    };
                    if std::pin::Pin::new(&mut tls).accept().await.is_err() {
                        return;
                    }
                    let Some((_method, path, body)) = read_http_request(&mut tls).await else {
                        return;
                    };
                    let response = if path == "/directory" {
                        let dir_json = serde_json::json!({
                            "newNonce": format!("{base_url}/new-nonce"),
                            "newAccount": format!("{base_url}/new-account"),
                            "newOrder": format!("{base_url}/new-order"),
                        })
                        .to_string();
                        format_response("200 OK", "application/json", &dir_json)
                    } else if path == "/new-nonce" {
                        format_response("200 OK", "text/plain", "")
                    } else if path == "/new-account" {
                        let protected = decode_jws_protected(&body);
                        let tp = compute_jwk_thumbprint(&protected["jwk"]);
                        *thumb.lock().unwrap() = tp;
                        let acc_json = serde_json::json!({ "status": "valid" }).to_string();
                        format!(
                            "HTTP/1.1 201 Created\r\n\
                             Content-Type: application/json\r\n\
                             Content-Length: {}\r\n\
                             Location: {base_url}/account/1\r\n\
                             Replay-Nonce: test-nonce\r\n\
                             Connection: close\r\n\
                             \r\n\
                             {acc_json}",
                            acc_json.len()
                        )
                    } else if path == "/new-order" {
                        let payload = decode_jws_payload(&body);
                        let parsed: serde_json::Value =
                            serde_json::from_slice(&payload).expect("order JSON");
                        let domain = parsed["identifiers"][0]["value"]
                            .as_str()
                            .expect("domain")
                            .to_string();
                        let id = next_id.fetch_add(1, Ordering::SeqCst).to_string();
                        let token = format!("alpn-tok-{id}");
                        orders.lock().unwrap().insert(
                            id.clone(),
                            OrderRecord {
                                domain: domain.clone(),
                                token,
                                status: "pending".to_string(),
                                cert_pem: String::new(),
                            },
                        );
                        let order_json = serde_json::json!({
                            "status": "pending",
                            "identifiers": [{ "type": "dns", "value": domain }],
                            "authorizations": [format!("{base_url}/authz/{id}")],
                            "finalize": format!("{base_url}/finalize/{id}"),
                        })
                        .to_string();
                        format!(
                            "HTTP/1.1 201 Created\r\n\
                             Content-Type: application/json\r\n\
                             Content-Length: {}\r\n\
                             Location: {base_url}/order/{id}\r\n\
                             Replay-Nonce: test-nonce\r\n\
                             Connection: close\r\n\
                             \r\n\
                             {order_json}",
                            order_json.len()
                        )
                    } else if let Some(id) = path.strip_prefix("/authz/") {
                        let guard = orders.lock().unwrap();
                        let order = guard.get(id).expect("authz order");
                        let status = if order.status == "pending" {
                            "pending"
                        } else {
                            "valid"
                        };
                        // Offer TLS-ALPN-01 only.
                        let authz_json = serde_json::json!({
                            "identifier": { "type": "dns", "value": order.domain },
                            "status": status,
                            "challenges": [{
                                "type": "tls-alpn-01",
                                "url": format!("{base_url}/challenge/{id}"),
                                "token": order.token,
                                "status": status,
                            }],
                        })
                        .to_string();
                        format_response("200 OK", "application/json", &authz_json)
                    } else if let Some(id) = path.strip_prefix("/challenge/") {
                        let (domain, token) = {
                            let guard = orders.lock().unwrap();
                            let order = guard.get(id).expect("challenge order");
                            (order.domain.clone(), order.token.clone())
                        };
                        let tp = thumb.lock().unwrap().clone();
                        let key_auth = format!("{token}.{tp}");
                        let expected_digest = sha256(key_auth.as_bytes());
                        let target_port = port.load(Ordering::SeqCst);
                        assert_ne!(target_port, 0, "challenge TLS port must be set");

                        let alpn_wire = client_alpn.lock().unwrap().clone();
                        let result = validate_tls_alpn_challenge(
                            target_port,
                            &domain,
                            &expected_digest,
                            &alpn_wire,
                        )
                        .await;
                        assert!(
                            result.is_ok(),
                            "RFC 8737 TLS-ALPN-01 validation failed: {:?}",
                            result.err()
                        );
                        verified.fetch_add(1, Ordering::SeqCst);

                        let mut guard = orders.lock().unwrap();
                        let order = guard.get_mut(id).expect("order mut");
                        order.status = "ready".to_string();
                        let chall_json = serde_json::json!({
                            "type": "tls-alpn-01",
                            "url": format!("{base_url}/challenge/{id}"),
                            "token": order.token,
                            "status": "valid",
                        })
                        .to_string();
                        format_response("200 OK", "application/json", &chall_json)
                    } else if let Some(id) = path.strip_prefix("/order/") {
                        let guard = orders.lock().unwrap();
                        let order = guard.get(id).expect("order lookup");
                        let mut obj = serde_json::json!({
                            "status": order.status,
                            "identifiers": [{ "type": "dns", "value": order.domain }],
                            "authorizations": [format!("{base_url}/authz/{id}")],
                            "finalize": format!("{base_url}/finalize/{id}"),
                        });
                        if order.status == "valid" {
                            obj["certificate"] =
                                serde_json::Value::String(format!("{base_url}/cert/{id}"));
                        }
                        format_response("200 OK", "application/json", &obj.to_string())
                    } else if let Some(id) = path.strip_prefix("/finalize/") {
                        let payload = decode_jws_payload(&body);
                        let parsed: serde_json::Value =
                            serde_json::from_slice(&payload).expect("finalize JSON");
                        let csr_der =
                            base64url_decode(parsed["csr"].as_str().expect("csr")).expect("der");
                        let csr = CertificateSigningRequestParams::from_der(&csr_der.into())
                            .expect("csr parse");
                        let issuer = Issuer::new((*ca_params).clone(), ca_key.as_ref());
                        let leaf = csr.signed_by(&issuer).expect("sign leaf");
                        let full_chain = format!("{}{}", leaf.pem(), ca_pem);

                        let domain = {
                            let mut guard = orders.lock().unwrap();
                            let order = guard.get_mut(id).expect("finalize order");
                            order.status = "valid".to_string();
                            order.cert_pem = full_chain;
                            order.domain.clone()
                        };
                        let obj = serde_json::json!({
                            "status": "valid",
                            "identifiers": [{ "type": "dns", "value": domain }],
                            "authorizations": [format!("{base_url}/authz/{id}")],
                            "finalize": format!("{base_url}/finalize/{id}"),
                            "certificate": format!("{base_url}/cert/{id}"),
                        })
                        .to_string();
                        format_response("200 OK", "application/json", &obj)
                    } else if let Some(id) = path.strip_prefix("/cert/") {
                        let pem = orders
                            .lock()
                            .unwrap()
                            .get(id)
                            .expect("cert order")
                            .cert_pem
                            .clone();
                        format_response("200 OK", "application/pem-certificate-chain", &pem)
                    } else {
                        format_response("404 Not Found", "text/plain", "not found")
                    };
                    let _ = tls.write_all(response.as_bytes()).await;
                    let _ = tls.flush().await;
                });
            }
        });

        Self {
            address,
            root_pem: ca_cert.pem(),
            challenge_tls_port,
            client_alpn_wire,
            verified_count,
            _task,
        }
    }
}

async fn read_http_request(
    tls: &mut SslStream<tokio::net::TcpStream>,
) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = tls.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let content_length = lines
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() - header_end < content_length {
        let n = tls.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Some((method, path, buf[header_end..].to_vec()))
}

async fn connect_alpn(
    port: u16,
    sni: Option<&str>,
    alpn_wire: &[u8],
) -> Result<(Option<Vec<u8>>, Vec<u8>, Vec<u8>), String> {
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| format!("tcp connect failed: {e}"))?;
    let mut connector = SslConnector::builder(SslMethod::tls()).map_err(|e| e.to_string())?;
    connector.set_verify(SslVerifyMode::NONE);
    connector
        .set_alpn_protos(alpn_wire)
        .map_err(|e| e.to_string())?;
    let connector = connector.build();
    let mut config = connector.configure().map_err(|e| e.to_string())?;
    let host = match sni {
        Some(name) => {
            config.set_use_server_name_indication(true);
            name
        }
        None => {
            config.set_use_server_name_indication(false);
            "localhost"
        }
    };
    let ssl = config.into_ssl(host).map_err(|e| e.to_string())?;
    let mut tls = SslStream::new(ssl, stream).map_err(|e| e.to_string())?;
    std::pin::Pin::new(&mut tls)
        .connect()
        .await
        .map_err(|e| format!("tls handshake failed: {e}"))?;
    let selected = tls.ssl().selected_alpn_protocol().map(|p| p.to_vec());
    let cert_der = tls
        .ssl()
        .peer_certificate()
        .ok_or_else(|| "missing peer certificate".to_string())?
        .to_der()
        .map_err(|e| e.to_string())?;

    let mut trailing = Vec::new();
    let read_result =
        tokio::time::timeout(Duration::from_secs(2), tls.read_to_end(&mut trailing)).await;
    match read_result {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Err(format!("read after handshake failed: {e}")),
        Err(_) => return Err("timed out waiting for close_notify / EOF".to_string()),
    }
    Ok((selected, cert_der, trailing))
}

async fn connect_without_alpn(port: u16, sni: &str) -> Result<Vec<u8>, String> {
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| format!("tcp connect failed: {e}"))?;
    let mut connector = SslConnector::builder(SslMethod::tls()).map_err(|e| e.to_string())?;
    connector.set_verify(SslVerifyMode::NONE);
    let connector = connector.build();
    let mut config = connector.configure().map_err(|e| e.to_string())?;
    config.set_use_server_name_indication(true);
    let ssl = config.into_ssl(sni).map_err(|e| e.to_string())?;
    let mut tls = SslStream::new(ssl, stream).map_err(|e| e.to_string())?;
    std::pin::Pin::new(&mut tls)
        .connect()
        .await
        .map_err(|e| format!("tls handshake failed: {e}"))?;
    let cert_der = tls
        .ssl()
        .peer_certificate()
        .ok_or_else(|| "missing peer certificate".to_string())?
        .to_der()
        .map_err(|e| e.to_string())?;
    Ok(cert_der)
}

async fn validate_tls_alpn_challenge(
    port: u16,
    domain: &str,
    expected_digest: &[u8],
    alpn_wire: &[u8],
) -> Result<(), String> {
    let mut last_err = String::new();
    for _ in 0..40 {
        match connect_alpn(port, Some(domain), alpn_wire).await {
            Ok((selected, cert_der, trailing)) => {
                if selected.as_deref() != Some(b"acme-tls/1") {
                    return Err(format!("unexpected ALPN: {selected:?}"));
                }
                if !trailing.is_empty() {
                    return Err(format!(
                        "server wrote {} unexpected bytes on acme-tls/1",
                        trailing.len()
                    ));
                }
                let cert = X509::from_der(&cert_der).map_err(|e| format!("x509 parse: {e}"))?;
                // Self-signed check: verify signature with the certificate's own public key.
                let pubkey = cert.public_key().map_err(|e| e.to_string())?;
                if !cert.verify(&pubkey).map_err(|e| e.to_string())? {
                    return Err("challenge cert must be self-signed".to_string());
                }
                let sans = cert
                    .subject_alt_names()
                    .ok_or_else(|| "missing SAN".to_string())?;
                if sans.len() != 1 {
                    return Err(format!("expected 1 SAN, got {}", sans.len()));
                }
                match sans.get(0).and_then(|name| name.dnsname()) {
                    Some(name) if name == domain => {}
                    other => return Err(format!("unexpected SAN: {other:?}")),
                }
                let mut expected_ext = Vec::with_capacity(
                    ACME_IDENTIFIER_CRITICAL_DER_PREFIX.len() + expected_digest.len(),
                );
                expected_ext.extend_from_slice(ACME_IDENTIFIER_CRITICAL_DER_PREFIX);
                expected_ext.extend_from_slice(expected_digest);
                if !cert_der
                    .windows(expected_ext.len())
                    .any(|window| window == expected_ext.as_slice())
                {
                    return Err(
                        "missing critical id-pe-acmeIdentifier DER OCTET STRING matching digest"
                            .to_string(),
                    );
                }
                return Ok(());
            }
            Err(err) => {
                last_err = err;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    Err(last_err)
}

async fn wait_for_acme_verification(verified: &AtomicUsize, server: &mut TestServer) {
    for _ in 0..200 {
        if verified.load(Ordering::SeqCst) >= 1 {
            return;
        }
        if let Some(status) = server.exit_status() {
            server.stop();
            server.print_diagnostics();
            panic!("test server exited before TLS-ALPN-01 verification: {status}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    server.stop();
    server.print_diagnostics();
    panic!("mock ACME server never completed TLS-ALPN-01 validation");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_alpn_01_end_to_end_and_fail_closed_checks() {
    let acme = MockTlsAlpnAcmeServer::start().await;
    let temp = tempfile::tempdir().expect("tempdir");
    let ca_path = temp.path().join("acme-root.pem");
    let store_dir = temp.path().join("store");
    std::fs::write(&ca_path, &acme.root_pem).expect("write ca root");

    let config = format!(
        r#"{{
    admin off
    auto_https disable_redirects
    http_port __PINGCLAIR_TEST_HTTP_PORT__
    https_port __PINGCLAIR_TEST_HTTPS_PORT__
    acme_ca https://{acme_addr}/directory
    acme_ca_root {ca_path}
    storage file_system {store_dir}
}}

https://alpn.sandbox.test:__PINGCLAIR_TEST_PORT__ {{
    @readiness path __PINGCLAIR_TEST_READINESS_PATH__
    respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
    tls {{
        issuer acme {{
            disable_http_challenge
        }}
    }}
    respond "ok-alpn"
}}
"#,
        acme_addr = acme.address,
        ca_path = ca_path.display(),
        store_dir = store_dir.display(),
    );

    let mut server = TestServer::new_pingclairfile(&config);
    let https_port = server.server_addresses[0][0].port();
    acme.challenge_tls_port.store(https_port, Ordering::SeqCst);

    wait_for_acme_verification(&acme.verified_count, &mut server).await;

    // Wait for Pingclair to install the newly issued certificate and serve HTTPS.
    let mut normal_ok = false;
    for _ in 0..100 {
        if let Ok((alpn, _cert, _)) =
            connect_alpn_http_get(https_port, "alpn.sandbox.test", "ok-alpn").await
        {
            assert!(alpn.is_some());
            normal_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        normal_ok,
        "issued certificate must serve normal HTTPS requests"
    );

    // Inactive SNI under acme-tls/1 MUST fail closed (never return the real site cert).
    assert!(
        connect_alpn(https_port, Some("alpn.sandbox.test"), b"\x0aacme-tls/1")
            .await
            .is_err(),
        "inactive challenge must refuse acme-tls/1 without returning site cert"
    );

    // SNI-less acme-tls/1 MUST fail closed.
    assert!(
        connect_alpn(https_port, None, b"\x0aacme-tls/1")
            .await
            .is_err(),
        "SNI-less acme-tls/1 handshake must be refused"
    );

    server.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_alpn_01_mtls_listener_skips_certificate_request() {
    let acme = MockTlsAlpnAcmeServer::start().await;
    let temp = tempfile::tempdir().expect("tempdir");
    let ca_path = temp.path().join("acme-root.pem");
    let store_dir = temp.path().join("store");
    let client_ca_path = temp.path().join("client-ca.pem");
    std::fs::write(&ca_path, &acme.root_pem).expect("write ca root");

    let (client_ca_params, client_ca_key, client_ca_cert) = make_root_ca("Test Client CA");
    let _unused_client = make_client_cert("client.test", &client_ca_params, &client_ca_key);
    std::fs::write(&client_ca_path, client_ca_cert.pem()).expect("write client ca");

    let config = format!(
        r#"{{
    admin off
    auto_https disable_redirects
    http_port __PINGCLAIR_TEST_HTTP_PORT__
    https_port __PINGCLAIR_TEST_HTTPS_PORT__
    acme_ca https://{acme_addr}/directory
    acme_ca_root {ca_path}
    storage file_system {store_dir}
}}

https://mtls-alpn.sandbox.test:__PINGCLAIR_TEST_PORT__ {{
    @readiness path __PINGCLAIR_TEST_READINESS_PATH__
    respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
    tls {{
        issuer acme {{
            disable_http_challenge
        }}
        client_auth {{
            mode require_and_verify
            trusted_ca_cert_file {client_ca_path}
        }}
    }}
    respond "mtls-ok"
}}
"#,
        acme_addr = acme.address,
        ca_path = ca_path.display(),
        store_dir = store_dir.display(),
        client_ca_path = client_ca_path.display(),
    );

    let mut server = TestServer::new_pingclairfile(&config);
    let https_port = server.server_addresses[0][0].port();
    // Validate directly against the mTLS listener itself (no client cert provided).
    acme.challenge_tls_port.store(https_port, Ordering::SeqCst);

    wait_for_acme_verification(&acme.verified_count, &mut server).await;

    // Normal HTTPS on the mTLS listener without a client certificate must still fail.
    assert!(
        connect_alpn_http_get(https_port, "mtls-alpn.sandbox.test", "mtls-ok")
            .await
            .is_err(),
        "mTLS listener must still reject normal HTTPS handshakes without a client cert"
    );

    server.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_alpn_01_mtls_listener_prefers_acme_tls_in_mixed_alpn() {
    let acme = MockTlsAlpnAcmeServer::start().await;
    // Offer ["h2", "acme-tls/1"] — `acme-tls/1` must win and skip CertificateRequest.
    *acme.client_alpn_wire.lock().unwrap() = b"\x02h2\x0aacme-tls/1".to_vec();

    let temp = tempfile::tempdir().expect("tempdir");
    let ca_path = temp.path().join("acme-root.pem");
    let store_dir = temp.path().join("store");
    let client_ca_path = temp.path().join("client-ca.pem");
    std::fs::write(&ca_path, &acme.root_pem).expect("write ca root");

    let (client_ca_params, client_ca_key, client_ca_cert) = make_root_ca("Test Client CA Mixed");
    let _unused_client = make_client_cert("client.test", &client_ca_params, &client_ca_key);
    std::fs::write(&client_ca_path, client_ca_cert.pem()).expect("write client ca");

    let config = format!(
        r#"{{
    admin off
    auto_https disable_redirects
    http_port __PINGCLAIR_TEST_HTTP_PORT__
    https_port __PINGCLAIR_TEST_HTTPS_PORT__
    acme_ca https://{acme_addr}/directory
    acme_ca_root {ca_path}
    storage file_system {store_dir}
}}

https://mixed-mtls.sandbox.test:__PINGCLAIR_TEST_PORT__ {{
    @readiness path __PINGCLAIR_TEST_READINESS_PATH__
    respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
    tls {{
        issuer acme {{
            disable_http_challenge
        }}
        client_auth {{
            mode require_and_verify
            trusted_ca_cert_file {client_ca_path}
        }}
    }}
    respond "mixed-mtls-ok"
}}
"#,
        acme_addr = acme.address,
        ca_path = ca_path.display(),
        store_dir = store_dir.display(),
        client_ca_path = client_ca_path.display(),
    );

    let mut server = TestServer::new_pingclairfile(&config);
    let https_port = server.server_addresses[0][0].port();
    acme.challenge_tls_port.store(https_port, Ordering::SeqCst);

    wait_for_acme_verification(&acme.verified_count, &mut server).await;

    assert!(
        connect_alpn_http_get(https_port, "mixed-mtls.sandbox.test", "mixed-mtls-ok")
            .await
            .is_err(),
        "mTLS listener must still reject normal HTTPS handshakes without a client cert"
    );

    server.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_alpn_01_alt_tlsalpn_port_accepts_only_acme_tls() {
    let acme = MockTlsAlpnAcmeServer::start().await;
    let temp = tempfile::tempdir().expect("tempdir");
    let ca_path = temp.path().join("acme-root.pem");
    let store_dir = temp.path().join("store");
    std::fs::write(&ca_path, &acme.root_pem).expect("write ca root");

    let alt_port = free_port();
    acme.challenge_tls_port.store(alt_port, Ordering::SeqCst);

    let config = format!(
        r#"{{
    admin off
    auto_https disable_redirects
    http_port __PINGCLAIR_TEST_HTTP_PORT__
    https_port __PINGCLAIR_TEST_HTTPS_PORT__
    acme_ca https://{acme_addr}/directory
    acme_ca_root {ca_path}
    storage file_system {store_dir}
}}

https://alt-alpn.sandbox.test:__PINGCLAIR_TEST_PORT__ {{
    bind 127.0.0.1
    @readiness path __PINGCLAIR_TEST_READINESS_PATH__
    respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
    tls {{
        issuer acme {{
            disable_http_challenge
            alt_tlsalpn_port {alt_port}
        }}
    }}
    respond "alt-ok"
}}
"#,
        acme_addr = acme.address,
        ca_path = ca_path.display(),
        store_dir = store_dir.display(),
    );

    let mut server = TestServer::new_pingclairfile(&config);
    wait_for_acme_verification(&acme.verified_count, &mut server).await;

    // Non-acme-tls/1 ALPN on alt_tlsalpn_port must be rejected.
    assert!(
        connect_alpn(
            alt_port,
            Some("alt-alpn.sandbox.test"),
            b"\x02h2\x08http/1.1"
        )
        .await
        .is_err(),
        "alt_tlsalpn_port must refuse non-acme-tls/1 ALPN"
    );

    // No-ALPN ClientHello on alt_tlsalpn_port must be rejected and never return a site cert.
    assert!(
        connect_without_alpn(alt_port, "alt-alpn.sandbox.test")
            .await
            .is_err(),
        "alt_tlsalpn_port must refuse ClientHellos without an ALPN extension"
    );

    server.stop();
}

async fn connect_alpn_http_get(
    port: u16,
    sni: &str,
    expected_body: &str,
) -> Result<(Option<Vec<u8>>, Vec<u8>, ()), String> {
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| format!("tcp connect: {e}"))?;
    let mut connector = SslConnector::builder(SslMethod::tls()).map_err(|e| e.to_string())?;
    connector.set_verify(SslVerifyMode::NONE);
    connector
        .set_alpn_protos(b"\x08http/1.1")
        .map_err(|e| e.to_string())?;
    let connector = connector.build();
    let mut config = connector.configure().map_err(|e| e.to_string())?;
    config.set_use_server_name_indication(true);
    let ssl = config.into_ssl(sni).map_err(|e| e.to_string())?;
    let mut tls = SslStream::new(ssl, stream).map_err(|e| e.to_string())?;
    std::pin::Pin::new(&mut tls)
        .connect()
        .await
        .map_err(|e| format!("tls connect: {e}"))?;
    let alpn = tls.ssl().selected_alpn_protocol().map(|p| p.to_vec());
    let cert_der = tls
        .ssl()
        .peer_certificate()
        .ok_or_else(|| "no peer cert".to_string())?
        .to_der()
        .map_err(|e| e.to_string())?;

    let req = format!("GET / HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes())
        .await
        .map_err(|e| format!("write: {e}"))?;
    let mut resp = Vec::new();
    tls.read_to_end(&mut resp)
        .await
        .map_err(|e| format!("read: {e}"))?;
    let text = String::from_utf8_lossy(&resp);
    if !text.contains("200 OK") || !text.contains(expected_body) {
        return Err(format!("unexpected response: {text}"));
    }
    Ok((alpn, cert_der, ()))
}
