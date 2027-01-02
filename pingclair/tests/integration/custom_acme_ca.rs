// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🏛️ Real-binary Pingclairfile integration tests for custom ACME CAs
//! (`acme_ca`, `acme_ca_root`, `preferred_chains`, and per-site
//! `tls { ca … ca_root … preferred_chains … }`).

use super::*;
use boring::ssl::{SslConnector, SslMethod, SslVerifyMode};
use boring::x509::X509Ref;
use pingora_core::tls::ssl::{Ssl, SslContext, SslFiletype};
use pingora_core::tls::tokio_ssl::SslStream;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, IsCa, Issuer, KeyPair,
};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// 🧰 Builds a self-signed root CA with a fixed Common Name.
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

/// 🧰 Builds an intermediate CA signed by `root_issuer`.
fn make_intermediate(
    common_name: &str,
    root_params: &CertificateParams,
    root_key: &KeyPair,
) -> (CertificateParams, KeyPair, rcgen::Certificate) {
    let root_issuer = Issuer::new(root_params.clone(), root_key);
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    let now = SystemTime::now();
    params.not_before = (now - Duration::from_secs(60)).into();
    params.not_after = (now + Duration::from_secs(365 * 24 * 60 * 60)).into();
    let key = KeyPair::generate().expect("intermediate key");
    let cert = params
        .signed_by(&key, &root_issuer)
        .expect("signed intermediate");
    (params, key, cert)
}

/// 🧰 Issues an HTTPS server certificate for `127.0.0.1` signed by `root`.
fn make_acme_server_cert(root_params: &CertificateParams, root_key: &KeyPair) -> (String, String) {
    let root_issuer = Issuer::new(root_params.clone(), root_key);
    let mut params = CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("server SAN");
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "127.0.0.1");
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let now = SystemTime::now();
    params.not_before = (now - Duration::from_secs(60)).into();
    params.not_after = (now + Duration::from_secs(30 * 24 * 60 * 60)).into();
    let key = KeyPair::generate().expect("server key");
    let cert = params
        .signed_by(&key, &root_issuer)
        .expect("signed ACME server cert");
    (cert.pem(), key.serialize_pem())
}

/// 🧰 Minimal base64url decoder (RFC 4648 §5, no padding) for reading JWS payloads.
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

#[derive(Clone)]
struct ChainTemplate {
    params: CertificateParams,
    key: Arc<KeyPair>,
    issuer_pem: String,
    include_root_pem: Option<String>,
}

struct OrderRecord {
    domain: String,
    token: String,
    status: String,
    chains: Vec<String>,
}

/// 🗓️ Formats Unix epoch seconds as an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`)
/// for mock ARI responses.
fn format_rfc3339_utc(epoch_secs: i64) -> String {
    let days = epoch_secs.div_euclid(86_400);
    let secs_of_day = epoch_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// 🔄 Optional RFC 9773 ARI mock state shared across requests on one test CA.
#[derive(Clone, Default)]
pub(super) struct MockAriState {
    pub(super) enabled: Arc<AtomicBool>,
    pub(super) hits: Arc<Mutex<Vec<String>>>,
    pub(super) response_override: Arc<Mutex<Option<(String, String)>>>,
}

/// 🧪 In-process HTTPS RFC 8555 ACME server with HTTP-01 verification, CSR
/// signing, per-directory account counting, and an alternate certificate chain.
pub(super) struct TestAcmeServer {
    pub(super) address: SocketAddr,
    pub(super) root_pem: String,
    pub(super) challenge_http_port: Arc<AtomicU16>,
    pub(super) new_account_calls: Arc<AtomicUsize>,
    pub(super) new_account_bodies: Arc<Mutex<Vec<String>>>,
    pub(super) new_order_calls: Arc<AtomicUsize>,
    pub(super) alt_chain_downloads: Arc<AtomicUsize>,
    pub(super) verified_challenges: Arc<AtomicUsize>,
    pub(super) issue_near_expiry: Arc<AtomicBool>,
    pub(super) ari: MockAriState,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestAcmeServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TestAcmeServer {
    pub(super) fn directory_url(&self) -> String {
        format!("https://{}/directory", self.address)
    }

    pub(super) async fn spawn(label: &str, default_root_cn: &str, alt_root_cn: &str) -> Self {
        let (tls_root_params, tls_root_key, tls_root_cert) = make_root_ca(alt_root_cn);
        let (default_root_params, default_root_key, default_root_cert) =
            make_root_ca(default_root_cn);

        let (def_int_params, def_int_key, def_int_cert) = make_intermediate(
            &format!("{label} Default Int"),
            &default_root_params,
            &default_root_key,
        );
        let (alt_int_params, alt_int_key, alt_int_cert) =
            make_intermediate(&format!("{label} Alt Int"), &tls_root_params, &tls_root_key);

        // Default chain carries leaf + intermediate + root (deliberately longer so
        // `preferred_chains smallest` selects the shorter alternate chain).
        let default_chain = ChainTemplate {
            params: def_int_params,
            key: Arc::new(def_int_key),
            issuer_pem: def_int_cert.pem(),
            include_root_pem: Some(default_root_cert.pem()),
        };
        let alt_chain = ChainTemplate {
            params: alt_int_params,
            key: Arc::new(alt_int_key),
            issuer_pem: alt_int_cert.pem(),
            include_root_pem: None,
        };

        let (server_cert_pem, server_key_pem) =
            make_acme_server_cert(&tls_root_params, &tls_root_key);
        let staging = tempfile::tempdir().expect("acme server staging");
        let cert_path = staging.path().join("acme.crt");
        let key_path = staging.path().join("acme.key");
        std::fs::write(&cert_path, &server_cert_pem).expect("write acme cert");
        std::fs::write(&key_path, &server_key_pem).expect("write acme key");

        let mut builder = SslContext::builder(SslMethod::tls()).expect("ssl builder");
        builder
            .set_certificate_chain_file(&cert_path)
            .expect("load acme cert");
        builder
            .set_private_key_file(&key_path, SslFiletype::PEM)
            .expect("load acme key");
        let context = builder.build();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test ACME server");
        let address = listener.local_addr().expect("acme server addr");
        let base_url = format!("https://{address}");

        let challenge_http_port = Arc::new(AtomicU16::new(0));
        let new_account_calls = Arc::new(AtomicUsize::new(0));
        let new_account_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let new_order_calls = Arc::new(AtomicUsize::new(0));
        let alt_chain_downloads = Arc::new(AtomicUsize::new(0));
        let verified_challenges = Arc::new(AtomicUsize::new(0));
        let issue_near_expiry = Arc::new(AtomicBool::new(false));
        let ari = MockAriState::default();
        let orders: Arc<Mutex<HashMap<String, OrderRecord>>> = Arc::new(Mutex::new(HashMap::new()));
        let next_id = Arc::new(AtomicUsize::new(1));

        let task_http_port = Arc::clone(&challenge_http_port);
        let task_new_account = Arc::clone(&new_account_calls);
        let task_new_account_bodies = Arc::clone(&new_account_bodies);
        let task_new_order = Arc::clone(&new_order_calls);
        let task_alt_downloads = Arc::clone(&alt_chain_downloads);
        let task_verified = Arc::clone(&verified_challenges);
        let task_near_expiry = Arc::clone(&issue_near_expiry);
        let task_ari = ari.clone();

        let task = tokio::spawn(async move {
            let _staging = staging;
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let context = context.clone();
                let base_url = base_url.clone();
                let default_chain = default_chain.clone();
                let alt_chain = alt_chain.clone();
                let orders = Arc::clone(&orders);
                let next_id = Arc::clone(&next_id);
                let challenge_http_port = Arc::clone(&task_http_port);
                let new_account_calls = Arc::clone(&task_new_account);
                let new_account_bodies = Arc::clone(&task_new_account_bodies);
                let new_order_calls = Arc::clone(&task_new_order);
                let alt_chain_downloads = Arc::clone(&task_alt_downloads);
                let verified_challenges = Arc::clone(&task_verified);
                let issue_near_expiry = Arc::clone(&task_near_expiry);
                let ari = task_ari.clone();

                tokio::spawn(async move {
                    let Ok(ssl) = Ssl::new(&context) else {
                        return;
                    };
                    let Ok(mut tls) = SslStream::new(ssl, stream) else {
                        return;
                    };
                    if std::pin::Pin::new(&mut tls).accept().await.is_err() {
                        return;
                    }

                    // Handle keep-alive HTTP/1.1 requests sequentially on one TLS connection.
                    loop {
                        let Some((method, path, content_type, body)) =
                            read_http_request(&mut tls).await
                        else {
                            return;
                        };
                        let response = handle_acme_request(
                            &method,
                            &path,
                            &content_type,
                            &body,
                            &base_url,
                            &default_chain,
                            &alt_chain,
                            &orders,
                            &next_id,
                            &challenge_http_port,
                            &new_account_calls,
                            &new_account_bodies,
                            &new_order_calls,
                            &alt_chain_downloads,
                            &verified_challenges,
                            &issue_near_expiry,
                            &ari,
                        )
                        .await;
                        if tls.write_all(response.as_bytes()).await.is_err() {
                            return;
                        }
                        if tls.flush().await.is_err() {
                            return;
                        }
                    }
                });
            }
        });

        Self {
            address,
            root_pem: tls_root_cert.pem(),
            challenge_http_port,
            new_account_calls,
            new_account_bodies,
            new_order_calls,
            alt_chain_downloads,
            verified_challenges,
            issue_near_expiry,
            ari,
            task,
        }
    }
}

async fn read_http_request(
    tls: &mut SslStream<tokio::net::TcpStream>,
) -> Option<(String, String, String, Vec<u8>)> {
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
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut content_length = 0usize;
    let mut content_type = String::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            } else if name.trim().eq_ignore_ascii_case("content-type") {
                content_type = value.trim().to_string();
            }
        }
    }

    while buf.len() < header_end + content_length {
        let n = tls.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = buf[header_end..header_end + content_length].to_vec();
    Some((method, path, content_type, body))
}

fn format_response(
    status: &str,
    content_type: &str,
    extra_headers: &[(&str, String)],
    body: &str,
) -> String {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nReplay-Nonce: test-nonce\r\nContent-Length: {}\r\nConnection: keep-alive\r\n",
        body.len()
    );
    for (name, value) in extra_headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("\r\n");
    out.push_str(body);
    out
}

fn decode_jws_payload(body: &[u8]) -> Option<Vec<u8>> {
    let envelope: serde_json::Value = serde_json::from_slice(body).ok()?;
    let payload_b64 = envelope.get("payload")?.as_str()?;
    base64url_decode(payload_b64).ok()
}

fn sign_csr_with_template(csr_der: &[u8], template: &ChainTemplate, near_expiry: bool) -> String {
    let csr_der_ref = rustls::pki_types::CertificateSigningRequestDer::from(csr_der);
    let mut csr_params =
        CertificateSigningRequestParams::from_der(&csr_der_ref).expect("parse ACME CSR");
    // 🆔 Real ACME CAs attach Authority Key Identifier so RFC 9773 ARI can
    // compute `base64url(AKI).base64url(serial)`.
    csr_params.params.use_authority_key_identifier_extension = true;
    let now = SystemTime::now();
    if near_expiry {
        csr_params.params.not_before = (now - Duration::from_secs(70 * 24 * 60 * 60)).into();
        csr_params.params.not_after = (now + Duration::from_secs(20 * 24 * 60 * 60)).into();
    } else {
        csr_params.params.not_before = (now - Duration::from_secs(60)).into();
        csr_params.params.not_after = (now + Duration::from_secs(90 * 24 * 60 * 60)).into();
    }
    let issuer = Issuer::new(template.params.clone(), template.key.as_ref());
    let leaf = csr_params.signed_by(&issuer).expect("sign leaf from CSR");
    let mut chain = format!("{}{}", leaf.pem(), template.issuer_pem);
    if let Some(root_pem) = &template.include_root_pem {
        chain.push_str(root_pem);
    }
    chain
}

#[allow(clippy::too_many_arguments)]
async fn handle_acme_request(
    method: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
    base_url: &str,
    default_chain: &ChainTemplate,
    alt_chain: &ChainTemplate,
    orders: &Arc<Mutex<HashMap<String, OrderRecord>>>,
    next_id: &Arc<AtomicUsize>,
    challenge_http_port: &Arc<AtomicU16>,
    new_account_calls: &Arc<AtomicUsize>,
    new_account_bodies: &Arc<Mutex<Vec<String>>>,
    new_order_calls: &Arc<AtomicUsize>,
    alt_chain_downloads: &Arc<AtomicUsize>,
    verified_challenges: &Arc<AtomicUsize>,
    issue_near_expiry: &Arc<AtomicBool>,
    ari: &MockAriState,
) -> String {
    if method == "GET" && path == "/directory" {
        let mut dir = serde_json::json!({
            "newNonce": format!("{base_url}/new-nonce"),
            "newAccount": format!("{base_url}/new-account"),
            "newOrder": format!("{base_url}/new-order"),
        });
        if ari.enabled.load(Ordering::SeqCst) {
            dir["renewalInfo"] = serde_json::Value::String(format!("{base_url}/renewal-info"));
        }
        return format_response("200 OK", "application/json", &[], &dir.to_string());
    }
    if method == "GET" && path.starts_with("/renewal-info/") {
        ari.hits.lock().unwrap().push(path.to_string());
        if let Some((status, resp_body)) = ari.response_override.lock().unwrap().clone() {
            return format_response(&status, "application/json", &[], &resp_body);
        }
        let now_epoch = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("system clock")
            .as_secs() as i64;
        let body = serde_json::json!({
            "suggestedWindow": {
                "start": format_rfc3339_utc(now_epoch + 30 * 86_400),
                "end": format_rfc3339_utc(now_epoch + 32 * 86_400),
            },
            "explanationURL": "https://ca.sandbox.test/incidents/ari-live",
        })
        .to_string();
        return format_response(
            "200 OK",
            "application/json",
            &[("Retry-After", "21600".to_string())],
            &body,
        );
    }
    if path == "/new-nonce" {
        return format_response("200 OK", "text/plain", &[], "");
    }
    if method == "POST" && path == "/new-account" {
        new_account_calls.fetch_add(1, Ordering::SeqCst);
        if let Ok(raw) = std::str::from_utf8(body) {
            new_account_bodies.lock().unwrap().push(raw.to_string());
        }
        let id = next_id.fetch_add(1, Ordering::SeqCst);
        let account_url = format!("{base_url}/acct/{id}");
        let body = serde_json::json!({ "status": "valid" }).to_string();
        return format_response(
            "201 Created",
            "application/json",
            &[("Location", account_url)],
            &body,
        );
    }
    if method == "POST" && path == "/new-order" {
        new_order_calls.fetch_add(1, Ordering::SeqCst);
        let payload = decode_jws_payload(body).expect("new-order JWS payload");
        let parsed: serde_json::Value = serde_json::from_slice(&payload).expect("new-order JSON");
        let domain = parsed["identifiers"][0]["value"]
            .as_str()
            .expect("order DNS identifier")
            .to_string();
        let id = next_id.fetch_add(1, Ordering::SeqCst).to_string();
        let token = format!("tok-{id}");
        orders.lock().unwrap().insert(
            id.clone(),
            OrderRecord {
                domain: domain.clone(),
                token,
                status: "pending".to_string(),
                chains: Vec::new(),
            },
        );
        let order_url = format!("{base_url}/order/{id}");
        let order_json = serde_json::json!({
            "status": "pending",
            "identifiers": [{ "type": "dns", "value": domain }],
            "authorizations": [format!("{base_url}/authz/{id}")],
            "finalize": format!("{base_url}/finalize/{id}"),
        })
        .to_string();
        return format_response(
            "201 Created",
            "application/json",
            &[("Location", order_url)],
            &order_json,
        );
    }
    if let Some(id) = path.strip_prefix("/authz/") {
        let guard = orders.lock().unwrap();
        let order = guard.get(id).expect("authz order");
        let authz_status = if order.status == "pending" {
            "pending"
        } else {
            "valid"
        };
        let authz_json = serde_json::json!({
            "identifier": { "type": "dns", "value": order.domain },
            "status": authz_status,
            "challenges": [{
                "type": "http-01",
                "url": format!("{base_url}/challenge/{id}"),
                "token": order.token,
                "status": authz_status,
            }],
        })
        .to_string();
        return format_response("200 OK", "application/json", &[], &authz_json);
    }
    if let Some(id) = path.strip_prefix("/challenge/") {
        let (domain, token) = {
            let guard = orders.lock().unwrap();
            let order = guard.get(id).expect("challenge order");
            (order.domain.clone(), order.token.clone())
        };
        // Wait briefly for the test harness to record Pingclair's assigned HTTP port.
        let mut port = 0u16;
        for _ in 0..200 {
            port = challenge_http_port.load(Ordering::SeqCst);
            if port != 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_ne!(port, 0, "Pingclair HTTP companion port was never set");
        let probe_url = format!("http://127.0.0.1:{port}/.well-known/acme-challenge/{token}");
        let mut resp = None;
        for _ in 0..200 {
            match no_proxy_client()
                .get(&probe_url)
                .header("Host", &domain)
                .send()
                .await
            {
                Ok(response) => {
                    resp = Some(response);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
        let resp = resp.expect("ACME server HTTP-01 probe must reach Pingclair");
        assert_eq!(resp.status(), 200, "HTTP-01 challenge must return 200");
        let key_auth = resp.text().await.expect("HTTP-01 body");
        assert!(
            key_auth.starts_with(&format!("{token}.")),
            "HTTP-01 body must be token.thumbprint, got {key_auth}"
        );
        verified_challenges.fetch_add(1, Ordering::SeqCst);
        let mut guard = orders.lock().unwrap();
        let order = guard.get_mut(id).expect("challenge order mut");
        order.status = "ready".to_string();
        let chall_json = serde_json::json!({
            "type": "http-01",
            "url": format!("{base_url}/challenge/{id}"),
            "token": order.token,
            "status": "valid",
        })
        .to_string();
        return format_response("200 OK", "application/json", &[], &chall_json);
    }
    if let Some(id) = path.strip_prefix("/order/") {
        let guard = orders.lock().unwrap();
        let order = guard.get(id).expect("order lookup");
        let mut obj = serde_json::json!({
            "status": order.status,
            "identifiers": [{ "type": "dns", "value": order.domain }],
            "authorizations": [format!("{base_url}/authz/{id}")],
            "finalize": format!("{base_url}/finalize/{id}"),
        });
        if order.status == "valid" {
            obj["certificate"] = serde_json::Value::String(format!("{base_url}/cert/{id}"));
        }
        return format_response("200 OK", "application/json", &[], &obj.to_string());
    }
    if let Some(id) = path.strip_prefix("/finalize/") {
        let payload = decode_jws_payload(body).expect("finalize JWS payload");
        let parsed: serde_json::Value = serde_json::from_slice(&payload).expect("finalize JSON");
        let csr_b64 = parsed["csr"].as_str().expect("CSR base64url");
        let csr_der = base64url_decode(csr_b64).expect("CSR DER");
        let near = issue_near_expiry.load(Ordering::SeqCst);
        let chain0 = sign_csr_with_template(&csr_der, default_chain, near);
        let chain1 = sign_csr_with_template(&csr_der, alt_chain, near);
        let domain = {
            let mut guard = orders.lock().unwrap();
            let order = guard.get_mut(id).expect("finalize order");
            order.status = "valid".to_string();
            order.chains = vec![chain0, chain1];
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
        return format_response("200 OK", "application/json", &[], &obj);
    }
    if let Some(rest) = path.strip_prefix("/cert/") {
        if let Some((id, alt_idx_str)) = rest.split_once("/alt/") {
            assert_eq!(
                content_type, "application/jose+json",
                "alternate cert POST-as-GET must send application/jose+json"
            );
            // Confirm authenticated POST-as-GET request (non-empty JWS protected field).
            let envelope: serde_json::Value =
                serde_json::from_slice(body).expect("alternate cert POST-as-GET JWS");
            assert!(
                envelope.get("protected").is_some(),
                "missing JWS protected header"
            );
            assert_eq!(envelope.get("payload").and_then(|v| v.as_str()), Some(""));
            let idx: usize = alt_idx_str.parse().expect("alt index");
            alt_chain_downloads.fetch_add(1, Ordering::SeqCst);
            let pem = orders
                .lock()
                .unwrap()
                .get(id)
                .expect("alt cert order")
                .chains[idx]
                .clone();
            return format_response("200 OK", "application/pem-certificate-chain", &[], &pem);
        }
        let pem = orders.lock().unwrap().get(rest).expect("cert order").chains[0].clone();
        let link = format!("<{base_url}/cert/{rest}/alt/1>;rel=\"alternate\"");
        return format_response(
            "200 OK",
            "application/pem-certificate-chain",
            &[("Link", link)],
            &pem,
        );
    }
    format_response("404 Not Found", "text/plain", &[], "not found")
}

/// 🔎 Connects over TLS to `addr` with SNI `sni` and returns every presented
/// certificate's issuer CN (leaf first).
fn presented_chain_issuer_cns(addr: SocketAddr, sni: &str) -> Result<Vec<String>, String> {
    let tcp = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| e.to_string())?;
    tcp.set_read_timeout(Some(Duration::from_secs(5))).ok();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).ok();
    let mut connector_builder =
        SslConnector::builder(SslMethod::tls()).map_err(|e| e.to_string())?;
    connector_builder.set_verify(SslVerifyMode::NONE);
    let connector = connector_builder.build();
    let mut ssl = connector.configure().map_err(|e| e.to_string())?;
    ssl.set_verify_hostname(false);
    let stream = ssl.connect(sni, tcp).map_err(|e| e.to_string())?;
    let mut cns = Vec::new();
    let collect = |cert: &X509Ref, out: &mut Vec<String>| {
        for entry in cert
            .issuer_name()
            .entries_by_nid(boring::nid::Nid::COMMONNAME)
        {
            if let Ok(text) = entry.data().as_utf8() {
                out.push(text.to_string());
            }
        }
    };
    // On the client side, BoringSSL's `peer_cert_chain()` already includes the
    // leaf at index 0, so fall back to `peer_certificate()` only if absent.
    if let Some(chain) = stream.ssl().peer_cert_chain() {
        for cert in chain {
            collect(cert, &mut cns);
        }
    } else if let Some(leaf) = stream.ssl().peer_certificate() {
        collect(&leaf, &mut cns);
    }
    Ok(cns)
}

/// 🚀 Starts a test server, respawning on port-bind races and updating every
/// mock ACME server's HTTP-01 target port until the HTTP listener accepts.
pub(super) async fn start_server_with_acme(config: &str, acmes: &[&TestAcmeServer]) -> TestServer {
    let mut server = TestServer::new_pingclairfile(config);
    let publish_http_port = |http_port: u16| {
        for acme in acmes {
            acme.challenge_http_port.store(http_port, Ordering::SeqCst);
        }
    };
    publish_http_port(server.server_addresses[0][1].port());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = server.exit_status() {
            if server.respawn_after_bind_race() {
                publish_http_port(server.server_addresses[0][1].port());
                continue;
            }
            server.stop();
            server.print_diagnostics();
            panic!("test server exited before listeners became ready: {status}");
        }
        if server.announced_its_listeners() {
            let http_addr = server.server_addresses[0][1];
            let connected = tokio::time::timeout(
                Duration::from_millis(250),
                tokio::net::TcpStream::connect(http_addr),
            )
            .await;
            if matches!(connected, Ok(Ok(_))) {
                return server;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            server.stop();
            server.print_diagnostics();
            panic!("timed out waiting for test server HTTP listener to accept connections");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub(super) async fn wait_for_chain(
    server: &mut TestServer,
    sni: &str,
    timeout: Duration,
) -> Vec<String> {
    let addr = server.server_addresses[0][0];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(status) = server.exit_status() {
            server.stop();
            server.print_diagnostics();
            panic!(
                "test server exited while waiting for TLS certificate for {sni} on {addr}: {status}"
            );
        }
        let sni_owned = sni.to_string();
        let result =
            tokio::task::spawn_blocking(move || presented_chain_issuer_cns(addr, &sni_owned)).await;
        if let Ok(Ok(cns)) = result
            && !cns.is_empty()
        {
            return cns;
        }
        if tokio::time::Instant::now() >= deadline {
            server.stop();
            server.print_diagnostics();
            panic!("timed out waiting for TLS certificate for {sni} on {addr}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn issuer_key_from_url(url: &str) -> String {
    pingclair_tls::cert_store::acme_issuer_key(url).expect("issuer key")
}

/// 🏛️ Exercises global `acme_ca`, `acme_ca_root`, `preferred_chains` (both
/// `root_common_name` and `smallest`), per-site `tls { ca … ca_root …
/// preferred_chains … }` overrides, unmatched fallback to default chain,
/// per-directory `0600` account isolation, and three-file cert storage layout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_acme_ca_and_site_overrides_issue_select_preferred_chains_and_isolate_accounts() {
    let workspace = tempfile::tempdir().expect("workspace");
    let store = workspace.path().join("store");
    let root_a_path = workspace.path().join("root-a.pem");
    let root_b_path = workspace.path().join("root-b.pem");

    let acme_a = TestAcmeServer::spawn(
        "ServerA",
        "ServerA Default Root",
        "Pingclair Private ACME Root A",
    )
    .await;
    let acme_b = TestAcmeServer::spawn(
        "ServerB",
        "ServerB Default Root",
        "Pingclair Private ACME Root B",
    )
    .await;
    std::fs::write(&root_a_path, &acme_a.root_pem).expect("write root A");
    std::fs::write(&root_b_path, &acme_b.root_pem).expect("write root B");

    let config = format!(
        r#"
        {{
            admin off
            email ops@sandbox.test
            storage file_system {store}
            acme_ca {ca_a}
            acme_ca_root {root_a}
            preferred_chains {{
                root_common_name "Pingclair Private ACME Root A"
            }}
            http_port __PINGCLAIR_TEST_HTTP_PORT__
            https_port __PINGCLAIR_TEST_HTTPS_PORT__
        }}

        https://alpha.sandbox.test:__PINGCLAIR_TEST_PORT__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "alpha-ok"
        }}

        https://beta.sandbox.test:__PINGCLAIR_TEST_PORT__ {{
            tls {{
                ca {ca_b}
                ca_root {root_b}
                preferred_chains {{
                    root_common_name "Unmatched Root Name"
                }}
            }}
            respond "beta-ok"
        }}

        https://gamma.sandbox.test:__PINGCLAIR_TEST_PORT__ {{
            tls {{
                preferred_chains smallest
            }}
            respond "gamma-ok"
        }}

        https://delta.sandbox.test:__PINGCLAIR_TEST_PORT__ {{
            tls {{
                preferred_chains {{
                    any_common_name "ServerA Default Int"
                }}
            }}
            respond "delta-ok"
        }}
        "#,
        store = store.display(),
        ca_a = acme_a.directory_url(),
        root_a = root_a_path.display(),
        ca_b = acme_b.directory_url(),
        root_b = root_b_path.display(),
    );

    let mut server = start_server_with_acme(&config, &[&acme_a, &acme_b]).await;

    let alpha_cns =
        wait_for_chain(&mut server, "alpha.sandbox.test", Duration::from_secs(20)).await;
    assert_eq!(
        alpha_cns,
        vec![
            "ServerA Alt Int".to_string(),
            "Pingclair Private ACME Root A".to_string()
        ],
        "alpha must select Server A's preferred alternate chain"
    );

    let beta_cns = wait_for_chain(&mut server, "beta.sandbox.test", Duration::from_secs(20)).await;
    assert!(
        beta_cns.iter().any(|cn| cn == "ServerB Default Root"),
        "beta must override to Server B and fall back to default chain when preference matches nothing; got {beta_cns:?}"
    );

    let gamma_cns =
        wait_for_chain(&mut server, "gamma.sandbox.test", Duration::from_secs(20)).await;
    assert_eq!(
        gamma_cns,
        vec![
            "ServerA Alt Int".to_string(),
            "Pingclair Private ACME Root A".to_string()
        ],
        "gamma must select Server A's smaller alternate chain"
    );

    let delta_cns =
        wait_for_chain(&mut server, "delta.sandbox.test", Duration::from_secs(20)).await;
    assert!(
        delta_cns.iter().any(|cn| cn == "ServerA Default Root"),
        "delta must select Server A's default chain matching any_common_name; got {delta_cns:?}"
    );

    assert_eq!(acme_a.new_account_calls.load(Ordering::SeqCst), 1);
    assert_eq!(acme_b.new_account_calls.load(Ordering::SeqCst), 1);
    assert_eq!(acme_a.new_order_calls.load(Ordering::SeqCst), 3);
    assert_eq!(acme_b.new_order_calls.load(Ordering::SeqCst), 1);
    assert!(acme_a.verified_challenges.load(Ordering::SeqCst) >= 3);
    assert!(acme_b.verified_challenges.load(Ordering::SeqCst) >= 1);
    assert!(acme_a.alt_chain_downloads.load(Ordering::SeqCst) >= 3);
    assert!(acme_b.alt_chain_downloads.load(Ordering::SeqCst) >= 1);

    let key_a = issuer_key_from_url(&acme_a.directory_url());
    let key_b = issuer_key_from_url(&acme_b.directory_url());
    let acct_a = store.join("acme").join(&key_a).join("account.json");
    let acct_b = store.join("acme").join(&key_b).join("account.json");
    assert!(
        acct_a.is_file(),
        "Server A account must exist at {}",
        acct_a.display()
    );
    assert!(
        acct_b.is_file(),
        "Server B account must exist at {}",
        acct_b.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for acct in [&acct_a, &acct_b] {
            assert_eq!(
                std::fs::metadata(acct).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    let alpha_meta: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            store
                .join("certificates")
                .join(&key_a)
                .join("alpha.sandbox.test/alpha.sandbox.test.json"),
        )
        .expect("read alpha metadata"),
    )
    .expect("parse alpha metadata");
    assert_eq!(alpha_meta["issuer_data"]["ca"], acme_a.directory_url());
    assert!(
        alpha_meta["issuer_data"]["url"]
            .as_str()
            .is_some_and(|u| u.contains("/alt/1")),
        "alpha metadata must record the selected alternate chain URL: {alpha_meta}"
    );

    let beta_meta: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            store
                .join("certificates")
                .join(&key_b)
                .join("beta.sandbox.test/beta.sandbox.test.json"),
        )
        .expect("read beta metadata"),
    )
    .expect("parse beta metadata");
    assert_eq!(beta_meta["issuer_data"]["ca"], acme_b.directory_url());

    let gamma_meta: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            store
                .join("certificates")
                .join(&key_a)
                .join("gamma.sandbox.test/gamma.sandbox.test.json"),
        )
        .expect("read gamma metadata"),
    )
    .expect("parse gamma metadata");
    assert!(
        gamma_meta["issuer_data"]["url"]
            .as_str()
            .is_some_and(|u| u.contains("/alt/1")),
        "gamma metadata must record the smaller alternate chain URL: {gamma_meta}"
    );

    let delta_meta: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            store
                .join("certificates")
                .join(&key_a)
                .join("delta.sandbox.test/delta.sandbox.test.json"),
        )
        .expect("read delta metadata"),
    )
    .expect("parse delta metadata");
    assert!(
        delta_meta["issuer_data"]["url"]
            .as_str()
            .is_some_and(|u| !u.contains("/alt/")),
        "delta metadata must record the default chain URL: {delta_meta}"
    );
    drop(server);
}

/// 🔄 Restarting against the same store with a tighter renewal policy renews
/// the certificate while reusing the persisted per-directory ACME account.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_acme_ca_renews_certificate_reusing_persisted_directory_account() {
    let workspace = tempfile::tempdir().expect("workspace");
    let store = workspace.path().join("store");
    let root_path = workspace.path().join("root.pem");

    let acme =
        TestAcmeServer::spawn("RenewCA", "RenewCA Default Root", "RenewCA Preferred Root").await;
    acme.issue_near_expiry.store(true, Ordering::SeqCst);
    std::fs::write(&root_path, &acme.root_pem).expect("write root PEM");

    let config_for = |ratio_line: &str| {
        format!(
            r#"
            {{
                admin off
                email renew@sandbox.test
                storage file_system {store}
                acme_ca {ca}
                acme_ca_root {root}
                {ratio_line}
                http_port __PINGCLAIR_TEST_HTTP_PORT__
                https_port __PINGCLAIR_TEST_HTTPS_PORT__
            }}

            https://renew.sandbox.test:__PINGCLAIR_TEST_PORT__ {{
                @readiness path __PINGCLAIR_TEST_READINESS_PATH__
                respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
                respond "renew-ok"
            }}
            "#,
            store = store.display(),
            ca = acme.directory_url(),
            root = root_path.display(),
        )
    };

    // Run 1: issue a leaf with 20 of 90 days remaining under `renewal_window_ratio 0.1`.
    let mut run1 = start_server_with_acme(&config_for("renewal_window_ratio 0.1"), &[&acme]).await;
    let _ = wait_for_chain(&mut run1, "renew.sandbox.test", Duration::from_secs(20)).await;
    let key = issuer_key_from_url(&acme.directory_url());
    let crt_path = store
        .join("certificates")
        .join(&key)
        .join("renew.sandbox.test/renew.sandbox.test.crt");
    let first_crt = std::fs::read_to_string(&crt_path).expect("first cert PEM");
    assert_eq!(acme.new_account_calls.load(Ordering::SeqCst), 1);
    assert_eq!(acme.new_order_calls.load(Ordering::SeqCst), 1);
    drop(run1);

    // Run 2: switch to default `renewal_window_ratio` (~0.3333 > 20/90) so eager
    // startup issuance renews using the persisted account without re-registering.
    acme.issue_near_expiry.store(false, Ordering::SeqCst);
    acme.challenge_http_port.store(0, Ordering::SeqCst);
    let mut run2 = start_server_with_acme(&config_for(""), &[&acme]).await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = run2.exit_status() {
            run2.stop();
            run2.print_diagnostics();
            panic!("test server exited while waiting for renewal: {status}");
        }
        if acme.new_order_calls.load(Ordering::SeqCst) >= 2 {
            let updated_crt = std::fs::read_to_string(&crt_path).unwrap_or_default();
            if updated_crt != first_crt && !updated_crt.is_empty() {
                break;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            run2.stop();
            run2.print_diagnostics();
            panic!("timed out waiting for certificate renewal on second startup");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let _ = wait_for_chain(&mut run2, "renew.sandbox.test", Duration::from_secs(10)).await;
    assert_eq!(
        acme.new_account_calls.load(Ordering::SeqCst),
        1,
        "renewal must reuse the persisted per-directory account"
    );
    assert_eq!(acme.new_order_calls.load(Ordering::SeqCst), 2);
    drop(run2);
}

/// 🚫 Pointing `acme_ca_root` at an unrelated root CA fails TLS verification
/// against the ACME server and issues no certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_acme_ca_refuses_untrusted_acme_server_without_matching_ca_root() {
    let workspace = tempfile::tempdir().expect("workspace");
    let store = workspace.path().join("store");
    let wrong_root_path = workspace.path().join("wrong-root.pem");

    let acme = TestAcmeServer::spawn(
        "UntrustedCA",
        "UntrustedCA Default Root",
        "UntrustedCA TLS Root",
    )
    .await;
    let (_, _, wrong_root) = make_root_ca("Completely Unrelated Root");
    std::fs::write(&wrong_root_path, wrong_root.pem()).expect("write wrong root");

    let config = format!(
        r#"
        {{
            admin off
            storage file_system {store}
            acme_ca {ca}
            acme_ca_root {root}
            http_port __PINGCLAIR_TEST_HTTP_PORT__
            https_port __PINGCLAIR_TEST_HTTPS_PORT__
        }}

        https://blocked.sandbox.test:__PINGCLAIR_TEST_PORT__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "never"
        }}
        "#,
        store = store.display(),
        ca = acme.directory_url(),
        root = wrong_root_path.display(),
    );

    let mut server = start_server_with_acme(&config, &[&acme]).await;
    let https_addr = server.server_addresses[0][0];

    // Wait until Pingclair's eager issuance attempt logs failure (stdout or stderr).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = server.exit_status() {
            server.stop();
            server.print_diagnostics();
            panic!("test server exited while waiting for ACME failure log: {status}");
        }
        let stdout = std::fs::read_to_string(&server.stdout_path).unwrap_or_default();
        let stderr = std::fs::read_to_string(&server.stderr_path).unwrap_or_default();
        let combined = format!("{stdout}\n{stderr}");
        if combined.contains("Eager issuance failed") || combined.contains("Registration failed") {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            server.stop();
            server.print_diagnostics();
            panic!("expected ACME TLS verification failure in logs, got:\n{combined}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let check_result = tokio::task::spawn_blocking(move || {
        presented_chain_issuer_cns(https_addr, "blocked.sandbox.test")
    })
    .await
    .expect("spawn_blocking join");
    assert!(
        check_result.is_err(),
        "no certificate must be served when ACME server trust verification fails"
    );
    assert_eq!(acme.new_account_calls.load(Ordering::SeqCst), 0);
    assert_eq!(acme.new_order_calls.load(Ordering::SeqCst), 0);
    assert!(!Path::new(&store).join("certificates").exists());
    drop(server);
}

fn base64url_encode(input: &[u8]) -> String {
    boring::base64::encode_block(input)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string()
}

/// 🔑 Verifies end-to-end against a real local HTTPS ACME server that:
/// - Global `acme_eab` and per-site `tls { issuer acme { eab ... } }` emit
///   valid RFC 8555 §7.3.4 HS256 `externalAccountBinding` JWS objects.
/// - Two EAB `key_id`s on the same directory URL persist isolated mode-0600
///   `account.json` files inside mode-0700 directories.
/// - `mac_key` never appears in server logs or CLI validation errors.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acme_eab_end_to_end_binds_and_isolates_accounts() {
    const GLOBAL_KID: &str = "global-e2e-kid";
    const GLOBAL_MAC_BYTES: &[u8] = b"global-e2e-hmac-secret-key-bytes";
    const SITE_KID: &str = "site-e2e-kid";
    const SITE_MAC_BYTES: &[u8] = b"site-e2e-hmac-secret-key-bytes!!";
    let global_mac_b64 = base64url_encode(GLOBAL_MAC_BYTES);
    let site_mac_b64 = base64url_encode(SITE_MAC_BYTES);

    let workspace = tempfile::tempdir().expect("workspace");
    let store = workspace.path().join("store");
    let root_path = workspace.path().join("acme-root.pem");

    let acme = TestAcmeServer::spawn("EabCA", "EabCA Default Root", "EabCA TLS Root").await;
    std::fs::write(&root_path, &acme.root_pem).expect("write root");

    let config = format!(
        r#"
        {{
            admin off
            storage file_system {store}
            acme_ca {ca}
            acme_ca_root {root}
            acme_eab {{
                key_id {global_kid}
                mac_key {global_mac}
            }}
            http_port __PINGCLAIR_TEST_HTTP_PORT__
            https_port __PINGCLAIR_TEST_HTTPS_PORT__
        }}

        https://global-eab.sandbox.test:__PINGCLAIR_TEST_PORT__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "global-eab"
        }}

        https://site-eab.sandbox.test:__PINGCLAIR_TEST_PORT__ {{
            tls {{
                issuer acme {{
                    dir {ca}
                    trusted_roots {root}
                    eab {site_kid} {site_mac}
                }}
            }}
            respond "site-eab"
        }}
        "#,
        store = store.display(),
        ca = acme.directory_url(),
        root = root_path.display(),
        global_kid = GLOBAL_KID,
        global_mac = global_mac_b64,
        site_kid = SITE_KID,
        site_mac = site_mac_b64,
    );

    let mut server = start_server_with_acme(&config, &[&acme]).await;
    let _ = wait_for_chain(
        &mut server,
        "global-eab.sandbox.test",
        Duration::from_secs(15),
    )
    .await;
    let _ = wait_for_chain(
        &mut server,
        "site-eab.sandbox.test",
        Duration::from_secs(15),
    )
    .await;

    let bodies = acme.new_account_bodies.lock().unwrap().clone();
    assert_eq!(
        bodies.len(),
        2,
        "two distinct EAB key_ids must register two separate ACME accounts"
    );

    let expected_url = format!("https://{}/new-account", acme.address);
    let mut seen_kids = std::collections::HashSet::new();
    for raw in &bodies {
        let outer: serde_json::Value = serde_json::from_str(raw).expect("outer JWS");
        let outer_prot: serde_json::Value = serde_json::from_slice(
            &base64url_decode(outer["protected"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        let outer_payload: serde_json::Value =
            serde_json::from_slice(&base64url_decode(outer["payload"].as_str().unwrap()).unwrap())
                .unwrap();
        let binding = &outer_payload["externalAccountBinding"];
        let eab_prot_b64 = binding["protected"].as_str().expect("eab protected");
        let eab_payload_b64 = binding["payload"].as_str().expect("eab payload");
        let eab_sig_b64 = binding["signature"].as_str().expect("eab sig");
        let eab_prot: serde_json::Value =
            serde_json::from_slice(&base64url_decode(eab_prot_b64).unwrap()).unwrap();
        let eab_payload: serde_json::Value =
            serde_json::from_slice(&base64url_decode(eab_payload_b64).unwrap()).unwrap();

        assert_eq!(eab_prot["alg"], "HS256");
        assert_eq!(eab_prot["url"], expected_url);
        assert!(eab_prot.get("nonce").is_none());
        assert_eq!(eab_payload, outer_prot["jwk"]);

        let kid = eab_prot["kid"].as_str().unwrap();
        let secret = match kid {
            GLOBAL_KID => GLOBAL_MAC_BYTES,
            SITE_KID => SITE_MAC_BYTES,
            other => panic!("unexpected EAB kid: {other}"),
        };
        let expected_sig = base64url_encode(
            &boring::hash::hmac_sha256(
                secret,
                format!("{eab_prot_b64}.{eab_payload_b64}").as_bytes(),
            )
            .expect("hmac_sha256"),
        );
        assert_eq!(eab_sig_b64, expected_sig);
        seen_kids.insert(kid.to_string());
    }
    assert!(seen_kids.contains(GLOBAL_KID));
    assert!(seen_kids.contains(SITE_KID));

    // Verify isolated on-disk account files and strict Unix permissions.
    let global_acct = pingclair_tls::account_store::credentials_path_for_account(
        &store,
        &acme.directory_url(),
        Some(GLOBAL_KID),
    )
    .expect("global account path");
    let site_acct = pingclair_tls::account_store::credentials_path_for_account(
        &store,
        &acme.directory_url(),
        Some(SITE_KID),
    )
    .expect("site account path");
    assert_ne!(global_acct, site_acct);
    assert!(global_acct.is_file());
    assert!(site_acct.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for acct in [&global_acct, &site_acct] {
            assert_eq!(
                std::fs::metadata(acct).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(acct.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
    }

    // Verify mac_key values never appear in logs.
    let stdout = std::fs::read_to_string(&server.stdout_path).unwrap_or_default();
    let stderr = std::fs::read_to_string(&server.stderr_path).unwrap_or_default();
    let logs = format!("{stdout}\n{stderr}");
    assert!(
        !logs.contains(&global_mac_b64),
        "global mac_key leaked in logs"
    );
    assert!(!logs.contains(&site_mac_b64), "site mac_key leaked in logs");

    drop(server);
}

/// 🚫 Admin API `POST /load` rejects invalid base64url EAB `mac_key` fail-closed
/// without echoing the secret, and CLI `adapt`/`validate` handle valid & invalid EAB.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acme_eab_admin_load_and_cli_fail_closed() {
    let workspace = tempfile::tempdir().expect("workspace");
    let valid_path = workspace.path().join("valid.Pingclairfile");
    let invalid_path = workspace.path().join("invalid.Pingclairfile");
    let bad_secret = "not+valid/base64url!!!";
    std::fs::write(
        &valid_path,
        r#"{
    acme_eab {
        key_id cli-kid
        mac_key dGVzdC1tYWMta2V5
    }
}
example.com {
    tls {
        issuer acme {
            eab site-kid YWJjZA==
        }
    }
    respond "ok"
}
"#,
    )
    .expect("write valid config");
    std::fs::write(
        &invalid_path,
        format!(
            "example.com {{\n    tls {{\n        eab bad-kid {bad_secret}\n    }}\n    respond \"ok\"\n}}\n"
        ),
    )
    .expect("write invalid config");

    let bin = env!("CARGO_BIN_EXE_pingclair");
    let adapt_out = std::process::Command::new(bin)
        .args(["adapt", "--config"])
        .arg(&valid_path)
        .output()
        .expect("run pingclair adapt");
    assert!(
        adapt_out.status.success(),
        "adapt failed: {}",
        String::from_utf8_lossy(&adapt_out.stderr)
    );
    let adapt_json: serde_json::Value =
        serde_json::from_slice(&adapt_out.stdout).expect("adapt json");
    assert_eq!(adapt_json["global"]["acme_eab"]["key_id"], "cli-kid");
    assert_eq!(adapt_json["servers"][0]["tls"]["eab"]["key_id"], "site-kid");

    let validate_ok = std::process::Command::new(bin)
        .args(["validate", "--config"])
        .arg(&valid_path)
        .output()
        .expect("run pingclair validate");
    assert!(
        validate_ok.status.success(),
        "validate failed: {}",
        String::from_utf8_lossy(&validate_ok.stderr)
    );

    let validate_bad = std::process::Command::new(bin)
        .args(["validate", "--config"])
        .arg(&invalid_path)
        .output()
        .expect("run pingclair validate (invalid)");
    assert!(!validate_bad.status.success());
    let bad_stderr = String::from_utf8_lossy(&validate_bad.stderr);
    assert!(
        bad_stderr.contains("base64url"),
        "expected base64url error, got: {bad_stderr}"
    );
    assert!(!bad_stderr.contains(bad_secret), "CLI leaked mac_key");

    // Admin API POST /load must also reject invalid base64url EAB without echoing it.
    let mut server =
        TestServer::new_pingclairfile(&admin_test_pingclairfile("/ready-eab", "ready-eab"));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("reqwest client");
    let bad_json = serde_json::json!({
        "admin": {
            "listen": server.admin_address.unwrap().to_string(),
            "enabled": true
        },
        "global": {
            "acme_eab": {
                "key_id": "bad-kid",
                "mac_key": bad_secret
            }
        },
        "servers": [{
            "name": "_",
            "names": [],
            "listen": [server.server_addresses[0][0].to_string()],
            "routes": []
        }]
    });
    let resp = client
        .post(server.admin_url("/load"))
        .json(&bad_json)
        .send()
        .await
        .expect("POST /load");
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let body = resp.text().await.unwrap_or_default();
    assert!(body.contains("base64url"), "unexpected /load body: {body}");
    assert!(!body.contains(bad_secret), "Admin /load leaked mac_key");
    drop(server);
}
