// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌐 Bounded HTTPS transport for ACME requests with explicit trust roots.
//!
//! 🚫 Uses the `hyper`, `hyper-util`, `hyper-rustls`, `http-body-util`, and
//! `rustls` crates already linked into the workspace and names the `ring`
//! crypto provider explicitly: this binary links both `ring` and `aws-lc-rs`,
//! so `rustls::ClientConfig::builder()` without a provider panics on the first
//! connection (see `docs/guardrails/tls.md`).

use super::AcmeError;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::header::{CONTENT_TYPE, LINK, USER_AGENT};
use hyper::{HeaderMap, Method, Request, StatusCode, Uri};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use instant_acme::{BodyWrapper, BytesResponse, HttpClient};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

/// ⏱️ Per-request budget for ACME directory, order, and certificate calls.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// 📦 Hard ceiling on any single ACME HTTP response body (`1 MiB`).
const MAX_RESPONSE_BYTES: usize = 1 << 20;

/// 🧾 Maximum number of cached certificate-response header snapshots per client.
const MAX_CAPTURED_RESPONSES: usize = 16;

/// 🧾 Maximum number of `Link` header lines recorded per response.
const MAX_CAPTURED_LINKS: usize = 32;

/// 🏷️ User-Agent sent on custom `POST-as-GET` and `HEAD newNonce` requests.
const ACME_USER_AGENT: &str = "pingclair-acme/0.1";

/// 🏷️ Media type required for RFC 8555 JWS POST bodies.
const JOSE_JSON: &str = "application/jose+json";

/// 🔐 Loads one or more PEM files containing trusted root CA certificates into
/// an isolated `rustls::RootCertStore` (replacing, never augmenting, WebPKI roots).
pub fn load_trust_roots(paths: &[PathBuf]) -> Result<rustls::RootCertStore, AcmeError> {
    if paths.is_empty() {
        return Err(AcmeError::Account(
            "at least one ACME CA root PEM file path is required".to_string(),
        ));
    }

    let mut roots = rustls::RootCertStore::empty();
    for path in paths {
        let pem_bytes = std::fs::read(path).map_err(|error| {
            AcmeError::Account(format!(
                "failed to read ACME CA root file {}: {error}",
                path.display()
            ))
        })?;
        let mut cursor = std::io::Cursor::new(pem_bytes);
        let mut file_certs = 0usize;
        for item in rustls_pemfile::certs(&mut cursor) {
            let cert = item.map_err(|error| {
                AcmeError::Account(format!(
                    "invalid PEM certificate in ACME CA root file {}: {error}",
                    path.display()
                ))
            })?;
            roots.add(cert).map_err(|error| {
                AcmeError::Account(format!(
                    "unusable X.509 certificate in ACME CA root file {}: {error}",
                    path.display()
                ))
            })?;
            file_certs += 1;
        }
        if file_certs == 0 {
            return Err(AcmeError::Account(format!(
                "ACME CA root file {} contains no PEM certificates",
                path.display()
            )));
        }
    }
    Ok(roots)
}

/// 🧾 Metadata captured from a `2xx` ACME response for follow-up alternate
/// chain downloads (`Link: <...>; rel="alternate"` and `Replay-Nonce`).
#[derive(Debug, Default, Clone)]
pub(super) struct CapturedResponseMeta {
    pub(super) links: Vec<String>,
    pub(super) replay_nonce: Option<String>,
}

#[derive(Default)]
struct CaptureState {
    by_url: HashMap<String, CapturedResponseMeta>,
    new_nonce_url: Option<String>,
    renewal_info_url: Option<String>,
}

type HyperAcmeClient = Client<HttpsConnector<HttpConnector>, BodyWrapper<Bytes>>;

/// 🌐 Shared HTTPS client backing both `instant-acme` and RFC 8555 §6.3
/// `POST-as-GET` downloads for alternate certificate chains.
#[derive(Clone)]
pub(super) struct AcmeHttpClient {
    client: HyperAcmeClient,
    directory_url: String,
    allowed_origin: (String, u16),
    capture: Arc<Mutex<CaptureState>>,
    timeout: Duration,
}

impl AcmeHttpClient {
    /// 🏗️ Builds a strictly HTTPS, HTTP/1.1 ACME transport using the explicit
    /// `ring` `CryptoProvider`, same-origin request enforcement, and either
    /// custom roots or WebPKI roots.
    pub(super) fn new(
        directory_url: String,
        trust_roots: Option<Arc<rustls::RootCertStore>>,
    ) -> Result<Self, AcmeError> {
        let parsed_directory = directory_url
            .parse::<Uri>()
            .map_err(|error| AcmeError::Account(format!("invalid ACME directory URL: {error}")))?;
        let allowed_origin = https_origin_key(&parsed_directory).ok_or_else(|| {
            AcmeError::Account(
                "ACME directory URL must be a credential-free https:// URL with a host".to_string(),
            )
        })?;
        // 🧭 Store the normalized URI form so `target_url == directory_url`
        // matches `hyper::Request::uri().to_string()` even for uppercase hosts.
        let normalized_directory_url = parsed_directory.to_string();

        let provider = rustls::crypto::CryptoProvider::get_default()
            .cloned()
            .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
        let connector_builder = if let Some(roots) = trust_roots {
            let tls_config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|error| AcmeError::Account(format!("TLS setup failed: {error}")))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            hyper_rustls::HttpsConnectorBuilder::new().with_tls_config(tls_config)
        } else {
            hyper_rustls::HttpsConnectorBuilder::new()
                .with_provider_and_webpki_roots(provider)
                .map_err(|error| AcmeError::Account(format!("TLS setup failed: {error}")))?
        };

        let connector = connector_builder.https_only().enable_http1().build();
        let client = Client::builder(TokioExecutor::new()).build(connector);

        Ok(Self {
            client,
            directory_url: normalized_directory_url,
            allowed_origin,
            capture: Arc::new(Mutex::new(CaptureState::default())),
            timeout: REQUEST_TIMEOUT,
        })
    }

    /// 🛡️ Rejects any URL that is not strictly HTTPS on the directory's exact
    /// origin (host and effective port) without embedded userinfo credentials.
    fn ensure_same_origin(&self, uri: &Uri, context: &str) -> Result<(), AcmeError> {
        let Some(origin) = https_origin_key(uri) else {
            return Err(AcmeError::CertGeneration(format!(
                "refusing {context} to non-HTTPS or credentialed URL"
            )));
        };
        if origin != self.allowed_origin {
            return Err(AcmeError::CertGeneration(format!(
                "refusing {context} outside configured ACME HTTPS origin"
            )));
        }
        Ok(())
    }

    /// 🧹 Pops captured `Link` and `Replay-Nonce` metadata for `url` so the
    /// per-client map stays empty after certificate retrieval.
    pub(super) fn take_captured(&self, url: &str) -> CapturedResponseMeta {
        let key = url
            .parse::<Uri>()
            .map(|uri| uri.to_string())
            .unwrap_or_else(|_| url.to_string());
        self.capture.lock().by_url.remove(&key).unwrap_or_default()
    }

    /// 🧭 Returns the `newNonce` endpoint observed in the directory document.
    pub(super) fn new_nonce_url(&self) -> Option<String> {
        self.capture.lock().new_nonce_url.clone()
    }

    /// 🔄 Returns the `renewalInfo` endpoint observed in the directory document,
    /// if the ACME server advertises ARI (RFC 9773).
    pub(super) fn renewal_info_url(&self) -> Option<String> {
        self.capture.lock().renewal_info_url.clone()
    }

    /// 🎲 Fetches a fresh `Replay-Nonce` via `HEAD <newNonce>` (RFC 8555 §7.2).
    pub(super) async fn head_nonce(&self, new_nonce_url: &str) -> Result<String, AcmeError> {
        let uri: Uri = new_nonce_url
            .parse()
            .map_err(|error| AcmeError::CertGeneration(format!("invalid nonce URL: {error}")))?;
        self.ensure_same_origin(&uri, "ACME newNonce request")?;
        let request = Request::builder()
            .method(Method::HEAD)
            .uri(uri)
            .header(USER_AGENT, ACME_USER_AGENT)
            .body(BodyWrapper::default())
            .map_err(|error| AcmeError::CertGeneration(format!("invalid nonce URL: {error}")))?;
        let (status, headers, _body) = self.execute_bounded(request).await?;
        if !status.is_success() {
            return Err(AcmeError::CertGeneration(format!(
                "newNonce returned HTTP {status}"
            )));
        }
        headers
            .get("replay-nonce")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
            .ok_or_else(|| {
                AcmeError::CertGeneration("newNonce response lacked Replay-Nonce".into())
            })
    }

    /// 📤 Sends a signed RFC 8555 JWS `POST` request with same-origin checks
    /// and a bounded body ceiling.
    pub(super) async fn post_jose(
        &self,
        url: &str,
        body: Bytes,
    ) -> Result<(StatusCode, HeaderMap, Bytes), AcmeError> {
        let uri: Uri = url
            .parse()
            .map_err(|error| AcmeError::CertGeneration(format!("invalid ACME URL: {error}")))?;
        self.ensure_same_origin(&uri, "ACME JWS POST")?;
        let request = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(USER_AGENT, ACME_USER_AGENT)
            .header(CONTENT_TYPE, JOSE_JSON)
            .body(BodyWrapper::from(body.to_vec()))
            .map_err(|error| AcmeError::CertGeneration(format!("invalid ACME URL: {error}")))?;
        self.execute_bounded(request).await
    }

    /// ⏱️ Executes an HTTP request under `self.timeout` with a 1 MiB body ceiling.
    async fn execute_bounded(
        &self,
        request: Request<BodyWrapper<Bytes>>,
    ) -> Result<(StatusCode, HeaderMap, Bytes), AcmeError> {
        let (parts, bytes) = execute_bounded_parts(&self.client, request, self.timeout)
            .await
            .map_err(|error| AcmeError::CertGeneration(format!("ACME HTTP failure: {error}")))?;
        Ok((parts.status, parts.headers, bytes))
    }
}

/// ⏱️ Shared bounded HTTP round-trip helper enforcing timeout and `MAX_RESPONSE_BYTES`.
async fn execute_bounded_parts(
    client: &HyperAcmeClient,
    request: Request<BodyWrapper<Bytes>>,
    timeout: Duration,
) -> Result<(hyper::http::response::Parts, Bytes), instant_acme::Error> {
    let result = tokio::time::timeout(timeout, async move {
        let response = client
            .request(request)
            .await
            .map_err(|error| instant_acme::Error::Other(Box::new(error)))?;
        let (parts, mut body) = response.into_parts();
        let mut collected = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|error| instant_acme::Error::Other(Box::new(error)))?;
            let Some(chunk) = frame.data_ref() else {
                continue;
            };
            if collected.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(instant_acme::Error::Str(
                    "ACME response exceeded 1 MiB ceiling",
                ));
            }
            collected.extend_from_slice(chunk);
        }
        Ok((parts, Bytes::from(collected)))
    })
    .await;

    match result {
        Ok(inner) => inner,
        Err(_) => Err(instant_acme::Error::Str("ACME HTTP request timed out")),
    }
}

impl HttpClient for AcmeHttpClient {
    /// 🛡️ Enforces strict same-origin HTTPS on every outbound ACME request
    /// (including RFC 9773 `renewalInfo` GETs): the URI scheme must be `https`,
    /// the host and effective port must match the configured directory origin,
    /// and embedded `userinfo@` credentials are rejected.
    ///
    /// `hyper_util::client::legacy::Client` does not follow HTTP `3xx`
    /// redirects automatically, preventing malicious redirects from downgrading
    /// to plaintext HTTP or pivoting to internal hosts (SSRF).
    fn request(
        &self,
        request: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let client = self.client.clone();
        let timeout = self.timeout;
        let capture = Arc::clone(&self.capture);
        let directory_url = self.directory_url.clone();
        let allowed_origin = self.allowed_origin.clone();
        let target_url = request.uri().to_string();
        let origin_ok =
            https_origin_key(request.uri()).is_some_and(|origin| origin == allowed_origin);

        Box::pin(async move {
            if !origin_ok {
                return Err(instant_acme::Error::Str(
                    "refusing ACME request outside configured HTTPS origin",
                ));
            }

            let (parts, bytes) = execute_bounded_parts(&client, request, timeout).await?;

            if parts.status.is_success() {
                let mut guard = capture.lock();
                if target_url == directory_url
                    && let Ok(dir) = serde_json::from_slice::<serde_json::Value>(&bytes)
                {
                    if let Some(new_nonce) = dir.get("newNonce").and_then(|value| value.as_str()) {
                        guard.new_nonce_url = Some(new_nonce.to_string());
                    }
                    if let Some(renewal_info) =
                        dir.get("renewalInfo").and_then(|value| value.as_str())
                    {
                        guard.renewal_info_url =
                            (!renewal_info.is_empty()).then(|| renewal_info.to_string());
                    }
                }

                // 🧹 Capture only Link headers that mention `alternate` so routine
                // `rel="index"` headers do not churn the bounded snapshot map.
                let links: Vec<String> = parts
                    .headers
                    .get_all(LINK)
                    .iter()
                    .take(MAX_CAPTURED_LINKS)
                    .filter_map(|value| value.to_str().ok())
                    .filter(|value| value.to_ascii_lowercase().contains("alternate"))
                    .map(str::to_owned)
                    .collect();
                let replay_nonce = parts
                    .headers
                    .get("replay-nonce")
                    .and_then(|value| value.to_str().ok().map(str::to_owned));

                if !links.is_empty() {
                    if guard.by_url.len() >= MAX_CAPTURED_RESPONSES
                        && !guard.by_url.contains_key(&target_url)
                        && let Some(evicted) = guard.by_url.keys().next().cloned()
                    {
                        guard.by_url.remove(&evicted);
                    }
                    guard.by_url.insert(
                        target_url,
                        CapturedResponseMeta {
                            links,
                            replay_nonce,
                        },
                    );
                }
            }

            let mut builder = hyper::Response::builder()
                .status(parts.status)
                .version(parts.version);
            if let Some(headers) = builder.headers_mut() {
                *headers = parts.headers;
            }
            let response = builder
                .body(Full::new(bytes))
                .map_err(instant_acme::Error::Http)?;
            Ok(BytesResponse::from(response))
        })
    }
}

/// 🔎 Extracts the authority host and effective HTTPS port for same-origin checks.
pub(super) fn https_origin_key(uri: &Uri) -> Option<(String, u16)> {
    if uri.scheme_str() != Some("https") {
        return None;
    }
    let authority = uri.authority()?;
    if authority.as_str().contains('@') || authority.host().is_empty() {
        return None;
    }
    Some((
        authority.host().to_ascii_lowercase(),
        authority.port_u16().unwrap_or(443),
    ))
}

/// 🙈 Strips any embedded `userinfo@` segment from a URL before writing logs.
pub(super) fn redact_url_userinfo(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return raw.to_string();
    };
    let (authority, tail) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    match authority.rsplit_once('@') {
        Some((_, host_port)) => format!("{scheme}://<redacted>@{host_port}{tail}"),
        None => raw.to_string(),
    }
}
