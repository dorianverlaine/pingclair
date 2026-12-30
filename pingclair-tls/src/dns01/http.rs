// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌐 The HTTP client the newer DNS providers share.
//!
//! 🚫 Built on the crates already in the tree — `hyper`, `hyper-util`,
//! `hyper-rustls`, `http-body-util` — and deliberately not on a general
//! purpose client. This binary links one BoringSSL design and pins rustls to
//! ring; a second HTTP stack is how link failures and a doubled dependency
//! graph arrive. `cloudflare.rs` established the deadline, the response
//! ceiling, and the named crypto provider; this module exports the same three
//! so AliDNS and DNSPod cannot drift into their own answers.
//!
//! 🔐 Nothing here logs a URL: a signed RPC request carries its credential
//! material in the query string, so the error paths print the endpoint with
//! the query removed.

use super::DnsError;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use std::time::Duration;

/// ⏱️ The per-request budget. Generous, because these APIs are occasionally
/// slow and a spurious failure means a certificate that did not renew — but
/// finite, because the alternative is an order that waits forever.
pub(super) const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// 📦 The largest API response this process will buffer.
///
/// 🧾 A list of zones or records is kilobyte-scale; a megabyte is generous.
/// The point is that the ceiling bounds the allocation rather than describing
/// it afterwards: the body's size is a remote API's choice, not ours.
const MAX_RESPONSE_BYTES: usize = 1 << 20;

type HttpsClient = Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    Full<Bytes>,
>;

/// 🌐 One HTTP/1.1 client with a deadline and a response ceiling.
pub(super) struct ApiClient {
    client: HttpsClient,
    timeout: Duration,
}

/// 📨 A response that arrived and parsed as JSON.
///
/// 📌 The status is kept separate from the body because the two providers
/// disagree about where failure lives: Alibaba Cloud reports it in the HTTP
/// status and a `Code` field, Tencent Cloud returns HTTP 200 with an
/// `Error` object for most business failures. The caller decides; this layer
/// only guarantees it read a bounded, well-formed JSON document.
pub(super) struct ApiResponse {
    pub(super) status: StatusCode,
    pub(super) body: serde_json::Value,
}

/// 📦 A bounded HTTP response whose media type is interpreted by the caller
/// (XML for Route 53, plain text for DuckDNS, or JSON via [`ApiResponse`]).
pub(super) struct RawApiResponse {
    pub(super) status: StatusCode,
    pub(super) bytes: Vec<u8>,
}

impl ApiClient {
    /// 🔐 Builds a client, naming the rustls crypto provider explicitly.
    ///
    /// 🚫 The provider is named rather than taken from the process default,
    /// because this binary links more than one: `instant-acme` brings
    /// aws-lc-rs and the workspace pins rustls to ring, so rustls refuses to
    /// guess and **panics** on the first connection. That is a panic at
    /// issuance time against a live API, not a test artefact — see
    /// `docs/guardrails/tls.md`.
    ///
    /// 🔌 `https_or_http` rather than `https_only`: the public endpoints are
    /// HTTPS and stay HTTPS, but tests point this at a loopback mock, and a
    /// client that could not speak to one would mean the provider is only ever
    /// exercised against the real API — which is to say never.
    pub(super) fn new(timeout: Duration) -> Result<Self, DnsError> {
        let provider = rustls::crypto::CryptoProvider::get_default()
            .cloned()
            .unwrap_or_else(|| std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()));

        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_provider_and_webpki_roots(provider)
            .map_err(|error| DnsError::Config(format!("TLS setup failed: {error}")))?
            .https_or_http()
            .enable_http1()
            .build();

        Ok(Self {
            client: Client::builder(TokioExecutor::new()).build(connector),
            timeout,
        })
    }

    /// 📥 A GET whose result parses as JSON.
    pub(super) async fn get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<ApiResponse, DnsError> {
        self.send(Method::GET, url, headers, Bytes::new()).await
    }

    /// 📤 A POST whose result parses as JSON.
    pub(super) async fn post(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: Bytes,
    ) -> Result<ApiResponse, DnsError> {
        self.send(Method::POST, url, headers, body).await
    }

    /// 📥 A GET whose raw body bytes are returned to the caller.
    pub(super) async fn get_raw(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        accept: Option<&str>,
    ) -> Result<RawApiResponse, DnsError> {
        self.request_raw(Method::GET, url, headers, Bytes::new(), accept)
            .await
    }

    /// 📤 A POST whose raw body bytes are returned to the caller.
    pub(super) async fn post_raw(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: Bytes,
        accept: Option<&str>,
    ) -> Result<RawApiResponse, DnsError> {
        self.request_raw(Method::POST, url, headers, body, accept)
            .await
    }

    /// ✏️ A PUT whose raw body bytes are returned to the caller.
    pub(super) async fn put_raw(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: Bytes,
        accept: Option<&str>,
    ) -> Result<RawApiResponse, DnsError> {
        self.request_raw(Method::PUT, url, headers, body, accept)
            .await
    }

    /// 🧹 A DELETE whose raw body bytes are returned to the caller.
    pub(super) async fn delete_raw(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        accept: Option<&str>,
    ) -> Result<RawApiResponse, DnsError> {
        self.request_raw(Method::DELETE, url, headers, Bytes::new(), accept)
            .await
    }

    /// ⏱️ One round trip returning a bounded raw body under `self.timeout`.
    pub(super) async fn request_raw(
        &self,
        method: Method,
        url: &str,
        headers: &[(&str, &str)],
        body: Bytes,
        accept: Option<&str>,
    ) -> Result<RawApiResponse, DnsError> {
        let timeout = self.timeout;
        tokio::time::timeout(
            timeout,
            self.round_trip_raw(method, url, headers, body, accept),
        )
        .await
        .map_err(|_| {
            DnsError::Transport(format!(
                "{} did not answer within {}ms",
                safe_url(url),
                timeout.as_millis()
            ))
        })?
    }

    /// ⏱️ One JSON round trip under the configured deadline.
    async fn send(
        &self,
        method: Method,
        url: &str,
        headers: &[(&str, &str)],
        body: Bytes,
    ) -> Result<ApiResponse, DnsError> {
        let raw = self
            .request_raw(method, url, headers, body, Some("application/json"))
            .await?;
        let parsed: serde_json::Value = serde_json::from_slice(&raw.bytes).map_err(|error| {
            DnsError::Api(format!(
                "{} did not answer with JSON ({}): {error}",
                safe_url(url),
                raw.status
            ))
        })?;
        Ok(ApiResponse {
            status: raw.status,
            body: parsed,
        })
    }

    async fn round_trip_raw(
        &self,
        method: Method,
        url: &str,
        headers: &[(&str, &str)],
        body: Bytes,
        accept: Option<&str>,
    ) -> Result<RawApiResponse, DnsError> {
        let mut builder = Request::builder().method(method).uri(url);
        if let Some(media) = accept {
            builder = builder.header("accept", media);
        }
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let request = builder
            .body(Full::new(body))
            .map_err(|error| DnsError::Transport(error.to_string()))?;

        let response = self
            .client
            .request(request)
            .await
            .map_err(|error| DnsError::Transport(error.to_string()))?;
        let status = response.status();

        // 📦 Read frame by frame against a running total, so the ceiling bounds
        // what this process allocates rather than describing it afterwards.
        let mut body = response.into_body();
        let mut collected: Vec<u8> = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|error| DnsError::Transport(error.to_string()))?;
            let Some(chunk) = frame.data_ref() else {
                // 🧾 A trailers frame carries no body bytes; nothing to weigh.
                continue;
            };
            if collected.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(DnsError::Api(format!(
                    "{} answered with more than {MAX_RESPONSE_BYTES} bytes",
                    safe_url(url)
                )));
            }
            collected.extend_from_slice(chunk);
        }

        Ok(RawApiResponse {
            status,
            bytes: collected,
        })
    }
}

/// 🙈 A URL with its query removed.
///
/// 🔐 AliDNS signs by putting `Signature` in the query string, so a URL
/// printed whole would put a credential-derived value in a log line. Callers
/// use this for every error message that names the endpoint.
pub(super) fn safe_url(url: &str) -> String {
    match url.split_once('?') {
        Some((base, _)) => format!("{base}?<redacted>"),
        None => url.to_string(),
    }
}

/// 🧾 Extracts a human-readable error detail from a JSON API response body,
/// falling back to the HTTP status when the response is empty or non-JSON.
pub(super) fn json_error_detail(bytes: &[u8], status: StatusCode) -> String {
    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(bytes) {
        if let Some(msg) = json
            .get("error")
            .and_then(|err| err.get("message"))
            .and_then(|v| v.as_str())
        {
            return msg.to_string();
        }
        for key in ["message", "detail", "error"] {
            if let Some(msg) = json.get(key).and_then(|v| v.as_str()) {
                return msg.to_string();
            }
        }
    }
    format!("HTTP {status}")
}
