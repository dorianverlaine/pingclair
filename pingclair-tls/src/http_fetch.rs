// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! ☁️ Bounded HTTP(S) text client shared by certificate and edge-list fetchers.
//!
//! Reuses `hyper-rustls` + `webpki-roots` already in `pingclair-tls` so no
//! second TLS stack (`openssl-sys` or `native-tls`) enters the tree, bounds
//! every request by a single overall deadline, streams bodies frame by frame
//! against a byte ceiling, and refuses plain HTTP to non-loopback hosts.

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::header::{HeaderName, HeaderValue};
use hyper::{Method, Request, Uri};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use std::time::Duration;

type HttpClient = Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    Full<Bytes>,
>;

/// ☁️ Reusable HTTPS/loopback-HTTP client for small remote text documents.
#[derive(Clone)]
pub struct BoundedHttpClient {
    client: HttpClient,
}

impl BoundedHttpClient {
    /// 🌐 Builds a client trusting the bundled WebPKI root certificates.
    pub fn new() -> Result<Self, String> {
        let provider = rustls::crypto::CryptoProvider::get_default()
            .cloned()
            .unwrap_or_else(|| std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()));

        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_provider_and_webpki_roots(provider)
            .map_err(|error| format!("TLS client setup failed: {error}"))?
            .https_or_http()
            .enable_http1()
            .build();

        Ok(Self {
            client: Client::builder(TokioExecutor::new()).build(connector),
        })
    }

    /// 📥 Fetches a UTF-8 text resource within `timeout` and `max_bytes`,
    /// sending `Accept: text/plain`.
    ///
    /// Rejects non-HTTPS URLs unless the authority is explicitly loopback
    /// (`127.0.0.1`, `[::1]`, or `localhost`), rejects non-2xx responses (with
    /// no automatic redirects), and stops reading if the response exceeds
    /// `max_bytes`.
    pub async fn fetch_text(
        &self,
        url: &str,
        timeout: Duration,
        max_bytes: usize,
    ) -> Result<String, String> {
        self.fetch_text_with_accept(url, "text/plain", timeout, max_bytes)
            .await
    }

    /// 📥 Fetches a UTF-8 text resource with an explicit `Accept` header value,
    /// enforcing the same TLS, timeout, status, and byte-ceiling guardrails.
    pub async fn fetch_text_with_accept(
        &self,
        url: &str,
        accept: &str,
        timeout: Duration,
        max_bytes: usize,
    ) -> Result<String, String> {
        let accept_value = HeaderValue::from_str(accept)
            .map_err(|error| format!("invalid Accept header value `{accept}`: {error}"))?;
        let uri: Uri = url
            .parse()
            .map_err(|error| format!("invalid URL `{url}`: {error}"))?;
        validate_fetch_uri(&uri, url)?;

        tokio::time::timeout(timeout, self.fetch_text_inner(uri, accept_value, max_bytes))
            .await
            .map_err(|_| {
                format!(
                    "request to {} timed out after {}ms",
                    safe_url_str(url),
                    timeout.as_millis()
                )
            })?
    }

    async fn fetch_text_inner(
        &self,
        uri: Uri,
        accept: HeaderValue,
        max_bytes: usize,
    ) -> Result<String, String> {
        let display_url = safe_uri_display(&uri);
        let request = Request::builder()
            .method(Method::GET)
            .uri(&uri)
            .header(HeaderName::from_static("accept"), accept)
            .header(
                "user-agent",
                concat!("pingclair/", env!("CARGO_PKG_VERSION")),
            )
            .body(Full::new(Bytes::new()))
            .map_err(|error| format!("failed to build GET request for {display_url}: {error}"))?;

        let response = self
            .client
            .request(request)
            .await
            .map_err(|error| format!("request to {display_url} failed: {error}"))?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!("{display_url} returned HTTP status {status}"));
        }

        let mut body = response.into_body();
        let mut collected = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame
                .map_err(|error| format!("reading body from {display_url} failed: {error}"))?;
            let Some(chunk) = frame.data_ref() else {
                continue;
            };
            if collected.len().saturating_add(chunk.len()) > max_bytes {
                return Err(format!(
                    "response from {display_url} exceeded limit of {max_bytes} bytes"
                ));
            }
            collected.extend_from_slice(chunk);
        }

        String::from_utf8(collected)
            .map_err(|error| format!("response from {display_url} was not valid UTF-8: {error}"))
    }
}

/// 🔐 Strips query strings and fragments before placing a URL in logs or errors.
pub(crate) fn safe_url_str(raw: &str) -> &str {
    raw.split(['?', '#']).next().unwrap_or(raw)
}

fn safe_uri_display(uri: &Uri) -> String {
    let rendered = uri.to_string();
    safe_url_str(&rendered).to_string()
}

/// 🔒 Allows `https://` everywhere and plain `http://` only for loopback test mocks.
fn validate_fetch_uri(uri: &Uri, raw: &str) -> Result<(), String> {
    let display = safe_url_str(raw);
    match uri.scheme_str() {
        Some("https") => Ok(()),
        Some("http") if is_loopback_uri(uri) => Ok(()),
        Some("http") => Err(format!(
            "refusing insecure cleartext HTTP URL `{display}` for non-loopback host"
        )),
        other => Err(format!(
            "unsupported URL scheme `{}` for `{display}`",
            other.unwrap_or("")
        )),
    }
}

/// 🔒 Returns whether `uri`'s host is explicitly a loopback address or `localhost`.
pub fn is_loopback_uri(uri: &Uri) -> bool {
    matches!(
        uri.host().unwrap_or(""),
        "127.0.0.1" | "::1" | "[::1]" | "localhost"
    )
}

/// 🧪 Validates a test-only base URL override, restricting it strictly to loopback
/// hosts (`127.0.0.1`, `[::1]`, `localhost`) over HTTP or HTTPS so test-env leftovers
/// cannot redirect production trust decisions to a remote host.
pub fn validate_loopback_base_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let uri: Uri = trimmed
        .parse()
        .map_err(|error| format!("invalid loopback base URL `{raw}`: {error}"))?;
    match uri.scheme_str() {
        Some("http" | "https") if is_loopback_uri(&uri) => Ok(trimmed.to_string()),
        Some("http" | "https") => Err(format!(
            "override URL `{raw}` must target a loopback host (`127.0.0.1`, `[::1]`, or `localhost`)"
        )),
        other => Err(format!(
            "unsupported override URL scheme `{}` for `{raw}`",
            other.unwrap_or("")
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_http_once(response: &'static [u8], delay: Duration) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req = [0u8; 1024];
                let _ = stream.read(&mut req).await;
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let _ = stream.write_all(response).await;
                let _ = stream.shutdown().await;
            }
        });
        format!("http://{addr}/ips-v4")
    }

    #[tokio::test]
    async fn refuses_non_loopback_http() {
        let client = BoundedHttpClient::new().expect("client");
        let err = client
            .fetch_text(
                "http://www.cloudflare.com/ips-v4",
                Duration::from_secs(1),
                1024,
            )
            .await
            .expect_err("remote http must be refused");
        assert!(err.contains("insecure cleartext HTTP"), "{err}");

        for bad in [
            "https://evil.example",
            "http://10.0.0.1:8080",
            "ftp://127.0.0.1:21",
        ] {
            assert!(
                validate_loopback_base_url(bad).is_err(),
                "expected non-loopback override `{bad}` to be refused"
            );
        }
        for ok in [
            "http://127.0.0.1:8080/",
            "https://localhost:8443",
            "http://[::1]:9000",
        ] {
            assert!(
                validate_loopback_base_url(ok).is_ok(),
                "expected loopback override `{ok}` to be accepted"
            );
        }
    }

    #[tokio::test]
    async fn enforces_status_size_limit_and_timeout() {
        let client = BoundedHttpClient::new().expect("client");

        let ok_url = spawn_http_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n173.245.48.0/20",
            Duration::ZERO,
        )
        .await;
        let body = client
            .fetch_text(&ok_url, Duration::from_secs(2), 1024)
            .await
            .expect("valid response");
        assert_eq!(body, "173.245.48.0/20");

        let err_url = spawn_http_once(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy",
            Duration::ZERO,
        )
        .await;
        let err = client
            .fetch_text(&err_url, Duration::from_secs(2), 1024)
            .await
            .expect_err("non-2xx status must fail");
        assert!(err.contains("503"), "{err}");

        let large_url = spawn_http_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n1234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890",
            Duration::ZERO,
        )
        .await;
        let err = client
            .fetch_text(&large_url, Duration::from_secs(2), 32)
            .await
            .expect_err("oversized body must be aborted");
        assert!(err.contains("exceeded limit"), "{err}");

        let slow_url = spawn_http_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            Duration::from_millis(500),
        )
        .await;
        let err = client
            .fetch_text(&slow_url, Duration::from_millis(50), 1024)
            .await
            .expect_err("slow peer must time out");
        assert!(err.contains("timed out"), "{err}");
    }

    #[tokio::test]
    async fn sends_custom_accept_header() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req = [0u8; 1024];
                let n = stream.read(&mut req).await.unwrap_or(0);
                let _ = tx.send(String::from_utf8_lossy(&req[..n]).into_owned());
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"keys\":[]}")
                    .await;
                let _ = stream.shutdown().await;
            }
        });

        let client = BoundedHttpClient::new().expect("client");
        let url = format!("http://{addr}/jwks.json");
        let body = client
            .fetch_text_with_accept(
                &url,
                "application/jwk-set+json, application/json",
                Duration::from_secs(2),
                1024,
            )
            .await
            .expect("jwks fetch must succeed");
        assert_eq!(body, "{\"keys\":[]}");

        let raw_request = rx.await.expect("captured request").to_ascii_lowercase();
        assert!(
            raw_request.contains("accept: application/jwk-set+json, application/json\r\n"),
            "missing custom Accept header in:\n{raw_request}"
        );
    }
}
