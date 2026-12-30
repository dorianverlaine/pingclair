// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! ☁️ Async HTTP/1.1 S3 client built on `hyper`, `hyper-rustls`, and `ring`.
//!
//! 🔐 Security invariants:
//! - Credentials are wrapped in [`MaskedSecret`] so `Debug` never prints them.
//! - Error messages include `<scheme>://<host>[:<port>]<path>` only, never query
//!   strings, userinfo, or authorization headers.
//! - `insecure = true` allows plaintext `http://` endpoints only; it never
//!   disables TLS certificate verification on `https://`.
//! - Rustls uses an explicit `CryptoProvider` (default or `ring`) so binaries
//!   linking both `ring` and `aws-lc-rs` cannot panic on first handshake.

use crate::sigv4::{self, SigV4Input};
use crate::xml;
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rustls::RootCertStore;
use rustls_pemfile::certs;
use std::fmt;
use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;

/// ⏱️ Default per-request deadline.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// 📦 Default maximum XML body size buffered for `ListObjectsV2` and errors.
const MAX_CONTROL_BODY_BYTES: usize = 4 << 20;

/// 🔒 A credential value whose `Debug` output is always redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct MaskedSecret(String);

impl MaskedSecret {
    /// Wraps a non-empty secret value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Exposes the secret for request signing.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for MaskedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// 🔑 Resolved AWS/S3 signing credentials.
#[derive(Clone, Debug)]
pub struct S3Credentials {
    pub access_key_id: MaskedSecret,
    pub secret_access_key: MaskedSecret,
    pub session_token: Option<MaskedSecret>,
}

impl S3Credentials {
    /// Resolves credentials from explicit config values or standard AWS env vars.
    ///
    /// Partial credentials are rejected rather than mixed between config and
    /// environment so a misconfigured deployment fails closed at startup.
    pub fn resolve(
        explicit_access: Option<&str>,
        explicit_secret: Option<&str>,
        explicit_session: Option<&str>,
    ) -> Result<Self, S3Error> {
        let access = explicit_access
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToOwned::to_owned);
        let secret = explicit_secret
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToOwned::to_owned);
        let session = explicit_session
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToOwned::to_owned);

        match (access, secret) {
            (Some(a), Some(s)) => Ok(Self {
                access_key_id: MaskedSecret::new(a),
                secret_access_key: MaskedSecret::new(s),
                session_token: session.map(MaskedSecret::new),
            }),
            (Some(_), None) => Err(S3Error::Config(
                "S3 access_key is set without secret_key".into(),
            )),
            (None, Some(_)) => Err(S3Error::Config(
                "S3 secret_key is set without access_key".into(),
            )),
            (None, None) => {
                let env_access = std::env::var("AWS_ACCESS_KEY_ID")
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty());
                let env_secret = std::env::var("AWS_SECRET_ACCESS_KEY")
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty());
                let env_session = session.or_else(|| {
                    std::env::var("AWS_SESSION_TOKEN")
                        .ok()
                        .map(|v| v.trim().to_string())
                        .filter(|v| !v.is_empty())
                });
                match (env_access, env_secret) {
                    (Some(a), Some(s)) => Ok(Self {
                        access_key_id: MaskedSecret::new(a),
                        secret_access_key: MaskedSecret::new(s),
                        session_token: env_session.map(MaskedSecret::new),
                    }),
                    _ => Err(S3Error::Config(
                        "missing S3 credentials: configure access_key and secret_key or set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY".into(),
                    )),
                }
            }
        }
    }
}

/// 🧾 Configuration used to construct an [`S3Client`].
#[derive(Clone)]
pub struct S3ClientConfig {
    pub bucket: String,
    pub region: String,
    pub endpoint: Option<String>,
    pub use_path_style: Option<bool>,
    pub insecure: bool,
    pub ca_root_pem: Option<Vec<u8>>,
    pub timeout: Duration,
    pub credentials: S3Credentials,
}

impl fmt::Debug for S3ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3ClientConfig")
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("endpoint", &self.endpoint)
            .field("use_path_style", &self.use_path_style)
            .field("insecure", &self.insecure)
            .field("has_ca_root_pem", &self.ca_root_pem.is_some())
            .field("timeout", &self.timeout)
            .field("credentials", &self.credentials)
            .finish()
    }
}

/// ❌ Errors returned by [`S3Client`].
#[derive(Debug, Error)]
pub enum S3Error {
    #[error("invalid S3 configuration: {0}")]
    Config(String),
    #[error("S3 request to {target} failed with HTTP {status}{}", format_s3_detail(.code.as_deref(), .message.as_deref()))]
    Http {
        status: u16,
        code: Option<String>,
        message: Option<String>,
        target: String,
    },
    #[error("S3 precondition failed (HTTP 412)")]
    PreconditionFailed,
    #[error("S3 object not found (HTTP 404)")]
    NotFound,
    #[error("S3 byte range not satisfiable (HTTP 416)")]
    RangeNotSatisfiable,
    #[error("S3 response body truncated from {target}")]
    IncompleteBody { target: String },
    #[error("S3 transport error for {target}: {message}")]
    Transport { target: String, message: String },
    #[error("S3 request to {target} timed out")]
    Timeout { target: String },
    #[error("S3 response body exceeded {max_bytes} bytes")]
    TooLarge { max_bytes: usize },
    #[error("invalid S3 XML response: {0}")]
    InvalidXml(String),
}

fn format_s3_detail(code: Option<&str>, message: Option<&str>) -> String {
    match (code, message) {
        (Some(c), Some(m)) => format!(" ({c}: {m})"),
        (Some(c), None) => format!(" ({c})"),
        (None, Some(m)) => format!(" ({m})"),
        (None, None) => String::new(),
    }
}

/// 📝 Precondition attached to [`S3Client::put_object`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PutCondition {
    Unconditional,
    IfNoneMatchStar,
    IfMatch(String),
}

/// 📄 Metadata returned by [`S3Client::head_object`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadObjectOutput {
    pub content_length: Option<u64>,
    pub etag: Option<String>,
    pub content_type: Option<String>,
    pub last_modified: Option<String>,
}

/// 📦 Buffered object payload returned by [`S3Client::get_object`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetObjectOutput {
    pub body: Vec<u8>,
    pub etag: Option<String>,
    pub content_type: Option<String>,
    pub last_modified: Option<String>,
}

/// 🌊 Streaming object response returned by [`S3Client::get_object_stream`].
#[derive(Debug)]
pub struct GetObjectStreamOutput {
    pub content_length: Option<u64>,
    pub etag: Option<String>,
    pub content_type: Option<String>,
    pub last_modified: Option<String>,
    pub body: Incoming,
    pub target: String,
}

impl GetObjectStreamOutput {
    /// 🌊 Reads the next non-empty data frame from the response body, ignoring
    /// empty data frames and trailers.
    pub async fn next_data_chunk(&mut self) -> Result<Option<Bytes>, S3Error> {
        loop {
            match self.body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        return Ok(Some(data));
                    }
                }
                Some(Err(err)) => {
                    if is_incomplete_body_error(&err) {
                        return Err(S3Error::IncompleteBody {
                            target: self.target.clone(),
                        });
                    }
                    return Err(S3Error::Transport {
                        target: self.target.clone(),
                        message: err.to_string(),
                    });
                }
                None => return Ok(None),
            }
        }
    }
}

/// Checks whether a Hyper body read error represents a truncated HTTP body.
fn is_incomplete_body_error(err: &hyper::Error) -> bool {
    if err.is_incomplete_message() {
        return true;
    }
    let mut source = std::error::Error::source(err);
    while let Some(cause) = source {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>()
            && io_err.kind() == std::io::ErrorKind::UnexpectedEof
        {
            return true;
        }
        source = cause.source();
    }
    false
}

/// 📄 One bounded page returned by [`S3Client::list_objects_v2`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListObjectsPage {
    pub keys: Vec<String>,
    pub common_prefixes: Vec<String>,
    pub next_continuation_token: Option<String>,
}

type HttpsClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

/// ☁️ Reusable async S3-compatible HTTP client.
pub struct S3Client {
    http: HttpsClient,
    scheme: String,
    host_header: String,
    authority: String,
    base_path: String,
    bucket: String,
    region: String,
    use_path_style: bool,
    timeout: Duration,
    credentials: S3Credentials,
}

impl fmt::Debug for S3Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Client")
            .field("scheme", &self.scheme)
            .field("authority", &self.authority)
            .field("base_path", &self.base_path)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("use_path_style", &self.use_path_style)
            .field("timeout", &self.timeout)
            .field("credentials", &self.credentials)
            .finish()
    }
}

struct ParsedEndpoint {
    scheme: String,
    host_only: String,
    port: Option<u16>,
    base_path: String,
}

impl S3Client {
    /// Builds a validated S3 client using an explicit rustls crypto provider.
    pub fn new(config: S3ClientConfig) -> Result<Self, S3Error> {
        let bucket = config.bucket.trim().to_string();
        if !is_valid_bucket_name(&bucket) {
            return Err(S3Error::Config(
                "bucket must be a non-empty ASCII name without slashes, query/fragment delimiters, or whitespace".into(),
            ));
        }

        let region = config.region.trim().to_string();
        if region.is_empty() {
            return Err(S3Error::Config("region must not be empty".into()));
        }

        if config.timeout.is_zero() {
            return Err(S3Error::Config("timeout must be greater than zero".into()));
        }

        let custom_endpoint = config
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty());

        let parsed = match custom_endpoint {
            Some(raw) => parse_endpoint(raw)?,
            None => ParsedEndpoint {
                scheme: "https".into(),
                host_only: format!("s3.{region}.amazonaws.com"),
                port: None,
                base_path: String::new(),
            },
        };

        if parsed.scheme == "http" && !config.insecure && !is_loopback_host(&parsed.host_only) {
            return Err(S3Error::Config(
                "plaintext http:// S3 endpoint requires insecure=true".into(),
            ));
        }

        let use_path_style = config
            .use_path_style
            .unwrap_or_else(|| custom_endpoint.is_some() || bucket.contains('.'));

        let effective_host = if use_path_style {
            parsed.host_only.clone()
        } else {
            format!("{bucket}.{}", parsed.host_only)
        };

        let (authority, host_header) =
            format_authority(&parsed.scheme, &effective_host, parsed.port);

        let http = build_http_client(&parsed.scheme, config.ca_root_pem.as_deref())?;

        Ok(Self {
            http,
            scheme: parsed.scheme,
            host_header,
            authority,
            base_path: parsed.base_path,
            bucket,
            region,
            use_path_style,
            timeout: config.timeout,
            credentials: config.credentials,
        })
    }

    /// Returns the configured per-request/frame timeout budget.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// 🔎 Checks whether an object exists and returns its headers.
    pub async fn head_object(&self, key: &str) -> Result<Option<HeadObjectOutput>, S3Error> {
        let (canonical_uri, uri, target) = self.object_target(key, &[])?;
        let resp = self
            .send_signed(
                Method::HEAD,
                &canonical_uri,
                &[],
                uri,
                &target,
                Bytes::new(),
                &[],
            )
            .await?;
        match resp.status() {
            StatusCode::OK => Ok(Some(HeadObjectOutput {
                content_length: parse_content_length(resp.headers()),
                etag: header_string(resp.headers(), http::header::ETAG),
                content_type: header_string(resp.headers(), http::header::CONTENT_TYPE),
                last_modified: header_string(resp.headers(), http::header::LAST_MODIFIED),
            })),
            StatusCode::NOT_FOUND => Ok(None),
            _ => Err(self.read_error_response(resp, target).await),
        }
    }

    /// 📥 Reads an object completely up to `max_bytes`.
    pub async fn get_object(
        &self,
        key: &str,
        max_bytes: usize,
    ) -> Result<Option<GetObjectOutput>, S3Error> {
        let (canonical_uri, uri, target) = self.object_target(key, &[])?;
        let resp = self
            .send_signed(
                Method::GET,
                &canonical_uri,
                &[],
                uri,
                &target,
                Bytes::new(),
                &[],
            )
            .await?;
        match resp.status() {
            StatusCode::OK => {
                let etag = header_string(resp.headers(), http::header::ETAG);
                let content_type = header_string(resp.headers(), http::header::CONTENT_TYPE);
                let last_modified = header_string(resp.headers(), http::header::LAST_MODIFIED);
                if let Some(len) = parse_content_length(resp.headers())
                    && len > max_bytes as u64
                {
                    return Err(S3Error::TooLarge { max_bytes });
                }
                let body =
                    read_bounded_body(resp.into_body(), max_bytes, &target, self.timeout).await?;
                Ok(Some(GetObjectOutput {
                    body,
                    etag,
                    content_type,
                    last_modified,
                }))
            }
            StatusCode::NOT_FOUND => Ok(None),
            _ => Err(self.read_error_response(resp, target).await),
        }
    }

    /// 🌊 Opens an object as a streaming HTTP response body (for read-only filesystems).
    pub async fn get_object_stream(
        &self,
        key: &str,
    ) -> Result<Option<GetObjectStreamOutput>, S3Error> {
        self.get_object_stream_range(key, None).await
    }

    /// 🌊 Opens an object (or a signed byte range `Some((offset, maybe_len))`)
    /// as a streaming HTTP response body.
    ///
    /// When a range is requested and the endpoint ignores `Range` by answering
    /// `200 OK`, only an aligned `offset == 0` response whose declared length
    /// matches `maybe_len` (when bounded) is accepted; any unaligned or
    /// oversized `200 OK` fails closed so wrong bytes cannot be spliced.
    pub async fn get_object_stream_range(
        &self,
        key: &str,
        range: Option<(u64, Option<u64>)>,
    ) -> Result<Option<GetObjectStreamOutput>, S3Error> {
        let range_header = match range {
            None => None,
            Some((offset, maybe_len)) => Some(format_byte_range_header(offset, maybe_len)?),
        };
        let extra: Vec<(&str, &str)> = match range_header.as_deref() {
            Some(value) => vec![("range", value)],
            None => Vec::new(),
        };
        let (canonical_uri, uri, target) = self.object_target(key, &[])?;
        let resp = self
            .send_signed(
                Method::GET,
                &canonical_uri,
                &[],
                uri,
                &target,
                Bytes::new(),
                &extra,
            )
            .await?;
        let status = resp.status();
        match (range, status) {
            (_, StatusCode::NOT_FOUND) => Ok(None),
            (Some(_), StatusCode::RANGE_NOT_SATISFIABLE) => Err(S3Error::RangeNotSatisfiable),
            (None, StatusCode::OK) => {
                let content_length = parse_content_length(resp.headers());
                let etag = header_string(resp.headers(), http::header::ETAG);
                let content_type = header_string(resp.headers(), http::header::CONTENT_TYPE);
                let last_modified = header_string(resp.headers(), http::header::LAST_MODIFIED);
                Ok(Some(GetObjectStreamOutput {
                    content_length,
                    etag,
                    content_type,
                    last_modified,
                    body: resp.into_body(),
                    target,
                }))
            }
            (Some((offset, maybe_len)), StatusCode::PARTIAL_CONTENT) => {
                if let Some(raw_cr) = header_string(resp.headers(), http::header::CONTENT_RANGE) {
                    validate_content_range(&raw_cr, offset, maybe_len, &target)?;
                }
                let content_length = parse_content_length(resp.headers());
                let etag = header_string(resp.headers(), http::header::ETAG);
                let content_type = header_string(resp.headers(), http::header::CONTENT_TYPE);
                let last_modified = header_string(resp.headers(), http::header::LAST_MODIFIED);
                Ok(Some(GetObjectStreamOutput {
                    content_length,
                    etag,
                    content_type,
                    last_modified,
                    body: resp.into_body(),
                    target,
                }))
            }
            (Some((offset, maybe_len)), StatusCode::OK) => {
                let content_length = parse_content_length(resp.headers());
                if offset == 0 && (maybe_len.is_none() || content_length == maybe_len) {
                    let etag = header_string(resp.headers(), http::header::ETAG);
                    let content_type = header_string(resp.headers(), http::header::CONTENT_TYPE);
                    let last_modified = header_string(resp.headers(), http::header::LAST_MODIFIED);
                    Ok(Some(GetObjectStreamOutput {
                        content_length,
                        etag,
                        content_type,
                        last_modified,
                        body: resp.into_body(),
                        target,
                    }))
                } else {
                    Err(S3Error::Transport {
                        target,
                        message: "S3 endpoint ignored Range header and returned HTTP 200".into(),
                    })
                }
            }
            _ => Err(self.read_error_response(resp, target).await),
        }
    }

    /// 📤 Uploads an object with an optional conditional-write header.
    pub async fn put_object(
        &self,
        key: &str,
        body: Bytes,
        content_type: &str,
        condition: PutCondition,
    ) -> Result<Option<String>, S3Error> {
        let (canonical_uri, uri, target) = self.object_target(key, &[])?;
        let mut extra: Vec<(&str, &str)> = vec![("content-type", content_type)];
        match condition {
            PutCondition::Unconditional => {}
            PutCondition::IfNoneMatchStar => extra.push(("if-none-match", "*")),
            PutCondition::IfMatch(ref etag) => extra.push(("if-match", etag.as_str())),
        }

        let resp = self
            .send_signed(Method::PUT, &canonical_uri, &[], uri, &target, body, &extra)
            .await?;
        match resp.status() {
            StatusCode::OK | StatusCode::CREATED | StatusCode::NO_CONTENT => {
                Ok(header_string(resp.headers(), http::header::ETAG))
            }
            StatusCode::PRECONDITION_FAILED => Err(S3Error::PreconditionFailed),
            _ => Err(self.read_error_response(resp, target).await),
        }
    }

    /// 🧹 Deletes an object, optionally guarded by `If-Match`.
    pub async fn delete_object(&self, key: &str, if_match: Option<&str>) -> Result<(), S3Error> {
        let (canonical_uri, uri, target) = self.object_target(key, &[])?;
        let mut extra = Vec::new();
        if let Some(etag) = if_match {
            extra.push(("if-match", etag));
        }
        let resp = self
            .send_signed(
                Method::DELETE,
                &canonical_uri,
                &[],
                uri,
                &target,
                Bytes::new(),
                &extra,
            )
            .await?;
        match resp.status() {
            StatusCode::OK | StatusCode::NO_CONTENT | StatusCode::NOT_FOUND => Ok(()),
            StatusCode::PRECONDITION_FAILED => Err(S3Error::PreconditionFailed),
            _ => Err(self.read_error_response(resp, target).await),
        }
    }

    /// 📄 Lists one bounded `ListObjectsV2` page for `prefix`.
    pub async fn list_objects_v2(
        &self,
        prefix: &str,
        max_keys: u16,
        continuation_token: Option<&str>,
    ) -> Result<ListObjectsPage, S3Error> {
        self.list_objects_v2_delimited(prefix, None, max_keys, continuation_token)
            .await
    }

    /// 📄 Lists one bounded `ListObjectsV2` page for `prefix` with an optional
    /// hierarchy delimiter (such as `Some("/")`) to populate `common_prefixes`.
    pub async fn list_objects_v2_delimited(
        &self,
        prefix: &str,
        delimiter: Option<&str>,
        max_keys: u16,
        continuation_token: Option<&str>,
    ) -> Result<ListObjectsPage, S3Error> {
        let clamped = max_keys.clamp(1, 1000);
        let max_keys_str = clamped.to_string();
        let mut query: Vec<(&str, &str)> = vec![("list-type", "2"), ("max-keys", &max_keys_str)];
        if !prefix.is_empty() {
            query.push(("prefix", prefix));
        }
        if let Some(delim) = delimiter.filter(|d| !d.is_empty()) {
            query.push(("delimiter", delim));
        }
        if let Some(token) = continuation_token {
            query.push(("continuation-token", token));
        }
        let (canonical_uri, uri, target) = self.bucket_target(&query)?;
        let resp = self
            .send_signed(
                Method::GET,
                &canonical_uri,
                &query,
                uri,
                &target,
                Bytes::new(),
                &[],
            )
            .await?;
        if resp.status() != StatusCode::OK {
            return Err(self.read_error_response(resp, target).await);
        }
        let bytes = read_bounded_body(
            resp.into_body(),
            MAX_CONTROL_BODY_BYTES,
            &target,
            self.timeout,
        )
        .await?;
        let text = String::from_utf8(bytes)
            .map_err(|err| S3Error::InvalidXml(format!("non-UTF-8 response body: {err}")))?;
        xml::parse_list_objects_v2(&text, usize::from(clamped))
    }

    fn bucket_target(&self, query: &[(&str, &str)]) -> Result<(String, Uri, String), S3Error> {
        let raw_path = if self.use_path_style {
            format!("{}/{}", self.base_path, self.bucket)
        } else if self.base_path.is_empty() {
            "/".to_string()
        } else {
            self.base_path.clone()
        };
        self.build_target(&raw_path, query)
    }

    fn object_target(
        &self,
        key: &str,
        query: &[(&str, &str)],
    ) -> Result<(String, Uri, String), S3Error> {
        let trimmed = key.trim_start_matches('/');
        let raw_path = if self.use_path_style {
            format!("{}/{}/{}", self.base_path, self.bucket, trimmed)
        } else {
            format!("{}/{}", self.base_path, trimmed)
        };
        self.build_target(&raw_path, query)
    }

    fn build_target(
        &self,
        raw_path: &str,
        query: &[(&str, &str)],
    ) -> Result<(String, Uri, String), S3Error> {
        let canonical_uri = sigv4::encode_uri_path(raw_path);
        let target = format!("{}://{}{}", self.scheme, self.authority, canonical_uri);
        let full = if query.is_empty() {
            target.clone()
        } else {
            format!("{target}?{}", sigv4::encode_query_string(query))
        };
        let uri = full
            .parse::<Uri>()
            .map_err(|err| S3Error::Config(format!("invalid S3 URI for {target}: {err}")))?;
        Ok((canonical_uri, uri, target))
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_signed(
        &self,
        method: Method,
        canonical_uri: &str,
        query: &[(&str, &str)],
        uri: Uri,
        target: &str,
        payload: Bytes,
        extra_headers: &[(&str, &str)],
    ) -> Result<hyper::Response<Incoming>, S3Error> {
        let signed = sigv4::sign_request(SigV4Input {
            method: method.as_str(),
            host: &self.host_header,
            canonical_uri,
            query,
            payload: &payload,
            unix_seconds: sigv4::now_unix_seconds(),
            region: &self.region,
            access_key_id: self.credentials.access_key_id.expose(),
            secret_access_key: self.credentials.secret_access_key.expose(),
            session_token: self
                .credentials
                .session_token
                .as_ref()
                .map(MaskedSecret::expose),
            extra_signed_headers: extra_headers,
        });

        let mut builder = Request::builder().method(method).uri(uri);
        builder = builder
            .header(http::header::HOST, &signed.host)
            .header("x-amz-date", &signed.amz_date)
            .header("x-amz-content-sha256", &signed.content_sha256)
            .header(http::header::AUTHORIZATION, &signed.authorization);
        if let Some(token) = &self.credentials.session_token {
            builder = builder.header("x-amz-security-token", token.expose().trim());
        }
        for (name, val) in extra_headers {
            let header_name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|err| S3Error::Config(format!("invalid header name {name:?}: {err}")))?;
            let header_val = HeaderValue::from_str(val).map_err(|err| {
                S3Error::Config(format!("invalid header value for {name}: {err}"))
            })?;
            builder = builder.header(header_name, header_val);
        }

        let request = builder
            .body(Full::new(payload))
            .map_err(|err| S3Error::Config(format!("failed to build S3 request: {err}")))?;

        match tokio::time::timeout(self.timeout, self.http.request(request)).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(err)) => Err(S3Error::Transport {
                target: target.to_string(),
                message: err.to_string(),
            }),
            Err(_) => Err(S3Error::Timeout {
                target: target.to_string(),
            }),
        }
    }

    async fn read_error_response(
        &self,
        resp: hyper::Response<Incoming>,
        target: String,
    ) -> S3Error {
        let status = resp.status().as_u16();
        let (code, message) = match read_bounded_body(
            resp.into_body(),
            MAX_CONTROL_BODY_BYTES,
            &target,
            self.timeout,
        )
        .await
        {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                xml::parse_error_body(&text)
            }
            Err(_) => (None, None),
        };
        S3Error::Http {
            status,
            code,
            message,
            target,
        }
    }
}

async fn read_bounded_body(
    mut body: Incoming,
    max_bytes: usize,
    target: &str,
    timeout: Duration,
) -> Result<Vec<u8>, S3Error> {
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let frame_res = tokio::time::timeout_at(deadline, body.frame())
            .await
            .map_err(|_| S3Error::Timeout {
                target: target.to_string(),
            })?;
        match frame_res {
            Some(Ok(frame)) => {
                if let Ok(chunk) = frame.into_data() {
                    if out.len().saturating_add(chunk.len()) > max_bytes {
                        return Err(S3Error::TooLarge { max_bytes });
                    }
                    out.extend_from_slice(&chunk);
                }
            }
            Some(Err(err)) => {
                return Err(S3Error::Transport {
                    target: target.to_string(),
                    message: err.to_string(),
                });
            }
            None => return Ok(out),
        }
    }
}

fn build_http_client(scheme: &str, ca_root_pem: Option<&[u8]>) -> Result<HttpsClient, S3Error> {
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));

    let builder = hyper_rustls::HttpsConnectorBuilder::new();
    let connector = if let Some(pem) = ca_root_pem {
        let mut root_store = RootCertStore::empty();
        let mut reader = Cursor::new(pem);
        let parsed: Vec<_> = certs(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| S3Error::Config(format!("failed to parse S3 ca_root PEM: {err}")))?;
        if parsed.is_empty() {
            return Err(S3Error::Config(
                "S3 ca_root PEM contained no certificates".into(),
            ));
        }
        let (added, _) = root_store.add_parsable_certificates(parsed);
        if added == 0 {
            return Err(S3Error::Config(
                "S3 ca_root PEM contained no valid trust anchors".into(),
            ));
        }
        let tls_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| S3Error::Config(format!("TLS protocol setup failed: {err}")))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        if scheme == "http" {
            builder
                .with_tls_config(tls_config)
                .https_or_http()
                .enable_http1()
                .build()
        } else {
            builder
                .with_tls_config(tls_config)
                .https_only()
                .enable_http1()
                .build()
        }
    } else if scheme == "http" {
        builder
            .with_provider_and_webpki_roots(provider)
            .map_err(|err| S3Error::Config(format!("TLS setup failed: {err}")))?
            .https_or_http()
            .enable_http1()
            .build()
    } else {
        builder
            .with_provider_and_webpki_roots(provider)
            .map_err(|err| S3Error::Config(format!("TLS setup failed: {err}")))?
            .https_only()
            .enable_http1()
            .build()
    };

    Ok(Client::builder(TokioExecutor::new()).build(connector))
}

fn parse_endpoint(raw: &str) -> Result<ParsedEndpoint, S3Error> {
    if raw.contains('?') || raw.contains('#') {
        return Err(S3Error::Config(
            "S3 endpoint must not contain query parameters or fragments".into(),
        ));
    }
    let (scheme, rest) = match raw.split_once("://") {
        Some((s, r)) => {
            let lower = s.to_ascii_lowercase();
            if lower != "https" && lower != "http" {
                return Err(S3Error::Config(format!(
                    "unsupported S3 endpoint scheme {s:?}; expected https or http"
                )));
            }
            (lower, r)
        }
        None => ("https".to_string(), raw),
    };

    let (authority, path_part) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{}", p.trim_end_matches('/'))),
        None => (rest, String::new()),
    };
    if authority.is_empty() {
        return Err(S3Error::Config("S3 endpoint host must not be empty".into()));
    }
    if authority.contains('@') {
        return Err(S3Error::Config(
            "S3 endpoint must not contain embedded userinfo credentials".into(),
        ));
    }

    let (host_only, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (v6, tail) = after_bracket
            .split_once(']')
            .ok_or_else(|| S3Error::Config("unclosed IPv6 bracket in S3 endpoint".into()))?;
        if v6.is_empty() {
            return Err(S3Error::Config("empty IPv6 host in S3 endpoint".into()));
        }
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(parse_port(p)?)
        } else {
            return Err(S3Error::Config("invalid authority in S3 endpoint".into()));
        };
        (format!("[{v6}]"), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(S3Error::Config(
                "IPv6 S3 endpoint host must be enclosed in brackets".into(),
            ));
        }
        (h.to_ascii_lowercase(), Some(parse_port(p)?))
    } else {
        (authority.to_ascii_lowercase(), None)
    };

    if host_only.is_empty() {
        return Err(S3Error::Config("S3 endpoint host must not be empty".into()));
    }
    let base_path = if path_part == "/" {
        String::new()
    } else {
        path_part
    };

    Ok(ParsedEndpoint {
        scheme,
        host_only,
        port,
        base_path,
    })
}

fn parse_port(raw: &str) -> Result<u16, S3Error> {
    let port = raw
        .parse::<u16>()
        .map_err(|_| S3Error::Config(format!("invalid port {raw:?} in S3 endpoint")))?;
    if port == 0 {
        return Err(S3Error::Config("S3 endpoint port must not be 0".into()));
    }
    Ok(port)
}

fn format_authority(scheme: &str, host: &str, port: Option<u16>) -> (String, String) {
    match port {
        Some(p) if !((scheme == "http" && p == 80) || (scheme == "https" && p == 443)) => {
            let formatted = format!("{host}:{p}");
            (formatted.clone(), formatted)
        }
        _ => (host.to_string(), host.to_string()),
    }
}

fn is_loopback_host(host: &str) -> bool {
    let stripped = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    stripped == "localhost"
        || stripped
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn parse_content_length(headers: &http::HeaderMap) -> Option<u64> {
    headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
}

fn is_valid_bucket_name(bucket: &str) -> bool {
    !bucket.is_empty()
        && bucket.is_ascii()
        && !bucket.chars().any(|ch| {
            ch.is_control()
                || ch.is_whitespace()
                || matches!(ch, '/' | '\\' | '?' | '#' | '@' | ':' | '%')
        })
}

fn validate_content_range(
    raw: &str,
    expected_start: u64,
    expected_len: Option<u64>,
    target: &str,
) -> Result<(), S3Error> {
    let spec = raw
        .trim()
        .strip_prefix("bytes ")
        .ok_or_else(|| S3Error::Transport {
            target: target.to_string(),
            message: "S3 206 response carried invalid Content-Range unit".into(),
        })?;
    let (range_part, _total) = spec.split_once('/').ok_or_else(|| S3Error::Transport {
        target: target.to_string(),
        message: "S3 206 response carried malformed Content-Range".into(),
    })?;
    let (start_s, end_s) = range_part
        .split_once('-')
        .ok_or_else(|| S3Error::Transport {
            target: target.to_string(),
            message: "S3 206 response carried malformed Content-Range bounds".into(),
        })?;
    let start = start_s.parse::<u64>().map_err(|_| S3Error::Transport {
        target: target.to_string(),
        message: "S3 206 response carried invalid Content-Range start".into(),
    })?;
    let end = end_s.parse::<u64>().map_err(|_| S3Error::Transport {
        target: target.to_string(),
        message: "S3 206 response carried invalid Content-Range end".into(),
    })?;
    if start != expected_start || end < start {
        return Err(S3Error::Transport {
            target: target.to_string(),
            message: "S3 206 response Content-Range start did not match requested Range".into(),
        });
    }
    if let Some(len) = expected_len {
        let max_end = expected_start.saturating_add(len.saturating_sub(1));
        if end > max_end {
            return Err(S3Error::Transport {
                target: target.to_string(),
                message: "S3 206 response Content-Range exceeded requested Range".into(),
            });
        }
    }
    Ok(())
}

fn format_byte_range_header(offset: u64, maybe_len: Option<u64>) -> Result<String, S3Error> {
    match maybe_len {
        Some(0) => Err(S3Error::Config("zero-length byte range".into())),
        Some(len) => {
            let end = offset
                .checked_add(len - 1)
                .ok_or_else(|| S3Error::Config("byte range overflows u64".into()))?;
            Ok(format!("bytes={offset}-{end}"))
        }
        None => Ok(format!("bytes={offset}-")),
    }
}

fn header_string(headers: &http::HeaderMap, name: http::header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_redacts_secrets() {
        let cfg = S3ClientConfig {
            bucket: "acme-certs".into(),
            region: "us-west-2".into(),
            endpoint: Some("https://s3.example.test".into()),
            use_path_style: Some(true),
            insecure: false,
            ca_root_pem: None,
            timeout: DEFAULT_TIMEOUT,
            credentials: S3Credentials {
                access_key_id: MaskedSecret::new("AKIA-SUPER-SECRET"),
                secret_access_key: MaskedSecret::new("SECRET-VALUE-123"),
                session_token: Some(MaskedSecret::new("SESSION-TOK-999")),
            },
        };
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("AKIA-SUPER-SECRET"));
        assert!(!rendered.contains("SECRET-VALUE-123"));
        assert!(!rendered.contains("SESSION-TOK-999"));
        assert!(rendered.contains("[redacted]"));

        let client = S3Client::new(cfg).expect("client builds");
        let client_dbg = format!("{client:?}");
        assert!(!client_dbg.contains("AKIA-SUPER-SECRET"));
        assert!(!client_dbg.contains("SECRET-VALUE-123"));
        assert!(!client_dbg.contains("SESSION-TOK-999"));
    }

    #[test]
    fn formats_and_validates_byte_range_headers() {
        assert_eq!(format_byte_range_header(0, Some(10)).unwrap(), "bytes=0-9");
        assert_eq!(
            format_byte_range_header(100, Some(1)).unwrap(),
            "bytes=100-100"
        );
        assert_eq!(format_byte_range_header(42, None).unwrap(), "bytes=42-");
        assert!(format_byte_range_header(0, Some(0)).is_err());
        assert!(format_byte_range_header(u64::MAX, Some(2)).is_err());
    }

    #[test]
    fn refuses_non_loopback_http_without_insecure_and_refuses_userinfo() {
        let creds = S3Credentials {
            access_key_id: MaskedSecret::new("k"),
            secret_access_key: MaskedSecret::new("s"),
            session_token: None,
        };
        let err = S3Client::new(S3ClientConfig {
            bucket: "b".into(),
            region: "us-east-1".into(),
            endpoint: Some("http://minio.internal:9000".into()),
            use_path_style: None,
            insecure: false,
            ca_root_pem: None,
            timeout: DEFAULT_TIMEOUT,
            credentials: creds.clone(),
        })
        .expect_err("non-loopback http must be refused");
        assert!(err.to_string().contains("insecure=true"));

        let err = S3Client::new(S3ClientConfig {
            bucket: "b".into(),
            region: "us-east-1".into(),
            endpoint: Some("https://user:pass@s3.example.test".into()),
            use_path_style: None,
            insecure: false,
            ca_root_pem: None,
            timeout: DEFAULT_TIMEOUT,
            credentials: creds,
        })
        .expect_err("userinfo must be refused");
        assert!(err.to_string().contains("userinfo"));
    }

    #[test]
    fn refuses_unsafe_bucket_names_and_mismatched_content_range() {
        assert!(!is_valid_bucket_name("attacker.example?"));
        assert!(!is_valid_bucket_name("bucket#frag"));
        assert!(!is_valid_bucket_name("user@bucket"));
        assert!(!is_valid_bucket_name("bucket:443"));
        assert!(!is_valid_bucket_name("bucket%2f"));
        assert!(!is_valid_bucket_name("bucket name"));
        assert!(is_valid_bucket_name("my.valid-bucket_1"));

        assert!(validate_content_range("bytes 10-19/100", 10, Some(10), "t").is_ok());
        assert!(validate_content_range("bytes 0-5/6", 0, Some(10), "t").is_ok());
        assert!(validate_content_range("bytes 0-9/100", 50, Some(10), "t").is_err());
        assert!(validate_content_range("bytes 10-25/100", 10, Some(10), "t").is_err());
        assert!(validate_content_range("items 10-19/100", 10, Some(10), "t").is_err());
    }
}
