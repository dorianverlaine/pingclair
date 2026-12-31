// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🗜️ Compresses H1/H2 response bodies as the very last step before the wire.
//!
//! The coding belongs to one client's response, not to the stored copy of
//! it. If compression runs before the cache stores the body — which is where
//! Pingora's upstream body filter sits — the store ends up holding gzip bytes
//! under the origin's identity headers, and the next client that never asked
//! for gzip is handed gzip.
//!
//! A Pingora *downstream module* runs after the cache on every path: fresh
//! upstream bodies, cache hits, and misses streamed back out of the cache
//! while they are still being written. It is also the only hook that sees
//! the `Done` task those cache paths use to end a body, so it is the only
//! place that can write the coding's trailer on them; `ProxyHttp`'s own
//! `response_body_filter` never hears about `Done`, and a gzip stream without
//! its trailer does not decode.
//!
//! 📌 The module does not decide anything. `response_filter` makes the
//! decision on the final response header, rewrites that header, and installs
//! the encoder here through [`install`]; the module only drives it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bytes::Bytes;
use pingclair_core::config::Encoding;
use pingora_core::modules::http::{HttpModule, HttpModuleBuilder, HttpModuleCtx, Module};
use pingora_core::{Error, ErrorType};
use pingora_http::ResponseHeader;
use tokio_quiche::quiche;
use tokio_quiche::quiche::h3::NameValue;

use crate::encoding::{ResponseEncoder, stream_chunk};
use crate::http_policy::ResponseContent;
use crate::response_replace::{
    CompiledResponseReplace, ReplaceEligibility, ResponseBodyRewriter,
    evaluate_response_eligibility,
};

/// 🧭 Deferred header-phase replacement + compression plan evaluated after `replace_status`
/// settles the final status code inside `StatusMatchTaskFilter` (#360).
pub(crate) struct DeferredResponsePolicy {
    pub(crate) method: http::Method,
    pub(crate) http_version: http::Version,
    pub(crate) plans: Vec<Arc<CompiledResponseReplace>>,
    pub(crate) negotiated_encoding: Option<Encoding>,
    pub(crate) request_allows_encoding: bool,
    pub(crate) streaming_response: bool,
    pub(crate) intercept_blocks_encode: bool,
    pub(crate) state: Arc<crate::server::ProxyState>,
    pub(crate) rewritten_bytes: Arc<AtomicU64>,
    pub(crate) rewritten_active: Arc<AtomicBool>,
}

/// 🏗️ Registers one [`ResponseEncodingModule`] per downstream request.
pub struct ResponseEncodingModuleBuilder;

impl HttpModuleBuilder for ResponseEncodingModuleBuilder {
    fn init(&self) -> Module {
        Box::new(ResponseEncodingModule {
            rewriter: None,
            rewritten_bytes: None,
            rewrote: false,
            rewrote_flag: None,
            deferred: None,
            encoder: None,
        })
    }
}

/// 🌊 Holds the streaming body rewriter and compressor for one downstream response.
///
/// Rewriting runs before encoding inside this module so trailing carry bytes
/// are flushed into the compressor ahead of gzip/zstd trailers when the body
/// ends via `Body(_, true)`, `Trailer`, or `Done`.
pub struct ResponseEncodingModule {
    rewriter: Option<ResponseBodyRewriter>,
    rewritten_bytes: Option<Arc<AtomicU64>>,
    rewrote: bool,
    rewrote_flag: Option<Arc<AtomicBool>>,
    deferred: Option<DeferredResponsePolicy>,
    encoder: Option<ResponseEncoder>,
}

/// 🌊 Installs a streaming response-body rewriter ahead of compression (#360).
pub(crate) fn install_rewriter(
    modules: &mut HttpModuleCtx,
    rewriter: ResponseBodyRewriter,
    rewritten_bytes: Arc<AtomicU64>,
) -> bool {
    match modules.get_mut::<ResponseEncodingModule>() {
        Some(module) => {
            module.rewriter = Some(rewriter);
            module.rewritten_bytes = Some(rewritten_bytes);
            module.rewrote = true;
            true
        }
        None => false,
    }
}

/// 🧭 Defers `replace` and `encode` evaluation until `StatusMatchTaskFilter` settles `:status` (#360).
pub(crate) fn install_deferred(
    modules: &mut HttpModuleCtx,
    policy: DeferredResponsePolicy,
) -> bool {
    match modules.get_mut::<ResponseEncodingModule>() {
        Some(module) => {
            module.deferred = Some(policy);
            true
        }
        None => false,
    }
}

/// 🗜️ Hands `encoder` to this request's module, which compresses every body
/// chunk written after this point.
///
/// 🛡️ Call only after the response header has been rewritten to announce the
/// coding: the header and the body must describe the same bytes. Returns
/// `false` when the module is not registered, so the caller can leave the
/// header alone instead of announcing a coding nobody will apply.
pub(crate) fn install(modules: &mut HttpModuleCtx, encoder: ResponseEncoder) -> bool {
    match modules.get_mut::<ResponseEncodingModule>() {
        Some(module) => {
            module.encoder = Some(encoder);
            true
        }
        None => false,
    }
}

/// 🔪 Turns a compression failure into an error that abandons the response.
///
/// The header already announced the coding, so neither plaintext nor an
/// error page can follow the bytes already sent. Returning an error sends
/// the request to `fail_to_proxy`, which sees the response has started and
/// shuts the downstream session: RST_STREAM on H2, a closed connection on
/// H1. The client then sees a broken message rather than a wrong one.
fn abandon(error: std::io::Error) -> Box<pingora_core::Error> {
    tracing::warn!(error = %error, "🔪 Response compression failed; abandoning the response");
    pingora_core::Error::because(
        pingora_core::ErrorType::InternalError,
        "response compression failed",
        error,
    )
}

/// 🔍 Yields every comma-separated token of every `name` field line,
/// trimmed, without allocating.
///
/// 📌 A list-valued field may arrive as several lines or as one line with
/// commas; both spellings mean the same list (RFC 9110 §5.3), so every
/// question about such a field has to read all of them.
fn field_tokens<'a>(headers: &'a http::HeaderMap, name: &'a str) -> impl Iterator<Item = &'a str> {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
}

/// 🧊 Adds `Accept-Encoding` to the response's `Vary` without disturbing what
/// is already there.
///
/// 🛡️ Replacing the field instead erased `Vary: Origin` from a CORS response
/// and `Vary: Cookie` from a personalised one. A shared cache then keyed the
/// stored copy on the coding alone and handed one user's response — or one
/// origin's CORS grant — to the next client that asked for the same coding.
/// `Vary: *` already says no two requests share a response, so it is left
/// alone, and a field that already names `Accept-Encoding` is not repeated.
pub(crate) fn vary_on_accept_encoding(header: &mut ResponseHeader) -> pingora_core::Result<()> {
    if vary_covers_accept_encoding(&header.headers) {
        return Ok(());
    }
    // 🔗 A second field line joins the existing list; no need to rebuild it.
    header.append_header("Vary", "Accept-Encoding")?;
    Ok(())
}

/// 🧊 The same rule for a bare header map, which is what the HTTP/3 path
/// assembles its local responses in before they become an H3 header list.
pub(crate) fn vary_map_on_accept_encoding(headers: &mut http::HeaderMap) {
    if !vary_covers_accept_encoding(headers) {
        headers.append(
            http::header::VARY,
            http::HeaderValue::from_static("Accept-Encoding"),
        );
    }
}

/// 🔎 Whether `Vary` already names `Accept-Encoding`, or is `*`.
pub(crate) fn vary_covers_accept_encoding(headers: &http::HeaderMap) -> bool {
    field_tokens(headers, "vary")
        .any(|token| token == "*" || token.eq_ignore_ascii_case("accept-encoding"))
}

/// 🧭 The file server's negotiation flag, the `Accept` twin of
/// [`vary_on_accept_encoding`]: every answer for a negotiated page says so, so
/// a shared cache never hands one representation to a client that asked for
/// the other.
pub(crate) fn vary_on_accept(header: &mut ResponseHeader) -> pingora_core::Result<()> {
    if vary_covers_accept(&header.headers) {
        return Ok(());
    }
    header.append_header("Vary", "Accept")?;
    Ok(())
}

/// 🧭 The same rule for a bare header map, which is what the HTTP/3 path
/// assembles its local responses in before they become an H3 header list.
pub(crate) fn vary_map_on_accept(headers: &mut http::HeaderMap) {
    if !vary_covers_accept(headers) {
        headers.append(http::header::VARY, http::HeaderValue::from_static("Accept"));
    }
}

/// 🔎 Whether `Vary` already names `Accept`, or is `*`.
pub(crate) fn vary_covers_accept(headers: &http::HeaderMap) -> bool {
    field_tokens(headers, "vary").any(|token| token == "*" || token.eq_ignore_ascii_case("accept"))
}

/// 📐 Whether this response carries a complete representation that the
/// proxy may re-encode for the client.
///
/// 📏 Whether this response describes a full representation of the resource.
///
/// 🚫 A `206` or any response with `Content-Range` encloses a slice counted in
/// the origin's identity bytes (RFC 9110 §14.1.2). Compressing it keeps a
/// `Content-Range` that no longer describes the body, so a client splicing
/// ranges together writes the wrong bytes at the wrong offsets. `204`, `304`
/// and informational responses have no representation at all.
///
/// 📏 `HEAD` *does* describe one — the representation its `GET` would receive
/// (RFC 9110 §9.3.2) — so its headers are re-encoded; [`encodes_a_body`] is
/// what says there is no body for an encoder to produce.
pub(crate) fn is_full_representation(header: &ResponseHeader) -> bool {
    full_representation(
        header.status,
        header.headers.contains_key(http::header::CONTENT_RANGE),
    )
}

/// 🤐 Whether running an encoder over this response produces a body.
///
/// A `HEAD` describes the encoded representation in its headers and has no
/// body to run through the encoder (#264); everything else that describes a
/// full representation does.
pub(crate) fn encodes_a_body(method: &http::Method, header: &ResponseHeader) -> bool {
    *method != http::Method::HEAD && is_full_representation(header)
}

fn full_representation(status: http::StatusCode, partial: bool) -> bool {
    !(status.is_informational()
        || status == http::StatusCode::NO_CONTENT
        || status == http::StatusCode::RESET_CONTENT
        || status == http::StatusCode::PARTIAL_CONTENT
        || status == http::StatusCode::NOT_MODIFIED
        || partial)
}

/// 🛡️ Whether the response's `Cache-Control` carries `no-transform`.
///
/// The directive binds every intermediary, cache or not (RFC 9111
/// §5.2.2.6). It exists for bodies whose exact bytes matter — a signed
/// archive, a payload checked against a hash — and compressing one breaks
/// that check with no error anywhere to explain it.
pub(crate) fn forbids_transform(header: &ResponseHeader) -> bool {
    pingclair_core::encoding::forbids_transform(&header.headers)
}

/// 🧊 Encoding is part of the cache key even when this client receives identity.
pub(crate) fn should_vary(config: &pingclair_core::config::ServerConfig, status: u16) -> bool {
    !config.encodings.is_empty() && status >= 200
}

/// 🧊 Preserves every H3 Vary member while reserving the encoding cache key.
pub(crate) fn vary_h3_on_accept_encoding(headers: &mut Vec<quiche::h3::Header>) {
    if !vary_h3_covers_accept_encoding(headers) {
        headers.push(quiche::h3::Header::new(b"vary", b"Accept-Encoding"));
    }
}

/// 🧊 Preserves a static response's existing cache key even when encode is disabled.
pub(crate) fn vary_h3_covers_accept_encoding(headers: &[quiche::h3::Header]) -> bool {
    headers
        .iter()
        .filter(|header| header.name().eq_ignore_ascii_case(b"vary"))
        .filter_map(|header| std::str::from_utf8(header.value()).ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim() == "*" || token.trim().eq_ignore_ascii_case("accept-encoding"))
}

/// 🗜️ Response facts borrow final headers, so policy does not require a second header map.
struct EncodingFacts<'a> {
    status: u16,
    content_type: &'a str,
    length: Option<u64>,
    full: bool,
    encoded: bool,
    no_transform: bool,
}

fn eligible_facts(
    config: &pingclair_core::config::ServerConfig,
    policy: &pingclair_core::encoding::EncodePolicy,
    facts: EncodingFacts<'_>,
    matches_header: impl Fn(&str, &[pingclair_core::encoding::HeaderPattern]) -> bool,
) -> bool {
    facts.full
        && !facts.no_transform
        && !facts.encoded
        && !crate::server::is_streaming_content_type(facts.content_type)
        && facts
            .length
            .is_none_or(|length| length >= config.encode.minimum_length)
        && (policy.has_matcher() || policy.allows_content_type(facts.content_type))
        && policy.matches(facts.status, matches_header)
}

/// 🗜️ Both transports evaluate the same policy after response headers are finalized.
pub(crate) fn eligible(
    config: &pingclair_core::config::ServerConfig,
    policy: &pingclair_core::encoding::EncodePolicy,
    response: &ResponseHeader,
) -> bool {
    eligible_facts(
        config,
        policy,
        EncodingFacts {
            status: response.status.as_u16(),
            content_type: response
                .headers
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .unwrap_or(""),
            length: response
                .headers
                .get("content-length")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse().ok()),
            full: is_full_representation(response),
            encoded: response.headers.contains_key("content-encoding"),
            no_transform: forbids_transform(response),
        },
        |name, patterns| {
            response
                .headers
                .get_all(name)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .any(|value| {
                    patterns.is_empty() || patterns.iter().any(|pattern| pattern.matches(value))
                })
        },
    )
}

fn h3_header<'a>(headers: &'a [quiche::h3::Header], name: &[u8]) -> Option<&'a str> {
    headers
        .iter()
        .find(|header| header.name().eq_ignore_ascii_case(name))
        .and_then(|header| std::str::from_utf8(header.value()).ok())
}

/// 🗜️ H3 borrows its wire headers rather than cloning them into an HTTP/1 header map.
pub(crate) fn eligible_h3(
    config: &pingclair_core::config::ServerConfig,
    policy: &pingclair_core::encoding::EncodePolicy,
    headers: &[quiche::h3::Header],
) -> bool {
    eligible_facts(
        config,
        policy,
        EncodingFacts {
            status: h3_header(headers, b":status")
                .and_then(|value| value.parse().ok())
                .unwrap_or(502),
            content_type: h3_header(headers, b"content-type").unwrap_or(""),
            length: h3_header(headers, b"content-length").and_then(|value| value.parse().ok()),
            full: full_representation(
                http::StatusCode::from_u16(
                    h3_header(headers, b":status")
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(502),
                )
                .unwrap_or(http::StatusCode::BAD_GATEWAY),
                headers
                    .iter()
                    .any(|header| header.name().eq_ignore_ascii_case(b"content-range")),
            ),
            encoded: headers
                .iter()
                .any(|header| header.name().eq_ignore_ascii_case(b"content-encoding")),
            no_transform: headers
                .iter()
                .filter(|header| header.name().eq_ignore_ascii_case(b"cache-control"))
                .filter_map(|header| std::str::from_utf8(header.value()).ok())
                .flat_map(|value| value.split(','))
                .any(|token| token.trim().eq_ignore_ascii_case("no-transform")),
        },
        |name, patterns| {
            headers
                .iter()
                .filter(|header| header.name().eq_ignore_ascii_case(name.as_bytes()))
                .filter_map(|header| std::str::from_utf8(header.value()).ok())
                .any(|value| {
                    patterns.is_empty() || patterns.iter().any(|pattern| pattern.matches(value))
                })
        },
    )
}

/// 🏷️ Final policy headers must describe the encoded bytes, including policy-supplied ETags.
pub(crate) fn reencode_h3_headers(headers: &mut Vec<quiche::h3::Header>, coding: &'static str) {
    headers.retain(|header| {
        ![
            "content-length",
            "content-digest",
            "repr-digest",
            "digest",
            "content-md5",
        ]
        .iter()
        .any(|name| header.name().eq_ignore_ascii_case(name.as_bytes()))
    });
    for header in headers.iter_mut() {
        if header.name().eq_ignore_ascii_case(b"etag")
            && let Some(weak) = weak_etag(header.value())
        {
            *header = quiche::h3::Header::new(b"etag", weak.as_bytes());
        }
    }
    headers.push(quiche::h3::Header::new(
        b"content-encoding",
        coding.as_bytes(),
    ));
}

/// 🏷️ Re-encoded bytes cannot retain the origin's strong byte validator.
fn weak_etag(value: &[u8]) -> Option<http::HeaderValue> {
    if value.starts_with(b"W/") {
        return None;
    }
    let mut weak = Vec::with_capacity(value.len() + 2);
    weak.extend_from_slice(b"W/");
    weak.extend_from_slice(value);
    http::HeaderValue::from_maybe_shared(Bytes::from(weak)).ok()
}

/// 🏷️ Weak validators still support cache revalidation without promising exact bytes.
pub(crate) fn weaken_etag(response: &mut ResponseHeader) -> pingora_core::Result<()> {
    if let Some(value) = response
        .headers
        .get(http::header::ETAG)
        .and_then(|value| weak_etag(value.as_bytes()))
    {
        response.insert_header("ETag", value)?;
    }
    Ok(())
}

/// 🧹 Removes the fields that vouch for the origin's exact bytes.
///
/// Once the body is re-encoded, a digest the origin computed over its
/// identity bytes is false (RFC 9530 §2): a client that checks it sees a
/// corruption that never happened, and the likeliest response is to turn
/// the check off. `Repr-Digest` goes too, because the selected
/// representation now includes the new content coding. The proxy cannot
/// compute replacements without buffering the whole body, so it drops them.
/// 🧹 Removes fields that vouch for exact bytes, and drops `Content-Length` when rewriting
/// may alter the response length (#360).
pub(crate) fn prepare_rewritten_headers(
    response: &mut ResponseHeader,
    length_preserving: bool,
) -> pingora_core::Result<()> {
    if !length_preserving {
        let _ = response.remove_header("Content-Length");
    }
    drop_integrity_fields(response);
    weaken_etag(response)
}

/// 🧹 H3 twin of [`prepare_rewritten_headers`]: strips stale digests and length before sending (#360).
pub(crate) fn prepare_rewritten_h3_headers(
    headers: &mut Vec<quiche::h3::Header>,
    length_preserving: bool,
) {
    headers.retain(|header| {
        let name = header.name();
        if !length_preserving && name.eq_ignore_ascii_case(b"content-length") {
            return false;
        }
        !["content-digest", "repr-digest", "digest", "content-md5"]
            .iter()
            .any(|dropped| name.eq_ignore_ascii_case(dropped.as_bytes()))
    });
    for header in headers.iter_mut() {
        if header.name().eq_ignore_ascii_case(b"etag")
            && let Some(weak) = weak_etag(header.value())
        {
            *header = quiche::h3::Header::new(b"etag", weak.as_bytes());
        }
    }
}

pub(crate) fn drop_integrity_fields(header: &mut ResponseHeader) {
    for name in ["content-digest", "repr-digest", "digest", "content-md5"] {
        let _ = header.remove_header(name);
    }
}

#[async_trait::async_trait]
impl HttpModule for ResponseEncodingModule {
    async fn response_header_filter(
        &mut self,
        response: &mut ResponseHeader,
        _end_of_stream: bool,
    ) -> pingora_core::Result<()> {
        let Some(policy) = self.deferred.take() else {
            return Ok(());
        };
        if response.status.is_informational() {
            self.deferred = Some(policy);
            return Ok(());
        }
        let status = response.status.as_u16();
        let body_is_coming =
            policy.method != http::Method::HEAD && ResponseContent::for_status(status).has_body();
        if !policy.plans.is_empty() {
            let mut eligible_plans = Vec::new();
            for plan in &policy.plans {
                match evaluate_response_eligibility(
                    &policy.method,
                    status,
                    &response.headers,
                    plan.matcher.as_ref(),
                    plan.on_compressed,
                    false,
                ) {
                    ReplaceEligibility::Eligible => eligible_plans.push(Arc::clone(plan)),
                    ReplaceEligibility::Skip => {}
                    ReplaceEligibility::RefuseCompressed => {
                        return Error::e_explain(
                            ErrorType::HTTPStatus(502),
                            "refusing pre-compressed response for replace",
                        );
                    }
                }
            }
            if body_is_coming && !eligible_plans.is_empty() {
                let is_sse = response
                    .headers
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(crate::server::is_streaming_content_type);
                if let Some(rewriter) = ResponseBodyRewriter::new(&eligible_plans, is_sse) {
                    let length_preserving = rewriter.is_length_preserving();
                    self.rewriter = Some(rewriter);
                    self.rewritten_bytes = Some(Arc::clone(&policy.rewritten_bytes));
                    policy.rewritten_active.store(true, Ordering::Relaxed);
                    self.rewrote_flag = Some(Arc::clone(&policy.rewritten_active));
                    self.rewrote = true;
                    prepare_rewritten_headers(response, length_preserving)?;
                    if !length_preserving && policy.http_version == http::Version::HTTP_11 {
                        response.insert_header("Transfer-Encoding", "chunked")?;
                    }
                }
            }
        }

        if let Some(encoding) = policy.negotiated_encoding
            && policy.request_allows_encoding
            && !policy.streaming_response
            && !policy.intercept_blocks_encode
            && eligible(&policy.state.config, &policy.state.encode_policy, response)
        {
            let encodes_body = encodes_a_body(&policy.method, response) && body_is_coming;
            let token = encoding.token();
            let ready = if encodes_body {
                match ResponseEncoder::at_gzip_level(
                    encoding,
                    policy.state.config.encode.gzip_level,
                ) {
                    Ok(encoder) => {
                        self.encoder = Some(encoder);
                        true
                    }
                    Err(e) => {
                        tracing::warn!(
                            "⚠️ Could not initialize {} encoder, serving identity: {}",
                            encoding.token(),
                            e
                        );
                        false
                    }
                }
            } else {
                true
            };
            if ready {
                response.insert_header("Content-Encoding", token)?;
                let _ = response.remove_header("Content-Length");
                drop_integrity_fields(response);
                weaken_etag(response)?;
                if encodes_body && policy.http_version == http::Version::HTTP_11 {
                    response.insert_header("Transfer-Encoding", "chunked")?;
                }
                vary_on_accept_encoding(response)?;
            }
        }
        Ok(())
    }

    fn response_body_filter(
        &mut self,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> pingora_core::Result<()> {
        if end_of_stream {
            if let Some(mut rewriter) = self.rewriter.take() {
                let input = body.take().unwrap_or_default();
                let out = rewriter.feed(input, true);
                if let Some(counter) = &self.rewritten_bytes {
                    counter.fetch_add(out.len() as u64, Ordering::Relaxed);
                }
                *body = (!out.is_empty()).then_some(out);
            }
        } else if let Some(rewriter) = self.rewriter.as_mut() {
            if let Some(chunk) = body.take()
                && !chunk.is_empty()
            {
                let out = rewriter.feed(chunk, false);
                if let Some(counter) = &self.rewritten_bytes {
                    counter.fetch_add(out.len() as u64, Ordering::Relaxed);
                }
                *body = (!out.is_empty()).then_some(out);
            }
            if body.is_none() {
                // 🌊 Hold mid-stream boundary carry silently without triggering an empty flush.
                return Ok(());
            }
        }
        stream_chunk(&mut self.encoder, body, end_of_stream).map_err(abandon)
    }

    /// 🧹 Writes the coding's trailer when trailer fields end the body.
    ///
    /// An HTTP/2 origin may end its response with trailing HEADERS, announced
    /// or not, and Pingora makes that task the end of the message instead of
    /// sending `Done` — this filter is the last hook that runs before the
    /// writer closes the body. Without it the client held compressed DATA with
    /// no gzip trailer and could not decode a byte of it (#225).
    ///
    /// 🧾 Pingora writes the returned bytes as the final body chunk and drops
    /// the trailer fields with it. A field that cannot share that chunk is the
    /// price of a body the client can decode, and the alternative is a message
    /// that no client can read at all. Responses without an installed encoder
    /// return `None` and keep their trailers untouched.
    fn response_trailer_filter(
        &mut self,
        trailers: &mut Option<Box<http::HeaderMap>>,
    ) -> pingora_core::Result<Option<Bytes>> {
        if (self.rewrote || self.encoder.is_some())
            && let Some(map) = trailers.as_mut()
        {
            for name in ["content-digest", "repr-digest", "digest", "content-md5"] {
                map.remove(name);
            }
        }
        self.finish()
    }

    /// 🧹 Writes the coding's trailer for bodies that end with `Done` rather
    /// than with a chunk flagged as the last one.
    fn response_done_filter(&mut self) -> pingora_core::Result<Option<Bytes>> {
        self.finish()
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

impl ResponseEncodingModule {
    /// 🏁 Finalizes rewriting first, then the coding, and returns trailing bytes, if any.
    ///
    /// Both end-of-body tasks funnel through here: the rewriter and coder are
    /// each taken out of their slots, so whichever task arrives first finalizes
    /// once and a later one writes nothing.
    fn finish(&mut self) -> pingora_core::Result<Option<Bytes>> {
        let mut tail = if let Some(mut rewriter) = self.rewriter.take() {
            let flushed = rewriter.finish();
            if let Some(counter) = &self.rewritten_bytes {
                counter.fetch_add(flushed.len() as u64, Ordering::Relaxed);
            }
            (!flushed.is_empty()).then_some(flushed)
        } else {
            None
        };
        stream_chunk(&mut self.encoder, &mut tail, true).map_err(abandon)?;
        Ok(tail.filter(|bytes| !bytes.is_empty()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(vary: &[&str]) -> ResponseHeader {
        let mut header = ResponseHeader::build(200, None).unwrap();
        for value in vary {
            header.append_header("Vary", *value).unwrap();
        }
        header
    }

    fn vary_lines(header: &ResponseHeader) -> Vec<&str> {
        header
            .headers
            .get_all("vary")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect()
    }

    /// 📏 A `HEAD` describes a representation; only interim, bodiless and
    /// partial responses describe none, and only a `HEAD` skips the encoder.
    #[test]
    fn only_complete_representations_are_rewritable() {
        let get = http::Method::GET;
        for (status, method, range, described, encoded) in [
            (200, &get, false, true, true),
            (404, &get, false, true, true),
            (200, &get, true, false, false),
            (206, &get, true, false, false),
            (204, &get, false, false, false),
            (205, &get, false, false, false),
            (304, &get, false, false, false),
            (103, &get, false, false, false),
            (200, &http::Method::HEAD, false, true, false),
        ] {
            let mut header = ResponseHeader::build(status, None).unwrap();
            if range {
                header
                    .insert_header("Content-Range", "bytes 0-9/100")
                    .unwrap();
            }
            assert_eq!(
                is_full_representation(&header),
                described,
                "described: {status} {method} range={range}"
            );
            assert_eq!(
                encodes_a_body(method, &header),
                encoded,
                "encoded: {status} {method} range={range}"
            );
        }
    }

    /// 🛡️ `no-transform` is found in any spelling the field allows.
    #[test]
    fn no_transform_is_read_from_every_cache_control_line() {
        for (lines, expected) in [
            (&[][..], false),
            (&["max-age=60"][..], false),
            (&["no-transform"][..], true),
            (&["public, No-Transform"][..], true),
            (&["max-age=60", "no-transform"][..], true),
            (&["no-transformation"][..], false),
        ] {
            let mut header = ResponseHeader::build(200, None).unwrap();
            for line in lines {
                header.append_header("Cache-Control", *line).unwrap();
            }
            assert_eq!(forbids_transform(&header), expected, "{lines:?}");
        }
    }

    /// 🛡️ Every rule the compressor has to respect when it announces that the
    /// response now varies by coding.
    #[test]
    fn vary_keeps_existing_members_and_never_repeats_accept_encoding() {
        let cases: [(&[&str], &[&str]); 6] = [
            (&[], &["Accept-Encoding"]),
            (&["Origin"], &["Origin", "Accept-Encoding"]),
            (&["Cookie, Origin"], &["Cookie, Origin", "Accept-Encoding"]),
            (
                &["Origin", "accept-encoding"],
                &["Origin", "accept-encoding"],
            ),
            (&["Origin, Accept-Encoding"], &["Origin, Accept-Encoding"]),
            (&["*"], &["*"]),
        ];
        for (before, after) in cases {
            let mut header = response(before);
            vary_on_accept_encoding(&mut header).unwrap();
            assert_eq!(vary_lines(&header), after, "starting from {before:?}");
        }
    }
}
