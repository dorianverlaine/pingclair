// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌊 H1/H2 response-replacement helpers bridging [`crate::response_replace`]
//! and [`crate::response_encoding`] across proxied, FastCGI, subrequest, and
//! local responses (#360).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};

use bytes::Bytes;
use pingora_http::ResponseHeader;
use pingora_proxy::Session;

use super::{PingclairProxy, PingoraResult, RequestContext, is_streaming_content_type};
use crate::encoding::ResponseEncoder;
use crate::http_policy::ResponseContent;
use crate::response_encoding::DeferredResponsePolicy;
use crate::response_replace::{
    CompiledStatusReplace, ReplaceEligibility, ResponseBodyRewriter, StatusBodyMatcher,
    StatusMatchTaskFilter, StatusMatchVerdict, evaluate_response_eligibility,
};

/// 🔢 Evaluates active `replace_status` rules against a response head or returns `Err(502)` on `compressed refuse`.
pub(super) fn build_status_matcher(
    method: &http::Method,
    response: &ResponseHeader,
    plans: &[Arc<CompiledStatusReplace>],
) -> Result<Option<StatusBodyMatcher>, u16> {
    if plans.is_empty() {
        return Ok(None);
    }
    let status = response.status.as_u16();
    let mut eligible = Vec::new();
    for plan in plans {
        match evaluate_response_eligibility(
            method,
            status,
            &response.headers,
            plan.matcher.as_ref(),
            plan.on_compressed,
            true,
        ) {
            ReplaceEligibility::Eligible => eligible.push(Arc::clone(plan)),
            ReplaceEligibility::Skip => {}
            ReplaceEligibility::RefuseCompressed => return Err(502),
        }
    }
    Ok(StatusBodyMatcher::new(&eligible))
}

/// 🧹 Normalizes response headers after `replace_status` updates `response.status`.
fn finalize_override_headers(response: &mut ResponseHeader, status_override: Option<u16>) {
    if let Some(code) = status_override {
        let _ = response.set_status(code);
        let content = ResponseContent::for_status(code);
        if !content.allows_content_length() {
            response.remove_header(&http::header::CONTENT_LENGTH);
        }
        if !content.has_body() {
            response.remove_header(&http::header::TRANSFER_ENCODING);
            response.remove_header(&http::header::CONTENT_ENCODING);
        }
    }
}

/// 📂 Probes a local or intercepted `StreamingFile` for `replace_status` before writing headers.
pub(super) async fn probe_streaming_file_status(
    method: &http::Method,
    response: &mut ResponseHeader,
    plans: &[Arc<CompiledStatusReplace>],
    stream: &mut pingclair_static::StreamingFile,
) -> PingoraResult<Result<(Vec<Bytes>, bool), u16>> {
    let mut status_matcher = match build_status_matcher(method, response, plans) {
        Ok(Some(matcher)) => matcher,
        Ok(None) => return Ok(Ok((Vec::new(), false))),
        Err(code) => return Ok(Err(code)),
    };

    let mut prefetched = Vec::new();
    let file_eof;
    loop {
        let next = stream.read_chunk().await.map_err(|error| {
            pingora_core::Error::because(
                pingora_core::ErrorType::ReadError,
                "scanning file body for replace_status",
                error,
            )
        })?;
        match next {
            Some(chunk) => {
                let last = stream.is_complete();
                match status_matcher.offer(Bytes::from(chunk), last) {
                    StatusMatchVerdict::Pending => {
                        if last {
                            file_eof = true;
                            break;
                        }
                    }
                    StatusMatchVerdict::Decided {
                        status_override,
                        buffered,
                    } => {
                        finalize_override_headers(response, status_override);
                        prefetched = buffered;
                        file_eof = last;
                        break;
                    }
                }
            }
            None => {
                file_eof = true;
                if let StatusMatchVerdict::Decided {
                    status_override,
                    buffered,
                } = status_matcher.offer(Bytes::new(), true)
                {
                    finalize_override_headers(response, status_override);
                    prefetched = buffered;
                }
                break;
            }
        }
    }
    Ok(Ok((prefetched, file_eof)))
}

/// 🔁 Probes an upstream subrequest session for `replace_status` before writing headers.
pub(super) async fn probe_subrequest_status(
    method: &http::Method,
    response: &mut ResponseHeader,
    plans: &[Arc<CompiledStatusReplace>],
    upstream: &mut pingora_core::protocols::http::client::HttpSession,
) -> Result<(Vec<Bytes>, bool), u16> {
    let Some(mut matcher) = build_status_matcher(method, response, plans)? else {
        return Ok((Vec::new(), false));
    };
    loop {
        match upstream.read_response_body().await {
            Ok(Some(chunk)) => match matcher.offer(chunk, false) {
                StatusMatchVerdict::Pending => continue,
                StatusMatchVerdict::Decided {
                    status_override,
                    buffered,
                } => {
                    finalize_override_headers(response, status_override);
                    return Ok((buffered, false));
                }
            },
            Ok(None) => {
                let mut prefetched = Vec::new();
                if let StatusMatchVerdict::Decided {
                    status_override,
                    buffered,
                } = matcher.offer(Bytes::new(), true)
                {
                    finalize_override_headers(response, status_override);
                    prefetched = buffered;
                }
                return Ok((prefetched, true));
            }
            Err(error) => {
                tracing::debug!(%error, "🔌 Subrequest response stream failed while scanning replace_status");
                return Err(502);
            }
        }
    }
}

/// 🔌 Probes a FastCGI exchange for `replace_status` before writing headers.
pub(super) async fn probe_fastcgi_status(
    method: &http::Method,
    response: &mut ResponseHeader,
    plans: &[Arc<CompiledStatusReplace>],
    exchange: &mut crate::fastcgi::Exchange,
    response_buffer: &mut Option<crate::body_buffer::BufferedBody>,
) -> Result<Result<(Vec<Bytes>, bool), u16>, crate::fastcgi::ExchangeError> {
    let mut matcher = match build_status_matcher(method, response, plans) {
        Ok(Some(matcher)) => matcher,
        Ok(None) => return Ok(Ok((Vec::new(), false))),
        Err(code) => return Ok(Err(code)),
    };
    loop {
        match exchange.read_body_chunk().await {
            Ok(Some(chunk)) => {
                let chunk = match response_buffer.as_mut() {
                    Some(buffer) => match buffer.offer_reporting(chunk, "response") {
                        Some(released) => released,
                        None => continue,
                    },
                    None => chunk,
                };
                match matcher.offer(chunk, false) {
                    StatusMatchVerdict::Pending => continue,
                    StatusMatchVerdict::Decided {
                        status_override,
                        buffered,
                    } => {
                        finalize_override_headers(response, status_override);
                        return Ok(Ok((buffered, false)));
                    }
                }
            }
            Ok(None) => {
                let held = response_buffer
                    .as_mut()
                    .and_then(|buffer| buffer.finish())
                    .unwrap_or_default();
                let mut prefetched = Vec::new();
                if let StatusMatchVerdict::Decided {
                    status_override,
                    buffered,
                } = matcher.offer(held, true)
                {
                    finalize_override_headers(response, status_override);
                    prefetched = buffered;
                }
                return Ok(Ok((prefetched, true)));
            }
            Err(error) => return Err(error),
        }
    }
}

/// 🌊 Installs a streaming `ResponseBodyRewriter` (and local `ResponseEncoder` when `allow_local_encode`).
pub(super) fn arm_response_rewriter(
    session: &mut Session,
    ctx: &mut RequestContext,
    response: &mut ResponseHeader,
    body_is_coming: bool,
    allow_local_encode: bool,
) -> Result<(), u16> {
    let mut rewrote = false;
    if !ctx.active_response_replace.is_empty() {
        let status = response.status.as_u16();
        let method = &session.req_header().method;
        let mut eligible = Vec::new();
        for plan in &ctx.active_response_replace {
            match evaluate_response_eligibility(
                method,
                status,
                &response.headers,
                plan.matcher.as_ref(),
                plan.on_compressed,
                false,
            ) {
                ReplaceEligibility::Eligible => eligible.push(Arc::clone(plan)),
                ReplaceEligibility::Skip => {}
                ReplaceEligibility::RefuseCompressed => return Err(502),
            }
        }
        if body_is_coming && !eligible.is_empty() {
            let is_sse = response
                .headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(is_streaming_content_type);
            if let Some(rewriter) = ResponseBodyRewriter::new(&eligible, is_sse) {
                let length_preserving = rewriter.is_length_preserving();
                let counter = Arc::new(AtomicU64::new(0));
                if crate::response_encoding::install_rewriter(
                    &mut session.downstream_modules_ctx,
                    rewriter,
                    Arc::clone(&counter),
                ) {
                    let flag = Arc::new(AtomicBool::new(true));
                    ctx.rewritten_response_bytes = Some((counter, flag));
                    let _ = crate::response_encoding::prepare_rewritten_headers(
                        response,
                        length_preserving,
                    );
                    if !length_preserving {
                        if session.req_header().version == http::Version::HTTP_11 {
                            let _ = response.insert_header("Transfer-Encoding", "chunked");
                        } else if session.req_header().version == http::Version::HTTP_10 {
                            session.as_mut().set_keepalive(None);
                        }
                    }
                    rewrote = true;
                }
            }
        }
    }
    if allow_local_encode
        && (rewrote
            || !ctx.active_response_replace.is_empty()
            || !ctx.active_status_replace.is_empty())
        && !ctx.streaming_response
        && let Some(encoding) = ctx.negotiated_encoding
        && pingclair_core::encoding::request_allows_encoding(&session.req_header().headers)
        && let Some(state) = &ctx.state
        && crate::response_encoding::eligible(&state.config, &state.encode_policy, response)
    {
        let encodes_body =
            crate::response_encoding::encodes_a_body(&session.req_header().method, response)
                && body_is_coming;
        let token = encoding.token();
        let ready = if encodes_body {
            match ResponseEncoder::at_gzip_level(encoding, state.config.encode.gzip_level) {
                Ok(encoder) => {
                    crate::response_encoding::install(&mut session.downstream_modules_ctx, encoder)
                }
                Err(_) => false,
            }
        } else {
            true
        };
        if ready {
            let _ = response.insert_header("Content-Encoding", token);
            let _ = response.remove_header("Content-Length");
            crate::response_encoding::drop_integrity_fields(response);
            let _ = crate::response_encoding::weaken_etag(response);
            if encodes_body && session.req_header().version == http::Version::HTTP_11 {
                let _ = response.insert_header("Transfer-Encoding", "chunked");
            } else if encodes_body && session.req_header().version == http::Version::HTTP_10 {
                session.as_mut().set_keepalive(None);
            }
            let _ = crate::response_encoding::vary_on_accept_encoding(response);
        }
    }
    Ok(())
}

/// 🪝 Installs deferred `StatusMatchTaskFilter` + `DeferredResponsePolicy` when `replace_status`
/// is eligible on a proxied response, or immediately arms `arm_response_rewriter` otherwise.
///
/// Returns `Ok(true)` when `encode` should also wait for `StatusMatchTaskFilter` via `ResponseEncodingModule`.
pub(super) fn arm_proxied_replace_pipeline(
    session: &mut Session,
    ctx: &mut RequestContext,
    upstream_response: &mut ResponseHeader,
    body_is_coming: bool,
) -> Result<bool, u16> {
    if upstream_response.status.is_informational() {
        return Ok(false);
    }
    if let Some(matcher) = build_status_matcher(
        &session.req_header().method,
        upstream_response,
        &ctx.active_status_replace,
    )? {
        if let Some(state) = &ctx.state {
            if session.req_header().version == http::Version::HTTP_10
                && (!ctx.active_response_replace.is_empty() || ctx.negotiated_encoding.is_some())
            {
                session.as_mut().set_keepalive(None);
            }
            let method = session.req_header().method.clone();
            let http_version = session.req_header().version;
            let request_allows_encoding =
                pingclair_core::encoding::request_allows_encoding(&session.req_header().headers);
            let counter = Arc::new(AtomicU64::new(0));
            let active = Arc::new(AtomicBool::new(false));
            let installed = crate::response_encoding::install_deferred(
                &mut session.downstream_modules_ctx,
                DeferredResponsePolicy {
                    method,
                    http_version,
                    plans: ctx.active_response_replace.clone(),
                    negotiated_encoding: ctx.negotiated_encoding,
                    request_allows_encoding,
                    streaming_response: ctx.streaming_response,
                    intercept_blocks_encode: ctx.intercepted_response.is_some(),
                    state: Arc::clone(state),
                    rewritten_bytes: Arc::clone(&counter),
                    rewritten_active: Arc::clone(&active),
                },
            );
            if installed {
                ctx.rewritten_response_bytes = Some((counter, active));
            }
        }
        session.set_downstream_task_filter(Box::new(StatusMatchTaskFilter::new(matcher)));
        return Ok(true);
    }

    let effective_body = body_is_coming
        || ctx
            .intercepted_response
            .as_ref()
            .is_some_and(|rep| !rep.body.is_empty());
    arm_response_rewriter(session, ctx, upstream_response, effective_body, false)?;
    Ok(false)
}

/// 📂 Checks `intercepted_file` headers for `replace_status` and `replace`, driving `StatusBodyMatcher` + `ResponseBodyRewriter`.
pub(super) async fn prepare_intercepted_file_takeover(
    proxy: &PingclairProxy,
    session: &mut Session,
    ctx: &mut RequestContext,
    response: &mut ResponseHeader,
    stream: &mut pingclair_static::StreamingFile,
) -> PingoraResult<Result<(Vec<Bytes>, bool), u16>> {
    let _ = proxy;
    let (prefetched, file_eof) = match probe_streaming_file_status(
        &session.req_header().method,
        response,
        &ctx.active_status_replace,
        stream,
    )
    .await?
    {
        Ok(res) => res,
        Err(status) => return Ok(Err(status)),
    };
    ctx.response_status = response.status.as_u16();
    let has_body = session.req_header().method != http::Method::HEAD
        && ResponseContent::for_status(response.status.as_u16()).has_body();
    if let Err(status) = arm_response_rewriter(session, ctx, response, has_body, false) {
        return Ok(Err(status));
    }
    Ok(Ok((prefetched, file_eof)))
}
