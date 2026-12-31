// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧊 Serves cached, revalidated, and stale HTTP/3 responses through the
//! same response policy, byte-range, `replace`, and `encode` pipeline as
//! live upstream responses.

use super::*;

/// 🧊 Streams a cached, revalidated, or stale HTTP/3 response through the same
/// `handle_response`, conditional/range, `header_down`, `replace`, and `encode`
/// pipeline as a live upstream response.
#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_h3_cached_response(
    mut driver: Box<crate::h3_cache::H3CacheDriver>,
    state: &crate::server::ProxyState,
    route_index: usize,
    proxy_config: Option<&pingclair_core::config::ReverseProxyConfig>,
    client_header: &RequestHeader,
    effective_uri: &str,
    verified_client_ip: &str,
    request_id: &str,
    response_policy: &ResponseHeaderPolicy,
    stream_id: u64,
    resp_tx: &ResponseSink,
    request_deadline: Option<Instant>,
    request_vars: &crate::http_policy::RequestVars,
    standalone_response_handlers: Option<&[pingclair_core::config::ResponseHandlerConfig]>,
) -> Result<(), HandlerError> {
    let mut base_header = driver.hit_response_header();
    let cached_status = base_header.status.as_u16();

    // 🧭 Evaluate `handle_response` / standalone `intercept` on the stored header.
    let mut intercept_remove: Vec<String> = Vec::new();
    let mut intercept_set: Vec<(String, String)> = Vec::new();
    let mut intercept_status: Option<u16> = None;
    let mut intercept_replacement: Option<crate::http_policy::InterceptedResponse> = None;
    let mut intercept_file: Option<pingclair_static::StreamingFile> = None;
    let mut eval_vars: Option<crate::http_policy::RequestVars> = None;
    {
        let handlers = state
            .config
            .routes
            .get(route_index)
            .and_then(|route| crate::server::find_reverse_proxy_config(&route.handler))
            .map(|config| config.handle_response.as_slice())
            .filter(|handlers| !handlers.is_empty())
            .or(standalone_response_handlers)
            .unwrap_or(&[]);
        if !handlers.is_empty() {
            let mut upstream_headers = base_header.headers.clone();
            strip_connection_named_response_headers(&mut upstream_headers);
            let vars = eval_vars.insert(request_vars.clone());
            if let Some(outcome) = crate::http_policy::evaluate_response_handlers(
                handlers,
                cached_status,
                &upstream_headers,
                vars,
            ) {
                if let Some(file_server) = outcome.file_server {
                    let mut request_path = effective_uri.to_string();
                    if let Some(template) = outcome.request_rewrite {
                        let resolved = crate::server::resolve_caddy_placeholders(
                            &template,
                            client_header,
                            Some(verified_client_ip),
                            "https",
                            vars,
                        );
                        request_path = rewrite_uri(
                            &request_path,
                            None,
                            None,
                            Some(resolved.as_ref()),
                            None,
                            None,
                        );
                    }
                    let root = if file_server.root == "." {
                        vars.get("root").unwrap_or(".").to_string()
                    } else {
                        file_server.root.clone()
                    };
                    let Some(server) =
                        state.response_file_server(&file_server, &root, vars.get("fs"))
                    else {
                        driver.finish_hit().await;
                        return Err((404, "Not Found"));
                    };
                    intercept_file = server
                        .serve_streaming(request_path.split('?').next().unwrap_or("/"))
                        .await
                        .map_err(|_| (500, "Response File Server Error"))?;
                    if intercept_file.is_none() {
                        driver.finish_hit().await;
                        return Err((404, "Not Found"));
                    }
                }
                intercept_remove = outcome.header_remove;
                intercept_set = outcome.header_set;
                intercept_status = outcome.passthrough_status;
                intercept_replacement = outcome.replacement;
            }
        }
    }

    let mut effective_status = if intercept_file.is_some() {
        200
    } else {
        intercept_status.unwrap_or(cached_status)
    };
    if intercept_replacement.is_none()
        && intercept_file.is_none()
        && state.intercepts_error_status(effective_status)
    {
        driver.finish_hit().await;
        return Err((effective_status, error_reason(effective_status)));
    }

    let _ = base_header
        .set_status(http::StatusCode::from_u16(effective_status).unwrap_or(http::StatusCode::OK));
    let (header_only, mut range_plan) =
        if intercept_file.is_none() && intercept_replacement.is_none() {
            crate::h3_cache::apply_conditional_and_range(client_header, &mut base_header, true)
        } else {
            (
                client_header.method == http::Method::HEAD,
                crate::h3_cache::RangePlan::new(pingora_proxy::RangeType::None, 0),
            )
        };
    effective_status = base_header.status.as_u16();

    let intercept_vars = eval_vars.as_ref().unwrap_or(request_vars);
    let mut hdrs = Vec::new();
    if let Some(stream) = &intercept_file {
        hdrs.push(quiche::h3::Header::new(b":status", b"200"));
        hdrs.push(quiche::h3::Header::new(
            b"content-type",
            stream.content_type.as_bytes(),
        ));
        hdrs.push(quiche::h3::Header::new(
            b"content-length",
            stream.content_length.as_bytes(),
        ));
        if let Some(value) = &stream.last_modified {
            hdrs.push(quiche::h3::Header::new(b"last-modified", value.as_bytes()));
        }
        if let Some(value) = &stream.etag {
            hdrs.push(quiche::h3::Header::new(b"etag", value.as_bytes()));
        }
        if stream.vary_accept_encoding {
            hdrs.push(quiche::h3::Header::new(b"vary", b"Accept-Encoding"));
        }
        for (name, template) in &intercept_set {
            let resolved = crate::server::resolve_caddy_placeholders(
                template,
                client_header,
                Some(verified_client_ip),
                "https",
                intercept_vars,
            );
            append_h3_validated_response_header(&mut hdrs, name, resolved.as_ref(), &[], true);
        }
    } else if let Some(replacement) = &intercept_replacement {
        hdrs = build_h3_replacement_headers(
            replacement.status,
            replacement.body.len(),
            &replacement.headers,
            client_header,
            verified_client_ip,
            intercept_vars,
        );
    } else {
        hdrs.push(quiche::h3::Header::new(
            b":status",
            effective_status.to_string().as_bytes(),
        ));
        let connection_named = crate::http_policy::connection_named_fields(&base_header.headers);
        for (name, value) in base_header.headers.iter() {
            let lower = name.as_str();
            if is_h3_hop_by_hop_response_header_lower(lower, &connection_named)
                || intercept_remove.iter().any(|removed| {
                    crate::http_policy::response_header_removed_by(removed, lower.as_bytes())
                })
            {
                continue;
            }
            hdrs.push(quiche::h3::Header::new(lower.as_bytes(), value.as_bytes()));
        }
        for (name, value) in &intercept_set {
            let resolved = crate::server::resolve_caddy_placeholders(
                value,
                client_header,
                Some(verified_client_ip),
                "https",
                intercept_vars,
            );
            append_h3_validated_response_header(&mut hdrs, name, resolved.as_ref(), &[], false);
        }
    }

    let mut effective_policy = response_policy.clone();
    if let Some(cfg) = &proxy_config {
        crate::server::merge_proxy_down(
            &mut effective_policy,
            cfg,
            client_header,
            "https",
            Some(verified_client_ip),
            request_vars,
        );
    }
    if !effective_policy.suppresses_via() {
        hdrs.push(quiche::h3::Header::new(
            b"via",
            crate::http_policy::via_value(base_header.version).as_bytes(),
        ));
    }
    apply_h3_response_policy(&mut hdrs, &effective_policy, request_id, Some(state));

    let bodiless = client_header.method == http::Method::HEAD || header_only;
    let current_status = response_status(&hdrs);
    let has_rewritable_body = intercept_file.is_none()
        && intercept_replacement.is_none()
        && !bodiless
        && ResponseContent::for_status(current_status).has_body();
    let header_view =
        (!request_vars.response_replaces().is_empty()).then(|| h3_headers_to_map(&hdrs));
    let mut rewriter = match header_view.as_ref() {
        Some(view) => {
            match build_h3_rewriter(
                &client_header.method,
                current_status,
                view,
                has_rewritable_body,
                request_vars,
            ) {
                Ok(rewriter) => rewriter,
                Err(err) => {
                    driver.finish_hit().await;
                    return Err(err);
                }
            }
        }
        None => None,
    };
    if let Some(active) = rewriter.as_ref() {
        crate::response_encoding::prepare_rewritten_h3_headers(
            &mut hdrs,
            active.is_length_preserving(),
        );
    }

    let encode_decision =
        if pingclair_core::encoding::request_allows_encoding(&client_header.headers)
            && intercept_file.is_none()
            && intercept_replacement.is_none()
        {
            let accepted = client_header
                .headers
                .get("accept-encoding")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            crate::encoding::negotiate(accepted, &state.config.encodings).filter(|_| {
                crate::response_encoding::eligible_h3(&state.config, &state.encode_policy, &hdrs)
            })
        } else {
            None
        };
    let mut encoder = None;
    let mut coding = None;
    if let Some(encoding) = encode_decision {
        match crate::encoding::ResponseEncoder::at_gzip_level(
            encoding,
            state.config.encode.gzip_level,
        ) {
            Ok(built) => {
                coding = Some(built.token());
                if !bodiless {
                    encoder = Some(built);
                }
            }
            Err(error) => tracing::warn!("⚠️ Could not initialize H3 encoder: {error}"),
        }
    }
    if let Some(coding) = coding {
        crate::response_encoding::reencode_h3_headers(&mut hdrs, coding);
    }

    if let Some(mut stream) = intercept_file {
        send_headers(resp_tx, stream_id, hdrs, false).await;
        let mut fin_sent = false;
        while let Some(chunk) = stream
            .read_chunk()
            .await
            .map_err(|_| (500, "Response File Read Failed"))?
        {
            let last = stream.is_complete();
            send_body(resp_tx, stream_id, Bytes::from(chunk), last).await;
            fin_sent = last;
        }
        if !fin_sent {
            send_body(resp_tx, stream_id, Bytes::new(), true).await;
        }
        driver.finish_hit().await;
        return Ok(());
    }

    if bodiless {
        send_headers(resp_tx, stream_id, hdrs, true).await;
        driver.finish_hit().await;
        return Ok(());
    }

    send_headers(resp_tx, stream_id, hdrs, false).await;

    if let Some(replacement) = &intercept_replacement {
        send_body(
            resp_tx,
            stream_id,
            Bytes::from(replacement.body.clone()),
            false,
        )
        .await;
        driver.finish_hit().await;
        finish_h3_response(resp_tx, stream_id, H3BodyCompletion::Complete, None).await;
        return Ok(());
    }

    let mut clean = true;
    let use_seek_single = range_plan.single_range().is_some() && driver.can_seek_hit();
    let use_seek_multi = range_plan.is_multipart() && driver.can_seek_hit_multipart();
    if use_seek_single && let Some(range) = range_plan.single_range().cloned() {
        if let Err(error) = driver.seek_hit(&range) {
            tracing::error!("❌ H3 cache hit single-range seek failed: {error}");
            clean = false;
        } else {
            range_plan.clear_after_single_seek();
        }
    }

    if clean && use_seek_multi {
        while let Some(range) = range_plan.next_multipart_range() {
            if let Some(part_hdr) = range_plan.multipart_header_for(&range) {
                send_body(resp_tx, stream_id, part_hdr, false).await;
            }
            if let Err(error) = driver.seek_hit_multipart(&range) {
                tracing::error!("❌ H3 cache hit multipart seek failed: {error}");
                clean = false;
                break;
            }
            loop {
                if request_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                    clean = false;
                    break;
                }
                match driver.read_hit_chunk().await {
                    Ok(Some(chunk)) => send_body(resp_tx, stream_id, chunk, false).await,
                    Ok(None) => break,
                    Err(error) => {
                        tracing::error!("❌ H3 cache hit read failed: {error}");
                        clean = false;
                        break;
                    }
                }
            }
            if !clean || !range_plan.should_seek_multipart_again() {
                break;
            }
        }
        if clean && let Some(footer) = range_plan.finish() {
            send_body(resp_tx, stream_id, footer, false).await;
        }
    } else if clean {
        loop {
            if request_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                clean = false;
                break;
            }
            match driver.read_hit_chunk().await {
                Ok(Some(chunk)) => {
                    let Some(bytes) = range_plan.filter_chunk(chunk) else {
                        continue;
                    };
                    match transform_h3_chunk(&mut rewriter, &mut encoder, Some(bytes), false) {
                        Ok(Some(out)) => send_body(resp_tx, stream_id, out, false).await,
                        Ok(None) => {}
                        Err((_, msg)) => {
                            tracing::warn!("🚫 {msg}");
                            clean = false;
                            break;
                        }
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    tracing::error!("❌ H3 cache hit read failed: {error}");
                    clean = false;
                    break;
                }
            }
        }
        if clean && let Some(footer) = range_plan.finish() {
            match transform_h3_chunk(&mut rewriter, &mut encoder, Some(footer), false) {
                Ok(Some(bytes)) => send_body(resp_tx, stream_id, bytes, false).await,
                Ok(None) => {}
                Err((_, msg)) => {
                    tracing::warn!("🚫 H3 cache hit range footer transform failed: {msg}");
                    clean = false;
                }
            }
        }
        if clean && (rewriter.is_some() || encoder.is_some()) {
            match transform_h3_chunk(&mut rewriter, &mut encoder, None, true) {
                Ok(Some(tail)) => send_body(resp_tx, stream_id, tail, false).await,
                Ok(None) => {}
                Err((_, msg)) => {
                    tracing::warn!("🚫 H3 cache hit compression/rewrite trailer failed: {msg}");
                    clean = false;
                }
            }
        }
    }

    driver.finish_hit().await;
    let completion = if clean {
        H3BodyCompletion::Complete
    } else {
        H3BodyCompletion::Truncated
    };
    finish_h3_response(resp_tx, stream_id, completion, None).await;
    Ok(())
}
