// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🗄️ What the response cache may store, and for how long.
//!
//! Both the H1/H2 proxy (`server.rs`) and the HTTP/3 path (`h3_cache.rs`) share
//! this response cache as a single store: one stored response is replayed to
//! every later visitor across transports. The rules here decide which requests
//! may consult the cache, which upstream responses are safe to share, how long
//! each stays fresh, and which request fields participate in `Vary` variance.

use std::time::{Duration, Instant};

use http::StatusCode;
use pingora_cache::cache_control::{CacheControl, InterpretCacheControl};
use pingora_cache::filters::{self, calculate_expires_header_time};
use pingora_cache::key::HashBinary;
use pingora_cache::meta::CacheMetaDefaults;
use pingora_cache::{CacheMeta, NoCacheReason, RespCacheable};
use pingora_http::ResponseHeader;

use crate::server::is_streaming_content_type;

/// 🚫 Recognizes only cache-bypass directives, across every field line, without
/// mistaking an extension name or a directive value for a request to bypass.
pub(crate) fn request_cache_control_bypasses_cache(headers: &http::HeaderMap) -> bool {
    headers
        .get_all(http::header::CACHE_CONTROL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|directive| {
            let name = directive
                .split_once('=')
                .map_or(directive, |(name, _)| name);
            let name = name.trim();
            name.eq_ignore_ascii_case("no-store") || name.eq_ignore_ascii_case("no-cache")
        })
}

/// 🔎 Reports whether a shared copy of this request's response is meaningful.
///
/// `Authorization` and `Cookie` both mean "this answer is for this caller",
/// and a cache keyed only on the URL cannot tell two callers apart. Storing
/// such a response is how a proxy serves one person's account page to the
/// next visitor. RFC 9111 §3.5 allows caching authorized responses under
/// narrow conditions; none of them are implemented yet, so both are
/// refused outright.
pub(crate) fn request_may_be_served_from_cache(
    method: &http::Method,
    headers: &http::HeaderMap,
) -> bool {
    if !matches!(method, &http::Method::GET | &http::Method::HEAD) {
        return false;
    }
    if headers.contains_key("authorization") || headers.contains_key("cookie") {
        return false;
    }
    // 🔌 A protocol upgrade is a `GET`, so the method check above lets it
    // through. What follows is a live tunnel, not a document — there is
    // nothing to store and a replayed handshake is not a connection.
    //
    // A `101` is already absent from the status defaults, so nothing would
    // be stored anyway. This is stated rather than left implied: relying on
    // a table entry's absence means the protection disappears the day
    // somebody adds one, and nothing would say so.
    if crate::http_policy::is_websocket_upgrade(headers) {
        return false;
    }
    // 🚫 A client asking to bypass the cache is asking the shared cache too.
    !request_cache_control_bypasses_cache(headers)
}

/// 🗄️ Decides whether an upstream response may be stored, shared by H1/H2 and H3.
///
/// Two stages: a short list of refusals this proxy owns, then RFC 9111's
/// freshness rules. Anything a shared copy could get wrong is refused
/// before the standard logic runs, because the cost of a wrong answer here
/// is not an error — it is the wrong bytes, served repeatedly, in silence.
pub(crate) fn decide_response_cacheability(
    response: &ResponseHeader,
    ttl_secs: u64,
    request_started: Option<Instant>,
    revalidation_headers: Option<&crate::cache_age::RevalidationHeaders>,
) -> RespCacheable {
    let corrected_response = revalidation_headers.map(|headers| headers.apply(response));
    let response = corrected_response.as_ref().unwrap_or(response);

    if let Some(reason) = uncacheable_response_reason(response) {
        return RespCacheable::Uncacheable(NoCacheReason::Custom(reason));
    }

    // 📜 Pingora applies storage restrictions and sanitizes private fields;
    // RFC 9111 age accounting below supplies the time already spent upstream.
    let cache_control = CacheControl::from_resp_headers(response);
    if strips_vary(cache_control.as_ref()) {
        return RespCacheable::Uncacheable(NoCacheReason::Custom(
            "origin keeps Vary out of the stored copy",
        ));
    }
    let decision = filters::resp_cacheable(
        cache_control.as_ref(),
        response.clone(),
        // 🛡️ Requests carrying credentials never reach here: they are
        // refused before the cache is enabled at all.
        false,
        cache_defaults(),
    );

    // ⏳ The route's `ttl` is a fallback, not an override — the same shape
    // as nginx's `proxy_cache_valid`. An origin that states its own
    // lifetime knows more about its content than the proxy config does,
    // so it wins; the route only answers for responses that say nothing.
    //
    // 🔐 Age correction retains Pingora's sanitized stored headers. Raw
    // clock fields must not restore fields stripped by private or no-cache.
    let RespCacheable::Cacheable(meta) = decision else {
        return decision;
    };
    let delay = request_started.map_or(Duration::ZERO, |started| started.elapsed());
    match origin_freshness(cache_control.as_ref(), response) {
        OriginFreshness::Stated => {
            let lifetime = Duration::from_secs(meta.fresh_sec());
            return crate::cache_age::account(
                meta,
                response,
                cache_control.as_ref(),
                lifetime,
                delay,
            );
        }
        OriginFreshness::StaleOnArrival => {
            // 🔁 One second in the past is how Pingora itself stores a
            // response that must be revalidated before every reuse.
            tracing::debug!(
                status = response.status.as_u16(),
                "🔁 origin sent conflicting Expires; stored stale, route ttl not applied"
            );
            return crate::cache_age::account(
                meta,
                response,
                cache_control.as_ref(),
                Duration::ZERO,
                delay,
            );
        }
        OriginFreshness::Silent => {}
    }

    // 🚫 Pingora only reaches here through `cache_defaults`, which lists the
    // same statuses, so `None` means the two tables drifted apart. Refusing
    // is the safe answer to that: nothing is stored for longer than meant.
    let Some(fresh_for) = heuristic_lifetime(response.status, Duration::from_secs(ttl_secs)) else {
        return RespCacheable::Uncacheable(NoCacheReason::Custom("no lifetime for this status"));
    };
    crate::cache_age::account(meta, response, cache_control.as_ref(), fresh_for, delay)
}

/// 🎯 Builds the variance key from the request fields `Vary` names, and from
/// the upstream a placeholder dial resolved to.
///
/// Without this a response that differs by request header is stored under a
/// key that cannot tell the variants apart, and the first one stored is
/// served to everyone. `Vary: *` is handled earlier by refusing to store at
/// all, since it means "no two requests are interchangeable".
pub(crate) fn compute_variance(
    meta: &CacheMeta,
    request_headers: &http::HeaderMap,
    cache_upstream: Option<HashBinary>,
) -> Option<HashBinary> {
    let vary = crate::cache_vary::variance(meta.headers(), request_headers);
    match cache_upstream {
        None => vary,
        Some(upstream) => Some(crate::cache_key::with_variance(&upstream, vary)),
    }
}

/// 🩹 How long a not-found stays stored when the origin says nothing.
///
/// A shock absorber, not a cache of failure: long enough that a stampede of
/// clients asking for a missing page reaches the origin once, short enough
/// that publishing the page is visible almost at once.
const NEGATIVE_LIFETIME: Duration = Duration::from_secs(10);

/// 🗄️ Tells Pingora which statuses may be stored without an origin lifetime.
///
/// Only whether an entry exists matters here; the durations are replaced by
/// [`heuristic_lifetime`], which also knows the route's `ttl`. Both must list
/// the same statuses, which is why the numbers come from the same place.
///
/// A status absent from this table is stored only when the origin states a
/// lifetime for it. Server errors are absent on purpose (RFC 9111 §4.2.2
/// allows heuristic freshness only for heuristically cacheable statuses):
/// holding an unannounced 503 would pin one upstream hiccup in the cache.
pub(crate) fn cache_defaults() -> &'static CacheMetaDefaults {
    static DEFAULTS: CacheMetaDefaults = CacheMetaDefaults::new(
        |status| match status.as_u16() {
            // 📄 A placeholder: `heuristic_lifetime` substitutes the route's `ttl`.
            200 => Some(Duration::from_secs(60)),
            404 | 410 => Some(NEGATIVE_LIFETIME),
            _ => None,
        },
        0,
        0,
    );
    &DEFAULTS
}

/// ⏳ How long a response stays fresh when the origin stated no lifetime.
///
/// The route's `ttl` is the operator's answer for successful content, so a
/// 200 lives exactly that long. A not-found keeps its short negative lifetime,
/// capped by the `ttl` so a route asking for one second never holds anything
/// for ten. Every other status gets `None`: the origin did not say, and
/// guessing is how a 503 used to be stored for the route's whole `ttl`.
pub(crate) fn heuristic_lifetime(status: StatusCode, route_ttl: Duration) -> Option<Duration> {
    match status.as_u16() {
        200 => Some(route_ttl),
        404 | 410 => Some(NEGATIVE_LIFETIME.min(route_ttl)),
        _ => None,
    }
}

/// 🚫 Names the reason a response must not be stored, or `None` if it may be.
///
/// Deliberately a small, explicit list rather than full RFC 9111 evaluation.
/// Each entry answers "would a shared copy of this be wrong or useless?", and
/// anything not understood is refused by the caller's status check rather than
/// guessed at.
pub(crate) fn uncacheable_response_reason(response: &ResponseHeader) -> Option<&'static str> {
    // 🚫 The status decides first, before any freshness directive is read.
    // Pingora's `resp_cacheable` never looks at the status: one
    // `Cache-Control: max-age=300` on a 429 was enough to store the "too many
    // requests" page and replay it to every visitor for five minutes, turning
    // one rate-limited moment into a site-wide outage. RFC 6585 says 428, 429,
    // 431 and 511 "MUST NOT be stored by a cache", whatever they claim about
    // their own freshness.
    if !status_may_be_stored(response.status.as_u16()) {
        return Some("status is never stored");
    }

    // 🍪 A response that sets a cookie is establishing per-client state. Storing
    // it hands the same cookie to everyone who follows. RFC 9111 permits a
    // shared cache to store it; doing so safely means stripping the field, and
    // a cache that silently edits responses is worse than one that declines.
    if response.headers.contains_key("set-cookie") {
        return Some("response sets a cookie");
    }

    // 🌊 A streaming media type is consumed as it arrives and never ends on a
    // useful boundary. Storing it means holding the whole thing in memory —
    // the exact shape of the bug this project shipped twice, once for static
    // gzip and once for reverse-proxy SSE.
    if response
        .headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .is_some_and(is_streaming_content_type)
    {
        return Some("response is a stream");
    }

    // 🔀 Every Vary line must be understood before reuse can be safe.
    if let Some(reason) = crate::cache_vary::names(&response.headers).find_map(Result::err) {
        return Some(reason);
    }

    // 🗜️ An origin that encoded the body itself produced one specific coding.
    // Serving that stored copy to a client which did not ask for it hands over
    // bytes it cannot decode, and the cache key alone cannot tell them apart —
    // only a `Vary: Accept-Encoding` from the origin makes the variants
    // distinguishable. Our own compression is not affected: it runs after the
    // cache stores the original, so every client is encoded on the way out.
    if response.headers.contains_key("content-encoding")
        && !response
            .headers
            .get_all("vary")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|value| {
                value
                    .split(',')
                    .any(|name| name.trim().eq_ignore_ascii_case("accept-encoding"))
            })
    {
        return Some("origin-encoded response without Vary: Accept-Encoding");
    }

    None
}

/// 🛡️ Lists the statuses this cache may store at all.
///
/// An allowlist rather than a list of forbidden codes, because the dangerous
/// statuses are the ones nobody thought of: a new code added to the protocol,
/// or an origin inventing one, should be refused until someone decides what a
/// shared copy of it means. The list is RFC 9110 §15.1's heuristically
/// cacheable codes, plus the temporary redirects and gateway errors that may
/// be stored when the origin states a lifetime for them.
///
/// 🧩 206 is absent on purpose: this cache does not assemble ranges, so a
/// stored fragment would be served as if it were the whole body. So are 428,
/// 429, 431 and 511 (RFC 6585 forbids storing them) and every 1xx.
fn status_may_be_stored(status: u16) -> bool {
    matches!(
        status,
        200 | 203
            | 204
            | 300
            | 301
            | 302
            | 307
            | 308
            | 404
            | 405
            | 410
            | 414
            | 500
            | 501
            | 502
            | 503
            | 504
    )
}

/// 🔀 Reports whether the origin asked for `Vary` itself to be left out of the
/// stored copy, with `private="Vary"` or `no-cache="Vary"`.
///
/// Such a response is never stored. The stripped copy is what the variance key
/// is computed from, so a stored entry without its `Vary` field cannot tell two
/// requests apart: the first account's page was served to the next account.
/// Keeping `Vary` anyway would ignore the origin, and an origin that hides its
/// own variance from caches is not offering a response it is safe to share.
pub(crate) fn strips_vary(cache_control: Option<&CacheControl>) -> bool {
    let Some(cache_control) = cache_control else {
        return false;
    };
    cache_control
        .private_field_names()
        .into_iter()
        .flatten()
        .chain(cache_control.no_cache_field_names().into_iter().flatten())
        .any(|name| name.eq_ignore_ascii_case(b"vary"))
}

/// ⏳ What the origin's own headers say about how long a response stays fresh.
pub(crate) enum OriginFreshness {
    /// 📜 The origin gave a lifetime Pingora could use, so Pingora's answer
    /// stands and the route's `ttl` does not apply.
    Stated,
    /// 🔁 The origin gave conflicting expiry times. Stored, but stale on arrival,
    /// so every reuse is revalidated first.
    StaleOnArrival,
    /// 🤐 The origin gave nothing usable, so the route's `ttl` answers.
    Silent,
}

/// ⏳ Classifies the origin's freshness headers the way Pingora read them.
///
/// The question is whether there is a *usable* expiration time, not whether a
/// field is present (RFC 9111 §4.2.2 speaks of "an explicit expiration time").
/// Asking about presence meant `max-age=abc` counted as stated: the route's
/// `ttl` was set aside, Pingora could not parse the value either, and the
/// response quietly lived the 60-second placeholder instead of what the
/// operator configured.
///
/// So this mirrors Pingora's own order in `calculate_fresh_until`
/// (pingora-cache 0.9.0, `filters.rs`): a parseable `s-maxage` or `max-age`, or
/// `no-cache`, first; then a single `Expires`, where an unparseable date means
/// "already expired" as RFC 9111 §5.3 requires. Whenever this answers
/// `Stated`, Pingora's lifetime came from the origin rather than the defaults.
///
/// 📌 Two `Expires` lines are the one case RFC 9111 §4.2.1 leaves open: use
/// the first, or treat the response as stale. Pingora discards both, which
/// would fall through to a default neither answer allows. Stale is chosen
/// here, because an origin contradicting itself about expiry is safer
/// rechecked than trusted.
///
/// `Age` alone does not count: it says how long a response has already been
/// held, not how long it remains valid.
pub(crate) fn origin_freshness(
    cache_control: Option<&CacheControl>,
    response: &ResponseHeader,
) -> OriginFreshness {
    if cache_control.is_some_and(|cache_control| cache_control.fresh_duration().is_some())
        || calculate_expires_header_time(response).is_some()
    {
        return OriginFreshness::Stated;
    }
    if response.headers.get_all("expires").iter().nth(1).is_some() {
        return OriginFreshness::StaleOnArrival;
    }
    OriginFreshness::Silent
}
