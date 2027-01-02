// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, Method};
use pingclair_core::config::{
    ConfigText, HandlerConfig, LogAppendConfig, ResponseHandlerConfig, ResponseMatcher,
};
use pingora_core::Result as PingoraResult;
use pingora_http::RequestHeader;
use pingora_http::ResponseHeader;
use regex::Regex;

// 🧭 `TRACE` and `Max-Forwards` hop decisions, shared by every transport.
mod max_forwards;
pub(crate) use max_forwards::{
    ALLOWED_METHODS, LocalHopAnswer, forwarded_max_forwards, local_hop_answer,
};

// 🍪 Folding several `Cookie` field lines into one cookie-string.
mod cookies;
pub(crate) use cookies::CookieFold;

// 🔐 `Strict-Transport-Security` only on encrypted responses, on every transport.
mod strict_transport;
pub(crate) use strict_transport::StrictTransport;

/// 🚨 An explicit status wins; an omitted one keeps the active error or answers 200.
pub(crate) fn respond_status(status: Option<u16>, error_status: Option<u16>) -> u16 {
    status.or(error_status).unwrap_or(200)
}

/// 🛡️ Parses a resolved `Location` header value for `redir` without panicking.
///
/// Rejects C0 control bytes (including CR, LF, NUL, and HTAB) and DEL before
/// delegating to [`http::HeaderValue::from_str`], so every transport rejects
/// malformed targets with the same error instead of aborting or sending a
/// headerless redirect.
pub(crate) fn validated_redirect_location(location: &str) -> Option<http::HeaderValue> {
    if location.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return None;
    }
    http::HeaderValue::from_str(location).ok()
}

// MARK: - Byte Pacing

/// 🚦 Paces a byte stream against one cumulative, allocation-free rate budget.
///
/// Both HTTP/1.1 + HTTP/2 (`server.rs`) and HTTP/3 (`quic.rs`) pace uploads
/// and downloads without retaining body chunks by tracking only the target
/// rate, cumulative bytes observed, and the stream start timestamp.
pub(crate) struct BytePacer {
    rate: u64,
    bytes: u64,
    started: Instant,
}

impl BytePacer {
    pub(crate) fn new(rate: u64) -> Self {
        Self {
            rate,
            bytes: 0,
            started: Instant::now(),
        }
    }

    pub(crate) fn delay_for(&mut self, bytes: usize) -> Option<Duration> {
        self.bytes = self.bytes.saturating_add(bytes as u64);
        Duration::from_secs_f64(self.bytes as f64 / self.rate as f64)
            .checked_sub(self.started.elapsed())
    }
}

/// 🧰 Request-scoped variables set by `vars` handlers and read by
/// `{http.vars.*}` placeholders and the `vars` matcher.
///
/// Both transports carry one of these (H1/H2 on the request context, H3
/// threaded through planning), so a value set by middleware is visible to
/// every later placeholder on the same request regardless of protocol.
#[derive(Debug, Clone, Default)]
pub struct RequestVars {
    values: BTreeMap<String, String>,
    /// 🔇 `log_append` fields, resolved when the access record is built.
    log_appends: Vec<LogAppendConfig>,
    /// 🏷️ `log_name` overrides for this request.
    log_names: Vec<String>,
    /// 🔌 The connection's immediate peer, which `{remote_host}`,
    /// `{remote_port}` and `{remote}` report. It rides here because every
    /// placeholder expansion already receives this struct on both transports,
    /// and a `SocketAddr` is copied in place rather than formatted up front, so
    /// a request that never names these placeholders pays nothing for them.
    remote: Option<std::net::SocketAddr>,
    /// 🌍 Precompiled site-level `geoip2_vars` readers, bound lazily per request.
    geoip2_compiled: Option<Arc<pingclair_core::geoip::CompiledGeoip2Vars>>,
    /// 🌐 Client or peer IP selected by `Geoip2VarsMode`.
    geoip2_lookup_ip: Option<IpAddr>,
    /// ⚡ Single per-request memoized `{geoip2.*}` lookup result.
    geoip2_resolved: OnceLock<pingclair_core::geoip::Geoip2Placeholders>,
    /// 🔐 Verified JWT claims attached after `jwt` passes; kept out of
    /// `values` so `Debug` output remains redacted via `JwtClaims`.
    auth_claims: Option<Arc<pingclair_tls::jwt::JwtClaims>>,
    /// 🔬 `trace` inspectors armed for this request on H3.
    traces: Vec<pingclair_core::config::TraceConfig>,
    /// 🌊 `replace` plans armed for this request on H3 (#360).
    response_replaces: Vec<Arc<crate::response_replace::CompiledResponseReplace>>,
    /// 🔢 `replace_status` plans armed for this request on H3 (#360).
    status_replaces: Vec<Arc<crate::response_replace::CompiledStatusReplace>>,
    /// 🗺️ Destination names written by `map`, exposed via bare `{name}`
    /// placeholders without shadowing built-ins or exposing internal keys (#435).
    map_destinations: BTreeSet<String>,
}

impl RequestVars {
    /// 🔌 Records the immediate peer once per request, before any handler
    /// expands a placeholder.
    pub(crate) fn set_remote(&mut self, remote: std::net::SocketAddr) {
        self.remote = Some(remote);
    }

    /// 🔌 The immediate peer, or `None` when the connection has no IP
    /// address (a Unix socket) or nothing recorded one.
    pub(crate) fn remote(&self) -> Option<std::net::SocketAddr> {
        self.remote
    }

    /// 🧩 Sets one variable, replacing any value an earlier rule wrote.
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.values.insert(name.into(), value.into());
    }

    /// 🗺️ Sets a `map` destination variable so both `{http.vars.<name>}` and
    /// Caddy's bare `{<name>}` shorthand resolve to it (#435).
    pub(crate) fn set_map_var(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        self.values.insert(name.clone(), value.into());
        self.map_destinations.insert(name);
    }

    /// 🔎 Reads a `map` destination variable by its bare shorthand name (#435).
    pub(crate) fn map_var(&self, name: &str) -> Option<&str> {
        if self.map_destinations.contains(name) {
            self.values.get(name).map(String::as_str)
        } else {
            None
        }
    }

    /// 🔎 Reads one variable, or `None` when nothing set it.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    /// 🔎 The whole map, for matcher evaluation and placeholder expansion.
    pub fn as_map(&self) -> &BTreeMap<String, String> {
        &self.values
    }

    /// 🔧 Mutable access for matcher evaluation, which writes regexp
    /// captures into the same request-scoped state.
    pub(crate) fn values_mut(&mut self) -> &mut BTreeMap<String, String> {
        &mut self.values
    }

    /// 🔐 Records verified JWT claims for `{http.auth.claims.*}` lookups and
    /// `{http.auth.user.id}` fallback without copying PII into `values`.
    pub(crate) fn set_auth_claims(&mut self, claims: Arc<pingclair_tls::jwt::JwtClaims>) {
        self.auth_claims = Some(claims);
    }

    /// 🔐 Looks up one flattened JWT claim by name.
    pub(crate) fn auth_claim(&self, name: &str) -> Option<&str> {
        self.auth_claims
            .as_deref()
            .and_then(|claims| claims.get(name))
    }

    /// 🎯 Splits disjoint mutable `vars` and immutable `auth_claims` borrows
    /// so [`pingclair_core::server::MatcherRequest`] can read both.
    pub(crate) fn matcher_parts(
        &mut self,
    ) -> (
        &mut BTreeMap<String, String>,
        Option<&pingclair_tls::jwt::JwtClaims>,
    ) {
        (&mut self.values, self.auth_claims.as_deref())
    }

    /// 🚨 Publishes the `{err.*}` values for the duration of an error route.
    ///
    /// Shared by both transports rather than written twice, because the values
    /// are the *error's*, not the protocol's: without this the H1/H2 and H3
    /// error pages would disagree about which status they are describing.
    ///
    /// 📌 The status text is always present; the message is whatever was
    /// raised, which is `""` when nothing was. `{err.message}` does **not**
    /// fall back to the status text, despite upstream's `WithError` appearing
    /// to say so: that fallback fires only when `handlerErr.Err` is nil, and
    /// the `error` directive never leaves it nil — it wraps its argument with
    /// `fmt.Errorf("%s", …)` unconditionally
    /// (`modules/caddyhttp/staticerror.go` at `ff6da121`), so `error 404`
    /// answers `{err.message}` with the empty string. Measured against Caddy
    /// v2.11.4, which prints `err=404 text=Not Found msg=`.
    pub fn set_error(&mut self, status: u16, message: Option<&str>) {
        let status_text = http::StatusCode::from_u16(status)
            .ok()
            .and_then(|code| code.canonical_reason())
            .unwrap_or("");
        self.set("err.status_code", status.to_string());
        self.set("err.status_text", status_text.to_string());
        self.set("err.message", message.unwrap_or("").to_string());
    }

    /// 🔇 Records one access-log field append for the final record.
    pub(crate) fn append_log_field(&mut self, config: LogAppendConfig) {
        self.log_appends.push(config);
    }

    /// 🔇 The configured appends, in handler order.
    pub(crate) fn log_appends(&self) -> &[LogAppendConfig] {
        &self.log_appends
    }

    /// 🏷️ Replaces the request's named-logger selection.
    pub(crate) fn set_log_names(&mut self, names: &[String]) {
        self.log_names.clear();
        self.log_names.extend(names.iter().cloned());
    }

    /// 🏷️ The selected named loggers, if any.
    pub(crate) fn log_names(&self) -> &[String] {
        &self.log_names
    }

    /// 🔬 Arms one `trace` inspector on this request.
    pub(crate) fn arm_trace(&mut self, config: &pingclair_core::config::TraceConfig) {
        self.traces.push(config.clone());
    }

    /// 🔬 Returns all `trace` inspectors armed for this request.
    pub(crate) fn traces(&self) -> &[pingclair_core::config::TraceConfig] {
        &self.traces
    }

    /// 🌊 Arms a streaming `replace` plan on this H3 request (#360).
    pub(crate) fn arm_response_replace(
        &mut self,
        plan: Arc<crate::response_replace::CompiledResponseReplace>,
    ) {
        self.response_replaces.push(plan);
    }

    /// 🌊 Active `replace` plans for this H3 request (#360).
    pub(crate) fn response_replaces(
        &self,
    ) -> &[Arc<crate::response_replace::CompiledResponseReplace>] {
        &self.response_replaces
    }

    /// 🔢 Arms a `replace_status` plan on this H3 request (#360).
    pub(crate) fn arm_status_replace(
        &mut self,
        plan: Arc<crate::response_replace::CompiledStatusReplace>,
    ) {
        self.status_replaces.push(plan);
    }

    /// 🔢 Active `replace_status` plans for this H3 request (#360).
    pub(crate) fn status_replaces(&self) -> &[Arc<crate::response_replace::CompiledStatusReplace>] {
        &self.status_replaces
    }

    /// 🧹 Clears route-level body-rewrite state when entering an error route (#360).
    pub(crate) fn clear_response_replacements(&mut self) {
        self.response_replaces.clear();
        self.status_replaces.clear();
    }

    /// 🌍 Binds compiled `geoip2_vars` readers and lookup IP without performing I/O.
    pub fn configure_geoip2(
        &mut self,
        compiled: Option<Arc<pingclair_core::geoip::CompiledGeoip2Vars>>,
        mode: pingclair_core::config::Geoip2VarsMode,
        peer_ip: IpAddr,
        verified_client_ip: IpAddr,
    ) {
        let lookup_ip = match mode {
            pingclair_core::config::Geoip2VarsMode::TrustedProxies => verified_client_ip,
            pingclair_core::config::Geoip2VarsMode::Strict => peer_ip,
        };
        self.geoip2_compiled = compiled;
        self.geoip2_lookup_ip = Some(lookup_ip);
        self.geoip2_resolved = OnceLock::new();
    }

    /// 🔍 Lazily resolves a `{geoip2.<field>}` placeholder via the cached lookup.
    #[must_use]
    pub fn resolve_geoip2(&self, placeholder: &str) -> &str {
        let (Some(compiled), Some(ip)) = (&self.geoip2_compiled, self.geoip2_lookup_ip) else {
            return "";
        };
        let resolved = self.geoip2_resolved.get_or_init(|| compiled.lookup(ip));
        resolved.get(placeholder)
    }

    /// 🧩 Materializes only matcher-referenced `geoip2.*` variables into `values`.
    pub(crate) fn populate_geoip2_keys(&mut self, keys: &[String]) {
        if keys.is_empty() || self.geoip2_compiled.is_none() {
            return;
        }
        for key in keys {
            let value = self.resolve_geoip2(key).to_string();
            self.values.insert(key.clone(), value);
        }
    }
}

// MARK: - Response Interception

/// 🧭 A replacement response decided by `handle_response`, emitted to the
/// client exactly once; the upstream body is then drained chunk by chunk and
/// discarded, so memory stays bounded by this static body.
pub struct InterceptedResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// 🧭 What a matched `handle_response` entry wants done with the response.
pub struct ResponseInterception {
    /// Status replacement for a passthrough response (`replace_status`,
    /// `copy_response <status>`).
    pub passthrough_status: Option<u16>,
    /// Header names to remove from the passthrough response.
    pub header_remove: Vec<String>,
    /// Header values to set on the passthrough response (templates may still
    /// contain placeholders; the transport resolves them).
    pub header_set: Vec<(String, String)>,
    /// Full replacement response when a terminal handler replaced it.
    pub replacement: Option<InterceptedResponse>,
    /// 🧭 Rewrite template a response subroute wants applied to the request
    /// before its `file_server` runs.
    pub request_rewrite: Option<String>,
    /// 📂 A response subroute that ends in `file_server`; the caller serves
    /// the rewritten request path from this root.
    pub file_server: Option<ResponseFileServer>,
}

/// 📂 The file server a response subroute asked for.
///
/// 📌 `Hash`/`Eq` so this can key the built server: every field here decides
/// what `FileServer::new` produces, so two responses asking for the same one
/// can share it instead of each building its own.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResponseFileServer {
    /// Document root; `"."` means read `{http.vars.root}` at request time.
    pub root: String,
    /// Index files tried for a directory path.
    pub index: Vec<String>,
    /// Whether directory listings were requested.
    pub browse: bool,
    /// Optional listing-entry ceiling.
    pub browse_limit: Option<usize>,
    /// Whether compression metadata should be announced.
    pub compress: bool,
    /// 🗂️ Named filesystem backend selected for this file server.
    pub fs: Option<String>,
}

/// 🧭 Evaluates the ordered `handle_response` entries against one upstream
/// response, returning the first match's outcome.
///
/// The decision is made from the response header alone — status and headers —
/// never from the body, which is the property that keeps this streaming-safe.
///
/// 💬 This stage has no request to resolve typed text against, so shared
/// validation refuses a compiled segment list anywhere inside an `Intercept`
/// entry; the reads below go through `as_static_str` on that invariant.
pub fn evaluate_response_handlers(
    handlers: &[ResponseHandlerConfig],
    status: u16,
    upstream_headers: &HeaderMap,
    request_vars: &mut RequestVars,
) -> Option<ResponseInterception> {
    let entry = handlers.iter().find(|entry| {
        entry
            .matcher
            .as_ref()
            .is_none_or(|matcher| response_matcher_matches(matcher, status, upstream_headers))
    })?;

    // 🔢 `replace_status` is the status-only shorthand: change the code and
    // keep streaming the body untouched.
    if let Some(status_code) = &entry.status_code {
        let code = status_code.parse::<u16>().unwrap_or(status);
        return Some(ResponseInterception {
            passthrough_status: (code != status).then_some(code),
            header_remove: Vec::new(),
            header_set: Vec::new(),
            replacement: None,
            request_rewrite: None,
            file_server: None,
        });
    }

    let mut outcome = ResponseInterception {
        passthrough_status: None,
        header_remove: Vec::new(),
        header_set: Vec::new(),
        replacement: None,
        request_rewrite: None,
        file_server: None,
    };
    let mut copied: Vec<(String, String)> = Vec::new();
    for handler in &entry.handlers {
        match handler {
            HandlerConfig::Headers {
                set,
                add,
                remove,
                // 🔁 A response subroute collects flat name/value edits for the
                // caller to apply; a replacement needs the compiled pattern
                // table, which this evaluation does not carry, and `?` needs the
                // finished response to look at.
                replace: _,
                default_set: _,
                // 🧭 A gated block is skipped here for the same reason the two
                // other unread fields are: the gate is evaluated against the
                // finished response, which this pass does not have.
                require: _,
            } => {
                for (name, value) in set {
                    outcome.header_set.push((
                        name.clone(),
                        value.as_static_str().unwrap_or_default().to_owned(),
                    ));
                }
                // 📋 The subroute surface collects name/value edits and its
                // consumers build a map from them, so a repeated `+Name` keeps
                // the meaning it had before multi-value adds (#276).
                for (name, values) in add {
                    for value in values {
                        outcome.header_set.push((
                            name.clone(),
                            value.as_static_str().unwrap_or_default().to_owned(),
                        ));
                    }
                }
                outcome.header_remove.extend(remove.iter().cloned());
            }
            // 🧭 A response subroute runs after the request is finished, so
            // editing the request or bounding its body has nothing left to act
            // on, and `abort` cannot take back a response already decided.
            // Named rather than left to a wildcard so a future handler variant
            // has to be thought about here instead of silently doing nothing.
            HandlerConfig::RequestHeaders { .. }
            | HandlerConfig::RequestBody { .. }
            | HandlerConfig::ResponseReplace(_)
            | HandlerConfig::ResponseStatusReplace(_)
            | HandlerConfig::Map(_)
            | HandlerConfig::LogAppend(_)
            | HandlerConfig::LogName { .. }
            | HandlerConfig::Abort => {}
            HandlerConfig::CopyResponseHeaders { include, exclude } => {
                copied = collect_copied_headers(upstream_headers, include, exclude);
            }
            HandlerConfig::Vars { values } => {
                for (name, value) in values {
                    request_vars.set(name.clone(), value.clone());
                }
            }
            HandlerConfig::Respond {
                status,
                body,
                headers,
            } => {
                let mut response_headers = BTreeMap::new();
                for (name, value) in copied.iter().chain(outcome.header_set.iter()) {
                    response_headers.insert(name.clone(), value.clone());
                }
                for (name, value) in headers {
                    response_headers.insert(name.clone(), value.clone());
                }
                remove_matching_btreemap_headers(&mut response_headers, &outcome.header_remove);
                outcome.replacement = Some(InterceptedResponse {
                    status: respond_status(*status, None),
                    headers: response_headers,
                    body: body
                        .as_ref()
                        .map(|text| text.as_static_str().unwrap_or_default().as_bytes().to_vec())
                        .unwrap_or_default(),
                });
            }
            HandlerConfig::Error { status, message } => {
                let body = message
                    .as_ref()
                    .map(|text| text.as_static_str().unwrap_or_default().to_owned())
                    .unwrap_or_else(|| {
                        http::StatusCode::from_u16(*status)
                            .ok()
                            .and_then(|code| code.canonical_reason().map(str::to_string))
                            .unwrap_or_default()
                    });
                outcome.replacement = Some(InterceptedResponse {
                    status: *status,
                    headers: outcome
                        .header_set
                        .iter()
                        .map(|(name, value)| (name.clone(), value.clone()))
                        .collect(),
                    body: body.into_bytes(),
                });
            }
            // 📊 Discards whatever the upstream said and answers with the
            // scrape instead. Reachable, if unusual: `handle_response` is where
            // an operator turns one upstream reply into another, and there is
            // no reason the replacement cannot be this server's own numbers.
            HandlerConfig::Metrics { .. } => {
                let mut response_headers: BTreeMap<String, String> = copied
                    .iter()
                    .chain(outcome.header_set.iter())
                    .map(|(name, value)| (name.clone(), value.clone()))
                    .collect();
                response_headers.insert(
                    "Content-Type".into(),
                    crate::metrics::SCRAPE_CONTENT_TYPE.into(),
                );
                remove_matching_btreemap_headers(&mut response_headers, &outcome.header_remove);
                outcome.replacement = Some(InterceptedResponse {
                    status: 200,
                    headers: response_headers,
                    body: crate::metrics::gather().into_bytes(),
                });
            }
            HandlerConfig::CopyResponse { status_code } => {
                outcome.passthrough_status = *status_code;
            }
            HandlerConfig::Rewrite {
                replace: Some(replace),
                ..
            } => {
                outcome.request_rewrite = Some(replace.clone());
            }
            HandlerConfig::FileServer {
                root,
                index,
                browse,
                browse_limit,
                compress,
                // 📄 A response subroute only reaches here from a bare
                // `file_server`, so the rest take their defaults; the fields
                // are named so a new one has to be decided rather than
                // inherited by a wildcard.
                precompressed: _,
                hide: _,
                status: _,
                pass_thru: _,
                canonical_uris: _,
                etag_file_extensions: _,
                negotiate: _,
                fs,
            } => {
                outcome.file_server = Some(ResponseFileServer {
                    root: root.clone(),
                    index: index.clone(),
                    browse: *browse,
                    browse_limit: *browse_limit,
                    compress: *compress,
                    fs: fs.clone(),
                });
            }
            // 🧭 Response-context handlers that do not make sense nested
            // here are skipped; the caller logs a warning when one appears.
            HandlerConfig::Intercept { .. }
            | HandlerConfig::ForwardAuth(_)
            | HandlerConfig::ReverseProxy(_)
            | HandlerConfig::Redirect { .. }
            | HandlerConfig::Rewrite { replace: None, .. }
            | HandlerConfig::Templates { .. }
            | HandlerConfig::LogSkip
            | HandlerConfig::BasicAuth { .. }
            | HandlerConfig::Jwt(_)
            | HandlerConfig::Trace(_)
            | HandlerConfig::RateLimit { .. }
            | HandlerConfig::Cors { .. }
            | HandlerConfig::AccessControl(_)
            | HandlerConfig::TryFiles { .. }
            | HandlerConfig::AcmeServer(_)
            | HandlerConfig::HandleErrors { .. }
            | HandlerConfig::FirstMatch { .. }
            | HandlerConfig::HandlePath { .. }
            | HandlerConfig::Pipeline { .. } => {}
        }
    }
    Some(outcome)
}

/// 🎯 Matches one response matcher against a Pingora response being finished.
///
/// The status is read from the response itself, not passed in: every caller
/// that applies a policy already holds this type, and a second copy of the
/// status travelling beside it would be a second answer to keep in step.
fn matches_finished_response(matcher: &ResponseMatcher, response: &ResponseHeader) -> bool {
    response_matcher_matches(matcher, response.status.as_u16(), &response.headers)
}

/// 🎯 Matches one response matcher against an upstream status and headers.
///
/// `pub(crate)` because HTTP/3 evaluates this same function against its own
/// response representation: two transports, one definition of what a response
/// matcher means.
pub(crate) fn response_matcher_matches(
    matcher: &ResponseMatcher,
    status: u16,
    headers: &HeaderMap,
) -> bool {
    let status_ok = matcher.status_codes.is_empty()
        || matcher.status_codes.contains(&status)
        || matcher.status_codes.contains(&(status / 100));
    let headers_ok = matcher.headers.iter().all(|(name, patterns)| {
        let values: Vec<&str> = headers
            .get_all(name)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect();
        !values.is_empty()
            && patterns.iter().any(|pattern| {
                values
                    .iter()
                    .any(|value| wildcard_header_match(pattern, value))
            })
    });
    status_ok && headers_ok
}

/// 🔍 Matches Caddy-style header patterns (`*`, `prefix*`, `*suffix`, `*sub*`, or exact).
///
/// Any other `*` layout (such as `a*b*c`, `*a*b*`, or `**`) fails closed by returning `false`.
fn wildcard_match_bytes(pattern: &[u8], value: &[u8], ignore_ascii_case: bool) -> bool {
    let eq = |a: &[u8], b: &[u8]| {
        if ignore_ascii_case {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    };
    if pattern == b"*" {
        return true;
    }
    if let Some(rest) = pattern.strip_prefix(b"*") {
        if let Some(sub) = rest.strip_suffix(b"*") {
            return !sub.is_empty()
                && !sub.contains(&b'*')
                && value.windows(sub.len()).any(|w| eq(w, sub));
        }
        return !rest.contains(&b'*')
            && value.len() >= rest.len()
            && eq(&value[value.len() - rest.len()..], rest);
    }
    if let Some(prefix) = pattern.strip_suffix(b"*") {
        return !prefix.contains(&b'*')
            && value.len() >= prefix.len()
            && eq(&value[..prefix.len()], prefix);
    }
    !pattern.contains(&b'*') && eq(pattern, value)
}

/// 🔍 Matches Caddy-style header value patterns (`*`, `prefix*`, `*suffix`, `*sub*`, or exact).
///
/// Any other `*` layout (such as `a*b*c`, `*a*b*`, or `**`) fails closed by returning `false`.
fn wildcard_header_match(pattern: &str, value: &str) -> bool {
    wildcard_match_bytes(pattern.as_bytes(), value.as_bytes(), false)
}

/// 🔍 Matches Caddy-style header name patterns ASCII case-insensitively.
///
/// Supports `*`, `prefix*`, `*suffix`, `*sub*`, and exact names; any other
/// wildcard layout fails closed by returning `false`.
pub(crate) fn header_name_matches_pattern(pattern: &str, name: &str) -> bool {
    wildcard_match_bytes(pattern.as_bytes(), name.as_bytes(), true)
}

/// 🧹 Reports whether a response-header deletion pattern removes `name`.
///
/// Pseudo-headers (`:`-prefixed) are never removed. Wildcard patterns also
/// preserve `Content-Length` and `Transfer-Encoding` so `header -*` and
/// `header_down -*` keep message framing valid across H1/H2/H3.
pub(crate) fn response_header_removed_by(pattern: &str, name: &[u8]) -> bool {
    if name.starts_with(b":") {
        return false;
    }
    if !pattern.contains('*') {
        return name.eq_ignore_ascii_case(pattern.as_bytes());
    }
    if name.eq_ignore_ascii_case(b"content-length")
        || name.eq_ignore_ascii_case(b"transfer-encoding")
    {
        return false;
    }
    wildcard_match_bytes(pattern.as_bytes(), name, true)
}

/// 🧹 Removes matching request headers, preserving framing fields on wildcards.
///
/// Wildcard patterns preserve `Host`, `Content-Length`, and
/// `Transfer-Encoding` so `header_up -*` matches Caddy's `net/http` behavior
/// without breaking outbound request framing.
pub(crate) fn remove_matching_request_headers(
    header: &mut pingora_http::RequestHeader,
    patterns: &[String],
) {
    for pattern in patterns {
        if !pattern.contains('*') {
            let _ = header.remove_header(pattern.as_str());
            continue;
        }
        let matched: Vec<http::header::HeaderName> = header
            .headers
            .keys()
            .filter(|name| {
                let lower = name.as_str();
                !matches!(lower, "host" | "content-length" | "transfer-encoding")
                    && header_name_matches_pattern(pattern, lower)
            })
            .cloned()
            .collect();
        for name in matched {
            let _ = header.remove_header(&name);
        }
    }
}

/// 🧹 Removes matching Pingora response headers using [`response_header_removed_by`].
pub(crate) fn remove_matching_response_headers(
    response: &mut ResponseHeader,
    patterns: &[impl AsRef<str>],
) {
    for pattern in patterns {
        let pattern = pattern.as_ref();
        if !pattern.contains('*') {
            let _ = response.remove_header(pattern);
            continue;
        }
        let matched: Vec<http::header::HeaderName> = response
            .headers
            .keys()
            .filter(|name| response_header_removed_by(pattern, name.as_str().as_bytes()))
            .cloned()
            .collect();
        for name in matched {
            let _ = response.remove_header(&name);
        }
    }
}

/// 🧹 Removes matching `http::HeaderMap` response headers using [`response_header_removed_by`].
pub(crate) fn remove_matching_header_map(headers: &mut HeaderMap, patterns: &[String]) {
    for pattern in patterns {
        if !pattern.contains('*') {
            headers.remove(pattern.as_str());
            continue;
        }
        let matched: Vec<http::header::HeaderName> = headers
            .keys()
            .filter(|name| response_header_removed_by(pattern, name.as_str().as_bytes()))
            .cloned()
            .collect();
        for name in matched {
            headers.remove(&name);
        }
    }
}

/// 🧹 Removes matching response headers from a `BTreeMap<String, String>`.
fn remove_matching_btreemap_headers(headers: &mut BTreeMap<String, String>, patterns: &[String]) {
    for pattern in patterns {
        headers.retain(|name, _| !response_header_removed_by(pattern, name.as_bytes()));
    }
}

/// 🧾 Collects the upstream headers a `copy_response_headers` entry wants on
/// the downstream response; `include` wins when both lists are present.
fn collect_copied_headers(
    headers: &HeaderMap,
    include: &[String],
    exclude: &[String],
) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(name, _)| {
            let name = name.as_str();
            if include.is_empty() {
                !exclude
                    .iter()
                    .any(|excluded| excluded.eq_ignore_ascii_case(name))
            } else {
                include
                    .iter()
                    .any(|included| included.eq_ignore_ascii_case(name))
            }
        })
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_string(), value.to_string()))
        })
        .collect()
}

#[cfg(test)]
mod response_interception_tests {
    use super::*;
    use pingclair_core::config::{ResponseHandlerConfig, ResponseMatcher};

    #[test]
    fn validated_redirect_location_rejects_control_bytes() {
        assert_eq!(
            validated_redirect_location("https://example.com/ok?next=1")
                .and_then(|v| v.to_str().ok().map(str::to_owned)),
            Some("https://example.com/ok?next=1".to_string())
        );
        for bad in [
            "https://example.com/\nX-Injected: yes",
            "https://example.com/\r\nX-Injected: yes",
            "https://example.com/\r",
            "https://example.com/\0",
            "https://example.com/\tfoo",
            "https://example.com/\x7f",
        ] {
            assert!(
                validated_redirect_location(bad).is_none(),
                "must reject {bad:?}"
            );
        }
    }

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(
                http::header::HeaderName::from_static(name),
                value.parse().unwrap(),
            );
        }
        map
    }

    fn status_matcher(codes: &[u16]) -> ResponseMatcher {
        ResponseMatcher {
            status_codes: codes.to_vec(),
            headers: BTreeMap::new(),
        }
    }

    #[test]
    fn status_classes_and_exact_codes_both_match() {
        let matcher = status_matcher(&[2, 401]);
        let empty = headers(&[]);
        assert!(response_matcher_matches(&matcher, 204, &empty));
        assert!(response_matcher_matches(&matcher, 401, &empty));
        assert!(!response_matcher_matches(&matcher, 500, &empty));
    }

    #[test]
    fn header_matchers_require_presence_and_pattern() {
        let matcher = ResponseMatcher {
            status_codes: vec![],
            headers: BTreeMap::from([("X-Retry".to_string(), vec!["*".to_string()])]),
        };
        assert!(response_matcher_matches(
            &matcher,
            500,
            &headers(&[("x-retry", "yes")])
        ));
        assert!(!response_matcher_matches(&matcher, 500, &headers(&[])));
    }

    #[test]
    fn wildcard_header_match_allows_only_supported_shapes() {
        // Exact match (no `*`).
        assert!(wildcard_header_match("exact", "exact"));
        assert!(!wildcard_header_match("exact", "exact2"));
        assert!(wildcard_header_match("", ""));
        assert!(!wildcard_header_match("", "x"));

        // `*` matches any value.
        assert!(wildcard_header_match("*", "anything"));
        assert!(wildcard_header_match("*", ""));

        // `prefix*`, `*suffix`, `*sub*`.
        assert!(wildcard_header_match("prefix*", "prefix-value"));
        assert!(!wildcard_header_match("prefix*", "x-prefix"));
        assert!(wildcard_header_match("*suffix", "value-suffix"));
        assert!(!wildcard_header_match("*suffix", "suffix-x"));
        assert!(wildcard_header_match("*sub*", "a-sub-b"));
        assert!(!wildcard_header_match("*sub*", "a-sb-b"));

        // Unsupported wildcard layouts fail closed.
        assert!(!wildcard_header_match("a*b*c", "axbyc"));
        assert!(!wildcard_header_match("*a*b*", "xaybz"));
        assert!(!wildcard_header_match("a*b", "axb"));
        assert!(!wildcard_header_match("a*b*", "axbc"));
        assert!(!wildcard_header_match("*a*b", "xayb"));
        assert!(!wildcard_header_match("**", "anything"));
    }

    #[test]
    fn wildcard_header_name_deletion_supports_caddy_shapes_and_preserves_framing() {
        assert!(header_name_matches_pattern("*", "x-secret-one"));
        assert!(header_name_matches_pattern("X-Secret-*", "x-secret-one"));
        assert!(header_name_matches_pattern("*-Secret", "x-my-secret"));
        assert!(header_name_matches_pattern("*Secret*", "x-my-secret-two"));
        assert!(header_name_matches_pattern("X-Exact", "x-exact"));
        assert!(!header_name_matches_pattern("X-Secret-*", "x-other-one"));
        assert!(!header_name_matches_pattern("**", "x-secret-one"));
        assert!(!header_name_matches_pattern("X*Mid*End", "x-mid-end"));
        assert!(!header_name_matches_pattern("X*End", "x-end"));

        // Pseudo-headers are never removed; framing headers survive wildcards
        // while remaining removable by exact name.
        assert!(!response_header_removed_by("*", b":status"));
        assert!(!response_header_removed_by(":*", b":method"));
        assert!(!response_header_removed_by("*", b"content-length"));
        assert!(!response_header_removed_by("Content-*", b"content-length"));
        assert!(!response_header_removed_by("*", b"transfer-encoding"));
        assert!(response_header_removed_by("Content-*", b"content-type"));
        assert!(response_header_removed_by(
            "Content-Length",
            b"content-length"
        ));

        let mut req = pingora_http::RequestHeader::build("POST", b"/upload", None).unwrap();
        req.insert_header("Host", "example.test").unwrap();
        req.insert_header("Content-Length", "12").unwrap();
        req.insert_header("Transfer-Encoding", "chunked").unwrap();
        req.insert_header("X-Up-Secret-One", "1").unwrap();
        req.insert_header("X-My-Secret", "2").unwrap();
        req.insert_header("X-Has-Secret-Mid", "3").unwrap();
        req.insert_header("X-Keep", "4").unwrap();
        remove_matching_request_headers(
            &mut req,
            &[
                "X-Up-Secret-*".to_string(),
                "*-Secret".to_string(),
                "*Secret*".to_string(),
                "X*K*p".to_string(),
            ],
        );
        assert!(req.headers.get("x-up-secret-one").is_none());
        assert!(req.headers.get("x-my-secret").is_none());
        assert!(req.headers.get("x-has-secret-mid").is_none());
        assert_eq!(req.headers.get("x-keep").unwrap(), "4");
        remove_matching_request_headers(&mut req, &["*".to_string()]);
        assert!(req.headers.get("x-keep").is_none());
        assert_eq!(req.headers.get("host").unwrap(), "example.test");
        assert_eq!(req.headers.get("content-length").unwrap(), "12");
        assert_eq!(req.headers.get("transfer-encoding").unwrap(), "chunked");
        remove_matching_request_headers(&mut req, &["Host".to_string()]);
        assert!(req.headers.get("host").is_none());

        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header("Content-Length", "5").unwrap();
        resp.insert_header("Content-Type", "text/plain").unwrap();
        resp.insert_header("X-Secret-One", "1").unwrap();
        resp.insert_header("X-Server-Tag", "2").unwrap();
        let mut policy = ResponseHeaderPolicy::default();
        policy.remove("*");
        assert!(policy.suppresses_server());
        assert!(policy.suppresses_via());
        let request_id = http::HeaderValue::from_static("req-1");
        policy
            .apply_pingora(&mut resp, &request_id, Some(http::Version::HTTP_11))
            .unwrap();
        assert!(resp.headers.get("x-secret-one").is_none());
        assert!(resp.headers.get("content-type").is_none());
        assert!(resp.headers.get("server").is_none());
        assert!(resp.headers.get("via").is_none());
        assert_eq!(resp.headers.get("content-length").unwrap(), "5");

        let mut map = BTreeMap::from([
            ("X-Secret-One".to_string(), "1".to_string()),
            ("Content-Type".to_string(), "text/plain".to_string()),
            ("Content-Length".to_string(), "5".to_string()),
        ]);
        remove_matching_btreemap_headers(&mut map, &["*".to_string()]);
        assert_eq!(
            map,
            BTreeMap::from([("Content-Length".to_string(), "5".to_string())])
        );

        let mut hmap = HeaderMap::new();
        hmap.insert("x-secret-one", "1".parse().unwrap());
        hmap.insert("content-length", "5".parse().unwrap());
        remove_matching_header_map(&mut hmap, &["X-Secret-*".to_string()]);
        assert!(hmap.get("x-secret-one").is_none());
        assert_eq!(hmap.get("content-length").unwrap(), "5");
    }

    #[test]
    fn replace_status_forwards_the_body_with_a_new_code() {
        let handlers = vec![ResponseHandlerConfig {
            matcher: Some(status_matcher(&[500])),
            status_code: Some("400".to_string()),
            handlers: vec![],
        }];
        let outcome =
            evaluate_response_handlers(&handlers, 500, &headers(&[]), &mut RequestVars::default())
                .expect("a matching entry");
        assert_eq!(outcome.passthrough_status, Some(400));
        assert!(outcome.replacement.is_none());
    }

    #[test]
    fn respond_replaces_with_copied_and_set_headers() {
        let handlers = vec![ResponseHandlerConfig {
            matcher: Some(status_matcher(&[401])),
            status_code: None,
            handlers: vec![
                HandlerConfig::CopyResponseHeaders {
                    include: vec!["X-Retry".to_string()],
                    exclude: vec![],
                },
                HandlerConfig::Headers {
                    set: BTreeMap::from([("X-Reason".to_string(), "auth".into())]),
                    add: BTreeMap::new(),
                    remove: vec![],
                    replace: Vec::new(),
                    default_set: Default::default(),
                    require: None,
                },
                HandlerConfig::Respond {
                    status: Some(403),
                    body: Some(pingclair_core::config::ConfigText::Template(
                        "denied".to_string(),
                    )),
                    headers: BTreeMap::new(),
                },
            ],
        }];
        let outcome = evaluate_response_handlers(
            &handlers,
            401,
            &headers(&[("x-retry", "yes"), ("x-strip", "me")]),
            &mut RequestVars::default(),
        )
        .expect("a matching entry");
        let replacement = outcome.replacement.expect("a replacement");
        assert_eq!(replacement.status, 403);
        assert_eq!(replacement.body, b"denied");
        assert_eq!(
            replacement.headers.get("x-retry").map(String::as_str),
            Some("yes")
        );
        assert_eq!(
            replacement.headers.get("X-Reason").map(String::as_str),
            Some("auth")
        );
        assert!(!replacement.headers.contains_key("x-strip"));
    }

    #[test]
    fn matcherless_entries_are_tried_last() {
        let handlers = vec![
            ResponseHandlerConfig {
                matcher: Some(status_matcher(&[404])),
                status_code: Some("410".to_string()),
                handlers: vec![],
            },
            ResponseHandlerConfig {
                matcher: None,
                status_code: Some("418".to_string()),
                handlers: vec![],
            },
        ];
        let outcome =
            evaluate_response_handlers(&handlers, 500, &headers(&[]), &mut RequestVars::default())
                .expect("the matcherless entry must match last");
        assert_eq!(outcome.passthrough_status, Some(418));
    }
}

#[cfg(test)]
mod h3_duplicate_framing_tests {
    use super::*;

    fn fields(pairs: &[(&str, &str)]) -> Vec<(http::HeaderName, http::HeaderValue)> {
        pairs
            .iter()
            .map(|(k, v)| {
                (
                    http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                    http::HeaderValue::from_str(v).unwrap(),
                )
            })
            .collect()
    }

    /// 🚫 Two `Content-Length` fields make the message malformed.
    ///
    /// 🤡 Only each value's shape was checked, never how many there were, so a
    /// request carrying two different lengths was accepted and silently
    /// collapsed to whichever came last. HTTP/3 frames its own bodies, so this
    /// had no known exploit here — but "two parties can reach different
    /// conclusions about one request" is the ground request smuggling grows
    /// in, and the answer RFC 9110 §8.6 gives is to refuse rather than choose.
    #[test]
    fn a_repeated_content_length_is_refused() {
        assert!(check_h3_request_framing(&fields(&[("content-length", "5")])).is_ok());

        for pair in [
            [("content-length", "5"), ("content-length", "9")],
            // 📌 Identical copies are refused too. §8.6 permits either answer,
            // and one rule is easier to be sure of than two.
            [("content-length", "5"), ("content-length", "5")],
        ] {
            assert!(
                check_h3_request_framing(&fields(&pair)).is_err(),
                "{pair:?} must be refused"
            );
        }
    }

    /// 🚫 So does a repeated `Host`: an HTTP/1 upstream would be handed two,
    /// and which one it believes is not this proxy's to guess.
    #[test]
    fn a_repeated_host_is_refused() {
        assert!(check_h3_request_framing(&fields(&[("host", "a.example")])).is_ok());
        assert!(
            check_h3_request_framing(&fields(&[("host", "a.example"), ("host", "b.example")]))
                .is_err()
        );
    }
}

#[cfg(test)]
mod request_authority_tests {
    use super::*;
    use pingora_http::RequestHeader;

    /// 🌐 The same question, asked of a request from each protocol.
    #[test]
    fn the_site_name_is_found_wherever_the_protocol_keeps_it() {
        // 🌐 HTTP/1.1: a `Host` header and a path-only target.
        let mut h1 = RequestHeader::build("GET", b"/ready", None).unwrap();
        h1.insert_header(http::header::HOST, "api.example.com:8443")
            .unwrap();
        assert_eq!(request_authority(&h1), "api.example.com:8443");
        assert_eq!(authority_host(request_authority(&h1)), "api.example.com");

        // 🌐 HTTP/2 and HTTP/3: `:authority`, which Pingora keeps in the URI.
        let mut h2 = RequestHeader::build_no_case("GET", b"/ready", None).unwrap();
        h2.set_uri("https://h2.example.com:443/ready".parse().unwrap());
        assert_eq!(request_authority(&h2), "h2.example.com:443");
        assert_eq!(authority_host(request_authority(&h2)), "h2.example.com");
    }

    /// 🛡️ When a request carries both, the URI wins.
    ///
    /// A client that sends `:authority` and a contradicting `Host` is asking
    /// two questions at once, and the danger is not that we answer the wrong
    /// one — it is that two parts of this proxy answer differently and route
    /// the same request to two different sites. One rule, one answer.
    #[test]
    fn the_uri_wins_when_a_request_carries_both() {
        let mut both = RequestHeader::build_no_case("GET", b"/ready", None).unwrap();
        both.set_uri("https://h2.example.com:443/ready".parse().unwrap());
        both.insert_header(http::header::HOST, "conflicting.example.com")
            .unwrap();
        assert_eq!(request_authority(&both), "h2.example.com:443");
    }

    /// 🕳️ A request naming no site at all answers empty rather than panicking;
    /// callers decide what to do with that.
    #[test]
    fn a_request_that_names_no_site_answers_empty() {
        let bare = RequestHeader::build("GET", b"/ready", None).unwrap();
        assert_eq!(request_authority(&bare), "");
    }
}

/// 🌐 The site name a request asks for, wherever its protocol keeps it.
///
/// HTTP/1.1 sends a `Host` header. HTTP/2 and HTTP/3 send `:authority`, which
/// Pingora stores in the URI and does not copy into a header. Both spellings
/// mean the same thing to everything downstream — routing, matchers,
/// placeholders, the access log, what the origin is told — so this is the one
/// place that decides where to look, and the URI wins when both are present.
///
/// # 🤡 Why this is emphatically one function
///
/// It was three, plus a fourth answer of a different shape, and one of them was
/// wrong. `server.rs` and `fastcgi.rs` each held a byte-identical copy; the
/// placeholder resolver skipped the question and read the `Host` header
/// directly, so `{host}` was the empty string over HTTP/2 — the transport
/// browsers use by default — and `redir https://{host}/x` answered
/// `Location: https:///x`; and the HTTP/3 request builder solved it a fourth
/// way, by synthesising the header from `:authority`.
///
/// None of those was written as a duplicate. Each was three obvious lines that
/// were correct when only HTTP/1.1 existed, and each became wrong the moment a
/// second protocol moved the name somewhere else. That is why this belongs
/// here rather than beside any one caller: the half that parses an authority
/// already lived at this layer, and splitting a rule in two is what let the
/// harder half grow a copy per caller.
pub(crate) fn request_authority(request: &pingora_http::RequestHeader) -> &str {
    request
        .uri
        .authority()
        .map(|authority| authority.as_str())
        .or_else(|| {
            request
                .headers
                .get(http::header::HOST)
                .and_then(|value| value.to_str().ok())
        })
        .unwrap_or("")
}

/// 🌐 Extracts a hostname from HTTP authority syntax without breaking IPv6 literals.
pub(crate) fn authority_host(authority: &str) -> &str {
    if let Some(bracketed) = authority.strip_prefix('[') {
        return bracketed
            .split_once(']')
            .map_or(authority, |(host, _)| host);
    }
    if authority.bytes().filter(|byte| *byte == b':').count() > 1 {
        return authority;
    }
    authority
        .rsplit_once(':')
        // 🌐 An empty port (`example.com:`) names the same host as
        // `example.com`: `url.Hostname`, nginx's `$host` and Go's
        // `net.SplitHostPort` all treat it that way. Leaving the colon in the
        // lookup let that spelling miss the named site and fall into the
        // catch-all, which is a routing bypass when the named site carries a
        // guard.
        .filter(|(_, port)| port.is_empty() || port.bytes().all(|byte| byte.is_ascii_digit()))
        .map_or(authority, |(host, _)| host)
}

/// 🔤 Puts a DNS name into the one form everything compares against.
///
/// Two facts about the domain name system that HTTP hands to a proxy as raw
/// bytes. Names are case-insensitive, so `EXAMPLE.com` and `example.com` are the
/// same host — and a trailing dot marks a name as absolute, so `example.com.` is
/// that same host again, spelled fully qualified. A `HashMap` keyed on the bytes
/// disagrees with all three, and the bytes are the client's to choose.
///
/// 🎯 Applied on both sides of every comparison: configured names are put through
/// this once when a configuration is published, and a request's authority goes
/// through it once per lookup. Doing only one side is worse than doing neither,
/// because it looks correct in the direction somebody happened to test.
///
/// ⚡ `Cow` rather than `String`: the overwhelmingly common case is a name that is
/// already lowercase with no trailing dot, and that case borrows. Only the
/// request that actually spells its host unusually pays for a copy — which is
/// also the request nobody should be optimising for.
///
/// 📌 Deliberately *not* touching anything else. No IDNA, no percent-decoding, no
/// port handling: the port is already gone by the time this is called (see
/// [`authority_host`]), and a name this server cannot canonicalize is a name it
/// should fail to match rather than guess at.
pub(crate) fn canonical_host(host: &str) -> std::borrow::Cow<'_, str> {
    // 🧭 One dot, not `trim_end_matches`: `example.com..` is not a valid name,
    // and quietly accepting it would invent a spelling the DNS never had.
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.bytes().any(|byte| byte.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(host.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(host)
    }
}

/// 🏠 The virtual-host name one request is addressing, in canonical form.
///
/// The whole of "extract the authority's host, then put it in the one form
/// everything compares against", so no caller can do half of it. There were five
/// places on the HTTP/1.1 and HTTP/2 path and one on HTTP/3 that each took the
/// host out of the authority; every one of them then compared it against
/// something — the virtual-host map, a route's `host` matcher, the TLS handshake
/// name on a mutual-TLS listener — and a site that disagreed with any single one
/// of them was a site the request got the wrong policy from.
pub(crate) fn request_host(authority: &str) -> std::borrow::Cow<'_, str> {
    canonical_host(authority_host(authority))
}

/// 🃏 Whether a canonical request host is covered by a canonical `*.suffix`
/// pattern.
///
/// One label, never more: `*.example.com` answers for `a.example.com` and not
/// for `a.b.example.com` or for `example.com` itself. That is what a TLS wildcard
/// certificate covers, what upstream matches an SNI against, and — the reason it
/// matters here — what this codebase already does in two other places, the
/// client-auth policy table and the access-log host patterns. Routing was the
/// one that disagreed, which meant a request could be routed by a wildcard site
/// while being admitted under the catch-all's mutual-TLS policy.
///
/// ⚡ No `format!`. Building `".{suffix}"` to call `ends_with` allocated once per
/// registered pattern per request, on the path taken by every request that is
/// not an exact hit.
pub(crate) fn wildcard_host_matches(pattern_suffix: &str, host: &str) -> bool {
    let Some(label) = host
        .strip_suffix(pattern_suffix)
        .and_then(|rest| rest.strip_suffix('.'))
    else {
        return false;
    };
    !label.is_empty() && !label.contains('.')
}

/// 🔀 The `Via` protocol-version token for one hop, per RFC 9110 §7.6.3.
///
/// The token describes the protocol the message was **received** over, not the
/// one it will leave by — which is why a proxy that takes HTTP/2 from a client
/// and speaks HTTP/1.1 upstream ends up writing `2.0` on the request and `1.1`
/// on the response. `protocol-name` is omitted because it defaults to HTTP.
pub(crate) fn via_version(version: http::Version) -> &'static str {
    match version {
        http::Version::HTTP_09 => "0.9",
        http::Version::HTTP_10 => "1.0",
        http::Version::HTTP_2 => "2.0",
        http::Version::HTTP_3 => "3.0",
        // HTTP_11 and anything a future http crate adds: 1.1 is the safe
        // reading, since Via is advisory and a wrong token is worse than a
        // conservative one.
        _ => "1.1",
    }
}

/// 🔀 This hop's `Via` field value, e.g. `1.1 Pingclair`.
///
/// The token only depends on the protocol version, so the five possible
/// values are `'static` — building a `String` per proxied request was pure
/// per-request allocation on the hot path.
pub(crate) fn via_value(version: http::Version) -> &'static str {
    match via_version(version) {
        "0.9" => "0.9 Pingclair",
        "1.0" => "1.0 Pingclair",
        "1.1" => "1.1 Pingclair",
        "2.0" => "2.0 Pingclair",
        "3.0" => "3.0 Pingclair",
        // `via_version` returns "1.1" for anything else; keep them in lockstep.
        _ => "1.1 Pingclair",
    }
}

/// ➕ One appended header, with its wire-ready forms built once.
///
/// The precomputed name and value used to live in two `Vec`s running
/// alongside the name/value pair, indexed in lockstep. They did not stay in
/// lockstep: the value was looked up by name rather than by position, so two
/// appends of the same field name both emitted the first one's value —
/// `header +Vary Accept-Encoding` on a CORS route silently dropped
/// `Vary: Origin`, which is how a shared cache ends up serving one origin's
/// response to another. Keeping the four fields in one record makes that
/// class of drift unrepresentable.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AddedHeader {
    /// Lowercased field name, as protocol adapters and merges see it.
    name: String,
    /// The configured value verbatim, kept for the invalid-value error path.
    value: String,
    /// Precompiled name bytes: `Bytes` is the cheapest `IntoCaseHeaderName`
    /// input, since cloning one is a shared-bytes reference bump.
    name_bytes: Bytes,
    /// Precompiled value. `None` means the configured string is not a valid
    /// header value, which preserves the request-time error path.
    header_value: Option<http::HeaderValue>,
}

/// 📝 One replaced header, with its wire-ready forms built once.
///
/// Only the field name lives outside this record, because it is the map key.
/// Everything that has to stay aligned with that key is in here — the same
/// arrangement [`AddedHeader`] uses, and for the same reason: these three
/// pieces previously sat in three `HashMap`s that were only kept in step by
/// every mutation remembering to touch all of them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SetHeader {
    /// The configured value verbatim, kept for the invalid-value error path.
    value: String,
    /// Precompiled name bytes: `Bytes` is the cheapest `IntoCaseHeaderName`
    /// input, since cloning one is a shared-bytes reference bump.
    name_bytes: Bytes,
    /// Precompiled value. `None` means the configured string is not a valid
    /// header value, which preserves the request-time error path.
    header_value: Option<http::HeaderValue>,
}

/// 💬 The request facts a response-side header text resolves against.
///
/// `header_down` is a response-phase value: Caddy resolves its placeholders
/// against the request that produced the response, and so does this. Before
/// the typed text work these values were stored ready-made and written
/// verbatim — `header_down X-Test "{host}"` sent a literal `{host}` — which
/// this fixes for the template and the typed spelling at once.
pub(crate) struct ResponseTextResolution<'r> {
    pub req: &'r RequestHeader,
    pub verified_client_ip: Option<&'r str>,
    pub scheme: &'static str,
    pub vars: &'r RequestVars,
}

impl ResponseTextResolution<'_> {
    /// 💬 One configured value, resolved against this request.
    ///
    /// 🏎️ The resolver's fast path hands a literal back without copying — the
    /// `to_owned` here is the one allocation the caller's storage needs anyway.
    pub(crate) fn resolve(&self, value: &ConfigText) -> String {
        crate::server::resolve_caddy_placeholders(
            value,
            self.req,
            self.verified_client_ip,
            self.scheme,
            self.vars,
        )
        .into_owned()
    }
}

/// 🧭 Stores transport-neutral downstream header mutations in execution order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ResponseHeaderPolicy {
    set: HashMap<String, SetHeader>,
    add: Vec<AddedHeader>,
    remove: Vec<String>,
    /// ❓ Values written only when the finished response lacks them (`?`).
    default_set: HashMap<String, String>,
    /// 🔁 Search-and-replace over values the response already carries.
    ///
    /// Unlike `set`, this cannot be decided in advance: the result depends on
    /// what the upstream — or the local responder — actually wrote. So it is
    /// carried as an instruction and executed against the finished response.
    replace: Vec<HeaderReplacement>,
    suppress_server: bool,
    suppress_via: bool,
    /// 🧭 Blocks written with `match { … }`, in the order they were written.
    ///
    /// Kept whole rather than folded in: a gated block's operations apply only
    /// when its matcher matches the finished response, which is the only moment
    /// its status and headers exist. Empty for nearly every configuration, and
    /// the emptiness test is what the unconditional path costs.
    gated: Vec<GatedHeaderOps>,
    /// 🔐 Operations carrying `{http.auth.*}` placeholders whose final values
    /// are refreshed once a later `jwt` middleware verifies claims (#359).
    deferred_auth: Vec<DeferredAuthHeaderOp>,
}

/// 🔐 Records a header operation carrying `{http.auth.*}` so `jwt` (rank 20)
/// can refresh values that `header` (rank 9) eagerly initialized to empty.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DeferredAuthHeaderOp {
    Set { name: String, template: ConfigText },
    Add { index: usize, template: ConfigText },
    DefaultSet { name: String, template: ConfigText },
    Replace { index: usize, template: ConfigText },
}

fn template_uses_auth_placeholder(text: &ConfigText) -> bool {
    matches!(text, ConfigText::Template(raw) if raw.contains("{http.auth."))
}

/// 🧭 One `header` block whose whole operation set sits behind `match { … }`.
///
/// The operations live in a policy of their own so that applying them is the
/// same code as applying an unconditional block — the alternative, a second
/// copy of the set/add/replace/remove sequence, is how the two paths would
/// drift apart.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GatedHeaderOps {
    /// The gate. One per block: a second `match` in the same block is refused
    /// by the adapter, because upstream keeps the field singular too.
    pub(crate) require: ResponseMatcher,
    /// The block's operations. Its own `gated` is always empty, one level.
    pub(crate) ops: ResponseHeaderPolicy,
}

/// 🔁 One compiled header replacement, ready to run against a response.
///
/// The pattern arrives already compiled, from the per-route table built when
/// the configuration was published. Building it here would put a regex compile
/// on every response that touches the route.
#[derive(Debug, Clone)]
pub(crate) struct HeaderReplacement {
    pub(crate) field: String,
    pub(crate) pattern: std::sync::Arc<Regex>,
    pub(crate) replacement: String,
}

/// 🧭 `Regex` has no `Eq`, so equality compares the pattern text instead —
/// which is what the policy's own comparisons are asking about anyway: two
/// replacements are the same instruction when they name the same header,
/// the same pattern and the same replacement.
impl PartialEq for HeaderReplacement {
    fn eq(&self, other: &Self) -> bool {
        self.field == other.field
            && self.replacement == other.replacement
            && self.pattern.as_str() == other.pattern.as_str()
    }
}

impl Eq for HeaderReplacement {}

/// 🧮 Compiled proxy replacement patterns, keyed by their configured text.
///
/// `header_down >Field find replace` was compiling its regex on every
/// response. The pattern set is configuration-sized and immutable, so a small
/// bounded cache moves the compilation off the response path without adding a
/// per-request field to the config schema.
const PROXY_REPLACEMENT_CACHE_LIMIT: usize = 256;
static PROXY_REPLACEMENT_REGEXES: LazyLock<Mutex<HashMap<String, std::sync::Arc<Regex>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn compiled_proxy_regex(pattern: &str) -> Result<std::sync::Arc<Regex>, regex::Error> {
    let mut cache = PROXY_REPLACEMENT_REGEXES
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(compiled) = cache.get(pattern) {
        return Ok(std::sync::Arc::clone(compiled));
    }
    let compiled = std::sync::Arc::new(Regex::new(pattern)?);
    if cache.len() >= PROXY_REPLACEMENT_CACHE_LIMIT {
        cache.clear();
    }
    cache.insert(pattern.to_string(), std::sync::Arc::clone(&compiled));
    Ok(compiled)
}

impl ResponseHeaderPolicy {
    /// 📝 Replaces a downstream header with one normalized value.
    pub(crate) fn set(&mut self, name: impl AsRef<str>, value: impl Into<String>) {
        let name = name.as_ref().to_ascii_lowercase();
        if !self.deferred_auth.is_empty() {
            self.deferred_auth
                .retain(|op| !matches!(op, DeferredAuthHeaderOp::Set { name: existing, .. } if existing == &name));
        }
        let value = value.into();
        let entry = SetHeader {
            name_bytes: Bytes::copy_from_slice(name.as_bytes()),
            header_value: http::HeaderValue::from_str(&value).ok(),
            value,
        };
        self.set.insert(name, entry);
    }

    /// 📝 Applies `set` and remembers the template if it reads `{http.auth.*}`.
    pub(crate) fn set_template(
        &mut self,
        name: impl AsRef<str>,
        template: &ConfigText,
        resolved: impl Into<String>,
    ) {
        let lower = name.as_ref().to_ascii_lowercase();
        self.set(&lower, resolved);
        if template_uses_auth_placeholder(template) {
            self.deferred_auth.push(DeferredAuthHeaderOp::Set {
                name: lower,
                template: template.clone(),
            });
        }
    }

    /// ➕ Appends one downstream header value after replacement mutations.
    pub(crate) fn add(&mut self, name: impl AsRef<str>, value: impl Into<String>) {
        let name = name.as_ref().to_ascii_lowercase();
        let value = value.into();
        self.add.push(AddedHeader {
            name_bytes: Bytes::copy_from_slice(name.as_bytes()),
            header_value: http::HeaderValue::from_str(&value).ok(),
            name,
            value,
        });
    }

    /// ➕ Appends `value` and remembers the template if it reads `{http.auth.*}`.
    pub(crate) fn add_template(
        &mut self,
        name: impl AsRef<str>,
        template: &ConfigText,
        resolved: impl Into<String>,
    ) {
        let index = self.add.len();
        self.add(name, resolved);
        if template_uses_auth_placeholder(template) {
            self.deferred_auth.push(DeferredAuthHeaderOp::Add {
                index,
                template: template.clone(),
            });
        }
    }

    /// 🧭 Folds one `header` block into the policy.
    ///
    /// A block without a matcher merges into the unconditional operations —
    /// the common case, and the one whose cost stays at a single test on the
    /// response path. A block with one is kept aside, gate and all, and
    /// applied only if its matcher matches the response being finished.
    pub(crate) fn merge_block(
        &mut self,
        require: Option<ResponseMatcher>,
        ops: ResponseHeaderPolicy,
    ) {
        match require {
            None => self.merge(ops),
            Some(require) => self.gated.push(GatedHeaderOps { require, ops }),
        }
    }

    /// 🌐 Exposes the gated blocks in application order.
    ///
    /// Exposed so HTTP/3 can drive its own response list through them without
    /// this module having to know what an H3 header is. The order is *reverse*
    /// of the written order, which is what upstream does and what
    /// [`Self::apply_pingora`] documents.
    pub(crate) fn gated_blocks(&self) -> impl DoubleEndedIterator<Item = &GatedHeaderOps> {
        self.gated.iter().rev()
    }

    /// 🧹 Removes a downstream header after every set and append mutation.
    pub(crate) fn remove(&mut self, name: impl AsRef<str>) {
        let name = name.as_ref().to_ascii_lowercase();
        if header_name_matches_pattern(&name, "server") {
            self.suppress_server = true;
        }
        if header_name_matches_pattern(&name, "via") {
            self.suppress_via = true;
        }
        if !self.remove.iter().any(|existing| existing == &name) {
            self.remove.push(name);
        }
    }

    /// ❓ Writes a value only if the finished response does not carry one.
    ///
    /// Deliberately not folded into `set`: whether it applies depends on what
    /// the upstream — or a local responder — ends up sending, which is not
    /// known while handlers run.
    pub(crate) fn set_if_absent(&mut self, name: impl AsRef<str>, value: impl Into<String>) {
        let name = name.as_ref().to_ascii_lowercase();
        if !self.deferred_auth.is_empty() {
            self.deferred_auth.retain(
                |op| !matches!(op, DeferredAuthHeaderOp::DefaultSet { name: existing, .. } if existing == &name),
            );
        }
        self.default_set.insert(name, value.into());
    }

    /// ❓ Applies `set_if_absent` and remembers the template if it reads `{http.auth.*}`.
    pub(crate) fn set_if_absent_template(
        &mut self,
        name: impl AsRef<str>,
        template: &ConfigText,
        resolved: impl Into<String>,
    ) {
        let lower = name.as_ref().to_ascii_lowercase();
        self.set_if_absent(&lower, resolved);
        if template_uses_auth_placeholder(template) {
            self.deferred_auth.push(DeferredAuthHeaderOp::DefaultSet {
                name: lower,
                template: template.clone(),
            });
        }
    }

    /// 🌐 Exposes conditional defaults to protocol adapters.
    pub(crate) fn default_headers(&self) -> impl Iterator<Item = (&str, &str)> {
        self.default_set
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }

    /// 🔁 Queues a search-and-replace over one header's existing values.
    pub(crate) fn replace(
        &mut self,
        field: impl Into<String>,
        pattern: std::sync::Arc<Regex>,
        replacement: impl Into<String>,
    ) {
        self.replace.push(HeaderReplacement {
            field: field.into().to_ascii_lowercase(),
            pattern,
            replacement: replacement.into(),
        });
    }

    /// 🔁 Queues `replace` and remembers the template if it reads `{http.auth.*}`.
    pub(crate) fn replace_template(
        &mut self,
        field: impl Into<String>,
        pattern: std::sync::Arc<Regex>,
        template: ConfigText,
        resolved_replacement: impl Into<String>,
    ) {
        let index = self.replace.len();
        self.replace(field, pattern, resolved_replacement);
        if template_uses_auth_placeholder(&template) {
            self.deferred_auth
                .push(DeferredAuthHeaderOp::Replace { index, template });
        }
    }

    /// 🧩 Adds proxy-owned replacements without overriding outer middleware.
    pub(crate) fn merge_proxy_set(
        &mut self,
        headers: &BTreeMap<String, ConfigText>,
        text: &ResponseTextResolution<'_>,
    ) {
        for (name, value) in headers {
            let value = text.resolve(value);
            let name = name.to_ascii_lowercase();
            // 🧩 `or_insert_with` is the whole rule: an entry the outer
            // middleware already decided is never overwritten here.
            self.set.entry(name).or_insert_with_key(|name| SetHeader {
                name_bytes: Bytes::copy_from_slice(name.as_bytes()),
                header_value: http::HeaderValue::from_str(&value).ok(),
                value,
            });
        }
    }

    /// 🗄️ Folds one proxy's configured response-header operations into the
    /// policy, except the replacements, which need a compiled pattern and so
    /// belong with the caller that owns the regex table.
    ///
    /// ⚡ The emptiness test is the point of the shape: most configurations
    /// write no `header_down` at all, and one comparison per field costs less
    /// than constructing a policy to merge nothing into.
    ///
    /// 📌 `set` goes through [`Self::merge_proxy_set`] and therefore keeps its
    /// `or_insert` rule, while the other three are unconditional. That
    /// difference is deliberate and is the one place a `header_down` can lose:
    /// `set` is the only operation that can name a header an outer `header`
    /// directive already decided, and within one policy the outer decision wins.
    pub(crate) fn merge_proxy_response_ops(
        &mut self,
        set: &BTreeMap<String, ConfigText>,
        add: &BTreeMap<String, Vec<ConfigText>>,
        remove: &[String],
        default_set: &BTreeMap<String, ConfigText>,
        text: &ResponseTextResolution<'_>,
    ) {
        if set.is_empty() && add.is_empty() && remove.is_empty() && default_set.is_empty() {
            return;
        }
        self.merge_proxy_set(set, text);
        // 📋 Every value of every `+Name` line, in order: two `+Set-Cookie`
        // lines are two cookies, and RFC 6265 §3 forbids folding them into one
        // field line (#276).
        for (name, values) in add {
            for value in values {
                self.add(name.clone(), text.resolve(value));
            }
        }
        for name in remove {
            self.remove(name.clone());
        }
        for (name, value) in default_set {
            self.set_if_absent(name.clone(), text.resolve(value));
        }
    }

    /// 🔁 Folds a proxy's configured replacements in, compiling their patterns.
    ///
    /// ⚠️ Compiling here puts a `Regex::new` on the request path, which this
    /// repository normally refuses — and it is accepted only because it is what
    /// the `header` directive already does for the same operation
    /// (`server.rs`, `apply_request_headers`). Leaving `header_down` without it
    /// would mean the three-argument spelling compiles into a field nothing
    /// reads, which is the silent no-op this whole option was fixed to stop
    /// being. Patterns go through the bounded shared cache above rather than
    /// compiling on every response.
    pub(crate) fn merge_proxy_replacements(
        &mut self,
        replacements: &[pingclair_core::config::HeaderReplacement],
    ) {
        for entry in replacements {
            match compiled_proxy_regex(&entry.search_regexp) {
                Ok(pattern) => self.replace(entry.field.clone(), pattern, entry.replace.clone()),
                Err(error) => {
                    // 🚫 A pattern that does not compile must not rewrite
                    // nothing quietly: the operator asked for a rewrite and gets
                    // the original value, so say so.
                    tracing::warn!(
                        field = %entry.field,
                        pattern = %entry.search_regexp,
                        %error,
                        "🚫 header_down replacement pattern did not compile"
                    );
                }
            }
        }
    }

    /// 🔗 Merges a middleware decision into the active response policy.
    pub(crate) fn merge(&mut self, other: ResponseHeaderPolicy) {
        let add_offset = self.add.len();
        let replace_offset = self.replace.len();
        if !self.deferred_auth.is_empty() {
            self.deferred_auth.retain(|op| match op {
                DeferredAuthHeaderOp::Set { name, .. } => !other.set.contains_key(name),
                DeferredAuthHeaderOp::DefaultSet { name, .. } => {
                    !other.default_set.contains_key(name)
                }
                DeferredAuthHeaderOp::Add { .. } | DeferredAuthHeaderOp::Replace { .. } => true,
            });
        }
        for mut op in other.deferred_auth {
            match &mut op {
                DeferredAuthHeaderOp::Add { index, .. } => *index += add_offset,
                DeferredAuthHeaderOp::Replace { index, .. } => *index += replace_offset,
                DeferredAuthHeaderOp::Set { .. } | DeferredAuthHeaderOp::DefaultSet { .. } => {}
            }
            self.deferred_auth.push(op);
        }
        self.set.extend(other.set);
        self.add.extend(other.add);
        self.replace.extend(other.replace);
        self.default_set.extend(other.default_set);
        for name in other.remove {
            self.remove(name);
        }
        self.suppress_server |= other.suppress_server;
        self.suppress_via |= other.suppress_via;
        // 🧭 Gated blocks travel with the merge: a policy that dropped them
        // would turn `match { … }` into a no-op wherever two policies meet.
        self.gated.extend(other.gated);
    }

    /// 🔎 Reports whether any response-header operation or gated block reads `{http.auth.*}`.
    pub(crate) fn has_deferred_auth(&self) -> bool {
        !self.deferred_auth.is_empty()
            || self.gated.iter().any(|block| block.ops.has_deferred_auth())
    }

    /// 🔐 Re-evaluates deferred `{http.auth.*}` templates once authentication
    /// succeeds later in the handler chain (#359).
    pub(crate) fn refresh_auth_placeholders(&mut self, resolve: &impl Fn(&ConfigText) -> String) {
        if !self.has_deferred_auth() {
            return;
        }
        for op in &self.deferred_auth {
            match op {
                DeferredAuthHeaderOp::Set { name, template } => {
                    let value = resolve(template);
                    let entry = SetHeader {
                        name_bytes: Bytes::copy_from_slice(name.as_bytes()),
                        header_value: http::HeaderValue::from_str(&value).ok(),
                        value,
                    };
                    self.set.insert(name.clone(), entry);
                }
                DeferredAuthHeaderOp::Add { index, template } => {
                    if let Some(slot) = self.add.get_mut(*index) {
                        let value = resolve(template);
                        slot.header_value = http::HeaderValue::from_str(&value).ok();
                        slot.value = value;
                    }
                }
                DeferredAuthHeaderOp::DefaultSet { name, template } => {
                    self.default_set.insert(name.clone(), resolve(template));
                }
                DeferredAuthHeaderOp::Replace { index, template } => {
                    if let Some(slot) = self.replace.get_mut(*index) {
                        slot.replacement = resolve(template);
                    }
                }
            }
        }
        for block in &mut self.gated {
            block.ops.refresh_auth_placeholders(resolve);
        }
    }

    /// 🍎 Applies the shared policy to a Pingora response.
    ///
    /// 🧭 Gated blocks run after the unconditional operations and in reverse of
    /// the order they were written. Both halves of that rule are upstream's,
    /// measured rather than assumed: a block with a matcher defers its work to
    /// the moment the response header is written (`headers.go`, `ServeHTTP`),
    /// so the block written *last* is the first to apply, and the one written
    /// first ends up overwriting it (`X-Foo: first` won in
    /// `verify/impl-gaps-ab/runtime/41/caddy/case-two-gated-sets`). Each gate is
    /// evaluated as its turn comes, so it sees the operations that already
    /// applied — including those of later-written blocks, which upstream's
    /// wrapper nesting also leaves in place by then.
    pub(crate) fn apply_pingora(
        &self,
        response: &mut ResponseHeader,
        request_id: &http::HeaderValue,
        via_hop: Option<http::Version>,
    ) -> PingoraResult<()> {
        self.apply_ops(response)?;

        let mut suppress_server = self.suppress_server;
        let mut suppress_via = self.suppress_via;
        for block in self.gated_blocks() {
            if !matches_finished_response(&block.require, response) {
                continue;
            }
            block.ops.apply_ops(response)?;
            // 🧭 `-Server` inside a block that did not apply must not remove the
            // field, which is why the flag is read from the *block* here rather
            // than from the policy that carries it.
            suppress_server |= block.ops.suppress_server;
            suppress_via |= block.ops.suppress_via;
        }

        self.finish_pingora(response, request_id, via_hop, suppress_server, suppress_via)
    }

    /// 🧩 One block's operations, in the order upstream applies them.
    ///
    /// Split out of [`Self::apply_pingora`] so a gated block runs the same code
    /// as an unconditional one. Everything here is decided by `self` alone: the
    /// response is the only input, which is what lets one block be applied on
    /// its own.
    fn apply_ops(&self, response: &mut ResponseHeader) -> PingoraResult<()> {
        // 🧾 The body's own writer declared this before the policy runs; it is
        // the only value the message can honour (#261).
        let written_length = response
            .headers
            .get(http::header::CONTENT_LENGTH)
            .map(|value| value.as_bytes().to_vec());
        for entry in self.set.values() {
            match &entry.header_value {
                Some(header_value) => {
                    response.insert_header(entry.name_bytes.clone(), header_value.clone())?;
                }
                None => {
                    response.insert_header(entry.name_bytes.clone(), entry.value.as_str())?;
                }
            }
        }
        for added in &self.add {
            match &added.header_value {
                Some(header_value) => {
                    response.append_header(added.name_bytes.clone(), header_value.clone())?;
                }
                None => {
                    response.append_header(added.name_bytes.clone(), added.value.as_str())?;
                }
            }
        }
        // 🔁 After set and add, before remove: a replacement edits whatever is
        // there by now, and a header the configuration asked to remove should
        // not be rewritten on its way out.
        for entry in &self.replace {
            let existing: Vec<String> = response
                .headers
                .get_all(&entry.field)
                .iter()
                .filter_map(|value| value.to_str().ok().map(str::to_owned))
                .collect();
            if existing.is_empty() {
                continue;
            }
            let _ = response.remove_header(&entry.field);
            for value in existing {
                let rewritten = entry
                    .pattern
                    .replace_all(&value, entry.replacement.as_str());
                if response
                    .append_header(entry.field.clone(), rewritten.as_ref())
                    .is_err()
                {
                    tracing::warn!(
                        header = %entry.field,
                        "🚫 header replacement produced an invalid value"
                    );
                }
            }
        }
        for (name, value) in &self.default_set {
            if response.headers.get(name.as_str()).is_none() {
                let _ = response.insert_header(name.clone(), value.as_str());
            }
        }
        remove_matching_response_headers(response, &self.remove);
        match content_length_verdict(
            written_length.as_deref(),
            response
                .headers
                .get(http::header::CONTENT_LENGTH)
                .map(|value| value.as_bytes()),
        ) {
            ContentLengthVerdict::Keep => {}
            ContentLengthVerdict::Restore => {
                if let Some(written) = written_length.as_deref()
                    && let Ok(value) = http::header::HeaderValue::from_bytes(written)
                {
                    let _ = response.insert_header(http::header::CONTENT_LENGTH, value);
                }
            }
            ContentLengthVerdict::Drop => {
                let _ = response.remove_header(&http::header::CONTENT_LENGTH);
            }
        }
        Ok(())
    }

    /// 🏁 The fields every response carries, whatever the block asked for.
    ///
    /// Split out so the unconditional operations and every gated block can
    /// reach them once, at the end: `match` decides whether the
    /// *configuration's* operations apply, never whether this server identifies
    /// itself.
    fn finish_pingora(
        &self,
        response: &mut ResponseHeader,
        request_id: &http::HeaderValue,
        via_hop: Option<http::Version>,
        suppress_server: bool,
        suppress_via: bool,
    ) -> PingoraResult<()> {
        if suppress_server {
            let _ = response.remove_header("server");
        } else if !response.headers.contains_key("server") {
            // 🏷️ Only when the response has none. Caddy sets its own `Server`
            // before the handler chain runs and the proxy then copies the
            // upstream's headers over it, so what a client sees is the
            // upstream's value when there is one — the product string an
            // operator's monitoring reads, and the one a mixed fleet would
            // otherwise disagree about (#159). A response this server produced
            // itself has no `Server` field yet and gets ours.
            response.insert_header("server", "Pingclair")?;
        }

        // `Via` is *appended*, never inserted: the field records the whole
        // chain of intermediaries, so replacing it would erase whoever sits
        // in front of us. `via_hop` is `None` for a response this server
        // produced itself — there was no hop, and claiming one would be a lie.
        if let Some(version) = via_hop.filter(|_| !suppress_via) {
            response.append_header("via", via_value(version))?;
        }

        response.insert_header("x-request-id", request_id.clone())?;
        Ok(())
    }

    /// 🔀 Whether `-Via` asked for the proxy chain to stay hidden.
    pub(crate) fn suppresses_via(&self) -> bool {
        self.suppress_via
    }

    /// 🌐 Exposes normalized set mutations to protocol adapters.
    pub(crate) fn set_headers(&self) -> impl Iterator<Item = (&str, &str)> {
        self.set
            .iter()
            .map(|(name, entry)| (name.as_str(), entry.value.as_str()))
    }

    /// 🌐 Exposes normalized append mutations to protocol adapters.
    pub(crate) fn add_headers(&self) -> impl Iterator<Item = (&str, &str)> {
        self.add
            .iter()
            .map(|added| (added.name.as_str(), added.value.as_str()))
    }

    /// 🌐 Exposes normalized removals to protocol adapters.
    pub(crate) fn removed_headers(&self) -> impl Iterator<Item = &str> {
        self.remove.iter().map(String::as_str)
    }

    /// 🌐 Exposes queued replacements to protocol adapters, already compiled.
    pub(crate) fn replacements(&self) -> impl Iterator<Item = (&str, &Regex, &str)> {
        self.replace.iter().map(|entry| {
            (
                entry.field.as_str(),
                entry.pattern.as_ref(),
                entry.replacement.as_str(),
            )
        })
    }

    /// 🌐 Reports whether middleware suppresses the default server header.
    pub(crate) fn suppresses_server(&self) -> bool {
        self.suppress_server
    }
}

/// 🌍 Describes the transport-neutral result of one CORS middleware.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CorsDecision {
    PassThrough,
    Continue(ResponseHeaderPolicy),
    Respond {
        status: u16,
        body: &'static str,
        headers: ResponseHeaderPolicy,
    },
}

/// 🌍 Evaluates CORS without depending on Pingora sessions or QUIC streams.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_cors(
    method: &Method,
    headers: &HeaderMap,
    allowed_origins: &[String],
    allowed_methods: &[String],
    allowed_headers: &[String],
    exposed_headers: &[String],
    allow_credentials: bool,
    max_age: u64,
) -> CorsDecision {
    let Some(origin) = headers
        .get("origin")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
    else {
        return CorsDecision::PassThrough;
    };

    let wildcard_origin = allowed_origins.iter().any(|value| value == "*");
    let origin_allowed = allowed_origins.is_empty()
        || wildcard_origin
        || allowed_origins
            .iter()
            .any(|value| value.eq_ignore_ascii_case(origin));
    if !origin_allowed {
        return CorsDecision::PassThrough;
    }

    let allow_origin = if wildcard_origin && !allow_credentials {
        "*"
    } else {
        origin
    };

    if method == Method::OPTIONS && headers.contains_key("access-control-request-method") {
        let requested_method = headers
            .get("access-control-request-method")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        if !allowed_methods.is_empty()
            && !allowed_methods
                .iter()
                .any(|candidate| candidate.eq_ignore_ascii_case(requested_method))
        {
            return CorsDecision::Respond {
                status: 403,
                body: "CORS method not allowed",
                headers: ResponseHeaderPolicy::default(),
            };
        }

        let requested_headers = headers
            .get("access-control-request-headers")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        let headers_allowed = allowed_headers.iter().any(|header| header == "*")
            || requested_headers
                .split(',')
                .map(str::trim)
                .filter(|header| !header.is_empty())
                .all(|requested| {
                    allowed_headers
                        .iter()
                        .any(|allowed| allowed.eq_ignore_ascii_case(requested))
                });
        if !headers_allowed {
            return CorsDecision::Respond {
                status: 403,
                body: "CORS header not allowed",
                headers: ResponseHeaderPolicy::default(),
            };
        }

        let mut policy = ResponseHeaderPolicy::default();
        policy.set("access-control-allow-origin", allow_origin);
        policy.set("access-control-allow-methods", allowed_methods.join(", "));
        policy.set("access-control-allow-headers", allowed_headers.join(", "));
        policy.set("access-control-max-age", max_age.to_string());
        if allow_credentials {
            policy.set("access-control-allow-credentials", "true");
        }
        if !exposed_headers.is_empty() {
            policy.set("access-control-expose-headers", exposed_headers.join(", "));
        }
        policy.add("vary", "Origin");
        return CorsDecision::Respond {
            status: 204,
            body: "",
            headers: policy,
        };
    }

    let mut policy = ResponseHeaderPolicy::default();
    policy.set("access-control-allow-origin", allow_origin);
    policy.add("vary", "Origin");
    if allow_credentials {
        policy.set("access-control-allow-credentials", "true");
    }
    if !exposed_headers.is_empty() {
        policy.set("access-control-expose-headers", exposed_headers.join(", "));
    }
    CorsDecision::Continue(policy)
}

/// 🕰️ Captures one process-wide timestamp instead of reading the clock per request.
static REQUEST_ID_EPOCH_US: OnceLock<u64> = OnceLock::new();

/// 🔢 Provides a lock-free process-local sequence for request identifiers.
static REQUEST_ID_COUNTER: AtomicU64 = AtomicU64::new(0);

/// 🪪 Generates a compact request identifier shared by every HTTP transport.
pub(crate) fn generate_request_id() -> String {
    let epoch = *REQUEST_ID_EPOCH_US.get_or_init(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros() as u64
    });
    let sequence = REQUEST_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{epoch:x}-{sequence:x}")
}

/// 🛡️ Accepts only bounded visible ASCII request identifiers.
pub(crate) fn sanitize_request_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    if trimmed.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// 🪪 Adopts a safe client identifier or creates a process-local fallback.
pub(crate) fn resolve_request_id(raw: Option<&str>) -> String {
    raw.and_then(sanitize_request_id)
        .unwrap_or_else(generate_request_id)
}

/// 🔤 Returns what follows `prefix` in `path`, ignoring ASCII letter case.
///
/// A route path matches without regard to case (#198), so `handle_path /API/*`
/// is chosen for `/api/x`. The strip that follows has to agree with that
/// choice, or the route is selected and then forwards `/api/x` untouched.
/// Caddy's `trimPathPrefix` compares with `strings.EqualFold` for the same
/// reason (from memory, modules/caddyhttp/rewrite/rewrite.go, v2.x). The fold
/// is ASCII only, like the route matcher's, and it borrows: nothing is copied
/// to compare.
pub(crate) fn strip_path_prefix<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let head = path.as_bytes().get(..prefix.len())?;
    if !head.eq_ignore_ascii_case(prefix.as_bytes()) {
        return None;
    }
    // 🛡️ Bytes that differ only in ASCII case are both ASCII, so the cut lands
    // where it lands in `prefix`, on a character boundary; `get` keeps that a
    // `None` rather than a panic if the reasoning is ever wrong.
    path.get(prefix.len()..)
}

/// 🔤 Returns `path` without `suffix`, ignoring ASCII letter case.
///
/// The mirror of [`strip_path_prefix`]: Caddy trims a suffix by running the
/// same case-insensitive prefix trim over the reversed strings (from memory,
/// as above), and a `*.PHP` route matches `/index.php`.
pub(crate) fn strip_path_suffix<'a>(path: &'a str, suffix: &str) -> Option<&'a str> {
    let cut = path.len().checked_sub(suffix.len())?;
    let tail = path.as_bytes().get(cut..)?;
    if !tail.eq_ignore_ascii_case(suffix.as_bytes()) {
        return None;
    }
    path.get(..cut)
}

/// 🧭 Rewrites one URI while preserving the original query when appropriate.
pub(crate) fn rewrite_uri(
    current: &str,
    strip_prefix: Option<&str>,
    strip_suffix: Option<&str>,
    replace: Option<&str>,
    regex: Option<&Regex>,
    regex_replace: Option<&str>,
) -> String {
    let (path, query) = current.split_once('?').unwrap_or((current, ""));
    // 🏎️ The prefix is cut from the borrowed path, so a strip costs one copy
    // of what remains rather than a copy of the whole path and then another.
    let mut rewritten = match strip_prefix.and_then(|prefix| strip_path_prefix(path, prefix)) {
        Some("") => "/".to_string(),
        Some(rest) if rest.starts_with('/') => rest.to_string(),
        Some(rest) => format!("/{rest}"),
        None => path.to_string(),
    };
    if let Some(suffix) = strip_suffix
        && let Some(kept) = strip_path_suffix(&rewritten, suffix).map(str::len)
    {
        // 🏎️ Truncating in place reuses the buffer instead of copying again.
        rewritten.truncate(kept);
        if rewritten.is_empty() {
            rewritten.push('/');
        }
    }
    if let Some(replacement) = replace {
        rewritten = replacement.to_string();
    }
    if let Some(regex) = regex {
        rewritten = regex
            .replace_all(&rewritten, regex_replace.unwrap_or(""))
            .into_owned();
    }
    if !rewritten.starts_with('/') {
        rewritten.insert(0, '/');
    }
    if rewritten.contains('?') || query.is_empty() {
        rewritten
    } else {
        format!("{rewritten}?{query}")
    }
}

// MARK: - Outbound request sanitizing

/// 🚫 Client request fields that must never reach anything behind this proxy.
///
/// Not "hop-by-hop" — that is one of the reasons a field is on this list, not
/// the organising idea. The organising idea is that each of these lets a client
/// assert something only this server is in a position to know, or hands
/// something addressed to this server to somebody else:
///
/// - `proxy-connection`, `keep-alive`: connection-scoped by RFC 9110 §7.6.1.
/// - `proxy-authorization`, `proxy-authenticate`: credentials addressed to *this*
///   proxy (RFC 9110 §11.7.1). Relaying them is only correct between proxies
///   that cooperatively authenticate, which this server does not do — so the
///   safe reading is that they stop here rather than being handed to an origin.
/// - `forwarded`: RFC 7239 forwarding identity. A client can write any value it
///   likes, so the only trustworthy version is the one rebuilt from the verified
///   socket peer. The client's copy is dropped and replaced, never appended to.
/// - `proxy`: not a real HTTP field at all. It exists because a CGI runtime maps
///   request fields to `HTTP_*` environment variables, so `Proxy: http://evil`
///   arrives as `HTTP_PROXY` — which libraries then use to route their own
///   outbound requests. The field has no legitimate sender, so it is refused
///   everywhere rather than only at the CGI sink.
///
/// `te` is handled separately because a genuine protocol upgrade may negotiate
/// transfer codings, and `connection`/`upgrade` because that same upgrade needs
/// them to survive.
pub(crate) const NEVER_FORWARDED_TO_ORIGIN: &[&str] = &[
    "proxy-connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
    "forwarded",
    "proxy",
];

/// 🧹 The single answer to "may this client field be passed along?"
///
/// Four sinks need it — the HTTP/1.1 and HTTP/2 upstream path, the HTTP/3 one,
/// inline authorization subrequests, and the FastCGI environment — and before
/// this existed each kept its own list. They disagreed, which is the ordinary
/// fate of four copies of a security rule: HTTP/3 forwarded proxy credentials
/// and a client's `Forwarded`, the subrequest did the same, and FastCGI turned a
/// client's `Proxy` field into `HTTP_PROXY`.
///
/// 🎯 Deliberately a *predicate* rather than a procedure, because the four sinks
/// do genuinely different things with the answer: two of them copy fields into a
/// new header map, one removes fields from a map already copied, and one decides
/// which environment variables to define. Sharing the decision is what matters;
/// sharing the loop would have meant contorting three callers to match a fourth.
///
/// 📌 What this does *not* cover, on purpose: `host`, `content-length`,
/// `transfer-encoding` and `trailer`. Those are message framing, and framing is
/// legitimately per-sink — Pingora re-frames the body for an HTTP/1 upstream,
/// HTTP/3 has no chunked encoding to speak of, and a CGI script is told the
/// length through `CONTENT_LENGTH`. Each sink keeps its own framing exclusions
/// next to the code that does the framing.
pub(crate) struct OutboundRequestFilter<'a> {
    /// 🎯 Borrowed rather than collected into a `Vec<String>`: the tokens are
    /// re-read per candidate field instead of being lowercased once into a fresh
    /// allocation. `Connection` almost always carries a single token, and this
    /// runs on every proxied request, so the allocation is the expensive half.
    client_headers: &'a http::HeaderMap,
    /// 🔌 A WebSocket tunnel needs `Connection`, `Upgrade` and possibly `TE` to
    /// reach the origin; stripping them would not harden anything, it would
    /// simply break tunnelling.
    upgrading: bool,
}

impl<'a> OutboundRequestFilter<'a> {
    /// 🏗️ Reads the client's request once to decide the two things that vary.
    pub(crate) fn for_client(client_headers: &'a http::HeaderMap) -> Self {
        Self {
            upgrading: is_websocket_upgrade(client_headers),
            client_headers,
        }
    }

    /// 🔌 Whether this request is a protocol upgrade that must be tunnelled.
    pub(crate) fn is_upgrading(&self) -> bool {
        self.upgrading
    }

    /// 🚫 Whether this client field must not be passed to whatever is behind us.
    ///
    /// `name` is compared case-insensitively, so a caller may pass the field
    /// name exactly as the client spelled it.
    pub(crate) fn blocks(&self, name: &str) -> bool {
        if NEVER_FORWARDED_TO_ORIGIN
            .iter()
            .any(|blocked| blocked.eq_ignore_ascii_case(name))
        {
            return true;
        }
        if name.eq_ignore_ascii_case("te")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("upgrade")
        {
            return !self.upgrading;
        }
        self.connection_names(name)
    }

    /// 🎯 Whether the client's `Connection` field names this field.
    ///
    /// RFC 9110 §7.6.1: `Connection` lists fields that apply to this hop only,
    /// and a proxy has to remove every one of them. It is also an attack
    /// surface pointed the other way — a client naming a header this server is
    /// about to set could otherwise delete it — which is why the sinks consult
    /// this *before* adding anything of their own.
    pub(crate) fn connection_names(&self, name: &str) -> bool {
        self.connection_tokens()
            .any(|token| token.eq_ignore_ascii_case(name))
    }

    /// 🔎 The field names the client's `Connection` header lists.
    ///
    /// `close`, `keep-alive` and `upgrade` are skipped: the first two describe
    /// the connection rather than naming a field, and `upgrade` is the tunnel
    /// exception handled above.
    pub(crate) fn connection_tokens(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.client_headers
            .get_all("connection")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .map(str::trim)
            .filter(|token| {
                !token.is_empty()
                    && !token.eq_ignore_ascii_case("close")
                    && !token.eq_ignore_ascii_case("keep-alive")
                    && !token.eq_ignore_ascii_case("upgrade")
            })
    }
}

/// 🧹 Response fields that never cross a hop when the upstream answered with
/// `101 Switching Protocols`.
///
/// `Upgrade`, `Connection: Upgrade`, and `Sec-WebSocket-*` are deliberately
/// absent: the tunnel needs them. `Set-Cookie` is end-to-end and stays.
pub(crate) const HOP_BY_HOP_RESPONSE: &[&str] = &[
    "alt-svc",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
];

/// 🧹 Removes the standard hop-by-hop response set from a 101.
pub(crate) fn strip_hop_by_hop_response_headers(response: &mut pingora_http::ResponseHeader) {
    for name in HOP_BY_HOP_RESPONSE {
        response.remove_header(*name);
    }
}

/// 🔎 The fields a message's own `Connection` named.
///
/// RFC 9110 §7.6.1 requires an intermediary to remove every field listed in
/// `Connection` before forwarding it, and the list lives in the very field
/// being read — so it is collected first. `close`, `keep-alive` and `upgrade`
/// are skipped by [`OutboundRequestFilter`], the same rule the request
/// direction uses, because they name connection options rather than fields
/// (#263). Returned as owned names so the caller may remove them while holding
/// the very header map they came from.
pub(crate) fn connection_named_fields(headers: &HeaderMap) -> Vec<Box<str>> {
    OutboundRequestFilter::for_client(headers)
        .connection_tokens()
        .map(Box::from)
        .collect()
}

/// 🧹 Removes the fields the client's own `Connection` nominated, and reduces
/// that field to the connection-control tokens.
///
/// RFC 9110 §7.6.1 scopes a `Connection`-listed field to this hop, so it must
/// not be forwarded. The reason this runs at ingress is the other direction:
/// every outbound sink derives its deletion list from the same `Connection`
/// field, and a client naming `X-Auth-User` would otherwise delete the value
/// `forward_auth copy_headers` or `request_header` writes after this point.
/// Taking the client's field away here leaves the name free for a value this
/// server owns.
///
/// Framing fields survive even when nominated. `Host` decides the site and
/// `Content-Length`/`Transfer-Encoding` decide the body; letting a client unset
/// one of them by naming it in `Connection` would describe a different message.
/// `close`, `keep-alive` and `upgrade` stay in `Connection` itself, because they
/// describe the connection rather than name a field — and a tunnel needs the
/// last one.
pub(crate) fn strip_connection_nominated_fields(request: &mut RequestHeader) {
    // 🏎️ The ordinary HTTP/1.1 request says `Connection: keep-alive`, which
    // names no field at all. Check before allocating, because this runs once
    // per proxied request.
    if OutboundRequestFilter::for_client(&request.headers)
        .connection_tokens()
        .next()
        .is_none()
    {
        return;
    }

    for name in connection_named_fields(&request.headers) {
        if !is_framing_field(name.as_ref()) {
            request.remove_header(name.as_ref());
        }
    }

    let kept: Vec<&'static str> = ["close", "keep-alive", "upgrade"]
        .into_iter()
        .filter(|token| list_field_contains(&request.headers, http::header::CONNECTION, token))
        .collect();
    request.remove_header("connection");
    if !kept.is_empty() {
        let _ = request.insert_header("connection", kept.join(", "));
    }
}

/// 🧾 Whether a field is part of the message's own framing.
///
/// A client may name any of these in `Connection`, but removing one would
/// change which site or which body the message describes; the nomination is
/// dropped instead of the field.
fn is_framing_field(name: &str) -> bool {
    [
        "host",
        "content-length",
        "transfer-encoding",
        "trailer",
        "te",
        "connection",
    ]
    .into_iter()
    .any(|field| field.eq_ignore_ascii_case(name))
}

/// 🛡️ Whether a field name carries an underscore.
///
/// Such a name aliases its hyphenated form in every CGI/FastCGI environment —
/// `x_probe` and `x-probe` both become `HTTP_X_PROBE` — so a client could
/// inject the identity headers `forward_auth copy_headers` is supposed to own.
/// The listener allowlist decides which names survive before routing (#295).
pub(crate) fn underscore_named(name: &[u8]) -> bool {
    name.contains(&b'_')
}

/// ✂️ The value with its leading and trailing SP/HTAB removed.
///
/// RFC 9110 §5.5 makes that whitespace `OWS`: allowed around a field value and
/// not part of it. An HTTP/1 parser strips it silently, so the same header is
/// harmless there and a protocol error on HTTP/2 or HTTP/3, where RFC 9113
/// §8.2.1 and RFC 9114 §10.3 forbid a value that starts or ends with it
/// (#256).
pub(crate) fn trim_field_value_ows(value: &[u8]) -> &[u8] {
    let is_ows = |byte: u8| byte == b' ' || byte == b'\t';
    let start = value
        .iter()
        .copied()
        .take_while(|byte| is_ows(*byte))
        .count();
    let trailing = value
        .iter()
        .rev()
        .copied()
        .take_while(|byte| is_ows(*byte))
        .count();
    // ✂️ `trailing` is a count, not an index; an all-whitespace value must
    // also not slice backwards.
    let end = (value.len() - trailing).max(start);
    &value[start..end]
}

/// 🔎 The names whose values carry SP/HTAB padding, with their trimmed values.
///
/// Collected before anything is replaced, because the replacement goes through
/// Pingora's per-name API: the wrapper exposes `remove_header`/`append_header`
/// rather than the map itself.
fn padded_replacements(
    headers: &HeaderMap,
) -> Vec<(http::header::HeaderName, Vec<http::header::HeaderValue>)> {
    // 🏎️ Scan before allocating. The old version built a `Vec` per header
    // name and copied every value into a new `HeaderValue` — even though the
    // overwhelming majority of requests have no padding anywhere. This runs on
    // every proxied request and response, so a normal request paid dozens of
    // allocations for a rewrite that never happened.
    let mut replacements = Vec::new();
    for name in headers.keys() {
        let padded = headers
            .get_all(name)
            .iter()
            .any(|value| trim_field_value_ows(value.as_bytes()).len() != value.as_bytes().len());
        if !padded {
            continue;
        }
        let values: Vec<_> = headers
            .get_all(name)
            .iter()
            .map(|value| {
                let trimmed = trim_field_value_ows(value.as_bytes());
                http::header::HeaderValue::from_bytes(trimmed).unwrap_or_else(|_| value.clone())
            })
            .collect();
        replacements.push((name.clone(), values));
    }
    replacements
}

/// 🧼 Trims SP/HTAB padding from every value of a Pingora request wrapper.
pub(crate) fn trim_pingora_request_padding(header: &mut pingora_http::RequestHeader) {
    for (name, values) in padded_replacements(&header.headers) {
        header.remove_header(&name);
        for value in values {
            let _ = header.append_header(name.clone(), value);
        }
    }
}

/// 🧼 Trims SP/HTAB padding from every value of a Pingora response wrapper.
pub(crate) fn trim_pingora_response_padding(header: &mut pingora_http::ResponseHeader) {
    for (name, values) in padded_replacements(&header.headers) {
        header.remove_header(&name);
        for value in values {
            let _ = header.append_header(name.clone(), value);
        }
    }
}

/// 🧪 The one header matrix every sink is tested against.
///
/// Lives beside the filter rather than in a test module because four different
/// files assert with it, and a matrix each of them copies would drift exactly
/// the way the exclusion lists did. Each entry is a field a client can send and
/// the answer the filter must give.
///
/// The `expect_blocked` flag is the whole point: a matrix of only bad cases
/// passes trivially against a filter that blocks everything, which would break
/// every proxied request while looking like a hardened one.
#[cfg(test)]
pub(crate) const SANITIZER_MATRIX: &[(&str, &str, bool)] = &[
    // 🔑 Credentials addressed to this proxy.
    ("proxy-authorization", "Basic c3B5Om11Y2g=", true),
    ("proxy-authenticate", "Basic realm=\"x\"", true),
    // 🌐 Forwarding identity a client must not be able to assert.
    ("forwarded", "for=203.0.113.9;host=evil.test", true),
    // 🕳️ Not a real HTTP field; becomes `HTTP_PROXY` at a CGI sink.
    ("proxy", "http://attacker.test:3128", true),
    // 🔗 Connection-scoped by RFC 9110 §7.6.1.
    ("proxy-connection", "keep-alive", true),
    ("keep-alive", "timeout=5", true),
    // ✅ Ordinary end-to-end fields, which must survive.
    ("authorization", "Bearer real-token", false),
    ("cookie", "session=abc", false),
    ("accept", "text/html", false),
    ("user-agent", "probe/1.0", false),
    ("x-forwarded-for", "203.0.113.9", false),
    ("content-type", "application/json", false),
];

/// 🔌 Detects an HTTP/1 WebSocket upgrade before the response enters tunnel mode.
///
/// 📋 Both fields are lists, and a client may split a list across several
/// field lines (RFC 9110 §5.3) or offer several protocols in one
/// (`Upgrade: websocket, h2c`). Reading only the first line with `get` turned
/// `Connection: keep-alive` + `Connection: Upgrade` into "not an upgrade", and
/// the proxy then stripped the handshake it was meant to relay. Every line and
/// every comma-separated token is read, the way `connection_tokens` does.
pub(crate) fn is_websocket_upgrade(headers: &http::HeaderMap) -> bool {
    list_field_contains(headers, http::header::UPGRADE, "websocket")
        && list_field_contains(headers, http::header::CONNECTION, "upgrade")
}

/// 📋 Whether any line of a comma-separated list field carries `token`,
/// compared case-insensitively. Borrows throughout; nothing is allocated.
fn list_field_contains(headers: &http::HeaderMap, name: http::HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|candidate| candidate.trim().eq_ignore_ascii_case(token))
}

// MARK: - Response content

/// 🧾 Whether a response may carry content, and whether it may say how long
/// that content is.
///
/// Some responses are defined to have no body at all, whatever the handler
/// produced. Sending one anyway corrupts the connection: an HTTP/1.1 client
/// reads the stray bytes as the start of the next response, and an HTTP/2 or
/// HTTP/3 client treats DATA after them as a protocol error. Both transports
/// ask this one question at the point where they write the header, so the
/// answer cannot differ between them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResponseContent {
    /// 📦 Content follows the header, framed as usual.
    Allowed,
    /// 🤐 No content is sent, but `Content-Length` may still describe the
    /// representation the client would have received (304, or any answer to
    /// `HEAD`; RFC 9110 §8.6, §9.3.2).
    Omitted,
    /// 🚫 No content, and no `Content-Length` either: RFC 9110 §8.6 forbids
    /// the field on 1xx and 204, and §15.3.6 forbids content on 205.
    Forbidden,
}

impl ResponseContent {
    /// 🧾 The rule for a status code (RFC 9110 §6.4.1, §15.3.5, §15.3.6, §15.4.5).
    pub(crate) fn for_status(status: u16) -> Self {
        match status {
            100..=199 | 204 | 205 => Self::Forbidden,
            304 => Self::Omitted,
            _ => Self::Allowed,
        }
    }

    /// 🧾 The rule for a response to a request, which adds `HEAD`: the same
    /// header a `GET` would get, content length included, and no content
    /// (RFC 9110 §9.3.2).
    pub(crate) fn for_response(status: u16, head_request: bool) -> Self {
        match Self::for_status(status) {
            Self::Allowed if head_request => Self::Omitted,
            content => content,
        }
    }

    /// 📦 Whether body bytes may follow the header.
    pub(crate) fn has_body(self) -> bool {
        matches!(self, Self::Allowed)
    }

    /// 📏 Whether the header may carry `Content-Length`.
    pub(crate) fn allows_content_length(self) -> bool {
        !matches!(self, Self::Forbidden)
    }
}

/// 🧾 What must happen to a response's `Content-Length` after the header
/// policy ran.
///
/// RFC 9110 §8.6 makes the declared length a property of the message content,
/// so only the body's writer knows it. A policy may remove the field (shorter
/// framing is always valid) but never replace the writer's value with a
/// different one, and a value it invents where the writer declared none is
/// dropped: that pair is a silent truncation on HTTP/1.1 and a protocol error
/// the client pays for on HTTP/2 and HTTP/3 (#261).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ContentLengthVerdict {
    /// The policy left the writer's declaration alone, or removed it.
    Keep,
    /// The policy replaced it; the writer's value goes back.
    Restore,
    /// The writer declared no length, and the policy invented one.
    Drop,
}

/// 🧾 Compares the body writer's declaration with what the policy left behind.
pub(crate) fn content_length_verdict(
    written: Option<&[u8]>,
    after: Option<&[u8]>,
) -> ContentLengthVerdict {
    match (written, after) {
        (Some(written), Some(after)) if written == after => ContentLengthVerdict::Keep,
        (Some(_), Some(_)) => ContentLengthVerdict::Restore,
        // 🚫 An explicit removal is safe: chunked or close-delimited framing
        // always describes the body that follows.
        (Some(_), None) | (None, None) => ContentLengthVerdict::Keep,
        (None, Some(_)) => ContentLengthVerdict::Drop,
    }
}

// MARK: - Request framing

/// 🚫 Why a request's message framing cannot be trusted.
///
/// Each variant is a way for this proxy and the origin behind it to disagree
/// about where one request ends and the next begins. That disagreement is the
/// whole of HTTP request smuggling, so the answer is always to refuse the
/// request rather than to guess well.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FramingRejection {
    /// The message carries both `Content-Length` and `Transfer-Encoding`.
    AmbiguousLength,
    /// `Transfer-Encoding` appeared on a protocol that forbids it entirely.
    TransferEncodingForbidden,
    /// `Content-Length` was not `1*DIGIT` (RFC 9110 §8.6).
    MalformedContentLength,
    /// More than one `Content-Length`, so the body length is a matter of
    /// opinion (RFC 9110 §8.6).
    RepeatedContentLength,
    /// An HTTP/1.1 request arrived without a `Host` field.
    MissingHost,
    /// More than one `Host` field, so the virtual host is a matter of opinion.
    AmbiguousHost,
    /// `Host` carried something that is not a bare authority.
    MalformedHost,
}

impl FramingRejection {
    /// A reason safe to hand back to the client: it names the offending field
    /// without echoing the attacker's own bytes.
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::AmbiguousLength => "Ambiguous Message Framing",
            Self::TransferEncodingForbidden => "Transfer-Encoding Not Allowed",
            Self::MalformedContentLength => "Malformed Content-Length",
            Self::RepeatedContentLength => "Repeated Content-Length",
            Self::MissingHost => "Missing Host Header",
            Self::AmbiguousHost => "Ambiguous Host Header",
            Self::MalformedHost => "Malformed Host Header",
        }
    }
}

/// 🛡️ Rejects requests whose length is open to more than one reading.
///
/// The rules differ by protocol version, so the caller passes the version it
/// actually parsed rather than the one the client claimed:
///
/// - **HTTP/1.1** — carrying both `Content-Length` and `Transfer-Encoding` is
///   forbidden to senders and "ought to be handled as an error" by recipients
///   (RFC 9112 §6.1). ⚠️ In practice this branch does not fire today: Pingora
///   settles the ambiguity while parsing, removing `Content-Length` and
///   disabling keepalive (`pingora-core-0.9.0`
///   `protocols/http/v1/server.rs:404`), so by the time any filter runs the
///   evidence is already gone. The check stays as defence in depth for the day
///   that behaviour changes under us, and
///   `test_conflicting_length_headers_cannot_smuggle_a_second_request` is what
///   actually holds Pingora to it.
/// - **HTTP/2 and HTTP/3** — `Transfer-Encoding` is not merely discouraged, it
///   is forbidden outright (RFC 9113 §8.2.2, RFC 9114 §4.1), because those
///   protocols carry their own framing.
///
/// `Content-Length` is validated on every version. `httparse` already rejects
/// negative and hex-looking values, but it accepts a leading `+`, and a value
/// like `+5` is the ideal smuggling primitive: lenient parsers read five bytes
/// and strict ones reject, so the two ends of a chain disagree about how much
/// body they just consumed.
/// 🛡️ Rejects requests whose length is open to more than one reading.
pub(crate) fn check_request_framing(
    version: http::Version,
    headers: &HeaderMap,
) -> Result<(), FramingRejection> {
    let has_transfer_encoding = headers.contains_key(http::header::TRANSFER_ENCODING);
    let has_content_length = headers.contains_key(http::header::CONTENT_LENGTH);

    if has_transfer_encoding {
        if version == http::Version::HTTP_2 || version == http::Version::HTTP_3 {
            return Err(FramingRejection::TransferEncodingForbidden);
        }
        if has_content_length {
            return Err(FramingRejection::AmbiguousLength);
        }
    }

    // 🔢 RFC 9110 §8.6: `Content-Length = 1*DIGIT`. No sign, no whitespace, no
    // empty value.
    let mut lengths = 0;
    for value in headers.get_all(http::header::CONTENT_LENGTH) {
        lengths += 1;
        if content_length_value_invalid(value.as_bytes()) {
            return Err(FramingRejection::MalformedContentLength);
        }
    }
    // 🛡️ And exactly one of them. §8.6 requires refusing a message whose
    // lengths disagree and permits refusing one that repeats the same value;
    // this takes the single rule, because "how many bytes is this body" is not
    // a question two readers may answer differently. Grammar was already
    // checked per duplicate — that is not the same as checking there is one.
    if lengths > 1 {
        return Err(FramingRejection::RepeatedContentLength);
    }

    Ok(())
}

/// 🔢 True when a `Content-Length` field value violates RFC 9110 §8.6's
/// `1*DIGIT` grammar (empty, signed, whitespace-padded, or non-digit bytes).
fn content_length_value_invalid(raw: &[u8]) -> bool {
    raw.is_empty() || !raw.iter().all(u8::is_ascii_digit)
}

/// 🛡️ Rejects an HTTP/3 request whose raw header list carries untrustworthy
/// framing, without materializing an [`http::HeaderMap`] just to validate it.
///
/// `quiche` already enforces H3's wire framing, so what this proxy still has to
/// police is `Transfer-Encoding` (forbidden outright), `Content-Length`
/// (`1*DIGIT`, and exactly one of them) and `Host` (at most one). The same rule
/// set as [`check_request_framing`] and [`check_request_host`], expressed over
/// the header list `parse_h3_request` already owns, so the H3 event loop does
/// not parse each header twice.
///
/// 🤡 Counting used to be missing here, and it mattered more than it looked.
/// The HTTP/3 request builder put fields in with `insert_header`, which
/// replaces, so a repeated `Content-Length` was silently collapsed to the last
/// one and never reached anything that could object. Keeping every value —
/// which is what a split `Cookie` needs — removes that accidental cover, so
/// the rule has to be stated rather than relied upon.
pub(crate) fn check_h3_request_framing(
    headers: &[(http::HeaderName, http::HeaderValue)],
) -> Result<(), FramingRejection> {
    let mut lengths = 0;
    let mut hosts = 0;
    for (name, value) in headers {
        if name == http::header::TRANSFER_ENCODING {
            return Err(FramingRejection::TransferEncodingForbidden);
        }
        if name == http::header::CONTENT_LENGTH {
            lengths += 1;
            if content_length_value_invalid(value.as_bytes()) {
                return Err(FramingRejection::MalformedContentLength);
            }
        } else if name == http::header::HOST {
            hosts += 1;
        }
    }
    if lengths > 1 {
        return Err(FramingRejection::RepeatedContentLength);
    }
    // 🌐 `check_request_host` skips HTTP/3 because `:authority` is validated by
    // its own parser — but a client may also send `Host` as an ordinary field,
    // and two of them would leave an HTTP/1 upstream choosing a site.
    if hosts > 1 {
        return Err(FramingRejection::AmbiguousHost);
    }
    Ok(())
}

/// 🏠 Requires Host on HTTP/1.1 and validates it whenever another protocol
/// supplies the ordinary field. H2 and H3 may carry authority separately, but
/// an invalid Host must not reach an HTTP/1 upstream through that exemption.
pub(crate) fn check_request_host(
    version: http::Version,
    headers: &HeaderMap,
) -> Result<(), FramingRejection> {
    let mut hosts = headers.get_all(http::header::HOST).into_iter();
    let Some(host) = hosts.next() else {
        return if version == http::Version::HTTP_11 {
            Err(FramingRejection::MissingHost)
        } else {
            Ok(())
        };
    };
    if hosts.next().is_some() {
        return Err(FramingRejection::AmbiguousHost);
    }
    if !request_host_is_valid(host.as_bytes()) {
        return Err(FramingRejection::MalformedHost);
    }
    Ok(())
}

/// 🏠 Shares Go net/http's Host character grammar across transports and the
/// HTTP/1 header handoff. Paths, userinfo, fragments, non-ASCII bytes, and
/// whitespace must fail before routing or reconciling absolute-form authority.
/// Empty values name no site; the caller owns their protocol-specific response.
pub fn request_host_is_valid(raw: &[u8]) -> bool {
    // ⚡ Compile the grammar once so each request byte needs only a lookup.
    static HOST_BYTES: [bool; 256] = {
        let alphabet =
            b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!$%&'()*+,-.:;=[]_~";
        let mut allowed = [false; 256];
        let mut index = 0;
        while index < alphabet.len() {
            allowed[alphabet[index] as usize] = true;
            index += 1;
        }
        allowed
    };
    !raw.is_empty() && raw.iter().all(|byte| HOST_BYTES[usize::from(*byte)])
}

/// 🧭 Resolves `.` and `..` in a request path, the way nginx and Caddy do.
///
/// A path arriving at a proxy is supposed to be normalized already
/// (RFC 9110 §4.2.3), so these segments are not a client convenience — left
/// alone they let a request match one route while the origin resolves it to a
/// different resource. `GET /api/../admin/x` would match an `/api/*` route
/// here, so a policy bound to `/admin/*` never runs, and the origin — which
/// almost certainly normalizes — serves `/admin/x` anyway.
///
/// Resolving rather than refusing is the deliberate choice: both reference
/// implementations answer 403 for that request because the policy on the
/// resolved path is what runs, and matching them matters more than the
/// marginally stricter 400 that refusing would give. The security property is
/// identical either way — routing decides on the same path the origin will.
///
/// Escapes whose byte is *unreserved* — alphanumerics and `-._~` — are decoded
/// first, because they carry no meaning: RFC 3986 §6.2.2.2 says a normalizer
/// must decode them, so `%70rivate` and `private` are the same path spelled two
/// ways. Leaving them encoded is how a matcher and the thing it guards come to
/// disagree; `path /private/*` would miss `/%70rivate/x` while an origin that
/// normalizes serves it. `%2e` falls out of this rule, which is why an encoded
/// traversal is resolved like a plain one.
///
/// **Nothing else is decoded**, and that is a security property rather than an
/// omission. Turning `%2f` into a separator would invent structure the client
/// did not send, and decoding `%25` would let a double-encoded traversal
/// collapse into a real one on a second pass. Decoding only unreserved bytes
/// also keeps the result a valid URI, which matters because this rewrites the
/// request that goes upstream — a decoded `%20` would put a raw space in a
/// request line. Where a name has to become a *filename* rather than a URI, the
/// remaining escapes are decoded at that boundary instead; see the static file
/// server's `resolve_path`.
///
/// `..` can never climb above the root. A *leading* run of slashes collapses to
/// one (`//a` becomes `/a`, which is what Caddy and nginx do), while empty
/// segments inside or at the end of the path survive: RFC 3986 §3.3 makes the
/// empty string a segment, and §5.2.4 removes dot segments only. Collapsing an
/// interior `//` would rewrite a target an upstream may have signed (#275).
/// Returns `None` when the path is already normal, so the common request pays
/// for a scan and no allocation.
/// 🛡️ Whether a request target encodes both a dot and a separator.
///
/// `%2e%2e%2f` is a traversal spelled entirely in escapes. Decoding it would
/// turn a handler path such as `/tpl/../secret` into `/secret`, outside the
/// route that owns it; refusing the spelling before routing keeps the decision
/// fail-closed without letting a raw fallback run a handler its guard was not
/// evaluated for. A literal `%2e%2f` in a filename is not a name any URL needs
/// to spell, so refusing it is the safe trade.
pub(crate) fn contains_encoded_traversal(path: &str) -> bool {
    let bytes = path.as_bytes();
    let mut encoded_dot = false;
    let mut encoded_separator = false;
    for window in bytes.windows(3) {
        if window.eq_ignore_ascii_case(b"%2e") {
            encoded_dot = true;
        } else if window.eq_ignore_ascii_case(b"%2f") || window.eq_ignore_ascii_case(b"%5c") {
            encoded_separator = true;
        }
        if encoded_dot && encoded_separator {
            return true;
        }
    }
    if !encoded_separator {
        return false;
    }
    // 🛡️ A *literal* dot immediately before an encoded separator is the same
    // traversal once a matcher decodes the separator: `/admin.php/..%2fnope.php`
    // is `/nope.php` to the guard but `/admin.php` to the FastCGI split. The
    // encoded-dot scan above misses it because the dots are literal.
    //
    // 📌 Only the adjacency matters. A literal `..` elsewhere in a path that
    // happens to carry an encoded slash is not this shape — `/d/<x%2Fy>/..`
    // normalises to `/d/`, and rejecting it would refuse ordinary requests.
    bytes.windows(4).any(|window| {
        window[0] == b'.'
            && (window[1..].eq_ignore_ascii_case(b"%2f")
                || window[1..].eq_ignore_ascii_case(b"%5c"))
    })
}

pub(crate) fn normalize_request_path(path: &str) -> Option<String> {
    // 🧾 The query comes off first, before anything is decoded or resolved. It
    // is not a path, and normalizing it like one is wrong: `decode_encoded_dots`
    // used to run over the whole target, so `?next=%2e%2e%2fetc` was rewritten
    // to `?next=..%2fetc` on its way upstream — a value this proxy has no
    // business editing.
    let (raw_path, query) = match path.split_once('?') {
        Some((raw_path, query)) => (raw_path, Some(query)),
        None => (path, None),
    };

    let decoded = decode_unreserved_escapes(raw_path);
    let source = decoded.as_deref().unwrap_or(raw_path);

    // 🍃 A cheap scan first, so an ordinary request allocates nothing. No
    // slicing by index: this reads attacker-controlled bytes, and `path[1..]`
    // panics on an empty string or a multi-byte first character — which, with
    // `panic = "abort"`, would be a remote kill rather than a bad request.
    let needs_work = decoded.is_some()
        || source.contains("//")
        || source
            .split('/')
            .any(|segment| segment == "." || segment == "..");
    if !needs_work {
        return None;
    }

    let mut out = remove_dot_segments(source);
    // 🧼 Only a leading run collapses. Interior and trailing empty segments
    // are part of the target the client wrote, so they leave unchanged.
    let leading = out.len() - out.trim_start_matches('/').len();
    if leading > 1 {
        out.replace_range(..leading, "/");
    }
    if out.is_empty() {
        out.push('/');
    }
    if let Some(query) = query {
        out.push('?');
        out.push_str(query);
    }

    (out != path).then_some(out)
}

/// 🧼 RFC 3986 §5.2.4 `remove_dot_segments`, verbatim.
///
/// 📚 Currency checked on 2026-10-07: RFC 3986 is still Internet Standard 66,
/// updated only by RFC 7320 / RFC 8820 (URI design and ownership, not path
/// syntax), and none of the eighteen open errata changes this algorithm — 4547
/// and 4789 (held for document update) touch §5.4.2's examples and §5.2.3's
/// merge condition, not §5.2.4.
///
/// The four rules that matter here: `.` segments disappear, `..` removes the
/// last segment of the output (which may be empty — that is what makes
/// `/a//../b` become `/a/b` rather than `/b`), a leading `..` is absorbed by
/// the root, and everything else — including an empty segment — moves to the
/// output untouched. The caller collapses a leading run of slashes afterwards.
fn remove_dot_segments(path: &str) -> String {
    let mut input = path;
    let mut out = String::with_capacity(path.len());
    while !input.is_empty() {
        if let Some(rest) = input
            .strip_prefix("../")
            .or_else(|| input.strip_prefix("./"))
        {
            input = rest;
        } else if input.starts_with("/./") {
            // Replace the `/./` prefix with `/`.
            input = &input[2..];
        } else if input == "/." {
            input = "/";
        } else if input.starts_with("/../") {
            // Replace the `/../` prefix with `/` and drop the last segment.
            input = &input[3..];
            remove_last_segment(&mut out);
        } else if input == "/.." {
            input = "/";
            remove_last_segment(&mut out);
        } else if input == "." || input == ".." {
            input = "";
        } else {
            // Move the first path segment, with its leading `/` when it has
            // one, up to (but not including) the next `/`.
            let end = match input.strip_prefix('/') {
                Some(rest) => match rest.find('/') {
                    Some(index) => index + 1,
                    None => input.len(),
                },
                None => match input.find('/') {
                    Some(index) => index,
                    None => input.len(),
                },
            };
            out.push_str(&input[..end]);
            input = &input[end..];
        }
    }
    out
}

/// ✂️ Removes the last segment from the output buffer, with its `/`.
fn remove_last_segment(out: &mut String) {
    match out.rfind('/') {
        Some(index) => out.truncate(index),
        None => out.clear(),
    }
}

/// 🔤 Decodes escapes whose byte is unreserved, leaving every other escape alone.
///
/// `None` when there was nothing to do, so the ordinary request allocates
/// nothing. One pass and no recursion: an escape produced *by* this decode is
/// never looked at again, which is what stops `%252e` from becoming `.` in two
/// steps.
fn decode_unreserved_escapes(path: &str) -> Option<String> {
    if !path.contains('%') {
        return None;
    }

    let bytes = path.as_bytes();
    let mut out: Option<String> = None;
    let mut index = 0;
    while index < bytes.len() {
        match decoded_unreserved(bytes, index) {
            Some(byte) => {
                // 🧾 Seeded with everything before this first escape. Without
                // that, a path whose first escape is not at the start loses its
                // prefix — and the rebuild below hides it whenever the lost
                // prefix is exactly the leading slash, which is most of them.
                let out = out.get_or_insert_with(|| {
                    let mut seeded = String::with_capacity(path.len());
                    seeded.push_str(&path[..index]);
                    seeded
                });
                out.push(byte as char);
                index += 3;
            }
            None => {
                // 🧾 Advanced by a whole character, never by a byte.
                //
                // 🤡 This used to copy `&path[index..index + 1]`, under a comment
                // arguing it was safe because the bytes copied one at a time are
                // ASCII. That reasoned about the byte array while the code
                // indexed the *string*: a one-byte slice inside a multi-byte
                // character panics, and with `panic = "abort"` in release that is
                // the process, not the request. `/%4A¡` was enough.
                //
                // `index` is always a character boundary here — it starts at 0
                // and moves either by three ASCII bytes of a `%XX` or by one
                // whole character — so `chars().next()` is never `None`.
                let Some(character) = path[index..].chars().next() else {
                    break;
                };
                if let Some(out) = out.as_mut() {
                    out.push(character);
                }
                index += character.len_utf8();
            }
        }
    }
    out
}

/// 🔤 The byte a three-character escape at `index` stands for, when that byte is
/// unreserved. `None` for anything else — a short window, a malformed escape, or
/// a byte that is reserved and so must stay encoded.
fn decoded_unreserved(bytes: &[u8], index: usize) -> Option<u8> {
    let window = bytes.get(index..index + 3)?;
    let [b'%', high, low] = window else {
        return None;
    };
    let byte = (hex_digit(*high)? << 4) | hex_digit(*low)?;
    // 🛡️ RFC 3986 §2.3 `unreserved`. Everything outside it — separators,
    // sub-delimiters, `%`, spaces, and every non-ASCII byte — stays as it
    // arrived.
    let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
    unreserved.then_some(byte)
}

/// 🔢 One hex digit's value, either case.
fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers_of(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(
                http::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                http::HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    // MARK: - Property tests
    //
    // 💥 `panic = "abort"` is set for release builds, so a panic anywhere on the
    // request path is not an error message — it is the whole process dying at a
    // remote client's choosing. These validators read attacker-controlled bytes
    // before anything else does, which makes "never panics, for any input" the
    // property worth proving rather than assuming.

    proptest::proptest! {
        #[test]
        fn framing_never_panics(value in ".*", te in ".*") {
            let mut headers = HeaderMap::new();
            if let Ok(value) = http::HeaderValue::from_str(&value) {
                headers.append(http::header::CONTENT_LENGTH, value);
            }
            if let Ok(te) = http::HeaderValue::from_str(&te) {
                headers.append(http::header::TRANSFER_ENCODING, te);
            }
            for version in [
                http::Version::HTTP_10,
                http::Version::HTTP_11,
                http::Version::HTTP_2,
                http::Version::HTTP_3,
            ] {
                let _ = check_request_framing(version, &headers);
                let _ = check_request_host(version, &headers);
            }
        }

        #[test]
        fn normalizing_never_panics(path in ".*") {
            let _ = normalize_request_path(&path);
        }

        #[test]
        fn a_normalized_path_has_no_traversal_left(
            prefix in "[a-z/]{0,12}",
            dots in proptest::sample::select(vec!["..", ".", "%2e%2e", "%2E.", ".%2e"]),
            suffix in "[a-z/]{0,12}",
        ) {
            // 🛡️ The security property, stated directly: whatever went in, what
            // routing sees afterwards contains no segment that could resolve
            // somewhere else at the origin.
            let path = format!("/{prefix}/{dots}/{suffix}");
            let normalized = normalize_request_path(&path).unwrap_or(path.clone());
            let settled = normalize_request_path(&normalized);
            proptest::prop_assert!(
                settled.is_none(),
                "{path:?} normalized to {normalized:?}, which still needs work"
            );
            proptest::prop_assert!(
                !normalized.split('/').any(|s| s == "." || s == ".."),
                "{path:?} normalized to {normalized:?}, which still contains traversal"
            );
        }

        #[test]
        fn normalizing_never_escapes_the_root(depth in 1usize..8) {
            // 🧱 However many times a client climbs, it cannot get above `/`.
            let path = format!("/{}", "../".repeat(depth));
            let normalized = normalize_request_path(&path).unwrap_or(path);
            proptest::prop_assert!(
                normalized.starts_with('/') && !normalized.contains(".."),
                "climbing produced {normalized:?}"
            );
        }

        #[test]
        fn a_content_length_of_only_digits_is_always_accepted(digits in "[0-9]{1,18}") {
            // 🔢 The inverse of the rejection rule, so a future tightening cannot
            // quietly start refusing ordinary requests.
            let headers = headers_of(&[("content-length", &digits)]);
            proptest::prop_assert_eq!(
                check_request_framing(http::Version::HTTP_11, &headers),
                Ok(())
            );
        }
    }

    #[test]
    fn host_must_be_present_exactly_once_and_well_formed() {
        let ok = headers_of(&[("host", "example.test:8443")]);
        assert_eq!(check_request_host(http::Version::HTTP_11, &ok), Ok(()));

        assert_eq!(
            check_request_host(http::Version::HTTP_11, &headers_of(&[])),
            Err(FramingRejection::MissingHost)
        );
        assert_eq!(
            check_request_host(
                http::Version::HTTP_11,
                &headers_of(&[("host", "a.test"), ("host", "evil.test")])
            ),
            Err(FramingRejection::AmbiguousHost)
        );
        for bad in ["a b", "a\tb", "a/b", "a\\b", "a?b", "a#b", "a@b", ""] {
            assert_eq!(
                check_request_host(http::Version::HTTP_11, &headers_of(&[("host", bad)])),
                Err(FramingRejection::MalformedHost),
                "Host {bad:?} must be refused"
            );
        }
    }

    #[test]
    fn host_is_not_required_before_http_1_1() {
        // 🕰️ HTTP/1.0 predates the field, so its absence is not an error.
        assert_eq!(
            check_request_host(http::Version::HTTP_10, &headers_of(&[])),
            Ok(())
        );
        // 🔀 H2 and H3 carry `:authority`; their own parsers own this rule.
        assert_eq!(
            check_request_host(http::Version::HTTP_2, &headers_of(&[])),
            Ok(())
        );
    }

    #[test]
    fn traversal_is_resolved_the_way_nginx_and_caddy_resolve_it() {
        for (input, expected) in [
            ("/api/../admin/x", "/admin/x"),
            ("/api/%2e%2e/admin/x", "/admin/x"),
            ("/api/%2E%2E/admin/x", "/admin/x"),
            ("/admin/./x", "/admin/x"),
            ("//admin/x", "/admin/x"),
            ("///a//b", "/a//b"),
            // 🔁 `..` removes the last segment, and an empty segment is one:
            // `/a//../b` loses the empty segment, not the `a`.
            ("/a//../b", "/a/b"),
            ("/a/b/../../c", "/c"),
            // 🔁 A trailing `..` leaves the slash that replaces it: RFC 3986
            // §5.2.4 step 2C removes the last segment, and step 2E then moves
            // the `/` that remains. nginx's complex-URI parser lands on the
            // same string (`u -= 4`, back to the previous `/`, `u++`).
            ("/a/b/..", "/a/"),
        ] {
            assert_eq!(
                normalize_request_path(input).as_deref(),
                Some(expected),
                "{input:?} must normalize to {expected:?}"
            );
        }
    }

    /// 🧼 An interior or trailing empty segment is a segment, so a path that
    /// holds one is already normal and the normalizer says so by changing
    /// nothing — the request the upstream receives is the one the client
    /// signed (#275).
    #[test]
    fn interior_empty_segments_survive_normalization() {
        for path in ["/a//b", "/a//b/", "/a//b//", "/"] {
            assert_eq!(
                normalize_request_path(path),
                None,
                "{path:?} must not be rewritten"
            );
        }
        // The root absorbs a leading climb, and the leading run collapses,
        // while the interior empty segment that follows survives.
        assert_eq!(normalize_request_path("/..//a").as_deref(), Some("/a"));
    }

    #[test]
    fn normalizing_cannot_climb_above_the_root() {
        // 🧱 `..` at the root is absorbed, never an escape.
        assert_eq!(
            normalize_request_path("/../secret").as_deref(),
            Some("/secret")
        );
        assert_eq!(normalize_request_path("/../../..").as_deref(), Some("/"));
    }

    #[test]
    fn normalizing_preserves_query_and_trailing_slash() {
        assert_eq!(
            normalize_request_path("/api/../admin/?x=1").as_deref(),
            Some("/admin/?x=1")
        );
        assert_eq!(normalize_request_path("/a/./b/").as_deref(), Some("/a/b/"));
    }

    /// 🔤 A percent-escape whose byte is *unreserved* means nothing — RFC 3986
    /// §6.2.2.2 says a normalizer must decode it. Leaving it encoded is how a
    /// path matcher and the thing it guards come to disagree: `path /private/*`
    /// does not match `/%70rivate/x`, and an origin that normalizes serves
    /// `/private/x` anyway.
    #[test]
    fn unreserved_escapes_are_decoded_because_they_carry_no_meaning() {
        for (input, expected) in [
            ("/%70rivate/x", "/private/x"),
            ("/%41%42%43", "/ABC"),
            ("/a%2Db", "/a-b"),
            ("/a%5Fb", "/a_b"),
            ("/a%7Eb", "/a~b"),
            ("/%31%32%33", "/123"),
        ] {
            assert_eq!(
                normalize_request_path(input).as_deref(),
                Some(expected),
                "{input:?} must normalize to {expected:?}"
            );
        }
    }

    /// 🛡️ Everything else stays encoded, and that is the security property.
    ///
    /// Decoding `%2f` would invent a path separator the client did not send, and
    /// decoding `%25` would let a double-encoded traversal collapse into a real
    /// one on a second pass. Both are refusals to guess, not omissions.
    #[test]
    fn reserved_escapes_are_never_decoded_into_the_uri() {
        for path in [
            "/api/a%2fb",
            "/api/a%2Fb",
            "/api/a%5Cb",
            "/api/%252e%252e/x",
            "/api/a%20b",
            "/api/a%00b",
            "/api/%E6%96%87.txt",
        ] {
            assert_eq!(
                normalize_request_path(path),
                None,
                "{path:?} must reach the origin exactly as it arrived"
            );
        }
    }

    /// 💥 A non-ASCII byte after an escape must not panic the process.
    ///
    /// 🤡 Found by the proptest beside this one, on a clean Linux run, after the
    /// change had already been pushed. The decoder copied unmatched input with
    /// `&path[index..index + 1]` — a one-*byte* slice of a `str`, which panics
    /// when that byte is in the middle of a character. The comment above it
    /// argued the copy was safe because "the only bytes copied one at a time are
    /// ASCII", reasoning about the byte array while the code indexed the string.
    ///
    /// With `panic = "abort"` in the release profile this is not a bad request,
    /// it is the whole process dying — and `/%4A¡` is nine bytes any client can
    /// send. The proptest is kept randomized, so the exact input is pinned here
    /// as well: a seed that finds it once must not be needed to find it again.
    #[test]
    fn a_multibyte_character_after_an_escape_does_not_panic() {
        for path in [
            "%4A¡",
            "/%4A¡",
            "/a/%41é/b",
            "/%2e%2e/文件.txt",
            "/前綴%41後綴",
            "/%41\u{1F600}",
            "/é%41",
        ] {
            // 🎯 The assertion is that this returns at all.
            let _ = normalize_request_path(path);
        }
    }

    /// 🔤 …and the characters survive the trip rather than being mangled.
    #[test]
    fn a_multibyte_character_is_copied_through_intact() {
        assert_eq!(
            normalize_request_path("/%41文件.txt").as_deref(),
            Some("/A文件.txt")
        );
        assert_eq!(
            normalize_request_path("/前綴/%2e%2e/後綴").as_deref(),
            Some("/後綴")
        );
    }

    /// 🧾 The query is not a path and must not be normalized like one.
    ///
    /// `decode_encoded_dots` used to run over the whole path-and-query, so a
    /// `%2e` inside a query value was rewritten to `.` on its way upstream —
    /// changing a value this proxy has no business touching.
    #[test]
    fn the_query_string_is_left_untouched() {
        assert_eq!(
            normalize_request_path("/a/./b?next=%2e%2e%2fetc").as_deref(),
            Some("/a/b?next=%2e%2e%2fetc")
        );
        assert_eq!(normalize_request_path("/ok?v=%2e"), None);
        assert_eq!(normalize_request_path("/ok?v=%70"), None);
    }

    #[test]
    fn ordinary_paths_are_left_exactly_alone() {
        // 🍃 `None` means no allocation and no rewriting for the common request.
        for path in [
            "/api/users",
            "/static/ok.txt",
            "/a..b/c",
            "/...",
            "/file.tar.gz",
            "/",
            "/api/%252e%252e/x",
            "/api/a%2fb",
        ] {
            assert_eq!(
                normalize_request_path(path),
                None,
                "{path:?} is already normal and must not be rewritten"
            );
        }
    }

    #[test]
    fn framing_accepts_a_single_well_formed_length() {
        assert_eq!(
            check_request_framing(
                http::Version::HTTP_11,
                &headers_of(&[("content-length", "5")])
            ),
            Ok(())
        );
        assert_eq!(
            check_request_framing(
                http::Version::HTTP_11,
                &headers_of(&[("transfer-encoding", "chunked")])
            ),
            Ok(())
        );
        assert_eq!(
            check_request_framing(http::Version::HTTP_11, &headers_of(&[])),
            Ok(())
        );
    }

    #[test]
    fn framing_rejects_content_length_with_transfer_encoding() {
        // 🚨 Both header orders, because a parser that only looks at the first
        // length field it meets would disagree depending on the order.
        assert_eq!(
            check_request_framing(
                http::Version::HTTP_11,
                &headers_of(&[("content-length", "6"), ("transfer-encoding", "chunked")])
            ),
            Err(FramingRejection::AmbiguousLength)
        );
        assert_eq!(
            check_request_framing(
                http::Version::HTTP_11,
                &headers_of(&[("transfer-encoding", "chunked"), ("content-length", "6")])
            ),
            Err(FramingRejection::AmbiguousLength)
        );
    }

    #[test]
    fn framing_rejects_transfer_encoding_on_h2_and_h3() {
        for version in [http::Version::HTTP_2, http::Version::HTTP_3] {
            assert_eq!(
                check_request_framing(version, &headers_of(&[("transfer-encoding", "chunked")])),
                Err(FramingRejection::TransferEncodingForbidden),
                "Transfer-Encoding must be refused on {version:?}"
            );
        }
    }

    #[test]
    fn h3_framing_matches_the_shared_rule_set() {
        // 📋 The raw-list variant must reach the same verdict as the
        // HeaderMap variant for every framing decision the H3 event loop can
        // produce.
        for headers in [
            vec![],
            vec![("content-length", "5")],
            vec![("Content-Length", "5")],
            vec![("content-length", "5"), ("content-length", "5")],
            vec![("transfer-encoding", "chunked")],
            vec![("Transfer-Encoding", "chunked"), ("content-length", "6")],
            vec![("content-length", "")],
            vec![("content-length", "5 ")],
            vec![("content-length", "-5")],
            vec![("content-length", "5"), ("content-length", "x")],
            vec![("content-length", "5"), ("Content-Length", "6")],
        ] {
            let list: Vec<(http::HeaderName, http::HeaderValue)> = headers
                .iter()
                .map(|(name, value)| {
                    (
                        http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                        http::HeaderValue::from_str(value).unwrap(),
                    )
                })
                .collect();
            let mut map = http::HeaderMap::new();
            for (name, value) in &list {
                map.append(name.clone(), value.clone());
            }
            assert_eq!(
                check_h3_request_framing(&list),
                check_request_framing(http::Version::HTTP_3, &map),
                "H3 list framing diverged from the shared rule for {headers:?}"
            );
        }
    }

    #[test]
    fn framing_rejects_content_length_that_is_not_all_digits() {
        for bad in ["+5", " 5", "5 ", "", "5,5", "0x5", "-1", "५"] {
            // `http` 1.6 rejects non-ASCII bytes in `from_str`; use `from_bytes`
            // so the raw obs-text digit still exercises `check_request_framing`.
            let mut headers = HeaderMap::new();
            headers.append(
                http::header::CONTENT_LENGTH,
                http::HeaderValue::from_bytes(bad.as_bytes()).unwrap(),
            );
            assert_eq!(
                check_request_framing(http::Version::HTTP_11, &headers),
                Err(FramingRejection::MalformedContentLength),
                "Content-Length {bad:?} must be refused"
            );
        }
    }

    #[test]
    fn framing_checks_every_duplicate_content_length() {
        // 🧮 The first value is valid, so a check that stopped at `get()`
        // instead of `get_all()` would let this through.
        assert_eq!(
            check_request_framing(
                http::Version::HTTP_11,
                &headers_of(&[("content-length", "5"), ("content-length", "+5")])
            ),
            Err(FramingRejection::MalformedContentLength)
        );
    }

    #[test]
    fn cors_preflight_rejects_disallowed_methods() {
        let mut headers = HeaderMap::new();
        headers.insert("origin", "https://app.example".parse().unwrap());
        headers.insert("access-control-request-method", "DELETE".parse().unwrap());

        let decision = evaluate_cors(
            &Method::OPTIONS,
            &headers,
            &["https://app.example".to_string()],
            &["GET".to_string()],
            &["content-type".to_string()],
            &[],
            false,
            600,
        );
        assert!(matches!(
            decision,
            CorsDecision::Respond {
                status: 403,
                body: "CORS method not allowed",
                ..
            }
        ));
    }

    #[test]
    fn cors_simple_request_builds_shared_response_policy() {
        let mut headers = HeaderMap::new();
        headers.insert("origin", "https://app.example".parse().unwrap());

        let decision = evaluate_cors(
            &Method::GET,
            &headers,
            &["https://app.example".to_string()],
            &["GET".to_string()],
            &[],
            &["x-request-id".to_string()],
            true,
            600,
        );
        let CorsDecision::Continue(policy) = decision else {
            panic!("expected a continuing CORS policy");
        };
        assert_eq!(
            policy
                .set_headers()
                .collect::<HashMap<&str, &str>>()
                .get("access-control-allow-origin"),
            Some(&"https://app.example")
        );
    }

    /// 🔤 Prefix and suffix strips agree with the case-insensitive route
    /// matcher (#214): a route chosen for `/api/x` by `/API/*` must strip it.
    #[test]
    fn rewrite_strips_prefix_and_suffix_without_regard_to_case() {
        let rewrites = [
            rewrite_uri("/api/users?q=1", Some("/API"), None, None, None, None),
            rewrite_uri("/Api", Some("/aPI"), None, None, None, None),
            rewrite_uri("/apiary", Some("/API"), None, None, None, None),
            rewrite_uri("/other", Some("/API"), None, None, None, None),
            rewrite_uri("/index.php", None, Some(".PHP"), None, None, None),
            rewrite_uri("/x/\u{e9}A", Some("/X/\u{e9}"), None, None, None, None),
            rewrite_uri("/x/\u{e9}a", Some("/X/\u{c9}"), None, None, None, None),
        ];
        assert_eq!(
            rewrites,
            [
                "/users?q=1",
                "/",
                "/ary",
                "/other",
                "/index",
                "/A",
                // 🧭 The fold is ASCII only, like the route matcher's, so an
                // accented capital is a different letter.
                "/x/\u{e9}a",
            ]
        );
    }

    #[test]
    fn rewrite_preserves_query_and_capture_groups() {
        let regex = Regex::new(r"^/old/(.*)$").unwrap();
        assert_eq!(
            rewrite_uri(
                "/old/path?q=1",
                None,
                None,
                None,
                Some(&regex),
                Some("/new/$1"),
            ),
            "/new/path?q=1"
        );
    }

    #[test]
    fn repeated_append_mutations_preserve_every_value() {
        let mut policy = ResponseHeaderPolicy::default();
        policy.add("vary", "Origin");
        policy.add("vary", "Accept-Encoding");
        assert_eq!(
            policy.add_headers().collect::<Vec<_>>(),
            vec![("vary", "Origin"), ("vary", "Accept-Encoding")]
        );
    }

    #[test]
    fn encoded_traversal_is_recognized_before_decoding() {
        assert!(contains_encoded_traversal(
            "/tpl/%2e%2e%2f%2e%2e%2fetc%2fpasswd"
        ));
        assert!(contains_encoded_traversal("/%2E%2Fadmin"));
        assert!(!contains_encoded_traversal("/%2fadmin/secret"));
        assert!(!contains_encoded_traversal("/file%2Etxt"));
        assert!(!contains_encoded_traversal("/ordinary/path"));
        // 🛡️ A literal dot segment before an encoded separator is traversal
        // once the matcher decodes the separator; the FastCGI split would
        // otherwise pick the protected prefix.
        assert!(contains_encoded_traversal("/admin.php/..%2fnope.php"));
        assert!(contains_encoded_traversal("/admin.php/..%5Cnope.php"));
        assert!(contains_encoded_traversal("/admin.php/.%2fnope.php"));
    }

    #[test]
    fn authority_host_supports_ports_and_bracketed_ipv6() {
        assert_eq!(authority_host("example.com:8443"), "example.com");
        assert_eq!(authority_host("example.com:"), "example.com");
        assert_eq!(authority_host("example.com"), "example.com");
        assert_eq!(authority_host("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(authority_host("2001:db8::1"), "2001:db8::1");
    }

    // ---- Via (RFC 9110 §7.6.3) ----

    #[test]
    fn proxy_owned_headers_never_override_an_outer_decision() {
        // 🧩 `headers_down` on a reverse_proxy route fills gaps; it does not
        // get to overrule a `header` directive the operator wrote. Both
        // transports rely on this (server.rs and quic.rs both call it), and
        // the rule is one `or_insert` away from silently inverting.
        let mut policy = ResponseHeaderPolicy::default();
        policy.set("x-owner", "outer-middleware");

        let proxy_headers: BTreeMap<String, ConfigText> = [
            ("X-Owner".to_string(), ConfigText::literal("proxy-config")),
            (
                "x-only-proxy".to_string(),
                ConfigText::literal("proxy-config"),
            ),
        ]
        .into_iter()
        .collect();
        let request = RequestHeader::build("GET", b"/", None).unwrap();
        let vars = RequestVars::default();
        policy.merge_proxy_set(
            &proxy_headers,
            &ResponseTextResolution {
                req: &request,
                verified_client_ip: None,
                scheme: "http",
                vars: &vars,
            },
        );

        let response = applied(&policy, None);
        assert_eq!(
            header_values(&response, "x-owner"),
            vec!["outer-middleware"],
            "a proxy-owned header must not overwrite one the outer policy set"
        );
        assert_eq!(
            header_values(&response, "x-only-proxy"),
            vec!["proxy-config"],
            "a name the outer policy never set must still be filled in"
        );
    }

    #[test]
    fn a_replacement_keeps_only_its_latest_value() {
        // 📝 `set` replaces rather than appends, however many times it runs.
        let mut policy = ResponseHeaderPolicy::default();
        policy.set("x-set", "first");
        policy.set("X-Set", "second");
        assert_eq!(
            header_values(&applied(&policy, None), "x-set"),
            vec!["second"],
            "set must replace, and must be case-insensitive about the name"
        );
    }

    #[test]
    fn repeated_append_of_one_name_keeps_each_value() {
        // 🚨 Two appends of the same field name must emit both values. The
        // precomputed value used to be looked up by name, so the second
        // append re-emitted the first one's value.
        let mut policy = ResponseHeaderPolicy::default();
        policy.add("link", "</a.css>; rel=preload");
        policy.add("link", "</b.js>; rel=preload");
        assert_eq!(
            header_values(&applied(&policy, None), "link"),
            vec!["</a.css>; rel=preload", "</b.js>; rel=preload"]
        );
    }

    #[test]
    fn merged_cors_vary_survives_a_route_that_appends_its_own_vary() {
        // 🚨 The reachable form of the same defect: a route configured with
        // `header +Vary Accept-Encoding` merged with the CORS decision's own
        // `Vary: Origin`. Losing `Origin` lets a shared cache serve one
        // origin's CORS response to a different origin.
        let mut route = ResponseHeaderPolicy::default();
        route.add("vary", "Accept-Encoding");
        let mut cors = ResponseHeaderPolicy::default();
        cors.add("vary", "Origin");
        route.merge(cors);
        assert_eq!(
            header_values(&applied(&route, None), "vary"),
            vec!["Accept-Encoding", "Origin"]
        );
    }

    #[test]
    fn an_invalid_appended_value_still_reaches_its_own_error_path() {
        // 🛡️ A value that cannot become a `HeaderValue` falls back to the
        // string path, and must not borrow a neighbour's precompiled value.
        let mut policy = ResponseHeaderPolicy::default();
        policy.add("x-test", "fine");
        policy.add("x-test", "bad\u{0}value");
        let mut response = ResponseHeader::build(200, None).unwrap();
        let result = policy.apply_pingora(
            &mut response,
            &http::HeaderValue::from_static("req-1"),
            None,
        );
        assert!(
            result.is_err(),
            "an invalid header value must not be silently accepted"
        );
    }

    fn header_values(response: &ResponseHeader, name: &str) -> Vec<String> {
        response
            .headers
            .get_all(name)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect()
    }

    fn applied(policy: &ResponseHeaderPolicy, hop: Option<http::Version>) -> ResponseHeader {
        applied_to(policy, 200, hop)
    }

    fn applied_to(
        policy: &ResponseHeaderPolicy,
        status: u16,
        hop: Option<http::Version>,
    ) -> ResponseHeader {
        let mut response = ResponseHeader::build(status, None).unwrap();
        policy
            .apply_pingora(&mut response, &http::HeaderValue::from_static("req-1"), hop)
            .unwrap();
        response
    }

    /// 🧭 One `header` block written with `match { status … }`, in the shape the
    /// transports hand over: the operations collected by themselves, then
    /// merged with the gate that was written beside them.
    fn gated_block(
        policy: &mut ResponseHeaderPolicy,
        statuses: &[u16],
        build: impl FnOnce(&mut ResponseHeaderPolicy),
    ) {
        let mut ops = ResponseHeaderPolicy::default();
        build(&mut ops);
        policy.merge_block(
            Some(ResponseMatcher {
                status_codes: statuses.to_vec(),
                headers: std::collections::BTreeMap::new(),
            }),
            ops,
        );
    }

    fn via_values(response: &ResponseHeader) -> Vec<String> {
        response
            .headers
            .get_all("via")
            .iter()
            .map(|value| value.to_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn the_via_token_names_the_protocol_the_hop_arrived_on() {
        // Not the one it leaves by — a proxy taking HTTP/2 from a client and
        // HTTP/1.1 from an origin writes a different token in each direction.
        assert_eq!(via_version(http::Version::HTTP_10), "1.0");
        assert_eq!(via_version(http::Version::HTTP_11), "1.1");
        assert_eq!(via_version(http::Version::HTTP_2), "2.0");
        assert_eq!(via_version(http::Version::HTTP_3), "3.0");
        assert_eq!(via_value(http::Version::HTTP_2), "2.0 Pingclair");
    }

    #[test]
    fn a_proxied_response_carries_via_and_a_local_one_does_not() {
        let policy = ResponseHeaderPolicy::default();

        assert_eq!(
            via_values(&applied(&policy, Some(http::Version::HTTP_11))),
            vec!["1.1 Pingclair"]
        );
        // Nothing was proxied, so there is no hop to record and claiming one
        // would be a lie about the message's path.
        assert!(via_values(&applied(&policy, None)).is_empty());
    }

    #[test]
    fn via_is_appended_so_the_chain_in_front_of_us_survives() {
        // The whole point of the field is recording every intermediary. An
        // `insert` here would erase Cloudflare, or any proxy ahead of it, from
        // a header whose only job is to say who handled the message.
        let mut response = ResponseHeader::build(200, None).unwrap();
        response.insert_header("via", "1.1 upstream-cache").unwrap();
        ResponseHeaderPolicy::default()
            .apply_pingora(
                &mut response,
                &http::HeaderValue::from_static("req-1"),
                Some(http::Version::HTTP_11),
            )
            .unwrap();

        assert_eq!(
            via_values(&response),
            vec!["1.1 upstream-cache", "1.1 Pingclair"]
        );
    }

    #[test]
    fn removing_via_hides_the_chain_entirely() {
        // `-Via` is for operators who do not want their topology advertised,
        // so it has to drop the upstream's value too, not just ours.
        let mut policy = ResponseHeaderPolicy::default();
        policy.remove("Via");
        assert!(policy.suppresses_via());

        let mut response = ResponseHeader::build(200, None).unwrap();
        response.insert_header("via", "1.1 upstream-cache").unwrap();
        policy
            .apply_pingora(
                &mut response,
                &http::HeaderValue::from_static("req-1"),
                Some(http::Version::HTTP_11),
            )
            .unwrap();

        assert!(via_values(&response).is_empty());
    }

    #[test]
    fn suppression_survives_a_middleware_merge() {
        let mut outer = ResponseHeaderPolicy::default();
        let mut inner = ResponseHeaderPolicy::default();
        inner.remove("via");
        outer.merge(inner);
        assert!(outer.suppresses_via());
    }

    #[test]
    fn a_gated_block_applies_only_to_the_response_it_names() {
        let mut policy = ResponseHeaderPolicy::default();
        gated_block(&mut policy, &[404], |ops| ops.set("X-Conditional", "yes"));

        let not_found = applied_to(&policy, 404, None);
        assert_eq!(header_values(&not_found, "x-conditional"), ["yes"]);

        // 🚫 The same block on a response it does not name must do nothing —
        // including nothing to the headers it would otherwise have set.
        let ok = applied_to(&policy, 200, None);
        assert!(header_values(&ok, "x-conditional").is_empty());
    }

    #[test]
    fn a_gate_reads_the_response_the_unconditional_operations_produced() {
        // 🧭 Upstream evaluates each matcher as its turn comes, so a gate may
        // name a header an unconditional block set earlier in the same request.
        let mut policy = ResponseHeaderPolicy::default();
        policy.set("X-Origin", "yes");
        let mut ops = ResponseHeaderPolicy::default();
        ops.set("X-On-Origin", "seen");
        policy.merge_block(
            Some(ResponseMatcher {
                status_codes: Vec::new(),
                headers: [("X-Origin".to_string(), vec!["yes".to_string()])]
                    .into_iter()
                    .collect(),
            }),
            ops,
        );

        let response = applied_to(&policy, 200, None);
        assert_eq!(header_values(&response, "x-on-origin"), ["seen"]);
    }

    #[test]
    fn a_gated_block_outranks_an_unconditional_one() {
        // 🧭 Measured against Caddy: the gated block's work is deferred to the
        // moment the response header is written, so it lands last and wins the
        // field. `runtime/41/caddy/case-gated-and-ungated-set` is the transcript.
        let mut policy = ResponseHeaderPolicy::default();
        policy.set("X-Foo", "ungated");
        gated_block(&mut policy, &[404], |ops| ops.set("X-Foo", "gated"));

        assert_eq!(
            header_values(&applied_to(&policy, 404, None), "x-foo"),
            ["gated"]
        );
        assert_eq!(header_values(&applied(&policy, None), "x-foo"), ["ungated"]);
    }

    #[test]
    fn the_first_written_gated_block_wins_a_conflict() {
        // 🧭 Also measured: each block wraps the writer of the one before it, so
        // the block written last applies first and the first-written block ends
        // up overwriting it (`runtime/41/caddy/case-two-gated-sets`). Reversing
        // this loop would silently flip which block an operator's configuration
        // obeys.
        let mut policy = ResponseHeaderPolicy::default();
        gated_block(&mut policy, &[404], |ops| ops.set("X-Foo", "first"));
        gated_block(&mut policy, &[4], |ops| ops.set("X-Foo", "second"));

        assert_eq!(
            header_values(&applied_to(&policy, 404, None), "x-foo"),
            ["first"]
        );
    }

    #[test]
    fn a_gated_server_removal_only_applies_when_its_gate_matches() {
        let mut policy = ResponseHeaderPolicy::default();
        gated_block(&mut policy, &[404], |ops| ops.remove("server"));

        assert!(header_values(&applied_to(&policy, 404, None), "server").is_empty());
        assert_eq!(
            header_values(&applied_to(&policy, 200, None), "server"),
            ["Pingclair"]
        );
    }

    #[test]
    fn gated_blocks_survive_a_middleware_merge() {
        // 🧭 `merge` is how a route's policy meets a middleware decision; a
        // merge that kept only the flat fields would drop the gate and apply the
        // block to every response.
        let mut route = ResponseHeaderPolicy::default();
        gated_block(&mut route, &[404], |ops| ops.set("X-Foo", "gated"));

        let mut outer = ResponseHeaderPolicy::default();
        outer.merge(route);

        assert!(header_values(&applied_to(&outer, 200, None), "x-foo").is_empty());
        assert_eq!(
            header_values(&applied_to(&outer, 404, None), "x-foo"),
            ["gated"]
        );
    }
}

// MARK: - Outbound request sanitizing

#[cfg(test)]
mod outbound_filter_tests {
    use super::*;

    fn client_headers(extra: &[(&str, &str)]) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        for (name, value) in extra {
            headers.append(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                http::HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    /// 🛡️ The shared matrix, asked of the shared decision.
    ///
    /// Every sink is wired to this function, so this is where the rule itself is
    /// pinned; the per-sink tests only have to prove they call it. Both
    /// directions are asserted, because a filter that refuses everything would
    /// satisfy a bad-cases-only matrix while breaking every proxied request.
    #[test]
    fn the_matrix_is_answered_the_same_way_for_every_sink() {
        let headers = client_headers(&[]);
        let filter = OutboundRequestFilter::for_client(&headers);

        for (name, _value, expect_blocked) in SANITIZER_MATRIX {
            assert_eq!(
                filter.blocks(name),
                *expect_blocked,
                "`{name}` was answered the wrong way"
            );
        }
    }

    /// 🔤 Field names are compared without regard to case.
    ///
    /// A client picks the spelling, so a filter that matches bytes would be
    /// bypassed by `Proxy-Authorization` when it blocks `proxy-authorization`.
    #[test]
    fn spelling_does_not_get_a_field_past_the_filter() {
        let headers = client_headers(&[]);
        let filter = OutboundRequestFilter::for_client(&headers);

        for name in [
            "Proxy-Authorization",
            "PROXY-AUTHORIZATION",
            "Forwarded",
            "PrOxY",
        ] {
            assert!(filter.blocks(name), "`{name}` slipped past on spelling");
        }
    }

    /// ✂️ OWS trimming removes only the padding, in both directions.
    #[test]
    fn field_value_padding_is_trimmed_to_the_value() {
        for (raw, expected) in [
            ("val3", "val3"),
            ("val3 ", "val3"),
            (" val3", "val3"),
            ("\tval3\t", "val3"),
            ("val3 \t", "val3"),
            // 🕳️ An all-padding value becomes empty; it must not slice
            // backwards, which is the bug this test exists for.
            ("   ", ""),
            ("", ""),
        ] {
            assert_eq!(
                std::str::from_utf8(trim_field_value_ows(raw.as_bytes())).unwrap(),
                expected,
                "{raw:?} must trim to {expected:?}"
            );
        }
    }

    /// 🧾 The body's declaration wins over the policy, a policy-invented
    /// length is dropped, and an explicit removal stays removed (#261).
    #[test]
    fn content_length_verdict_protects_the_body_declaration() {
        use ContentLengthVerdict::{Drop, Keep, Restore};

        assert_eq!(content_length_verdict(Some(b"10"), Some(b"10")), Keep);
        assert_eq!(content_length_verdict(Some(b"10"), Some(b"3")), Restore);
        assert_eq!(content_length_verdict(Some(b"10"), None), Keep);
        assert_eq!(content_length_verdict(None, Some(b"3")), Drop);
        assert_eq!(content_length_verdict(None, None), Keep);
    }

    /// 🚫 RFC 9110 §15.3.6 forbids content in `205 Reset Content` responses.
    #[test]
    fn reset_content_205_forbids_body_and_content_length() {
        let content = ResponseContent::for_status(205);
        assert_eq!(content, ResponseContent::Forbidden);
        assert!(!content.has_body());
        assert!(!content.allows_content_length());
    }

    /// 🛡️ The underscore rule is one rule: the names the H1/H2 filter drops
    /// are the names the H3 parser drops (#269).
    #[test]
    fn underscore_named_fields_are_the_ones_the_filter_drops() {
        for (name, dropped) in [
            ("x_probe", true),
            ("X_Probe", true),
            ("_leading", true),
            ("x-probe", false),
            ("xprobe", false),
        ] {
            assert_eq!(underscore_named(name.as_bytes()), dropped, "{name}");
        }
    }

    /// 🔗 A field named by `Connection` is dropped, whatever it is called.
    ///
    /// This works in both directions and the second one is the reason it
    /// matters: a client naming a header this server is about to set could
    /// otherwise have it deleted on the way out.
    #[test]
    fn connection_named_fields_are_dropped() {
        let headers = client_headers(&[
            ("connection", "keep-alive, X-Secret-Hop, x-forwarded-for"),
            ("x-secret-hop", "gone"),
        ]);
        let filter = OutboundRequestFilter::for_client(&headers);

        assert!(filter.blocks("x-secret-hop"));
        assert!(
            filter.blocks("X-Forwarded-For"),
            "a client naming one of our own fields in Connection must have it dropped"
        );
        assert!(!filter.blocks("cookie"), "an unnamed field must survive");
    }

    /// 🧹 A client naming one of our fields in `Connection` loses only its own
    /// value; the field a handler writes afterwards survives.
    #[test]
    fn ingress_removes_connection_nominated_fields_and_keeps_connection_control() {
        let mut request =
            pingora_http::RequestHeader::build(http::Method::GET, b"/app", None).unwrap();
        request
            .insert_header("connection", "keep-alive, X-Auth-User, X-Tenant-Id")
            .unwrap();
        request.insert_header("x-auth-user", "spoofed").unwrap();
        request.insert_header("x-tenant-id", "forged").unwrap();
        request.insert_header("x-untouched", "kept").unwrap();

        strip_connection_nominated_fields(&mut request);

        assert!(
            request.headers.get("x-auth-user").is_none(),
            "the client's own value must be gone, or a later handler cannot replace it"
        );
        assert!(
            request.headers.get("x-tenant-id").is_none(),
            "every nominated field must be gone, not just the first"
        );
        assert_eq!(request.headers.get("x-untouched").unwrap(), "kept");
        assert_eq!(
            request.headers.get("connection").unwrap(),
            "keep-alive",
            "connection-control tokens must survive the rewrite"
        );
    }

    /// 🧾 Framing is not a field a client may switch off, and a tunnel keeps
    /// `upgrade`.
    #[test]
    fn ingress_keeps_framing_fields_and_the_upgrade_token() {
        let mut request =
            pingora_http::RequestHeader::build(http::Method::POST, b"/app", None).unwrap();
        request.insert_header("host", "example.test").unwrap();
        request.insert_header("content-length", "3").unwrap();
        request
            .insert_header("connection", "Upgrade, Host, Content-Length, X-Secret")
            .unwrap();
        request.insert_header("upgrade", "websocket").unwrap();
        request.insert_header("x-secret", "gone").unwrap();

        strip_connection_nominated_fields(&mut request);

        assert_eq!(request.headers.get("host").unwrap(), "example.test");
        assert_eq!(request.headers.get("content-length").unwrap(), "3");
        assert_eq!(request.headers.get("upgrade").unwrap(), "websocket");
        assert!(request.headers.get("x-secret").is_none());
        assert_eq!(
            request.headers.get("connection").unwrap(),
            "upgrade",
            "a tunnel needs the upgrade token to remain"
        );
    }

    /// 🏎️ The ordinary request names no field, and nothing is rewritten.
    #[test]
    fn a_plain_keep_alive_connection_is_left_alone() {
        let mut request =
            pingora_http::RequestHeader::build(http::Method::GET, b"/app", None).unwrap();
        request.insert_header("connection", "keep-alive").unwrap();

        strip_connection_nominated_fields(&mut request);

        assert_eq!(request.headers.get("connection").unwrap(), "keep-alive");
    }

    /// 🔌 A WebSocket upgrade keeps the three fields it needs to be a tunnel.
    ///
    /// Stripping them would harden nothing and break tunnelling, which is the
    /// one case where "remove every connection-scoped field" is the wrong
    /// reading of RFC 9110.
    #[test]
    fn a_websocket_upgrade_keeps_what_a_tunnel_needs() {
        let headers = client_headers(&[("connection", "Upgrade"), ("upgrade", "websocket")]);
        let filter = OutboundRequestFilter::for_client(&headers);
        assert!(filter.is_upgrading());

        assert!(!filter.blocks("connection"));
        assert!(!filter.blocks("upgrade"));
        assert!(!filter.blocks("te"));
        // 🔑 The exception is about tunnelling, not about trust: credentials and
        // forged identity are still refused.
        assert!(filter.blocks("proxy-authorization"));
        assert!(filter.blocks("forwarded"));

        // 🧭 Without the upgrade, the same three are removed again.
        let plain = client_headers(&[("connection", "keep-alive")]);
        let plain = OutboundRequestFilter::for_client(&plain);
        assert!(!plain.is_upgrading());
        assert!(plain.blocks("connection"));
        assert!(plain.blocks("upgrade"));
        assert!(plain.blocks("te"));
    }
}

// MARK: - Host canonicalization

#[cfg(test)]
mod canonical_host_tests {
    use super::*;

    /// 🔤 The three spellings of one name all land on the same string.
    ///
    /// Case and a trailing dot are both spellings, not different hosts. The
    /// borrow/own split is asserted too, because the whole reason this returns
    /// `Cow` is that the ordinary request must not allocate — a version that
    /// always allocated would pass every correctness assertion here.
    #[test]
    fn one_name_has_one_canonical_form() {
        use std::borrow::Cow;

        for spelling in [
            "example.com",
            "EXAMPLE.COM",
            "Example.Com",
            "example.com.",
            "EXAMPLE.com.",
        ] {
            assert_eq!(
                canonical_host(spelling),
                "example.com",
                "`{spelling}` did not canonicalize"
            );
        }

        assert!(
            matches!(canonical_host("example.com"), Cow::Borrowed(_)),
            "an already-canonical name must not allocate"
        );
        assert!(matches!(canonical_host("EXAMPLE.com"), Cow::Owned(_)));
    }

    /// 🧭 Only one trailing dot, and nothing else is touched.
    ///
    /// `example.com..` is not a name the DNS has, and inventing a reading for it
    /// would mean matching a site the operator never configured.
    #[test]
    fn canonicalization_does_not_invent_spellings() {
        assert_eq!(canonical_host("example.com.."), "example.com.");
        assert_eq!(canonical_host("."), "");
        assert_eq!(canonical_host(""), "");
        // 🔢 Address literals pass through: no case to fold, no dot to strip.
        assert_eq!(canonical_host("2001:db8::1"), "2001:db8::1");
        assert_eq!(canonical_host("192.0.2.7"), "192.0.2.7");
    }

    /// 🏠 Port removal and canonicalization are one step for every caller.
    #[test]
    fn a_requests_host_is_extracted_and_canonicalized_together() {
        assert_eq!(request_host("EXAMPLE.com:8443"), "example.com");
        assert_eq!(request_host("Example.Com."), "example.com");
        assert_eq!(request_host("[2001:DB8::1]:443"), "2001:db8::1");
        assert_eq!(request_host("192.0.2.7:80"), "192.0.2.7");
    }

    /// 🃏 A wildcard covers one label, the same as everywhere else here.
    ///
    /// `*.example.com` is a TLS wildcard's reach, upstream's SNI rule, and what
    /// the client-auth table and the access-log patterns already do. Routing
    /// used to accept any depth, which meant a request could be routed by a
    /// wildcard site while being admitted under the catch-all's mutual-TLS
    /// policy — two answers to one question about the same request.
    #[test]
    fn a_wildcard_covers_exactly_one_label() {
        assert!(wildcard_host_matches("example.com", "a.example.com"));
        assert!(!wildcard_host_matches("example.com", "a.b.example.com"));
        assert!(!wildcard_host_matches("example.com", "example.com"));
        assert!(!wildcard_host_matches("example.com", "notexample.com"));
        assert!(!wildcard_host_matches("example.com", ".example.com"));
    }

    /// 🚦 Cumulative pacing retains only counters and returns no delay once elapsed.
    #[test]
    fn byte_pacer_retains_only_counters() {
        let mut pacer = BytePacer::new(1_000);
        let first = pacer.delay_for(500).expect("first chunk should be paced");
        assert!(first <= Duration::from_millis(500));
        pacer.started -= Duration::from_secs(2);
        assert_eq!(pacer.delay_for(500), None);
        assert_eq!(pacer.bytes, 1_000);
    }
}
