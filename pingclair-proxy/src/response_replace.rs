// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌊 Bounded streaming response-body replacement (`replace` and `replace_status`, #360).
//!
//! Keeps at most `pattern_len - 1` trailing carry bytes per literal rule (or
//! `MAX_REGEX_CARRY_BYTES` for regex rules) while chunks stream through HTTP/1.1,
//! HTTP/2, and HTTP/3. Once `max_size` is crossed, rewriting abandons cleanly,
//! logs once per request, and streams all subsequent chunks untouched.

use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use pingclair_core::config::{
    CompressedResponsePolicy, ReplaceRuleConfig, ResponseMatcher, ResponseReplaceConfig,
    ResponseStatusReplaceConfig,
};
use pingora_core::protocols::http::HttpTask;
use pingora_http::ResponseHeader;
use pingora_proxy::DownstreamTaskFilter;
use regex::bytes::Regex as ByteRegex;

use crate::http_policy::{ResponseContent, response_matcher_matches};
use crate::upstream_failure::FailureLogThrottle;

/// 🧱 Hard per-rule carry ceiling for streaming regex matching (#360).
pub(crate) const MAX_REGEX_CARRY_BYTES: usize = 4096;

/// 🧯 Logs at most once per second across the process when a rewrite or status
/// scan abandons due to `max_size` or `carry_cap`; each [`ResponseBodyRewriter`]
/// and [`StatusBodyMatcher`] also holds a per-request `cap_logged` guard.
static REPLACE_CAP_LOG: FailureLogThrottle = FailureLogThrottle::new();

fn report_replace_abandon(
    kind: &'static str,
    reason: &'static str,
    cap_bytes: usize,
    cap_logged: &mut bool,
) {
    if *cap_logged {
        return;
    }
    *cap_logged = true;
    if let Some(suppressed) = REPLACE_CAP_LOG.admit_now() {
        tracing::warn!(
            kind,
            reason,
            cap_bytes,
            suppressed,
            "🌊 Response replacement abandoned at safety ceiling; streaming remainder untouched"
        );
    }
}

/// 🗜️ Precompiled literal or regular-expression search/replace rule.
#[derive(Clone, Debug)]
enum CompiledRule {
    Literal {
        search: Box<[u8]>,
        replace: Box<[u8]>,
    },
    Regex {
        regex: ByteRegex,
        replace: Box<[u8]>,
        matches_double_newline: bool,
    },
}

/// 🌊 Load-time compiled `replace` handler plan stored in `ProxyState`.
#[derive(Clone, Debug)]
pub(crate) struct CompiledResponseReplace {
    rules: Vec<CompiledRule>,
    pub(crate) matcher: Option<ResponseMatcher>,
    pub(crate) max_size: Option<usize>,
    pub(crate) on_compressed: CompressedResponsePolicy,
    pub(crate) length_preserving: bool,
}

impl CompiledResponseReplace {
    /// 🧠 Compiles all rules of one `ResponseReplaceConfig` once at configuration load.
    pub(crate) fn compile(config: &ResponseReplaceConfig) -> Result<Self, String> {
        let mut rules = Vec::with_capacity(config.replacements.len());
        let mut length_preserving = true;
        for rule in &config.replacements {
            let compiled = compile_rule(rule)?;
            match &compiled {
                CompiledRule::Literal { search, replace } => {
                    if search.len() != replace.len() {
                        length_preserving = false;
                    }
                }
                CompiledRule::Regex { .. } => {
                    length_preserving = false;
                }
            }
            rules.push(compiled);
        }
        let max_size = config
            .max_size
            .map(|limit| usize::try_from(limit).unwrap_or(usize::MAX));
        Ok(Self {
            rules,
            matcher: config.matcher.clone(),
            max_size,
            on_compressed: config.on_compressed,
            length_preserving,
        })
    }
}

fn compile_rule(rule: &ReplaceRuleConfig) -> Result<CompiledRule, String> {
    if rule.search.is_empty() {
        return Err("`replace` search pattern must not be empty".to_string());
    }
    if rule.regex {
        let regex = ByteRegex::new(&rule.search)
            .map_err(|error| format!("invalid replace regex `{}`: {error}", rule.search))?;
        let matches_double_newline = regex_can_cross_sse_boundary(&rule.search, &regex);
        Ok(CompiledRule::Regex {
            regex,
            replace: rule.replace.as_bytes().into(),
            matches_double_newline,
        })
    } else {
        Ok(CompiledRule::Literal {
            search: rule.search.as_bytes().into(),
            replace: rule.replace.as_bytes().into(),
        })
    }
}

fn regex_can_cross_sse_boundary(pattern: &str, regex: &ByteRegex) -> bool {
    pattern.contains("\\n")
        || pattern.contains("\\r")
        || pattern.contains("\\s")
        || pattern.contains("[^")
        || pattern.contains("\\x")
        || pattern.contains("\\u")
        || pattern.contains("\\p")
        || pattern.contains("[:space:]")
        || pattern.contains("[:blank:]")
        || pattern_enables_dotall(pattern)
        || pattern.contains('\n')
        || pattern.contains('\r')
        || regex.is_match(b"\n\n")
        || regex.is_match(b"\r\n\r\n")
}

/// 🔎 Returns true when `pattern` contains an inline flag group enabling `s` (dotall),
/// such as `(?s)`, `(?is)`, `(?ms)`, `(?s-i)`, or `(?is:...)`, while ignoring `(?-s)` and
/// non-flag groups like `(?P<user>...)`.
fn pattern_enables_dotall(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut i = 0;
    let mut in_class = false;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                // Skip escaped character so `\(` and `\[` do not open groups or classes.
                i += 2;
                continue;
            }
            b'[' if !in_class => in_class = true,
            b']' if in_class => in_class = false,
            b'(' if !in_class && bytes.get(i + 1) == Some(&b'?') => {
                let mut j = i + 2;
                let mut negated = false;
                let mut enables_s = false;
                let mut valid_flags = true;
                while j < bytes.len() {
                    match bytes[j] {
                        b')' | b':' => break,
                        b'-' => {
                            negated = true;
                            j += 1;
                        }
                        b if b.is_ascii_alphabetic() => {
                            if b == b's' && !negated {
                                enables_s = true;
                            }
                            j += 1;
                        }
                        _ => {
                            valid_flags = false;
                            break;
                        }
                    }
                }
                if valid_flags && j > i + 2 && matches!(bytes.get(j), Some(b')' | b':')) {
                    if enables_s {
                        return true;
                    }
                    i = j + 1;
                    continue;
                }
                // Advance past `(?` so nested constructs inside named groups are still inspected.
                i += 2;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// 🔢 Compiled search target for `replace_status`.
#[derive(Clone, Debug)]
enum CompiledStatusSearch {
    Literal(Box<[u8]>),
    Regex { regex: ByteRegex, carry_cap: usize },
}

/// 🔢 Load-time compiled `replace_status` handler plan stored in `ProxyState`.
#[derive(Clone, Debug)]
pub(crate) struct CompiledStatusReplace {
    search: CompiledStatusSearch,
    pub(crate) status_code: u16,
    pub(crate) matcher: Option<ResponseMatcher>,
    pub(crate) max_size: usize,
    pub(crate) on_compressed: CompressedResponsePolicy,
}

impl CompiledStatusReplace {
    /// 🧠 Compiles one `ResponseStatusReplaceConfig` once at configuration load.
    pub(crate) fn compile(config: &ResponseStatusReplaceConfig) -> Result<Self, String> {
        if config.search.is_empty() {
            return Err("`replace_status` search pattern must not be empty".to_string());
        }
        let max_size = usize::try_from(config.max_size).unwrap_or(usize::MAX);
        let search = if config.regex {
            let regex = ByteRegex::new(&config.search).map_err(|error| {
                format!("invalid replace_status regex `{}`: {error}", config.search)
            })?;
            CompiledStatusSearch::Regex {
                regex,
                carry_cap: MAX_REGEX_CARRY_BYTES.min(max_size),
            }
        } else {
            CompiledStatusSearch::Literal(config.search.as_bytes().into())
        };
        Ok(Self {
            search,
            status_code: config.status_code,
            matcher: config.matcher.clone(),
            max_size,
            on_compressed: config.on_compressed,
        })
    }
}

/// 🧭 Outcome of checking whether a response-body rule applies to a given response head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplaceEligibility {
    /// 🌊 Apply this rule while streaming the response body.
    Eligible,
    /// ➡️ Bypass this rule cleanly (e.g. non-matching status, HEAD, 206, or `BeforeEncode` gzip origin).
    Skip,
    /// 🚫 Fail closed with `502 Bad Gateway` (`compressed refuse` on non-identity `Content-Encoding`).
    RefuseCompressed,
}

/// 🔍 Evaluates response-header eligibility consistently across H1/H2 and H3.
pub(crate) fn evaluate_response_eligibility(
    method: &http::Method,
    status: u16,
    headers: &http::HeaderMap,
    matcher: Option<&ResponseMatcher>,
    on_compressed: CompressedResponsePolicy,
    skip_sse: bool,
) -> ReplaceEligibility {
    if *method == http::Method::HEAD
        || !ResponseContent::for_status(status).has_body()
        || status == 206
        || headers.contains_key(http::header::CONTENT_RANGE)
    {
        return ReplaceEligibility::Skip;
    }
    if let Some(m) = matcher
        && !response_matcher_matches(m, status, headers)
    {
        return ReplaceEligibility::Skip;
    }
    if has_non_identity_content_encoding(headers) {
        return match on_compressed {
            CompressedResponsePolicy::BeforeEncode => ReplaceEligibility::Skip,
            CompressedResponsePolicy::Refuse => ReplaceEligibility::RefuseCompressed,
        };
    }
    if skip_sse
        && headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(crate::server::is_streaming_content_type)
    {
        return ReplaceEligibility::Skip;
    }
    ReplaceEligibility::Eligible
}

/// 🗜️ Reports whether `Content-Encoding` carries any coding other than `identity`.
pub(crate) fn has_non_identity_content_encoding(headers: &http::HeaderMap) -> bool {
    headers
        .get_all(http::header::CONTENT_ENCODING)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .any(|token| !token.is_empty() && !token.eq_ignore_ascii_case("identity"))
}

// MARK: - Streaming body rewriter

#[derive(Debug)]
enum StageState {
    Literal {
        search: Box<[u8]>,
        replace: Box<[u8]>,
        carry: Vec<u8>,
        max_size: Option<usize>,
        bytes_seen: usize,
        abandoned: bool,
    },
    Regex {
        regex: ByteRegex,
        replace: Box<[u8]>,
        matches_double_newline: bool,
        carry: Vec<u8>,
        carry_cap: usize,
        max_size: Option<usize>,
        bytes_seen: usize,
        abandoned: bool,
        prev_byte: Option<u8>,
    },
}

/// 🌊 Stateful incremental streaming rewriter executing one or more `CompiledResponseReplace` plans.
#[derive(Debug)]
pub(crate) struct ResponseBodyRewriter {
    stages: Vec<StageState>,
    is_sse: bool,
    length_preserving: bool,
    cap_logged: bool,
}

impl ResponseBodyRewriter {
    /// 🏗️ Builds a streaming rewriter from active plans for the current response.
    pub(crate) fn new(plans: &[Arc<CompiledResponseReplace>], is_sse: bool) -> Option<Self> {
        if plans.is_empty() {
            return None;
        }
        let mut stages = Vec::new();
        let mut length_preserving = true;
        for plan in plans {
            if !plan.length_preserving {
                length_preserving = false;
            }
            for rule in &plan.rules {
                match rule {
                    CompiledRule::Literal { search, replace } => {
                        stages.push(StageState::Literal {
                            search: search.clone(),
                            replace: replace.clone(),
                            carry: Vec::new(),
                            max_size: plan.max_size,
                            bytes_seen: 0,
                            abandoned: false,
                        });
                    }
                    CompiledRule::Regex {
                        regex,
                        replace,
                        matches_double_newline,
                    } => {
                        let carry_cap = plan
                            .max_size
                            .map_or(MAX_REGEX_CARRY_BYTES, |cap| cap.min(MAX_REGEX_CARRY_BYTES));
                        stages.push(StageState::Regex {
                            regex: regex.clone(),
                            replace: replace.clone(),
                            matches_double_newline: *matches_double_newline,
                            carry: Vec::new(),
                            carry_cap,
                            max_size: plan.max_size,
                            bytes_seen: 0,
                            abandoned: false,
                            prev_byte: None,
                        });
                    }
                }
            }
        }
        if stages.is_empty() {
            return None;
        }
        Some(Self {
            stages,
            is_sse,
            length_preserving,
            cap_logged: false,
        })
    }

    /// 📏 True only when every rule replaces equal-length literal byte sequences.
    pub(crate) fn is_length_preserving(&self) -> bool {
        self.length_preserving
    }

    /// 🌊 Feeds one response chunk through all active stages and returns the emitted bytes.
    pub(crate) fn feed(&mut self, chunk: Bytes, end_of_stream: bool) -> Bytes {
        let mut current = chunk;
        for stage in &mut self.stages {
            current = match stage {
                StageState::Literal {
                    search,
                    replace,
                    carry,
                    max_size,
                    bytes_seen,
                    abandoned,
                } => step_literal(
                    search,
                    replace,
                    carry,
                    *max_size,
                    bytes_seen,
                    abandoned,
                    &mut self.cap_logged,
                    current,
                    end_of_stream,
                ),
                StageState::Regex {
                    regex,
                    replace,
                    matches_double_newline,
                    carry,
                    carry_cap,
                    max_size,
                    bytes_seen,
                    abandoned,
                    prev_byte,
                } => step_regex(
                    regex,
                    replace,
                    *matches_double_newline,
                    carry,
                    *carry_cap,
                    *max_size,
                    bytes_seen,
                    abandoned,
                    &mut self.cap_logged,
                    prev_byte,
                    self.is_sse,
                    current,
                    end_of_stream,
                ),
            };
        }
        current
    }

    /// 🏁 Flushes any remaining carry bytes when EOF arrives via `Trailer` or `Done`.
    pub(crate) fn finish(&mut self) -> Bytes {
        self.feed(Bytes::new(), true)
    }

    #[cfg(test)]
    fn total_carry_len(&self) -> usize {
        self.stages
            .iter()
            .map(|stage| match stage {
                StageState::Literal { carry, .. } | StageState::Regex { carry, .. } => carry.len(),
            })
            .sum()
    }
}

#[allow(clippy::too_many_arguments)]
fn step_literal(
    search: &[u8],
    replace: &[u8],
    carry: &mut Vec<u8>,
    max_size: Option<usize>,
    bytes_seen: &mut usize,
    abandoned: &mut bool,
    cap_logged: &mut bool,
    chunk: Bytes,
    end_of_stream: bool,
) -> Bytes {
    if *abandoned {
        return chunk;
    }

    if let Some(cap) = max_size
        && bytes_seen.saturating_add(chunk.len()) > cap
    {
        *abandoned = true;
        *bytes_seen = bytes_seen.saturating_add(chunk.len());
        report_replace_abandon("replace", "max_size", cap, cap_logged);
        if carry.is_empty() {
            return chunk;
        }
        let mut out = Vec::with_capacity(carry.len() + chunk.len());
        out.extend_from_slice(carry);
        out.extend_from_slice(&chunk);
        carry.clear();
        return Bytes::from(out);
    }

    *bytes_seen = bytes_seen.saturating_add(chunk.len());

    // 🏎️ Zero-copy fast path when carry is empty and the chunk has no matches.
    if carry.is_empty() && find_subslice(&chunk, search).is_none() {
        let hold = if end_of_stream || search.len() <= 1 {
            0
        } else {
            longest_prefix_suffix(&chunk, search)
        };
        if hold == 0 {
            return chunk;
        }
        let emit_len = chunk.len() - hold;
        carry.extend_from_slice(&chunk[emit_len..]);
        return chunk.slice(..emit_len);
    }

    let mut work = Vec::with_capacity(carry.len() + chunk.len());
    work.extend_from_slice(carry);
    work.extend_from_slice(&chunk);
    carry.clear();

    let mut out = Vec::with_capacity(work.len());
    let mut cursor = 0;
    while let Some(rel) = find_subslice(&work[cursor..], search) {
        let start = cursor + rel;
        out.extend_from_slice(&work[cursor..start]);
        out.extend_from_slice(replace);
        cursor = start + search.len();
    }

    let tail = &work[cursor..];
    let hold = if end_of_stream || search.len() <= 1 {
        0
    } else {
        longest_prefix_suffix(tail, search)
    };
    let emit_tail_len = tail.len() - hold;
    out.extend_from_slice(&tail[..emit_tail_len]);
    if hold > 0 {
        carry.extend_from_slice(&tail[emit_tail_len..]);
    }
    Bytes::from(out)
}

#[allow(clippy::too_many_arguments)]
fn step_regex(
    regex: &ByteRegex,
    replace: &[u8],
    matches_double_newline: bool,
    carry: &mut Vec<u8>,
    carry_cap: usize,
    max_size: Option<usize>,
    bytes_seen: &mut usize,
    abandoned: &mut bool,
    cap_logged: &mut bool,
    prev_byte: &mut Option<u8>,
    is_sse: bool,
    chunk: Bytes,
    end_of_stream: bool,
) -> Bytes {
    if *abandoned {
        return chunk;
    }

    if let Some(cap) = max_size
        && bytes_seen.saturating_add(chunk.len()) > cap
    {
        *abandoned = true;
        *bytes_seen = bytes_seen.saturating_add(chunk.len());
        report_replace_abandon("replace", "max_size", cap, cap_logged);
        return flush_untouched(carry, chunk);
    }

    *bytes_seen = bytes_seen.saturating_add(chunk.len());

    if carry.is_empty() && chunk.is_empty() {
        return Bytes::new();
    }

    let mut buf = Vec::with_capacity(carry.len() + chunk.len());
    buf.extend_from_slice(carry);
    buf.extend_from_slice(&chunk);
    carry.clear();

    // Determine safe emission cutoff in `&buf` by matching on the FULL `&buf` so `$` never
    // fires falsely on a truncated slice before EOF.
    let mut emit_cutoff = if end_of_stream {
        buf.len()
    } else if is_sse
        && !matches_double_newline
        && let Some(sse_end) = last_sse_event_boundary(&buf)
        && buf.len() - sse_end <= carry_cap
    {
        sse_end
    } else {
        buf.len().saturating_sub(carry_cap)
    };

    let mut oversize_abandon_start = None;
    if !end_of_stream {
        for m in regex.find_iter(&buf) {
            if m.end() == buf.len() && m.start() < emit_cutoff {
                if buf.len() - m.start() <= carry_cap {
                    emit_cutoff = m.start();
                } else {
                    oversize_abandon_start = Some(m.start());
                }
                break;
            }
            if m.start() < emit_cutoff && m.end() > emit_cutoff {
                if m.end() < buf.len() {
                    emit_cutoff = m.end();
                } else if buf.len() - m.start() <= carry_cap {
                    emit_cutoff = m.start();
                } else {
                    oversize_abandon_start = Some(m.start());
                }
                break;
            }
        }
    }

    let active_limit = oversize_abandon_start.unwrap_or(emit_cutoff);
    let mut out = Vec::with_capacity(buf.len());
    let mut cursor = 0usize;
    for caps in regex.captures_iter(&buf) {
        let Some(m) = caps.get(0) else {
            continue;
        };
        if m.end() > active_limit || (!end_of_stream && m.end() == buf.len()) {
            break;
        }
        // 🛡️ Prevent non-stream-start `^` and false `\b` anchors from matching at `buf[0]` after
        // bytes were already emitted, while honoring `(?m)^` after `\n` and ASCII word boundaries
        // via the preceding emitted byte. (False negatives for `\B` across a chunk cut would
        // require matching on a prefixed slice and shifting capture indices.)
        if m.start() == 0
            && let Some(prev) = *prev_byte
        {
            let probe_end = m.end().saturating_add(1).min(buf.len());
            let mut probe = Vec::with_capacity(1 + probe_end);
            probe.push(prev);
            probe.extend_from_slice(&buf[..probe_end]);
            if !regex.find_at(&probe, 1).is_some_and(|n| n.start() == 1) {
                continue;
            }
        }
        out.extend_from_slice(&buf[cursor..m.start()]);
        caps.expand(replace, &mut out);
        cursor = m.end();
    }
    if cursor < active_limit {
        out.extend_from_slice(&buf[cursor..active_limit]);
    }

    if let Some(abandon_start) = oversize_abandon_start {
        // 🛡️ Rewrite complete matches before the oversized tail match, then stream the tail raw.
        out.extend_from_slice(&buf[abandon_start..]);
        *abandoned = true;
        report_replace_abandon("replace", "carry_cap", carry_cap, cap_logged);
        *prev_byte = buf.last().copied();
        return Bytes::from(out);
    }

    if active_limit > 0 {
        *prev_byte = Some(buf[active_limit - 1]);
    }
    if !end_of_stream && active_limit < buf.len() {
        carry.extend_from_slice(&buf[active_limit..]);
    }
    Bytes::from(out)
}

fn flush_untouched(carry: &mut Vec<u8>, chunk: Bytes) -> Bytes {
    if carry.is_empty() {
        return chunk;
    }
    let mut out = BytesMut::with_capacity(carry.len() + chunk.len());
    out.extend_from_slice(carry);
    out.extend_from_slice(&chunk);
    carry.clear();
    out.freeze()
}

fn last_sse_event_boundary(buf: &[u8]) -> Option<usize> {
    let lf = find_last_subslice(buf, b"\n\n").map(|pos| pos + 2);
    let crlf = find_last_subslice(buf, b"\r\n\r\n").map(|pos| pos + 4);
    match (lf, crlf) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn find_last_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .rposition(|window| window == needle)
}

/// 🔎 Finds the longest non-empty suffix of `haystack` that is a proper prefix of `needle`.
fn longest_prefix_suffix(haystack: &[u8], needle: &[u8]) -> usize {
    let max_k = haystack.len().min(needle.len().saturating_sub(1));
    for k in (1..=max_k).rev() {
        if haystack[haystack.len() - k..] == needle[..k] {
            return k;
        }
    }
    0
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if haystack.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let mut offset = 0;
    while offset + needle.len() <= haystack.len() {
        let pos = memchr_byte(first, &haystack[offset..haystack.len() - needle.len() + 1])?;
        let candidate = offset + pos;
        if &haystack[candidate..candidate + needle.len()] == needle {
            return Some(candidate);
        }
        offset = candidate + 1;
    }
    None
}

fn memchr_byte(byte: u8, slice: &[u8]) -> Option<usize> {
    slice.iter().position(|&b| b == byte)
}

// MARK: - Pre-header status scanner

#[derive(Debug)]
struct StatusScanRule {
    plan: Arc<CompiledStatusReplace>,
    scan_tail: Vec<u8>,
    bytes_scanned: usize,
    exhausted: bool,
}

impl StatusScanRule {
    fn feed(&mut self, chunk: &[u8], end_of_stream: bool) -> bool {
        if self.exhausted {
            return false;
        }
        let remaining = self.plan.max_size.saturating_sub(self.bytes_scanned);
        let limit = chunk.len().min(remaining);
        let slice = &chunk[..limit];
        self.bytes_scanned = self.bytes_scanned.saturating_add(slice.len());

        let matched = match &self.plan.search {
            CompiledStatusSearch::Literal(needle) => {
                if self.scan_tail.is_empty() {
                    if find_subslice(slice, needle).is_some() {
                        true
                    } else {
                        let hold = if end_of_stream || needle.len() <= 1 {
                            0
                        } else {
                            longest_prefix_suffix(slice, needle)
                        };
                        if hold > 0 {
                            self.scan_tail
                                .extend_from_slice(&slice[slice.len() - hold..]);
                        }
                        false
                    }
                } else {
                    let mut work = Vec::with_capacity(self.scan_tail.len() + slice.len());
                    work.extend_from_slice(&self.scan_tail);
                    work.extend_from_slice(slice);
                    self.scan_tail.clear();
                    if find_subslice(&work, needle).is_some() {
                        true
                    } else {
                        let hold = if end_of_stream || needle.len() <= 1 {
                            0
                        } else {
                            longest_prefix_suffix(&work, needle)
                        };
                        if hold > 0 {
                            self.scan_tail.extend_from_slice(&work[work.len() - hold..]);
                        }
                        false
                    }
                }
            }
            CompiledStatusSearch::Regex { regex, carry_cap } => {
                let mut work = Vec::with_capacity(self.scan_tail.len() + slice.len());
                work.extend_from_slice(&self.scan_tail);
                work.extend_from_slice(slice);
                self.scan_tail.clear();
                if regex.is_match(&work) {
                    true
                } else {
                    if !end_of_stream && *carry_cap > 0 {
                        let start = work.len().saturating_sub(*carry_cap);
                        self.scan_tail.extend_from_slice(&work[start..]);
                    }
                    false
                }
            }
        };

        if matched {
            return true;
        }

        if chunk.len() > remaining {
            self.exhausted = true;
            self.scan_tail.clear();
            return false;
        } else if self.bytes_scanned >= self.plan.max_size || end_of_stream {
            self.exhausted = true;
            self.scan_tail.clear();
        }
        false
    }

    fn cap_exceeded(&self, chunk_len: usize, remaining_before: usize) -> bool {
        chunk_len > remaining_before
    }
}

/// 🧭 Output of feeding a chunk into [`StatusBodyMatcher`].
#[derive(Debug)]
pub(crate) enum StatusMatchVerdict {
    /// ⏳ Continue holding headers while scanning up to `max_size`.
    Pending,
    /// 🚀 Status settled (matched or cap/EOF reached); release all buffered prefix chunks now.
    Decided {
        status_override: Option<u16>,
        buffered: Vec<Bytes>,
    },
}

/// 🔢 Holds initial response chunks up to `max_size` to resolve `replace_status <search> <code>`
/// before committing response headers downstream, then flushes and switches to passthrough.
#[derive(Debug)]
pub(crate) struct StatusBodyMatcher {
    rules: Vec<StatusScanRule>,
    held: Vec<Bytes>,
    decided: bool,
    status_override: Option<u16>,
    cap_logged: bool,
}

impl StatusBodyMatcher {
    /// 🏗️ Builds a bounded pre-header scanner from eligible `replace_status` rules.
    pub(crate) fn new(plans: &[Arc<CompiledStatusReplace>]) -> Option<Self> {
        if plans.is_empty() {
            return None;
        }
        let rules = plans
            .iter()
            .map(|plan| StatusScanRule {
                plan: Arc::clone(plan),
                scan_tail: Vec::new(),
                bytes_scanned: 0,
                exhausted: false,
            })
            .collect();
        Some(Self {
            rules,
            held: Vec::new(),
            decided: false,
            status_override: None,
            cap_logged: false,
        })
    }

    /// 📥 Feeds one body chunk into the bounded prefix scanner.
    pub(crate) fn offer(&mut self, chunk: Bytes, end_of_stream: bool) -> StatusMatchVerdict {
        if self.decided {
            let buffered = if chunk.is_empty() {
                Vec::new()
            } else {
                vec![chunk]
            };
            return StatusMatchVerdict::Decided {
                status_override: self.status_override,
                buffered,
            };
        }

        if !chunk.is_empty() {
            self.held.push(chunk.clone());
        }

        for rule in &mut self.rules {
            let remaining = rule.plan.max_size.saturating_sub(rule.bytes_scanned);
            let max_size = rule.plan.max_size;
            if rule.feed(&chunk, end_of_stream) {
                self.decided = true;
                self.status_override = Some(rule.plan.status_code);
                return StatusMatchVerdict::Decided {
                    status_override: self.status_override,
                    buffered: std::mem::take(&mut self.held),
                };
            }
            if rule.cap_exceeded(chunk.len(), remaining) {
                report_replace_abandon(
                    "replace_status",
                    "max_size",
                    max_size,
                    &mut self.cap_logged,
                );
            }
        }

        if end_of_stream || self.rules.iter().all(|rule| rule.exhausted) {
            self.decided = true;
            return StatusMatchVerdict::Decided {
                status_override: None,
                buffered: std::mem::take(&mut self.held),
            };
        }

        StatusMatchVerdict::Pending
    }

    #[cfg(test)]
    fn held_bytes(&self) -> usize {
        self.held.iter().map(Bytes::len).sum()
    }
}

/// 🪝 Pingora downstream task filter that defers response headers until [`StatusBodyMatcher`]
/// settles `replace_status` within its bounded `max_size` prefix (#360).
pub(crate) struct StatusMatchTaskFilter {
    matcher: StatusBodyMatcher,
    deferred_header: Option<Box<ResponseHeader>>,
    passthrough: bool,
    suppress_body: bool,
}

impl StatusMatchTaskFilter {
    /// 🏗️ Wraps a [`StatusBodyMatcher`] for H1/H2 `Session::write_response_tasks`.
    pub(crate) fn new(matcher: StatusBodyMatcher) -> Self {
        Self {
            matcher,
            deferred_header: None,
            passthrough: false,
            suppress_body: false,
        }
    }

    fn release_header_and_buffer(
        header: &mut Option<Box<ResponseHeader>>,
        verdict: StatusMatchVerdict,
        out: &mut Vec<HttpTask>,
        end_of_body: Option<bool>,
        suppress_body: &mut bool,
    ) {
        let StatusMatchVerdict::Decided {
            status_override,
            buffered,
        } = verdict
        else {
            return;
        };
        if let Some(mut hdr) = header.take() {
            if let Some(code) = status_override {
                let _ = hdr.set_status(code);
                if !ResponseContent::for_status(code).allows_content_length() {
                    hdr.remove_header(&http::header::CONTENT_LENGTH);
                }
                if !ResponseContent::for_status(code).has_body() {
                    hdr.remove_header(&http::header::TRANSFER_ENCODING);
                    hdr.remove_header(&http::header::CONTENT_ENCODING);
                    *suppress_body = true;
                    out.push(HttpTask::Header(hdr, true));
                    return;
                }
            }
            if buffered.is_empty() {
                if let Some(end) = end_of_body {
                    out.push(HttpTask::Header(hdr, false));
                    out.push(HttpTask::Body(None, end));
                } else {
                    out.push(HttpTask::Header(hdr, false));
                }
                return;
            }
            out.push(HttpTask::Header(hdr, false));
        }
        let last_idx = buffered.len().saturating_sub(1);
        for (idx, chunk) in buffered.into_iter().enumerate() {
            let chunk_end = end_of_body.unwrap_or(false) && idx == last_idx;
            out.push(HttpTask::Body(Some(chunk), chunk_end));
        }
    }
}

impl DownstreamTaskFilter for StatusMatchTaskFilter {
    fn filter(&mut self, tasks: &mut Vec<HttpTask>) {
        if self.passthrough && !self.suppress_body {
            return;
        }
        let incoming = std::mem::take(tasks);
        for task in incoming {
            if self.suppress_body {
                if matches!(task, HttpTask::Failed(_)) {
                    tasks.push(task);
                }
                continue;
            }
            if self.passthrough {
                tasks.push(task);
                continue;
            }
            match task {
                HttpTask::Header(mut header, end) => {
                    if header.status.is_informational() {
                        // ℹ️ Never hold or mutate 1xx informational hints; wait for the final head.
                        tasks.push(HttpTask::Header(header, end));
                    } else if end {
                        let verdict = self.matcher.offer(Bytes::new(), true);
                        if let StatusMatchVerdict::Decided {
                            status_override: Some(code),
                            ..
                        } = verdict
                        {
                            let _ = header.set_status(code);
                            if !ResponseContent::for_status(code).allows_content_length() {
                                header.remove_header(&http::header::CONTENT_LENGTH);
                            }
                            if !ResponseContent::for_status(code).has_body() {
                                header.remove_header(&http::header::TRANSFER_ENCODING);
                                header.remove_header(&http::header::CONTENT_ENCODING);
                                self.suppress_body = true;
                            }
                        }
                        self.passthrough = true;
                        tasks.push(HttpTask::Header(header, true));
                    } else {
                        self.deferred_header = Some(header);
                    }
                }
                HttpTask::Body(maybe_chunk, end) => {
                    if self.deferred_header.is_none() {
                        tasks.push(HttpTask::Body(maybe_chunk, end));
                        continue;
                    }
                    let chunk = maybe_chunk.unwrap_or_default();
                    let verdict = self.matcher.offer(chunk, end);
                    if let StatusMatchVerdict::Decided { .. } = &verdict {
                        Self::release_header_and_buffer(
                            &mut self.deferred_header,
                            verdict,
                            tasks,
                            Some(end),
                            &mut self.suppress_body,
                        );
                        self.passthrough = true;
                    }
                }
                HttpTask::Trailer(_) | HttpTask::Done | HttpTask::Failed(_) => {
                    if self.deferred_header.is_some() {
                        let verdict = self.matcher.offer(Bytes::new(), true);
                        Self::release_header_and_buffer(
                            &mut self.deferred_header,
                            verdict,
                            tasks,
                            None,
                            &mut self.suppress_body,
                        );
                    }
                    self.passthrough = true;
                    if !self.suppress_body || matches!(task, HttpTask::Failed(_)) {
                        tasks.push(task);
                    }
                }
                HttpTask::UpgradedBody(_, _) => {
                    if let Some(header) = self.deferred_header.take() {
                        tasks.push(HttpTask::Header(header, false));
                    }
                    self.passthrough = true;
                    tasks.push(task);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingclair_core::config::ReplaceRuleConfig;

    fn run_chunked(
        plans: &[Arc<CompiledResponseReplace>],
        input: &[u8],
        chunk_size: usize,
        sse: bool,
    ) -> Vec<u8> {
        let mut rewriter = ResponseBodyRewriter::new(plans, sse).unwrap();
        let mut out = Vec::new();
        if input.is_empty() {
            out.extend_from_slice(&rewriter.feed(Bytes::new(), true));
            return out;
        }
        let total_chunks = input.chunks(chunk_size).len();
        for (idx, part) in input.chunks(chunk_size).enumerate() {
            let eos = idx + 1 == total_chunks;
            out.extend_from_slice(&rewriter.feed(Bytes::copy_from_slice(part), eos));
        }
        out.extend_from_slice(&rewriter.finish());
        out
    }

    #[test]
    fn literal_straddles_every_possible_chunk_boundary_and_matches_whole_body() {
        let fixture = b"prefix ababaca mid http://internal/v1?x=1 end ababacaba tail";
        let cfg = ResponseReplaceConfig {
            replacements: vec![
                ReplaceRuleConfig {
                    search: "ababaca".into(),
                    replace: "Z!".into(),
                    regex: false,
                },
                ReplaceRuleConfig {
                    search: "http://internal/v1".into(),
                    replace: "https://edge.example/v2".into(),
                    regex: false,
                },
            ],
            matcher: None,
            max_size: None,
            on_compressed: CompressedResponsePolicy::BeforeEncode,
        };
        let plan = Arc::new(CompiledResponseReplace::compile(&cfg).unwrap());
        let plans = vec![plan];
        let expected = run_chunked(&plans, fixture, fixture.len(), false);
        assert_eq!(
            String::from_utf8(expected.clone()).unwrap(),
            "prefix Z! mid https://edge.example/v2?x=1 end Z!ba tail"
        );

        // Exhaustive 1..=len chunk sizes + every 2-part split boundary.
        for chunk_size in 1..=fixture.len() {
            assert_eq!(
                run_chunked(&plans, fixture, chunk_size, false),
                expected,
                "chunk_size={chunk_size} diverged"
            );
        }
        for split in 0..=fixture.len() {
            let mut rewriter = ResponseBodyRewriter::new(&plans, false).unwrap();
            let mut actual = Vec::new();
            actual.extend_from_slice(
                &rewriter.feed(Bytes::copy_from_slice(&fixture[..split]), false),
            );
            actual
                .extend_from_slice(&rewriter.feed(Bytes::copy_from_slice(&fixture[split..]), true));
            assert_eq!(actual, expected, "split={split} diverged");
        }
    }

    #[test]
    fn regex_straddles_every_boundary_with_captures_and_bounded_carry() {
        let fixture = b"id=foo123,next=foo9,tail=foo007done";
        let cfg = ResponseReplaceConfig {
            replacements: vec![ReplaceRuleConfig {
                search: r"foo([0-9]+)".into(),
                replace: "bar-$1".into(),
                regex: true,
            }],
            matcher: None,
            max_size: None,
            on_compressed: CompressedResponsePolicy::BeforeEncode,
        };
        let plan = Arc::new(CompiledResponseReplace::compile(&cfg).unwrap());
        let plans = vec![plan];
        let expected = b"id=bar-123,next=bar-9,tail=bar-007done".to_vec();

        for chunk_size in [1, 2, 3, 5, 7, 11, 13, 17, fixture.len()] {
            assert_eq!(
                run_chunked(&plans, fixture, chunk_size, false),
                expected,
                "regex chunk_size={chunk_size} diverged"
            );
        }
        for split in 0..=fixture.len() {
            let mut rewriter = ResponseBodyRewriter::new(&plans, false).unwrap();
            let mut actual = Vec::new();
            actual.extend_from_slice(
                &rewriter.feed(Bytes::copy_from_slice(&fixture[..split]), false),
            );
            actual
                .extend_from_slice(&rewriter.feed(Bytes::copy_from_slice(&fixture[split..]), true));
            assert_eq!(actual, expected, "regex split={split} diverged");
        }
    }

    #[test]
    fn max_size_abandons_rewrite_and_passes_remainder_untouched() {
        let cfg = ResponseReplaceConfig {
            replacements: vec![ReplaceRuleConfig {
                search: "OLD".into(),
                replace: "NEW".into(),
                regex: false,
            }],
            matcher: None,
            max_size: Some(10),
            on_compressed: CompressedResponsePolicy::BeforeEncode,
        };
        let plan = Arc::new(CompiledResponseReplace::compile(&cfg).unwrap());
        let mut rewriter = ResponseBodyRewriter::new(&[plan], false).unwrap();

        let p1 = rewriter.feed(Bytes::from_static(b"123 OLD OL"), false);
        assert_eq!(&p1[..], b"123 NEW ");
        assert_eq!(rewriter.total_carry_len(), 2);

        // Next chunk crosses max_size=10: carried `OL` flushes untouched, no future matches rewrite.
        let p2 = rewriter.feed(Bytes::from_static(b"D OLD"), false);
        assert_eq!(&p2[..], b"OLD OLD");
        assert_eq!(rewriter.total_carry_len(), 0);

        let p3 = rewriter.feed(Bytes::from_static(b" OLD"), true);
        assert_eq!(&p3[..], b" OLD");
    }

    #[test]
    fn sse_events_flush_immediately_without_newline_holdback() {
        let cfg = ResponseReplaceConfig {
            replacements: vec![
                ReplaceRuleConfig {
                    search: "secret".into(),
                    replace: "redacted".into(),
                    regex: false,
                },
                ReplaceRuleConfig {
                    search: r"user=([a-z]+)".into(),
                    replace: "uid=$1".into(),
                    regex: true,
                },
            ],
            matcher: None,
            max_size: None,
            on_compressed: CompressedResponsePolicy::BeforeEncode,
        };
        let plan = Arc::new(CompiledResponseReplace::compile(&cfg).unwrap());
        let mut rewriter = ResponseBodyRewriter::new(&[plan], true).unwrap();

        // Partial event ending mid-token holds only what could still complete the match.
        let c1 = rewriter.feed(Bytes::from_static(b"data: user=ali"), false);
        let c2 = rewriter.feed(Bytes::from_static(b"ce sec"), false);
        let c3 = rewriter.feed(Bytes::from_static(b"ret\n\n"), false);

        let combined = [c1.as_ref(), c2.as_ref(), c3.as_ref()].concat();
        assert_eq!(
            String::from_utf8(combined).unwrap(),
            "data: uid=alice redacted\n\n"
        );
        assert_eq!(
            rewriter.total_carry_len(),
            0,
            "complete SSE event ending in \\n\\n must flush with zero held bytes"
        );
    }

    #[test]
    fn status_body_matcher_straddles_and_abandons_at_cap() {
        let cfg = ResponseStatusReplaceConfig {
            search: "rate limit exceeded".into(),
            regex: false,
            status_code: 429,
            matcher: None,
            max_size: 24,
            on_compressed: CompressedResponsePolicy::BeforeEncode,
        };
        let plan = Arc::new(CompiledStatusReplace::compile(&cfg).unwrap());

        // Match straddling two chunks within cap settles immediately.
        let mut matcher = StatusBodyMatcher::new(&[Arc::clone(&plan)]).unwrap();
        assert!(matches!(
            matcher.offer(Bytes::from_static(b"err: rate li"), false),
            StatusMatchVerdict::Pending
        ));
        assert!(matcher.held_bytes() <= 24);
        let StatusMatchVerdict::Decided {
            status_override,
            buffered,
        } = matcher.offer(Bytes::from_static(b"mit exceeded!"), false)
        else {
            panic!("expected match");
        };
        assert_eq!(status_override, Some(429));
        let joined: Vec<u8> = buffered.into_iter().flat_map(|b| b.to_vec()).collect();
        assert_eq!(&joined, b"err: rate limit exceeded!");

        // Exceeding cap settles to None and releases prefix untouched.
        let mut cap_matcher = StatusBodyMatcher::new(&[plan]).unwrap();
        assert!(matches!(
            cap_matcher.offer(Bytes::from_static(b"0123456789ab"), false),
            StatusMatchVerdict::Pending
        ));
        let StatusMatchVerdict::Decided {
            status_override,
            buffered,
        } = cap_matcher.offer(Bytes::from_static(b"cdef0123456789"), false)
        else {
            panic!("expected cap decision");
        };
        assert_eq!(status_override, None);
        let joined: Vec<u8> = buffered.into_iter().flat_map(|b| b.to_vec()).collect();
        assert_eq!(&joined, b"0123456789abcdef0123456789");

        // Exact max_size boundary (12 + 12 == 24) without EOF settles immediately rather than stalling.
        let mut exact_matcher = StatusBodyMatcher::new(&[Arc::new(
            CompiledStatusReplace::compile(&ResponseStatusReplaceConfig {
                search: "never-seen".into(),
                regex: false,
                status_code: 500,
                matcher: None,
                max_size: 24,
                on_compressed: CompressedResponsePolicy::BeforeEncode,
            })
            .unwrap(),
        )])
        .unwrap();
        assert!(matches!(
            exact_matcher.offer(Bytes::from_static(b"0123456789ab"), false),
            StatusMatchVerdict::Pending
        ));
        let StatusMatchVerdict::Decided {
            status_override,
            buffered,
        } = exact_matcher.offer(Bytes::from_static(b"cdef01234567"), false)
        else {
            panic!("exact max_size boundary must decide immediately");
        };
        assert_eq!(status_override, None);
        assert_eq!(buffered.iter().map(Bytes::len).sum::<usize>(), 24);
    }

    #[test]
    fn step_regex_honors_stream_anchors_and_carry_cap_prefix_rewrites() {
        let anchor_plan = Arc::new(
            CompiledResponseReplace::compile(&ResponseReplaceConfig {
                replacements: vec![ReplaceRuleConfig {
                    search: "^start|end$".into(),
                    replace: "ANCHOR".into(),
                    regex: true,
                }],
                matcher: None,
                max_size: None,
                on_compressed: CompressedResponsePolicy::BeforeEncode,
            })
            .unwrap(),
        );
        let rewritten = run_chunked(
            &[anchor_plan],
            b"start-middle-start-middle-end-later-end",
            8,
            false,
        );
        assert_eq!(
            String::from_utf8(rewritten).unwrap(),
            "ANCHOR-middle-start-middle-end-later-ANCHOR"
        );

        let greedy_plan = Arc::new(
            CompiledResponseReplace::compile(&ResponseReplaceConfig {
                replacements: vec![
                    ReplaceRuleConfig {
                        search: "pre".into(),
                        replace: "PRE".into(),
                        regex: false,
                    },
                    ReplaceRuleConfig {
                        search: "blob-[a-z]+".into(),
                        replace: "BLOB".into(),
                        regex: true,
                    },
                ],
                matcher: None,
                max_size: None,
                on_compressed: CompressedResponsePolicy::BeforeEncode,
            })
            .unwrap(),
        );
        let mut long_input = b"pre-pre-".to_vec();
        long_input.extend_from_slice(b"blob-");
        long_input.extend(std::iter::repeat_n(b'x', 5000));
        let mut rw = ResponseBodyRewriter::new(&[greedy_plan], false).unwrap();
        let out = rw.feed(Bytes::from(long_input), false);
        assert!(
            out.starts_with(b"PRE-PRE-blob-"),
            "matches prior to oversize regex carry must still be rewritten"
        );
    }

    #[test]
    fn regex_can_cross_sse_boundary_detects_inline_dotall_flags() {
        for pattern in [
            "(?s)a.b",
            "(?is)a.b",
            "(?ms)a.b",
            "(?s-i)a.b",
            "(?is:a.b)",
            "(?P<user>(?s)a.b)",
        ] {
            let regex = ByteRegex::new(pattern).unwrap();
            assert!(
                regex_can_cross_sse_boundary(pattern, &regex),
                "expected dotall detection for {pattern:?}"
            );
        }

        for pattern in [
            "(?-s)foo",
            "(?i-s)foo",
            "(?-is)foo",
            "(?P<user>foo)",
            r"\(?s\)",
        ] {
            let regex = ByteRegex::new(pattern).unwrap();
            assert!(
                !regex_can_cross_sse_boundary(pattern, &regex),
                "did not expect dotall detection for {pattern:?}"
            );
        }
    }

    #[test]
    fn step_regex_checks_previous_byte_for_word_boundary() {
        let plan = Arc::new(
            CompiledResponseReplace::compile(&ResponseReplaceConfig {
                replacements: vec![ReplaceRuleConfig {
                    search: r"\bfoo|x+".into(),
                    replace: "X".into(),
                    regex: true,
                }],
                matcher: None,
                max_size: None,
                on_compressed: CompressedResponsePolicy::BeforeEncode,
            })
            .unwrap(),
        );
        let mut rw = ResponseBodyRewriter::new(&[plan], false).unwrap();
        // Chunk 1 emits `x+` and sets `prev_byte = Some(b'x')`, carrying `foo`.
        let mut chunk1 = vec![b'x'; 4100];
        chunk1.extend_from_slice(b"foo");
        let out1 = rw.feed(Bytes::from(chunk1), false);
        assert_eq!(&out1[..], b"X");
        // Chunk 2 ends stream with `buf = b"foo!"`; `prev_byte` is `b'x'`, so `\bfoo` stays raw.
        let out2 = rw.feed(Bytes::from_static(b"!"), true);
        assert_eq!(&out2[..], b"foo!");
    }

    #[test]
    fn status_task_filter_drops_body_on_204_override() {
        let matcher = StatusBodyMatcher::new(&[Arc::new(
            CompiledStatusReplace::compile(&ResponseStatusReplaceConfig {
                search: "EMPTY_OK".into(),
                regex: false,
                status_code: 204,
                matcher: None,
                max_size: 64,
                on_compressed: CompressedResponsePolicy::BeforeEncode,
            })
            .unwrap(),
        )])
        .unwrap();
        let mut filter = StatusMatchTaskFilter::new(matcher);
        let mut hdr = ResponseHeader::build(200, Some(2)).unwrap();
        hdr.insert_header("Content-Length", "8").unwrap();
        hdr.insert_header("Transfer-Encoding", "chunked").unwrap();
        let mut tasks = vec![
            HttpTask::Header(Box::new(hdr), false),
            HttpTask::Body(Some(Bytes::from_static(b"EMPTY_OK")), false),
            HttpTask::Body(Some(Bytes::from_static(b"tail")), true),
        ];
        filter.filter(&mut tasks);
        assert_eq!(tasks.len(), 1);
        let HttpTask::Header(out_hdr, eos) = &tasks[0] else {
            panic!("expected single terminal header task");
        };
        assert_eq!(out_hdr.status.as_u16(), 204);
        assert!(*eos);
        assert!(out_hdr.headers.get("content-length").is_none());
        assert!(out_hdr.headers.get("transfer-encoding").is_none());
    }
}
