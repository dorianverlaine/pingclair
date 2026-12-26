// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🙈 Default redaction of secrets before anything reaches a log.
//!
//! Access logs get shipped, indexed and retained far longer than anyone
//! plans, so a credential that lands in one is effectively leaked. The rule
//! here is redact-by-default: a caller has to opt *out*, never opt in.
//!
//! Two vectors matter in practice:
//!
//! 1. **Query strings.** `?api_key=...`, `?token=...` and presigned-URL
//!    signatures are extremely common, and the full request URI is exactly
//!    what an operator wants in a log.
//! 2. **`Referer`.** This is the sneaky one: it carries the *previous*
//!    page's URL, so a token that was never in this request's own URI can
//!    still be logged through it.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;
use std::sync::LazyLock;

/// Query parameter names whose values are replaced with `REDACTED`.
///
/// Matched case-insensitively, and by substring for the `*_key` / `*_token`
/// families so `access_token`, `refresh_token` and `x-api-key` are all
/// caught without enumerating every vendor's spelling.
const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "token",
    "key",
    "secret",
    "password",
    "passwd",
    "pwd",
    "credential",
    "auth",
    "signature",
    "sig",
    "session",
    "code",
];

/// Headers never written to a log in cleartext.
///
/// 📌 The list is a backstop, not the whole rule. Vendor credentials have an
/// unbounded set of names (`X-Goog-Api-Key`, `X-Amz-Security-Token`,
/// `X-Forwarded-Authorization`, …), so a fragment match is what actually keeps
/// them out. Over-masking costs one unreadable value in a log; under-masking
/// ships a credential to every log consumer.
const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-csrf-token",
    "cf-access-jwt-assertion",
];

/// Whole hyphen/underscore-delimited suffixes that mark a header name as
/// credential-bearing without masking prefix-style metadata headers such as
/// `authorization-policy` or `x-cookie-preference`.
const SENSITIVE_HEADER_FRAGMENTS: &[&str] = &["authorization", "cookie", "auth", "key"];

/// High-signal credential words matched as whole hyphen/underscore-delimited
/// segments anywhere in the header name so headers such as `X-Session-Id`,
/// `X-Hub-Signature-256`, and `X-Amz-Signature` are redacted.
const SENSITIVE_HEADER_SEGMENTS: &[&str] = &[
    "api-key",
    "apikey",
    "token",
    "secret",
    "password",
    "credential",
    "signature",
    "session",
    "jwt",
];

/// 🔐 Header names the configuration treats as credentials even though their
/// spelling carries no credential word.
///
/// `jwt { from_header X-Assertion }` makes any header a token carrier, so the
/// set of sensitive names is a property of the configuration rather than of
/// the name. `pingclair` publishes it at startup and on reload; the logger
/// reads it for every entry.
static EXTRA_SENSITIVE_HEADERS: LazyLock<arc_swap::ArcSwap<HashSet<String>>> =
    LazyLock::new(|| arc_swap::ArcSwap::from_pointee(HashSet::new()));

/// 🔐 Replaces the configuration-provided sensitive header set.
///
/// Names are stored lowercased, the spelling an `http::HeaderMap` uses.
pub fn set_extra_sensitive_headers<I, S>(names: I)
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let set: HashSet<String> = names
        .into_iter()
        .map(|name| name.as_ref().to_ascii_lowercase())
        .collect();
    EXTRA_SENSITIVE_HEADERS.store(std::sync::Arc::new(set));
}

pub const REDACTED: &str = "REDACTED";

/// Maximum number of bytes decoded from a percent-encoded query key so a
/// hostile query string cannot force unbounded scratch work.
const MAX_DECODED_QUERY_KEY_LEN: usize = 256;

fn matches_sensitive_query_key_bytes(key: &[u8]) -> bool {
    SENSITIVE_QUERY_KEYS.iter().any(|needle| {
        key.windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
    })
}

fn hex_digit_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn is_sensitive_query_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if matches_sensitive_query_key_bytes(bytes) {
        return true;
    }
    if !bytes.contains(&b'%') {
        return false;
    }

    // Perform a single bounded percent-decode so obfuscated keys such as
    // `%74oken` match while preserving the original spelling in log output.
    let mut decoded = [0u8; MAX_DECODED_QUERY_KEY_LEN];
    let mut out_len = 0;
    let mut index = 0;
    while index < bytes.len() && out_len < decoded.len() {
        if bytes[index] == b'%'
            && let Some(&hi) = bytes.get(index + 1)
            && let Some(&lo) = bytes.get(index + 2)
            && let (Some(hi), Some(lo)) = (hex_digit_value(hi), hex_digit_value(lo))
        {
            decoded[out_len] = (hi << 4) | lo;
            index += 3;
        } else {
            decoded[out_len] = bytes[index];
            index += 1;
        }
        out_len += 1;
    }
    matches_sensitive_query_key_bytes(&decoded[..out_len])
}

fn contains_delimited_fragment(lower: &str, fragment: &str) -> bool {
    let bytes = lower.as_bytes();
    let needle = fragment.as_bytes();
    if needle.is_empty() || needle.len() > bytes.len() {
        return false;
    }
    for start in 0..=(bytes.len() - needle.len()) {
        if &bytes[start..start + needle.len()] != needle {
            continue;
        }
        let end = start + needle.len();
        let left_ok = start == 0 || matches!(bytes[start - 1], b'-' | b'_');
        let right_ok = end == bytes.len() || matches!(bytes[end], b'-' | b'_');
        if left_ok && right_ok {
            return true;
        }
    }
    false
}

/// 🙈 Whether a header must be redacted before being logged.
pub fn is_sensitive_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if EXTRA_SENSITIVE_HEADERS.load().contains(&lower) {
        return true;
    }
    if SENSITIVE_HEADERS.iter().any(|needle| lower == *needle) {
        return true;
    }
    // 🏷️ Suffix fragments must match a whole hyphen/underscore-delimited
    // suffix so `authorization-policy` and `x-cookie-preference` stay readable,
    // while high-signal credential words match as whole segments anywhere.
    if SENSITIVE_HEADER_SEGMENTS
        .iter()
        .any(|segment| contains_delimited_fragment(&lower, segment))
    {
        return true;
    }
    SENSITIVE_HEADER_FRAGMENTS.iter().any(|fragment| {
        let Some(start) = lower.len().checked_sub(fragment.len()) else {
            return false;
        };
        if !lower.ends_with(fragment) {
            return false;
        }
        start == 0 || matches!(lower.as_bytes().get(start - 1), Some(b'-') | Some(b'_'))
    })
}

/// Redact secret-looking parameters out of a query string.
///
/// Takes the raw query (no leading `?`) and returns it with sensitive values
/// replaced. Parameter *names* and ordering are preserved so the log is still
/// useful for debugging — only the values are destroyed.
pub fn redact_query(query: &str) -> String {
    let mut out = String::with_capacity(query.len());
    for (i, pair) in query.split('&').enumerate() {
        if i > 0 {
            out.push('&');
        }
        match pair.split_once('=') {
            Some((key, _)) if is_sensitive_query_key(key) => {
                out.push_str(key);
                out.push('=');
                out.push_str(REDACTED);
            }
            // A bare flag with no `=` carries no value to leak.
            _ => out.push_str(pair),
        }
    }
    out
}

/// Redact a full request target (`/path?query`) for logging.
///
/// The path itself is left intact: it is the primary thing an operator needs,
/// and secrets in a path segment are rare enough that blanket-redacting paths
/// would destroy far more value than it protects.
pub fn redact_target(target: &str) -> Cow<'_, str> {
    match target.split_once('?') {
        Some((path, query))
            if query.split('&').any(|pair| {
                pair.split_once('=')
                    .is_some_and(|(key, _)| is_sensitive_query_key(key))
            }) =>
        {
            let redacted = redact_query(query);
            let mut out = String::with_capacity(path.len() + 1 + redacted.len());
            out.push_str(path);
            out.push('?');
            out.push_str(&redacted);
            Cow::Owned(out)
        }
        _ => Cow::Borrowed(target),
    }
}

/// Redact a `Referer` value.
///
/// Referer carries the previous page's full URL, so a token that never
/// appeared in this request can still leak through it. Same query treatment,
/// with the scheme/host left readable.
pub fn redact_referer(referer: &str) -> Cow<'_, str> {
    redact_target(referer)
}

/// 🙈 Borrowed request target that renders through [`redact_target`] in `Debug`.
#[derive(Clone, Copy)]
pub struct RedactedTarget<'a>(&'a str);

impl<'a> RedactedTarget<'a> {
    pub fn new(target: &'a str) -> Self {
        Self(target)
    }
}

impl fmt::Debug for RedactedTarget<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(redact_target(self.0).as_ref(), formatter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_common_secret_parameters() {
        for (input, must_not_contain) in [
            ("api_key=abc123", "abc123"),
            ("access_token=zzz", "zzz"),
            ("refresh_token=zzz", "zzz"),
            ("password=hunter2", "hunter2"),
            ("X-Api-Key=shh", "shh"),
            ("signature=deadbeef", "deadbeef"),
            ("sig=deadbeef", "deadbeef"),
            ("client_secret=oops", "oops"),
            // The probe value must not also occur in the parameter *name*,
            // which is deliberately preserved — e.g. "sess" would match
            // inside "session_id" and give a false failure.
            ("session_id=SVALUE", "SVALUE"),
        ] {
            let out = redact_query(input);
            assert!(
                !out.contains(must_not_contain),
                "leaked {must_not_contain} in {out}"
            );
            assert!(out.contains(REDACTED), "no redaction marker in {out}");
        }
    }

    #[test]
    fn keeps_harmless_parameters_readable() {
        let out = redact_query("page=2&sort=desc&q=hello");
        assert_eq!(out, "page=2&sort=desc&q=hello");
    }

    #[test]
    fn redacts_only_the_sensitive_parameter_in_a_mixed_query() {
        let out = redact_query("page=2&api_key=abc123&sort=desc");
        assert_eq!(out, "page=2&api_key=REDACTED&sort=desc");
    }

    #[test]
    fn is_case_insensitive() {
        let out = redact_query("API_KEY=abc&Token=xyz");
        assert!(!out.contains("abc"), "{out}");
        assert!(!out.contains("xyz"), "{out}");
    }

    #[test]
    fn preserves_parameter_names_and_order_for_debuggability() {
        let out = redact_query("first=1&api_key=x&last=9");
        assert!(out.starts_with("first=1&"), "{out}");
        assert!(out.ends_with("&last=9"), "{out}");
        assert!(
            out.contains("api_key="),
            "parameter name should survive: {out}"
        );
    }

    #[test]
    fn handles_empty_and_valueless_input() {
        assert_eq!(redact_query(""), "");
        assert_eq!(redact_query("flag"), "flag");
        // A `token` flag with no value has nothing to leak.
        assert_eq!(redact_query("token"), "token");
        assert_eq!(redact_query("token="), "token=REDACTED");
    }

    #[test]
    fn redacts_target_but_keeps_the_path() {
        assert_eq!(redact_target("/v1/users"), "/v1/users");
        assert_eq!(
            redact_target("/v1/users?api_key=abc&page=2"),
            "/v1/users?api_key=REDACTED&page=2"
        );
    }

    /// ⚡ Ordinary request targets stay borrowed; redaction allocates only
    /// when a sensitive value must actually be replaced.
    #[test]
    fn harmless_targets_do_not_allocate() {
        assert!(matches!(redact_target("/v1/users"), Cow::Borrowed(_)));
        assert!(matches!(
            redact_target("/v1/users?page=2&sort=desc"),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            redact_target("/v1/users?token=secret"),
            Cow::Owned(_)
        ));
    }

    /// 🙈 Referer is the vector that leaks a token the current request never had.
    #[test]
    fn redacts_referer_query() {
        let out = redact_referer("https://app.example.com/callback?code=authcode123&state=x");
        assert!(!out.contains("authcode123"), "{out}");
        assert!(
            out.starts_with("https://app.example.com/callback?"),
            "{out}"
        );
    }

    #[test]
    fn redacts_percent_encoded_query_keys() {
        assert_eq!(redact_query("%74oken=secret-tok"), "%74oken=REDACTED");
        assert_eq!(redact_query("%70assword=hunter2"), "%70assword=REDACTED");
        assert_eq!(
            redact_query("%41%50%49_%4b%45%59=key-val&page=2"),
            "%41%50%49_%4b%45%59=REDACTED&page=2"
        );
        assert_eq!(
            redact_target("/cb?%74oken=secret-tok&page=2"),
            "/cb?%74oken=REDACTED&page=2"
        );
        // Harmless or malformed percent sequences stay untouched.
        assert_eq!(redact_query("page%20num=2"), "page%20num=2");
        assert_eq!(redact_query("bad%=1&x%2=2&y%zz=3"), "bad%=1&x%2=2&y%zz=3");
    }

    #[test]
    fn sensitive_headers_are_recognized_case_insensitively() {
        for name in [
            "Authorization",
            "authorization",
            "Cookie",
            "SET-COOKIE",
            "X-Api-Key",
            "Proxy-Authorization",
            "X-Goog-Api-Key",
            "X-Amz-Security-Token",
            "X-Forwarded-Authorization",
            "X-Session-Key",
            "X-Session-Id",
            "X-Hub-Signature-256",
            "X-Amz-Signature",
            "X-Amz-Credential",
            "DB_PASSWORD",
            "X-Custom-Secret",
            "Cf-Access-Jwt-Assertion",
            "X-Goog-IAP-JWT-Assertion",
        ] {
            assert!(is_sensitive_header(name), "{name} should be sensitive");
        }
        for name in ["User-Agent", "Accept", "Content-Type", "X-Request-Id"] {
            assert!(!is_sensitive_header(name), "{name} should not be redacted");
        }
    }

    /// 🔐 A header named by `jwt { from_header … }` is a credential even when
    /// its spelling carries no credential word.
    #[test]
    fn configuration_named_headers_are_sensitive() {
        set_extra_sensitive_headers(["X-Assertion"]);
        assert!(is_sensitive_header("x-assertion"));
        assert!(is_sensitive_header("X-ASSERTION"));
        set_extra_sensitive_headers(Vec::<String>::new());
    }

    /// A value that merely *contains* a sensitive word must not trigger
    /// header redaction — a fragment only counts as a whole suffix.
    #[test]
    fn header_matching_requires_a_suffix_boundary() {
        assert!(!is_sensitive_header("x-cookie-preference"));
        assert!(!is_sensitive_header("authorization-policy"));
    }

    #[test]
    fn debug_redacted_target_masks_secret_query_params() {
        let rendered = format!(
            "{:?}",
            RedactedTarget::new("/login?token=supersecret&page=2")
        );
        assert!(!rendered.contains("supersecret"), "{rendered}");
        assert!(rendered.contains("token=REDACTED"), "{rendered}");
        assert!(rendered.contains("page=2"), "{rendered}");
    }
}
