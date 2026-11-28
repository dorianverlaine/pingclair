// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔤 Turning the escapes in a URL back into the bytes of a filename.
//!
//! A URL spells a name in percent-escapes and a filesystem does not, so
//! somewhere the two have to be reconciled. This module is the one place that
//! does it, and it exists as a module rather than a helper because there are two
//! callers — the static file server's path resolution and the `file` matcher's
//! existence probe — and a rule about untrusted bytes that exists in two copies
//! is a rule that will be enforced in one place and forgotten in the other.
//!
//! # 🛡️ Where this may and may not be called
//!
//! **Only where a name is about to become a filename.** Not on a URI. A request
//! path is normalized as a URI earlier and separately, and that step decodes
//! only escapes whose byte is *unreserved* — because the result has to stay a
//! valid URI that can be forwarded upstream, and because decoding a separator
//! there would invent structure the client never sent.
//!
//! By the time anything calls in here, the string is no longer a URI: it is one
//! path component on its way to a syscall, where a space is an ordinary
//! character and there is no query string left to confuse.
//!
//! # 🚫 What is refused rather than decoded
//!
//! A separator or a NUL. Neither can appear in a filename, so refusing costs
//! nothing real, and decoding either one is how a single component becomes
//! several — `PathBuf::push` *replaces* the left side when the right is
//! absolute, which is the exact mechanism that once let a configured index
//! escape the document root.

/// 🔤 Decodes one path component into `out`, appending bytes.
///
/// Returns `false` when the component must not be used as a filename because an
/// escape decoded to a separator or a NUL. `out` may hold partial output in that
/// case; the caller is expected to discard the whole component, not salvage it.
///
/// A malformed escape is data, not an error: `%zz` decodes to the four
/// characters `%zz`, which is what a client sending a literal percent produces.
/// Being stricter than the filesystem here would refuse names that exist.
///
/// `\` is refused on every platform, not only where it separates. A backslash is
/// a separator on Windows, and a path rule that holds on one platform and not
/// another is how a Windows-only traversal gets shipped from a machine that
/// cannot reproduce it. The cost is a Unix filename containing a backslash,
/// which is not something a URL should be spelling.
pub fn decode_path_component(component: &str, out: &mut Vec<u8>) -> bool {
    let bytes = component.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match decoded_byte(bytes, index) {
            Some(byte) => {
                if byte == b'/' || byte == b'\\' || byte == 0 {
                    return false;
                }
                out.push(byte);
                index += 3;
            }
            None => {
                out.push(bytes[index]);
                index += 1;
            }
        }
    }
    true
}

/// 🛡️ The spelling of a request path that `path` and `path_regexp` patterns
/// are compared against: every well-formed escape decoded once, the query
/// left as it is.
///
/// The ingress decodes only unreserved escapes, so that the request it
/// forwards stays a valid URI with its meaning intact. A matcher comparing
/// that spelling disagreed with whatever decodes the rest: `basic_auth
/// /secret!` did not match `/secret%21`, while the file server, which decodes
/// every escape to find a filename, served the file `secret!` to it without
/// credentials. An origin that decodes would do the same. Matching the decoded
/// path, as the reference `path` matcher does with Go's already-unescaped
/// `URL.Path` (recalled from memory, not re-read), makes the guard and the
/// thing it guards name one resource.
///
/// 📌 One pass, as the file server's decode is one pass: `%2521` becomes
/// `%21`, which is also the filename the file server looks for. A byte
/// sequence that is not UTF-8 after decoding is matched with replacement
/// characters, since no pattern can spell it.
///
/// 🧹 Decoding is followed by dot-segment and repeated-slash normalization,
/// because an origin that decodes `%2f` also resolves the resulting path before
/// it chooses a location. Matching only the decoded spelling left
/// `/%2fadmin/secret` outside a `/admin/*` guard while the origin served
/// `/admin/secret`.
///
/// 🍃 Borrowed when the path needs neither decoding nor normalization, so an
/// ordinary request allocates nothing; this is for matching only and never
/// rewrites the request.
pub fn decode_for_matching(target: &str) -> std::borrow::Cow<'_, str> {
    let (path, query) = match target.split_once('?') {
        Some((path, _)) => (path, &target[path.len()..]),
        None => (target, ""),
    };
    // 🧭 The matcher must see the path the way an origin that decodes escapes
    // sees it. Decoding `%2f` without resolving the resulting dot segments or
    // repeated slashes left `/%2fadmin/secret` spelled `//admin/secret` to the
    // guard while nginx served `/admin/secret`; that is the shape of a path
    // guard bypass, so both steps happen here in one place.
    if !path.contains('%') && !needs_path_normalization(path) {
        return std::borrow::Cow::Borrowed(target);
    }
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(target.len());
    let mut index = 0;
    while index < bytes.len() {
        match decoded_byte(bytes, index) {
            Some(byte) => {
                decoded.push(byte);
                index += 3;
            }
            None => {
                decoded.push(bytes[index]);
                index += 1;
            }
        }
    }
    let decoded = match String::from_utf8(decoded) {
        Ok(text) => text,
        Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
    };
    let mut result = normalize_decoded_path(&decoded).into_owned();
    result.push_str(query);
    std::borrow::Cow::Owned(result)
}

/// 🔎 Whether a path has a dot segment or a repeated slash to resolve.
///
/// The fast path returns the caller's `&str` unchanged; this scan keeps that
/// path allocation-free for ordinary URLs. `*` is the one request target that
/// is not a path (RFC 9110 §7.1) and must stay literal.
fn needs_path_normalization(path: &str) -> bool {
    path != "/"
        && (path == "*"
            || path.contains("//")
            || path.contains("/./")
            || path.contains("/../")
            || path.ends_with("/.")
            || path.ends_with("/.."))
}

/// 🧹 Resolves dot segments and repeated slashes in an already-decoded path.
///
/// The ingress (`http_policy::normalize_request_path`) and this function must
/// agree on the answer: the matcher and the origin are two readers of the
/// same request, and a guard that sees a different resource from the one the
/// origin serves is the bug this normalization closes. The trailing slash is
/// kept because `/admin/` and `/admin` are different resources on many
/// origins; repeated slashes are collapsed, matching nginx's `merge_slashes`.
fn normalize_decoded_path(path: &str) -> std::borrow::Cow<'_, str> {
    if path == "*" || (path == "/" && !path.contains("//")) {
        return std::borrow::Cow::Borrowed(path);
    }
    let trailing_slash = path.len() > 1 && path.ends_with('/');
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {
                if segments.is_empty() && path.starts_with('/') {
                    segments.push("");
                }
            }
            ".." => {
                // 🚫 Never pop the leading empty segment: `..` at the root is
                // the root, not a way out of it.
                if segments.len() > 1 {
                    segments.pop();
                }
            }
            other => segments.push(other),
        }
    }
    let mut normalized = segments.join("/");
    if normalized.is_empty() {
        normalized.push('/');
    } else if !normalized.starts_with('/') {
        normalized.insert(0, '/');
    }
    if trailing_slash && normalized != "/" && !normalized.ends_with('/') {
        normalized.push('/');
    }
    std::borrow::Cow::Owned(normalized)
}

/// 📂 Resolves a request path to a file below `root`, decoding escapes and
/// refusing anything that would leave.
///
/// `None` means "this names no file this handler may serve": a `..` component
/// either before or after decoding, a component that decodes to a separator or a
/// NUL, or — off Unix — bytes that are not valid text. Callers answer that as
/// absent rather than trying to repair it.
///
/// The `..` check runs twice on purpose. Once on the encoded component, so a
/// plain `../` is refused without doing any work, and once on the decoded bytes,
/// because `%2e%2e` does not look like a traversal until it has been decoded.
///
/// 📌 The callers that share this: the `templates` handler on both transports,
/// the FastCGI script-filename join, and the `file` matcher (so `try_files`)
/// for every pattern that does not glob. The static file server does *not* — it
/// resolves `..` by popping rather than refusing, because a request path may
/// legitimately climb back down inside the document root. What all of them
/// share is [`decode_path_component`], which is where the rule about untrusted
/// bytes actually lives.
pub fn resolve_under_root(root: &std::path::Path, path: &str) -> Option<std::path::PathBuf> {
    let mut resolved = root.to_path_buf();
    let mut decoded = Vec::new();
    for component in path.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            return None;
        }
        if !component.contains('%') {
            resolved.push(component);
            continue;
        }
        decoded.clear();
        if !decode_path_component(component, &mut decoded) {
            return None;
        }
        match decoded.as_slice() {
            b"" | b"." => {}
            b".." => return None,
            other => resolved.push(component_os_str(other)?),
        }
    }
    Some(resolved)
}

/// 📁 Views decoded bytes as a path component.
///
/// On Unix a filename *is* bytes, so a name that is not valid UTF-8 is a real
/// name and resolving it is the point.
#[cfg(unix)]
fn component_os_str(component: &[u8]) -> Option<&std::ffi::OsStr> {
    use std::os::unix::ffi::OsStrExt as _;
    Some(std::ffi::OsStr::from_bytes(component))
}

/// 🪟 Elsewhere a path is text, so bytes that are not valid UTF-8 name nothing
/// and the request is refused rather than lossily repaired — a lossy conversion
/// would open a *different* file than the one asked for.
#[cfg(not(unix))]
fn component_os_str(component: &[u8]) -> Option<&std::ffi::OsStr> {
    std::str::from_utf8(component)
        .ok()
        .map(std::ffi::OsStr::new)
}

// MARK: - Filenames back into URLs

/// 🔗 Appends a filename below a root to `out` as a URI path, escaping every
/// byte that could not stand in a URI literally.
///
/// This is [`decode_path_component`] run backwards, and it exists for the one
/// place a name travels from disk into a URL: a globbed `file` matcher
/// candidate, whose `{http.matchers.file.relative}` is rewritten into the
/// request path. Encoding from the raw bytes is what lets a name that is not
/// valid UTF-8 survive the trip — the file server decodes the escapes back to
/// the very same bytes. A lossy conversion here would publish U+FFFD and the
/// rewrite would ask for a file that does not exist.
///
/// `/` stays literal because it separates the components this path already
/// has. `%` is escaped, so a name that happens to contain `%41` does not turn
/// into `A` when the escapes are decoded again.
pub fn push_encoded_path(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &byte in bytes {
        if byte.is_ascii_alphanumeric() || b"-._~/!$&'()*+,;=:@".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
}

/// 📁 The bytes of a path, which on Unix is exactly what the filesystem holds.
#[cfg(unix)]
pub fn path_bytes(path: &std::path::Path) -> Option<&[u8]> {
    use std::os::unix::ffi::OsStrExt as _;
    Some(path.as_os_str().as_bytes())
}

/// 🪟 Elsewhere a path is text; one that is not has no byte spelling a URL can
/// carry, so it is reported as absent rather than lossily repaired.
#[cfg(not(unix))]
pub fn path_bytes(path: &std::path::Path) -> Option<&[u8]> {
    path.to_str().map(str::as_bytes)
}

/// 🔤 The byte a three-character escape at `index` stands for, or `None` when
/// there is no well-formed escape there.
///
/// 🍃 Reads through a bounds-checked window rather than slicing by index: this
/// runs on attacker-controlled bytes, and with `panic = "abort"` in release an
/// out-of-range slice is the whole process dying at a remote client's choosing.
fn decoded_byte(bytes: &[u8], index: usize) -> Option<u8> {
    let window = bytes.get(index..index + 3)?;
    let [b'%', high, low] = window else {
        return None;
    };
    Some((hex_digit(*high)? << 4) | hex_digit(*low)?)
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

    fn decode(component: &str) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        decode_path_component(component, &mut out).then_some(out)
    }

    fn decode_str(component: &str) -> Option<String> {
        decode(component).map(|bytes| String::from_utf8(bytes).expect("valid UTF-8"))
    }

    /// 🛡️ A guard must see the resource an origin would serve.
    ///
    /// nginx decodes `%2f` and merges repeated slashes before location
    /// matching; a matcher that left the escape or the `//` in place could let
    /// `/%2fadmin/secret` fall outside a `/admin/*` guard while the origin
    /// served `/admin/secret`. The same normalization applies to encoded dot
    /// segments.
    #[test]
    fn matching_sees_what_a_decoding_origin_serves() {
        for (request, expected) in [
            ("/%2fadmin/secret", "/admin/secret"),
            ("/x%2F..%2Fadmin/secret", "/admin/secret"),
            ("/%2e%2e%2fadmin/secret", "/admin/secret"),
            ("//admin///secret", "/admin/secret"),
            ("/a/./b/", "/a/b/"),
            ("/a/../b", "/b"),
            ("/../b", "/b"),
            ("/", "/"),
            ("*", "*"),
        ] {
            assert_eq!(
                decode_for_matching(request).as_ref(),
                expected,
                "{request} must match as {expected}"
            );
        }
    }

    /// 👍 A path with nothing to decode or normalize still borrows.
    #[test]
    fn an_ordinary_match_path_borrows() {
        assert!(matches!(
            decode_for_matching("/report/final.pdf"),
            std::borrow::Cow::Borrowed("/report/final.pdf")
        ));
    }

    /// 🔤 The names a client cannot send unescaped.
    #[test]
    fn escapes_become_the_bytes_they_spell() {
        assert_eq!(
            decode_str("hello%20world.txt").as_deref(),
            Some("hello world.txt")
        );
        assert_eq!(
            decode_str("%E6%96%87%E4%BB%B6.txt").as_deref(),
            Some("文件.txt")
        );
        assert_eq!(decode_str("a%23b").as_deref(), Some("a#b"));
        assert_eq!(decode_str("a%3Fb").as_deref(), Some("a?b"));
        assert_eq!(decode_str("%25").as_deref(), Some("%"));
        assert_eq!(decode_str("%2e%2e").as_deref(), Some(".."));
    }

    /// 👍 A component with nothing to decode comes back byte for byte.
    #[test]
    fn an_ordinary_name_is_unchanged() {
        assert_eq!(
            decode_str("report-2026.final_v2.pdf").as_deref(),
            Some("report-2026.final_v2.pdf")
        );
    }

    /// 🚫 A separator or a NUL is refused, in either hex case.
    #[test]
    fn a_separator_or_nul_is_refused() {
        for component in ["a%2fb", "a%2Fb", "%2f", "a%5cb", "a%5Cb", "a%00b", "%00"] {
            assert!(
                decode(component).is_none(),
                "{component} must be refused, not decoded"
            );
        }
    }

    /// 👍 A malformed escape is taken literally, because a file may be named
    /// that way and refusing would hide it.
    #[test]
    fn a_malformed_escape_is_data() {
        for component in ["%zz", "%", "100%", "a%2", "%%20"] {
            assert!(decode(component).is_some(), "{component} was refused");
        }
        assert_eq!(decode_str("%zz").as_deref(), Some("%zz"));
        assert_eq!(decode_str("a%2").as_deref(), Some("a%2"));
        // 🧾 `%%20` is a literal `%` followed by an escaped space: the first `%`
        // begins no valid escape, and the scan resumes at the next byte rather
        // than swallowing it.
        assert_eq!(decode_str("%%20").as_deref(), Some("% "));
    }

    /// 🛡️ Decoding happens once, so a double-encoded separator stays harmless.
    ///
    /// `%252f` decodes to the four characters `%2f`, not to a separator. A second
    /// pass would find one, which is why there is never a second pass.
    #[test]
    fn decoding_does_not_recurse() {
        assert_eq!(decode_str("%252f").as_deref(), Some("%2f"));
        assert_eq!(decode_str("%252e%252e").as_deref(), Some("%2e%2e"));
    }

    /// 💥 Escapes mixed with multi-byte characters must not panic.
    ///
    /// 📌 This decoder works in bytes and pushes into a `Vec<u8>`, so it never
    /// indexes a `str` and cannot split a character. Its sibling in the proxy's
    /// URI normalizer built a `String` and did exactly that, panicking on
    /// `%4A¡` — a nine-byte path any client can send, and with `panic = "abort"`
    /// in release that is the process. The property is pinned here too, because
    /// the two are edited for the same reasons and the next person may copy the
    /// wrong one.
    #[test]
    fn escapes_mixed_with_multibyte_characters_do_not_panic() {
        for component in [
            "%4A¡",
            "文件%41.txt",
            "%41文件",
            "前綴%2e後綴",
            "\u{1F600}%41\u{1F600}",
            "é%zz",
        ] {
            let mut out = Vec::new();
            let _ = decode_path_component(component, &mut out);
        }
        // 🔤 …and the characters survive intact rather than being mangled.
        assert_eq!(decode_str("%41文件").as_deref(), Some("A文件"));
        assert_eq!(decode_str("文件%41").as_deref(), Some("文件A"));
    }

    /// 🔤 A name that is not valid UTF-8 is still a name on Unix, so the decode
    /// yields bytes and does not insist they are text.
    #[test]
    fn invalid_utf8_survives_as_bytes() {
        assert_eq!(decode("a%FFb"), Some(vec![b'a', 0xff, b'b']));
    }

    fn encode(bytes: &[u8]) -> String {
        let mut out = String::new();
        push_encoded_path(&mut out, bytes);
        out
    }

    /// 🔁 Encoding then decoding each component gives back the bytes on disk,
    /// including bytes that are not valid UTF-8 and a literal `%`.
    #[test]
    fn encoded_names_decode_to_the_same_bytes() {
        let names: [&[u8]; 5] = [
            b"plain-name_1.txt",
            b"with space.txt",
            b"caf\xe9.txt",
            b"100%41.txt",
            "文件?#.txt".as_bytes(),
        ];
        for name in names {
            let encoded = encode(name);
            assert!(
                encoded.bytes().all(|byte| byte.is_ascii_graphic()),
                "{encoded} is not a literal-safe URI path"
            );
            assert_eq!(decode(&encoded).as_deref(), Some(name), "via {encoded}");
        }
        assert_eq!(encode(b"caf\xe9.txt"), "caf%E9.txt");
        assert_eq!(encode(b"a/b c"), "a/b%20c");
    }

    /// 📁 A Unix path that is not valid UTF-8 still has its exact bytes.
    #[cfg(unix)]
    #[test]
    fn path_bytes_are_not_lossy() {
        use std::os::unix::ffi::OsStrExt as _;
        let path = std::path::Path::new(std::ffi::OsStr::from_bytes(b"dir/caf\xe9"));
        assert_eq!(path_bytes(path), Some(&b"dir/caf\xe9"[..]));
    }
}
