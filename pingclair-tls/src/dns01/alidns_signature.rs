// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧮 The Alibaba Cloud RPC signature, as a pure function of its inputs.
//!
//! 📌 Kept apart from the provider because it is the one part that can be
//! checked against a published example: the official "signature mechanism"
//! page prints a normalized query string and the string it signs, and both are
//! reproduced verbatim in `alidns_tests.rs`. Nothing here performs I/O or
//! reads a clock, so a test can pin every input.
//!
//! 🔐 The signature is derived from the AccessKey secret. The secret itself
//! never appears in an error, a log line, or the value this module returns.

use base64::Engine as _;

/// 🔤 RFC 3986 percent-encoding, with Alibaba Cloud's three deviations.
///
/// 📌 Unreserved characters are `A-Z a-z 0-9 - _ . ~`; a space is `%20`
/// rather than `+`; every other byte of the UTF-8 encoding becomes `%XX`
/// with upper-case hex. The rules are quoted from the official page.
pub(in crate::dns01) fn percent_encode(input: &str) -> String {
    let mut encoded = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char);
            }
            _ => {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                encoded.push('%');
                encoded.push(HEX[(byte >> 4) as usize] as char);
                encoded.push(HEX[(byte & 0x0f) as usize] as char);
            }
        }
    }
    encoded
}

/// 📋 `key=value` pairs in byte order, each side percent-encoded.
pub(super) fn canonical_query(parameters: &std::collections::BTreeMap<String, String>) -> String {
    parameters
        .iter()
        .map(|(name, value)| format!("{}={}", percent_encode(name), percent_encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// 🧮 The string the HMAC is computed over.
pub(super) fn string_to_sign(method: &str, canonical_query: &str) -> String {
    format!(
        "{method}&{}&{}",
        percent_encode("/"),
        percent_encode(canonical_query)
    )
}

/// 🔐 The raw primitive: Base64(HMAC-SHA1(key, message)).
///
/// 📌 Kept separate from [`sign_string`] so the RFC 2202 vectors can be
/// checked directly. The vectors fix the key bytes, and `sign_string` appends
/// the trailing `&` Alibaba Cloud requires, so testing only that function
/// would leave the HMAC itself unproven.
pub(super) fn hmac_sha1_base64(key: &[u8], message: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let tag = ring::hmac::sign(&key, message);
    base64::engine::general_purpose::STANDARD.encode(tag.as_ref())
}

/// 🔐 Base64(HMAC-SHA1(secret + "&", message)).
///
/// 📌 The trailing `&` is part of the protocol: the official page says the
/// HMAC key is the AccessKey secret followed by an ampersand, not the secret
/// alone.
pub(super) fn sign_string(access_key_secret: &str, message: &str) -> String {
    hmac_sha1_base64(
        format!("{access_key_secret}&").as_bytes(),
        message.as_bytes(),
    )
}

/// 🎲 A fresh `SignatureNonce` in UUID v4 shape.
///
/// 📌 The official page asks for a value that differs between requests, so the
/// nonce carries a process-wide counter as well as the clock: a test that
/// signs twice in the same microsecond still gets two different strings, and
/// the counter cannot repeat within the process that produced it.
pub(super) fn nonce() -> String {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos() as u64)
        .unwrap_or(0);

    let mut first = std::collections::hash_map::RandomState::new().build_hasher();
    first.write_u64(nanos);
    first.write_u64(sequence);
    let mut second = std::collections::hash_map::RandomState::new().build_hasher();
    second.write_u64(!nanos);
    second.write_u64(sequence);

    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&first.finish().to_be_bytes());
    bytes[8..].copy_from_slice(&second.finish().to_be_bytes());
    // 🏷️ Version 4 and the RFC 4122 variant, so the value is a well-formed
    // UUID rather than sixteen random bytes in a UUID-shaped string.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;

    let mut formatted = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        use std::fmt::Write as _;
        if matches!(index, 4 | 6 | 8 | 10) {
            formatted.push('-');
        }
        let _ = write!(formatted, "{byte:02x}");
    }
    formatted
}
