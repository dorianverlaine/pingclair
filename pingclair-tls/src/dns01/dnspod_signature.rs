// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧮 The Tencent Cloud API 3.0 signature (TC3-HMAC-SHA256).
//!
//! 📌 Kept apart from the provider because it is the part that can be checked
//! against a published example. The official "signature v3" page prints the
//! canonical request hash for a fixed payload, and `dnspod_tests.rs`
//! reproduces that input byte for byte: if the canonical request is wrong by
//! one newline, the published hash will not match.
//!
//! 🔐 The signature is derived from the SecretKey. Nothing in this module
//! returns or logs the key, and the intermediate keys stay in memory.

use std::fmt::Write as _;

/// 🧾 The only content type this provider sends, and the one it signs.
///
/// 🚫 The value must match the header on the wire exactly, including the
/// charset. Tencent Cloud verifies the signature against the request it
/// received, and a library that adds a charset the signature did not include
/// produces an authentication failure that looks like a wrong key.
pub(super) const CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// 🏷️ The service name in the credential scope. It must match the product
/// domain, so it is `dnspod` and not the API version.
const SERVICE: &str = "dnspod";

/// 🔡 Lower-case hex, which is how TC3 spells every digest.
pub(super) fn hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}

/// #️⃣ Lower-case SHA-256 hex of a payload.
pub(super) fn sha256_hex(input: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, input).as_ref())
}

/// 🔐 HMAC-SHA256, key first and message second.
///
/// 📌 The argument order is the one mistake the official page calls out by
/// name: some libraries take them the other way round, and the result is a
/// valid-looking signature that never authenticates.
pub(super) fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    ring::hmac::sign(&key, message).as_ref().to_vec()
}

/// 🗝️ The three-step key derivation TC3 defines.
///
/// 📌 `TC3` + SecretKey signs the date, that key signs the service name, and
/// that one signs the literal `tc3_request`. Deriving a key per day is what
/// limits the damage a leaked request signature can do.
pub(super) fn signing_key(secret_key: &str, date: &str) -> Vec<u8> {
    let date_key = hmac_sha256(format!("TC3{secret_key}").as_bytes(), date.as_bytes());
    let service_key = hmac_sha256(&date_key, SERVICE.as_bytes());
    hmac_sha256(&service_key, b"tc3_request")
}

/// 📋 The canonical request.
///
/// 📌 `headers` must already be in ascending key order; the two callers pass
/// `content-type` and `host`, which are in that order by construction. The
/// blank line after the query string is required: `CanonicalQueryString` is
/// empty for POST, and dropping the separator produces a request that is
/// plausible and always rejected.
pub(super) fn canonical_request(headers: &[(&str, &str)], payload: &[u8]) -> String {
    let mut canonical_headers = String::new();
    let mut names = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let name = name.to_ascii_lowercase();
        let _ = writeln!(
            canonical_headers,
            "{name}:{}",
            value.trim().to_ascii_lowercase()
        );
        names.push(name);
    }
    format!(
        "POST\n/\n\n{canonical_headers}\n{}\n{}",
        names.join(";"),
        sha256_hex(payload)
    )
}

/// 🧮 `StringToSign`: algorithm, timestamp, credential scope, and the hash of
/// the canonical request.
pub(super) fn string_to_sign(timestamp: u64, date: &str, canonical_request: &str) -> String {
    format!(
        "TC3-HMAC-SHA256\n{timestamp}\n{date}/{SERVICE}/tc3_request\n{}",
        sha256_hex(canonical_request.as_bytes())
    )
}

/// 🔐 The request signature, as lower-case hex.
pub(super) fn request_signature(signing_key: &[u8], string_to_sign: &str) -> String {
    hex(&hmac_sha256(signing_key, string_to_sign.as_bytes()))
}

/// 🪪 The `Authorization` header value.
pub(super) fn authorization(
    secret_id: &str,
    date: &str,
    signed_headers: &str,
    signature: &str,
) -> String {
    format!(
        "TC3-HMAC-SHA256 Credential={secret_id}/{date}/{SERVICE}/tc3_request, \
         SignedHeaders={signed_headers}, Signature={signature}"
    )
}

/// 🌐 The authority of an API base URL, which is the value that must be signed
/// as `host`.
///
/// 🔌 The port is kept when the URL names one: the mock used by the tests
/// listens on a loopback port, and a signature over a host without the port
/// would not describe the request that was sent.
pub(super) fn authority(api_base: &str) -> Result<String, String> {
    let without_scheme = api_base
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(api_base);
    let authority = without_scheme.split('/').next().unwrap_or_default().trim();
    if authority.is_empty() {
        return Err(format!("`{api_base}` names no host"));
    }
    Ok(authority.to_ascii_lowercase())
}
