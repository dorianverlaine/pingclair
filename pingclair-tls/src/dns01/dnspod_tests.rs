// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧪 The DNSPod provider, against published vectors and a loopback mock.

use super::signature::{
    authority, authorization, canonical_request, hex, hmac_sha256, request_signature, sha256_hex,
    signing_key, string_to_sign,
};
use super::*;

/// 🧾 The exact payload the official TC3 example signs.
///
/// 📌 Reproduced from the signature page, including the JSON escapes, because
/// the published hash is over these bytes and not over a parsed document:
/// re-serializing the JSON would change the whitespace and the hash with it.
const OFFICIAL_PAYLOAD: &str =
    r#"{"Limit": 1, "Filters": [{"Values": ["\u672a\u547d\u540d"], "Name": "instance-name"}]}"#;

/// 🎯 The official example's payload hash.
#[test]
fn the_official_payload_hashes_to_the_published_value() {
    assert_eq!(
        sha256_hex(OFFICIAL_PAYLOAD.as_bytes()),
        "35e9c5b0e3ae67532d3c9f17ead6c90222632e5b1ff7f6e89887f1398934f064"
    );
}

/// 🎯 The official example's canonical request hashes to the published value.
///
/// 📌 This is the test that catches a missing blank line, a header in the
/// wrong order, a value that was not lower-cased, or a signed-header list that
/// disagrees with the headers above it: every one of those changes the bytes
/// and therefore the hash.
#[test]
fn the_official_canonical_request_matches_the_published_hash() {
    let headers = [
        ("content-type", "application/json; charset=utf-8"),
        ("host", "cvm.tencentcloudapi.com"),
        ("x-tc-action", "describeinstances"),
    ];
    let canonical = canonical_request(&headers, OFFICIAL_PAYLOAD.as_bytes());
    assert_eq!(
        sha256_hex(canonical.as_bytes()),
        "7019a55be8395899b900fb5564e4200d984910f34794a27cb3fb7d10ff6a1e84"
    );
}

/// 🧱 The shape of the canonical request, including the empty query line.
#[test]
fn the_canonical_request_keeps_the_empty_query_line() {
    let canonical = canonical_request(
        &[
            ("content-type", "application/json; charset=utf-8"),
            ("host", "dnspod.tencentcloudapi.com"),
        ],
        b"{}",
    );
    assert!(
        canonical.starts_with(
            "POST\n/\n\ncontent-type:application/json; charset=utf-8\n\
             host:dnspod.tencentcloudapi.com\n\ncontent-type;host\n"
        ),
        "{canonical}"
    );
}

/// 📚 RFC 4231's HMAC-SHA256 vectors.
///
/// 📌 These fix the key bytes and the message, so they catch the mistake the
/// Tencent document warns about: passing the arguments in the other order.
#[test]
fn hmac_sha256_matches_the_rfc_4231_vectors() {
    assert_eq!(
        hex(&hmac_sha256(&[0x0b; 20], b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert_eq!(
        hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

/// 🗝️ The three-step derivation is deterministic and depends on both inputs.
#[test]
fn the_signing_key_is_derived_per_secret_and_per_day() {
    let key = signing_key("test-secret", "2019-02-25");
    assert_eq!(key, signing_key("test-secret", "2019-02-25"));
    assert_eq!(key.len(), 32);
    assert_ne!(key, signing_key("test-secret", "2019-02-26"));
    assert_ne!(key, signing_key("other-secret", "2019-02-25"));
}

/// 🧮 A signature is a 64-character lower-case hex SHA-256, and it changes with
/// the message.
#[test]
fn signatures_are_lower_case_hex() {
    let key = signing_key("test-secret", "2019-02-25");
    let first = request_signature(&key, "message");
    assert_eq!(first.len(), 64);
    assert!(first.chars().all(|character| character.is_ascii_hexdigit()));
    assert_eq!(first, request_signature(&key, "message"));
    assert_ne!(first, request_signature(&key, "message-2"));
}

/// 📅 The credential scope names the UTC date, derived from the same timestamp
/// the request signs.
#[test]
fn the_string_to_sign_carries_the_utc_date_and_scope() {
    let canonical = canonical_request(
        &[
            ("content-type", "application/json; charset=utf-8"),
            ("host", "dnspod.tencentcloudapi.com"),
        ],
        b"{}",
    );
    let to_sign = string_to_sign(1_551_113_065, "2019-02-25", &canonical);
    assert!(
        to_sign.starts_with("TC3-HMAC-SHA256\n1551113065\n2019-02-25/dnspod/tc3_request\n"),
        "{to_sign}"
    );
}

/// 🪪 The Authorization header names the algorithm, the scope, the signed
/// headers, and the signature.
#[test]
fn the_authorization_header_has_the_documented_shape() {
    let value = authorization("example-id", "2019-02-25", "content-type;host", "abc123");
    assert_eq!(
        value,
        concat!(
            "TC3-HMAC-SHA256 Credential=",
            "example-id",
            "/2019-02-25/dnspod/tc3_request, SignedHeaders=content-type;host, ",
            "Signature=abc123",
        )
    );
}

/// 🌐 The signed host comes from the endpoint, port included when one is named.
#[test]
fn the_signed_host_is_the_endpoint_authority() {
    assert_eq!(
        authority("https://dnspod.tencentcloudapi.com").unwrap(),
        "dnspod.tencentcloudapi.com"
    );
    assert_eq!(
        authority("http://127.0.0.1:8080").unwrap(),
        "127.0.0.1:8080"
    );
    assert_eq!(authority("https://Example.COM/").unwrap(), "example.com");
    assert!(authority("https://").is_err());
    assert!(authority("").is_err());
}

/// ⏱️ TTL is normalised to the range every plan accepts.
#[test]
fn ttl_is_normalised_to_what_the_free_plan_accepts() {
    assert_eq!(effective_ttl(0), MIN_TTL_SECS);
    assert_eq!(effective_ttl(60), MIN_TTL_SECS);
    assert_eq!(effective_ttl(600), 600);
    assert_eq!(effective_ttl(604_800), 604_800);
    assert_eq!(effective_ttl(u64::MAX), MAX_TTL_SECS);
}

/// 🕳️ A missing record is not the same as a refused request.
#[test]
fn only_a_missing_record_is_classified_as_not_found() {
    assert!(is_missing("InvalidParameter.RecordIdNotExist"));
    assert!(is_missing("ResourceNotFound.NoDataOfRecord"));
    assert!(!is_missing("AuthFailure.SignatureFailure"));
    assert!(!is_missing("InvalidParameter.DomainInvalid"));
    assert!(!is_missing("RequestLimitExceeded"));
}

/// 🔐 A credential failure is not "the record is already gone".
///
/// 📌 `AuthFailure.SecretIdNotFound` shares the `NotFound` suffix with the
/// record codes, so a substring match reported a finished cleanup: the handle
/// was forgotten and the TXT record stayed published, with nothing left that
/// knew how to remove it. Rejected here so the failure reaches the caller.
#[test]
fn a_credential_failure_is_not_a_missing_record() {
    assert!(!is_missing("AuthFailure.SecretIdNotFound"));
    assert!(!is_missing("UnauthorizedOperation"));
}

/// 🔐 Credentials are redacted and never empty.
#[test]
fn credentials_are_redacted_and_never_empty() {
    let credential = Credential::checked(
        "super-secret-value".to_string(),
        "DNSPod SecretKey",
        "configure it",
    )
    .expect("a non-empty credential");
    let printed = format!("{credential:?}");
    assert!(!printed.contains("super-secret-value"), "{printed}");
    assert!(printed.contains("redacted"), "{printed}");

    assert!(Credential::checked(String::new(), "DNSPod SecretId", "configure it").is_err());
    assert!(Credential::checked("  ".to_string(), "DNSPod SecretId", "configure it").is_err());
}

/// 🚫 A provider built with an empty credential never reaches the network.
#[test]
fn an_empty_credential_is_refused_at_construction() {
    assert!(DnspodProvider::new("", "secret").is_err());
    assert!(DnspodProvider::new("id", "").is_err());
    assert!(DnspodProvider::new("id", "secret").is_ok());
}
