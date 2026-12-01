// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧪 The AliDNS provider, against published vectors and a loopback mock.

use super::signature::{
    canonical_query, hmac_sha1_base64, nonce, percent_encode, sign_string, string_to_sign,
};
use super::*;
use std::collections::BTreeMap;

/// 🔡 Hex spelling, for comparing HMAC output with the RFC vectors that are
/// published in hex rather than base64.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// 📅 The parameters of the official "signature mechanism" example.
///
/// 📌 The page prints the normalized query string and the string it signs, and
/// those two values are what these tests pin. It also prints a signature, but
/// that value depends on a secret the page masks, so the signature itself is
/// checked against the RFC 2202 vectors below instead of against a number no
/// reader can reproduce.
fn official_example() -> BTreeMap<String, String> {
    [
        ("Timestamp", "2019-08-23T12:46:24Z"),
        ("Format", "XML"),
        ("AccessKeyId", "testid"),
        ("Action", "DescribeRegions"),
        ("SignatureMethod", "HMAC-SHA1"),
        ("SignatureNonce", "3ee8c1b8-83d3-44af-a94f-4e0ad82fd6cf"),
        ("SignatureVersion", "1.0"),
        ("Version", "2019-09-10"),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_string(), value.to_string()))
    .collect()
}

/// 🎯 The normalization the official page documents, reproduced byte for byte.
#[test]
fn the_official_example_produces_the_published_string_to_sign() {
    let canonical = canonical_query(&official_example());
    assert_eq!(
        canonical,
        concat!(
            "AccessKeyId=",
            "testid",
            "&Action=DescribeRegions&Format=XML&SignatureMethod=HMAC-SHA1",
            "&SignatureNonce=3ee8c1b8-83d3-44af-a94f-4e0ad82fd6cf",
            "&SignatureVersion=1.0&Timestamp=2019-08-23T12%3A46%3A24Z&Version=2019-09-10",
        )
    );
    assert_eq!(
        string_to_sign("GET", &canonical),
        "GET&%2F&AccessKeyId%3Dtestid%26Action%3DDescribeRegions%26Format%3DXML%26\
         SignatureMethod%3DHMAC-SHA1%26SignatureNonce%3D3ee8c1b8-83d3-44af-a94f-4e0ad82fd6cf%26\
         SignatureVersion%3D1.0%26Timestamp%3D2019-08-23T12%253A46%253A24Z%26Version%3D2019-09-10"
    );
}

/// 🔤 The three deviations from application/x-www-form-urlencoded, and UTF-8.
#[test]
fn special_characters_encode_the_way_the_signature_document_says() {
    assert_eq!(percent_encode("AZaz09-_.~"), "AZaz09-_.~");
    assert_eq!(percent_encode(" "), "%20");
    assert_eq!(percent_encode("*"), "%2A");
    assert_eq!(percent_encode("+"), "%2B");
    assert_eq!(percent_encode("/"), "%2F");
    assert_eq!(percent_encode(":"), "%3A");
    assert_eq!(percent_encode("%"), "%25");
    assert_eq!(percent_encode("a b+c"), "a%20b%2Bc");
    assert_eq!(percent_encode("中文"), "%E4%B8%AD%E6%96%87");
}

/// 📚 RFC 2202's HMAC-SHA1 vectors.
///
/// 📌 These are the published test vectors for the primitive itself. They fix
/// the key bytes, so they catch the two mistakes a hand-written call actually
/// makes: swapping the key and the message, and passing the secret as the
/// message instead of as the key.
#[test]
fn hmac_sha1_matches_the_rfc_2202_vectors() {
    assert_eq!(
        hex(&base64_decode(&hmac_sha1_base64(&[0x0b; 20], b"Hi There"))),
        "b617318655057264e28bc0b6fb378c8ef146be00"
    );
    assert_eq!(
        hex(&base64_decode(&hmac_sha1_base64(
            b"Jefe",
            b"what do ya want for nothing?"
        ))),
        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
    );
    assert_eq!(
        hex(&base64_decode(&hmac_sha1_base64(&[0xaa; 20], &[0xdd; 50]))),
        "125d7342b9ac11cd91a39af48aa17b4f63f175d3"
    );
}

/// 🧷 Base64 decoding without adding a dependency for the tests.
fn base64_decode(encoded: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .expect("the signature is valid base64")
}

/// 🔐 The protocol's trailing ampersand is part of the key, not the secret.
#[test]
fn the_hmac_key_is_the_secret_followed_by_an_ampersand() {
    assert_eq!(
        sign_string("testsecret", "message"),
        hmac_sha1_base64(b"testsecret&", b"message")
    );
    assert_ne!(
        sign_string("testsecret", "message"),
        hmac_sha1_base64(b"testsecret", b"message")
    );
    // 🧾 A SHA-1 digest is 20 bytes, which is 28 base64 characters with padding.
    assert_eq!(sign_string("testsecret", "message").len(), 28);
}

/// 🎲 Two calls in the same instant still get different nonces.
#[test]
fn nonces_are_unique_and_uuid_shaped() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..1_000 {
        let value = nonce();
        assert_eq!(value.len(), 36, "{value}");
        assert_eq!(&value[8..9], "-");
        assert_eq!(&value[13..14], "-");
        assert_eq!(&value[14..15], "4", "the version nibble: {value}");
        assert!(
            matches!(&value[19..20], "8" | "9" | "a" | "b"),
            "the RFC 4122 variant: {value}"
        );
        assert!(seen.insert(value));
    }
}

/// ⏱️ A TTL outside the range every edition accepts is raised or lowered, and a
/// value inside it is published unchanged.
#[test]
fn ttl_is_normalised_to_what_every_edition_accepts() {
    assert_eq!(effective_ttl(0), MIN_TTL_SECS);
    assert_eq!(effective_ttl(60), MIN_TTL_SECS);
    assert_eq!(effective_ttl(600), 600);
    assert_eq!(effective_ttl(3_600), 3_600);
    assert_eq!(effective_ttl(86_400), 86_400);
    assert_eq!(effective_ttl(u64::MAX), MAX_TTL_SECS);
}

/// 🕳️ "Not there" and "refused" are different answers.
#[test]
fn only_a_missing_resource_is_classified_as_not_found() {
    assert!(is_missing(Some("InvalidRecordId.NotFound")));
    assert!(is_missing(Some("DomainNotExists")));
    assert!(!is_missing(None));
    assert!(!is_missing(Some("InvalidParameter")));
    assert!(!is_missing(Some("Throttling.User")));
    assert!(!is_missing(Some("InvalidSignature")));
}

/// 🔐 A credential failure is not "the record is already gone".
///
/// 📌 `InvalidAccessKeyId.NotFound` arrives as HTTP 404 and shares the
/// `NotFound` suffix with the record codes, which is why a substring match
/// read it as a finished cleanup: `delete_txt` answered `Ok`, forgot the
/// handle, and left the TXT record published with nothing that knew how to
/// remove it. Rejected here so the failure reaches the caller as a failure.
#[test]
fn a_credential_failure_is_not_a_missing_record() {
    assert!(!is_missing(Some("InvalidAccessKeyId.NotFound")));
    assert!(!is_missing(Some("InvalidAccessKeyId.Inactive")));
    assert!(!is_missing(Some("Forbidden.RAM")));
}

/// 🔐 A credential never prints itself, and an empty one is refused before any
/// request is attempted.
#[test]
fn credentials_are_redacted_and_never_empty() {
    let credential = Credential::checked(
        "super-secret-value".to_string(),
        "AliDNS AccessKey secret",
        "configure it",
    )
    .expect("a non-empty credential");
    let printed = format!("{credential:?}");
    assert!(!printed.contains("super-secret-value"), "{printed}");
    assert!(!printed.contains("super"), "{printed}");
    assert!(printed.contains("redacted"), "{printed}");

    assert!(
        Credential::checked(String::new(), "AliDNS AccessKey ID", "configure it").is_err(),
        "an empty credential is a configuration error"
    );
    assert!(
        Credential::checked("   ".to_string(), "AliDNS AccessKey ID", "configure it").is_err(),
        "whitespace is not a credential either"
    );
}

/// 🚫 A provider built with an empty credential never reaches the network.
#[test]
fn an_empty_credential_is_refused_at_construction() {
    assert!(AliDnsProvider::new("", "secret").is_err());
    assert!(AliDnsProvider::new("id", "").is_err());
    assert!(AliDnsProvider::new("id", "secret").is_ok());
}
