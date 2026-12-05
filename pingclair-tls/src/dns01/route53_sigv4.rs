// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔐 Pure AWS Signature Version 4 (`AWS4-HMAC-SHA256`) calculation.
//!
//! Kept isolated from network I/O so fixed test vectors can verify every step
//! of canonicalization, key derivation, and signature generation.

use super::super::alidns::signature::percent_encode;
use super::super::clock::{amz_date, date_utc};
use ring::{digest, hmac};
use std::collections::BTreeMap;

/// 🏷️ Service scope signed for Amazon Route 53 REST API requests.
const SERVICE: &str = "route53";

/// ✍️ Signed AWS SigV4 headers ready to attach to a Route 53 HTTP request.
pub(super) struct SigV4Headers {
    pub(super) host: String,
    pub(super) amz_date: String,
    pub(super) content_sha256: String,
    pub(super) authorization: String,
}

/// 📦 Inputs required to sign one Route 53 HTTP request with AWS SigV4.
pub(super) struct SigV4Input<'a> {
    pub(super) method: &'a str,
    pub(super) host: &'a str,
    pub(super) path: &'a str,
    pub(super) query: &'a BTreeMap<String, String>,
    pub(super) payload: &'a [u8],
    pub(super) unix_seconds: u64,
    pub(super) region: &'a str,
    pub(super) access_key_id: &'a str,
    pub(super) secret_access_key: &'a str,
    pub(super) session_token: Option<&'a str>,
    pub(super) extra_signed_headers: &'a [(&'a str, &'a str)],
}

/// 🔐 Computes AWS SigV4 authorization and required `x-amz-*` headers.
pub(super) fn sign_request(input: SigV4Input<'_>) -> SigV4Headers {
    let amz_date_str = amz_date(input.unix_seconds);
    let date_stamp = date_utc(input.unix_seconds);
    let scope_date = date_stamp.replace('-', "");
    let content_sha256 = sha256_hex(input.payload);

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    headers.insert("host".into(), input.host.to_ascii_lowercase());
    headers.insert("x-amz-content-sha256".into(), content_sha256.clone());
    headers.insert("x-amz-date".into(), amz_date_str.clone());
    if let Some(token) = input.session_token {
        headers.insert("x-amz-security-token".into(), token.trim().to_string());
    }
    for (name, val) in input.extra_signed_headers {
        headers.insert(name.to_ascii_lowercase(), collapse_header_whitespace(val));
    }

    let signed_headers: String = headers.keys().cloned().collect::<Vec<_>>().join(";");
    let mut canonical_headers = String::new();
    for (name, val) in &headers {
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(val);
        canonical_headers.push('\n');
    }

    let canonical_uri = canonical_uri_path(input.path);
    let canonical_query = input
        .query
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_request = format!(
        "{}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{content_sha256}",
        input.method
    );
    let credential_scope = format!("{scope_date}/{}/{SERVICE}/aws4_request", input.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date_str}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_secret = format!("AWS4{}", input.secret_access_key);
    let k_date = hmac_sha256(k_secret.as_bytes(), scope_date.as_bytes());
    let k_region = hmac_sha256(&k_date, input.region.as_bytes());
    let k_service = hmac_sha256(&k_region, SERVICE.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        input.access_key_id
    );

    SigV4Headers {
        host: input.host.to_ascii_lowercase(),
        amz_date: amz_date_str,
        content_sha256,
        authorization,
    }
}

fn canonical_uri_path(path: &str) -> String {
    if path.is_empty() || path == "/" {
        return "/".to_string();
    }
    path.split('/')
        .map(percent_encode)
        .collect::<Vec<_>>()
        .join("/")
}

fn collapse_header_whitespace(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn sha256_hex(data: &[u8]) -> String {
    let hash = digest::digest(&digest::SHA256, data);
    hex_lower(hash.as_ref())
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&key, msg).as_ref().to_vec()
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 🔐 Pins key derivation, canonical query encoding, and deterministic
    /// `AWS4-HMAC-SHA256` output against a fixed signing input.
    #[test]
    fn sigv4_produces_expected_header_format_and_signature() {
        let query = BTreeMap::from([
            ("maxitems".to_string(), "1".to_string()),
            (
                "name".to_string(),
                "_acme-challenge.example.com.".to_string(),
            ),
            ("type".to_string(), "TXT".to_string()),
        ]);
        let signed = sign_request(SigV4Input {
            method: "GET",
            host: "route53.amazonaws.com",
            path: "/2013-04-01/hostedzone/Z123456/rrset",
            query: &query,
            payload: b"",
            unix_seconds: 1_735_689_599,
            region: "us-east-1",
            access_key_id: "AKIAIOSFODNN7EXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            session_token: Some("session-token-xyz"),
            extra_signed_headers: &[],
        });
        assert_eq!(signed.amz_date, "20241231T235959Z");
        assert_eq!(
            signed.content_sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            signed.authorization,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20241231/us-east-1/route53/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature=dc89212f402e000e1c1b44dde77d7ecb22e17049aca422f737cc1a60b08c0b02"
        );
        // 🔁 Signing twice with identical inputs must yield the same MAC.
        let again = sign_request(SigV4Input {
            method: "GET",
            host: "route53.amazonaws.com",
            path: "/2013-04-01/hostedzone/Z123456/rrset",
            query: &query,
            payload: b"",
            unix_seconds: 1_735_689_599,
            region: "us-east-1",
            access_key_id: "AKIAIOSFODNN7EXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            session_token: Some("session-token-xyz"),
            extra_signed_headers: &[],
        });
        assert_eq!(signed.authorization, again.authorization);
    }
}
