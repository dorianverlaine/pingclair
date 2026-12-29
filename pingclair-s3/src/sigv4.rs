// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔐 Pure AWS Signature Version 4 (`AWS4-HMAC-SHA256`) calculation for S3.
//!
//! Single-pass RFC 3986 path-segment percent encoding is shared between the
//! wire URI and `CanonicalURI` so keys containing spaces, `+`, `%`, or UTF-8
//! bytes never suffer double-encoding mismatches.

use ring::{digest, hmac};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

/// 🏷️ Service scope signed for S3-compatible object storage requests.
const SERVICE: &str = "s3";

/// 🕰️ Current UTC Unix timestamp in seconds.
pub fn now_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// 📅 `YYYYMMDDTHHMMSSZ`, the ISO 8601 basic timestamp AWS SigV4 requires.
pub fn amz_date(unix_seconds: u64) -> String {
    let parts = utc_parts(unix_seconds);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        parts.year, parts.month, parts.day, parts.hour, parts.minute, parts.second
    )
}

/// 📅 `YYYYMMDD`, the UTC date stamp used in the SigV4 credential scope.
pub fn scope_date(unix_seconds: u64) -> String {
    let parts = utc_parts(unix_seconds);
    format!("{:04}{:02}{:02}", parts.year, parts.month, parts.day)
}

/// 🔤 Percent-encodes one query key/value or URI path segment per RFC 3986.
///
/// Unreserved bytes (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`) pass through
/// verbatim; every other byte becomes uppercase `%XX`.
pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if matches!(
            byte,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~'
        ) {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// 🧭 Encodes a raw slash-delimited URI path once for both wire URI and SigV4.
///
/// Preserves `/` separators and guarantees a leading `/`.
pub fn encode_uri_path(raw_path: &str) -> String {
    if raw_path.is_empty() || raw_path == "/" {
        return "/".to_string();
    }
    let normalized = raw_path.strip_prefix('/').unwrap_or(raw_path);
    let mut out = String::with_capacity(normalized.len() + 1);
    for segment in normalized.split('/') {
        out.push('/');
        out.push_str(&percent_encode(segment));
    }
    out
}

/// ✍️ Signed AWS SigV4 headers ready to attach to an S3 HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigV4Headers {
    pub host: String,
    pub amz_date: String,
    pub content_sha256: String,
    pub authorization: String,
}

/// 📦 Inputs required to sign one S3 HTTP request with AWS SigV4.
pub struct SigV4Input<'a> {
    pub method: &'a str,
    pub host: &'a str,
    /// Already single-pass encoded URI path (from [`encode_uri_path`]).
    pub canonical_uri: &'a str,
    /// Raw query parameter pairs; sorted and encoded per SigV4 rules.
    pub query: &'a [(&'a str, &'a str)],
    pub payload: &'a [u8],
    pub unix_seconds: u64,
    pub region: &'a str,
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
    pub session_token: Option<&'a str>,
    pub extra_signed_headers: &'a [(&'a str, &'a str)],
}

/// 🔐 Computes AWS SigV4 authorization and required `x-amz-*` headers.
pub fn sign_request(input: SigV4Input<'_>) -> SigV4Headers {
    let amz_date_str = amz_date(input.unix_seconds);
    let date_stamp = scope_date(input.unix_seconds);
    let content_sha256 = sha256_hex(input.payload);
    let host_lower = input.host.to_ascii_lowercase();

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    headers.insert("host".into(), host_lower.clone());
    headers.insert("x-amz-content-sha256".into(), content_sha256.clone());
    headers.insert("x-amz-date".into(), amz_date_str.clone());
    if let Some(token) = input.session_token {
        headers.insert("x-amz-security-token".into(), token.trim().to_string());
    }
    for (name, val) in input.extra_signed_headers {
        headers.insert(name.to_ascii_lowercase(), collapse_header_whitespace(val));
    }

    let signed_headers = headers.keys().cloned().collect::<Vec<_>>().join(";");
    let mut canonical_headers = String::new();
    for (name, val) in &headers {
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(val);
        canonical_headers.push('\n');
    }

    let mut encoded_query: Vec<(String, String)> = input
        .query
        .iter()
        .map(|(k, v)| (percent_encode(k), percent_encode(v)))
        .collect();
    encoded_query.sort();
    let canonical_query = encoded_query
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_uri = if input.canonical_uri.is_empty() {
        "/"
    } else {
        input.canonical_uri
    };
    let canonical_request = format!(
        "{}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{content_sha256}",
        input.method
    );
    let credential_scope = format!("{date_stamp}/{}/{SERVICE}/aws4_request", input.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date_str}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_secret = format!("AWS4{}", input.secret_access_key);
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, input.region.as_bytes());
    let k_service = hmac_sha256(&k_region, SERVICE.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        input.access_key_id
    );

    SigV4Headers {
        host: host_lower,
        amz_date: amz_date_str,
        content_sha256,
        authorization,
    }
}

/// 🔤 Builds a canonical sorted query string using the same encoding as SigV4.
pub fn encode_query_string(query: &[(&str, &str)]) -> String {
    let mut encoded: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (percent_encode(k), percent_encode(v)))
        .collect();
    encoded.sort();
    encoded
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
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
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

struct UtcParts {
    year: i64,
    month: i64,
    day: i64,
    hour: u64,
    minute: u64,
    second: u64,
}

fn utc_parts(unix_seconds: u64) -> UtcParts {
    let days = (unix_seconds / 86_400) as i64;
    let seconds_of_day = unix_seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    UtcParts {
        year,
        month,
        day,
        hour: seconds_of_day / 3_600,
        minute: (seconds_of_day % 3_600) / 60,
        second: seconds_of_day % 60,
    }
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    (year + i64::from(month <= 2), month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 🔐 Official AWS S3 SigV4 GET object test vector (`20130524T000000Z`).
    #[test]
    fn matches_aws_s3_get_object_vector() {
        // 2013-05-24T00:00:00Z
        let ts = 1_369_353_600;
        assert_eq!(amz_date(ts), "20130524T000000Z");
        assert_eq!(scope_date(ts), "20130524");

        let signed = sign_request(SigV4Input {
            method: "GET",
            host: "examplebucket.s3.amazonaws.com",
            canonical_uri: &encode_uri_path("/test.txt"),
            query: &[],
            payload: b"",
            unix_seconds: ts,
            region: "us-east-1",
            access_key_id: "AKIAIOSFODNN7EXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            session_token: None,
            extra_signed_headers: &[("Range", "bytes=0-9")],
        });
        assert_eq!(
            signed.content_sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            signed.authorization,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    /// 🔐 Official AWS S3 SigV4 PUT object test vector (`20130524T000000Z`).
    #[test]
    fn matches_aws_s3_put_object_vector() {
        let ts = 1_369_353_600;
        let signed = sign_request(SigV4Input {
            method: "PUT",
            host: "examplebucket.s3.amazonaws.com",
            canonical_uri: &encode_uri_path("/test$file.text"),
            query: &[],
            payload: b"Welcome to Amazon S3.",
            unix_seconds: ts,
            region: "us-east-1",
            access_key_id: "AKIAIOSFODNN7EXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            session_token: None,
            extra_signed_headers: &[
                ("date", "Fri, 24 May 2013 00:00:00 GMT"),
                ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            ],
        });
        assert_eq!(
            signed.authorization,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class, Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
        );
    }

    #[test]
    fn single_pass_encoding_handles_reserved_and_utf8_bytes() {
        assert_eq!(
            encode_uri_path("/prefix/a b+c%20d/你好/e~f_g-h.pem"),
            "/prefix/a%20b%2Bc%2520d/%E4%BD%A0%E5%A5%BD/e~f_g-h.pem"
        );
        assert_eq!(encode_uri_path(""), "/");
        assert_eq!(encode_uri_path("/"), "/");
    }

    #[test]
    fn query_string_sorts_by_encoded_key_and_value() {
        let qs = encode_query_string(&[
            ("prefix", "certs/a b/"),
            ("list-type", "2"),
            ("continuation-token", "tok+1=="),
            ("max-keys", "256"),
        ]);
        assert_eq!(
            qs,
            "continuation-token=tok%2B1%3D%3D&list-type=2&max-keys=256&prefix=certs%2Fa%20b%2F"
        );
    }
}
