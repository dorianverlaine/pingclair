// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! 🔄 ACME Renewal Information (ARI, RFC 9773) helpers.
//!
//! Covers:
//! - RFC 9773 §4.1 `CertificateIdentifier` (`base64url(AKI).base64url(serial)`)
//! - RFC 9773 §4.2 `RenewalInfo` JSON parsing and `certmagic v0.25.6` / `acmez`
//!   metadata serialization (`suggestedWindow`, `explanationURL`,
//!   `_uniqueIdentifier`, `_selectedTime`, `_retryAfter`)
//! - Uniformly random renewal selection inside `suggestedWindow`
//! - `Retry-After` parsing (delta-seconds and RFC 9110 §5.6.7 HTTP-date) with
//!   safe clamping bounds
//! - Control-character stripping and length bounding for `explanationURL`

use super::AcmeError;
use super::http::{https_origin_key, redact_url_userinfo};
use hyper::header::RETRY_AFTER;
use hyper::{Method, Request, Uri};
use instant_acme::{BodyWrapper, CertificateIdentifier, HttpClient, RenewalInfo};
use ring::rand::{SecureRandom, SystemRandom};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_parser::pem::parse_x509_pem;

/// ⏳ Minimum allowed delay before polling `renewalInfo` again (5 minutes).
pub const MIN_RETRY_AFTER: Duration = Duration::from_secs(5 * 60);

/// ⏳ Maximum allowed delay before polling `renewalInfo` again (24 hours).
pub const MAX_RETRY_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

/// ⏳ Default polling interval when the ACME server omits or sends an invalid
/// `Retry-After` header (6 hours).
pub const DEFAULT_RETRY_AFTER: Duration = Duration::from_secs(6 * 60 * 60);

/// 🏷️ Maximum stored/logged byte length for `explanationURL`.
const MAX_EXPLANATION_URL_LEN: usize = 512;

/// 🏷️ User-Agent sent on unauthenticated RFC 9773 `GET` requests.
const ARI_USER_AGENT: &str = "pingclair-acme/0.1";

/// 📅 Suggested renewal window returned by an ACME ARI endpoint (Unix epoch seconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AriWindow {
    pub start_epoch: i64,
    pub end_epoch: i64,
}

/// 🔄 Parsed ARI response ready to be persisted under `issuer_data.renewal_info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AriResponse {
    pub cert_id: String,
    pub suggested_window: AriWindow,
    pub explanation_url: Option<String>,
    pub selected_time_epoch: i64,
    pub retry_after_epoch: i64,
    pub retry_after: Duration,
}

impl AriResponse {
    /// 🧾 Serializes using the `certmagic v0.25.6` / `acmez` JSON field names.
    pub fn to_json(&self) -> serde_json::Value {
        let mut object = serde_json::Map::new();
        object.insert(
            "suggestedWindow".to_string(),
            serde_json::json!({
                "start": format_rfc3339_utc(self.suggested_window.start_epoch),
                "end": format_rfc3339_utc(self.suggested_window.end_epoch),
            }),
        );
        if let Some(url) = &self.explanation_url {
            object.insert(
                "explanationURL".to_string(),
                serde_json::Value::String(url.clone()),
            );
        }
        object.insert(
            "_uniqueIdentifier".to_string(),
            serde_json::Value::String(self.cert_id.clone()),
        );
        object.insert(
            "_selectedTime".to_string(),
            serde_json::Value::String(format_rfc3339_utc(self.selected_time_epoch)),
        );
        object.insert(
            "_retryAfter".to_string(),
            serde_json::Value::String(format_rfc3339_utc(self.retry_after_epoch)),
        );
        serde_json::Value::Object(object)
    }
}

/// 🗂️ Parsed scheduling view of `issuer_data.renewal_info` stored in `<site>.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAriSchedule {
    pub suggested_window: AriWindow,
    pub selected_time_epoch: Option<i64>,
    pub retry_after_epoch: Option<i64>,
    pub unique_identifier: Option<String>,
    pub explanation_url: Option<String>,
}

impl StoredAriSchedule {
    /// 🔎 Parses a persisted `renewal_info` JSON object, returning `None` if
    /// `suggestedWindow` is absent, malformed, or inverted (`end < start`).
    pub fn from_json(value: &serde_json::Value) -> Option<Self> {
        let info: RenewalInfo = serde_json::from_value(value.clone()).ok()?;
        let start_epoch = info.suggested_window.start.unix_timestamp();
        let end_epoch = info.suggested_window.end.unix_timestamp();
        if end_epoch < start_epoch {
            return None;
        }
        let selected_time_epoch = value
            .get("_selectedTime")
            .and_then(serde_json::Value::as_str)
            .and_then(parse_rfc3339_via_instant_acme);
        let retry_after_epoch = value
            .get("_retryAfter")
            .and_then(serde_json::Value::as_str)
            .and_then(parse_rfc3339_via_instant_acme);
        let unique_identifier = value
            .get("_uniqueIdentifier")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let explanation_url = info
            .explanation_url
            .as_deref()
            .and_then(sanitize_explanation_url);
        Some(Self {
            suggested_window: AriWindow {
                start_epoch,
                end_epoch,
            },
            selected_time_epoch,
            retry_after_epoch,
            unique_identifier,
            explanation_url,
        })
    }
}

/// 🧾 Parses an RFC 3339 timestamp by reusing `instant-acme`'s `time` serde parser.
fn parse_rfc3339_via_instant_acme(raw: &str) -> Option<i64> {
    let synthetic = serde_json::json!({
        "suggestedWindow": {
            "start": raw,
            "end": raw,
        }
    });
    serde_json::from_value::<RenewalInfo>(synthetic)
        .ok()
        .map(|info| info.suggested_window.start.unix_timestamp())
}

/// 🆔 Derives the RFC 9773 §4.1 `CertificateIdentifier` (`AKI.Serial`) from a
/// DER-encoded leaf certificate.
pub fn certificate_id_from_der(
    cert_der: &[u8],
) -> Result<CertificateIdentifier<'static>, AcmeError> {
    let der = rustls::pki_types::CertificateDer::from(cert_der);
    CertificateIdentifier::try_from(&der)
        .map(CertificateIdentifier::into_owned)
        .map_err(|error| AcmeError::CertGeneration(format!("ARI certificate ID error: {error}")))
}

/// 🆔 Extracts the leaf certificate DER from a PEM chain and returns its bytes.
pub fn leaf_cert_der_from_pem(cert_pem: &str) -> Result<Vec<u8>, AcmeError> {
    let (_, pem) = parse_x509_pem(cert_pem.as_bytes())
        .map_err(|error| AcmeError::CertGeneration(format!("Invalid certificate PEM: {error}")))?;
    Ok(pem.contents)
}

/// 🎲 Selects a renewal timestamp inside `window`.
///
/// Per RFC 9773 §4.2:
/// - If `window.start_epoch <= now_epoch`, renewal is due immediately (`now_epoch`).
/// - Otherwise, picks a uniformly random second inside `[start_epoch, end_epoch]`.
pub fn select_renewal_time(window: &AriWindow, now_epoch: i64) -> i64 {
    if window.start_epoch <= now_epoch {
        return now_epoch;
    }
    let span = window.end_epoch.saturating_sub(window.start_epoch);
    if span <= 0 {
        return window.start_epoch;
    }
    let offset = uniform_u64_inclusive(span as u64);
    window.start_epoch.saturating_add(offset as i64)
}

/// 🎲 Returns a uniformly distributed integer in `0..=max` using `ring::rand::SystemRandom`
/// with rejection sampling to avoid modulo bias.
fn uniform_u64_inclusive(max: u64) -> u64 {
    let range = match max.checked_add(1) {
        Some(r) => r,
        None => {
            let mut buf = [0u8; 8];
            let rng = SystemRandom::new();
            let _ = rng.fill(&mut buf);
            return u64::from_le_bytes(buf);
        }
    };
    let rng = SystemRandom::new();
    let zone = u64::MAX - (u64::MAX % range);
    let mut buf = [0u8; 8];
    loop {
        if rng.fill(&mut buf).is_err() {
            return 0;
        }
        let sample = u64::from_le_bytes(buf);
        if sample < zone {
            return sample % range;
        }
    }
}

/// 🧭 Evaluates whether a certificate should be renewed based on stored ARI metadata.
///
/// Returns:
/// - `Some(true)` if `suggestedWindow.start <= now`, or a valid `_selectedTime <= now`.
/// - `Some(false)` if a valid future ARI schedule defers renewal.
/// - `None` if ARI metadata is absent or invalid (caller should fall back to `renewal_window_ratio`).
pub fn should_renew_from_ari(value: Option<&serde_json::Value>, now_epoch: i64) -> Option<bool> {
    let schedule = StoredAriSchedule::from_json(value?)?;
    if schedule.suggested_window.start_epoch <= now_epoch {
        return Some(true);
    }
    if let Some(selected) = schedule.selected_time_epoch
        && selected >= schedule.suggested_window.start_epoch
        && selected <= schedule.suggested_window.end_epoch
    {
        return Some(selected <= now_epoch);
    }
    // Window starts in the future and no valid `_selectedTime` is persisted yet.
    Some(false)
}

/// ⏳ Extracts the persisted `_retryAfter` timestamp (Unix epoch seconds), if valid.
pub fn retry_after_from_json(value: Option<&serde_json::Value>) -> Option<i64> {
    StoredAriSchedule::from_json(value?).and_then(|s| s.retry_after_epoch)
}

/// 🛡️ Clamps an ARI polling interval to `[MIN_RETRY_AFTER, MAX_RETRY_AFTER]`.
pub fn clamp_retry_after(duration: Duration) -> Duration {
    duration.clamp(MIN_RETRY_AFTER, MAX_RETRY_AFTER)
}

/// ⏳ Parses an HTTP `Retry-After` header (delta-seconds or RFC 9110 §5.6.7 HTTP-date)
/// and clamps the resulting delay to `[MIN_RETRY_AFTER, MAX_RETRY_AFTER]`.
///
/// Missing, blank, or unparseable values fall back to [`DEFAULT_RETRY_AFTER`].
pub fn parse_retry_after_header(value: Option<&str>, now: SystemTime) -> Duration {
    let Some(raw) = value.map(str::trim).filter(|s| !s.is_empty()) else {
        return DEFAULT_RETRY_AFTER;
    };

    // 1. Delta-seconds (RFC 9110 §10.2.3: `1*DIGIT`; reject leading '+' signs).
    if raw.bytes().all(|b| b.is_ascii_digit()) {
        return raw.parse::<u64>().map_or(MAX_RETRY_AFTER, |seconds| {
            clamp_retry_after(Duration::from_secs(seconds))
        });
    }
    if let Some(rest) = raw.strip_prefix('-')
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return MIN_RETRY_AFTER;
    }

    // 2. HTTP-date (IMF-fixdate / RFC 850 / asctime).
    if let Some(target_epoch) = parse_http_date(raw) {
        let now_epoch = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
        let diff = target_epoch.saturating_sub(now_epoch);
        return if diff <= 0 {
            MIN_RETRY_AFTER
        } else {
            clamp_retry_after(Duration::from_secs(diff as u64))
        };
    }

    DEFAULT_RETRY_AFTER
}

/// 🧹 Strips control characters (ASCII and Unicode C1) and bounds length of
/// `explanationURL` before logging or storing. This URL is never fetched over
/// the network.
pub fn sanitize_explanation_url(raw: &str) -> Option<String> {
    let stripped: String = raw.chars().filter(|ch| !ch.is_control()).collect();
    let trimmed = stripped.trim();
    if trimmed.is_empty() {
        return None;
    }
    let redacted = redact_url_userinfo(trimmed);
    if redacted.len() <= MAX_EXPLANATION_URL_LEN {
        return Some(redacted);
    }
    let mut end = MAX_EXPLANATION_URL_LEN;
    while !redacted.is_char_boundary(end) {
        end -= 1;
    }
    Some(redacted[..end].to_string())
}

/// 🌐 Queries an ACME directory's `renewalInfo` endpoint using `http`.
///
/// Returns `Ok(None)` cleanly when the directory omits `renewalInfo`.
/// Enforces strict HTTPS same-origin checks against `directory_url`, handles
/// missing `Retry-After` headers without error, and never fetches `explanationURL`.
pub(super) async fn fetch_renewal_info_with_http<H: HttpClient>(
    http: &H,
    directory_url: &str,
    cert_der: &[u8],
    now: SystemTime,
) -> Result<Option<AriResponse>, AcmeError> {
    let directory_uri: Uri = directory_url
        .parse()
        .map_err(|error| AcmeError::Account(format!("invalid ACME directory URL: {error}")))?;
    let allowed_origin = https_origin_key(&directory_uri).ok_or_else(|| {
        AcmeError::Account(
            "ACME directory URL must be a credential-free https:// URL with a host".to_string(),
        )
    })?;

    // 1. Fetch directory document to discover `renewalInfo`.
    let dir_request = Request::builder()
        .method(Method::GET)
        .uri(&directory_uri)
        .header(hyper::header::USER_AGENT, ARI_USER_AGENT)
        .body(BodyWrapper::default())
        .map_err(|error| {
            AcmeError::CertGeneration(format!("invalid directory request: {error}"))
        })?;
    let mut dir_response = http.request(dir_request).await?;
    if !dir_response.parts.status.is_success() {
        return Err(AcmeError::CertGeneration(format!(
            "ACME directory returned HTTP {}",
            dir_response.parts.status
        )));
    }
    let dir_bytes = dir_response
        .body
        .into_bytes()
        .await
        .map_err(|error| AcmeError::CertGeneration(format!("directory body error: {error}")))?;
    let dir_json: serde_json::Value = serde_json::from_slice(&dir_bytes)
        .map_err(|error| AcmeError::CertGeneration(format!("invalid directory JSON: {error}")))?;
    let Some(renewal_info_url) = dir_json
        .get("renewalInfo")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    if renewal_info_url.contains(['?', '#']) {
        return Err(AcmeError::CertGeneration(
            "ACME renewalInfo URL must not contain query or fragment components".to_string(),
        ));
    }

    // 2. Enforce strict HTTPS same-origin on the `renewalInfo` URL from the directory.
    let cert_id = certificate_id_from_der(cert_der)?;
    let cert_id_str = cert_id.to_string();
    let request_url = format!("{}/{cert_id_str}", renewal_info_url.trim_end_matches('/'));
    let request_uri: Uri = request_url
        .parse()
        .map_err(|error| AcmeError::CertGeneration(format!("invalid renewalInfo URL: {error}")))?;
    if https_origin_key(&request_uri).as_ref() != Some(&allowed_origin) {
        return Err(AcmeError::CertGeneration(
            "refusing ACME renewalInfo request outside configured HTTPS origin".to_string(),
        ));
    }

    // 3. Plain unauthenticated GET per RFC 9773 §4.2.
    let ari_request = Request::builder()
        .method(Method::GET)
        .uri(request_uri)
        .header(hyper::header::USER_AGENT, ARI_USER_AGENT)
        .body(BodyWrapper::default())
        .map_err(|error| AcmeError::CertGeneration(format!("invalid ARI request: {error}")))?;
    let mut ari_response = http.request(ari_request).await?;
    if !ari_response.parts.status.is_success() {
        return Err(AcmeError::CertGeneration(format!(
            "ACME renewalInfo endpoint returned HTTP {}",
            ari_response.parts.status
        )));
    }

    // 4. Honor missing `Retry-After` gracefully (unlike `instant-acme 0.8.6` `Account::renewal_info`).
    let retry_after_raw = ari_response
        .parts
        .headers
        .get(RETRY_AFTER)
        .and_then(|value| value.to_str().ok());
    let retry_after = parse_retry_after_header(retry_after_raw, now);

    let body_bytes = ari_response
        .body
        .into_bytes()
        .await
        .map_err(|error| AcmeError::CertGeneration(format!("ARI body error: {error}")))?;
    let info: RenewalInfo = serde_json::from_slice(&body_bytes).map_err(|error| {
        AcmeError::CertGeneration(format!("invalid ARI JSON response: {error}"))
    })?;
    let start_epoch = info.suggested_window.start.unix_timestamp();
    let end_epoch = info.suggested_window.end.unix_timestamp();
    if end_epoch < start_epoch {
        return Err(AcmeError::CertGeneration(
            "ACME renewalInfo suggestedWindow end precedes start".to_string(),
        ));
    }

    let now_epoch = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    let suggested_window = AriWindow {
        start_epoch,
        end_epoch,
    };
    let selected_time_epoch = select_renewal_time(&suggested_window, now_epoch);
    let retry_after_epoch = now_epoch.saturating_add(retry_after.as_secs() as i64);
    let explanation_url = info
        .explanation_url
        .as_deref()
        .and_then(sanitize_explanation_url);

    Ok(Some(AriResponse {
        cert_id: cert_id_str,
        suggested_window,
        explanation_url,
        selected_time_epoch,
        retry_after_epoch,
        retry_after,
    }))
}

/// 🗓️ Formats Unix epoch seconds as an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
///
/// Uses Howard Hinnant's `civil_from_days` algorithm.
pub fn format_rfc3339_utc(epoch_secs: i64) -> String {
    let days = epoch_secs.div_euclid(86_400);
    let secs_of_day = epoch_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// 📅 Parses an RFC 9110 §5.6.7 HTTP-date (IMF-fixdate, RFC 850, or asctime)
/// into Unix epoch seconds.
fn parse_http_date(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    // IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT"
    // RFC 850:     "Sunday, 06-Nov-94 08:49:37 GMT"
    // asctime:     "Sun Nov  6 08:49:37 1994"
    let tokens: Vec<&str> = trimmed.split_ascii_whitespace().collect();
    if tokens.len() == 6 && tokens[5] == "GMT" && tokens[0].ends_with(',') {
        let day: u32 = tokens[1].parse().ok()?;
        let month = parse_month_abbr(tokens[2])?;
        let year: i64 = tokens[3].parse().ok()?;
        let (hour, min, sec) = parse_hms(tokens[4])?;
        return civil_to_epoch(year, month, day, hour, min, sec);
    }
    if tokens.len() == 4 && tokens[3] == "GMT" && tokens[0].ends_with(',') {
        let mut date_parts = tokens[1].split('-');
        let day: u32 = date_parts.next()?.parse().ok()?;
        let month = parse_month_abbr(date_parts.next()?)?;
        let yy: i64 = date_parts.next()?.parse().ok()?;
        if date_parts.next().is_some() || !(0..=99).contains(&yy) {
            return None;
        }
        let year = if yy >= 70 { 1900 + yy } else { 2000 + yy };
        let (hour, min, sec) = parse_hms(tokens[2])?;
        return civil_to_epoch(year, month, day, hour, min, sec);
    }
    if tokens.len() == 5 {
        let month = parse_month_abbr(tokens[1])?;
        let day: u32 = tokens[2].parse().ok()?;
        let (hour, min, sec) = parse_hms(tokens[3])?;
        let year: i64 = tokens[4].parse().ok()?;
        return civil_to_epoch(year, month, day, hour, min, sec);
    }
    None
}

fn parse_month_abbr(name: &str) -> Option<u32> {
    match name {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}

fn parse_hms(raw: &str) -> Option<(u32, u32, u32)> {
    let mut parts = raw.split(':');
    let hour: u32 = parts.next()?.parse().ok()?;
    let min: u32 = parts.next()?.parse().ok()?;
    let sec: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    Some((hour, min, sec))
}

/// Howard Hinnant's `days_from_civil` with basic calendar bounds checks.
fn civil_to_epoch(year: i64, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64; // [0, 399]
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    let day_secs = days.checked_mul(86_400)?;
    day_secs.checked_add(i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec))
}
