// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔐 In-process JWS/JWT signature and claim verification (`#359`).
//!
//! Designed for zero network I/O and O(1) algorithm checks on the request hot path:
//! allowlists reject disallowed or `none` algorithms before any key lookup occurs,
//! JWKS refreshes happen in the background, and verified claims expose `{http.auth.claims.*}`
//! placeholders through a `Debug`-redacted map.

mod curve;
pub mod jwks;
pub mod keys;
mod pem;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub use jwks::{
    DEFAULT_JWKS_MAX_STALENESS, DEFAULT_JWKS_REFRESH_INTERVAL, DEFAULT_JWKS_TIMEOUT, JwksFeed,
    JwksFeedConfig, JwksRefreshGuard, MAX_JWKS_BYTES,
};
pub use keys::{KeySet, VerificationKey, decode_hmac_secret_base64, parse_jwks_json};
pub use pem::parse_pem_public_key;

/// 📏 Maximum compact JWT length accepted for verification (16 KiB).
pub const MAX_JWT_BYTES: usize = 16 * 1024;
/// ⏱️ Default clock-skew leeway applied to `exp` and `nbf` claims (30 seconds).
pub const DEFAULT_CLOCK_SKEW: Duration = Duration::from_secs(30);
/// ⏱️ Maximum clock-skew leeway accepted by policy validation (5 minutes).
pub const MAX_CLOCK_SKEW: Duration = Duration::from_secs(300);
/// 📏 Caps flattened claim entries to keep request placeholder storage bounded.
const MAX_FLATTENED_CLAIMS: usize = 128;
/// 📏 Caps recursive claim object nesting depth.
const MAX_CLAIM_DEPTH: usize = 4;

/// 🏷️ Cryptographic key families used to match keys and enforce asymmetric/symmetric separation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyFamily {
    Hmac,
    Rsa,
    EcP256,
    EcP384,
    Ed25519,
}

/// 🔐 Supported JWS signing algorithms; `alg: none` is omitted by design so it cannot exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum JwtAlgorithm {
    #[serde(rename = "HS256")]
    Hs256,
    #[serde(rename = "HS384")]
    Hs384,
    #[serde(rename = "HS512")]
    Hs512,
    #[serde(rename = "RS256")]
    Rs256,
    #[serde(rename = "RS384")]
    Rs384,
    #[serde(rename = "RS512")]
    Rs512,
    #[serde(rename = "PS256")]
    Ps256,
    #[serde(rename = "PS384")]
    Ps384,
    #[serde(rename = "PS512")]
    Ps512,
    #[serde(rename = "ES256")]
    Es256,
    #[serde(rename = "ES384")]
    Es384,
    #[serde(rename = "EdDSA")]
    EdDsa,
}

impl JwtAlgorithm {
    const ALL: [Self; 12] = [
        Self::Hs256,
        Self::Hs384,
        Self::Hs512,
        Self::Rs256,
        Self::Rs384,
        Self::Rs512,
        Self::Ps256,
        Self::Ps384,
        Self::Ps512,
        Self::Es256,
        Self::Es384,
        Self::EdDsa,
    ];

    /// 🔎 Parses an exact case-sensitive JWA algorithm identifier from RFC 7518 / RFC 8037.
    pub fn parse_jwa(name: &str) -> Option<Self> {
        match name {
            "HS256" => Some(Self::Hs256),
            "HS384" => Some(Self::Hs384),
            "HS512" => Some(Self::Hs512),
            "RS256" => Some(Self::Rs256),
            "RS384" => Some(Self::Rs384),
            "RS512" => Some(Self::Rs512),
            "PS256" => Some(Self::Ps256),
            "PS384" => Some(Self::Ps384),
            "PS512" => Some(Self::Ps512),
            "ES256" => Some(Self::Es256),
            "ES384" => Some(Self::Es384),
            "EdDSA" => Some(Self::EdDsa),
            _ => None,
        }
    }

    /// 🔤 Returns the canonical JWA name for this algorithm.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hs256 => "HS256",
            Self::Hs384 => "HS384",
            Self::Hs512 => "HS512",
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::EdDsa => "EdDSA",
        }
    }

    /// 🔑 Reports whether this algorithm uses a symmetric HMAC shared key.
    pub const fn is_symmetric(self) -> bool {
        matches!(self, Self::Hs256 | Self::Hs384 | Self::Hs512)
    }

    /// 🧩 Returns the key family required to verify signatures with this algorithm.
    pub const fn key_family(self) -> KeyFamily {
        match self {
            Self::Hs256 | Self::Hs384 | Self::Hs512 => KeyFamily::Hmac,
            Self::Rs256 | Self::Rs384 | Self::Rs512 | Self::Ps256 | Self::Ps384 | Self::Ps512 => {
                KeyFamily::Rsa
            }
            Self::Es256 => KeyFamily::EcP256,
            Self::Es384 => KeyFamily::EcP384,
            Self::EdDsa => KeyFamily::Ed25519,
        }
    }

    /// 🛡️ Minimum HMAC secret length mandated by RFC 7518 §3.2 for symmetric algorithms.
    pub const fn min_hmac_bytes(self) -> Option<usize> {
        match self {
            Self::Hs256 => Some(32),
            Self::Hs384 => Some(48),
            Self::Hs512 => Some(64),
            _ => None,
        }
    }

    const fn bit(self) -> u16 {
        1u16 << (self as u8)
    }
}

/// 🛡️ Precomputed O(1) bitmask of permitted JWS algorithms for one verifier.
///
/// Symmetric (`HS*`) and asymmetric algorithms cannot be mixed in one allowlist so
/// RS/ES-to-HS key-confusion attacks are prevented structurally at load time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlgorithmAllowlist(u16);

impl AlgorithmAllowlist {
    /// 🛡️ Builds an allowlist from explicit algorithms, rejecting empty or mixed sets.
    pub fn from_slice(algorithms: &[JwtAlgorithm]) -> Result<Self, String> {
        if algorithms.is_empty() {
            return Err("JWT algorithm allowlist must contain at least one algorithm".to_string());
        }
        let mut mask = 0u16;
        let mut has_sym = false;
        let mut has_asym = false;
        for &alg in algorithms {
            mask |= alg.bit();
            if alg.is_symmetric() {
                has_sym = true;
            } else {
                has_asym = true;
            }
        }
        if has_sym && has_asym {
            return Err(
                "JWT algorithm allowlist cannot mix symmetric (`HS*`) and asymmetric algorithms"
                    .to_string(),
            );
        }
        Ok(Self(mask))
    }

    /// 🛡️ Default asymmetric allowlist (`RS256`, `ES256`, `EdDSA`) when `algorithms` is omitted.
    pub const fn default_asymmetric() -> Self {
        Self(
            (1u16 << (JwtAlgorithm::Rs256 as u8))
                | (1u16 << (JwtAlgorithm::Es256 as u8))
                | (1u16 << (JwtAlgorithm::EdDsa as u8)),
        )
    }

    /// 🛡️ Complete asymmetric allowlist (`RS*`, `PS*`, `ES*`, `EdDSA`) for JWKS configs omitting `algorithms`.
    pub const fn all_asymmetric() -> Self {
        Self(
            (1u16 << (JwtAlgorithm::Rs256 as u8))
                | (1u16 << (JwtAlgorithm::Rs384 as u8))
                | (1u16 << (JwtAlgorithm::Rs512 as u8))
                | (1u16 << (JwtAlgorithm::Ps256 as u8))
                | (1u16 << (JwtAlgorithm::Ps384 as u8))
                | (1u16 << (JwtAlgorithm::Ps512 as u8))
                | (1u16 << (JwtAlgorithm::Es256 as u8))
                | (1u16 << (JwtAlgorithm::Es384 as u8))
                | (1u16 << (JwtAlgorithm::EdDsa as u8)),
        )
    }

    /// 🛡️ Default symmetric allowlist (`HS256`) when an HMAC key omits `algorithms`.
    pub const fn default_symmetric() -> Self {
        Self(1u16 << (JwtAlgorithm::Hs256 as u8))
    }

    /// ⚡ Tests allowlist membership in one bit operation with zero allocation.
    #[inline]
    pub const fn contains(self, alg: JwtAlgorithm) -> bool {
        (self.0 & alg.bit()) != 0
    }

    /// 🔑 Reports whether this allowlist permits symmetric HMAC algorithms.
    pub const fn is_symmetric(self) -> bool {
        let sym_mask = (1u16 << (JwtAlgorithm::Hs256 as u8))
            | (1u16 << (JwtAlgorithm::Hs384 as u8))
            | (1u16 << (JwtAlgorithm::Hs512 as u8));
        (self.0 & sym_mask) != 0
    }

    /// 🔄 Iterates the permitted algorithms in deterministic enum order.
    pub fn iter(self) -> impl Iterator<Item = JwtAlgorithm> {
        JwtAlgorithm::ALL
            .into_iter()
            .filter(move |&alg| self.contains(alg))
    }

    /// 🛡️ Infers the strictest allowlist matching the configured static verification keys.
    ///
    /// Rejects key sets that mix symmetric and asymmetric keys so a missing `algorithms`
    /// option cannot quietly weaken symmetric/asymmetric isolation.
    pub fn infer_from_key_set(key_set: &KeySet) -> Result<Self, String> {
        let mut mask = 0u16;
        let mut has_sym = false;
        let mut has_asym = false;
        for key in key_set.keys() {
            for alg in JwtAlgorithm::ALL {
                if key.supports_algorithm(alg) {
                    mask |= alg.bit();
                    if alg.is_symmetric() {
                        has_sym = true;
                    } else {
                        has_asym = true;
                    }
                }
            }
        }
        if mask == 0 {
            return Err("configured JWT keys do not support any enabled algorithm".to_string());
        }
        if has_sym && has_asym {
            return Err(
                "configured static JWT keys mix symmetric and asymmetric key families; configure `algorithms` separately per route"
                    .to_string(),
            );
        }
        Ok(Self(mask))
    }
}

/// 🙈 Flattened claim values for placeholder lookup; `Debug` never reveals PII or claim contents.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct JwtClaims {
    values: BTreeMap<String, String>,
}

impl fmt::Debug for JwtClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JwtClaims([redacted])")
    }
}

impl JwtClaims {
    /// 🔎 Looks up one flattened claim name (for example `sub` or `org.id`).
    pub fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    /// 🔢 Returns the number of flattened claim entries stored for this token.
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// 📭 Reports whether no flattened claim entries were extracted.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    fn from_payload(payload: &Map<String, Value>) -> Self {
        let mut values = BTreeMap::new();
        flatten_claim_map(payload, "", 0, &mut values);
        Self { values }
    }
}

fn flatten_claim_map(
    map: &Map<String, Value>,
    prefix: &str,
    depth: usize,
    out: &mut BTreeMap<String, String>,
) {
    if depth >= MAX_CLAIM_DEPTH || out.len() >= MAX_FLATTENED_CLAIMS {
        return;
    }
    // 🧭 Insert direct scalar and scalar-array claims before recursing so a
    // literal key such as `"org.id"` always wins over nested `{"org": {"id": ...}}`.
    for (key, value) in map {
        if out.len() >= MAX_FLATTENED_CLAIMS {
            return;
        }
        if matches!(value, Value::Null | Value::Object(_)) {
            continue;
        }
        let full_key = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        match value {
            Value::String(text) => {
                out.entry(full_key).or_insert_with(|| text.clone());
            }
            Value::Number(num) => {
                out.entry(full_key).or_insert_with(|| num.to_string());
            }
            Value::Bool(flag) => {
                out.entry(full_key).or_insert_with(|| flag.to_string());
            }
            Value::Array(items) => {
                if let Some(joined) = format_scalar_array(items) {
                    out.entry(full_key).or_insert(joined);
                }
            }
            Value::Null | Value::Object(_) => {}
        }
    }
    for (key, value) in map {
        if out.len() >= MAX_FLATTENED_CLAIMS {
            break;
        }
        if let Value::Object(nested) = value {
            let full_key = if prefix.is_empty() {
                key.clone()
            } else {
                format!("{prefix}.{key}")
            };
            flatten_claim_map(nested, &full_key, depth + 1, out);
        }
    }
}

fn format_scalar_array(items: &[Value]) -> Option<String> {
    if items.is_empty() {
        return None;
    }
    let mut parts = Vec::with_capacity(items.len());
    for item in items {
        let scalar = match item {
            Value::String(text) => text.clone(),
            Value::Number(num) => num.to_string(),
            Value::Bool(flag) => flag.to_string(),
            _ => return None,
        };
        parts.push(scalar);
    }
    Some(parts.join(","))
}

/// 📜 Immutable token validation rules compiled at configuration load time.
#[derive(Clone, Debug)]
pub struct JwtValidationPolicy {
    pub allowlist: AlgorithmAllowlist,
    pub issuers: Vec<String>,
    pub audiences: Vec<String>,
    pub clock_skew: Duration,
}

impl JwtValidationPolicy {
    /// 🛡️ Validates policy bounds such as maximum clock skew and empty constraint strings.
    pub fn validate(&self) -> Result<(), String> {
        if self.clock_skew > MAX_CLOCK_SKEW {
            return Err(format!(
                "JWT `clock_skew` ({}s) exceeds maximum of {}s",
                self.clock_skew.as_secs(),
                MAX_CLOCK_SKEW.as_secs()
            ));
        }
        if self.issuers.iter().any(|iss| iss.is_empty()) {
            return Err("JWT `issuer` list must not contain empty values".to_string());
        }
        if self.audiences.iter().any(|aud| aud.is_empty()) {
            return Err("JWT `audience` list must not contain empty values".to_string());
        }
        Ok(())
    }
}

/// 🚫 Operator-safe rejection reasons for invalid JWTs; never carries token bytes or claims.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JwtVerifyError {
    #[error("missing JWT token")]
    MissingToken,
    #[error("JWT token exceeds size limit")]
    TokenTooLarge,
    #[error("malformed JWT: {0}")]
    MalformedToken(&'static str),
    #[error("JWT carries unsupported critical header extension")]
    UnsupportedCriticalHeader,
    #[error("JWT algorithm is missing or outside allowlist")]
    DisallowedAlgorithm,
    #[error("JWKS verification keys are not loaded yet")]
    JwksUnavailable,
    #[error("cached JWKS verification keys exceeded staleness limit")]
    JwksStale,
    #[error("JWT header omits `kid` while multiple keys exist")]
    MissingKeyId,
    #[error("no configured key matches JWT algorithm or `kid`")]
    UnknownKey,
    #[error("JWT signature verification failed")]
    InvalidSignature,
    #[error("malformed JWT claims: {0}")]
    MalformedClaims(&'static str),
    #[error("JWT is missing required `exp` claim")]
    MissingExpiration,
    #[error("JWT is expired")]
    Expired,
    #[error("JWT is not yet valid (`nbf`)")]
    NotYetValid,
    #[error("JWT `iss` claim did not match policy")]
    InvalidIssuer,
    #[error("JWT `aud` claim did not match policy")]
    InvalidAudience,
}

/// 🔑 Key source backing a [`JwtVerifier`].
#[derive(Clone)]
pub enum JwtKeySource {
    Static(Arc<KeySet>),
    Jwks(Arc<JwksFeed>),
}

/// 🔐 Thread-safe, zero-I/O-on-hot-path JWT verifier shared across listeners and protocols.
pub struct JwtVerifier {
    policy: JwtValidationPolicy,
    keys: JwtKeySource,
    key_lookups: AtomicU64,
}

impl fmt::Debug for JwtVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let source_kind = match &self.keys {
            JwtKeySource::Static(_) => "static",
            JwtKeySource::Jwks(_) => "jwks",
        };
        f.debug_struct("JwtVerifier")
            .field("policy", &self.policy)
            .field("source", &source_kind)
            .field("keys", &"[redacted]")
            .finish()
    }
}

impl JwtVerifier {
    /// 🔐 Creates a verifier from a validated policy and static or JWKS key source.
    pub fn new(policy: JwtValidationPolicy, keys: JwtKeySource) -> Result<Self, String> {
        policy.validate()?;
        match &keys {
            JwtKeySource::Static(key_set) => key_set.validate_compatible_with(policy.allowlist)?,
            JwtKeySource::Jwks(_) if policy.allowlist.is_symmetric() => {
                return Err(
                    "remote JWKS endpoints cannot verify symmetric (`HS*`) JWT algorithms"
                        .to_string(),
                );
            }
            JwtKeySource::Jwks(_) => {}
        }
        Ok(Self {
            policy,
            keys,
            key_lookups: AtomicU64::new(0),
        })
    }

    /// 🔍 Exposes how many times verification proceeded past the algorithm gate to look up keys.
    pub fn key_lookup_count(&self) -> u64 {
        self.key_lookups.load(Ordering::Relaxed)
    }

    /// 🔒 Verifies `token` against the current wall-clock and monotonic clocks.
    pub fn verify(&self, token: &str) -> Result<JwtClaims, JwtVerifyError> {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        self.verify_at(token, now_unix, Instant::now())
    }

    /// 🧪 Deterministic clock variant of [`Self::verify`] for expiry, skew, and JWKS staleness tests.
    pub fn verify_at(
        &self,
        token: &str,
        now_unix_secs: u64,
        now_instant: Instant,
    ) -> Result<JwtClaims, JwtVerifyError> {
        if token.is_empty() {
            return Err(JwtVerifyError::MissingToken);
        }
        if token.len() > MAX_JWT_BYTES {
            return Err(JwtVerifyError::TokenTooLarge);
        }

        let (header_b64, payload_b64, sig_b64) = split_compact_jws(token)?;
        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_b64)
            .map_err(|_| JwtVerifyError::MalformedToken("invalid base64url header"))?;
        let header: Map<String, Value> = serde_json::from_slice(&header_bytes)
            .map_err(|_| JwtVerifyError::MalformedToken("invalid JSON header"))?;

        // 🛡️ RFC 7515 §4.1.11 mandates rejecting any ununderstood critical header extension.
        if header.contains_key("crit") {
            return Err(JwtVerifyError::UnsupportedCriticalHeader);
        }

        // 🛡️ Check algorithm allowlist before looking up any key or decoding payload bytes.
        let alg = header
            .get("alg")
            .and_then(Value::as_str)
            .and_then(JwtAlgorithm::parse_jwa)
            .filter(|&parsed| self.policy.allowlist.contains(parsed))
            .ok_or(JwtVerifyError::DisallowedAlgorithm)?;

        let kid = match header.get("kid") {
            None => None,
            Some(Value::String(kid)) if !kid.trim().is_empty() => Some(kid.as_str()),
            Some(_) => return Err(JwtVerifyError::MalformedToken("invalid header `kid`")),
        };

        self.key_lookups.fetch_add(1, Ordering::Relaxed);
        let (key_set, allow_single_unnamed_kid_hint) = match &self.keys {
            JwtKeySource::Static(static_keys) => (
                Arc::clone(static_keys),
                static_keys.allows_single_unnamed_kid_hint(),
            ),
            JwtKeySource::Jwks(feed) => (feed.active_keys_at(now_instant)?, false),
        };
        let candidates = key_set.candidates_for(alg, kid, allow_single_unnamed_kid_hint)?;

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| JwtVerifyError::MalformedToken("invalid base64url signature"))?;
        let signing_input_end = header_b64.len() + 1 + payload_b64.len();
        let signing_input = &token.as_bytes()[..signing_input_end];

        if !candidates
            .iter()
            .any(|key| key.verify(alg, signing_input, &sig_bytes))
        {
            return Err(JwtVerifyError::InvalidSignature);
        }

        // 🔐 Decode and inspect claims only after cryptographic signature verification succeeds.
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| JwtVerifyError::MalformedToken("invalid base64url payload"))?;
        let payload: Map<String, Value> = serde_json::from_slice(&payload_bytes)
            .map_err(|_| JwtVerifyError::MalformedToken("invalid JSON payload"))?;

        self.validate_claims(&payload, now_unix_secs)?;
        Ok(JwtClaims::from_payload(&payload))
    }

    fn validate_claims(
        &self,
        payload: &Map<String, Value>,
        now_unix_secs: u64,
    ) -> Result<(), JwtVerifyError> {
        let now_i = i128::from(now_unix_secs);
        let skew_i = i128::from(self.policy.clock_skew.as_secs());

        let exp_val = payload
            .get("exp")
            .ok_or(JwtVerifyError::MissingExpiration)?;
        let exp = parse_numeric_date(exp_val, "exp", false)?;
        if now_i > exp.saturating_add(skew_i) {
            return Err(JwtVerifyError::Expired);
        }

        if let Some(nbf_val) = payload.get("nbf") {
            let nbf = parse_numeric_date(nbf_val, "nbf", true)?;
            if now_i.saturating_add(skew_i) < nbf {
                return Err(JwtVerifyError::NotYetValid);
            }
        }

        if let Some(iat_val) = payload.get("iat") {
            let _ = parse_numeric_date(iat_val, "iat", false)?;
        }

        if !self.policy.issuers.is_empty() {
            let iss = payload
                .get("iss")
                .and_then(Value::as_str)
                .ok_or(JwtVerifyError::InvalidIssuer)?;
            if !self.policy.issuers.iter().any(|allowed| allowed == iss) {
                return Err(JwtVerifyError::InvalidIssuer);
            }
        }

        if !self.policy.audiences.is_empty() {
            let aud_val = payload.get("aud").ok_or(JwtVerifyError::InvalidAudience)?;
            let matched = match aud_val {
                Value::String(single) => self.policy.audiences.iter().any(|want| want == single),
                Value::Array(items) => {
                    let mut any_match = false;
                    for item in items {
                        let Some(entry) = item.as_str() else {
                            return Err(JwtVerifyError::MalformedClaims(
                                "non-string entry in `aud` claim array",
                            ));
                        };
                        if self.policy.audiences.iter().any(|want| want == entry) {
                            any_match = true;
                        }
                    }
                    any_match
                }
                _ => {
                    return Err(JwtVerifyError::MalformedClaims(
                        "`aud` claim must be a string or string array",
                    ));
                }
            };
            if !matched {
                return Err(JwtVerifyError::InvalidAudience);
            }
        }

        Ok(())
    }
}

fn split_compact_jws(token: &str) -> Result<(&str, &str, &str), JwtVerifyError> {
    let mut parts = token.split('.');
    let Some(header) = parts.next() else {
        return Err(JwtVerifyError::MalformedToken("missing header segment"));
    };
    let Some(payload) = parts.next() else {
        return Err(JwtVerifyError::MalformedToken("expected 3 JWS segments"));
    };
    let Some(signature) = parts.next() else {
        return Err(JwtVerifyError::MalformedToken("expected 3 JWS segments"));
    };
    if parts.next().is_some() {
        return Err(JwtVerifyError::MalformedToken(
            "compact JWS must have exactly 3 segments",
        ));
    }
    if header.is_empty() || payload.is_empty() || signature.is_empty() {
        return Err(JwtVerifyError::MalformedToken("empty JWS segment"));
    }
    Ok((header, payload, signature))
}

fn parse_numeric_date(value: &Value, name: &str, round_up: bool) -> Result<i128, JwtVerifyError> {
    let Some(num) = value.as_number() else {
        return Err(match name {
            "exp" => JwtVerifyError::MalformedClaims("`exp` must be numeric"),
            "nbf" => JwtVerifyError::MalformedClaims("`nbf` must be numeric"),
            _ => JwtVerifyError::MalformedClaims("timestamp claim must be numeric"),
        });
    };
    if let Some(int) = num.as_i64() {
        return Ok(i128::from(int));
    }
    if let Some(uint) = num.as_u64() {
        return Ok(i128::from(uint));
    }
    if let Some(float) = num.as_f64()
        && float.is_finite()
        && float >= (i64::MIN as f64)
        && float < 9_223_372_036_854_775_808.0
    {
        let rounded = if round_up {
            float.ceil()
        } else {
            float.floor()
        };
        return Ok(i128::from(rounded as i64));
    }
    Err(JwtVerifyError::MalformedClaims("out-of-range numeric date"))
}
