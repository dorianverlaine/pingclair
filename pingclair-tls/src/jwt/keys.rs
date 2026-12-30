// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔐 Static PEM, JWKS, and HMAC verification-key loaders for in-process JWT validation.
//!
//! Public keys are decoded once into memory (`VerificationKey` / `KeySet`), never printed in
//! `Debug` output, and never accept `"oct"` symmetric keys from remote JWKS endpoints.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use ring::{hmac, signature};
use serde_json::Value;

use super::{AlgorithmAllowlist, JwtAlgorithm, JwtVerifyError, KeyFamily};

/// 📏 Caps JWKS key arrays loaded in memory to bound config-load CPU and memory.
const MAX_JWKS_KEYS: usize = 64;
/// 📏 Caps candidate keys tried for a single token to bound per-request verification work.
const MAX_CANDIDATE_KEYS_PER_VERIFY: usize = 4;
/// 📏 Minimum RSA modulus bit width required by RFC 7518 §3.3 / §3.5 and `ring`.
const MIN_RSA_MODULUS_BITS: usize = 2048;
/// 📏 Maximum RSA modulus bit width supported by `ring`'s `RSA_*_2048_8192_*` verifiers.
const MAX_RSA_MODULUS_BITS: usize = 8192;

/// 🔐 Pre-parsed public or symmetric key material; `Debug` never prints key bytes.
#[derive(Clone)]
pub(super) enum KeyMaterial {
    Hmac {
        alg: JwtAlgorithm,
        key: hmac::Key,
    },
    Rsa {
        n: Box<[u8]>,
        e: Box<[u8]>,
        pss_only: bool,
    },
    EcP256([u8; 65]),
    EcP384([u8; 97]),
    Ed25519([u8; 32]),
}

impl KeyMaterial {
    pub(super) fn family(&self) -> KeyFamily {
        match self {
            Self::Hmac { .. } => KeyFamily::Hmac,
            Self::Rsa { .. } => KeyFamily::Rsa,
            Self::EcP256(_) => KeyFamily::EcP256,
            Self::EcP384(_) => KeyFamily::EcP384,
            Self::Ed25519(_) => KeyFamily::Ed25519,
        }
    }

    fn verify(&self, alg: JwtAlgorithm, signing_input: &[u8], sig: &[u8]) -> bool {
        match (self, alg) {
            (
                Self::Hmac { alg: key_alg, key },
                JwtAlgorithm::Hs256 | JwtAlgorithm::Hs384 | JwtAlgorithm::Hs512,
            ) => *key_alg == alg && hmac::verify(key, signing_input, sig).is_ok(),
            (
                Self::Rsa {
                    n,
                    e,
                    pss_only: false,
                },
                JwtAlgorithm::Rs256,
            ) => verify_rsa(
                n,
                e,
                &signature::RSA_PKCS1_2048_8192_SHA256,
                signing_input,
                sig,
            ),
            (
                Self::Rsa {
                    n,
                    e,
                    pss_only: false,
                },
                JwtAlgorithm::Rs384,
            ) => verify_rsa(
                n,
                e,
                &signature::RSA_PKCS1_2048_8192_SHA384,
                signing_input,
                sig,
            ),
            (
                Self::Rsa {
                    n,
                    e,
                    pss_only: false,
                },
                JwtAlgorithm::Rs512,
            ) => verify_rsa(
                n,
                e,
                &signature::RSA_PKCS1_2048_8192_SHA512,
                signing_input,
                sig,
            ),
            (Self::Rsa { n, e, .. }, JwtAlgorithm::Ps256) => verify_rsa(
                n,
                e,
                &signature::RSA_PSS_2048_8192_SHA256,
                signing_input,
                sig,
            ),
            (Self::Rsa { n, e, .. }, JwtAlgorithm::Ps384) => verify_rsa(
                n,
                e,
                &signature::RSA_PSS_2048_8192_SHA384,
                signing_input,
                sig,
            ),
            (Self::Rsa { n, e, .. }, JwtAlgorithm::Ps512) => verify_rsa(
                n,
                e,
                &signature::RSA_PSS_2048_8192_SHA512,
                signing_input,
                sig,
            ),
            (Self::EcP256(point), JwtAlgorithm::Es256) => {
                signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                    .verify(signing_input, sig)
                    .is_ok()
            }
            (Self::EcP384(point), JwtAlgorithm::Es384) => {
                signature::UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, point)
                    .verify(signing_input, sig)
                    .is_ok()
            }
            (Self::Ed25519(public), JwtAlgorithm::EdDsa) => {
                signature::UnparsedPublicKey::new(&signature::ED25519, public)
                    .verify(signing_input, sig)
                    .is_ok()
            }
            _ => false,
        }
    }
}

fn verify_rsa(
    n: &[u8],
    e: &[u8],
    params: &signature::RsaParameters,
    signing_input: &[u8],
    sig: &[u8],
) -> bool {
    signature::RsaPublicKeyComponents { n, e }
        .verify(params, signing_input, sig)
        .is_ok()
}

/// 🔐 One validated JWT verification key whose material stays masked in `Debug`.
#[derive(Clone)]
pub struct VerificationKey {
    kid: Option<String>,
    alg: Option<JwtAlgorithm>,
    material: KeyMaterial,
}

impl fmt::Debug for VerificationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerificationKey")
            .field("kid", &self.kid)
            .field("alg", &self.alg)
            .field("family", &self.material.family())
            .field("material", &"[redacted]")
            .finish()
    }
}

impl VerificationKey {
    pub(super) fn from_material(
        kid: Option<String>,
        alg: Option<JwtAlgorithm>,
        material: KeyMaterial,
    ) -> Self {
        Self { kid, alg, material }
    }

    /// 🔐 Builds a symmetric HMAC verification key, enforcing the RFC 7518 §3.2 key length floor.
    pub fn from_hmac_secret(
        alg: JwtAlgorithm,
        secret: &[u8],
        kid: Option<String>,
    ) -> Result<Self, String> {
        let min_bytes = alg.min_hmac_bytes().ok_or_else(|| {
            format!(
                "algorithm `{}` is asymmetric and cannot use an HMAC shared secret",
                alg.as_str()
            )
        })?;
        if secret.len() < min_bytes {
            return Err(format!(
                "HMAC secret for `{}` must be at least {min_bytes} bytes (RFC 7518 §3.2), got {}",
                alg.as_str(),
                secret.len()
            ));
        }
        let ring_alg = match alg {
            JwtAlgorithm::Hs256 => hmac::HMAC_SHA256,
            JwtAlgorithm::Hs384 => hmac::HMAC_SHA384,
            JwtAlgorithm::Hs512 => hmac::HMAC_SHA512,
            _ => unreachable!("checked above"),
        };
        Ok(Self {
            kid: normalize_kid(kid)?,
            alg: Some(alg),
            material: KeyMaterial::Hmac {
                alg,
                key: hmac::Key::new(ring_alg, secret),
            },
        })
    }

    /// 🪪 Returns the optional JWK `kid` attached to this key.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// 🔢 Returns the optional pinned JWA `alg` attached to this key.
    pub fn alg(&self) -> Option<JwtAlgorithm> {
        self.alg
    }

    /// 🧩 Returns the cryptographic key family without exposing key material.
    pub fn family(&self) -> KeyFamily {
        self.material.family()
    }

    /// 🔎 Reports whether this key can verify tokens signed with `alg`.
    pub fn supports_algorithm(&self, alg: JwtAlgorithm) -> bool {
        if self.material.family() != alg.key_family() {
            return false;
        }
        if matches!(self.material, KeyMaterial::Rsa { pss_only: true, .. })
            && matches!(
                alg,
                JwtAlgorithm::Rs256 | JwtAlgorithm::Rs384 | JwtAlgorithm::Rs512
            )
        {
            return false;
        }
        if let Some(pinned) = self.alg {
            return pinned == alg;
        }
        !alg.is_symmetric()
    }

    pub(super) fn verify(&self, alg: JwtAlgorithm, signing_input: &[u8], sig: &[u8]) -> bool {
        self.material.verify(alg, signing_input, sig)
    }
}

/// 🔐 Immutable snapshot of verification keys with masked `Debug`.
#[derive(Clone, Default)]
pub struct KeySet {
    keys: Vec<VerificationKey>,
    /// Allows a single unnamed static signer key (`public_key`, `public_key_file`,
    /// or `secret` with no `<kid>`) to verify tokens carrying a `kid` header hint.
    /// Remains `false` for `jwks_url`, `jwks_file`, multi-key sets, and named keys.
    allow_single_unnamed_kid_hint: bool,
}

impl fmt::Debug for KeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeySet")
            .field("count", &self.keys.len())
            .field("keys", &self.keys)
            .finish()
    }
}

/// 🏎️ Stack-allocated candidate list so hot-path verification makes zero heap allocations.
pub(super) struct KeyCandidates<'a> {
    items: [Option<&'a VerificationKey>; MAX_CANDIDATE_KEYS_PER_VERIFY],
    len: usize,
}

impl<'a> Default for KeyCandidates<'a> {
    fn default() -> Self {
        Self {
            items: [None; MAX_CANDIDATE_KEYS_PER_VERIFY],
            len: 0,
        }
    }
}

impl<'a> KeyCandidates<'a> {
    fn push(&mut self, key: &'a VerificationKey) {
        if self.len < MAX_CANDIDATE_KEYS_PER_VERIFY {
            self.items[self.len] = Some(key);
            self.len += 1;
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &'a VerificationKey> + '_ {
        self.items[..self.len].iter().flatten().copied()
    }
}

impl KeySet {
    /// 🔐 Constructs a non-empty `KeySet` from validated verification keys.
    pub fn new(keys: Vec<VerificationKey>) -> Result<Self, String> {
        if keys.is_empty() {
            return Err("JWT key set must contain at least one signing key".to_string());
        }
        if keys.len() > MAX_JWKS_KEYS {
            return Err(format!(
                "JWT key set exceeds maximum of {MAX_JWKS_KEYS} keys (got {})",
                keys.len()
            ));
        }
        Ok(Self {
            keys,
            allow_single_unnamed_kid_hint: false,
        })
    }

    /// 🔑 Allows a sole unnamed static signer key to verify tokens that carry a `kid` hint.
    ///
    /// Has no effect when the set contains multiple keys or when the sole key defines a `kid`.
    /// Callers loading from `jwks_url` or `jwks_file` must leave this disabled.
    pub fn with_single_unnamed_kid_hint(mut self) -> Self {
        self.allow_single_unnamed_kid_hint = self.keys.len() == 1 && self.keys[0].kid.is_none();
        self
    }

    /// 🔎 Reports whether this static key set allows `kid` fallback for a sole unnamed key.
    pub(super) fn allows_single_unnamed_kid_hint(&self) -> bool {
        self.allow_single_unnamed_kid_hint
    }

    /// 🔢 Returns the number of verification keys held in this set.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// 🔑 Exposes the validated verification keys in deterministic configuration order.
    pub fn keys(&self) -> &[VerificationKey] {
        &self.keys
    }

    /// 🔓 Consumes the key set and yields its validated verification keys.
    pub fn into_keys(self) -> Vec<VerificationKey> {
        self.keys
    }

    /// 📭 Reports whether the key set holds zero keys.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// 🛡️ Ensures at least one key matches an algorithm permitted by `allowlist`.
    pub fn validate_compatible_with(&self, allowlist: AlgorithmAllowlist) -> Result<(), String> {
        let any_compatible = self
            .keys
            .iter()
            .any(|key| allowlist.iter().any(|alg| key.supports_algorithm(alg)));
        if !any_compatible {
            return Err(
                "configured JWT keys are incompatible with every algorithm in the configured allowlist"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// 🔎 Selects bounded candidate keys matching `alg` and optional header `kid`.
    pub(super) fn candidates_for(
        &self,
        alg: JwtAlgorithm,
        kid: Option<&str>,
        allow_single_unnamed_kid_hint: bool,
    ) -> Result<KeyCandidates<'_>, JwtVerifyError> {
        let mut compatible = self
            .keys
            .iter()
            .filter(|key| key.supports_algorithm(alg))
            .peekable();
        if compatible.peek().is_none() {
            return Err(JwtVerifyError::UnknownKey);
        }

        let mut candidates = KeyCandidates::default();
        match kid {
            Some(wanted_kid) => {
                for key in compatible {
                    if key.kid.as_deref() == Some(wanted_kid) {
                        candidates.push(key);
                        if candidates.len >= MAX_CANDIDATE_KEYS_PER_VERIFY {
                            break;
                        }
                    }
                }
                if candidates.len == 0 {
                    // RFC 7515 §4.1.4 defines `kid` as a key-selection hint. When an
                    // operator configured one unnamed static signer key (not from a
                    // JWKS source), verify against that sole key instead of failing
                    // closed on an IdP-emitted `kid`. Multi-key sets, JWKS sources,
                    // and named keys still reject any unmatched `kid`.
                    if self.allow_single_unnamed_kid_hint
                        && allow_single_unnamed_kid_hint
                        && self.keys.len() == 1
                        && self.keys[0].kid.is_none()
                        && self.keys[0].supports_algorithm(alg)
                    {
                        candidates.push(&self.keys[0]);
                    } else {
                        return Err(JwtVerifyError::UnknownKey);
                    }
                }
            }
            None => {
                let mut total_compatible = 0usize;
                let mut first_compatible = None;
                for key in compatible {
                    total_compatible += 1;
                    if first_compatible.is_none() {
                        first_compatible = Some(key);
                    }
                    if key.kid.is_none() && candidates.len < MAX_CANDIDATE_KEYS_PER_VERIFY {
                        candidates.push(key);
                    }
                }
                if candidates.len == 0 {
                    if total_compatible == 1 {
                        if let Some(sole_key) = first_compatible {
                            candidates.push(sole_key);
                        }
                    } else {
                        return Err(JwtVerifyError::MissingKeyId);
                    }
                }
            }
        }
        Ok(candidates)
    }
}

/// 🔑 Parses an RFC 7517 JWK Set (`{"keys": [...]}`).
///
/// Remote JWKS fetchers always pass `allow_symmetric = false` so `"kty": "oct"`
/// entries cannot be injected over the network.
pub fn parse_jwks_json(json: &str, allow_symmetric: bool) -> Result<KeySet, String> {
    let root: Value =
        serde_json::from_str(json).map_err(|error| format!("invalid JWKS JSON: {error}"))?;
    let keys_array = root
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| "JWKS JSON must contain a `keys` array".to_string())?;
    if keys_array.len() > MAX_JWKS_KEYS {
        return Err(format!(
            "JWKS `keys` array exceeds maximum of {MAX_JWKS_KEYS} entries (got {})",
            keys_array.len()
        ));
    }

    let mut keys = Vec::with_capacity(keys_array.len());
    for (index, entry) in keys_array.iter().enumerate() {
        if let Some(parsed) = parse_jwk_entry(entry, index, allow_symmetric)? {
            keys.push(parsed);
        }
    }
    KeySet::new(keys)
}

fn parse_jwk_entry(
    entry: &Value,
    index: usize,
    allow_symmetric: bool,
) -> Result<Option<VerificationKey>, String> {
    let obj = entry
        .as_object()
        .ok_or_else(|| format!("JWKS entry #{index} must be a JSON object"))?;

    if let Some(use_val) = obj.get("use") {
        let use_str = use_val
            .as_str()
            .ok_or_else(|| format!("JWKS entry #{index} `use` must be a string"))?;
        if use_str != "sig" {
            return Ok(None);
        }
    }

    if let Some(ops_val) = obj.get("key_ops") {
        let ops = ops_val
            .as_array()
            .ok_or_else(|| format!("JWKS entry #{index} `key_ops` must be an array"))?;
        let mut can_verify = false;
        for op in ops {
            let Some(op_str) = op.as_str() else {
                return Err(format!(
                    "JWKS entry #{index} `key_ops` must contain strings"
                ));
            };
            if op_str == "verify" {
                can_verify = true;
            }
        }
        if !can_verify {
            return Ok(None);
        }
    }

    let kty = obj
        .get("kty")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("JWKS entry #{index} is missing string `kty`"))?;

    let alg = match obj.get("alg") {
        None => None,
        Some(raw) => {
            let alg_str = raw
                .as_str()
                .ok_or_else(|| format!("JWKS entry #{index} `alg` must be a string"))?;
            match JwtAlgorithm::parse_jwa(alg_str) {
                Some(parsed) => Some(parsed),
                None if kty == "oct" => {
                    return Err(format!(
                        "JWKS symmetric entry #{index} uses unsupported algorithm `{alg_str}`"
                    ));
                }
                None => return Ok(None),
            }
        }
    };

    let kid = match obj.get("kid") {
        None => None,
        Some(raw) => {
            let kid_str = raw
                .as_str()
                .ok_or_else(|| format!("JWKS entry #{index} `kid` must be a string"))?;
            normalize_kid(Some(kid_str.to_string()))?
        }
    };

    let material = match kty {
        "RSA" => {
            let n = decode_jwk_uint(obj.get("n"), index, "n")?;
            let e = decode_jwk_uint(obj.get("e"), index, "e")?;
            validate_rsa_components(n, e)?
        }
        "EC" => {
            let crv = obj
                .get("crv")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("JWKS EC entry #{index} is missing `crv`"))?;
            if !matches!(crv, "P-256" | "P-384") {
                return Ok(unsupported_curve(crv));
            }
            let x = decode_jwk_b64(obj.get("x"), index, "x")?;
            let y = decode_jwk_b64(obj.get("y"), index, "y")?;
            match crv {
                "P-256" => build_ec_p256(&x, &y)?,
                "P-384" => build_ec_p384(&x, &y)?,
                _ => unreachable!("checked above"),
            }
        }
        "OKP" => {
            let crv = obj
                .get("crv")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("JWKS OKP entry #{index} is missing `crv`"))?;
            if crv != "Ed25519" {
                return Ok(unsupported_curve(crv));
            }
            let x = decode_jwk_b64(obj.get("x"), index, "x")?;
            let raw: [u8; 32] = x.try_into().map_err(|bytes: Vec<u8>| {
                format!(
                    "JWKS Ed25519 entry #{index} `x` must be 32 bytes (got {})",
                    bytes.len()
                )
            })?;
            KeyMaterial::Ed25519(raw)
        }
        "oct" => {
            if !allow_symmetric {
                return Err(format!(
                    "refusing symmetric `oct` JWK entry #{index} from remote JWKS source"
                ));
            }
            let alg = alg
                .ok_or_else(|| format!("JWKS symmetric `oct` entry #{index} must declare `alg`"))?;
            if !alg.is_symmetric() {
                return Err(format!(
                    "JWKS symmetric `oct` entry #{index} cannot pin asymmetric algorithm `{}`",
                    alg.as_str()
                ));
            }
            let secret = decode_jwk_b64(obj.get("k"), index, "k")?;
            return VerificationKey::from_hmac_secret(alg, &secret, kid).map(Some);
        }
        _ => return Ok(None),
    };

    if let Some(pinned) = alg
        && pinned.key_family() != material.family()
    {
        return Err(format!(
            "JWKS entry #{index} key family {:?} mismatches declared `alg` `{}`",
            material.family(),
            pinned.as_str()
        ));
    }

    Ok(Some(VerificationKey { kid, alg, material }))
}

fn unsupported_curve<T>(_crv: &str) -> Option<T> {
    None
}

fn decode_jwk_b64(val: Option<&Value>, index: usize, field: &str) -> Result<Vec<u8>, String> {
    let encoded = val
        .and_then(Value::as_str)
        .ok_or_else(|| format!("JWKS entry #{index} is missing base64url string `{field}`"))?;
    URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|error| format!("JWKS entry #{index} `{field}` is invalid base64url: {error}"))
}

fn decode_jwk_uint(val: Option<&Value>, index: usize, field: &str) -> Result<Vec<u8>, String> {
    let bytes = decode_jwk_b64(val, index, field)?;
    if bytes.is_empty() {
        return Err(format!("JWKS entry #{index} `{field}` must not be empty"));
    }
    if bytes[0] == 0 {
        return Err(format!(
            "JWKS entry #{index} `{field}` has forbidden leading zero byte (RFC 7518 §2)"
        ));
    }
    Ok(bytes)
}

pub(super) fn validate_rsa_components(n: Vec<u8>, e: Vec<u8>) -> Result<KeyMaterial, String> {
    if n.is_empty() {
        return Err("RSA modulus must not be empty".to_string());
    }
    let bit_len = n
        .len()
        .saturating_mul(8)
        .saturating_sub(n[0].leading_zeros() as usize);
    if !(MIN_RSA_MODULUS_BITS..=MAX_RSA_MODULUS_BITS).contains(&bit_len) {
        return Err(format!(
            "RSA modulus size {bit_len} bits is outside allowed {MIN_RSA_MODULUS_BITS}..={MAX_RSA_MODULUS_BITS} bit range"
        ));
    }
    if n.last().is_none_or(|b| b & 1 == 0) {
        return Err("RSA modulus must be odd".to_string());
    }
    if e.is_empty() || e.len() > 32 || e.as_slice() == [1] || e.last().is_none_or(|b| b & 1 == 0) {
        return Err("RSA public exponent is invalid".to_string());
    }
    Ok(KeyMaterial::Rsa {
        n: n.into_boxed_slice(),
        e: e.into_boxed_slice(),
        pss_only: false,
    })
}

pub(super) fn build_ec_p256(x: &[u8], y: &[u8]) -> Result<KeyMaterial, String> {
    if x.len() != 32 || y.len() != 32 {
        return Err(format!(
            "EC P-256 coordinates must be 32 bytes each (got {}, {})",
            x.len(),
            y.len()
        ));
    }
    if x.iter().all(|&b| b == 0) && y.iter().all(|&b| b == 0) {
        return Err("EC P-256 point at infinity is invalid".to_string());
    }
    if !super::curve::is_on_short_weierstrass_curve(
        x,
        y,
        &super::curve::P256_P,
        &super::curve::P256_B,
        4,
    ) {
        return Err("EC P-256 coordinates are out of field range or off curve".to_string());
    }
    let mut point = [0u8; 65];
    point[0] = 0x04;
    point[1..33].copy_from_slice(x);
    point[33..65].copy_from_slice(y);
    Ok(KeyMaterial::EcP256(point))
}

pub(super) fn build_ec_p384(x: &[u8], y: &[u8]) -> Result<KeyMaterial, String> {
    if x.len() != 48 || y.len() != 48 {
        return Err(format!(
            "EC P-384 coordinates must be 48 bytes each (got {}, {})",
            x.len(),
            y.len()
        ));
    }
    if x.iter().all(|&b| b == 0) && y.iter().all(|&b| b == 0) {
        return Err("EC P-384 point at infinity is invalid".to_string());
    }
    if !super::curve::is_on_short_weierstrass_curve(
        x,
        y,
        &super::curve::P384_P,
        &super::curve::P384_B,
        6,
    ) {
        return Err("EC P-384 coordinates are out of field range or off curve".to_string());
    }
    let mut point = [0u8; 97];
    point[0] = 0x04;
    point[1..49].copy_from_slice(x);
    point[49..97].copy_from_slice(y);
    Ok(KeyMaterial::EcP384(point))
}

/// 🔑 Decodes a base64-encoded HMAC secret (standard or base64url, with or without padding).
pub fn decode_hmac_secret_base64(encoded: &str) -> Result<Vec<u8>, String> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Err("HMAC `secret` must not be empty".to_string());
    }
    STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|_| "HMAC `secret` must be valid base64 or base64url".to_string())
}

pub(super) fn normalize_kid(kid: Option<String>) -> Result<Option<String>, String> {
    match kid {
        None => Ok(None),
        Some(raw) if raw.trim().is_empty() => {
            Err("JWK `kid` must not be empty or whitespace".to_string())
        }
        Some(raw) => Ok(Some(raw)),
    }
}
