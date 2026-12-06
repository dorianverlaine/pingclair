// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔐 PEM and DER public-key decoding (`PUBLIC KEY`, `RSA PUBLIC KEY`, X.509 `CERTIFICATE`).
//!
//! Refuses private-key PEM blocks and non-canonical ASN.1 encodings at load time so
//! static keys are validated once before any listener starts serving requests.

use x509_parser::prelude::{FromDer, SubjectPublicKeyInfo, X509Certificate};

use super::JwtAlgorithm;
use super::keys::{
    KeyMaterial, VerificationKey, build_ec_p256, build_ec_p384, normalize_kid,
    validate_rsa_components,
};

/// 📏 Caps DER lengths accepted for SPKI / PKCS#1 / X.509 certificate blocks.
const MAX_DER_BYTES: usize = 16 * 1024;

// 🧭 Standard PKIX / X.509 OIDs used when decoding PEM public keys.
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_RSASSA_PSS: &str = "1.2.840.113549.1.1.10";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_EC_P256: &str = "1.2.840.10045.3.1.7";
const OID_EC_P384: &str = "1.3.132.0.34";
const OID_ED25519: &str = "1.3.101.112";

/// 🔐 Parses a single PEM `PUBLIC KEY`, `RSA PUBLIC KEY`, or X.509 `CERTIFICATE`.
///
/// Rejects private key PEM blocks and trailing extra PEM blocks so misconfigured
/// private keys never sit in configuration or go ignored.
pub fn parse_pem_public_key(
    pem: &str,
    kid: Option<String>,
    alg: Option<JwtAlgorithm>,
) -> Result<VerificationKey, String> {
    if let Some(alg) = alg
        && alg.is_symmetric()
    {
        return Err(format!(
            "PEM public key cannot use symmetric algorithm `{}`",
            alg.as_str()
        ));
    }
    let trimmed = pem.trim();
    if trimmed.is_empty() {
        return Err("PEM public key input is empty".to_string());
    }
    let (rest, block) = x509_parser::pem::parse_x509_pem(trimmed.as_bytes())
        .map_err(|error| format!("invalid PEM public key: {error}"))?;
    if !rest.iter().all(u8::is_ascii_whitespace) {
        return Err("PEM input contains trailing bytes after the first PEM block".to_string());
    }
    if block.label.contains("PRIVATE KEY") {
        return Err(format!(
            "refusing `{}` block; JWT verification accepts public keys only",
            block.label
        ));
    }
    if block.contents.len() > MAX_DER_BYTES {
        return Err(format!(
            "PEM DER payload exceeds {MAX_DER_BYTES} bytes (got {})",
            block.contents.len()
        ));
    }

    let material = match block.label.as_str() {
        "PUBLIC KEY" => {
            let (tail, spki) = SubjectPublicKeyInfo::from_der(&block.contents)
                .map_err(|error| format!("invalid SubjectPublicKeyInfo DER: {error}"))?;
            if !tail.is_empty() {
                return Err("trailing bytes after SubjectPublicKeyInfo DER".to_string());
            }
            parse_spki(&spki)?
        }
        "RSA PUBLIC KEY" => parse_pkcs1_rsa_public_key(&block.contents)?,
        "CERTIFICATE" => {
            let (tail, cert) = X509Certificate::from_der(&block.contents)
                .map_err(|error| format!("invalid X.509 certificate DER: {error}"))?;
            if !tail.is_empty() {
                return Err("trailing bytes after X.509 certificate DER".to_string());
            }
            parse_spki(cert.public_key())?
        }
        other => {
            return Err(format!(
                "unsupported PEM label `{other}`; expected `PUBLIC KEY`, `RSA PUBLIC KEY`, or `CERTIFICATE`"
            ));
        }
    };

    if let Some(pinned) = alg {
        if pinned.key_family() != material.family() {
            return Err(format!(
                "PEM key family {:?} does not match configured algorithm `{}`",
                material.family(),
                pinned.as_str()
            ));
        }
        if matches!(material, KeyMaterial::Rsa { pss_only: true, .. })
            && matches!(
                pinned,
                JwtAlgorithm::Rs256 | JwtAlgorithm::Rs384 | JwtAlgorithm::Rs512
            )
        {
            return Err(format!(
                "RSASSA-PSS PEM key cannot pin PKCS#1 v1.5 algorithm `{}`",
                pinned.as_str()
            ));
        }
    }

    Ok(VerificationKey::from_material(
        normalize_kid(kid)?,
        alg,
        material,
    ))
}

fn parse_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<KeyMaterial, String> {
    if spki.subject_public_key.unused_bits != 0 {
        return Err("SPKI public key bitstring has non-zero unused bits".to_string());
    }
    let key_bytes = spki.subject_public_key.as_ref();
    let oid = spki.algorithm.algorithm.to_id_string();
    match oid.as_str() {
        OID_RSA_ENCRYPTION => parse_pkcs1_rsa_public_key(key_bytes),
        OID_RSASSA_PSS => {
            let mut key = parse_pkcs1_rsa_public_key(key_bytes)?;
            if let KeyMaterial::Rsa {
                ref mut pss_only, ..
            } = key
            {
                *pss_only = true;
            }
            Ok(key)
        }
        OID_EC_PUBLIC_KEY => {
            let curve_oid = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|any| any.as_oid().ok())
                .ok_or_else(|| "EC SPKI is missing namedCurve OID parameter".to_string())?
                .to_id_string();
            match curve_oid.as_str() {
                OID_EC_P256 => {
                    if key_bytes.len() != 65 || key_bytes[0] != 0x04 {
                        return Err(
                            "EC P-256 SPKI must carry an uncompressed 65-byte SEC1 point"
                                .to_string(),
                        );
                    }
                    build_ec_p256(&key_bytes[1..33], &key_bytes[33..65])
                }
                OID_EC_P384 => {
                    if key_bytes.len() != 97 || key_bytes[0] != 0x04 {
                        return Err(
                            "EC P-384 SPKI must carry an uncompressed 97-byte SEC1 point"
                                .to_string(),
                        );
                    }
                    build_ec_p384(&key_bytes[1..49], &key_bytes[49..97])
                }
                other => Err(format!(
                    "unsupported EC curve OID `{other}`; supported curves are P-256 and P-384"
                )),
            }
        }
        OID_ED25519 => {
            if spki.algorithm.parameters.is_some() {
                return Err("Ed25519 SPKI must omit algorithm parameters (RFC 8410)".to_string());
            }
            let raw: [u8; 32] = key_bytes.try_into().map_err(|_| {
                format!(
                    "Ed25519 SPKI public key must be 32 bytes (got {})",
                    key_bytes.len()
                )
            })?;
            Ok(KeyMaterial::Ed25519(raw))
        }
        other => Err(format!(
            "unsupported SPKI public key algorithm OID `{other}`"
        )),
    }
}

fn parse_pkcs1_rsa_public_key(der: &[u8]) -> Result<KeyMaterial, String> {
    let (rest, seq) = read_der_tlv(der, 0x30, "RSAPublicKey SEQUENCE")?;
    if !rest.is_empty() {
        return Err("trailing bytes after RSAPublicKey DER".to_string());
    }
    let (after_n, n_raw) = read_der_tlv(seq, 0x02, "RSA modulus INTEGER")?;
    let (after_e, e_raw) = read_der_tlv(after_n, 0x02, "RSA exponent INTEGER")?;
    if !after_e.is_empty() {
        return Err("trailing fields inside RSAPublicKey SEQUENCE".to_string());
    }
    let n = decode_der_positive_uint(n_raw, "modulus")?;
    let e = decode_der_positive_uint(e_raw, "exponent")?;
    validate_rsa_components(n, e)
}

fn read_der_tlv<'a>(
    input: &'a [u8],
    expected_tag: u8,
    label: &str,
) -> Result<(&'a [u8], &'a [u8]), String> {
    let (&tag, rest) = input
        .split_first()
        .ok_or_else(|| format!("truncated DER before {label}"))?;
    if tag != expected_tag {
        return Err(format!("expected tag 0x{expected_tag:02x} for {label}"));
    }
    let (&len_byte, mut rest) = rest
        .split_first()
        .ok_or_else(|| format!("truncated DER length in {label}"))?;
    let len = if len_byte & 0x80 == 0 {
        len_byte as usize
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || rest.len() < num_octets {
            return Err(format!("invalid DER length encoding in {label}"));
        }
        if rest[0] == 0 {
            return Err(format!("non-minimal DER length encoding in {label}"));
        }
        let mut acc = 0usize;
        for &b in &rest[..num_octets] {
            acc = (acc << 8) | (b as usize);
        }
        if acc < 128 {
            return Err(format!("non-canonical long DER length in {label}"));
        }
        rest = &rest[num_octets..];
        acc
    };
    if rest.len() < len {
        return Err(format!("truncated DER body in {label}"));
    }
    Ok((&rest[len..], &rest[..len]))
}

fn decode_der_positive_uint(bytes: &[u8], name: &str) -> Result<Vec<u8>, String> {
    if bytes.is_empty() {
        return Err(format!("empty DER INTEGER for RSA {name}"));
    }
    if bytes[0] & 0x80 != 0 {
        return Err(format!("negative DER INTEGER for RSA {name}"));
    }
    if bytes[0] == 0 {
        if bytes.len() < 2 || bytes[1] & 0x80 == 0 {
            return Err(format!("non-minimal DER INTEGER for RSA {name}"));
        }
        return Ok(bytes[1..].to_vec());
    }
    Ok(bytes.to_vec())
}
