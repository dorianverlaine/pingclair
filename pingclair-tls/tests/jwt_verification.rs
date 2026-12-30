// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧪 Integration and security tests for in-process JWT verification (`#359`).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use pingclair_tls::jwt::{
    AlgorithmAllowlist, DEFAULT_CLOCK_SKEW, JwksFeed, JwksFeedConfig, JwtAlgorithm, JwtKeySource,
    JwtValidationPolicy, JwtVerifier, JwtVerifyError, KeySet, VerificationKey, parse_jwks_json,
    parse_pem_public_key,
};
use rcgen::{
    CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ED25519,
    PublicKeyData,
};
use ring::hmac;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair,
    RSA_PKCS1_SHA256, RSA_PSS_SHA256, RsaKeyPair,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// 🧪 Test-only 2048-bit RSA PKCS#8 private keypairs (generated exclusively for unit tests).
const TEST_RSA_1_PKCS8_B64: &str = concat!(
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC+0Dx5isIxU7jT",
    "lwLy4EDvdjjlCZBpqd5ua+PueBi41iSYjBMEDCMNCESa9x/im2odEvdB9ME97/ss",
    "67AlrAeiuTIYE8HWP/bAFvacOSAsi2SdsHak5kopheflZp87SVYdX6MuudqwfFxI",
    "2Po2fbVkX0UohCU8BLq+EbLHZz9EfDsqgwgMIwmRInTHfdwf7/ubVuN/rf493rFo",
    "vVKQMh+ZPR2PBDaEyt/j3R4gphveJQUTEicyVJVoQaFUgCkN3N0bZpIQBcR7kknh",
    "nY+hsJlDOYLB6MTsVeO0gnLw8hY7oT25RYDowYMbuvbpbOpIeyV1n2ArYEuP7Knq",
    "nfb0JrQxAgMBAAECggEABiYvzLrsByrrieYT8j/H1++3ZaopPT58LJLNhaHZKhu8",
    "ki3xbu/1MTZS/6t3G5ZmlQlHbpi0oYpaTdhKlOw2UsglFSGN3ZmyGf6jc+VjZAwZ",
    "8fr919KUEUJ/dqUX/JEgdVHfsGHM6mMXlkFnztm+Pr3TPLsFeCmu2vE3EbYCE/Le",
    "psYRxYD8mp9i1r/vd+IzzIa1yFpoZNNBsimxCYD5dgI5K4ozBrlB6wGkpDsMeFaJ",
    "puTln0+pX8DRrWwUWFnXMyOU97kXcdevF+wYNVJSQ3/3xkHWKBVEFSldSxr2cvLK",
    "VxxrEXbp47AoPCnKN2qCxSltV5LZNuJBfzfzW3O9AQKBgQDygMxo4SrvKNKYmZ0l",
    "PL/XaxZ+fnmXBZGZN4sH6D6EqhhfELS2TSuoW1jyevqWq4BHujMneBPpfEaCMpET",
    "iFebTakKP1tQDACUticBA0xgzxhHwCJo6fdORzriBwJZOYWcUDlteIDlKZFtCTXz",
    "+6t1Mrs3ws+zETIG53m4daRz4wKBgQDJbvWWAehVHxndX/c7wgQPAl8lHkXEZ1+y",
    "r9DvHgLC0KLnfebyh5ZpcM/Zewp3NihgkUoWfX2t7p/L86kNOhqlFDDpWpkZ5fpS",
    "TvSaFVuLJFgbONowI+Td3CJrhgbSmEK/PY+wyTlsLRDSFFU4F9/oixwYxaH0aAFg",
    "5OfPiUj72wKBgAPoT2LhPe/cmIgc8YtID09JSnN/VjY4wL/XRUY7V8aLdxkRC9hk",
    "Je/wiN5fXOpQmSCOv4RDSw7YEcrHRc8qwz6dYbvoiXAgwWGkDbzWcMSekaWWUved",
    "zX5VZ31832zQoHaEVGiPKISIxu8a1uO3imu5BYtAeFhKTqQN1shCHQRBAoGBAMlt",
    "YrmpmKmeGyAq+bDRF3vm1Dvq5Ls84A5wD889RGeJeI1ichIukbNIsx/4EQQarQ+7",
    "2clZndbTGwo40uC+LKzM3whKp3Sla8bo22JFXzBpnI1EMbMYAaH1opnBAYuP5JcW",
    "OV0AK6LIAd0BpiIchbQlf2gqIQSlCFPbMw9uagQnAoGAfyQBVa1QCEDAojX0ueiV",
    "xn+iP0RvgK49SAc+lTkWpJo5Mz/Lwdq/Rkp7//HaxJKu0m8teSMWfTEZ8biUxmVg",
    "dVD2ieetksLUNXnoUu2/nvX/YwiFWAmFAChNVUebP/g9eTc97YbgcXXZlP1+McPi",
    "aGJoYpq/xTTKKX3Fp5uFzTo="
);

const TEST_RSA_1_SPKI_PEM: &str = "\
-----BEGIN PUBLIC KEY-----\n\
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvtA8eYrCMVO405cC8uBA\n\
73Y45QmQaanebmvj7ngYuNYkmIwTBAwjDQhEmvcf4ptqHRL3QfTBPe/7LOuwJawH\n\
orkyGBPB1j/2wBb2nDkgLItknbB2pOZKKYXn5WafO0lWHV+jLrnasHxcSNj6Nn21\n\
ZF9FKIQlPAS6vhGyx2c/RHw7KoMIDCMJkSJ0x33cH+/7m1bjf63+Pd6xaL1SkDIf\n\
mT0djwQ2hMrf490eIKYb3iUFExInMlSVaEGhVIApDdzdG2aSEAXEe5JJ4Z2PobCZ\n\
QzmCwejE7FXjtIJy8PIWO6E9uUWA6MGDG7r26WzqSHsldZ9gK2BLj+yp6p329Ca0\n\
MQIDAQAB\n\
-----END PUBLIC KEY-----";

const TEST_RSA_2_PKCS8_B64: &str = concat!(
    "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCxn5NbN11ZHHZS",
    "EKcu+0YM3sbxKuCYJR45g3LF4dL8JYFl5Dz854KdIA14Zp0oumlg3P2Otiiz5I1M",
    "KEc3jaSJ6MDjxuwRIJu8y/eTOizGXqIeXQz+nSDzfUArEw7Bo7ZifLej41Rnb3OR",
    "c1Y6ecaK3l+0urWiIVAx/Wnofnya0FS1whK3GUJNRbFCYO3eaTn2tZhc4eqn+7ko",
    "maDSpSUbQXKau+ttpdyPhiv50GQ9wY5u4Y71pl4993C/k92vRLIWr+89qjMJDlPQ",
    "Hu98y/diDd2j6oWzUZtaP+sT9Ki8FKCn1T+SKpQqPvUxzKb3bkExy9OMGz8I95p9",
    "twecgJNPAgMBAAECggEAKnm2i0GaGQ0tXkKNODbucXV0rYdLXhbCO46ri5aNFa8C",
    "WpNR4kiae2iG0Bv5yRuKx5cRK2d0JFCrWWLoZOiCSFhYiB+xpAbgNy2vbo2i120Z",
    "55jo2ppInvF8vtA33yZ/Ht4kLBTYwkNsp4OlQyaLy/mReW6MsNC2lL287dQRiBOT",
    "p5+kJoatSk4TuG8t7gqv+wNvEfhwbL/UuAwFooXzd9+MxdbC3KqZ2V92N/0wWFib",
    "yoBx5C/XLG4WYuoMToU3KaH+rpv3Yad/TesMv9W0ThdDgkRcs8S7VbDSmXBwpwHX",
    "YIXz56OkjS9rKt1xWJQaCxc1my++Qt7ugOoaPE8YAQKBgQDbOI2Wd9ck2yblD1Zf",
    "w6LZ6p4vFla32ozd5gCHdOivcnnF741+2QouWrWoOUxgC2jWodQ4N/75HkmU7eV0",
    "GwLz3WNSvAYH8nlJ8tD8bQa+QGf+vvPnnOxFYvBpuo7Qwq4TDfAGCE6dvyWJ4n4f",
    "jca8PGfU3H/6S4YDOI5qT7cUzwKBgQDPbGydmaRSvyp12E19StrLHF7byu3z3HT5",
    "cu/oYqS1d1WEEffJ9b53ICVU+lnNOJqDN53tuuGfd6u4x9+Pd3uKfmjVNhDLmc1Y",
    "cdkUNPlL4yAHgrHlsoiiPjOJBbazIb1Zrtj/0VkVoxh/qIzsuKBKCRpH07eaKUy3",
    "jOQ3ydM5gQKBgQC2yYfdX51nYMgklE5L2T8Pfr5YusKh2Dw+xYnJaGSf7c61iRGt",
    "I+GGVyJC20vghYLr+9GM8rvKEkP+RwJcdi1XE1C+6oII3FffnfQ9ldbaia9szOFo",
    "TQMAtAeL0P9F+B3XS3bIQOL0Sy5MsyrAuqFr0N4usZCQLarXQrAU2tToJwKBgQCR",
    "RQNxASjn1wDa1em3ZVSEydLZpm8uymiWR9wj6eonOXOH8rmTFWwWrEnZERkRtKHq",
    "YmpWE/tunvaCjGFTbj/0yAGNybbLkWUSm3GISG2Mq35EJFGJaJdu4ZdgUMMbA/dE",
    "N0O9LpZwo/BFf/tq0wdXsrZYNbwx2Njk+GTheZVYgQKBgG8CTWvj4rGHYLucSCRG",
    "M0plf2V28Y8VKro3/wXjr58F+Jvz8dNPBAmPkleEySeQF3y4GedlS91TK5PZVBjr",
    "eUgiSB2WIIWTKDHYbvvmZKBJ3h6lb1lsFgMXZXVRphUFp4JMCScwReSYqK4o/EdX",
    "PI0F8XC8IFQQXf8E+W98G8mo"
);

// 🧪 Test-only 1024-bit RSA SPKI public key, used to assert <2048-bit modulus rejection.
const TEST_RSA_1024_SPKI_PEM: &str = "\
-----BEGIN PUBLIC KEY-----\n\
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDVlPG40mq3IrhWRHqCLofZzx+q\n\
ZlYbJ/OJ8KXT0UVsa/jAXgdjfzuTrePGf9LiU2lEnYSXcMzJJu2LiMLrYc6q1q+n\n\
JFgSQULofNh0/i47s60dFj6yB4Ybe5SQQxKGYFL7TFS9hCU16Zg6DkgAy+cc80E7\n\
P/vb1T+37CnGCFvw9QIDAQAB\n\
-----END PUBLIC KEY-----";

const BASE_UNIX_TIME: u64 = 1_750_000_000;

fn rsa_pair_from_b64(b64: &str) -> RsaKeyPair {
    let der = STANDARD.decode(b64).expect("valid test RSA PKCS8 base64");
    RsaKeyPair::from_pkcs8(&der).expect("valid test RSA keypair")
}

fn rsa_modulus_and_exponent(pair: &RsaKeyPair) -> (&[u8], &[u8]) {
    fn next_tlv(input: &[u8]) -> (&[u8], &[u8]) {
        let len_byte = input[1];
        let (hdr_len, body_len) = if len_byte & 0x80 == 0 {
            (2, len_byte as usize)
        } else {
            let n = (len_byte & 0x7f) as usize;
            let mut acc = 0usize;
            for &b in &input[2..2 + n] {
                acc = (acc << 8) | (b as usize);
            }
            (2 + n, acc)
        };
        (
            &input[hdr_len + body_len..],
            &input[hdr_len..hdr_len + body_len],
        )
    }
    let pkcs1 = pair.public().as_ref();
    let (_, seq) = next_tlv(pkcs1);
    let (rest, n) = next_tlv(seq);
    let (_, e) = next_tlv(rest);
    (
        n.strip_prefix(&[0]).unwrap_or(n),
        e.strip_prefix(&[0]).unwrap_or(e),
    )
}

fn rsa_jwk_value(pair: &RsaKeyPair, kid: &str, alg: &str) -> Value {
    let (n_bytes, e_bytes) = rsa_modulus_and_exponent(pair);
    let n = URL_SAFE_NO_PAD.encode(n_bytes);
    let e = URL_SAFE_NO_PAD.encode(e_bytes);
    json!({
        "kty": "RSA",
        "kid": kid,
        "use": "sig",
        "alg": alg,
        "n": n,
        "e": e,
    })
}

fn sign_token_with(
    header: &Value,
    claims: &Value,
    sign_fn: impl FnOnce(&[u8]) -> Vec<u8>,
) -> String {
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap());
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let signing_input = format!("{h}.{p}");
    let sig = sign_fn(signing_input.as_bytes());
    let s = URL_SAFE_NO_PAD.encode(sig);
    format!("{signing_input}.{s}")
}

fn sign_rsa(pair: &RsaKeyPair, pss: bool, kid: Option<&str>, claims: &Value) -> String {
    let header = match kid {
        Some(kid) => json!({"alg": if pss { "PS256" } else { "RS256" }, "typ": "JWT", "kid": kid}),
        None => json!({"alg": if pss { "PS256" } else { "RS256" }, "typ": "JWT"}),
    };
    let rng = SystemRandom::new();
    sign_token_with(&header, claims, |input| {
        let mut sig = vec![0u8; pair.public().modulus_len()];
        let encoding: &dyn ring::signature::RsaEncoding = if pss {
            &RSA_PSS_SHA256
        } else {
            &RSA_PKCS1_SHA256
        };
        pair.sign(encoding, &rng, input, &mut sig)
            .expect("RSA signing succeeds");
        sig
    })
}

fn rsa_pkcs1_pem(pair: &RsaKeyPair) -> String {
    let b64 = STANDARD.encode(pair.public().as_ref());
    let mut wrapped = String::from("-----BEGIN RSA PUBLIC KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        wrapped.push_str(std::str::from_utf8(chunk).unwrap());
        wrapped.push('\n');
    }
    wrapped.push_str("-----END RSA PUBLIC KEY-----");
    wrapped
}

fn spki_pem_from_rcgen(rc_key: &KeyPair) -> String {
    let b64 = STANDARD.encode(rc_key.subject_public_key_info());
    let mut wrapped = String::from("-----BEGIN PUBLIC KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        wrapped.push_str(std::str::from_utf8(chunk).unwrap());
        wrapped.push('\n');
    }
    wrapped.push_str("-----END PUBLIC KEY-----");
    wrapped
}

fn verifier_with_keys(allowlist: AlgorithmAllowlist, keys: Vec<VerificationKey>) -> JwtVerifier {
    let key_set = Arc::new(KeySet::new(keys).expect("non-empty keyset"));
    JwtVerifier::new(
        JwtValidationPolicy {
            allowlist,
            issuers: Vec::new(),
            audiences: Vec::new(),
            clock_skew: DEFAULT_CLOCK_SKEW,
        },
        JwtKeySource::Static(key_set),
    )
    .expect("valid verifier")
}

#[test]
fn disallowed_and_none_algorithms_fail_before_key_lookup() {
    let rsa_key = parse_pem_public_key(TEST_RSA_1_SPKI_PEM, Some("k1".into()), None).unwrap();
    let static_verifier = verifier_with_keys(
        AlgorithmAllowlist::from_slice(&[JwtAlgorithm::Rs256]).unwrap(),
        vec![rsa_key],
    );

    // 🚫 An uninitialized JWKS feed must also reject disallowed algorithms cleanly at the gate,
    // proving the allowlist ran before any JWKS snapshot check.
    let feed = Arc::new(
        JwksFeed::new(
            JwksFeedConfig::with_defaults("https://id.example.com/.well-known/jwks.json").unwrap(),
        )
        .unwrap(),
    );
    let jwks_verifier = JwtVerifier::new(
        JwtValidationPolicy {
            allowlist: AlgorithmAllowlist::from_slice(&[JwtAlgorithm::Rs256]).unwrap(),
            issuers: Vec::new(),
            audiences: Vec::new(),
            clock_skew: DEFAULT_CLOCK_SKEW,
        },
        JwtKeySource::Jwks(feed),
    )
    .unwrap();

    let claims = json!({"sub": "alice", "exp": BASE_UNIX_TIME + 300});
    let none_token = sign_token_with(&json!({"alg": "none"}), &claims, |_| b"sig".to_vec());
    let cap_none_token = sign_token_with(&json!({"alg": "None"}), &claims, |_| b"sig".to_vec());
    let missing_alg_token = sign_token_with(&json!({"kid": "k1"}), &claims, |_| b"sig".to_vec());

    // 🔐 Key-confusion drill: sign HS256 using the public RSA PEM bytes as HMAC key.
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, TEST_RSA_1_SPKI_PEM.as_bytes());
    let confused_hs256 = sign_token_with(&json!({"alg": "HS256", "kid": "k1"}), &claims, |input| {
        hmac::sign(&hmac_key, input).as_ref().to_vec()
    });

    for verifier in [&static_verifier, &jwks_verifier] {
        for bad_token in [
            &none_token,
            &cap_none_token,
            &missing_alg_token,
            &confused_hs256,
        ] {
            let err = verifier
                .verify_at(bad_token, BASE_UNIX_TIME, Instant::now())
                .expect_err("disallowed algorithm must be refused");
            assert_eq!(err, JwtVerifyError::DisallowedAlgorithm);
            assert_eq!(verifier.key_lookup_count(), 0);
        }
    }

    assert!(
        AlgorithmAllowlist::from_slice(&[JwtAlgorithm::Rs256, JwtAlgorithm::Hs256]).is_err(),
        "mixing asymmetric and symmetric algorithms must be refused at load"
    );
}

#[test]
fn verifies_all_supported_key_families_and_pem_formats() {
    let now_inst = Instant::now();
    let claims = json!({"sub": "user-1", "exp": BASE_UNIX_TIME + 60});

    // 🔐 Verify RSA SPKI (`PUBLIC KEY`) and PKCS#1 (`RSA PUBLIC KEY`) keys with RS256 and PS256.
    let rsa1 = rsa_pair_from_b64(TEST_RSA_1_PKCS8_B64);
    let pkcs1_pem = rsa_pkcs1_pem(&rsa1);
    let spki_rsa =
        parse_pem_public_key(TEST_RSA_1_SPKI_PEM, Some("rsa-spki".into()), None).unwrap();
    let pkcs1_rsa = parse_pem_public_key(&pkcs1_pem, Some("rsa-pkcs1".into()), None).unwrap();
    let rsa_verifier = verifier_with_keys(
        AlgorithmAllowlist::from_slice(&[JwtAlgorithm::Rs256, JwtAlgorithm::Ps256]).unwrap(),
        vec![spki_rsa, pkcs1_rsa],
    );

    let tok_rs256 = sign_rsa(&rsa1, false, Some("rsa-spki"), &claims);
    let tok_ps256 = sign_rsa(&rsa1, true, Some("rsa-pkcs1"), &claims);
    assert_eq!(
        rsa_verifier
            .verify_at(&tok_rs256, BASE_UNIX_TIME, now_inst)
            .unwrap()
            .get("sub"),
        Some("user-1")
    );
    assert_eq!(
        rsa_verifier
            .verify_at(&tok_ps256, BASE_UNIX_TIME, now_inst)
            .unwrap()
            .get("sub"),
        Some("user-1")
    );

    // 🚫 Tampering one character of payload fails signature verification.
    let mut tampered: Vec<&str> = tok_rs256.split('.').collect();
    let fake_payload = URL_SAFE_NO_PAD.encode(b"{\"sub\":\"evil\",\"exp\":1900000000}");
    tampered[1] = &fake_payload;
    assert_eq!(
        rsa_verifier
            .verify_at(&tampered.join("."), BASE_UNIX_TIME, now_inst)
            .unwrap_err(),
        JwtVerifyError::InvalidSignature
    );

    // 🔐 Verify EC P-256 (`ES256`) keys decoded from SPKI PEM.
    let rng = SystemRandom::new();
    let rc_p256 = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let ring_p256 = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        &rc_p256.serialize_der(),
        &rng,
    )
    .unwrap();
    let es256_verifier = verifier_with_keys(
        AlgorithmAllowlist::from_slice(&[JwtAlgorithm::Es256]).unwrap(),
        vec![parse_pem_public_key(&spki_pem_from_rcgen(&rc_p256), None, None).unwrap()],
    );
    let tok_es256 = sign_token_with(&json!({"alg": "ES256"}), &claims, |input| {
        ring_p256.sign(&rng, input).unwrap().as_ref().to_vec()
    });
    assert_eq!(
        es256_verifier
            .verify_at(&tok_es256, BASE_UNIX_TIME, now_inst)
            .unwrap()
            .get("sub"),
        Some("user-1")
    );

    // 🔐 Verify EC P-384 (`ES384`) keys extracted from an X.509 `CERTIFICATE` PEM.
    let rc_p384 = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let ring_p384 = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P384_SHA384_FIXED_SIGNING,
        &rc_p384.serialize_der(),
        &rng,
    )
    .unwrap();
    let cert_p384 = CertificateParams::new(vec!["jwt.example.test".to_string()])
        .unwrap()
        .self_signed(&rc_p384)
        .unwrap();
    let es384_verifier = verifier_with_keys(
        AlgorithmAllowlist::from_slice(&[JwtAlgorithm::Es384]).unwrap(),
        vec![parse_pem_public_key(&cert_p384.pem(), None, None).unwrap()],
    );
    let tok_es384 = sign_token_with(&json!({"alg": "ES384"}), &claims, |input| {
        ring_p384.sign(&rng, input).unwrap().as_ref().to_vec()
    });
    assert_eq!(
        es384_verifier
            .verify_at(&tok_es384, BASE_UNIX_TIME, now_inst)
            .unwrap()
            .get("sub"),
        Some("user-1")
    );

    // 🔐 Verify Ed25519 (`EdDSA`) keys decoded from SPKI PEM.
    let rc_ed = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let ring_ed = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&rc_ed.serialize_der()).unwrap();
    let ed_verifier = verifier_with_keys(
        AlgorithmAllowlist::from_slice(&[JwtAlgorithm::EdDsa]).unwrap(),
        vec![parse_pem_public_key(&spki_pem_from_rcgen(&rc_ed), None, None).unwrap()],
    );
    let tok_ed = sign_token_with(&json!({"alg": "EdDSA"}), &claims, |input| {
        ring_ed.sign(input).as_ref().to_vec()
    });
    assert_eq!(
        ed_verifier
            .verify_at(&tok_ed, BASE_UNIX_TIME, now_inst)
            .unwrap()
            .get("sub"),
        Some("user-1")
    );

    // 🔐 Verify symmetric HMAC HS256 and HS512 keys directly.
    let secret_32 = b"0123456789abcdef0123456789abcdef";
    let secret_64 = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let hmac_verifier = verifier_with_keys(
        AlgorithmAllowlist::from_slice(&[JwtAlgorithm::Hs256, JwtAlgorithm::Hs512]).unwrap(),
        vec![
            VerificationKey::from_hmac_secret(JwtAlgorithm::Hs256, secret_32, Some("h256".into()))
                .unwrap(),
            VerificationKey::from_hmac_secret(JwtAlgorithm::Hs512, secret_64, Some("h512".into()))
                .unwrap(),
        ],
    );
    let key256 = hmac::Key::new(hmac::HMAC_SHA256, secret_32);
    let key512 = hmac::Key::new(hmac::HMAC_SHA512, secret_64);
    let tok_hs256 = sign_token_with(&json!({"alg": "HS256", "kid": "h256"}), &claims, |i| {
        hmac::sign(&key256, i).as_ref().to_vec()
    });
    let tok_hs512 = sign_token_with(&json!({"alg": "HS512", "kid": "h512"}), &claims, |i| {
        hmac::sign(&key512, i).as_ref().to_vec()
    });
    assert!(
        hmac_verifier
            .verify_at(&tok_hs256, BASE_UNIX_TIME, now_inst)
            .is_ok()
    );
    assert!(
        hmac_verifier
            .verify_at(&tok_hs512, BASE_UNIX_TIME, now_inst)
            .is_ok()
    );

    // 🚫 Refusals: private key PEM, <2048-bit RSA public key, and short HMAC secret.
    assert!(parse_pem_public_key(&rc_ed.serialize_pem(), None, None).is_err());
    assert!(parse_pem_public_key(TEST_RSA_1024_SPKI_PEM, None, None).is_err());
    assert!(VerificationKey::from_hmac_secret(JwtAlgorithm::Hs256, b"too-short", None).is_err());
}

#[test]
fn enforces_crit_expiry_skew_issuer_audience_and_flattens_claims() {
    let now_inst = Instant::now();
    let secret = b"0123456789abcdef0123456789abcdef";
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let key_set = Arc::new(
        KeySet::new(vec![
            VerificationKey::from_hmac_secret(JwtAlgorithm::Hs256, secret, None).unwrap(),
        ])
        .unwrap(),
    );

    let verifier = JwtVerifier::new(
        JwtValidationPolicy {
            allowlist: AlgorithmAllowlist::default_symmetric(),
            issuers: vec!["https://id.example.com/".to_string()],
            audiences: vec!["my-api".to_string()],
            clock_skew: Duration::from_secs(30),
        },
        JwtKeySource::Static(key_set),
    )
    .unwrap();

    // 🚫 `crit` header extension rejected per RFC 7515 §4.1.11.
    let crit_tok = sign_token_with(
        &json!({"alg": "HS256", "crit": ["b64"]}),
        &json!({"iss": "https://id.example.com/", "aud": "my-api", "exp": BASE_UNIX_TIME + 60}),
        |i| hmac::sign(&key, i).as_ref().to_vec(),
    );
    assert_eq!(
        verifier
            .verify_at(&crit_tok, BASE_UNIX_TIME, now_inst)
            .unwrap_err(),
        JwtVerifyError::UnsupportedCriticalHeader
    );

    // 🚫 Missing `exp` fails closed.
    let no_exp = sign_token_with(
        &json!({"alg": "HS256"}),
        &json!({"iss": "https://id.example.com/", "aud": "my-api"}),
        |i| hmac::sign(&key, i).as_ref().to_vec(),
    );
    assert_eq!(
        verifier
            .verify_at(&no_exp, BASE_UNIX_TIME, now_inst)
            .unwrap_err(),
        JwtVerifyError::MissingExpiration
    );

    // ⏱️ Clock skew boundary on `exp` and `nbf`.
    let bounded = sign_token_with(
        &json!({"alg": "HS256"}),
        &json!({
            "iss": "https://id.example.com/",
            "aud": ["other", "my-api"],
            "nbf": BASE_UNIX_TIME + 100,
            "exp": BASE_UNIX_TIME + 200,
            "tenant": "acme",
            "level": 3,
            "admin": true,
            "roles": ["reader", "writer"],
            "org.id": "literal-wins",
            "org": { "id": "nested-loses", "region": "us-west" },
        }),
        |i| hmac::sign(&key, i).as_ref().to_vec(),
    );
    assert_eq!(
        verifier
            .verify_at(&bounded, BASE_UNIX_TIME + 69, now_inst)
            .unwrap_err(),
        JwtVerifyError::NotYetValid
    );
    assert!(
        verifier
            .verify_at(&bounded, BASE_UNIX_TIME + 70, now_inst)
            .is_ok()
    );

    let verified = verifier
        .verify_at(&bounded, BASE_UNIX_TIME + 230, now_inst)
        .expect("exact 30s skew boundary on exp must succeed");
    assert_eq!(verified.get("tenant"), Some("acme"));
    assert_eq!(verified.get("level"), Some("3"));
    assert_eq!(verified.get("admin"), Some("true"));
    assert_eq!(verified.get("roles"), Some("reader,writer"));
    assert_eq!(verified.get("org.id"), Some("literal-wins"));
    assert_eq!(verified.get("org.region"), Some("us-west"));

    assert_eq!(
        verifier
            .verify_at(&bounded, BASE_UNIX_TIME + 231, now_inst)
            .unwrap_err(),
        JwtVerifyError::Expired
    );

    // 🚫 Issuer and audience mismatches + non-string array element.
    let bad_iss = sign_token_with(
        &json!({"alg": "HS256"}),
        &json!({"iss": "https://evil.example/", "aud": "my-api", "exp": BASE_UNIX_TIME + 60}),
        |i| hmac::sign(&key, i).as_ref().to_vec(),
    );
    assert_eq!(
        verifier
            .verify_at(&bad_iss, BASE_UNIX_TIME, now_inst)
            .unwrap_err(),
        JwtVerifyError::InvalidIssuer
    );

    let bad_aud = sign_token_with(
        &json!({"alg": "HS256"}),
        &json!({"iss": "https://id.example.com/", "aud": ["other"], "exp": BASE_UNIX_TIME + 60}),
        |i| hmac::sign(&key, i).as_ref().to_vec(),
    );
    assert_eq!(
        verifier
            .verify_at(&bad_aud, BASE_UNIX_TIME, now_inst)
            .unwrap_err(),
        JwtVerifyError::InvalidAudience
    );

    let malformed_aud = sign_token_with(
        &json!({"alg": "HS256"}),
        &json!({"iss": "https://id.example.com/", "aud": ["my-api", 42], "exp": BASE_UNIX_TIME + 60}),
        |i| hmac::sign(&key, i).as_ref().to_vec(),
    );
    assert!(matches!(
        verifier
            .verify_at(&malformed_aud, BASE_UNIX_TIME, now_inst)
            .unwrap_err(),
        JwtVerifyError::MalformedClaims(_)
    ));
}

#[test]
fn debug_formatting_redacts_secrets_keys_queries_and_claims() {
    let secret = b"super-secret-hmac-material-012345";
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let key =
        VerificationKey::from_hmac_secret(JwtAlgorithm::Hs256, secret, Some("k1".into())).unwrap();
    let rsa = parse_pem_public_key(TEST_RSA_1_SPKI_PEM, Some("rsa1".into()), None).unwrap();
    let key_set = Arc::new(KeySet::new(vec![key.clone(), rsa.clone()]).unwrap());
    let feed_cfg = JwksFeedConfig::with_defaults(
        "https://id.example.com/jwks.json?api_key=secret-query-token",
    )
    .unwrap();
    let feed = Arc::new(JwksFeed::new(feed_cfg.clone()).unwrap());
    let verifier = JwtVerifier::new(
        JwtValidationPolicy {
            allowlist: AlgorithmAllowlist::default_symmetric(),
            issuers: vec!["https://id.example.com/".to_string()],
            audiences: vec![],
            clock_skew: DEFAULT_CLOCK_SKEW,
        },
        JwtKeySource::Static(Arc::clone(&key_set)),
    )
    .unwrap();

    let token = sign_token_with(
        &json!({"alg": "HS256", "kid": "k1"}),
        &json!({
            "iss": "https://id.example.com/",
            "sub": "alice@corp.example",
            "tenant": "secret-tenant-value",
            "exp": BASE_UNIX_TIME + 60,
        }),
        |i| hmac::sign(&hmac_key, i).as_ref().to_vec(),
    );
    let claims = verifier
        .verify_at(&token, BASE_UNIX_TIME, Instant::now())
        .unwrap();

    let debug_dump =
        format!("{key:?}\n{rsa:?}\n{key_set:?}\n{feed_cfg:?}\n{feed:?}\n{verifier:?}\n{claims:?}");
    for sensitive in [
        "super-secret-hmac-material",
        "vtA8eYrCMVO405c",
        "secret-query-token",
        "alice@corp.example",
        "secret-tenant-value",
    ] {
        assert!(
            !debug_dump.contains(sensitive),
            "Debug output leaked `{sensitive}`:\n{debug_dump}"
        );
    }
    assert!(debug_dump.contains("JwtClaims([redacted])"));
    assert!(debug_dump.contains("https://id.example.com/jwks.json"));
}

#[tokio::test]
async fn jwks_feed_retains_keys_across_outage_until_staleness_ceiling() {
    let rsa1 = rsa_pair_from_b64(TEST_RSA_1_PKCS8_B64);
    let rsa2 = rsa_pair_from_b64(TEST_RSA_2_PKCS8_B64);

    let (enc_n, enc_e) = rsa_modulus_and_exponent(&rsa2);
    let body_k1 = json!({
        "keys": [
            rsa_jwk_value(&rsa1, "k1", "RS256"),
            {
                "kty": "RSA",
                "kid": "enc-only",
                "use": "enc",
                "n": URL_SAFE_NO_PAD.encode(enc_n),
                "e": URL_SAFE_NO_PAD.encode(enc_e),
            }
        ]
    })
    .to_string();
    let body_k2 = json!({
        "keys": [
            rsa_jwk_value(&rsa2, "k2", "RS256"),
        ]
    })
    .to_string();

    #[derive(Clone)]
    struct MockState {
        mode: Arc<AtomicUsize>,
        requests: Arc<AtomicUsize>,
        saw_jwk_accept: Arc<AtomicUsize>,
        body_k1: String,
        body_k2: String,
    }

    let state = MockState {
        mode: Arc::new(AtomicUsize::new(0)),
        requests: Arc::new(AtomicUsize::new(0)),
        saw_jwk_accept: Arc::new(AtomicUsize::new(0)),
        body_k1,
        body_k2,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server_state = state.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let st = server_state.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                if req.contains("accept: application/jwk-set+json, application/json") {
                    st.saw_jwk_accept.fetch_add(1, Ordering::Relaxed);
                }
                st.requests.fetch_add(1, Ordering::Relaxed);
                let (status, body) = match st.mode.load(Ordering::Acquire) {
                    0 => ("200 OK", st.body_k1.as_str()),
                    1 => ("503 Service Unavailable", "down"),
                    2 => ("200 OK", "{\"keys\":[]}"),
                    3 => ("200 OK", "not-json"),
                    _ => ("200 OK", st.body_k2.as_str()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let cfg = JwksFeedConfig::new(
        format!("http://{addr}/jwks.json"),
        Duration::from_secs(60),
        Duration::from_secs(2),
        Duration::from_secs(3600),
    )
    .unwrap();
    let feed = Arc::new(JwksFeed::new(cfg).unwrap());
    let verifier = JwtVerifier::new(
        JwtValidationPolicy {
            allowlist: AlgorithmAllowlist::default_asymmetric(),
            issuers: Vec::new(),
            audiences: Vec::new(),
            clock_skew: DEFAULT_CLOCK_SKEW,
        },
        JwtKeySource::Jwks(Arc::clone(&feed)),
    )
    .unwrap();

    let t0 = Instant::now();
    assert_eq!(
        verifier.verify_at("a.b.c", BASE_UNIX_TIME, t0).unwrap_err(),
        JwtVerifyError::MalformedToken("invalid base64url header")
    );

    let claims = json!({"sub": "jwks-user", "exp": BASE_UNIX_TIME + 300});
    let tok_k1 = sign_rsa(&rsa1, false, Some("k1"), &claims);
    let tok_k2 = sign_rsa(&rsa2, false, Some("k2"), &claims);

    // 🚫 Before initial load, JwksUnavailable is returned.
    assert_eq!(
        verifier.verify_at(&tok_k1, BASE_UNIX_TIME, t0).unwrap_err(),
        JwtVerifyError::JwksUnavailable
    );

    // 🔑 Initial load reads 1 signing key (ignoring the `use: enc` entry) and sends JWKS Accept.
    assert_eq!(feed.refresh_once_at(t0).await.unwrap(), 1);
    assert!(state.saw_jwk_accept.load(Ordering::Relaxed) >= 1);
    assert!(!feed.is_stale());
    assert_eq!(
        verifier
            .verify_at(&tok_k1, BASE_UNIX_TIME, t0)
            .unwrap()
            .get("sub"),
        Some("jwks-user")
    );

    // ⚠️ Outage modes (503, empty keys, corrupt JSON) preserve cached `k1` until max_staleness.
    for (step, mode) in [1usize, 2, 3].into_iter().enumerate() {
        state.mode.store(mode, Ordering::Release);
        assert!(
            feed.refresh_once_at(t0 + Duration::from_secs(600))
                .await
                .is_err()
        );
        assert!(feed.is_stale());
        assert_eq!(feed.consecutive_failures(), (step + 1) as u64);
        assert_eq!(
            verifier
                .verify_at(&tok_k1, BASE_UNIX_TIME, t0 + Duration::from_secs(3600))
                .unwrap()
                .get("sub"),
            Some("jwks-user")
        );
    }

    // 🚫 Past `max_staleness` (3601s > 3600s), verification fails closed with `JwksStale`.
    assert_eq!(
        verifier
            .verify_at(&tok_k1, BASE_UNIX_TIME, t0 + Duration::from_secs(3601))
            .unwrap_err(),
        JwtVerifyError::JwksStale
    );

    // 🛡️ Remote JWKS parser refuses symmetric `oct` keys unconditionally.
    let remote_oct = json!({
        "keys": [{
            "kty": "oct",
            "alg": "HS256",
            "k": URL_SAFE_NO_PAD.encode(b"0123456789abcdef0123456789abcdef"),
        }]
    })
    .to_string();
    assert!(parse_jwks_json(&remote_oct, false).is_err());

    // 🔄 Recovery after IdP rotates to `k2`.
    state.mode.store(4, Ordering::Release);
    assert_eq!(
        feed.refresh_once_at(t0 + Duration::from_secs(3700))
            .await
            .unwrap(),
        1
    );
    assert!(!feed.is_stale());
    assert_eq!(feed.consecutive_failures(), 0);
    assert_eq!(
        verifier
            .verify_at(&tok_k2, BASE_UNIX_TIME, t0 + Duration::from_secs(3710))
            .unwrap()
            .get("sub"),
        Some("jwks-user")
    );
    assert_eq!(
        verifier
            .verify_at(&tok_k1, BASE_UNIX_TIME, t0 + Duration::from_secs(3710))
            .unwrap_err(),
        JwtVerifyError::UnknownKey
    );

    assert!(JwksFeedConfig::with_defaults("https://user:pass@id.example.com/jwks.json").is_err());

    // 🔒 Config validation errors and HTTP fetch errors must strip query tokens even after Uri normalization.
    let bad_scheme_err =
        JwksFeedConfig::with_defaults("http://evil.example?token=secret-query-err").unwrap_err();
    assert!(
        !bad_scheme_err.contains("secret-query-err"),
        "{bad_scheme_err}"
    );

    let normalized_url = format!("http://{addr}?token=secret-fetch-err");
    let normalized_feed =
        JwksFeed::new(JwksFeedConfig::with_defaults(normalized_url).unwrap()).unwrap();
    state.mode.store(1, Ordering::Release);
    let fetch_err = normalized_feed.refresh_once().await.unwrap_err();
    assert!(!fetch_err.contains("secret-fetch-err"), "{fetch_err}");

    // 🚀 Background refresh loop fetches immediately when uninitialized and stops quickly on drop.
    state.mode.store(0, Ordering::Release);
    let loop_feed = Arc::new(
        JwksFeed::new(
            JwksFeedConfig::new(
                format!("http://{addr}/jwks.json"),
                Duration::from_secs(600),
                Duration::from_secs(2),
                Duration::from_secs(3600),
            )
            .unwrap(),
        )
        .unwrap(),
    );
    let guard = loop_feed.spawn_refresh_loop(&tokio::runtime::Handle::current());
    tokio::time::timeout(Duration::from_secs(2), async {
        while loop_feed.active_keys().is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("background loop must perform immediate initial fetch");
    let drop_start = Instant::now();
    drop(guard);
    assert!(drop_start.elapsed() < Duration::from_secs(1));
}

#[test]
fn handles_key_selection_jwk_types_and_edge_rejections() {
    let now_inst = Instant::now();
    let rsa1 = rsa_pair_from_b64(TEST_RSA_1_PKCS8_B64);
    let rsa2 = rsa_pair_from_b64(TEST_RSA_2_PKCS8_B64);
    let k1 = parse_pem_public_key(TEST_RSA_1_SPKI_PEM, Some("k1".into()), None).unwrap();
    let mut multi_keys = Vec::new();
    for _ in 0..4 {
        multi_keys.push(k1.clone());
    }
    multi_keys.push(parse_pem_public_key(&rsa_pkcs1_pem(&rsa2), Some("k1".into()), None).unwrap());
    multi_keys.push(parse_pem_public_key(&rsa_pkcs1_pem(&rsa2), Some("k2".into()), None).unwrap());
    let multi_verifier = verifier_with_keys(
        AlgorithmAllowlist::from_slice(&[JwtAlgorithm::Rs256]).unwrap(),
        multi_keys,
    );

    // 🚫 Token omitting `kid` fails closed when multiple compatible keys exist.
    let no_kid_tok = sign_rsa(
        &rsa1,
        false,
        None,
        &json!({"sub": "a", "exp": BASE_UNIX_TIME + 60}),
    );
    assert_eq!(
        multi_verifier
            .verify_at(&no_kid_tok, BASE_UNIX_TIME, now_inst)
            .unwrap_err(),
        JwtVerifyError::MissingKeyId
    );

    // 🚫 More than 4 keys sharing one `kid` stops after 4 candidates cleanly without panicking.
    let fifth_key_tok = sign_rsa(
        &rsa2,
        false,
        Some("k1"),
        &json!({"sub": "a", "exp": BASE_UNIX_TIME + 60}),
    );
    assert_eq!(
        multi_verifier
            .verify_at(&fifth_key_tok, BASE_UNIX_TIME, now_inst)
            .unwrap_err(),
        JwtVerifyError::InvalidSignature
    );

    // 🔒 Pinned key `alg` mismatches, key-set validation, and policy validation reject invalid inputs.
    let pinned_rs256 = parse_pem_public_key(
        TEST_RSA_1_SPKI_PEM,
        Some("k1".into()),
        Some(JwtAlgorithm::Rs256),
    )
    .unwrap();
    let ps_only = AlgorithmAllowlist::from_slice(&[JwtAlgorithm::Ps256]).unwrap();
    assert!(
        KeySet::new(vec![pinned_rs256])
            .unwrap()
            .validate_compatible_with(ps_only)
            .is_err()
    );
    assert!(KeySet::new(Vec::new()).is_err());

    let jwks_feed = Arc::new(
        JwksFeed::new(JwksFeedConfig::with_defaults("https://id.example.com/jwks.json").unwrap())
            .unwrap(),
    );
    assert!(
        JwtVerifier::new(
            JwtValidationPolicy {
                allowlist: AlgorithmAllowlist::default_symmetric(),
                issuers: vec![],
                audiences: vec![],
                clock_skew: DEFAULT_CLOCK_SKEW,
            },
            JwtKeySource::Jwks(jwks_feed),
        )
        .is_err(),
        "symmetric allowlist with remote JWKS must be rejected"
    );

    // 🚫 Token framing, length, `kid`, and numeric timestamp edge cases fail closed.
    assert_eq!(
        multi_verifier
            .verify_at("", BASE_UNIX_TIME, now_inst)
            .unwrap_err(),
        JwtVerifyError::MissingToken
    );
    let oversized = format!("{}.b.c", "a".repeat(pingclair_tls::jwt::MAX_JWT_BYTES));
    assert_eq!(
        multi_verifier
            .verify_at(&oversized, BASE_UNIX_TIME, now_inst)
            .unwrap_err(),
        JwtVerifyError::TokenTooLarge
    );
    assert!(matches!(
        multi_verifier
            .verify_at("a.b", BASE_UNIX_TIME, now_inst)
            .unwrap_err(),
        JwtVerifyError::MalformedToken(_)
    ));
    let empty_kid = sign_rsa(&rsa1, false, Some(""), &json!({"exp": BASE_UNIX_TIME + 60}));
    assert!(matches!(
        multi_verifier
            .verify_at(&empty_kid, BASE_UNIX_TIME, now_inst)
            .unwrap_err(),
        JwtVerifyError::MalformedToken(_)
    ));
    let str_exp = sign_rsa(&rsa1, false, Some("k1"), &json!({"exp": "1750000060"}));
    assert!(matches!(
        multi_verifier
            .verify_at(&str_exp, BASE_UNIX_TIME, now_inst)
            .unwrap_err(),
        JwtVerifyError::MalformedClaims(_)
    ));

    // 🚫 A 2047-bit RSA modulus (256 bytes with MSB clear) fails the exact 2048-bit floor.
    let mut short_mod = vec![0x7fu8; 256];
    short_mod[255] |= 1;
    let short_rsa_jwks = json!({
        "keys": [{
            "kty": "RSA",
            "n": URL_SAFE_NO_PAD.encode(&short_mod),
            "e": URL_SAFE_NO_PAD.encode([0x01, 0x00, 0x01]),
        }]
    })
    .to_string();
    assert!(parse_jwks_json(&short_rsa_jwks, false).is_err());

    // 🚫 Leading zero byte in JWK Base64urlUInt (`RFC 7518 §2`) is rejected.
    let leading_zero_e = json!({
        "keys": [{
            "kty": "RSA",
            "n": URL_SAFE_NO_PAD.encode(rsa_modulus_and_exponent(&rsa1).0),
            "e": URL_SAFE_NO_PAD.encode([0x00, 0x01, 0x00, 0x01]),
        }]
    })
    .to_string();
    assert!(parse_jwks_json(&leading_zero_e, false).is_err());

    // 🧮 JWKS parses EC P-256, EC P-384, OKP Ed25519, `key_ops`, and local `oct`, and rejects off-curve EC.
    let rc_p256 = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let spki_p256 = rc_p256.subject_public_key_info();
    let p256_point = &spki_p256[spki_p256.len() - 65..];
    let rc_p384 = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let spki_p384 = rc_p384.subject_public_key_info();
    let p384_point = &spki_p384[spki_p384.len() - 97..];
    let rc_ed = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let spki_ed = rc_ed.subject_public_key_info();
    let ed_raw = &spki_ed[spki_ed.len() - 32..];

    let asym_jwks = json!({
        "keys": [
            {
                "kty": "EC",
                "crv": "P-256",
                "kid": "ec256",
                "key_ops": ["verify"],
                "x": URL_SAFE_NO_PAD.encode(&p256_point[1..33]),
                "y": URL_SAFE_NO_PAD.encode(&p256_point[33..65]),
            },
            {
                "kty": "EC",
                "crv": "P-384",
                "kid": "ec384",
                "x": URL_SAFE_NO_PAD.encode(&p384_point[1..49]),
                "y": URL_SAFE_NO_PAD.encode(&p384_point[49..97]),
            },
            {
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "ed",
                "x": URL_SAFE_NO_PAD.encode(ed_raw),
            }
        ]
    })
    .to_string();
    assert_eq!(parse_jwks_json(&asym_jwks, false).unwrap().len(), 3);

    let mut bad_y = p256_point[33..65].to_vec();
    bad_y[31] ^= 1;
    let off_curve_jwks = json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(&p256_point[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&bad_y),
        }]
    })
    .to_string();
    assert!(parse_jwks_json(&off_curve_jwks, false).is_err());

    let local_oct = json!({
        "keys": [{
            "kty": "oct",
            "alg": "HS256",
            "k": URL_SAFE_NO_PAD.encode(b"0123456789abcdef0123456789abcdef"),
        }]
    })
    .to_string();
    assert_eq!(parse_jwks_json(&local_oct, true).unwrap().len(), 1);
}

#[test]
fn jwt_algorithm_serde_uses_standard_jwa_names() {
    let cases = [
        (JwtAlgorithm::Hs256, "\"HS256\""),
        (JwtAlgorithm::Hs384, "\"HS384\""),
        (JwtAlgorithm::Hs512, "\"HS512\""),
        (JwtAlgorithm::Rs256, "\"RS256\""),
        (JwtAlgorithm::Rs384, "\"RS384\""),
        (JwtAlgorithm::Rs512, "\"RS512\""),
        (JwtAlgorithm::Ps256, "\"PS256\""),
        (JwtAlgorithm::Ps384, "\"PS384\""),
        (JwtAlgorithm::Ps512, "\"PS512\""),
        (JwtAlgorithm::Es256, "\"ES256\""),
        (JwtAlgorithm::Es384, "\"ES384\""),
        (JwtAlgorithm::EdDsa, "\"EdDSA\""),
    ];
    for (alg, encoded) in cases {
        assert_eq!(serde_json::to_string(&alg).unwrap(), encoded);
        assert_eq!(serde_json::from_str::<JwtAlgorithm>(encoded).unwrap(), alg);
    }
    assert!(serde_json::from_str::<JwtAlgorithm>("\"none\"").is_err());
    assert!(serde_json::from_str::<JwtAlgorithm>("\"Rs256\"").is_err());
}

#[tokio::test]
async fn kid_header_matches_only_single_unnamed_static_signer_when_opted_in() {
    let now_inst = Instant::now();
    let rsa1 = rsa_pair_from_b64(TEST_RSA_1_PKCS8_B64);
    let rsa2 = rsa_pair_from_b64(TEST_RSA_2_PKCS8_B64);
    let claims = json!({"sub": "alice", "exp": BASE_UNIX_TIME + 60});
    let tok_with_kid = sign_rsa(&rsa1, false, Some("idp-2026"), &claims);
    let tok_wrong_sig = sign_rsa(&rsa2, false, Some("idp-2026"), &claims);
    let tok_empty_kid = sign_rsa(&rsa1, false, Some(""), &claims);
    let tok_whitespace_kid = sign_rsa(&rsa1, false, Some("   "), &claims);
    let allow_rs256 = AlgorithmAllowlist::from_slice(&[JwtAlgorithm::Rs256]).unwrap();

    // ✅ Single unnamed static key with opt-in verifies tokens carrying a `kid` hint.
    let unnamed = parse_pem_public_key(TEST_RSA_1_SPKI_PEM, None, None).unwrap();
    let opt_in_set = Arc::new(
        KeySet::new(vec![unnamed.clone()])
            .unwrap()
            .with_single_unnamed_kid_hint(),
    );
    let opt_in_verifier = JwtVerifier::new(
        JwtValidationPolicy {
            allowlist: allow_rs256,
            issuers: Vec::new(),
            audiences: Vec::new(),
            clock_skew: DEFAULT_CLOCK_SKEW,
        },
        JwtKeySource::Static(opt_in_set),
    )
    .unwrap();
    assert_eq!(
        opt_in_verifier
            .verify_at(&tok_with_kid, BASE_UNIX_TIME, now_inst)
            .unwrap()
            .get("sub"),
        Some("alice")
    );
    assert_eq!(
        opt_in_verifier
            .verify_at(&tok_wrong_sig, BASE_UNIX_TIME, now_inst)
            .unwrap_err(),
        JwtVerifyError::InvalidSignature
    );
    for bad_kid_tok in [&tok_empty_kid, &tok_whitespace_kid] {
        assert_eq!(
            opt_in_verifier
                .verify_at(bad_kid_tok, BASE_UNIX_TIME, now_inst)
                .unwrap_err(),
            JwtVerifyError::MalformedToken("invalid header `kid`")
        );
    }

    // 🚫 Default `KeySet::new` (and `jwks_file` via `parse_jwks_json`) stays strict.
    let strict_verifier = verifier_with_keys(allow_rs256, vec![unnamed.clone()]);
    assert_eq!(
        strict_verifier
            .verify_at(&tok_with_kid, BASE_UNIX_TIME, now_inst)
            .unwrap_err(),
        JwtVerifyError::UnknownKey
    );

    // 🚫 Single named key MUST reject mismatched `kid` even when opt-in is set.
    let named = parse_pem_public_key(TEST_RSA_1_SPKI_PEM, Some("pinned-k1".into()), None).unwrap();
    let named_set = Arc::new(
        KeySet::new(vec![named])
            .unwrap()
            .with_single_unnamed_kid_hint(),
    );
    let named_verifier = JwtVerifier::new(
        JwtValidationPolicy {
            allowlist: allow_rs256,
            issuers: Vec::new(),
            audiences: Vec::new(),
            clock_skew: DEFAULT_CLOCK_SKEW,
        },
        JwtKeySource::Static(named_set),
    )
    .unwrap();
    assert_eq!(
        named_verifier
            .verify_at(&tok_with_kid, BASE_UNIX_TIME, now_inst)
            .unwrap_err(),
        JwtVerifyError::UnknownKey
    );
    let tok_matching_kid = sign_rsa(&rsa1, false, Some("pinned-k1"), &claims);
    assert_eq!(
        named_verifier
            .verify_at(&tok_matching_kid, BASE_UNIX_TIME, now_inst)
            .unwrap()
            .get("sub"),
        Some("alice")
    );

    // 🚫 Multi-key sets (unnamed+unnamed or named+unnamed) MUST reject unknown `kid`.
    let second_unnamed = parse_pem_public_key(&rsa_pkcs1_pem(&rsa2), None, None).unwrap();
    let second_named =
        parse_pem_public_key(&rsa_pkcs1_pem(&rsa2), Some("k2".into()), None).unwrap();
    for multi in [
        vec![unnamed.clone(), second_unnamed],
        vec![unnamed.clone(), second_named],
    ] {
        let multi_set = Arc::new(KeySet::new(multi).unwrap().with_single_unnamed_kid_hint());
        let multi_verifier = JwtVerifier::new(
            JwtValidationPolicy {
                allowlist: allow_rs256,
                issuers: Vec::new(),
                audiences: Vec::new(),
                clock_skew: DEFAULT_CLOCK_SKEW,
            },
            JwtKeySource::Static(multi_set),
        )
        .unwrap();
        assert_eq!(
            multi_verifier
                .verify_at(&tok_with_kid, BASE_UNIX_TIME, now_inst)
                .unwrap_err(),
            JwtVerifyError::UnknownKey
        );
    }

    // 🚫 Remote `jwks_url` holding a single unnamed key MUST still reject tokens carrying `kid`.
    let unnamed_jwk = json!({
        "keys": [{
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "n": rsa_jwk_value(&rsa1, "unused", "RS256")["n"],
            "e": rsa_jwk_value(&rsa1, "unused", "RS256")["e"],
        }]
    })
    .to_string();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut req_buf = [0u8; 1024];
        let _ = sock.read(&mut req_buf).await;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/jwk-set+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{unnamed_jwk}",
            unnamed_jwk.len()
        );
        let _ = sock.write_all(resp.as_bytes()).await;
    });
    let feed = Arc::new(
        JwksFeed::new(JwksFeedConfig::with_defaults(format!("http://{addr}/jwks.json")).unwrap())
            .unwrap(),
    );
    assert_eq!(feed.refresh_once().await.unwrap(), 1);
    server.await.unwrap();
    let jwks_verifier = JwtVerifier::new(
        JwtValidationPolicy {
            allowlist: allow_rs256,
            issuers: Vec::new(),
            audiences: Vec::new(),
            clock_skew: DEFAULT_CLOCK_SKEW,
        },
        JwtKeySource::Jwks(feed),
    )
    .unwrap();
    assert_eq!(
        jwks_verifier
            .verify_at(&tok_with_kid, BASE_UNIX_TIME, Instant::now())
            .unwrap_err(),
        JwtVerifyError::UnknownKey
    );
}
