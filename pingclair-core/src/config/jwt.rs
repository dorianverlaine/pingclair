// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔐 Shared configuration validation and verifier assembly for the `jwt` handler.
//!
//! Both `pingclair-config` (compile-time validation for Pingclairfiles and JSON)
//! and `pingclair-proxy` (`ProxyState` initialization) call [`build_jwt_verifier_spec`]
//! so static key loading, algorithm allowlist rules, and `jwks_url` policy
//! cannot drift apart between load-time checks and the proxy runtime.

use std::sync::Arc;
use std::time::Duration;

use http::header::HeaderName;
use pingclair_tls::jwt::{
    AlgorithmAllowlist, JwksFeed, JwksFeedConfig, JwtValidationPolicy, KeySet, VerificationKey,
    decode_hmac_secret_base64, parse_jwks_json, parse_pem_public_key,
};

use super::{JwtConfig, SecretString};

/// 🔐 Prevalidated inputs ready to instantiate a `JwtVerifier` in `ProxyState`.
#[derive(Debug)]
pub struct CompiledJwtSpec {
    pub header_name: HeaderName,
    pub is_authorization_header: bool,
    pub policy: JwtValidationPolicy,
    pub jwks_feed: Option<JwksFeedConfig>,
    pub static_keys: Option<Arc<KeySet>>,
}

/// 🛡️ Validates a [`JwtConfig`], loads any static PEM/JWKS/HMAC keys, and
/// produces the canonical inputs needed by both the compiler and runtime.
pub fn build_jwt_verifier_spec(config: &JwtConfig) -> Result<CompiledJwtSpec, String> {
    let header_raw = config.from_header.trim();
    if header_raw.is_empty() {
        return Err("`jwt` `from_header` must not be empty".to_string());
    }
    let header_name = HeaderName::from_bytes(header_raw.as_bytes())
        .map_err(|_| format!("invalid HTTP header name `{header_raw}` in `jwt` `from_header`"))?;
    let is_authorization_header = header_name == http::header::AUTHORIZATION;

    let has_jwks_url = config
        .jwks_url
        .as_deref()
        .is_some_and(|u| !u.trim().is_empty());
    if let Some(url) = &config.jwks_url
        && url.trim().is_empty()
    {
        return Err("`jwt` `jwks_url` must not be empty".to_string());
    }
    if let Some(path) = &config.jwks_file
        && path.trim().is_empty()
    {
        return Err("`jwt` `jwks_file` must not be empty".to_string());
    }
    let has_static = config.jwks_file.is_some() || !config.signers.is_empty();

    if !has_jwks_url && !has_static {
        return Err(
            "`jwt` requires either `jwks_url` or static verification keys (`jwks_file`, `public_key`, `public_key_file`, or `secret`)"
                .to_string(),
        );
    }
    if has_jwks_url && has_static {
        return Err(
            "`jwt` cannot combine `jwks_url` with static verification keys; choose either a remote JWKS endpoint or static keys"
                .to_string(),
        );
    }

    let clock_skew = Duration::from_millis(config.clock_skew_ms);

    if let Some(url) = &config.jwks_url {
        let feed_cfg = JwksFeedConfig::new(
            url,
            Duration::from_millis(config.jwks_refresh_interval_ms),
            Duration::from_millis(config.jwks_timeout_ms),
            Duration::from_millis(config.jwks_max_staleness_ms),
        )?;
        // 🛡️ Validate HTTP client initialization and URL safety at compile time.
        let _ = JwksFeed::new(feed_cfg.clone())?;

        let allowlist = if config.algorithms.is_empty() {
            AlgorithmAllowlist::all_asymmetric()
        } else {
            AlgorithmAllowlist::from_slice(&config.algorithms)?
        };
        if allowlist.is_symmetric() {
            return Err(
                "remote JWKS endpoints cannot verify symmetric (`HS*`) JWT algorithms".to_string(),
            );
        }

        let policy = JwtValidationPolicy {
            allowlist,
            issuers: config.issuers.clone(),
            audiences: config.audiences.clone(),
            clock_skew,
        };
        policy.validate()?;

        return Ok(CompiledJwtSpec {
            header_name,
            is_authorization_header,
            policy,
            jwks_feed: Some(feed_cfg),
            static_keys: None,
        });
    }

    let mut keys: Vec<VerificationKey> = Vec::new();
    if let Some(path) = &config.jwks_file {
        let contents = std::fs::read_to_string(path.trim())
            .map_err(|error| format!("failed to read `jwt` `jwks_file` `{path}`: {error}"))?;
        let parsed = parse_jwks_json(&contents, true)?;
        keys.extend(parsed.into_keys());
    }

    for (index, signer) in config.signers.iter().enumerate() {
        let source_count = usize::from(signer.pem.is_some())
            + usize::from(signer.pem_file.is_some())
            + usize::from(signer.secret_base64.is_some());
        if source_count != 1 {
            return Err(format!(
                "`jwt` signer #{index} must set exactly one of `pem`, `pem_file`, or `secret_base64`"
            ));
        }

        if let Some(pem) = &signer.pem {
            keys.push(parse_pem_public_key(pem, signer.kid.clone(), signer.alg)?);
        } else if let Some(path) = &signer.pem_file {
            if path.trim().is_empty() {
                return Err(format!(
                    "`jwt` signer #{index} `pem_file` must not be empty"
                ));
            }
            let contents = std::fs::read_to_string(path.trim()).map_err(|error| {
                format!("failed to read `jwt` `public_key_file` `{path}`: {error}")
            })?;
            keys.push(parse_pem_public_key(
                &contents,
                signer.kid.clone(),
                signer.alg,
            )?);
        } else if let Some(secret) = &signer.secret_base64 {
            let alg = signer.alg.ok_or_else(|| {
                format!(
                    "`jwt` signer #{index} with `secret_base64` must specify a symmetric algorithm (`HS256`, `HS384`, or `HS512`)"
                )
            })?;
            if !alg.is_symmetric() {
                return Err(format!(
                    "`jwt` signer #{index} with `secret_base64` cannot use asymmetric algorithm `{}`",
                    alg.as_str()
                ));
            }
            if secret.expose() == SecretString::REDACTED {
                return Err(format!(
                    "a secret is the placeholder `{}` from a masked /config export; put the real value back before loading this document",
                    SecretString::REDACTED
                ));
            }
            let raw_secret = decode_hmac_secret_base64(secret.expose())?;
            keys.push(VerificationKey::from_hmac_secret(
                alg,
                &raw_secret,
                signer.kid.clone(),
            )?);
        }
    }

    let mut key_set = KeySet::new(keys)?;
    if config.jwks_file.is_none() && config.signers.len() == 1 {
        key_set = key_set.with_single_unnamed_kid_hint();
    }
    let key_set = Arc::new(key_set);
    let allowlist = if config.algorithms.is_empty() {
        AlgorithmAllowlist::infer_from_key_set(&key_set)?
    } else {
        AlgorithmAllowlist::from_slice(&config.algorithms)?
    };
    let policy = JwtValidationPolicy {
        allowlist,
        issuers: config.issuers.clone(),
        audiences: config.audiences.clone(),
        clock_skew,
    };
    policy.validate()?;
    key_set.validate_compatible_with(allowlist)?;

    Ok(CompiledJwtSpec {
        header_name,
        is_authorization_header,
        policy,
        jwks_feed: None,
        static_keys: Some(key_set),
    })
}

#[cfg(test)]
mod tests {
    use super::super::{JwtAlgorithm, JwtConfig, JwtSignerConfig};
    use super::build_jwt_verifier_spec;
    use pingclair_tls::jwt::{JwtKeySource, JwtVerifier, JwtVerifyError};
    use std::time::Instant;

    #[test]
    fn jwt_config_debug_masks_jwks_url_query_tokens() {
        let cfg = JwtConfig {
            jwks_url: Some(
                "https://id.example.com/.well-known/jwks.json?token=super-secret".into(),
            ),
            ..JwtConfig::default()
        };
        let debug = format!("{cfg:?}");
        assert!(
            !debug.contains("super-secret"),
            "Debug leaked query: {debug}"
        );
        assert!(debug.contains("https://id.example.com/.well-known/jwks.json"));
    }

    #[test]
    fn build_jwt_verifier_spec_scopes_kid_hint_to_single_unnamed_static_signer() {
        const ED25519_PUB_PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
            MCowBQYDK2VwAyEAsSZYidoAD4UcU7U1HKUrYCmnu6Sf95r1xl661rk2beY=\n\
            -----END PUBLIC KEY-----";
        const ED25519_TOKEN_WITH_KID: &str = "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCIsImtpZCI6ImlkcC0yMDI2In0.eyJzdWIiOiJib2IiLCJleHAiOjQxMDI0NDQ4MDB9.ZTVANqZ35a6Rba83RFGpUpRRcuN76-annEkBBiWJBXcmzAA5pGictFf9zn8MoCyOYASJQd9KcWozHbw_vf5iDw";
        const HS256_TOKEN_WITH_KID: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImlkcC0yMDI2In0.eyJzdWIiOiJhbGljZSIsImV4cCI6NDEwMjQ0NDgwMH0.PBrVSE9Fh9XFl8yQht2Pjxi1MPIub2znIuMuwmX_R4k";

        let dir = tempfile::tempdir().expect("tempdir");
        let pem_path = dir.path().join("signer.pem");
        std::fs::write(&pem_path, ED25519_PUB_PEM).expect("write pem");
        let jwks_path = dir.path().join("jwks.json");
        // Single unnamed oct key (`0123456789abcdef0123456789abcdef` in base64url).
        std::fs::write(
            &jwks_path,
            r#"{"keys":[{"kty":"oct","alg":"HS256","k":"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"}]}"#,
        )
        .expect("write jwks");

        let verifier_for = |cfg: JwtConfig| {
            let spec = build_jwt_verifier_spec(&cfg).expect("build spec");
            JwtVerifier::new(
                spec.policy,
                JwtKeySource::Static(spec.static_keys.expect("static keys")),
            )
            .expect("verifier")
        };

        // ✅ Single unnamed `public_key_file` accepts a token carrying a `kid` hint.
        let single_unnamed = verifier_for(JwtConfig {
            algorithms: vec![JwtAlgorithm::EdDsa],
            signers: vec![JwtSignerConfig {
                pem_file: Some(pem_path.to_string_lossy().into_owned()),
                ..JwtSignerConfig::default()
            }],
            ..JwtConfig::default()
        });
        assert_eq!(
            single_unnamed
                .verify_at(ED25519_TOKEN_WITH_KID, 1_700_000_000, Instant::now())
                .unwrap()
                .get("sub"),
            Some("bob")
        );

        // 🚫 Single named `public_key_file` rejects mismatched `kid`.
        let single_named = verifier_for(JwtConfig {
            algorithms: vec![JwtAlgorithm::EdDsa],
            signers: vec![JwtSignerConfig {
                pem_file: Some(pem_path.to_string_lossy().into_owned()),
                kid: Some("pinned".to_string()),
                ..JwtSignerConfig::default()
            }],
            ..JwtConfig::default()
        });
        assert_eq!(
            single_named
                .verify_at(ED25519_TOKEN_WITH_KID, 1_700_000_000, Instant::now())
                .unwrap_err(),
            JwtVerifyError::UnknownKey
        );

        // 🚫 Multiple unnamed `public_key_file` entries reject any `kid`.
        let multi = verifier_for(JwtConfig {
            algorithms: vec![JwtAlgorithm::EdDsa],
            signers: vec![
                JwtSignerConfig {
                    pem_file: Some(pem_path.to_string_lossy().into_owned()),
                    ..JwtSignerConfig::default()
                },
                JwtSignerConfig {
                    pem_file: Some(pem_path.to_string_lossy().into_owned()),
                    ..JwtSignerConfig::default()
                },
            ],
            ..JwtConfig::default()
        });
        assert_eq!(
            multi
                .verify_at(ED25519_TOKEN_WITH_KID, 1_700_000_000, Instant::now())
                .unwrap_err(),
            JwtVerifyError::UnknownKey
        );

        // 🚫 `jwks_file` stays strict even when it holds a single unnamed key.
        let jwks_file = verifier_for(JwtConfig {
            jwks_file: Some(jwks_path.to_string_lossy().into_owned()),
            algorithms: vec![JwtAlgorithm::Hs256],
            ..JwtConfig::default()
        });
        assert_eq!(
            jwks_file
                .verify_at(HS256_TOKEN_WITH_KID, 1_700_000_000, Instant::now())
                .unwrap_err(),
            JwtVerifyError::UnknownKey
        );

        // ✅ Single unnamed HMAC `secret` accepts matching-alg token with `kid`,
        // and rejects wrong-algorithm or wrong-secret tokens carrying `kid`.
        const HS256_WRONG_SECRET_WITH_KID: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImlkcC0yMDI2In0.eyJzdWIiOiJhbGljZSIsImV4cCI6NDEwMjQ0NDgwMH0.msGJ7gNK7H3W-UVhGlVsFf6YVI-dKJG-DJOp65-5mrg";
        const HS384_TOKEN_WITH_KID: &str = "eyJhbGciOiJIUzM4NCIsInR5cCI6IkpXVCIsImtpZCI6ImlkcC0yMDI2In0.eyJzdWIiOiJhbGljZSIsImV4cCI6NDEwMjQ0NDgwMH0._x1ihJU4nqZo-5GQRKQlJzBVXWsqPlMsbpqgp58RiU-pih-TNK4mYsuTwBjHbRL4";

        let single_hmac = verifier_for(JwtConfig {
            signers: vec![JwtSignerConfig {
                alg: Some(JwtAlgorithm::Hs256),
                secret_base64: Some("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=".into()),
                ..JwtSignerConfig::default()
            }],
            ..JwtConfig::default()
        });
        assert_eq!(
            single_hmac
                .verify_at(HS256_TOKEN_WITH_KID, 1_700_000_000, Instant::now())
                .unwrap()
                .get("sub"),
            Some("alice")
        );
        assert_eq!(
            single_hmac
                .verify_at(HS384_TOKEN_WITH_KID, 1_700_000_000, Instant::now())
                .unwrap_err(),
            JwtVerifyError::DisallowedAlgorithm
        );
        assert_eq!(
            single_hmac
                .verify_at(HS256_WRONG_SECRET_WITH_KID, 1_700_000_000, Instant::now())
                .unwrap_err(),
            JwtVerifyError::InvalidSignature
        );

        let single_hmac_wide_allowlist = verifier_for(JwtConfig {
            algorithms: vec![JwtAlgorithm::Hs256, JwtAlgorithm::Hs384],
            signers: vec![JwtSignerConfig {
                alg: Some(JwtAlgorithm::Hs256),
                secret_base64: Some("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=".into()),
                ..JwtSignerConfig::default()
            }],
            ..JwtConfig::default()
        });
        assert_eq!(
            single_hmac_wide_allowlist
                .verify_at(HS384_TOKEN_WITH_KID, 1_700_000_000, Instant::now())
                .unwrap_err(),
            JwtVerifyError::UnknownKey
        );
    }
}
