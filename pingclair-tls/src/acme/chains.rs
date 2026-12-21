// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔗 RFC 8555 §7.4.2 alternate certificate chain retrieval and selection.
//!
//! Matches `certmagic v0.25.6` `ACMEIssuer.selectPreferredChain`
//! (`acmeissuer.go:547-614`):
//! - `Smallest`: fewest PEM bytes among valid chains (first-seen wins ties).
//! - `AnyCommonName`: outer loop over configured names, inner loop over chains,
//!   matching any certificate's issuer CN.
//! - `RootCommonName`: outer loop over configured names, inner loop over chains,
//!   matching the last certificate's issuer CN.
//! - Fallback: when no chain matches, logs a warning and returns the authority's
//!   default chain (index `0`).

use super::AcmeError;
use super::http::{AcmeHttpClient, https_origin_key, redact_url_userinfo};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hyper::body::Bytes;
use hyper::{StatusCode, Uri};
use instant_acme::AccountCredentials;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use std::collections::HashSet;
use x509_parser::prelude::{FromDer, X509Certificate, parse_x509_pem};

/// 🚦 Maximum number of alternate chains fetched for a single certificate order.
const MAX_ALTERNATE_CHAINS: usize = 8;

/// 🔁 Maximum `badNonce` retries while fetching one alternate chain.
const MAX_BAD_NONCE_RETRIES: usize = 3;

/// 🔗 Which certificate chain to prefer when an ACME authority offers alternates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainPreference {
    /// Select the chain with the fewest PEM bytes.
    Smallest,
    /// Select the first chain containing any issuer with one of these common names.
    AnyCommonName(Vec<String>),
    /// Select the first chain whose final certificate's issuer has one of these common names.
    RootCommonName(Vec<String>),
}

/// 📜 One downloaded certificate chain paired with its ACME resource URL.
#[derive(Debug, Clone)]
pub(super) struct FetchedChain {
    pub(super) url: String,
    pub(super) pem: String,
}

/// 🔎 Extracts safe, deduplicated, same-HTTPS-origin `rel="alternate"` URLs
/// from RFC 8288 `Link` header values.
pub(super) fn parse_alternate_links(cert_url: &str, link_headers: &[String]) -> Vec<String> {
    let Ok(base_uri) = cert_url.parse::<Uri>() else {
        return Vec::new();
    };
    let Some(base_origin) = https_origin_key(&base_uri) else {
        return Vec::new();
    };

    let mut seen = HashSet::new();
    seen.insert(canonical_url_dedup_key(&base_uri, &base_origin));
    let mut alternates = Vec::new();

    for header in link_headers {
        for entry in split_link_values(header) {
            let Some((raw_target, params)) = parse_link_entry(entry) else {
                continue;
            };
            if !has_rel_alternate(params) {
                continue;
            }
            let Some(resolved) = resolve_same_origin_https(&base_uri, &base_origin, raw_target)
            else {
                tracing::warn!(
                    cert_url = %redact_url_userinfo(cert_url),
                    link = %redact_url_userinfo(raw_target),
                    "⚠️ Ignoring ACME alternate chain link outside certificate authority HTTPS origin"
                );
                continue;
            };
            let Ok(resolved_uri) = resolved.parse::<Uri>() else {
                continue;
            };
            if seen.insert(canonical_url_dedup_key(&resolved_uri, &base_origin)) {
                alternates.push(resolved);
                if alternates.len() >= MAX_ALTERNATE_CHAINS {
                    return alternates;
                }
            }
        }
    }

    alternates
}

/// 🧭 Produces a canonical deduplication key ignoring host casing and explicit `:443`.
fn canonical_url_dedup_key(uri: &Uri, origin: &(String, u16)) -> String {
    let path_and_query = uri.path_and_query().map_or("/", |pq| pq.as_str());
    format!("https://{}:{}{}", origin.0, origin.1, path_and_query)
}

/// ✂️ Splits a comma-separated `Link` header value while respecting quoted strings
/// and angle-bracketed URI references.
fn split_link_values(header: &str) -> Vec<&str> {
    let mut values = Vec::new();
    let mut start = 0usize;
    let mut in_angles = false;
    let mut in_quotes = false;
    let mut escaped = false;

    for (idx, ch) in header.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        match ch {
            '<' => in_angles = true,
            '>' => in_angles = false,
            '"' if !in_angles => in_quotes = true,
            ',' if !in_angles => {
                let piece = header[start..idx].trim();
                if !piece.is_empty() {
                    values.push(piece);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = header[start..].trim();
    if !tail.is_empty() {
        values.push(tail);
    }
    values
}

/// 🧩 Parses `<target>; param1=...; param2=...` into `(target, params_slice)`.
fn parse_link_entry(entry: &str) -> Option<(&str, &str)> {
    let trimmed = entry.trim();
    let rest = trimmed.strip_prefix('<')?;
    let end = rest.find('>')?;
    let target = rest[..end].trim();
    if target.is_empty() {
        return None;
    }
    Some((target, rest[end + 1..].trim()))
}

/// 🏷️ Returns true when a `Link` entry carries a `rel` parameter containing
/// the space-delimited token `alternate` (ASCII case-insensitive).
fn has_rel_alternate(params: &str) -> bool {
    let mut cursor = params;
    while !cursor.is_empty() {
        cursor = cursor.trim_start_matches([' ', '\t', ';']);
        if cursor.is_empty() {
            break;
        }
        // 🧩 Stop at `;` before `=` so valueless flag parameters (e.g.
        // `; crossorigin; rel="alternate"`) do not swallow the next parameter.
        let semi_pos = cursor.find(';');
        let eq_pos = cursor.find('=');
        let Some(eq) = eq_pos.filter(|eq| semi_pos.is_none_or(|semi| *eq < semi)) else {
            cursor = semi_pos.map_or("", |semi| &cursor[semi + 1..]);
            continue;
        };
        let key = cursor[..eq].trim();
        let after_eq = cursor[eq + 1..].trim_start();
        let (value, rest) = if let Some(quoted) = after_eq.strip_prefix('"') {
            let mut end = None;
            let mut escaped = false;
            for (idx, ch) in quoted.char_indices() {
                if escaped {
                    escaped = false;
                    continue;
                }
                if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    end = Some(idx);
                    break;
                }
            }
            let Some(close) = end else {
                break;
            };
            (&quoted[..close], &quoted[close + 1..])
        } else {
            let stop = after_eq.find(';').unwrap_or(after_eq.len());
            (after_eq[..stop].trim(), &after_eq[stop..])
        };

        if key.eq_ignore_ascii_case("rel")
            && value
                .split_ascii_whitespace()
                .any(|token| token.eq_ignore_ascii_case("alternate"))
        {
            return true;
        }
        cursor = rest;
    }
    false
}

/// 🛡️ Resolves `raw_target` relative to `base_uri` (RFC 3986 §5.2) and enforces
/// that the result is strictly HTTPS on the exact same origin (host and
/// effective port) without embedded userinfo credentials.
fn resolve_same_origin_https(
    base_uri: &Uri,
    base_origin: &(String, u16),
    raw_target: &str,
) -> Option<String> {
    if raw_target
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\0')
    {
        return None;
    }
    // Strip any fragment component before resolution; HTTP requests never send it.
    let target = raw_target.split('#').next().unwrap_or(raw_target);
    if target.is_empty() {
        return None;
    }

    let candidate = if target.contains("://") {
        target.to_string()
    } else if target.starts_with("//") {
        format!("https:{target}")
    } else if target.starts_with('?') {
        let authority = base_uri.authority()?;
        format!(
            "https://{}{}{}",
            authority.as_str(),
            base_uri.path(),
            target
        )
    } else if target.starts_with('/') {
        let authority = base_uri.authority()?;
        format!("https://{}{}", authority.as_str(), target)
    } else {
        let authority = base_uri.authority()?;
        let base_path = base_uri.path();
        let prefix = match base_path.rfind('/') {
            Some(idx) => &base_path[..=idx],
            None => "/",
        };
        format!("https://{}{}{}", authority.as_str(), prefix, target)
    };

    let parsed = candidate.parse::<Uri>().ok()?;
    let origin = https_origin_key(&parsed)?;
    if &origin != base_origin {
        return None;
    }
    let normalized_path = remove_dot_segments(parsed.path());
    let query_suffix = parsed.query().map(|q| format!("?{q}")).unwrap_or_default();
    let authority = parsed.authority()?;
    Some(format!(
        "https://{}{}{}",
        authority.as_str(),
        normalized_path,
        query_suffix
    ))
}

/// 🧭 Normalizes `.` and `..` path segments per RFC 3986 §5.2.4.
fn remove_dot_segments(path: &str) -> String {
    let mut output: Vec<&str> = Vec::new();
    let ends_with_slash = path.ends_with('/');
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                output.pop();
            }
            normal => output.push(normal),
        }
    }
    let mut result = format!("/{}", output.join("/"));
    if ends_with_slash && !result.ends_with('/') {
        result.push('/');
    }
    result
}

/// 📥 Downloads alternate certificate chains via authenticated RFC 8555 §6.3
/// `POST-as-GET`. Failures on individual alternate URLs log a warning and skip
/// that candidate so the primary default chain remains usable.
pub(super) async fn fetch_alternate_chains(
    http: &AcmeHttpClient,
    credentials: &AccountCredentials,
    account_url: &str,
    initial_nonce: Option<String>,
    alternate_urls: &[String],
) -> Vec<FetchedChain> {
    let mut fetched = Vec::new();
    if alternate_urls.is_empty() {
        return fetched;
    }

    let rng = SystemRandom::new();
    let key_pair = match EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        credentials.private_key().secret_pkcs8_der(),
        &rng,
    ) {
        Ok(pair) => pair,
        Err(error) => {
            tracing::warn!(
                %error,
                "⚠️ Cannot parse ACME account key for alternate chain downloads; using default chain"
            );
            return fetched;
        }
    };

    let mut nonce = initial_nonce;
    for alt_url in alternate_urls {
        match fetch_one_alternate(http, &key_pair, &rng, account_url, &mut nonce, alt_url).await {
            Ok(chain) => fetched.push(chain),
            Err(error) => {
                tracing::warn!(
                    url = %alt_url,
                    %error,
                    "⚠️ Failed to download ACME alternate chain; skipping candidate"
                );
            }
        }
    }
    fetched
}

/// 📥 Executes one RFC 8555 §6.3 `POST-as-GET` with bounded `badNonce` retries.
async fn fetch_one_alternate(
    http: &AcmeHttpClient,
    key_pair: &EcdsaKeyPair,
    rng: &SystemRandom,
    account_url: &str,
    nonce: &mut Option<String>,
    url: &str,
) -> Result<FetchedChain, AcmeError> {
    for attempt in 0..=MAX_BAD_NONCE_RETRIES {
        let current_nonce = match nonce.take() {
            Some(value) => value,
            None => {
                let new_nonce_url = http.new_nonce_url().ok_or_else(|| {
                    AcmeError::CertGeneration(
                        "missing ACME directory newNonce URL for alternate chain download".into(),
                    )
                })?;
                http.head_nonce(&new_nonce_url).await?
            }
        };

        let body = sign_post_as_get(key_pair, rng, account_url, &current_nonce, url)?;
        let (status, headers, bytes) = http.post_jose(url, body).await?;
        *nonce = headers
            .get("replay-nonce")
            .and_then(|value| value.to_str().ok().map(str::to_owned));

        if status == StatusCode::BAD_REQUEST
            && attempt < MAX_BAD_NONCE_RETRIES
            && let Ok(problem) = serde_json::from_slice::<serde_json::Value>(&bytes)
            && problem.get("type").and_then(|v| v.as_str())
                == Some("urn:ietf:params:acme:error:badNonce")
        {
            continue;
        }
        if !status.is_success() {
            return Err(AcmeError::CertGeneration(format!(
                "alternate chain endpoint returned HTTP {status}"
            )));
        }
        let pem = String::from_utf8(bytes.to_vec()).map_err(|_| {
            AcmeError::CertGeneration("alternate chain response was not valid UTF-8 PEM".into())
        })?;
        if parse_chain_issuer_cns(&pem).is_empty() {
            return Err(AcmeError::CertGeneration(
                "alternate chain response contained no valid X.509 certificates".into(),
            ));
        }
        return Ok(FetchedChain {
            url: url.to_string(),
            pem,
        });
    }
    Err(AcmeError::CertGeneration(
        "exhausted badNonce retries fetching alternate chain".into(),
    ))
}

/// ✍️ Builds a flattened RFC 8555 §6.3 JWS `POST-as-GET` body signed with ES256.
fn sign_post_as_get(
    key_pair: &EcdsaKeyPair,
    rng: &SystemRandom,
    account_url: &str,
    nonce: &str,
    url: &str,
) -> Result<Bytes, AcmeError> {
    let protected_json = serde_json::json!({
        "alg": "ES256",
        "kid": account_url,
        "nonce": nonce,
        "url": url,
    });
    let protected_b64 =
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&protected_json).map_err(|error| {
            AcmeError::CertGeneration(format!("JWS header encode failed: {error}"))
        })?);
    let signing_input = format!("{protected_b64}.");
    let signature = key_pair
        .sign(rng, signing_input.as_bytes())
        .map_err(|_| AcmeError::CertGeneration("ES256 JWS signing failed".into()))?;
    let signature_b64 = URL_SAFE_NO_PAD.encode(signature.as_ref());
    let envelope = serde_json::json!({
        "protected": protected_b64,
        "payload": "",
        "signature": signature_b64,
    });
    serde_json::to_vec(&envelope)
        .map(Bytes::from)
        .map_err(|error| AcmeError::CertGeneration(format!("JWS envelope encode failed: {error}")))
}

/// 🔗 Picks the preferred chain index using `certmagic v0.25.6`
/// `ACMEIssuer.selectPreferredChain` semantics (`acmeissuer.go:547-614`).
pub(super) fn select_preferred_chain(
    chains: &[FetchedChain],
    preference: &ChainPreference,
) -> usize {
    if chains.len() <= 1 {
        if matches!(
            preference,
            ChainPreference::AnyCommonName(_) | ChainPreference::RootCommonName(_)
        ) {
            tracing::debug!("🔗 Only one certificate chain offered; selecting default chain");
        }
        return 0;
    }

    let parsed: Vec<Vec<Vec<String>>> = chains
        .iter()
        .map(|chain| parse_chain_issuer_cns(&chain.pem))
        .collect();

    match preference {
        ChainPreference::Smallest => chains
            .iter()
            .enumerate()
            .filter(|(idx, _)| !parsed[*idx].is_empty())
            .min_by_key(|(_, chain)| chain.pem.len())
            .map_or(0, |(idx, _)| idx),
        ChainPreference::AnyCommonName(wanted_names) => {
            for wanted in wanted_names {
                for (idx, cert_issuers) in parsed.iter().enumerate() {
                    if cert_issuers
                        .iter()
                        .any(|cns| cns.iter().any(|cn| cn == wanted))
                    {
                        tracing::debug!(
                            preference = %wanted,
                            chain = idx,
                            "🔗 Selected preferred certificate chain by issuer common name"
                        );
                        return idx;
                    }
                }
            }
            tracing::warn!(
                "🔗 No offered certificate chain matched preferred_chains any_common_name; using default chain"
            );
            0
        }
        ChainPreference::RootCommonName(wanted_names) => {
            for wanted in wanted_names {
                for (idx, cert_issuers) in parsed.iter().enumerate() {
                    if cert_issuers
                        .last()
                        .is_some_and(|cns| cns.iter().any(|cn| cn == wanted))
                    {
                        tracing::debug!(
                            preference = %wanted,
                            chain = idx,
                            "🔗 Selected preferred certificate chain by root common name"
                        );
                        return idx;
                    }
                }
            }
            tracing::warn!(
                "🔗 No offered certificate chain matched preferred_chains root_common_name; using default chain"
            );
            0
        }
    }
}

/// 📜 Parses every PEM `CERTIFICATE` block in `pem` and collects each
/// certificate's issuer CNs. Fails closed (returns empty) if non-whitespace
/// trailing bytes fail to parse as valid X.509 certificates.
fn parse_chain_issuer_cns(pem: &str) -> Vec<Vec<String>> {
    let mut issuers = Vec::new();
    let mut remaining = pem.as_bytes();
    while !remaining.is_empty() {
        let trimmed = remaining.trim_ascii_start();
        if trimmed.is_empty() {
            break;
        }
        let Ok((rest, block)) = parse_x509_pem(trimmed) else {
            return Vec::new();
        };
        remaining = rest;
        if block.label != "CERTIFICATE" {
            return Vec::new();
        }
        let Ok((_, cert)) = X509Certificate::from_der(&block.contents) else {
            return Vec::new();
        };
        let cns = cert
            .issuer()
            .iter_common_name()
            .filter_map(|attr| attr.as_str().ok().map(str::to_owned))
            .collect();
        issuers.push(cns);
    }
    issuers
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    };

    fn make_ca(cn: &str) -> (rcgen::Certificate, KeyPair) {
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert, key)
    }

    fn make_intermediate(cn: &str, signer: &Issuer<'_, &KeyPair>) -> (rcgen::Certificate, KeyPair) {
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, signer).unwrap();
        (cert, key)
    }

    fn make_leaf(host: &str, signer: &Issuer<'_, &KeyPair>) -> String {
        let params = CertificateParams::new(vec![host.to_string()]).unwrap();
        let key = KeyPair::generate().unwrap();
        params.signed_by(&key, signer).unwrap().pem()
    }

    /// 🔎 RFC 8288 parsing handles multiple values, case-insensitive `rel`,
    /// relative URLs, deduplication, and refuses cross-origin or plaintext links.
    #[test]
    fn parse_alternate_links_enforces_same_https_origin() {
        let base = "https://acme.sandbox.test:8443/cert/1";
        let headers = vec![
            r#"</cert/1/alt/a>;rel="alternate", <https://acme.sandbox.test:8443/cert/1/alt/b>; crossorigin; rel="up ALTERNATE""#.to_string(),
            r#"<https://ACME.SANDBOX.TEST:8443/cert/1>; rel="alternate""#.to_string(),
            r#"<alt/c>; rel=alternate"#.to_string(),
            r#"<https://acme.sandbox.test:8443/cert/1/../alt/d>; rel="alternate""#.to_string(),
            r#"<?alt=1>; rel="alternate""#.to_string(),
            r#"<https://evil.sandbox.test:8443/cert/1/alt/x>; rel="alternate""#.to_string(),
            r#"<http://acme.sandbox.test:8443/cert/1/alt/y>; rel="alternate""#.to_string(),
            r#"<https://user:pass@acme.sandbox.test:8443/cert/1/alt/z>; rel="alternate""#.to_string(),
            r#"<https://acme.sandbox.test:8443/directory>; rel="index""#.to_string(),
        ];

        assert_eq!(
            parse_alternate_links(base, &headers),
            vec![
                "https://acme.sandbox.test:8443/cert/1/alt/a",
                "https://acme.sandbox.test:8443/cert/1/alt/b",
                "https://acme.sandbox.test:8443/cert/alt/c",
                "https://acme.sandbox.test:8443/cert/alt/d",
                "https://acme.sandbox.test:8443/cert/1?alt=1",
            ]
        );
        assert_eq!(
            redact_url_userinfo("https://user:pass@evil.test:8443/alt"),
            "https://<redacted>@evil.test:8443/alt"
        );
    }

    /// 🔗 `select_preferred_chain` follows `certmagic v0.25.6` rules across
    /// `Smallest`, `AnyCommonName`, `RootCommonName`, and unmatched fallback.
    #[test]
    fn select_preferred_chain_matches_certmagic_semantics() {
        let (root_a, root_a_key) = make_ca("Root A");
        let root_a_issuer = Issuer::new(
            {
                let mut p = CertificateParams::default();
                p.distinguished_name = DistinguishedName::new();
                p.distinguished_name.push(DnType::CommonName, "Root A");
                p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
                p
            },
            &root_a_key,
        );
        let (root_b, root_b_key) = make_ca("Root B");
        let root_b_issuer = Issuer::new(
            {
                let mut p = CertificateParams::default();
                p.distinguished_name = DistinguishedName::new();
                p.distinguished_name.push(DnType::CommonName, "Root B");
                p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
                p
            },
            &root_b_key,
        );
        let (int_a, int_a_key) = make_intermediate("Int A", &root_a_issuer);
        let int_a_issuer = Issuer::new(
            {
                let mut p = CertificateParams::default();
                p.distinguished_name = DistinguishedName::new();
                p.distinguished_name.push(DnType::CommonName, "Int A");
                p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
                p
            },
            &int_a_key,
        );
        let (int_b, int_b_key) = make_intermediate("Int B", &root_b_issuer);
        let int_b_issuer = Issuer::new(
            {
                let mut p = CertificateParams::default();
                p.distinguished_name = DistinguishedName::new();
                p.distinguished_name.push(DnType::CommonName, "Int B");
                p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
                p
            },
            &int_b_key,
        );
        let leaf_a = make_leaf("example.test", &int_a_issuer);
        let leaf_b = make_leaf("example.test", &int_b_issuer);

        let long_chain = format!("{leaf_a}{}{}", int_a.pem(), root_a.pem());
        let short_chain = format!("{leaf_b}{}", int_b.pem());
        assert!(short_chain.len() < long_chain.len());

        let chains = vec![
            FetchedChain {
                url: "https://acme.test/cert/0".into(),
                pem: long_chain,
            },
            FetchedChain {
                url: "https://acme.test/cert/1".into(),
                pem: short_chain,
            },
        ];

        assert_eq!(
            select_preferred_chain(&chains, &ChainPreference::Smallest),
            1
        );
        assert_eq!(
            select_preferred_chain(
                &chains,
                &ChainPreference::RootCommonName(vec!["Missing".into(), "Root B".into()])
            ),
            1
        );
        assert_eq!(
            select_preferred_chain(
                &chains,
                &ChainPreference::AnyCommonName(vec!["Int B".into(), "Int A".into()])
            ),
            1
        );
        assert_eq!(
            select_preferred_chain(
                &chains,
                &ChainPreference::RootCommonName(vec!["No Such Root".into()])
            ),
            0
        );
        let _ = (root_a, root_b);
    }
}
