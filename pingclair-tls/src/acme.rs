// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! ACME Protocol Client
//!
//! 🔐 Provides automatic certificate issuance and renewal via Let's Encrypt (or compatible ACME providers).
//! Encapsulates the complexity of the ACME RFC 8555 state machine:
//! - Account registration (keyed per directory)
//! - Order creation
//! - Challenge solving (HTTP-01 / DNS-01)
//! - Certificate finalization, alternate-chain selection, and download.

pub(crate) mod ari;
mod chains;
mod http;
mod tls_alpn;

pub use ari::{
    AriResponse, AriWindow, DEFAULT_RETRY_AFTER, MAX_RETRY_AFTER, MIN_RETRY_AFTER,
    clamp_retry_after, parse_retry_after_header, sanitize_explanation_url, select_renewal_time,
};
pub use chains::ChainPreference;
pub use http::load_trust_roots;
pub use tls_alpn::{
    ACME_IDENTIFIER_OID, ACME_TLS_ALPN_PROTO, TlsAlpnChallengeHandler,
    alpn_extension_offers_acme_tls, alpn_list_offers_acme_tls, find_alpn_protocol,
    generate_tls_alpn_cert, is_wildcard_domain,
};

use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType as AcmeChallengeType,
    ExternalAccountKey, Identifier, NewAccount, NewOrder, OrderStatus,
};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use thiserror::Error;
use x509_parser::prelude::*;

// MARK: - Constants

/// ACME Directory URLs for Let's Encrypt.
pub mod directory {
    /// 🏭 Let's Encrypt Production - Trusted certificates.
    pub const LETS_ENCRYPT_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";

    /// 🧪 Let's Encrypt Staging - Testing only (untrusted root).
    pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
}

// MARK: - Errors

/// Errors that can occur during ACME operations.
#[derive(Debug, Error)]
pub enum AcmeError {
    #[error("🔴 Protocol Error: {0}")]
    Protocol(#[from] instant_acme::Error),

    #[error("⚠️ Challenge Verification Failed: {0}")]
    ChallengeFailed(String),

    #[error("❌ Order Processing Failed: {0}")]
    OrderFailed(String),

    #[error("🔧 Certificate Generation Failed: {0}")]
    CertGeneration(String),

    #[error("👤 Account Management Error: {0}")]
    Account(String),
}

// MARK: - Types

/// Supported ACME challenge types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeType {
    /// 🌐 HTTP-01: Validates control via file serving on port 80.
    Http01,
    /// 📡 DNS-01: proves control by publishing a TXT record.
    ///
    /// The provider abstraction lives in [`crate::dns01`], and this is the only
    /// challenge a wildcard site can use: HTTP-01 cannot prove a `*.` name.
    /// The name ordered is still the concrete one a client asked for — see
    /// issue #69 for the wildcard leaf that is not yet requested.
    Dns01,
    /// 🔒 TLS-ALPN-01: Validates via TCP TLS handshake (`acme-tls/1`, RFC 8737)
    /// on port 443 or the configured `alt_tlsalpn_port`.
    TlsAlpn01,
}

/// Data required to solve a challenge.
#[derive(Debug, Clone)]
pub struct ChallengeResponse {
    /// The domain (identifier) being validated.
    pub domain: String,

    /// The type of challenge (e.g., HTTP-01).
    pub challenge_type: ChallengeType,

    /// The challenge token (The filename/path).
    pub token: String,

    /// The protocol-specific challenge response content.
    ///
    /// HTTP-01 uses the key authorization verbatim. DNS-01 uses its
    /// base64url-encoded SHA-256 digest instead.
    pub key_authorization: String,
}

impl ChallengeResponse {
    /// 🧩 Converts the ACME key authorization into the response format the
    /// selected challenge actually publishes.
    ///
    /// The two values look equally opaque, which made it easy to publish the
    /// HTTP-01 value in DNS. Keeping the conversion next to the challenge type
    /// makes that protocol boundary explicit before a handler sees the value.
    fn from_acme(
        domain: String,
        challenge_type: ChallengeType,
        challenge: &instant_acme::ChallengeHandle<'_>,
    ) -> Self {
        let key_authorization = challenge.key_authorization();
        let key_authorization = match challenge_type {
            ChallengeType::Http01 | ChallengeType::TlsAlpn01 => {
                key_authorization.as_str().to_string()
            }
            ChallengeType::Dns01 => key_authorization.dns_value(),
        };

        Self {
            domain,
            challenge_type,
            token: challenge.token.clone(),
            key_authorization,
        }
    }
}

/// 🧩 Deserializes a JSON string or explicit `null` into `String` (defaulting `null` to `""`).
fn deserialize_null_default<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(<Option<String> as serde::Deserialize>::deserialize(deserializer)?.unwrap_or_default())
}

/// 🔗 ACME provenance metadata stored under `issuer_data` in `<site>.json`.
///
/// Field names and declaration order match `acmez`'s `acme.Certificate`
/// (`url`, `ca`, `account`, `renewal_info`) so the serialized metadata file
/// matches Caddy 2.11.9 / certmagic v0.25.6 apart from indentation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AcmeIssuerData {
    /// 🔗 Certificate resource URL provisioned by the ACME server.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub url: String,

    /// 🏛️ ACME directory URL of the issuing authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,

    /// 👤 ACME account location URL that obtained the certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,

    /// 🔄 Optional ACME Renewal Information (ARI) payload preserved across round-trips.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewal_info: Option<serde_json::Value>,
}

impl AcmeIssuerData {
    /// 🏛️ Minimal provenance when only the issuing ACME directory URL is known
    /// (for migrated legacy bundles or test issuers that return no order URL).
    pub fn for_authority(directory_url: impl Into<String>) -> Self {
        Self {
            url: String::new(),
            ca: Some(directory_url.into()),
            account: None,
            renewal_info: None,
        }
    }
}

/// A fully issued certificate bundle.
#[derive(Debug, Clone)]
pub struct Certificate {
    /// Full certificate chain in PEM format.
    pub cert_pem: String,

    /// Private key in PEM format.
    pub key_pem: String,

    /// List of SANs (Subject Alternative Names) covered.
    pub domains: Vec<String>,

    /// Expiration timestamp (Unix epoch seconds).
    pub expires_at: i64,

    /// 🔗 Optional ACME provenance metadata written under `issuer_data`.
    pub issuer_data: Option<AcmeIssuerData>,
}

/// 🔄 The fraction of a certificate's lifetime that must remain before it is
/// renewed, when the configuration names none.
///
/// A third, which is what the format this server follows defaults to. On the
/// 90-day certificates public CAs issue today that is 30 days.
pub const DEFAULT_RENEWAL_WINDOW_RATIO: f64 = 1.0 / 3.0;

impl Certificate {
    /// 🔄 Whether this certificate is close enough to expiry to renew.
    ///
    /// The window is a **fraction of the certificate's own lifetime**, not a
    /// fixed number of days, and that distinction is the whole point:
    ///
    /// > 🤡 This used to renew whenever fewer than 30 days remained, full
    /// > stop. For the 90-day certificates public CAs issue that happens to be
    /// > a third, which is why it looked right. For a 7-day certificate — the
    /// > direction the ACME world is moving — it is true from the moment of
    /// > issuance, so every scan would renew every certificate, forever,
    /// > against the CA's rate limits.
    ///
    /// Falls back to the fixed 30 days only when the lifetime cannot be read
    /// from the certificate, which means a stored PEM this build cannot parse.
    /// Renewing on a fixed window is wrong in one direction; never renewing is
    /// wrong in the worse one.
    pub fn needs_renewal(&self, ratio: f64) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        self.needs_renewal_at(ratio, now)
    }

    /// 🕰️ Deterministic variant of [`Self::needs_renewal`] evaluated at `now_epoch`.
    pub fn needs_renewal_at(&self, ratio: f64, now_epoch: i64) -> bool {
        let remaining = self.expires_at - now_epoch;

        match certificate_lifetime_seconds(&self.cert_pem) {
            Some(lifetime) if lifetime > 0 => {
                remaining < (lifetime as f64 * ratio.clamp(0.0, 1.0)) as i64
            }
            _ => remaining < 30 * 24 * 60 * 60,
        }
    }

    /// 🔄 Whether this certificate needs renewal right now, preferring stored
    /// ACME Renewal Information (RFC 9773) over the local lifetime fraction.
    ///
    /// Expired certificates always require renewal even if a stale ARI window
    /// lies in the future. When ARI metadata is absent or invalid, falls back
    /// cleanly to [`Self::needs_renewal`].
    pub fn needs_renewal_with_ari(&self, ratio: f64) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        self.needs_renewal_with_ari_at(ratio, now)
    }

    /// 🕰️ Deterministic variant of [`Self::needs_renewal_with_ari`] evaluated at `now_epoch`.
    pub fn needs_renewal_with_ari_at(&self, ratio: f64, now_epoch: i64) -> bool {
        if self.expires_at <= now_epoch {
            return true;
        }
        let ari_value = self
            .issuer_data
            .as_ref()
            .and_then(|data| data.renewal_info.as_ref());
        if let Some(decision) = ari::should_renew_from_ari(ari_value, now_epoch) {
            return decision;
        }
        self.needs_renewal_at(ratio, now_epoch)
    }
}

/// 📅 How long the leaf certificate is valid for, in seconds.
fn certificate_lifetime_seconds(cert_pem: &str) -> Option<i64> {
    let (_, pem) = parse_x509_pem(cert_pem.as_bytes()).ok()?;
    let (_, certificate) = parse_x509_certificate(&pem.contents).ok()?;
    let validity = certificate.validity();
    Some(validity.not_after.timestamp() - validity.not_before.timestamp())
}

// MARK: - Challenge Handler Trait

/// Interface for handling ACME challenges.
/// Implementations must solve the challenge (e.g., Serve file, Set DNS record).
#[async_trait::async_trait]
pub trait ChallengeHandler: Send + Sync {
    /// 🚦 Deploys and durably publishes the solution before returning.
    async fn deploy(&self, challenge: &ChallengeResponse) -> Result<(), AcmeError>;

    /// 🧹 Cleans up resources after validation.
    async fn cleanup(&self, challenge: &ChallengeResponse) -> Result<(), AcmeError>;

    /// Retrieve a deployed token (Used by HTTP server router).
    fn get_token(&self, token: &str) -> Option<String>;

    /// Async lookup for challenge handlers backed by shared remote storage.
    async fn resolve_token(&self, token: &str) -> Option<String> {
        self.get_token(token)
    }
}

// MARK: - Memory Challenge Handler

/// A simple, non-persistent challenge handler for HTTP-01.
/// Stores tokens in an in-memory HashMap.
pub struct MemoryChallengeHandler {
    tokens: Arc<RwLock<std::collections::HashMap<String, String>>>,
}

impl MemoryChallengeHandler {
    pub fn new() -> Self {
        Self {
            tokens: Arc::new(RwLock::new(std::collections::HashMap::new())),
        }
    }
}

impl Default for MemoryChallengeHandler {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl ChallengeHandler for MemoryChallengeHandler {
    async fn deploy(&self, challenge: &ChallengeResponse) -> Result<(), AcmeError> {
        // 🛡️ The token is visible before ACME validation can be triggered.
        self.tokens
            .write()
            .insert(challenge.token.clone(), challenge.key_authorization.clone());
        Ok(())
    }

    async fn cleanup(&self, challenge: &ChallengeResponse) -> Result<(), AcmeError> {
        self.tokens.write().remove(&challenge.token);
        Ok(())
    }

    fn get_token(&self, token: &str) -> Option<String> {
        self.tokens.read().get(token).cloned()
    }
}

/// 🧹 Removes every deployed challenge via its owning handler and records cleanup failures.
async fn cleanup_challenges(challenges: &[(Arc<dyn ChallengeHandler>, ChallengeResponse)]) {
    for (handler, challenge) in challenges {
        if let Err(error) = handler.cleanup(challenge).await {
            tracing::warn!(
                domain = %challenge.domain,
                challenge_type = ?challenge.challenge_type,
                %error,
                "⚠️ Failed to clean up an ACME challenge"
            );
        }
    }
}

/// 🧹 RAII guard ensuring deployed ACME challenges are cleaned up on
/// completion, error, or future cancellation/drop.
struct ActiveChallengesGuard {
    entries: Vec<(Arc<dyn ChallengeHandler>, ChallengeResponse)>,
    cleaned: bool,
}

impl ActiveChallengesGuard {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            cleaned: false,
        }
    }

    fn push(&mut self, handler: Arc<dyn ChallengeHandler>, challenge: ChallengeResponse) {
        self.entries.push((handler, challenge));
    }

    async fn cleanup(mut self) {
        self.cleaned = true;
        cleanup_challenges(&self.entries).await;
    }
}

impl Drop for ActiveChallengesGuard {
    fn drop(&mut self) {
        if self.cleaned || self.entries.is_empty() {
            return;
        }
        let entries = std::mem::take(&mut self.entries);
        // 🧹 When the issuance future is cancelled mid-await, detach cleanup
        // onto the active Tokio runtime so challenge certs/tokens do not leak.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                cleanup_challenges(&entries).await;
            });
        }
    }
}

/// 🔎 Retrieves the authority's per-challenge reason after an order becomes
/// invalid.
///
/// ACME order objects may say only `invalid`; the useful DNS error lives on
/// the authorization's challenge. Refreshing it before cleanup keeps the TXT
/// record present until the authority has returned its final explanation.
async fn invalid_order_detail(
    order: &mut instant_acme::Order,
    challenge_type: &AcmeChallengeType,
) -> Option<String> {
    let mut details = Vec::new();
    let mut authorizations = order.authorizations();

    while let Some(result) = authorizations.next().await {
        let mut authorization = match result {
            Ok(authorization) => authorization,
            Err(error) => {
                details.push(format!("authorization could not be read: {error}"));
                continue;
            }
        };
        let domain = authorization.identifier().to_string();
        if let Err(error) = authorization.refresh().await {
            details.push(format!(
                "{domain}: authorization could not be refreshed: {error}"
            ));
            continue;
        }

        if let Some(error) = authorization
            .challenges
            .iter()
            .find(|challenge| &challenge.r#type == challenge_type)
            .and_then(|challenge| challenge.error.as_ref())
        {
            details.push(format!("{domain}: {error}"));
        }
    }

    (!details.is_empty()).then(|| details.join("; "))
}

/// 🔄 Creates an ACME order, attaching RFC 9773 §5 `replaces` when provided.
///
/// If the server rejects the order due to `replaces` (conflict, already
/// replaced, unsupported ARI, or mismatched/missing `replaces` echo), logs a
/// warning and retries **once** without `replaces`.
async fn create_order_with_replaces(
    account: &Account,
    identifiers: &[Identifier],
    replaces: Option<instant_acme::CertificateIdentifier<'static>>,
) -> Result<instant_acme::Order, AcmeError> {
    if let Some(cert_id) = replaces {
        let cert_id_display = cert_id.to_string();
        let order_req = NewOrder::new(identifiers).replaces(cert_id);
        match account.new_order(&order_req).await {
            Ok(order) => {
                tracing::info!(
                    replaces = %cert_id_display,
                    "🔄 Renewal order created with ARI replaces"
                );
                return Ok(order);
            }
            Err(error) if should_retry_without_replaces(&error) => {
                tracing::warn!(
                    replaces = %cert_id_display,
                    %error,
                    "⚠️ ACME server rejected order with replaces; retrying once without replaces"
                );
                return account
                    .new_order(&NewOrder::new(identifiers))
                    .await
                    .map_err(|e| AcmeError::OrderFailed(format!("Failed to create order: {e}")));
            }
            Err(error) => {
                return Err(AcmeError::OrderFailed(format!(
                    "Failed to create order: {error}"
                )));
            }
        }
    }

    account
        .new_order(&NewOrder::new(identifiers))
        .await
        .map_err(|e| AcmeError::OrderFailed(format!("Failed to create order: {e}")))
}

/// 🔎 Whether an `account.new_order` error reflects rejection of RFC 9773
/// `replaces` rather than an unrelated auth, nonce, or rate-limit failure.
fn should_retry_without_replaces(error: &instant_acme::Error) -> bool {
    match error {
        instant_acme::Error::Unsupported(_) => true,
        instant_acme::Error::Api(problem) => {
            if problem.status == Some(409) {
                return true;
            }
            match problem.r#type.as_deref() {
                Some("urn:ietf:params:acme:error:alreadyReplaced") => true,
                Some("urn:ietf:params:acme:error:malformed") => problem
                    .detail
                    .as_deref()
                    .is_some_and(|d| d.to_ascii_lowercase().contains("replace")),
                _ => false,
            }
        }
        instant_acme::Error::Other(inner) => inner
            .to_string()
            .to_ascii_lowercase()
            .contains("replaces field mismatch"),
        _ => false,
    }
}

/// 📅 Reads the leaf certificate's authoritative X.509 expiration timestamp.
fn certificate_expiry(cert_pem: &str) -> Result<i64, AcmeError> {
    let (_, pem) = parse_x509_pem(cert_pem.as_bytes())
        .map_err(|error| AcmeError::CertGeneration(format!("Invalid certificate PEM: {error}")))?;
    let (_, certificate) = parse_x509_certificate(&pem.contents).map_err(|error| {
        AcmeError::CertGeneration(format!("Invalid X.509 certificate: {error}"))
    })?;
    Ok(certificate.validity().not_after.timestamp())
}

/// 🧩 One `(challenge_type, handler)` pair selectable during ACME authorization.
#[derive(Clone)]
pub struct ChallengeCandidate {
    /// The challenge type this candidate solves.
    pub challenge_type: ChallengeType,
    /// The handler that deploys and cleans it up.
    pub handler: std::sync::Arc<dyn ChallengeHandler>,
}

/// 🧩 A challenge type and the handler that can answer it, kept together.
///
/// They are one decision, not two. Pairing HTTP-01 with a handler that writes
/// DNS records — or the reverse — produces an order that deploys nothing the
/// CA will look at, and fails several minutes later with an error about
/// validation rather than about configuration. Passing them as a pair means
/// the mismatch cannot be expressed.
pub struct ChallengeSolver {
    /// The primary challenge this solver attempts first.
    pub challenge_type: ChallengeType,
    /// The handler that deploys and cleans up the primary challenge.
    pub handler: std::sync::Arc<dyn ChallengeHandler>,
    /// Ordered fallback candidates tried when the CA does not offer the primary
    /// challenge type (or the primary cannot validate the identifier).
    fallbacks: Vec<ChallengeCandidate>,
}

impl ChallengeSolver {
    /// 🌐 The HTTP-01 solver, which is what a site gets unless it asked for
    /// something else.
    pub fn http01(handler: std::sync::Arc<dyn ChallengeHandler>) -> Self {
        Self {
            challenge_type: ChallengeType::Http01,
            handler,
            fallbacks: Vec::new(),
        }
    }

    /// 📡 The DNS-01 solver, which a wildcard name has no alternative to.
    pub fn dns01(handler: std::sync::Arc<dyn ChallengeHandler>) -> Self {
        Self {
            challenge_type: ChallengeType::Dns01,
            handler,
            fallbacks: Vec::new(),
        }
    }

    /// 🔒 The TLS-ALPN-01 solver (RFC 8737), for TCP TLS on port 443 or `alt_tlsalpn_port`.
    pub fn tls_alpn01(handler: std::sync::Arc<dyn ChallengeHandler>) -> Self {
        Self {
            challenge_type: ChallengeType::TlsAlpn01,
            handler,
            fallbacks: Vec::new(),
        }
    }

    /// 🔁 Appends an ordered fallback challenge solver.
    pub fn with_fallback(
        mut self,
        challenge_type: ChallengeType,
        handler: std::sync::Arc<dyn ChallengeHandler>,
    ) -> Self {
        self.fallbacks.push(ChallengeCandidate {
            challenge_type,
            handler,
        });
        self
    }

    /// 🧭 Iterates over the primary challenge followed by any fallbacks.
    pub fn candidates(&self) -> impl Iterator<Item = (ChallengeType, &Arc<dyn ChallengeHandler>)> {
        std::iter::once((self.challenge_type, &self.handler)).chain(
            self.fallbacks
                .iter()
                .map(|c| (c.challenge_type, &c.handler)),
        )
    }
}

/// 🃏 Whether a configured pattern covers `name`.
///
/// An exact match, or a wildcard filling exactly one label: `*.example.com`
/// covers `a.example.com` and neither `a.b.example.com` nor `example.com`
/// itself, which is how a TLS wildcard has always worked and what a client will
/// accept.
///
/// 📌 One rule with two callers — this policy and the manager's certificate
/// lookup. It was written twice before, and the copy here was the one that got
/// it wrong, which is the argument for there being one.
pub(crate) fn pattern_covers(pattern: &str, name: &str) -> bool {
    if pattern == name {
        return true;
    }
    let Some(suffix) = pattern.strip_prefix("*.") else {
        return false;
    };
    let Some(label) = name
        .strip_suffix(suffix)
        .and_then(|rest| rest.strip_suffix('.'))
    else {
        return false;
    };
    !label.is_empty() && !label.contains('.')
}

/// 🗺️ Which challenge proves which name.
///
/// Almost every deployment has one answer for everything, and a few have two:
/// a wildcard that must use DNS-01 sitting beside ordinary names that are
/// happy with HTTP-01. Resolved from configuration once at startup, so an
/// issuance never re-derives it and the two transports cannot disagree.
pub struct ChallengePolicy {
    /// 🌐 What a name gets when it asked for nothing in particular.
    default: ChallengeSolver,
    /// 📡 Names that asked for something else, by the string the configuration
    /// used — including the leading `*.` of a wildcard, which is matched against
    /// the concrete names it covers rather than compared literally.
    overrides: std::collections::HashMap<String, ChallengeSolver>,
}

impl ChallengePolicy {
    /// 🌐 A policy where everything uses one solver.
    pub fn uniform(default: ChallengeSolver) -> Self {
        Self {
            default,
            overrides: std::collections::HashMap::new(),
        }
    }

    /// 📡 Gives one name its own solver.
    pub fn with_override(mut self, domain: impl Into<String>, solver: ChallengeSolver) -> Self {
        self.overrides.insert(domain.into(), solver);
        self
    }

    /// 🔎 The solver that proves this name.
    ///
    /// An exact entry wins, then a wildcard that covers the name by one label.
    ///
    /// 🤡 This used to be the exact lookup alone, justified in a comment by "the
    /// identifier the certificate is ordered under". That premise was false: a
    /// `*.example.com` site orders a certificate for each concrete SNI it sees,
    /// so the order is for `a.example.com` and the lookup missed — a site the
    /// operator had explicitly put on DNS-01 quietly fell back to HTTP-01. It
    /// sometimes even worked, where port 80 was reachable, which is the worst
    /// version: a different challenge than the one configured and no signal at
    /// all. Where it did not work, the renewal error never mentioned the option
    /// they set.
    ///
    /// 📌 Linear over the overrides, which is correct here rather than lazy: this
    /// runs once per issuance, not per request, and the map holds one entry per
    /// configured site name. An exact hit still short-circuits.
    pub fn solver_for(&self, domain: &str) -> &ChallengeSolver {
        if let Some(solver) = self.overrides.get(domain) {
            return solver;
        }
        self.overrides
            .iter()
            .find_map(|(pattern, solver)| pattern_covers(pattern, domain).then_some(solver))
            .unwrap_or(&self.default)
    }

    /// 🧾 Whether any name uses something other than the default.
    pub fn has_overrides(&self) -> bool {
        !self.overrides.is_empty()
    }
}

// MARK: - Certificate issuer

/// 🏛️ Whatever actually goes and gets a certificate.
///
/// One method, and it exists so the thing above it can be tested. Certificate
/// issuance is the part of this server that reaches out to a stranger's
/// machine and is counted against a quota when it does, which makes it exactly
/// the part where "we believe it only runs when it should" is not good enough
/// — and also the part a test cannot exercise for real. Behind this trait a
/// test can hand [`AutoHttps`](crate::auto_https::AutoHttps) an issuer that
/// records what it was asked for and answers instantly, so questions like "did
/// an unconfigured name reach a CA" and "how many orders ran at once" have
/// measured answers rather than arguments.
///
/// [`AcmeClient`] is the real implementation and the only one outside tests.
#[async_trait::async_trait]
pub trait CertificateIssuer: Send + Sync {
    /// 📜 Obtains one certificate covering `domains`, proving control with
    /// `solver`.
    async fn obtain_certificate(
        &self,
        domains: &[String],
        solver: &ChallengeSolver,
    ) -> Result<Certificate, AcmeError>;

    /// 📜 Obtains a certificate replacing an existing certificate leaf (`replaces`
    /// per RFC 9773 §5) when supported by the issuer.
    async fn obtain_replacement_certificate(
        &self,
        domains: &[String],
        solver: &ChallengeSolver,
        _replaces_cert_pem: Option<&str>,
    ) -> Result<Certificate, AcmeError> {
        self.obtain_certificate(domains, solver).await
    }

    /// 🔄 Queries ACME Renewal Information (RFC 9773) for an existing leaf
    /// certificate. Returns `Ok(None)` when ARI is unsupported or unavailable.
    async fn fetch_renewal_info(
        &self,
        _domains: &[String],
        _cert_pem: &str,
    ) -> Result<Option<serde_json::Value>, AcmeError> {
        Ok(None)
    }
}

#[async_trait::async_trait]
impl CertificateIssuer for AcmeClient {
    async fn obtain_certificate(
        &self,
        domains: &[String],
        solver: &ChallengeSolver,
    ) -> Result<Certificate, AcmeError> {
        AcmeClient::obtain_certificate(self, domains, solver).await
    }

    async fn obtain_replacement_certificate(
        &self,
        domains: &[String],
        solver: &ChallengeSolver,
        replaces_cert_pem: Option<&str>,
    ) -> Result<Certificate, AcmeError> {
        let replaces_der = replaces_cert_pem.and_then(|pem| {
            match ari::leaf_cert_der_from_pem(pem) {
                Ok(der) => Some(der),
                Err(error) => {
                    tracing::warn!(
                        domains = ?domains,
                        %error,
                        "⚠️ Could not parse existing certificate leaf for ARI replaces; proceeding without replaces"
                    );
                    None
                }
            }
        });
        AcmeClient::obtain_certificate_replacing(self, domains, solver, replaces_der.as_deref())
            .await
    }

    async fn fetch_renewal_info(
        &self,
        _domains: &[String],
        cert_pem: &str,
    ) -> Result<Option<serde_json::Value>, AcmeError> {
        let cert_der = ari::leaf_cert_der_from_pem(cert_pem)?;
        Ok(AcmeClient::fetch_renewal_info(self, &cert_der)
            .await?
            .map(|info| info.to_json()))
    }
}

// MARK: - ACME Client

/// 🔒 Shared lock table serializing `ensure_account` per credentials file path
/// so concurrent issuances targeting the same directory never register duplicate
/// ACME accounts.
pub type AccountLockTable = Arc<parking_lot::Mutex<HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>>>;

/// 🏛️ Routes certificate issuance requests to the default ACME client or a
/// per-site override (exact name, then one-label wildcard, then default).
pub struct IssuerPolicy {
    default: Arc<dyn CertificateIssuer>,
    overrides: HashMap<String, Arc<dyn CertificateIssuer>>,
}

impl IssuerPolicy {
    /// 🌐 A policy where every site shares one issuer.
    pub fn uniform(default: Arc<dyn CertificateIssuer>) -> Self {
        Self {
            default,
            overrides: HashMap::new(),
        }
    }

    /// 🏛️ Overrides the issuer used for `domain` (or a `*.suffix` pattern).
    pub fn with_override(
        mut self,
        domain: impl Into<String>,
        issuer: Arc<dyn CertificateIssuer>,
    ) -> Self {
        self.overrides.insert(domain.into(), issuer);
        self
    }

    /// 🔎 Returns the issuer configured for `domain` (normalized for case and trailing dot).
    pub fn issuer_for(&self, domain: &str) -> &Arc<dyn CertificateIssuer> {
        let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
        if let Some(issuer) = self.overrides.get(&normalized) {
            return issuer;
        }
        self.overrides
            .iter()
            .find_map(|(pattern, issuer)| pattern_covers(pattern, &normalized).then_some(issuer))
            .unwrap_or(&self.default)
    }
}

#[async_trait::async_trait]
impl CertificateIssuer for IssuerPolicy {
    async fn obtain_certificate(
        &self,
        domains: &[String],
        solver: &ChallengeSolver,
    ) -> Result<Certificate, AcmeError> {
        let primary = domains.first().map(String::as_str).unwrap_or("");
        self.issuer_for(primary)
            .obtain_certificate(domains, solver)
            .await
    }

    async fn obtain_replacement_certificate(
        &self,
        domains: &[String],
        solver: &ChallengeSolver,
        replaces_cert_pem: Option<&str>,
    ) -> Result<Certificate, AcmeError> {
        let primary = domains.first().map(String::as_str).unwrap_or("");
        self.issuer_for(primary)
            .obtain_replacement_certificate(domains, solver, replaces_cert_pem)
            .await
    }

    async fn fetch_renewal_info(
        &self,
        domains: &[String],
        cert_pem: &str,
    ) -> Result<Option<serde_json::Value>, AcmeError> {
        let primary = domains.first().map(String::as_str).unwrap_or("");
        self.issuer_for(primary)
            .fetch_renewal_info(domains, cert_pem)
            .await
    }
}

/// 🔑 Validated ACME External Account Binding credentials (RFC 8555 §7.3.4).
///
/// `Debug` redacts `mac_key` so formatting an enclosing config or error never
/// leaks the HMAC secret.
#[derive(Clone)]
pub struct AcmeEabCredentials {
    pub key_id: String,
    mac_key: Vec<u8>,
}

impl std::fmt::Debug for AcmeEabCredentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AcmeEabCredentials")
            .field("key_id", &self.key_id)
            .field("mac_key", &"[redacted]")
            .finish()
    }
}

impl AcmeEabCredentials {
    /// Builds validated EAB credentials from a non-empty `key_id` and raw
    /// (already base64url-decoded) HMAC-SHA256 `mac_key` bytes.
    pub fn new(key_id: impl Into<String>, mac_key: Vec<u8>) -> Result<Self, AcmeError> {
        let key_id = key_id.into();
        if key_id.trim().is_empty() {
            return Err(AcmeError::Account("EAB `key_id` must not be empty".into()));
        }
        if mac_key.is_empty() {
            return Err(AcmeError::Account("EAB `mac_key` must not be empty".into()));
        }
        Ok(Self { key_id, mac_key })
    }

    pub(crate) fn to_external_account_key(&self) -> ExternalAccountKey {
        ExternalAccountKey::new(self.key_id.clone(), &self.mac_key)
    }
}

/// The high-level client for ACME operations.
pub struct AcmeClient {
    /// 🌐 ACME directory URL (Let's Encrypt production/staging or custom CA).
    directory_url: String,

    /// Contact email for account registration and expiration notices.
    email: Option<String>,

    /// 🔑 Optional External Account Binding credentials for `newAccount`.
    eab: Option<AcmeEabCredentials>,

    /// Root directory of the TLS store where the ACME account credentials
    /// are persisted. When `None`, the account is not persisted.
    account_store_root: Option<PathBuf>,

    /// 🗄️ Optional shared storage backend for ACME account credentials.
    account_storage: Option<Arc<dyn crate::storage::StorageBackend>>,

    /// 🔐 Optional custom trust roots replacing WebPKI roots for ACME HTTPS calls.
    trust_roots: Option<Arc<rustls::RootCertStore>>,

    /// 🔗 Optional alternate-chain selection preference (`preferred_chains`).
    preferred_chains: Option<ChainPreference>,

    /// 🔒 Shared lock table serializing account creation per directory file path.
    account_locks: AccountLockTable,
}

impl AcmeClient {
    /// Creates a client configured for the Production environment.
    pub fn new() -> Self {
        Self::with_directory_url(directory::LETS_ENCRYPT_PRODUCTION)
    }

    /// Creates a client configured for the Staging environment.
    pub fn staging() -> Self {
        Self::with_directory_url(directory::LETS_ENCRYPT_STAGING)
    }

    /// 🏛️ Creates a client targeting an explicit ACME directory URL.
    pub fn with_directory_url(directory_url: impl Into<String>) -> Self {
        Self {
            directory_url: directory_url.into(),
            email: None,
            eab: None,
            account_store_root: None,
            account_storage: None,
            trust_roots: None,
            preferred_chains: None,
            account_locks: Arc::new(parking_lot::Mutex::new(HashMap::new())),
        }
    }

    /// Sets the contact email.
    pub fn with_email(mut self, email: impl Into<String>) -> Self {
        self.email = Some(email.into());
        self
    }

    /// 🔑 Sets External Account Binding credentials for new account registration.
    pub fn with_eab(mut self, eab: AcmeEabCredentials) -> Self {
        self.eab = Some(eab);
        self
    }

    /// Sets the root directory of the TLS store so the ACME account
    /// credentials are persisted and reused across restarts.
    pub fn with_account_store(mut self, store_root: impl Into<PathBuf>) -> Self {
        self.account_store_root = Some(store_root.into());
        self
    }

    /// 🗄️ Persists ACME account credentials in a shared [`StorageBackend`].
    pub fn with_storage_backend(
        mut self,
        backend: Arc<dyn crate::storage::StorageBackend>,
    ) -> Self {
        self.account_storage = Some(backend);
        self
    }

    /// 🔐 Sets custom trust roots for verifying the ACME server's TLS certificate.
    pub fn with_trust_roots(mut self, trust_roots: Arc<rustls::RootCertStore>) -> Self {
        self.trust_roots = Some(trust_roots);
        self
    }

    /// 🔗 Sets the preferred alternate certificate chain policy.
    pub fn with_preferred_chains(mut self, preference: ChainPreference) -> Self {
        self.preferred_chains = Some(preference);
        self
    }

    /// 🔒 Shares an account-registration lock table across sibling ACME clients.
    pub fn with_account_locks(mut self, locks: AccountLockTable) -> Self {
        self.account_locks = locks;
        self
    }

    /// 🔄 Queries ACME Renewal Information (ARI, RFC 9773) for a DER-encoded
    /// leaf certificate.
    ///
    /// Returns `Ok(None)` cleanly when the directory does not advertise
    /// `renewalInfo`. Enforces strict HTTPS same-origin checks, honors missing
    /// `Retry-After` headers gracefully, clamps polling intervals, and never
    /// fetches `explanationURL`.
    pub async fn fetch_renewal_info(
        &self,
        cert_der: &[u8],
    ) -> Result<Option<ari::AriResponse>, AcmeError> {
        let http = http::AcmeHttpClient::new(self.directory_url.clone(), self.trust_roots.clone())?;
        ari::fetch_renewal_info_with_http(
            &http,
            &self.directory_url,
            cert_der,
            std::time::SystemTime::now(),
        )
        .await
    }

    /// Obtains a certificate for the specified domains.
    ///
    /// This method executes the full ACME workflow:
    /// 1. Account creation/retrieval (per directory).
    /// 2. Order placement.
    /// 3. Authorization & Challenge solving.
    /// 4. Polling for validity.
    /// 5. Certificate finalization, optional alternate-chain selection, & download.
    pub async fn obtain_certificate(
        &self,
        domains: &[String],
        solver: &ChallengeSolver,
    ) -> Result<Certificate, AcmeError> {
        self.obtain_certificate_replacing(domains, solver, None)
            .await
    }

    /// Obtains a certificate for `domains`, optionally referencing the existing
    /// leaf certificate DER in RFC 9773 §5's `replaces` field when the ACME
    /// directory advertises `renewalInfo`.
    ///
    /// If the server rejects the order due to `replaces` (for example,
    /// `alreadyReplaced`, HTTP 409 conflict, or missing/mismatched `replaces`
    /// echo), logs a warning and retries once without `replaces`.
    pub async fn obtain_certificate_replacing(
        &self,
        domains: &[String],
        solver: &ChallengeSolver,
        replaces_cert_der: Option<&[u8]>,
    ) -> Result<Certificate, AcmeError> {
        let directory_url = self.directory_url.as_str();
        tracing::info!(
            directory = %directory_url,
            domains = ?domains,
            "🔐 Starting ACME flow"
        );

        // 1. Build bounded HTTPS transport (explicit `ring` CryptoProvider).
        let http = http::AcmeHttpClient::new(self.directory_url.clone(), self.trust_roots.clone())?;

        // 2. Account Setup (serialized per directory account file).
        let (account, credentials) = self.ensure_account(directory_url, &http).await?;

        // 3. Create Order (with optional RFC 9773 `replaces` and one-shot fallback).
        let identifiers: Vec<Identifier> =
            domains.iter().map(|d| Identifier::Dns(d.clone())).collect();
        let replaces_id = replaces_cert_der
            .filter(|_| http.renewal_info_url().is_some())
            .and_then(|der| match ari::certificate_id_from_der(der) {
                Ok(id) => Some(id),
                Err(error) => {
                    tracing::warn!(
                        domains = ?domains,
                        %error,
                        "⚠️ Existing certificate lacks a usable ARI CertificateIdentifier; omitting replaces"
                    );
                    None
                }
            });

        let mut order = create_order_with_replaces(&account, &identifiers, replaces_id).await?;

        tracing::info!("✅ Order created. URL: {}", order.url());

        // 4. Process Authorizations
        let mut auths_stream = order.authorizations();
        let mut active_challenges = ActiveChallengesGuard::new();
        let mut used_challenge_types: Vec<AcmeChallengeType> = Vec::new();

        while let Some(auth_result) = auths_stream.next().await {
            let mut auth = match auth_result {
                Ok(auth) => auth,
                Err(e) => {
                    active_challenges.cleanup().await;
                    return Err(AcmeError::OrderFailed(format!(
                        "Failed to fetch authorization: {e}"
                    )));
                }
            };

            let domain = auth.identifier().to_string();

            if auth.status == AuthorizationStatus::Valid {
                tracing::info!("✅ Authorization already valid for {}", domain);
                continue;
            }

            tracing::info!("🧩 Solving challenge for {}", domain);

            // 4a. Pick the first enabled challenge offered by the authority.
            // RFC 8737 §3 forbids wildcard identifiers for `tls-alpn-01`.
            let mut selected = None;
            let mut skipped_wildcard_alpn = false;
            for (candidate_type, candidate_handler) in solver.candidates() {
                if candidate_type == ChallengeType::TlsAlpn01 && is_wildcard_domain(&domain) {
                    skipped_wildcard_alpn = true;
                    continue;
                }
                let acme_type = match candidate_type {
                    ChallengeType::Http01 => AcmeChallengeType::Http01,
                    ChallengeType::Dns01 => AcmeChallengeType::Dns01,
                    ChallengeType::TlsAlpn01 => AcmeChallengeType::TlsAlpn01,
                };
                if auth.challenges.iter().any(|c| c.r#type == acme_type) {
                    selected = Some((candidate_type, acme_type, Arc::clone(candidate_handler)));
                    break;
                }
            }

            let Some((chosen_type, acme_type, handler)) = selected else {
                active_challenges.cleanup().await;
                if skipped_wildcard_alpn {
                    return Err(AcmeError::ChallengeFailed(format!(
                        "TLS-ALPN-01 cannot validate wildcard identifier `{domain}`; use DNS-01"
                    )));
                }
                return Err(AcmeError::ChallengeFailed(format!(
                    "No enabled challenge offered for {domain} (primary: {:?})",
                    solver.challenge_type
                )));
            };

            let Some(mut challenge) = auth.challenge(acme_type.clone()) else {
                active_challenges.cleanup().await;
                return Err(AcmeError::ChallengeFailed(format!(
                    "Challenge type {chosen_type:?} disappeared for {domain}"
                )));
            };

            // 4b. Deploy Solution
            let response = ChallengeResponse::from_acme(domain.clone(), chosen_type, &challenge);

            if let Err(error) = handler.deploy(&response).await {
                active_challenges.cleanup().await;
                return Err(error);
            }
            active_challenges.push(handler, response);
            if !used_challenge_types.contains(&acme_type) {
                used_challenge_types.push(acme_type);
            }

            // 4c. Notify Server
            if let Err(error) = challenge.set_ready().await {
                active_challenges.cleanup().await;
                return Err(AcmeError::ChallengeFailed(format!(
                    "Failed to set ready: {error}"
                )));
            }

            tracing::info!(
                domain = %domain,
                challenge_type = ?chosen_type,
                "🚀 Verification triggered"
            );
        }

        // 5. Poll for Status
        tracing::info!("⏳ Polling order status...");
        let retry_policy = instant_acme::RetryPolicy::default(); // reasonable defaults
        let state = match order.poll_ready(&retry_policy).await {
            Ok(state) => state,
            Err(error) => {
                active_challenges.cleanup().await;
                return Err(AcmeError::OrderFailed(format!("Polling failed: {error}")));
            }
        };

        let failure = if state != OrderStatus::Ready && state != OrderStatus::Valid {
            let mut details = Vec::new();
            for acme_type in &used_challenge_types {
                if let Some(detail) = invalid_order_detail(&mut order, acme_type).await {
                    details.push(detail);
                }
            }
            if details.is_empty() && used_challenge_types.is_empty() {
                let default_type = match solver.challenge_type {
                    ChallengeType::Http01 => AcmeChallengeType::Http01,
                    ChallengeType::Dns01 => AcmeChallengeType::Dns01,
                    ChallengeType::TlsAlpn01 => AcmeChallengeType::TlsAlpn01,
                };
                if let Some(detail) = invalid_order_detail(&mut order, &default_type).await {
                    details.push(detail);
                }
            }
            Some(if details.is_empty() {
                format!("Order ended in state: {state:?}")
            } else {
                format!("Order ended in state: {state:?}; {}", details.join("; "))
            })
        } else {
            None
        };

        // 🧹 Challenge responses remain published through the authority's
        // final status and error-detail reads, then leave on every path.
        active_challenges.cleanup().await;
        if let Some(failure) = failure {
            return Err(AcmeError::OrderFailed(failure));
        }

        // 6. Finalize & Download
        tracing::info!("🏁 Finalizing order...");
        let key_pem = order
            .finalize()
            .await
            .map_err(|e| AcmeError::CertGeneration(format!("Finalization failed: {e}")))?;

        let default_cert_pem = order
            .poll_certificate(&retry_policy)
            .await
            .map_err(|e| AcmeError::CertGeneration(format!("Download failed: {e}")))?;

        let default_cert_url = order.state().certificate.clone().unwrap_or_default();
        let captured = http.take_captured(&default_cert_url);
        let (cert_pem, cert_url) = if let Some(preference) = &self.preferred_chains {
            let alt_urls = chains::parse_alternate_links(&default_cert_url, &captured.links);
            if alt_urls.is_empty() {
                let single = [chains::FetchedChain {
                    url: default_cert_url.clone(),
                    pem: default_cert_pem,
                }];
                let _ = chains::select_preferred_chain(&single, preference);
                (single[0].pem.clone(), default_cert_url)
            } else {
                let mut candidates = vec![chains::FetchedChain {
                    url: default_cert_url,
                    pem: default_cert_pem,
                }];
                let alternates = chains::fetch_alternate_chains(
                    &http,
                    &credentials,
                    account.id(),
                    captured.replay_nonce,
                    &alt_urls,
                )
                .await;
                candidates.extend(alternates);
                let chosen = chains::select_preferred_chain(&candidates, preference);
                let selected = candidates.swap_remove(chosen);
                (selected.pem, selected.url)
            }
        } else {
            (default_cert_pem, default_cert_url)
        };

        tracing::info!("🎉 Certificate acquired for {:?}", domains);

        // 📅 Renewal decisions use the CA-signed leaf certificate's real expiry.
        let expires_at = certificate_expiry(&cert_pem)?;
        // 🔗 Preserve the selected ACME resource URL, CA directory, and account
        // URL so the metadata sidecar carries issuer provenance for future renewals.
        let account_url = account.id().to_string();

        Ok(Certificate {
            cert_pem,
            key_pem,
            domains: domains.to_vec(),
            expires_at,
            issuer_data: Some(AcmeIssuerData {
                url: cert_url,
                ca: Some(directory_url.to_string()),
                account: (!account_url.is_empty()).then_some(account_url),
                renewal_info: None,
            }),
        })
    }

    /// 🔑 Ensures an ACME account exists for `directory_url`, reusing persisted
    /// credentials stored under `<store>/acme/<issuer_key>/account.json` (with
    /// legacy fallback only for matching Let's Encrypt built-in directories).
    async fn ensure_account(
        &self,
        directory_url: &str,
        http: &http::AcmeHttpClient,
    ) -> Result<(Account, AccountCredentials), AcmeError> {
        if let Some(backend) = &self.account_storage {
            return self
                .ensure_account_remote(directory_url, http, Arc::clone(backend))
                .await;
        }

        let eab_key_id = self.eab.as_ref().map(|eab| eab.key_id.as_str());
        let primary_path = match &self.account_store_root {
            Some(root) => Some(
                crate::account_store::credentials_path_for_account(root, directory_url, eab_key_id)
                    .map_err(|e| AcmeError::Account(format!("Invalid ACME directory key: {e}")))?,
            ),
            None => None,
        };

        // 🔒 Serialize load/register per account file so concurrent orders
        // do not register duplicate accounts against the authority.
        let path_lock = primary_path.as_ref().map(|path| {
            let mut locks = self.account_locks.lock();
            Arc::clone(
                locks
                    .entry(path.clone())
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        });
        let _guard = match &path_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };

        // 1. Try to restore persisted credentials for this directory (and EAB key ID).
        if let Some(root) = &self.account_store_root {
            match crate::account_store::load_for_account(root, directory_url, eab_key_id) {
                Ok(Some((loaded_path, json))) => {
                    let stored_directory = serde_json::from_str::<serde_json::Value>(&json)
                        .ok()
                        .and_then(|value| {
                            value
                                .get("directory")
                                .and_then(|dir| dir.as_str())
                                .map(str::to_owned)
                        });
                    let is_legacy_builtin =
                        loaded_path.parent().is_some_and(|p| p.ends_with("acme"));
                    let directory_ok = match stored_directory.as_deref() {
                        Some(stored_dir) => stored_dir == directory_url,
                        None => is_legacy_builtin,
                    };
                    if !directory_ok {
                        tracing::warn!(
                            path = ?loaded_path,
                            stored_directory = ?stored_directory,
                            requested_directory = %directory_url,
                            "⚠️ Stored ACME account directory does not match requested directory; registering a new account"
                        );
                    } else {
                        match serde_json::from_str::<AccountCredentials>(&json) {
                            Ok(credentials) => {
                                let builder = Account::builder_with_http(Box::new(http.clone()));
                                match builder.from_credentials(credentials).await {
                                    Ok(account) => {
                                        // 🔑 `instant_acme::AccountCredentials` is not `Clone`,
                                        // so re-parse once per issuance for JWS alternate-chain fetches.
                                        let parsed: AccountCredentials =
                                            serde_json::from_str(&json).map_err(|e| {
                                                AcmeError::Account(format!(
                                                    "Corrupt credentials: {e}"
                                                ))
                                            })?;
                                        tracing::info!(
                                            "🔑 Reusing persisted ACME account from {:?}",
                                            loaded_path
                                        );
                                        return Ok((account, parsed));
                                    }
                                    Err(e) => {
                                        tracing::warn!(
                                            "⚠️ Stored ACME account rejected ({}); registering a new account",
                                            e
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                tracing::warn!(
                                    "⚠️ Corrupt ACME account credentials at {:?}: {}; registering a new account",
                                    loaded_path,
                                    e
                                );
                            }
                        }
                    }
                }
                Ok(None) => {
                    tracing::debug!(
                        "No persisted ACME account for {}; registering a new one",
                        directory_url
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        "⚠️ Failed to load ACME account credentials for {}: {}; registering a new account",
                        directory_url,
                        e
                    );
                }
            }
        }

        // 2. Register a new account for this directory.
        let contact: Vec<String> = self
            .email
            .as_ref()
            .map(|e| vec![format!("mailto:{}", e)])
            .unwrap_or_default();

        let contact_refs: Vec<&str> = contact.iter().map(|s| s.as_str()).collect();

        let new_account = NewAccount {
            contact: &contact_refs,
            terms_of_service_agreed: true,
            only_return_existing: false,
        };

        let external_account = self
            .eab
            .as_ref()
            .map(AcmeEabCredentials::to_external_account_key);
        let builder = Account::builder_with_http(Box::new(http.clone()));

        let (account, credentials) = builder
            .create(
                &new_account,
                directory_url.to_string(),
                external_account.as_ref(),
            )
            .await
            .map_err(|e| AcmeError::Account(format!("Registration failed: {e}")))?;

        // 3. Persist credentials under `<store>/acme/<issuer_key>/account.json`.
        //    A failure here is non-fatal: issuance can proceed in memory.
        if let Some(path) = &primary_path {
            if let Err(e) = Self::store_account_credentials(path, &credentials) {
                tracing::warn!(
                    "⚠️ Failed to persist ACME account credentials to {:?}: {}",
                    path,
                    e
                );
            } else {
                tracing::info!("💾 Persisted ACME account credentials to {:?}", path);
            }
        }

        Ok((account, credentials))
    }

    /// 🔐 Loads or registers an ACME account inside a shared [`StorageBackend`].
    ///
    /// Fails closed on any backend read, lock, or write error so a transient
    /// store outage never registers a duplicate account or discards credentials.
    async fn ensure_account_remote(
        &self,
        directory_url: &str,
        http: &http::AcmeHttpClient,
        backend: Arc<dyn crate::storage::StorageBackend>,
    ) -> Result<(Account, AccountCredentials), AcmeError> {
        let eab_key_id = self.eab.as_ref().map(|eab| eab.key_id.as_str());
        let account_key = crate::account_store::account_storage_key(directory_url, eab_key_id)
            .map_err(|e| AcmeError::Account(format!("Invalid ACME directory key: {e}")))?;
        let key = format!("acme/{account_key}/account.json");
        let lock_name = format!("account/{account_key}");

        let remote_lock = backend
            .lock(&lock_name, crate::storage::DEFAULT_LOCK_TTL)
            .await
            .map_err(|e| {
                AcmeError::Account(format!(
                    "Failed to lock ACME account in {}: {e}",
                    backend.backend_name()
                ))
            })?;

        let result = async {
            let existing = backend.get(&key).await.map_err(|e| {
                AcmeError::Account(format!(
                    "Failed to read ACME account from {}: {e}",
                    backend.backend_name()
                ))
            })?;

            if let Some(bytes) = existing {
                let json = String::from_utf8(bytes).map_err(|e| {
                    AcmeError::Account(format!("Stored ACME account at {key} is not UTF-8: {e}"))
                })?;
                let stored_directory = serde_json::from_str::<serde_json::Value>(&json)
                    .ok()
                    .and_then(|value| {
                        value
                            .get("directory")
                            .and_then(|dir| dir.as_str())
                            .map(str::to_owned)
                    });
                if let Some(stored_dir) = stored_directory.as_deref()
                    && stored_dir != directory_url
                {
                    return Err(AcmeError::Account(format!(
                        "Stored ACME account directory {stored_dir} does not match {directory_url}"
                    )));
                }
                let credentials: AccountCredentials = serde_json::from_str(&json).map_err(|e| {
                    AcmeError::Account(format!("Corrupt ACME account at {key}: {e}"))
                })?;
                let parsed: AccountCredentials = serde_json::from_str(&json).map_err(|e| {
                    AcmeError::Account(format!("Corrupt ACME account at {key}: {e}"))
                })?;
                let builder = Account::builder_with_http(Box::new(http.clone()));
                let account = builder.from_credentials(credentials).await.map_err(|e| {
                    AcmeError::Account(format!("Stored ACME account rejected: {e}"))
                })?;
                tracing::info!(
                    backend = backend.backend_name(),
                    key = %key,
                    "🔑 Reusing persisted ACME account from shared storage"
                );
                return Ok((account, parsed));
            }

            let contact: Vec<String> = self
                .email
                .as_ref()
                .map(|e| vec![format!("mailto:{e}")])
                .unwrap_or_default();
            let contact_refs: Vec<&str> = contact.iter().map(String::as_str).collect();
            let new_account = NewAccount {
                contact: &contact_refs,
                terms_of_service_agreed: true,
                only_return_existing: false,
            };
            let external_account = self
                .eab
                .as_ref()
                .map(AcmeEabCredentials::to_external_account_key);
            let builder = Account::builder_with_http(Box::new(http.clone()));
            let (account, credentials) = builder
                .create(
                    &new_account,
                    directory_url.to_string(),
                    external_account.as_ref(),
                )
                .await
                .map_err(|e| AcmeError::Account(format!("Registration failed: {e}")))?;

            let json = serde_json::to_string_pretty(&credentials)
                .map_err(|e| AcmeError::Account(format!("Serialization failed: {e}")))?;
            backend.put(&key, json.into_bytes()).await.map_err(|e| {
                AcmeError::Account(format!(
                    "Failed to persist ACME account to {}: {e}",
                    backend.backend_name()
                ))
            })?;
            tracing::info!(
                backend = backend.backend_name(),
                key = %key,
                "💾 Persisted ACME account credentials to shared storage"
            );
            Ok((account, credentials))
        }
        .await;

        if let Err(err) = remote_lock.unlock().await {
            tracing::warn!(lock = %lock_name, error = %err, "⚠️ Failed to unlock ACME account lock");
        }
        result
    }

    /// Loads and deserializes persisted account credentials.
    #[cfg(test)]
    fn load_account_credentials(
        path: &std::path::Path,
    ) -> Result<Option<AccountCredentials>, AcmeError> {
        match crate::account_store::load(path)
            .map_err(|e| AcmeError::Account(format!("Read failed: {e}")))?
        {
            Some(json) => {
                let credentials = serde_json::from_str(&json)
                    .map_err(|e| AcmeError::Account(format!("Corrupt credentials: {e}")))?;
                Ok(Some(credentials))
            }
            None => Ok(None),
        }
    }

    /// Serializes and persists account credentials to disk.
    fn store_account_credentials(
        path: &std::path::Path,
        credentials: &AccountCredentials,
    ) -> Result<(), AcmeError> {
        let json = serde_json::to_string_pretty(credentials)
            .map_err(|e| AcmeError::Account(format!("Serialization failed: {e}")))?;
        crate::account_store::save(path, &json)
            .map_err(|e| AcmeError::Account(format!("Write failed: {e}")))
    }
}

impl Default for AcmeClient {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::body::Bytes;
    use instant_acme::{AccountCredentials, BodyWrapper, BytesResponse, HttpClient};
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// 🧪 A tiny ACME transport that provides one pending DNS authorization,
    /// then returns the authority's final challenge error when it is refreshed.
    #[derive(Default)]
    struct MockAcmeHttp {
        authorization_reads: AtomicUsize,
    }

    impl HttpClient for MockAcmeHttp {
        fn request(
            &self,
            request: hyper::Request<BodyWrapper<Bytes>>,
        ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>>
        {
            let target = request.uri().to_string();
            let authorization_read = (target == "authz")
                .then(|| self.authorization_reads.fetch_add(1, Ordering::SeqCst));

            Box::pin(async move {
                let (status, location, body) = match target.as_str() {
                    "new-nonce" => (200, None, String::new()),
                    "new-order" => (
                        201,
                        Some("order"),
                        r#"{"status":"pending","authorizations":["authz"],"finalize":"finalize"}"#
                            .to_string(),
                    ),
                    "authz" if authorization_read == Some(0) => (
                        200,
                        None,
                        r#"{"identifier":{"type":"dns","value":"example.com"},"status":"pending","challenges":[{"type":"dns-01","url":"challenge","token":"test-token","status":"pending"}]}"#
                            .to_string(),
                    ),
                    "authz" => (
                        200,
                        None,
                        r#"{"identifier":{"type":"dns","value":"example.com"},"status":"invalid","challenges":[{"type":"dns-01","url":"challenge","token":"test-token","status":"invalid","error":{"type":"urn:ietf:params:acme:error:dns","detail":"DNS problem: incorrect TXT record","status":400}}]}"#
                            .to_string(),
                    ),
                    unexpected => panic!("unexpected mock ACME request to {unexpected}"),
                };

                let mut response = hyper::Response::builder()
                    .status(status)
                    .header("replay-nonce", "next-nonce");
                if let Some(location) = location {
                    response = response.header("location", location);
                }
                Ok(BytesResponse::from(
                    response
                        .body(http_body_util::Full::new(Bytes::from(body)))
                        .expect("mock ACME response"),
                ))
            })
        }
    }

    /// 🔑 A fixed test account from instant-acme's compatibility fixture.
    const MOCK_ACCOUNT_CREDENTIALS: &str = r#"{
        "id":"account",
        "key_pkcs8":"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJVWC_QzOTCS5vtsJp2IG-UDc8cdDfeoKtxSZxaznM-mhRANCAAQenCPoGgPFTdPJ7VLLKt56RxPlYT1wNXnHc54PEyBg3LxKaH0-sJkX0mL8LyPEdsfL_Oz4TxHkWLJGrXVtNhfH",
        "urls":{"newNonce":"new-nonce","newAccount":"new-account","newOrder":"new-order","revokeCert":"revoke-cert"}
    }"#;

    async fn mock_dns_order() -> instant_acme::Order {
        let credentials: AccountCredentials =
            serde_json::from_str(MOCK_ACCOUNT_CREDENTIALS).expect("mock account credentials");
        let account = Account::builder_with_http(Box::<MockAcmeHttp>::default())
            .from_credentials(credentials)
            .await
            .expect("mock account");
        account
            .new_order(&NewOrder::new(&[Identifier::Dns(
                "example.com".to_string(),
            )]))
            .await
            .expect("mock order")
    }

    /// 📡 DNS-01 publishes the digest, never HTTP-01's raw key authorization.
    #[tokio::test]
    async fn dns01_uses_the_digest_of_the_key_authorization() {
        let mut order = mock_dns_order().await;
        let mut authorizations = order.authorizations();
        let mut authorization = authorizations
            .next()
            .await
            .expect("one authorization")
            .expect("authorization response");
        let challenge = authorization
            .challenge(AcmeChallengeType::Dns01)
            .expect("DNS-01 challenge");
        let expected = challenge.key_authorization().dns_value();
        let raw = challenge.key_authorization().as_str().to_string();

        let response = ChallengeResponse::from_acme(
            "example.com".to_string(),
            ChallengeType::Dns01,
            &challenge,
        );

        assert_eq!(response.key_authorization, expected);
        assert_ne!(response.key_authorization, raw);
    }

    /// 🔎 An invalid order includes the authority's challenge-level reason.
    #[tokio::test]
    async fn invalid_order_reports_the_authority_challenge_error() {
        let mut order = mock_dns_order().await;
        {
            let mut authorizations = order.authorizations();
            authorizations
                .next()
                .await
                .expect("one authorization")
                .expect("pending authorization");
        }

        let detail = invalid_order_detail(&mut order, &AcmeChallengeType::Dns01)
            .await
            .expect("challenge detail");

        assert!(detail.contains("example.com"), "{detail}");
        assert!(
            detail.contains("DNS problem: incorrect TXT record"),
            "{detail}"
        );
        assert!(
            detail.contains("urn:ietf:params:acme:error:dns"),
            "{detail}"
        );
    }

    #[test]
    fn test_certificate_renewal_logic() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        // Case 1: Expired
        let expired = Certificate {
            cert_pem: "".into(),
            key_pem: "".into(),
            domains: vec![],
            expires_at: now - 3600,
            issuer_data: None,
        };
        assert!(expired.needs_renewal(DEFAULT_RENEWAL_WINDOW_RATIO));

        // Case 2: Fresh (60 days left)
        let fresh = Certificate {
            cert_pem: "".into(),
            key_pem: "".into(),
            domains: vec![],
            expires_at: now + 60 * 86400,
            issuer_data: None,
        };
        assert!(!fresh.needs_renewal(DEFAULT_RENEWAL_WINDOW_RATIO));

        // Case 3: Nearing expiry (29 days left)
        let near = Certificate {
            cert_pem: "".into(),
            key_pem: "".into(),
            domains: vec![],
            expires_at: now + 29 * 86400,
            issuer_data: None,
        };
        assert!(near.needs_renewal(DEFAULT_RENEWAL_WINDOW_RATIO));
    }

    /// 🔄 A short-lived certificate must not be renewed the moment it is
    /// issued.
    ///
    /// The fixed thirty-day window this replaced said "renew" for every
    /// certificate valid for less than a month, from the second it was signed
    /// — so a seven-day certificate would be re-requested on every scan,
    /// forever, until the CA's rate limit stopped it. The window has to be a
    /// fraction of the certificate's own lifetime for the answer to change
    /// with the certificate.
    #[test]
    fn a_short_lived_certificate_is_not_renewed_the_day_it_is_issued() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        // 📅 Seven days of validity, issued moments ago.
        let mut parameters =
            rcgen::CertificateParams::new(vec!["short.example".to_string()]).unwrap();
        parameters.not_before = std::time::SystemTime::now().into();
        parameters.not_after =
            (std::time::SystemTime::now() + std::time::Duration::from_secs(7 * 86400)).into();
        let key = rcgen::KeyPair::generate().unwrap();
        let issued = parameters.self_signed(&key).unwrap();

        let certificate = Certificate {
            cert_pem: issued.pem(),
            key_pem: key.serialize_pem(),
            domains: vec!["short.example".to_string()],
            expires_at: now + 7 * 86400,
            issuer_data: None,
        };

        assert!(
            !certificate.needs_renewal(DEFAULT_RENEWAL_WINDOW_RATIO),
            "a week-old-at-most certificate with a week to run is not due"
        );

        // 🕰️ Two thirds through its life, it is.
        let past_two_thirds = Certificate {
            expires_at: now + 2 * 86400,
            ..certificate
        };
        assert!(
            past_two_thirds.needs_renewal(DEFAULT_RENEWAL_WINDOW_RATIO),
            "under a third of a seven-day lifetime remaining is due"
        );
    }

    #[test]
    fn certificate_expiry_uses_the_leaf_not_after_timestamp() {
        let mut parameters =
            rcgen::CertificateParams::new(vec!["example.com".to_string()]).unwrap();
        parameters.not_after = rcgen::date_time_ymd(2035, 1, 2);
        let expected_expiry = parameters.not_after.unix_timestamp();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let certificate = parameters.self_signed(&key_pair).unwrap();

        assert_eq!(
            certificate_expiry(&certificate.pem()).unwrap(),
            expected_expiry
        );
    }

    #[test]
    fn certificate_expiry_rejects_malformed_pem() {
        assert!(certificate_expiry("not a certificate").is_err());
    }

    /// A serialized credentials payload with a syntactically valid
    /// (base64url-encoded) key, matching the `AccountCredentials` JSON shape.
    const TEST_CREDENTIALS_JSON: &str = r#"{
        "id": "https://acme.example/acct/1",
        "key_pkcs8": "QUJD",
        "directory": "https://acme-v02.api.letsencrypt.org/directory"
    }"#;

    #[test]
    fn load_account_credentials_returns_none_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = crate::account_store::credentials_path(dir.path(), false);
        assert!(
            AcmeClient::load_account_credentials(&path)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn load_account_credentials_rejects_corrupt_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = crate::account_store::credentials_path(dir.path(), false);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "{ not valid json").unwrap();
        assert!(AcmeClient::load_account_credentials(&path).is_err());
    }

    #[test]
    fn stored_account_credentials_survive_a_second_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = crate::account_store::credentials_path(dir.path(), false);

        // First run: no file yet.
        assert!(
            AcmeClient::load_account_credentials(&path)
                .unwrap()
                .is_none()
        );

        // Simulate a first issuance persisting the freshly created account.
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, TEST_CREDENTIALS_JSON).unwrap();

        // Second run: the same credentials are loaded back.
        let credentials = AcmeClient::load_account_credentials(&path)
            .unwrap()
            .expect("credentials should load");

        // Re-persisting through the store helper must not change the identity
        // of the account: the serialized form stays identical.
        AcmeClient::store_account_credentials(&path, &credentials).unwrap();
        let reloaded = AcmeClient::load_account_credentials(&path)
            .unwrap()
            .expect("credentials should reload");
        let first = serde_json::to_string(&credentials).unwrap();
        let second = serde_json::to_string(&reloaded).unwrap();
        assert_eq!(first, second);
    }

    #[test]
    fn staging_and_production_use_separate_credential_files() {
        let dir = tempfile::tempdir().unwrap();
        let prod = crate::account_store::credentials_path(dir.path(), false);
        let staging = crate::account_store::credentials_path(dir.path(), true);
        assert_ne!(prod, staging);

        // Writing staging credentials must not make them visible to production.
        crate::account_store::save(&staging, TEST_CREDENTIALS_JSON).unwrap();
        assert!(
            AcmeClient::load_account_credentials(&prod)
                .unwrap()
                .is_none()
        );
        assert!(
            AcmeClient::load_account_credentials(&staging)
                .unwrap()
                .is_some()
        );
    }

    /// 📡 A wildcard site's DNS-01 choice has to reach the concrete name that is
    /// actually ordered.
    ///
    /// 🤡 The override map was an exact lookup keyed by the configured name, and
    /// its doc comment justified that with "the identifier the certificate is
    /// ordered under". That premise is false: a `*.example.com` site orders a
    /// certificate for the concrete SNI — `a.example.com` — one per subdomain, as
    /// the manager's own wildcard test shows. So `solver_for("a.example.com")`
    /// missed the override and returned the HTTP-01 default.
    ///
    /// The failure was silent and, worse, sometimes worked: HTTP-01 for a
    /// concrete subdomain can succeed where port 80 is reachable, so the operator
    /// who explicitly configured DNS-01 got a different challenge and no signal.
    /// Where port 80 is not reachable they got a renewal error that never
    /// mentions the option they set — which is the exact sentence written above
    /// the code that builds this policy.
    #[tokio::test]
    async fn a_wildcard_override_covers_the_concrete_names_it_is_ordered_for() {
        let policy = ChallengePolicy::uniform(ChallengeSolver::http01(std::sync::Arc::new(
            MemoryChallengeHandler::new(),
        )))
        .with_override(
            "*.example.com",
            ChallengeSolver::dns01(std::sync::Arc::new(MemoryChallengeHandler::new())),
        );

        // 🎯 The name an order is actually placed for.
        assert_eq!(
            policy.solver_for("a.example.com").challenge_type,
            ChallengeType::Dns01,
            "a wildcard site's DNS-01 choice must reach the subdomain it is ordered for"
        );
        // 👍 …and the pattern itself, if an order is ever placed under it.
        assert_eq!(
            policy.solver_for("*.example.com").challenge_type,
            ChallengeType::Dns01
        );

        // 🚫 One label and no more, matching the certificate lookup and what a
        // TLS client will accept.
        assert_eq!(
            policy.solver_for("a.b.example.com").challenge_type,
            ChallengeType::Http01
        );
        assert_eq!(
            policy.solver_for("example.com").challenge_type,
            ChallengeType::Http01
        );
        assert_eq!(
            policy.solver_for("notexample.com").challenge_type,
            ChallengeType::Http01
        );
    }

    /// 👍 An exact override still wins over a wildcard that would also match, so
    /// naming one subdomain specifically keeps meaning what it says.
    #[tokio::test]
    async fn an_exact_override_beats_a_wildcard_that_also_covers_it() {
        let policy = ChallengePolicy::uniform(ChallengeSolver::http01(std::sync::Arc::new(
            MemoryChallengeHandler::new(),
        )))
        .with_override(
            "*.example.com",
            ChallengeSolver::dns01(std::sync::Arc::new(MemoryChallengeHandler::new())),
        )
        .with_override(
            "a.example.com",
            ChallengeSolver::http01(std::sync::Arc::new(MemoryChallengeHandler::new())),
        );

        assert_eq!(
            policy.solver_for("a.example.com").challenge_type,
            ChallengeType::Http01
        );
        assert_eq!(
            policy.solver_for("b.example.com").challenge_type,
            ChallengeType::Dns01
        );
    }

    #[test]
    fn eab_credentials_redact_mac_key_in_debug_and_reject_empty() {
        let creds = AcmeEabCredentials::new("kid-1", b"super-secret-hmac-bytes".to_vec())
            .expect("valid credentials");
        let rendered = format!("{creds:?}");
        assert!(rendered.contains("kid-1"), "{rendered}");
        assert!(rendered.contains("[redacted]"), "{rendered}");
        assert!(!rendered.contains("super-secret"), "{rendered}");

        assert!(AcmeEabCredentials::new("   ", b"abc".to_vec()).is_err());
        assert!(AcmeEabCredentials::new("kid", Vec::new()).is_err());
    }

    /// 🔐 Verifies RFC 8555 §7.3.4 `externalAccountBinding` JWS emitted during
    /// `AccountBuilder::create`: HS256 protected header with `kid` and `url`,
    /// no `nonce`, payload matching the outer account JWK, and a valid
    /// HMAC-SHA256 signature computed with the decoded `mac_key`.
    #[tokio::test]
    async fn new_account_jws_carries_valid_hs256_external_account_binding() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use http_body_util::BodyExt as _;

        const DIR_URL: &str = "https://acme.example.test/directory";
        const NONCE_URL: &str = "https://acme.example.test/new-nonce";
        const NEW_ACCOUNT_URL: &str = "https://acme.example.test/new-account";
        const KEY_ID: &str = "eab-test-kid";
        const MAC_KEY: &[u8] = b"test-mac-key-for-rfc8555-eab";

        struct MockEabHttp {
            captured_new_account: Arc<parking_lot::Mutex<Option<String>>>,
        }

        impl HttpClient for MockEabHttp {
            fn request(
                &self,
                request: hyper::Request<BodyWrapper<Bytes>>,
            ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>>
            {
                let target = request.uri().to_string();
                let captured = Arc::clone(&self.captured_new_account);
                Box::pin(async move {
                    let (status, location, body) = match target.as_str() {
                        DIR_URL => (
                            200,
                            None,
                            serde_json::json!({
                                "newNonce": NONCE_URL,
                                "newAccount": NEW_ACCOUNT_URL,
                                "newOrder": "https://acme.example.test/new-order",
                                "revokeCert": "https://acme.example.test/revoke-cert"
                            })
                            .to_string(),
                        ),
                        NONCE_URL => (200, None, String::new()),
                        NEW_ACCOUNT_URL => {
                            let bytes = request
                                .into_body()
                                .collect()
                                .await
                                .expect("collect body")
                                .to_bytes();
                            *captured.lock() =
                                Some(String::from_utf8(bytes.to_vec()).expect("utf8 jws"));
                            (
                                201,
                                Some("https://acme.example.test/acct/1"),
                                r#"{"status":"valid","orders":"https://acme.example.test/acct/1/orders"}"#
                                    .to_string(),
                            )
                        }
                        unexpected => panic!("unexpected mock ACME request to {unexpected}"),
                    };

                    let mut response = hyper::Response::builder()
                        .status(status)
                        .header("replay-nonce", "nonce-1");
                    if let Some(location) = location {
                        response = response.header("location", location);
                    }
                    Ok(BytesResponse::from(
                        response
                            .body(http_body_util::Full::new(Bytes::from(body)))
                            .expect("mock response"),
                    ))
                })
            }
        }

        let captured = Arc::new(parking_lot::Mutex::new(None));
        let http = MockEabHttp {
            captured_new_account: Arc::clone(&captured),
        };
        let eab = AcmeEabCredentials::new(KEY_ID, MAC_KEY.to_vec()).expect("valid eab");
        let eab_key = eab.to_external_account_key();
        let new_account = NewAccount {
            contact: &["mailto:ops@example.test"],
            terms_of_service_agreed: true,
            only_return_existing: false,
        };

        let _ = Account::builder_with_http(Box::new(http))
            .create(&new_account, DIR_URL.to_string(), Some(&eab_key))
            .await
            .expect("account registration with EAB must succeed");

        let raw_jws = captured
            .lock()
            .take()
            .expect("mock server must receive newAccount JWS");
        let outer: serde_json::Value = serde_json::from_str(&raw_jws).expect("outer JWS JSON");

        let outer_protected_b64 = outer["protected"].as_str().expect("outer protected");
        let outer_protected: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(outer_protected_b64)
                .expect("outer protected b64"),
        )
        .expect("outer protected json");
        let account_jwk = &outer_protected["jwk"];
        assert!(account_jwk.is_object(), "outer protected must carry jwk");

        let outer_payload_b64 = outer["payload"].as_str().expect("outer payload");
        let outer_payload: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(outer_payload_b64)
                .expect("outer payload b64"),
        )
        .expect("outer payload json");
        let binding = &outer_payload["externalAccountBinding"];
        assert!(binding.is_object(), "newAccount payload must carry EAB");

        let eab_protected_b64 = binding["protected"].as_str().expect("eab protected");
        let eab_payload_b64 = binding["payload"].as_str().expect("eab payload");
        let eab_sig_b64 = binding["signature"].as_str().expect("eab signature");

        let eab_protected: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(eab_protected_b64)
                .expect("eab protected b64"),
        )
        .expect("eab protected json");
        assert_eq!(eab_protected["alg"], "HS256");
        assert_eq!(eab_protected["kid"], KEY_ID);
        assert_eq!(eab_protected["url"], NEW_ACCOUNT_URL);
        assert!(
            eab_protected.get("nonce").is_none(),
            "RFC 8555 §7.3.4 forbids nonce in EAB protected header"
        );

        let eab_payload: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(eab_payload_b64)
                .expect("eab payload b64"),
        )
        .expect("eab payload json");
        assert_eq!(
            &eab_payload, account_jwk,
            "EAB payload must equal the outer account JWK"
        );

        let signing_input = format!("{eab_protected_b64}.{eab_payload_b64}");
        let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, MAC_KEY);
        let expected_tag = ring::hmac::sign(&hmac_key, signing_input.as_bytes());
        assert_eq!(
            eab_sig_b64,
            URL_SAFE_NO_PAD.encode(expected_tag.as_ref()),
            "EAB signature must be a valid HS256 HMAC over protected.payload"
        );
    }

    // MARK: - ACME Renewal Information (ARI, RFC 9773) tests

    fn self_signed_with_aki(domain: &str, aki_bytes: &[u8], serial_bytes: &[u8]) -> Vec<u8> {
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_identifier_method = rcgen::KeyIdMethod::PreSpecified(aki_bytes.to_vec());
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let issuer = rcgen::Issuer::new(ca_params, &ca_key);

        let mut params = rcgen::CertificateParams::new(vec![domain.to_string()]).unwrap();
        params.use_authority_key_identifier_extension = true;
        params.serial_number = Some(rcgen::SerialNumber::from_slice(serial_bytes));
        params.not_before = std::time::SystemTime::now().into();
        params.not_after =
            (std::time::SystemTime::now() + std::time::Duration::from_secs(90 * 86_400)).into();
        let key = rcgen::KeyPair::generate().unwrap();
        params.signed_by(&key, &issuer).unwrap().der().to_vec()
    }

    /// 🆔 RFC 9773 §4.1: `CertID` is `base64url(AKI).base64url(serial_value_bytes)`.
    #[test]
    fn ari_certificate_id_matches_rfc9773_aki_dot_serial() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let aki = [0x69, 0x88, 0x5b, 0x6b, 0x87, 0x46, 0x40, 0x41];
        let serial = [0x01, 0x23, 0x45, 0x67, 0x89];
        let cert_der = self_signed_with_aki("ari.example", &aki, &serial);

        let cert_id = ari::certificate_id_from_der(&cert_der).expect("derive CertID");
        let expected = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(aki),
            URL_SAFE_NO_PAD.encode(serial)
        );
        assert_eq!(cert_id.to_string(), expected);
    }

    /// 🎲 Uniform window selection stays inside `[start, end]`, and past
    /// `suggestedWindow.start` selects immediate renewal (`now`).
    #[test]
    fn ari_select_renewal_time_handles_future_and_past_windows() {
        let now = 1_750_000_000i64;
        let past_window = ari::AriWindow {
            start_epoch: now - 3600,
            end_epoch: now + 3600,
        };
        assert_eq!(select_renewal_time(&past_window, now), now);

        let future_window = ari::AriWindow {
            start_epoch: now + 10_000,
            end_epoch: now + 20_000,
        };
        let mut seen = std::collections::HashSet::new();
        for _ in 0..32 {
            let chosen = select_renewal_time(&future_window, now);
            assert!(
                chosen >= future_window.start_epoch && chosen <= future_window.end_epoch,
                "selected time {chosen} outside [{}, {}]",
                future_window.start_epoch,
                future_window.end_epoch
            );
            seen.insert(chosen);
        }
        assert!(seen.len() > 1, "window selection should vary randomly");
    }

    /// ⏳ `Retry-After` supports delta-seconds, HTTP-date, missing header, and
    /// clamps under-min / over-max values.
    #[test]
    fn ari_retry_after_parsing_and_clamping() {
        use std::time::{Duration, UNIX_EPOCH};

        let now = UNIX_EPOCH + Duration::from_secs(1_735_689_600); // 2025-01-01T00:00:00Z
        assert_eq!(parse_retry_after_header(None, now), DEFAULT_RETRY_AFTER);
        assert_eq!(parse_retry_after_header(Some(""), now), DEFAULT_RETRY_AFTER);
        assert_eq!(
            parse_retry_after_header(Some("not-a-date"), now),
            DEFAULT_RETRY_AFTER
        );
        assert_eq!(parse_retry_after_header(Some("10"), now), MIN_RETRY_AFTER);
        assert_eq!(parse_retry_after_header(Some("-5"), now), MIN_RETRY_AFTER);
        assert_eq!(
            parse_retry_after_header(Some("+60"), now),
            DEFAULT_RETRY_AFTER
        );
        assert_eq!(
            parse_retry_after_header(Some("999999"), now),
            MAX_RETRY_AFTER
        );
        assert_eq!(
            parse_retry_after_header(Some("3600"), now),
            Duration::from_secs(3600)
        );
        // IMF-fixdate 2 hours after `now` (2025-01-01T02:00:00Z).
        assert_eq!(
            parse_retry_after_header(Some("Wed, 01 Jan 2025 02:00:00 GMT"), now),
            Duration::from_secs(2 * 3600)
        );
        // Past HTTP-date clamps up to MIN_RETRY_AFTER.
        assert_eq!(
            parse_retry_after_header(Some("Tue, 31 Dec 2024 23:00:00 GMT"), now),
            MIN_RETRY_AFTER
        );
        // Far future HTTP-date clamps down to MAX_RETRY_AFTER.
        assert_eq!(
            parse_retry_after_header(Some("Sat, 01 Feb 2025 00:00:00 GMT"), now),
            MAX_RETRY_AFTER
        );
        assert_eq!(clamp_retry_after(Duration::from_secs(1)), MIN_RETRY_AFTER);
        assert_eq!(
            clamp_retry_after(Duration::from_secs(48 * 3600)),
            MAX_RETRY_AFTER
        );
    }

    /// 🧹 `explanationURL` strips ASCII control characters, redacts userinfo,
    /// and bounds byte length.
    #[test]
    fn ari_explanation_url_sanitizes_control_chars_and_bounds_length() {
        assert_eq!(sanitize_explanation_url("   \r\n\t  "), None);
        assert_eq!(
            sanitize_explanation_url("https://user:pass@ca.example/ari\r\n\u{0085}X-Injected: 1"),
            Some("https://<redacted>@ca.example/ariX-Injected: 1".to_string())
        );
        let huge = format!("https://ca.example/{}", "a".repeat(1000));
        let sanitized = sanitize_explanation_url(&huge).expect("bounded url");
        assert_eq!(sanitized.len(), 512);
    }

    /// 🌐 `fetch_renewal_info_with_http` handles valid responses without
    /// `Retry-After`, omits cleanly when directory lacks `renewalInfo`, and
    /// refuses cross-origin `renewalInfo` URLs.
    #[tokio::test]
    async fn ari_fetch_renewal_info_missing_retry_after_absent_dir_and_cross_origin() {
        use std::time::{Duration, UNIX_EPOCH};

        const DIR_URL: &str = "https://acme.example.test/directory";
        struct MockAriHttp {
            dir_body: String,
            ari_retry_after: Option<String>,
            ari_body: String,
            ari_requests: AtomicUsize,
        }
        impl HttpClient for MockAriHttp {
            fn request(
                &self,
                request: hyper::Request<BodyWrapper<Bytes>>,
            ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>>
            {
                let uri = request.uri().to_string();
                let is_dir = uri == DIR_URL;
                let dir_body = self.dir_body.clone();
                let ari_body = self.ari_body.clone();
                let retry_after = self.ari_retry_after.clone();
                if !is_dir {
                    self.ari_requests.fetch_add(1, Ordering::SeqCst);
                }
                Box::pin(async move {
                    let mut builder = hyper::Response::builder().status(200);
                    let body = if is_dir {
                        dir_body
                    } else {
                        if let Some(ra) = retry_after {
                            builder = builder.header("retry-after", ra);
                        }
                        ari_body
                    };
                    Ok(BytesResponse::from(
                        builder
                            .body(http_body_util::Full::new(Bytes::from(body)))
                            .expect("mock response"),
                    ))
                })
            }
        }

        let cert_der = self_signed_with_aki("ari.example", &[1, 2, 3, 4], &[9, 8, 7]);
        let expected_id = ari::certificate_id_from_der(&cert_der).unwrap().to_string();
        let now = UNIX_EPOCH + Duration::from_secs(1_735_689_600);

        // 1. Valid ARI JSON with NO `Retry-After` header still succeeds with default clamped delay.
        let mock_no_ra = MockAriHttp {
            dir_body: serde_json::json!({
                "newNonce": "https://acme.example.test/new-nonce",
                "newAccount": "https://acme.example.test/new-account",
                "newOrder": "https://acme.example.test/new-order",
                "renewalInfo": "https://acme.example.test/ari/"
            })
            .to_string(),
            ari_retry_after: None,
            ari_body: serde_json::json!({
                "suggestedWindow": {
                    "start": "2025-01-02T00:00:00Z",
                    "end": "2025-01-03T00:00:00Z"
                },
                "explanationURL": "https://ca.example/ari\nnotice"
            })
            .to_string(),
            ari_requests: AtomicUsize::new(0),
        };
        let info = ari::fetch_renewal_info_with_http(&mock_no_ra, DIR_URL, &cert_der, now)
            .await
            .expect("ARI fetch must succeed without Retry-After")
            .expect("ARI info must be present");
        assert_eq!(info.cert_id, expected_id);
        assert_eq!(info.retry_after, DEFAULT_RETRY_AFTER);
        assert_eq!(
            info.explanation_url.as_deref(),
            Some("https://ca.example/arinotice")
        );
        let json = info.to_json();
        assert_eq!(json["_uniqueIdentifier"], expected_id);
        assert!(json["suggestedWindow"]["start"].is_string());
        assert!(json["_selectedTime"].is_string());
        assert!(json["_retryAfter"].is_string());
        assert_eq!(mock_no_ra.ari_requests.load(Ordering::SeqCst), 1);

        // 2. Directory without `renewalInfo` returns Ok(None) with zero ARI GETs.
        let mock_no_ari = MockAriHttp {
            dir_body: serde_json::json!({
                "newNonce": "https://acme.example.test/new-nonce",
                "newAccount": "https://acme.example.test/new-account",
                "newOrder": "https://acme.example.test/new-order"
            })
            .to_string(),
            ari_retry_after: None,
            ari_body: String::new(),
            ari_requests: AtomicUsize::new(0),
        };
        assert!(
            ari::fetch_renewal_info_with_http(&mock_no_ari, DIR_URL, &cert_der, now)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(mock_no_ari.ari_requests.load(Ordering::SeqCst), 0);

        // 3. Cross-origin `renewalInfo` URL is refused before sending any GET.
        let mock_cross = MockAriHttp {
            dir_body: serde_json::json!({
                "newNonce": "https://acme.example.test/new-nonce",
                "newAccount": "https://acme.example.test/new-account",
                "newOrder": "https://acme.example.test/new-order",
                "renewalInfo": "https://evil.example.test/ari"
            })
            .to_string(),
            ari_retry_after: None,
            ari_body: String::new(),
            ari_requests: AtomicUsize::new(0),
        };
        assert!(
            ari::fetch_renewal_info_with_http(&mock_cross, DIR_URL, &cert_der, now)
                .await
                .is_err()
        );
        assert_eq!(mock_cross.ari_requests.load(Ordering::SeqCst), 0);

        // 4. `renewalInfo` URL carrying query or fragment is refused before appending CertID.
        for bad_url in [
            "https://acme.example.test/ari?foo=bar",
            "https://acme.example.test/ari#frag",
        ] {
            let mock_bad = MockAriHttp {
                dir_body: serde_json::json!({
                    "newNonce": "https://acme.example.test/new-nonce",
                    "newAccount": "https://acme.example.test/new-account",
                    "newOrder": "https://acme.example.test/new-order",
                    "renewalInfo": bad_url
                })
                .to_string(),
                ari_retry_after: None,
                ari_body: String::new(),
                ari_requests: AtomicUsize::new(0),
            };
            assert!(
                ari::fetch_renewal_info_with_http(&mock_bad, DIR_URL, &cert_der, now)
                    .await
                    .is_err(),
                "expected refusal for {bad_url}"
            );
            assert_eq!(mock_bad.ari_requests.load(Ordering::SeqCst), 0);
        }
    }

    /// 🔁 `create_order_with_replaces` echoes `replaces` when accepted, and
    /// retries ONCE without `replaces` when rejected with `alreadyReplaced` or
    /// mismatched `replaces` echo.
    #[tokio::test]
    async fn ari_new_order_replaces_echo_and_one_shot_fallback() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use http_body_util::BodyExt as _;

        const DIR_URL: &str = "https://acme.example.test/directory";
        const NONCE_URL: &str = "https://acme.example.test/new-nonce";
        const ORDER_URL: &str = "https://acme.example.test/new-order";

        enum Mode {
            Echo,
            AlreadyReplaced,
            MismatchEcho,
        }

        struct MockReplacesHttp {
            mode: Mode,
            order_payloads: Arc<parking_lot::Mutex<Vec<serde_json::Value>>>,
            attempts: AtomicUsize,
        }
        impl HttpClient for MockReplacesHttp {
            fn request(
                &self,
                request: hyper::Request<BodyWrapper<Bytes>>,
            ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>>
            {
                let target = request.uri().to_string();
                let payloads = Arc::clone(&self.order_payloads);
                let attempt =
                    (target == ORDER_URL).then(|| self.attempts.fetch_add(1, Ordering::SeqCst));
                let mode = match self.mode {
                    Mode::Echo => 0u8,
                    Mode::AlreadyReplaced => 1u8,
                    Mode::MismatchEcho => 2u8,
                };

                Box::pin(async move {
                    let (status, location, body) = match target.as_str() {
                        DIR_URL => (
                            200,
                            None,
                            serde_json::json!({
                                "newNonce": NONCE_URL,
                                "newAccount": "https://acme.example.test/new-account",
                                "newOrder": ORDER_URL,
                                "renewalInfo": "https://acme.example.test/ari"
                            })
                            .to_string(),
                        ),
                        NONCE_URL => (200, None, String::new()),
                        ORDER_URL => {
                            let raw = request
                                .into_body()
                                .collect()
                                .await
                                .expect("collect body")
                                .to_bytes();
                            let jws: serde_json::Value = serde_json::from_slice(&raw).unwrap();
                            let payload_b64 = jws["payload"].as_str().unwrap();
                            let payload: serde_json::Value = serde_json::from_slice(
                                &URL_SAFE_NO_PAD.decode(payload_b64).unwrap(),
                            )
                            .unwrap();
                            let replaces = payload.get("replaces").cloned();
                            payloads.lock().push(payload);

                            match (mode, attempt.unwrap_or(0)) {
                                (0, _) => (
                                    201,
                                    Some("https://acme.example.test/order/1"),
                                    serde_json::json!({
                                        "status": "pending",
                                        "authorizations": [],
                                        "finalize": "https://acme.example.test/order/1/finalize",
                                        "replaces": replaces,
                                    })
                                    .to_string(),
                                ),
                                (1, 0) => (
                                    409,
                                    None,
                                    serde_json::json!({
                                        "type": "urn:ietf:params:acme:error:alreadyReplaced",
                                        "detail": "certificate already replaced",
                                        "status": 409
                                    })
                                    .to_string(),
                                ),
                                (2, 0) => (
                                    201,
                                    Some("https://acme.example.test/order/1"),
                                    serde_json::json!({
                                        "status": "pending",
                                        "authorizations": [],
                                        "finalize": "https://acme.example.test/order/1/finalize",
                                        "replaces": "wrong.serial",
                                    })
                                    .to_string(),
                                ),
                                _ => (
                                    201,
                                    Some("https://acme.example.test/order/2"),
                                    serde_json::json!({
                                        "status": "pending",
                                        "authorizations": [],
                                        "finalize": "https://acme.example.test/order/2/finalize"
                                    })
                                    .to_string(),
                                ),
                            }
                        }
                        unexpected => panic!("unexpected mock ACME request to {unexpected}"),
                    };

                    let mut builder = hyper::Response::builder()
                        .status(status)
                        .header("replay-nonce", "next-nonce");
                    if let Some(loc) = location {
                        builder = builder.header("location", loc);
                    }
                    Ok(BytesResponse::from(
                        builder
                            .body(http_body_util::Full::new(Bytes::from(body)))
                            .unwrap(),
                    ))
                })
            }
        }

        let cert_der = self_signed_with_aki("ari.example", &[5, 6, 7], &[1, 2, 3]);
        let cert_id = ari::certificate_id_from_der(&cert_der).unwrap();
        let creds_json = serde_json::json!({
            "id": "https://acme.example.test/acct/1",
            "key_pkcs8": "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJVWC_QzOTCS5vtsJp2IG-UDc8cdDfeoKtxSZxaznM-mhRANCAAQenCPoGgPFTdPJ7VLLKt56RxPlYT1wNXnHc54PEyBg3LxKaH0-sJkX0mL8LyPEdsfL_Oz4TxHkWLJGrXVtNhfH",
            "directory": DIR_URL
        })
        .to_string();

        for (mode, expected_attempts) in [
            (Mode::Echo, 1usize),
            (Mode::AlreadyReplaced, 2usize),
            (Mode::MismatchEcho, 2usize),
        ] {
            let payloads = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let http = MockReplacesHttp {
                mode,
                order_payloads: Arc::clone(&payloads),
                attempts: AtomicUsize::new(0),
            };
            let credentials: AccountCredentials = serde_json::from_str(&creds_json).unwrap();
            let account = Account::builder_with_http(Box::new(http))
                .from_credentials(credentials)
                .await
                .unwrap();
            let mut order = create_order_with_replaces(
                &account,
                &[Identifier::Dns("ari.example".to_string())],
                Some(cert_id.clone()),
            )
            .await
            .expect("order creation must succeed");

            let recorded = payloads.lock().clone();
            assert_eq!(recorded.len(), expected_attempts);
            assert_eq!(
                recorded[0].get("replaces").and_then(|v| v.as_str()),
                Some(cert_id.to_string().as_str())
            );
            if expected_attempts == 2 {
                assert!(
                    recorded[1].get("replaces").is_none(),
                    "fallback retry must omit replaces"
                );
            } else {
                assert_eq!(
                    order.state().replaces.as_ref().map(ToString::to_string),
                    Some(cert_id.to_string())
                );
            }
        }
    }
}
