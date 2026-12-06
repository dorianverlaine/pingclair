// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔐 In-process JWT runtime state, header extraction, and JWKS background warmup (#359).
//!
//! Signature verification and claim parsing happen in `pingclair-tls::jwt`; this
//! module precompiles handler plans once per [`ProxyState`], extracts bearer tokens
//! lock-free on the HTTP/1, HTTP/2, and HTTP/3 request paths, and reuses active
//! `JwksFeed` instances across reloads and sibling routes.

use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

use http::header::HeaderName;
use pingclair_core::config::{JwtConfig, build_jwt_verifier_spec};
use pingclair_tls::jwt::{
    JwksFeed, JwksFeedConfig, JwksRefreshGuard, JwtClaims, JwtKeySource, JwtVerifier,
    JwtVerifyError,
};

use crate::server::PingclairProxy;

/// 🧵 Shared background Tokio handle registered by the binary runner for JWKS refreshes.
static BG_RUNTIME: OnceLock<tokio::runtime::Handle> = OnceLock::new();
/// 🧵 Fallback single-thread Tokio runtime for standalone proxy/H3 unit tests outside `run.rs`.
static FALLBACK_RUNTIME: OnceLock<tokio::runtime::Handle> = OnceLock::new();

/// 🔌 Registers the shared background Tokio runtime used to poll `jwks_url` feeds.
pub fn register_background_runtime(handle: tokio::runtime::Handle) {
    let _ = BG_RUNTIME.set(handle);
}

fn background_runtime_handle() -> tokio::runtime::Handle {
    if let Some(handle) = BG_RUNTIME.get() {
        return handle.clone();
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        return handle;
    }
    FALLBACK_RUNTIME
        .get_or_init(|| {
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            std::thread::Builder::new()
                .name("pingclair-jwks-bg".to_string())
                .spawn(move || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("build JWKS background Tokio runtime");
                    let handle = runtime.handle().clone();
                    let _ = tx.send(handle);
                    runtime.block_on(std::future::pending::<()>());
                })
                .expect("spawn JWKS background thread");
            rx.recv().expect("receive JWKS background runtime handle")
        })
        .clone()
}

/// 🔐 Precompiled verifier and optional live JWKS feed for one `HandlerConfig::Jwt`.
pub(crate) struct JwtPlan {
    header_name: HeaderName,
    is_authorization_header: bool,
    verifier: Arc<JwtVerifier>,
    jwks_feed: Option<(Arc<JwksFeed>, Arc<JwksRefreshGuard>)>,
    feed_config: Option<JwksFeedConfig>,
}

/// 🚫 HTTP `401 Unauthorized` metadata returned when a request fails JWT verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct JwtRejection {
    pub(crate) www_authenticate: &'static str,
}

impl JwtPlan {
    /// 🏗️ Compiles one `JwtConfig` and spawns or reuses its `JwksFeed` background fetcher.
    pub(crate) fn compile(
        config: &JwtConfig,
        reusable_feeds: &[(JwksFeedConfig, Arc<JwksFeed>, Arc<JwksRefreshGuard>)],
    ) -> Result<Self, String> {
        let spec = build_jwt_verifier_spec(config)?;
        if let Some(feed_cfg) = spec.jwks_feed {
            let (feed, guard) = if let Some((_, feed, guard)) = reusable_feeds
                .iter()
                .find(|(existing_cfg, _, _)| existing_cfg == &feed_cfg)
            {
                (Arc::clone(feed), Arc::clone(guard))
            } else {
                let feed = Arc::new(JwksFeed::new(feed_cfg.clone())?);
                let guard = Arc::new(feed.spawn_refresh_loop(&background_runtime_handle()));
                (feed, guard)
            };
            let verifier = Arc::new(JwtVerifier::new(
                spec.policy,
                JwtKeySource::Jwks(Arc::clone(&feed)),
            )?);
            return Ok(Self {
                header_name: spec.header_name,
                is_authorization_header: spec.is_authorization_header,
                verifier,
                jwks_feed: Some((feed, guard)),
                feed_config: Some(feed_cfg),
            });
        }

        let keys = spec.static_keys.ok_or_else(|| {
            "`jwt` static configuration produced no verification keys".to_string()
        })?;
        let verifier = Arc::new(JwtVerifier::new(spec.policy, JwtKeySource::Static(keys))?);
        Ok(Self {
            header_name: spec.header_name,
            is_authorization_header: spec.is_authorization_header,
            verifier,
            jwks_feed: None,
            feed_config: None,
        })
    }

    /// ♻️ Exposes any live JWKS feed owned by this plan so reloads can reuse it cleanly.
    pub(crate) fn reusable_feed(
        &self,
    ) -> Option<(JwksFeedConfig, Arc<JwksFeed>, Arc<JwksRefreshGuard>)> {
        let (cfg, (feed, guard)) = (self.feed_config.as_ref()?, self.jwks_feed.as_ref()?);
        Some((cfg.clone(), Arc::clone(feed), Arc::clone(guard)))
    }

    /// ☁️ Returns the live `JwksFeed` if this plan polls a remote JWKS endpoint.
    pub(crate) fn jwks_feed(&self) -> Option<&Arc<JwksFeed>> {
        self.jwks_feed.as_ref().map(|(feed, _)| feed)
    }

    /// 🔒 Validates request headers against the precompiled verifier without network I/O.
    ///
    /// Never logs raw JWTs or claim payloads; failures record only the operator-safe
    /// error category and return the standard `WWW-Authenticate` challenge.
    pub(crate) fn verify_request(
        &self,
        headers: &http::HeaderMap,
    ) -> Result<Arc<JwtClaims>, JwtRejection> {
        let mut values = headers.get_all(&self.header_name).iter();
        let Some(first) = values.next() else {
            tracing::debug!(
                header = %self.header_name,
                reason = "missing_token",
                "🔐 jwt rejected request without auth header"
            );
            return Err(JwtRejection {
                www_authenticate: "Bearer",
            });
        };
        if values.next().is_some() {
            tracing::debug!(
                header = %self.header_name,
                reason = "multiple_auth_headers",
                "🔐 jwt rejected request with multiple auth headers"
            );
            return Err(JwtRejection {
                www_authenticate: "Bearer error=\"invalid_request\"",
            });
        }
        let Ok(raw) = first.to_str() else {
            tracing::debug!(
                header = %self.header_name,
                reason = "non_utf8_header",
                "🔐 jwt rejected non-ASCII auth header"
            );
            return Err(JwtRejection {
                www_authenticate: "Bearer error=\"invalid_token\"",
            });
        };

        let token = match extract_token(raw, self.is_authorization_header) {
            Ok(token) => token,
            Err(www_authenticate) => {
                tracing::debug!(
                    header = %self.header_name,
                    reason = "malformed_auth_header",
                    "🔐 jwt rejected malformed or non-Bearer auth header"
                );
                return Err(JwtRejection { www_authenticate });
            }
        };

        match self.verifier.verify(token) {
            Ok(claims) => Ok(Arc::new(claims)),
            Err(error) => {
                if matches!(
                    error,
                    JwtVerifyError::JwksUnavailable | JwtVerifyError::JwksStale
                ) {
                    tracing::warn!(
                        error = %error,
                        "⚠️ jwt rejected request because JWKS keys are unavailable or stale"
                    );
                } else {
                    tracing::debug!(error = %error, "🔐 jwt verification rejected token");
                }
                Err(JwtRejection {
                    www_authenticate: "Bearer error=\"invalid_token\"",
                })
            }
        }
    }
}

/// 🔍 Extracts the compact JWS slice from an `Authorization` or custom header value.
fn extract_token(raw: &str, require_bearer_scheme: bool) -> Result<&str, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Bearer");
    }
    let has_bearer_prefix = trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "));
    if require_bearer_scheme {
        if !has_bearer_prefix {
            return Err("Bearer");
        }
        let token = trimmed[7..].trim();
        if token.is_empty() || token.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err("Bearer error=\"invalid_token\"");
        }
        return Ok(token);
    }
    let token = if has_bearer_prefix {
        trimmed[7..].trim()
    } else {
        trimmed
    };
    if token.is_empty() {
        return Err("Bearer");
    }
    if token.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err("Bearer error=\"invalid_token\"");
    }
    Ok(token)
}

/// ☁️ Pre-warms every distinct initial JWKS feed before listener readiness is announced.
///
/// Failures are logged by [`JwksFeed::warm_once`] and do not abort server startup so a
/// transient upstream IdP outage recovers cleanly on the background schedule.
pub async fn warm_initial_jwks_feeds<'a>(proxies: impl IntoIterator<Item = &'a PingclairProxy>) {
    let mut seen: HashSet<usize> = HashSet::new();
    let mut feeds: Vec<Arc<JwksFeed>> = Vec::new();
    for proxy in proxies {
        for state in proxy.active_states() {
            for feed in state.jwks_feeds() {
                let key = Arc::as_ptr(feed) as usize;
                if seen.insert(key) {
                    feeds.push(Arc::clone(feed));
                }
            }
        }
    }
    if feeds.is_empty() {
        return;
    }
    let mut join_set = tokio::task::JoinSet::new();
    for feed in feeds {
        join_set.spawn(async move {
            let _ = feed.warm_once().await;
        });
    }
    while let Some(res) = join_set.join_next().await {
        if let Err(err) = res {
            tracing::warn!(error = %err, "⚠️ JWKS initial warmup task ended unexpectedly");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_token_enforces_bearer_only_on_authorization_header() {
        assert_eq!(extract_token("Bearer a.b.c", true), Ok("a.b.c"));
        assert_eq!(extract_token("bearer   a.b.c  ", true), Ok("a.b.c"));
        assert_eq!(extract_token("Basic dXNlcjpwYXNz", true), Err("Bearer"));
        assert_eq!(extract_token("a.b.c", true), Err("Bearer"));
        assert_eq!(extract_token("Bearer ", true), Err("Bearer"));
        assert_eq!(
            extract_token("Bearer a.b.c extra", true),
            Err("Bearer error=\"invalid_token\"")
        );

        assert_eq!(extract_token("a.b.c", false), Ok("a.b.c"));
        assert_eq!(extract_token("Bearer a.b.c", false), Ok("a.b.c"));
        assert_eq!(
            extract_token("a.b.c d.e.f", false),
            Err("Bearer error=\"invalid_token\"")
        );
    }
}
