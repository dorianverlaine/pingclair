// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Admin API Server

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore};

use pingclair_core::config::{AdminConfig, PingclairConfig};
use pingclair_core::server::metric_method;

use crate::auth::{
    ApiKeyAuth, AuthDecision, OriginPolicy, authorize, host_allowed, origin_allowed,
};
use crate::config_diagnostics::missing_path_message;
use crate::config_etag::config_response;
use crate::config_tree::{self, Mode, TreeError};

/// 🧭 Shared state for one admin server connection.
struct AdminState {
    shutdown: Arc<Notify>,
    autosave: Option<PathBuf>,
    publisher: Option<Arc<dyn pingclair_proxy::server::ConfigPublisher>>,
    policy: Arc<AdminPolicy>,
}

/// 🔐 One immutable Admin generation binds access policy to its document.
struct AdminPolicySnapshot {
    enabled: bool,
    auth: Option<Arc<ApiKeyAuth>>,
    origins: Arc<OriginPolicy>,
    revision: u64,
    document: Value,
}

/// 🔐 A prepared Admin policy that has not been published yet.
pub struct PreparedAdminPolicy {
    snapshot: Arc<AdminPolicySnapshot>,
}

/// 🔄 Snapshot of startup-baked certificate renewal window ratios.
///
/// `CertStore` captures both the global default and per-site ratios when the
/// TLS manager is initialized, so any change requires a process restart.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RenewalWindowSnapshot {
    global_bits: Option<u64>,
    sites: Vec<(Vec<String>, u64)>,
}

impl RenewalWindowSnapshot {
    fn from_document(document: &Value) -> Self {
        let global_bits = document
            .get("global")
            .and_then(|global| global.get("renewal_window_ratio"))
            .and_then(Value::as_f64)
            .map(f64::to_bits);

        let mut sites: Vec<(Vec<String>, u64)> = document
            .get("servers")
            .and_then(Value::as_array)
            .map(|servers| {
                servers
                    .iter()
                    .filter_map(|server| {
                        let ratio = server
                            .get("tls")
                            .and_then(|tls| tls.get("renewal_window_ratio"))
                            .and_then(Value::as_f64)?;
                        let mut names: Vec<String> = server
                            .get("names")
                            .and_then(Value::as_array)
                            .map(|items| {
                                items
                                    .iter()
                                    .filter_map(Value::as_str)
                                    .filter(|name| !name.is_empty())
                                    .map(|name| name.trim_end_matches('.').to_ascii_lowercase())
                                    .collect()
                            })
                            .unwrap_or_default();
                        if names.is_empty()
                            && let Some(name) = server
                                .get("name")
                                .and_then(Value::as_str)
                                .filter(|name| !name.is_empty())
                        {
                            names.push(name.trim_end_matches('.').to_ascii_lowercase());
                        }
                        names.sort();
                        names.dedup();
                        Some((names, ratio.to_bits()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        sites.sort();

        Self { global_bits, sites }
    }
}

/// 🔐 Publishes access policy and its config document as one request-time snapshot.
///
/// Connections do not capture this policy. Every request loads it immediately
/// before authorization, so a key rotation also applies to the next request on
/// an already-open HTTP connection.
pub struct AdminPolicy {
    bound_listen: String,
    listener_available: bool,
    renewal_windows: RenewalWindowSnapshot,
    current: ArcSwap<AdminPolicySnapshot>,
}

impl AdminPolicy {
    /// 🏗️ Creates the policy installed before the Admin listener accepts traffic.
    pub fn new(
        bound_listen: String,
        config: Option<&AdminConfig>,
        listener_available: bool,
        document: Value,
    ) -> Self {
        let enabled = config.is_some_and(|admin| admin.enabled) && listener_available;
        let auth = config
            .and_then(|admin| admin.api_key.as_ref())
            .map(|key| Arc::new(ApiKeyAuth::new(key.expose())));
        let origins = Arc::new(OriginPolicy {
            allowed: config
                .map(|admin| admin.origins.clone())
                .unwrap_or_default(),
            enforce: config.is_some_and(|admin| admin.enforce_origin),
            listen: bound_listen.clone(),
        });
        let renewal_windows = RenewalWindowSnapshot::from_document(&document);
        Self {
            bound_listen,
            listener_available,
            renewal_windows,
            current: ArcSwap::from_pointee(AdminPolicySnapshot {
                enabled,
                auth,
                origins,
                revision: 0,
                document,
            }),
        }
    }

    /// 🧪 Builds the next policy without changing what any request sees.
    pub fn prepare(
        &self,
        config: Option<&AdminConfig>,
        document: Value,
    ) -> Result<PreparedAdminPolicy, pingclair_proxy::server::ConfigApplyError> {
        let enabled = config.is_some_and(|admin| admin.enabled);
        if enabled && !self.listener_available {
            return Err(pingclair_proxy::server::ConfigApplyError::restart_required(
                "enabling the Admin API requires a restart because no Admin listener was started",
            ));
        }
        if let Some(admin) = config
            && admin.listen != self.bound_listen
        {
            return Err(pingclair_proxy::server::ConfigApplyError::restart_required(
                format!(
                    "changing the Admin listen address from {} to {} requires a restart",
                    self.bound_listen, admin.listen
                ),
            ));
        }
        // 🔄 `CertStore` captures renewal window ratios once at startup, so
        // accepting a change here would report success while renewing on the
        // old schedule.
        if RenewalWindowSnapshot::from_document(&document) != self.renewal_windows {
            return Err(pingclair_proxy::server::ConfigApplyError::restart_required(
                "tls renewal_window_ratio changed",
            ));
        }

        let current_revision = self.current.load().revision;
        let auth = config
            .and_then(|admin| admin.api_key.as_ref())
            .map(|key| Arc::new(ApiKeyAuth::new(key.expose())));
        let origins = Arc::new(OriginPolicy {
            allowed: config
                .map(|admin| admin.origins.clone())
                .unwrap_or_default(),
            enforce: config.is_some_and(|admin| admin.enforce_origin),
            listen: self.bound_listen.clone(),
        });
        Ok(PreparedAdminPolicy {
            snapshot: Arc::new(AdminPolicySnapshot {
                enabled,
                auth,
                origins,
                revision: current_revision.wrapping_add(1),
                document,
            }),
        })
    }

    /// 📣 Publishes a policy only after the data-plane transaction is ready.
    pub fn publish(&self, prepared: PreparedAdminPolicy) {
        self.current.store(prepared.snapshot);
    }

    /// 🔢 Returns the access-policy generation used to authorize new requests.
    pub fn revision(&self) -> u64 {
        self.current.load().revision
    }

    fn snapshot(&self) -> Arc<AdminPolicySnapshot> {
        self.current.load_full()
    }
}

/// 🧭 Everything the admin server needs beyond its socket address.
pub struct AdminServerOptions {
    pub shutdown: Arc<Notify>,
    pub autosave: Option<PathBuf>,
    pub publisher: Option<Arc<dyn pingclair_proxy::server::ConfigPublisher>>,
    pub policy: Arc<AdminPolicy>,
}

/// 🧭 Read-only context threaded through the config mutation helpers.
struct ApplyContext<'a> {
    document: &'a Value,
    autosave: Option<&'a Path>,
    publisher: Option<&'a dyn pingclair_proxy::server::ConfigPublisher>,
    authorized_revision: u64,
    policy: &'a AdminPolicy,
    if_match: Option<String>,
}

/// 🚦 Maximum concurrent Admin API connections accepted at once.
///
/// The Admin listener handles low-rate control-plane traffic. Bounding active
/// connections prevents a peer from exhausting file descriptors or spawning
/// unbounded tasks by holding sockets open.
const MAX_ADMIN_CONNECTIONS: usize = 64;

/// ⏱️ Deadline for reading request headers on an Admin API connection.
///
/// Closes slow-header clients instead of letting them hold a connection permit
/// indefinitely.
const ADMIN_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// ⏱️ Hard lifetime ceiling for a single Admin API connection.
///
/// `hyper` 1.12 HTTP/1 has no idle keep-alive timeout option, so wrapping
/// `serve_connection` ensures idle or slow-body clients release their permit.
const ADMIN_CONNECTION_TIMEOUT: Duration = Duration::from_secs(60);

/// 🔧 Serves one HTTP/1 Admin API connection with header and lifetime timeouts.
async fn serve_admin_connection<I>(
    io: TokioIo<I>,
    state: Arc<AdminState>,
    peer_addr: SocketAddr,
    header_read_timeout: Duration,
    connection_timeout: Duration,
) -> Result<Result<(), hyper::Error>, tokio::time::error::Elapsed>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let serving = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(header_read_timeout)
        .serve_connection(
            io,
            service_fn(move |req| handle_request(req, state.clone(), peer_addr)),
        );
    tokio::time::timeout(connection_timeout, serving).await
}

/// 🔧 Serves the admin API on a listener the caller has already bound.
///
/// 🚫 The bind happens at startup, next to the data-plane listeners, so a taken
/// admin port stops the process instead of leaving a server that looks healthy
/// and refuses every admin call. This function only adopts the socket.
pub async fn run_admin_server(
    listener: std::net::TcpListener,
    options: AdminServerOptions,
) -> pingclair_core::Result<()> {
    let addr = listener
        .local_addr()
        .map_err(|e| pingclair_core::Error::Server(format!("Admin API listener: {e}")))?;
    let listener = listener
        .set_nonblocking(true)
        .and_then(|()| TcpListener::from_std(listener))
        .map_err(|e| pingclair_core::Error::Server(format!("Admin API listener: {e}")))?;

    let initial_policy = options.policy.snapshot();
    if initial_policy.auth.is_none() {
        tracing::warn!(
            "⚠️  Admin API is running WITHOUT authentication: no `api_key` configured. \
             Only loopback clients are allowed; use loopback with an SSH/TLS tunnel or \
             set `admin.api_key` plus `insecure_allow_plaintext_remote_admin`."
        );
    }
    if !addr.ip().is_loopback() {
        tracing::warn!(
            %addr,
            "⚠️  Admin API is bound to a non-loopback address over PLAINTEXT HTTP \
             via `insecure_allow_plaintext_remote_admin`; bearer keys and configs are \
             unencrypted in transit."
        );
    }

    tracing::info!("🔧 Admin API listening on http://{}", addr);
    let connections = Arc::new(Semaphore::new(MAX_ADMIN_CONNECTIONS));

    loop {
        let (stream, peer_addr) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("🔧 Admin accept error: {}", e);
                continue;
            }
        };

        // 🛡️ Acquire before spawning so a flood of connections cannot pile up
        // waiting tasks; when the cap is reached, drop the socket immediately.
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            tracing::warn!(
                %peer_addr,
                max_connections = MAX_ADMIN_CONNECTIONS,
                "🔧 Admin API connection cap reached; dropping connection"
            );
            drop(stream);
            continue;
        };

        let io = TokioIo::new(stream);
        let state = Arc::new(AdminState {
            shutdown: options.shutdown.clone(),
            autosave: options.autosave.clone(),
            publisher: options.publisher.clone(),
            policy: options.policy.clone(),
        });

        tokio::task::spawn(async move {
            let _permit = permit;
            match serve_admin_connection(
                io,
                state,
                peer_addr,
                ADMIN_HEADER_READ_TIMEOUT,
                ADMIN_CONNECTION_TIMEOUT,
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    tracing::error!("🔧 Error serving connection: {:?}", err);
                }
                Err(_) => {
                    tracing::warn!(
                        %peer_addr,
                        timeout_secs = ADMIN_CONNECTION_TIMEOUT.as_secs(),
                        "🔧 Admin API connection timed out"
                    );
                }
            }
        });
    }
}

async fn handle_request(
    req: Request<hyper::body::Incoming>,
    state: Arc<AdminState>,
    peer_addr: SocketAddr,
) -> Result<Response<Full<Bytes>>, Infallible> {
    // 🍃 Classified before the request is consumed, and skipped entirely when
    // collection is off so nothing touches the registry. Both labels are
    // `&'static str`, so this allocates nothing either way.
    let metric_labels = pingclair_proxy::metrics::enabled().then(|| {
        (
            metric_method(req.method()),
            metric_endpoint(req.uri().path()),
        )
    });
    let response = handle_request_inner(req, &state, peer_addr).await?;
    if let Some((method, endpoint)) = metric_labels {
        // 📊 Count every admin request by endpoint class and status (MT-3).
        // Deliberately *including* the rejected ones: a spike in 401s is the
        // signal an operator most wants from this metric, and it is safe to
        // record before authentication precisely because the label set is fixed.
        pingclair_proxy::metrics::ADMIN_REQUESTS_TOTAL
            .with_label_values(&[method, endpoint, response.status().as_str()])
            .inc();
    }
    Ok(response)
}

// MARK: - Metric labels

/// 📊 The endpoint class for a request path — one of a fixed set.
///
/// 🛡️ This exists because the label used to be the raw request path. A
/// Prometheus label value becomes a permanent series, and the series outlives
/// the request that created it, so anything that can reach this listener and
/// invent paths decides how much memory the process holds. Authentication is no
/// defence: the counter records the 401 too, and it has to, because a spike in
/// rejections is the thing worth alerting on. The fix is therefore not "count
/// later" but "count something the request cannot choose".
///
/// 📌 The arms below mirror the router in [`handle_request_inner`], and they are
/// kept next to it for that reason. They are not derived from it, so a route
/// added there and forgotten here reports as `unknown` — less informative, still
/// bounded, which is the right way round for this to fail.
fn metric_endpoint(path: &str) -> &'static str {
    match path {
        "/health" => "health",
        "/live" => "live",
        "/ready" => "ready",
        "/metrics" => "metrics",
        "/config" | "/config/" => "config",
        "/cache" | "/cache/" => "cache",
        "/cache/purge" => "cache_purge",
        "/reverse_proxy/upstreams" => "reverse_proxy_upstreams",
        "/load" => "load",
        "/adapt" => "adapt",
        "/stop" => "stop",
        // 🌲 Everything under `/config` is one class whatever the traversal
        // names, and the same for `/id`. The prefix — not the suffix — is what
        // the router keys on, so a class per prefix is the honest summary.
        _ if path.starts_with("/config") => "config_path",
        _ if path.starts_with("/id/") => "id_path",
        _ => "unknown",
    }
}

async fn handle_request_inner(
    req: Request<hyper::body::Incoming>,
    state: &AdminState,
    peer_addr: SocketAddr,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let shutdown = &state.shutdown;
    let autosave = state.autosave.as_deref();
    let publisher = state.publisher.as_deref();
    // 📦 Authorization and traversal use one generation even if a reload publishes.
    let access_policy = state.policy.snapshot();
    let document = &access_policy.document;
    if !access_policy.enabled {
        return Ok(response(
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"admin API disabled by the active configuration"}"#,
        ));
    }
    let ctx = ApplyContext {
        document,
        autosave,
        publisher,
        authorized_revision: access_policy.revision,
        policy: &state.policy,
        if_match: if req.uri().path() == "/config" || req.uri().path().starts_with("/config/") {
            req.headers()
                .get(hyper::header::IF_MATCH)
                .map(|value| value.to_str().unwrap_or_default().to_owned())
        } else {
            None
        },
    };
    let authorization = req
        .headers()
        .get(hyper::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    // 🛡️ The origin check runs before authentication, because it answers a
    // different question: not "who is this" but "should a browser be able to
    // make this request at all". A valid API key embedded in a page on another
    // site is still a cross-site request.
    let origin = req
        .headers()
        .get(hyper::header::ORIGIN)
        .and_then(|v| v.to_str().ok());
    if !origin_allowed(&access_policy.origins, origin, peer_addr.ip()) {
        return Ok(response(
            StatusCode::FORBIDDEN,
            r#"{"error":"origin not allowed"}"#,
        ));
    }

    // 🏠 The Origin check above answers "may a browser talk to this endpoint".
    // A DNS-rebinding page becomes same-origin after the rebind, so its GET
    // carries no Origin; the Host check is what keeps that page from reading
    // `/config` on a loopback Admin listener. See `auth::host_allowed`.
    let host = req
        .headers()
        .get(hyper::header::HOST)
        .and_then(|value| value.to_str().ok())
        .or_else(|| req.uri().authority().map(|authority| authority.as_str()));
    if !host_allowed(&access_policy.origins, host) {
        return Ok(response(
            StatusCode::FORBIDDEN,
            r#"{"error":"host not allowed"}"#,
        ));
    }

    match authorize(access_policy.auth.as_deref(), authorization, peer_addr.ip()) {
        AuthDecision::Allowed => {}
        AuthDecision::Unauthorized => {
            // 🔐 RFC 9110 §15.5.2: a 401 must name the scheme that would
            // succeed, and `authorize` accepts only `Authorization: Bearer`.
            let mut unauthorized =
                response(StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#);
            let headers = unauthorized.headers_mut();
            headers.insert(
                hyper::header::WWW_AUTHENTICATE,
                hyper::header::HeaderValue::from_static("Bearer"),
            );
            headers.insert(
                hyper::header::CONTENT_TYPE,
                hyper::header::HeaderValue::from_static("application/json"),
            );
            return Ok(unauthorized);
        }
        AuthDecision::Forbidden => {
            return Ok(response(StatusCode::FORBIDDEN, r#"{"error":"forbidden"}"#));
        }
    }

    let request_path = req.uri().path().to_string();
    match (req.method(), request_path.as_str()) {
        (&Method::GET, "/health") => Ok(Response::new(Full::new(Bytes::from(
            r#"{"status":"healthy"}"#,
        )))),
        // 🩺 Liveness: is this process worth keeping? A `no` means restart.
        // It stays true while draining, because a process finishing the
        // connections it already accepted is doing the right thing and killing
        // it would cut them.
        (&Method::GET, "/live") => {
            let phase = pingclair_proxy::readiness::phase();
            Ok(response(
                StatusCode::OK,
                &format!(r#"{{"status":"live","phase":"{}"}}"#, phase.as_str()),
            ))
        }
        // 🚦 Readiness: should traffic come here *now*? A `no` means route
        // around and retry. 503 rather than 200-with-a-body, because every
        // orchestrator and load balancer already understands the status code
        // and most of them never read the body.
        (&Method::GET, "/ready") => {
            let phase = pingclair_proxy::readiness::phase();
            let status = if phase.is_ready() {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            };
            Ok(response(
                status,
                &format!(
                    r#"{{"ready":{},"phase":"{}"}}"#,
                    phase.is_ready(),
                    phase.as_str()
                ),
            ))
        }
        (&Method::GET, "/metrics") => {
            // 📌 Prometheus text exposition, whatever the client asked for:
            // this build writes no OpenMetrics body, so it advertises none
            // (#45). `metrics { disable_openmetrics }` describes the same fact
            // from the configuration side.
            let buffer = pingclair_proxy::metrics::gather();
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "text/plain; version=0.0.4")
                .body(Full::new(Bytes::from(buffer)))
                .unwrap())
        }
        (&Method::GET, path) if path == "/config" || path == "/config/" => {
            // 🧭 Exports the active document for reading or traversal.
            //
            // 🙈 Secrets are masked: the repository rule is that admin dumps
            // never carry them, and this one would otherwise hand out the very
            // key that guards it. A masked export can still be POSTed back:
            // `/load` restores each placeholder from the running document at
            // the same secret position, so an edit beside the secrets does not
            // require re-typing them.
            let masked = crate::redaction::redacted(document);
            Ok(config_response(path, &masked))
        }
        (&Method::GET, path) if path.starts_with("/config/") => {
            let segments = normalize_config_segments(config_tree::segments_from_path(
                &path["/config/".len()..],
            ));
            let guard = document;
            // 🙈 Masked before traversal, so `/config/admin/api_key` is masked
            // too: a bare string has no key left to recognise it by.
            let masked = crate::redaction::redacted(guard);
            match config_tree::get(&masked, &segments) {
                Ok(node) => Ok(config_response(path, node)),
                Err(TreeError::NotFound) => Ok(config_response(path, &Value::Null)),
                Err(error) => Ok(response(
                    StatusCode::NOT_FOUND,
                    &serde_json::json!({
                        "error": missing_path_message(guard, &segments, &error)
                    })
                    .to_string(),
                )),
            }
        }
        // 🩺 The upstream inventory.
        //
        // 📌 Caddy answers this from the live load balancers and includes
        // per-upstream request and failure counters. Those are not published out
        // of the proxy yet, so this reports the addresses the configuration
        // names and nothing else. An address list is what a health check
        // enumerates; a counter that reads `0` because nobody counts is worse
        // than one that is absent, which is why they are left out.
        //
        // 🚫 The endpoint used to be missing, so the same health check got a
        // `404` — indistinguishable from a deployment with no upstreams at all.
        (&Method::GET, "/reverse_proxy/upstreams") => {
            let guard = document;
            let upstreams: Vec<serde_json::Value> = collected_upstreams(guard)
                .into_iter()
                .map(|address| serde_json::json!({ "address": address }))
                .collect();
            let json = serde_json::to_string(&upstreams).unwrap_or_else(|_| "[]".to_string());
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "application/json")
                .body(Full::new(Bytes::from(json)))
                .unwrap())
        }
        // 🗄️ Read-only view of the shared response store. Answers the two
        // questions an operator has when caching misbehaves: how full is it,
        // and against what ceiling.
        (&Method::GET, path) if path == "/cache" || path == "/cache/" => {
            let json = serde_json::to_string_pretty(&pingclair_proxy::server::cache_status())
                .unwrap_or_default();
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "application/json")
                .body(Full::new(Bytes::from(json)))
                .unwrap())
        }
        // 🧹 Drops one stored response, addressed by the same host and target
        // the request path uses. Deliberately not a "purge everything" button:
        // an operator purges because one page changed, and dumping every other
        // route's warm entries turns that into an origin traffic spike.
        //
        // 🔐 Authentication is the gate above this match, so this endpoint is
        // protected on the same terms as `/load` — an unauthenticated purge is
        // a free cache-busting denial-of-service against the origin.
        (&Method::POST, "/cache/purge") => {
            let body_bytes = match read_bounded_body(req).await {
                Ok(bytes) => bytes,
                Err(BodyError::TooLarge) => {
                    return Ok(response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        r#"{"error":"request body too large"}"#,
                    ));
                }
                Err(BodyError::Incomplete) => {
                    return Ok(response(
                        StatusCode::BAD_REQUEST,
                        r#"{"error":"could not read request body"}"#,
                    ));
                }
            };
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct PurgeRequest {
                host: String,
                path: String,
            }
            let Ok(purge) = serde_json::from_slice::<PurgeRequest>(&body_bytes) else {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    r#"{"error":"expected {\"host\":\"...\",\"path\":\"...\"}"}"#,
                ));
            };
            // 📢 The boolean is reported rather than swallowed. "Purged
            // nothing" and "purged something" look identical from the outside,
            // and an operator who cannot tell them apart cannot tell a working
            // purge from a key that no longer matches.
            let purged =
                pingclair_proxy::server::purge_cached_response(&purge.host, &purge.path).await;
            Ok(response(
                StatusCode::OK,
                &format!(r#"{{"purged":{purged}}}"#),
            ))
        }
        (&Method::POST, "/load") => {
            // 🧭 Like Caddy, the endpoint accepts a Caddyfile when the client
            // says so with Content-Type; capture it before the body consumes
            // the request.
            let content_type = req
                .headers()
                .get(hyper::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();
            let body_bytes = match read_bounded_body(req).await {
                Ok(bytes) => bytes,
                Err(BodyError::TooLarge) => {
                    return Ok(response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        &format!(
                            r#"{{"error":"config body exceeds {MAX_CONFIG_BODY_BYTES} bytes"}}"#
                        ),
                    ));
                }
                Err(BodyError::Incomplete) => {
                    return Ok(response(
                        StatusCode::BAD_REQUEST,
                        r#"{"error":"could not read the request body"}"#,
                    ));
                }
            };

            // 🛡️ Full-document replacement: parse AND validate everything
            // before touching a single proxy, so a bad document rolls back by
            // never being applied at all.
            let mut config: PingclairConfig = if content_type.contains("caddyfile")
                || content_type
                    .split(';')
                    .next()
                    .is_some_and(|mime| mime.trim() == "text/pingclair")
            {
                let source = match std::str::from_utf8(&body_bytes) {
                    Ok(source) => source,
                    Err(_) => {
                        return Ok(response(
                            StatusCode::BAD_REQUEST,
                            r#"{"error":"config body is not UTF-8 text"}"#,
                        ));
                    }
                };
                match pingclair_config::compile_restricted(source) {
                    Ok(config) => config,
                    Err(error) => {
                        return Ok(response(
                            StatusCode::BAD_REQUEST,
                            &format!("Adapt error: {error}"),
                        ));
                    }
                }
            } else {
                // 🚫 A Caddy document is the one rejection worth naming.
                // Handing the whole body to `PingclairConfig` makes serde
                // report the first key it did not expect — `apps` — and
                // the caller reads "unknown field" as a typo in a
                // document they copied from a working Caddy install. It
                // is not a typo; the two shapes are different, and the
                // message should say which one this endpoint takes.
                //
                // 🛑 This boundary is deliberate and permanent, not a missing
                // adapter: the two documents share no top-level key and no
                // handler name, so accepting Caddy's JSON would add a second
                // configuration surface to keep in step with Caddy's module
                // tree. A Caddyfile is what `POST /load` takes besides this
                // schema, and the diagnostic here is what turns "unknown
                // field" into that answer (#164).
                let describe_error = |error: &serde_json::Error| {
                    if looks_like_caddy_document(&body_bytes) {
                        "this admin API takes pingclair's own configuration JSON, \
                         not Caddy's: `apps` is Caddy's top level. POST a Caddyfile \
                         instead (Content-Type: text/caddyfile), or send the document \
                         GET /config/ returns."
                            .to_string()
                    } else {
                        format!("Invalid config: {error}")
                    }
                };
                let value: Value = match parse_json_no_duplicate_keys(&body_bytes) {
                    Ok(value) => value,
                    Err(error) => {
                        return Ok(response(StatusCode::BAD_REQUEST, &describe_error(&error)));
                    }
                };
                // ♻️ A masked export is restored from the running document
                // before it is parsed: `validate_config` refuses a masked
                // secret by design, and this is the document that holds the
                // real one. `commit_document` restores again for the
                // traversal writes, which build their document differently.
                let restored = crate::redaction::restore_placeholders(&value, document);
                match serde_json::from_value::<PingclairConfig>(restored) {
                    Ok(config) => config,
                    Err(error) => {
                        return Ok(response(StatusCode::BAD_REQUEST, &describe_error(&error)));
                    }
                }
            };
            // 🧭 A JSON document has not passed through the Caddyfile
            // lowering, so apply the same global options here before the one
            // shared validation path judges it.
            pingclair_config::compiler::normalize_global_options(&mut config);
            if let Err(error) = pingclair_config::compiler::validate_config(&config) {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    &format!("Invalid config: {error}"),
                ));
            }
            if let Err(error) = pingclair_config::compiler::refuse_unservable_handlers(&config) {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    &format!("Invalid config: {error}"),
                ));
            }

            // 📤 `commit_document` reaches the same prepared publisher as a
            // signal reload. Listener topology changes are rejected as
            // restart-required until TCP, QUIC, and TLS can be rebuilt as one
            // transaction.
            let value = serde_json::to_value(&config).unwrap_or_default();
            match commit_document(&value, document, publisher, access_policy.revision, None) {
                Ok(()) => {
                    if let Some(path) = autosave {
                        autosave_document(&state.policy.snapshot().document, path);
                    }
                    Ok(response(StatusCode::OK, "Config loaded"))
                }
                Err((status, message)) => Ok(response(status, &message)),
            }
        }
        (&Method::POST, "/adapt") => {
            let body_bytes = match read_bounded_body(req).await {
                Ok(bytes) => bytes,
                Err(BodyError::TooLarge) => {
                    return Ok(response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        &format!(
                            r#"{{"error":"config body exceeds {MAX_CONFIG_BODY_BYTES} bytes"}}"#
                        ),
                    ));
                }
                Err(BodyError::Incomplete) => {
                    return Ok(response(
                        StatusCode::BAD_REQUEST,
                        r#"{"error":"could not read the request body"}"#,
                    ));
                }
            };
            let source = match std::str::from_utf8(&body_bytes) {
                Ok(source) => source,
                Err(_) => {
                    return Ok(response(
                        StatusCode::BAD_REQUEST,
                        r#"{"error":"config body is not UTF-8 text"}"#,
                    ));
                }
            };
            // 🧩 `/adapt` converts untrusted API input without expanding host
            // environment variables or reading filesystem imports (G-02, G-03).
            let config = match pingclair_config::adapt_restricted(source) {
                Ok(config) => config,
                Err(error) => {
                    return Ok(response(
                        StatusCode::BAD_REQUEST,
                        &format!("Adapt error: {error}"),
                    ));
                }
            };
            match serde_json::to_string_pretty(&config) {
                Ok(json) => Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header("Content-Type", "application/json")
                    .body(Full::new(Bytes::from(json)))
                    .unwrap()),
                Err(error) => Ok(response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("Serialization error: {error}"),
                )),
            }
        }
        (&Method::POST, "/stop") => {
            tracing::info!("😴 Admin API received /stop, shutting down");
            // 🛑 Answer the request first, then ask the process supervisor to
            // run the same graceful path as SIGTERM. A hard exit here cut the
            // connection before the client ever saw the response.
            let shutdown = shutdown.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                shutdown.notify_one();
            });
            Ok(response(StatusCode::OK, "Stopping"))
        }
        (&Method::POST, path) if path == "/config" || path == "/config/" => {
            // 📤 POST to the root upserts the whole document, like Caddy.
            let value = match read_json_body(req).await {
                Ok(value) => value,
                Err(error_response) => return Ok(*error_response),
            };
            apply_full_document(&ctx, value).await
        }
        (&Method::POST, path) if path.starts_with("/config/") => {
            // 🧭 POST traverses into the document: create or replace at the
            // target, append to arrays, and `...` expands array bodies.
            let value = match read_json_body(req).await {
                Ok(value) => value,
                Err(error_response) => return Ok(*error_response),
            };
            apply_config_traversal(&ctx, Method::POST, path, Some(value)).await
        }
        (&Method::PUT, path) if path.starts_with("/config") => {
            let value = match read_json_body(req).await {
                Ok(value) => value,
                Err(error_response) => return Ok(*error_response),
            };
            apply_config_traversal(&ctx, Method::PUT, path, Some(value)).await
        }
        (&Method::PATCH, path) if path.starts_with("/config") => {
            let value = match read_json_body(req).await {
                Ok(value) => value,
                Err(error_response) => return Ok(*error_response),
            };
            apply_config_traversal(&ctx, Method::PATCH, path, Some(value)).await
        }
        (&Method::DELETE, path) if path.starts_with("/config") => {
            apply_config_traversal(&ctx, Method::DELETE, path, None).await
        }
        (&Method::GET, path) if path.starts_with("/id/") => {
            apply_id_request(&ctx, Method::GET, path, None).await
        }
        (&Method::POST, path) if path.starts_with("/id/") => {
            let value = match read_json_body(req).await {
                Ok(value) => value,
                Err(error_response) => return Ok(*error_response),
            };
            apply_id_request(&ctx, Method::POST, path, Some(value)).await
        }
        (&Method::PUT, path) if path.starts_with("/id/") => {
            let value = match read_json_body(req).await {
                Ok(value) => value,
                Err(error_response) => return Ok(*error_response),
            };
            apply_id_request(&ctx, Method::PUT, path, Some(value)).await
        }
        (&Method::PATCH, path) if path.starts_with("/id/") => {
            let value = match read_json_body(req).await {
                Ok(value) => value,
                Err(error_response) => return Ok(*error_response),
            };
            apply_id_request(&ctx, Method::PATCH, path, Some(value)).await
        }
        (&Method::DELETE, path) if path.starts_with("/id/") => {
            apply_id_request(&ctx, Method::DELETE, path, None).await
        }
        _ => Ok(response(StatusCode::NOT_FOUND, "Not Found")),
    }
}

/// 📥 Reads a bounded request body and parses it as a JSON config node.
///
/// 🔒 The error is boxed because `Response<Full<Bytes>>` is 144 bytes and there
/// are as many error returns here as call sites; every caller hands the
/// response straight back to the client, so an unboxed error would widen each
/// caller's stack frame to carry it. Errors are the rare path, so one
/// allocation there is cheaper than the size everywhere.
async fn read_json_body(
    req: Request<hyper::body::Incoming>,
) -> Result<Value, Box<Response<Full<Bytes>>>> {
    let body_bytes = match read_bounded_body(req).await {
        Ok(bytes) => bytes,
        Err(BodyError::TooLarge) => {
            return Err(Box::new(response(
                StatusCode::PAYLOAD_TOO_LARGE,
                &format!(r#"{{"error":"config body exceeds {MAX_CONFIG_BODY_BYTES} bytes"}}"#),
            )));
        }
        Err(BodyError::Incomplete) => {
            return Err(Box::new(response(
                StatusCode::BAD_REQUEST,
                r#"{"error":"could not read the request body"}"#,
            )));
        }
    };
    let value: Value = serde_json::from_slice(&body_bytes).map_err(|error| {
        Box::new(response(
            StatusCode::BAD_REQUEST,
            &format!("Invalid JSON: {error}"),
        ))
    })?;
    if let Err(depth) = check_json_depth(&value, MAX_JSON_DEPTH) {
        return Err(Box::new(response(
            StatusCode::BAD_REQUEST,
            &format!(
                r#"{{"error":"JSON nesting depth {depth} exceeds maximum of {MAX_JSON_DEPTH}"}}"#
            ),
        )));
    }
    Ok(value)
}

/// 🛡️ Maximum JSON nesting depth accepted on Admin API documents before
/// walking or converting a `serde_json::Value`.
const MAX_JSON_DEPTH: usize = 64;

/// 🧱 Iteratively verifies that `value` does not nest containers deeper than
/// `max_depth`, avoiding call-stack recursion on untrusted JSON trees.
fn check_json_depth(value: &Value, max_depth: usize) -> Result<(), usize> {
    let mut stack = vec![(value, 0usize)];
    while let Some((node, depth)) = stack.pop() {
        match node {
            Value::Array(items) => {
                let next_depth = depth + 1;
                if next_depth > max_depth {
                    return Err(next_depth);
                }
                for item in items {
                    if matches!(item, Value::Array(_) | Value::Object(_)) {
                        stack.push((item, next_depth));
                    }
                }
            }
            Value::Object(map) => {
                let next_depth = depth + 1;
                if next_depth > max_depth {
                    return Err(next_depth);
                }
                for child in map.values() {
                    if matches!(child, Value::Array(_) | Value::Object(_)) {
                        stack.push((child, next_depth));
                    }
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    Ok(())
}

/// 🧱 Parses a JSON `Value` while rejecting duplicate keys in every object and
/// enforcing [`MAX_JSON_DEPTH`] before building the tree.
fn parse_json_no_duplicate_keys(bytes: &[u8]) -> Result<Value, serde_json::Error> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value =
        serde::de::DeserializeSeed::deserialize(StrictValueSeed { depth: 0 }, &mut deserializer)?;
    deserializer.end()?;
    Ok(value)
}

struct StrictValueSeed {
    depth: usize,
}

impl<'de> serde::de::DeserializeSeed<'de> for StrictValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for StrictValueSeed {
    type Value = Value;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(Value::String(value))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        serde::de::DeserializeSeed::deserialize(self, deserializer)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        let next_depth = self.depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err(serde::de::Error::custom(format!(
                "JSON nesting depth exceeds maximum of {MAX_JSON_DEPTH}"
            )));
        }
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(StrictValueSeed { depth: next_depth })? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        let next_depth = self.depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err(serde::de::Error::custom(format!(
                "JSON nesting depth exceeds maximum of {MAX_JSON_DEPTH}"
            )));
        }
        let mut object = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            match object.entry(key) {
                serde_json::map::Entry::Occupied(entry) => {
                    return Err(serde::de::Error::custom(format!(
                        "duplicate JSON object key `{}`",
                        entry.key()
                    )));
                }
                serde_json::map::Entry::Vacant(slot) => {
                    let value = map.next_value_seed(StrictValueSeed { depth: next_depth })?;
                    slot.insert(value);
                }
            }
        }
        Ok(Value::Object(object))
    }
}

/// 🏷️ A path-qualified validator may protect a parent of the node being edited.
fn check_if_match(
    ctx: &ApplyContext<'_>,
    document: &Value,
) -> Result<(), Box<Response<Full<Bytes>>>> {
    let Some(expected) = &ctx.if_match else {
        return Ok(());
    };
    // 🏷️ GET /config hashes the masked document it serves, so If-Match must
    // hash the same representation. Hashing the running document instead made
    // every conditional write fail with 412 as soon as the configuration held
    // any secret — which is exactly the deployment that needs If-Match most.
    let masked = crate::redaction::redacted(document);
    let matches = expected
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .and_then(|value| value.rsplit_once(' '))
        .filter(|(path, _)| *path == "/config" || path.starts_with("/config/"))
        .is_some_and(|(path, _)| {
            let segments = normalize_config_segments(config_tree::segments_from_path(
                path.strip_prefix("/config").unwrap_or_default(),
            ));
            match config_tree::get(&masked, &segments) {
                Ok(node) => crate::config_etag::etag(path, node) == *expected,
                Err(TreeError::NotFound) => {
                    crate::config_etag::etag(path, &Value::Null) == *expected
                }
                Err(TreeError::Conflict | TreeError::Invalid(_)) => false,
            }
        });
    if matches {
        Ok(())
    } else {
        Err(Box::new(response(
            StatusCode::PRECONDITION_FAILED,
            r#"{"error":"configuration Etag does not match"}"#,
        )))
    }
}

/// 📤 Applies a full replacement document and commits it as the active tree.
async fn apply_full_document(
    ctx: &ApplyContext<'_>,
    value: Value,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if let Err(rejection) = check_if_match(ctx, ctx.document) {
        return Ok(*rejection);
    }
    match commit_document(
        &value,
        ctx.document,
        ctx.publisher,
        ctx.authorized_revision,
        ctx.if_match.as_deref(),
    ) {
        Ok(()) => {
            if let Some(path) = ctx.autosave {
                autosave_document(&ctx.policy.snapshot().document, path);
            }
            Ok(response(StatusCode::OK, "Config loaded"))
        }
        Err((status, message)) => Ok(response(status, &message)),
    }
}

/// 🧭 A single numeric segment keeps the legacy `/config/<index>` meaning
/// (`servers[index]`, used by the pre-traversal admin API); deeper paths
/// follow the document tree exactly like Caddy.
fn normalize_config_segments(segments: Vec<String>) -> Vec<String> {
    if segments.len() == 1 && segments[0].parse::<usize>().is_ok() {
        vec!["servers".to_string(), segments[0].clone()]
    } else {
        segments
    }
}

/// 🧭 Applies one Caddy-style traversal mutation on a clone, then commits
/// the clone only when the whole document still parses, validates, and
/// applies. A failed commit leaves the active tree untouched.
async fn apply_config_traversal(
    ctx: &ApplyContext<'_>,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let raw = path.strip_prefix("/config").unwrap_or(path);
    let segments = normalize_config_segments(config_tree::segments_from_path(raw));
    apply_segments(ctx, method, segments, body).await
}

/// 🔎 Is this body a Caddy configuration document rather than a pingclair one?
///
/// Only the top level is inspected. `apps` there is Caddy's envelope and never
/// a pingclair key, so its presence is enough to tell the two apart without
/// trying to interpret the rest — and a body that does not parse as JSON at all
/// is not claimed as either.
fn looks_like_caddy_document(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|value| value.as_object().map(|map| map.contains_key("apps")))
        .unwrap_or(false)
}

/// 🩺 Every upstream address the configuration names, in document order.
///
/// 🔁 The walk is recursive because a reverse proxy can sit inside a `handle`,
/// a `route` or a `handle_path` block, and the document nests those rather than
/// flattening them. Collecting only the top-level routes would report an empty
/// list for a site whose upstreams are all inside a `handle` — an empty answer
/// where a full one was available.
fn collected_upstreams(document: &Value) -> Vec<String> {
    fn walk(node: &Value, out: &mut Vec<String>) {
        match node {
            Value::Object(map) => {
                if map.get("type").and_then(Value::as_str) == Some("reverse_proxy")
                    && let Some(Value::Array(upstreams)) = map.get("upstreams")
                {
                    for upstream in upstreams {
                        if let Some(address) = upstream.as_str()
                            && !out.iter().any(|seen| seen == address)
                        {
                            out.push(address.to_string());
                        }
                    }
                }
                for child in map.values() {
                    walk(child, out);
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk(item, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(document, &mut out);
    out
}

/// 🏷️ Resolves `/id/<name>[/<tail...>]` to the tagged object's path and
/// applies the requested method there, exactly like a traversal on that path.
async fn apply_id_request(
    ctx: &ApplyContext<'_>,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let rest = &path["/id/".len()..];
    let mut parts = rest.splitn(2, '/');
    let Some(name) = parts.next().filter(|part| !part.is_empty()) else {
        return Ok(response(
            StatusCode::BAD_REQUEST,
            r#"{"error":"expected /id/<name>"}"#,
        ));
    };
    let tail = parts.next().unwrap_or("");

    let base = {
        let guard = ctx.document;
        match config_tree::find_id_path(guard, name) {
            Some(segments) => segments,
            None => {
                return Ok(response(
                    StatusCode::NOT_FOUND,
                    &format!(r#"{{"error":"no @id named {name}"}}"#),
                ));
            }
        }
    };
    let mut segments = base;
    segments.extend(config_tree::segments_from_path(tail));
    if method == Method::GET {
        // 🙈 The same masking as `/config`; an `@id` is only another way in.
        let masked = crate::redaction::redacted(ctx.document);
        return match config_tree::get(&masked, &segments) {
            Ok(node) => {
                let json = serde_json::to_string_pretty(node).unwrap_or_default();
                Ok(Response::new(Full::new(Bytes::from(json))))
            }
            Err(_) => Ok(response(
                StatusCode::NOT_FOUND,
                &format!(r#"{{"error":"no @id named {name}"}}"#),
            )),
        };
    }
    apply_segments(ctx, method, segments, body).await
}

async fn apply_segments(
    ctx: &ApplyContext<'_>,
    method: Method,
    mut segments: Vec<String>,
    body: Option<Value>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let mut next = {
        let document = ctx.document;
        if let Err(rejection) = check_if_match(ctx, document) {
            return Ok(*rejection);
        }
        document.clone()
    };
    let expand = segments.last().is_some_and(|segment| segment == "...");
    if expand {
        segments.pop();
    }

    let mutation = if method == Method::DELETE {
        config_tree::remove(&mut next, &segments).map(|_| ())
    } else {
        let Some(body) = body else {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                r#"{"error":"this method requires a JSON body"}"#,
            ));
        };
        if expand {
            config_tree::expand_append(&mut next, &segments, &body)
        } else {
            let mode = match method {
                Method::POST => Mode::Upsert,
                Method::PUT => Mode::Create,
                _ => Mode::Replace,
            };
            config_tree::set(&mut next, &segments, body, mode)
        }
    };

    match mutation {
        Err(TreeError::NotFound) => Ok(response(
            StatusCode::NOT_FOUND,
            &serde_json::json!({
                "error": missing_path_message(ctx.document, &segments, &TreeError::NotFound)
            })
            .to_string(),
        )),
        Err(TreeError::Conflict) => Ok(response(
            StatusCode::CONFLICT,
            &format!(r#"{{"error":"{}"}}"#, TreeError::Conflict.message()),
        )),
        Err(TreeError::Invalid(reason)) => Ok(response(
            StatusCode::BAD_REQUEST,
            &format!(r#"{{"error":"{}"}}"#, TreeError::Invalid(reason).message()),
        )),
        Ok(()) => match commit_document(
            &next,
            ctx.document,
            ctx.publisher,
            ctx.authorized_revision,
            ctx.if_match.as_deref(),
        ) {
            Ok(()) => {
                if let Some(path) = ctx.autosave {
                    autosave_document(&ctx.policy.snapshot().document, path);
                }
                Ok(response(StatusCode::OK, "OK"))
            }
            Err((status, message)) => Ok(response(status, &message)),
        },
    }
}

/// 💾 Persists the active document so `run --resume` can restore it after a
/// restart, matching Caddy's autosave behavior for API-driven configs.
fn autosave_document(document: &Value, path: &Path) {
    let Ok(json) = serde_json::to_string_pretty(document) else {
        return;
    };
    // 🔐 Through the owner-only atomic writer, because this document is a
    // secret: it carries the admin key and any DNS provider credentials the
    // configuration named. A plain `fs::write` creates the file `0666 & !umask`
    // — `0644` under the ordinary default — so every local user could read the
    // key for as long as the file existed.
    //
    // 🧬 It also fixes two things that were wrong even without the secrets: the
    // temporary name was `<path>.tmp`, fixed rather than unique, so two writers
    // collided; and nothing was fsynced, so a crash could leave a truncated
    // document where the next start expects a complete one.
    if let Err(error) = pingclair_core::secure_file::write_private_file(path, json.as_bytes()) {
        tracing::warn!(%error, "⚠️ Failed to autosave config document");
    }
}

/// 🛡️ Parses, validates, and publishes one complete control-plane document.
///
/// Every mutation requires the same publisher as signal reload. An embedding
/// without that runtime owner remains read-only instead of reporting success
/// after publishing only a subset of security policy.
fn commit_document(
    next: &Value,
    running: &Value,
    publisher: Option<&dyn pingclair_proxy::server::ConfigPublisher>,
    expected_admin_revision: u64,
    if_match: Option<&str>,
) -> Result<(), (StatusCode, String)> {
    // 🛡️ Guard nesting depth iteratively before recursing into placeholder
    // restoration or `serde_json::from_value`, so stacked traversal mutations
    // cannot overflow the stack.
    if let Err(depth) = check_json_depth(next, MAX_JSON_DEPTH) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "Invalid config: JSON nesting depth {depth} exceeds maximum of {MAX_JSON_DEPTH}"
            ),
        ));
    }
    // ♻️ A masked read replaced each secret with a placeholder; posting the
    // export back is how an operator edits everything around it. Every
    // placeholder takes the running document's value at the same secret
    // position first, so the real secret survives the round trip. Loading a
    // remaining placeholder would install it — as a header credential, or as
    // the admin key itself — so what restoration cannot answer is refused with
    // the reason, before anything else.
    let restored = crate::redaction::restore_placeholders(next, running);
    if crate::redaction::carries_placeholder(&restored) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "Invalid config: a secret position holds the placeholder `{}`, and the running \
                 document has no secret there to keep; put the real value in before loading \
                 this document",
                pingclair_core::config::SecretString::REDACTED
            ),
        ));
    }
    let mut config: PingclairConfig = serde_json::from_value(restored.clone())
        .map_err(|error| (StatusCode::BAD_REQUEST, format!("Invalid config: {error}")))?;
    pingclair_config::compiler::normalize_global_options(&mut config);
    if let Err(error) = pingclair_config::compiler::validate_config(&config) {
        return Err((StatusCode::BAD_REQUEST, format!("Invalid config: {error}")));
    }
    if let Err(error) = pingclair_config::compiler::refuse_unservable_handlers(&config) {
        return Err((StatusCode::BAD_REQUEST, format!("Invalid config: {error}")));
    }

    let publisher = publisher.ok_or_else(|| {
        config_apply_response(pingclair_proxy::server::ConfigApplyError::unavailable(
            "configuration mutation is unavailable without a complete runtime publisher",
        ))
    })?;
    publisher
        .publish_config(&config, Some(expected_admin_revision), Some(&restored))
        .map(|_| ())
        .map_err(|error| {
            // 🛡️ The publisher checks the revision under its publication lock,
            // so a competing writer cannot slip past a successful Etag check.
            let precondition_failed = if_match.is_some()
                && error.kind == pingclair_proxy::server::ConfigApplyErrorKind::StaleAuthorization;
            let (status, message) = config_apply_response(error);
            (
                if precondition_failed {
                    StatusCode::PRECONDITION_FAILED
                } else {
                    status
                },
                message,
            )
        })
}

/// 🚫 Maps runtime publication failures to stable Admin API responses.
fn config_apply_response(error: pingclair_proxy::server::ConfigApplyError) -> (StatusCode, String) {
    use pingclair_proxy::server::ConfigApplyErrorKind;

    let status = match error.kind {
        ConfigApplyErrorKind::Invalid => StatusCode::BAD_REQUEST,
        ConfigApplyErrorKind::RestartRequired | ConfigApplyErrorKind::StaleAuthorization => {
            StatusCode::CONFLICT
        }
        ConfigApplyErrorKind::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
    };
    let mut body = serde_json::json!({ "error": error.message });
    if error.kind == ConfigApplyErrorKind::RestartRequired {
        body["restart_required"] = Value::Bool(true);
    }
    if error.kind == ConfigApplyErrorKind::StaleAuthorization {
        body["reauthenticate"] = Value::Bool(true);
    }
    (status, body.to_string())
}

/// 🧱 Largest configuration document the Admin API will read into memory.
///
/// The real production Pingclairfile compiles to a few kilobytes of JSON, so a
/// megabyte is generous. The number matters less than having one: without a
/// limit, an authenticated client can stream forever and the process grows
/// until the box kills it.
const MAX_CONFIG_BODY_BYTES: usize = 1024 * 1024;

/// 🚰 How much of an oversized upload is drained before giving up on manners.
///
/// Answering 413 the instant the limit is passed leaves the client still
/// writing into a socket nobody is reading, and it sees a connection reset
/// instead of the status code explaining what it did wrong. Reading the rest
/// and throwing it away costs nothing but time — the bytes are dropped, not
/// buffered — so memory stays bounded either way. Past this ceiling the upload
/// is not a mistake worth being polite about.
const MAX_DRAIN_BYTES: usize = 8 * 1024 * 1024;

/// 🚫 Why a request body could not be turned into bytes.
enum BodyError {
    /// The client sent more than [`MAX_CONFIG_BODY_BYTES`].
    TooLarge,
    /// The body ended early or the connection failed mid-transfer.
    Incomplete,
}

/// 📥 Reads a request body with a hard ceiling, and without ever panicking.
///
/// This replaces `req.collect().await.unwrap()`, which was a remote kill
/// switch rather than a shortcut. The release profile sets `panic = "abort"`,
/// so that `unwrap` turned any failed body read into an immediate abort of the
/// whole server — every in-flight request on every listener dropped. It did
/// not need an attacker: an authenticated client whose connection blipped
/// mid-upload was enough, because a truncated body is an `Err`, not an empty
/// `Ok`.
///
/// Reading frame by frame rather than with `Limited` keeps the two failure
/// modes distinguishable, so the caller can answer 413 or 400 instead of
/// collapsing both into one confusing error.
async fn read_bounded_body(req: Request<hyper::body::Incoming>) -> Result<Bytes, BodyError> {
    use http_body_util::BodyExt;

    // 🧾 A body so large it is not worth draining is refused without reading a
    // byte. The header is only a hint — it can lie or be missing — so the loop
    // below is what actually enforces both limits.
    if let Some(declared) = req
        .headers()
        .get(hyper::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        && declared > MAX_DRAIN_BYTES
    {
        return Err(BodyError::TooLarge);
    }

    let mut body = req.into_body();
    let mut collected = Vec::new();
    let mut seen = 0usize;
    let mut too_large = false;

    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| BodyError::Incomplete)?;
        let Ok(chunk) = frame.into_data() else {
            // 🧭 Trailers carry no payload; skip them rather than fail.
            continue;
        };

        seen += chunk.len();
        if seen > MAX_CONFIG_BODY_BYTES {
            // 🚰 Past the limit the request is already refused, so stop keeping
            // the bytes — but keep reading them, so the client can finish
            // writing and actually receive the 413 rather than a reset.
            too_large = true;
            collected = Vec::new();
            if seen > MAX_DRAIN_BYTES {
                break;
            }
            continue;
        }

        collected.extend_from_slice(&chunk);
    }

    if too_large {
        return Err(BodyError::TooLarge);
    }

    Ok(Bytes::from(collected))
}

fn response(status: StatusCode, body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
}

#[cfg(test)]
mod metric_label_tests {
    use super::*;

    /// 📊 Every class the classifier can produce. A label value not in this list
    /// is a series nobody planned for.
    const ENDPOINT_CLASSES: &[&str] = &[
        "health",
        "live",
        "ready",
        "metrics",
        "config",
        "config_path",
        "cache",
        "cache_purge",
        "reverse_proxy_upstreams",
        "load",
        "adapt",
        "stop",
        "id_path",
        "unknown",
    ];

    const METHOD_CLASSES: &[&str] = &[
        "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "CONNECT", "TRACE", "other",
    ];

    /// 🛡️ No path, however chosen, produces a label outside the fixed set.
    ///
    /// The integration test proves this for the eighty requests it sends; this
    /// proves it for the shapes an attacker would actually reach for, including
    /// the ones that look like a route and are not.
    #[test]
    fn no_path_escapes_the_endpoint_classes() {
        let probes = [
            "/",
            "",
            "/health",
            "/health/",
            "/healthz",
            "/config",
            "/config/",
            "/config/apps/http/servers",
            "/config/../../etc/passwd",
            "/configfoo",
            "/id/abc123",
            "/id",
            "/cache",
            "/cache/purge",
            "/cache/purge/extra",
            "/nope/1",
            "/../..",
            "/%00",
            "/一二三",
            "/a?b#c",
            &"/x".repeat(4096),
        ];
        for probe in probes {
            let class = metric_endpoint(probe);
            assert!(
                ENDPOINT_CLASSES.contains(&class),
                "{probe:?} produced an unplanned class {class:?}"
            );
        }
    }

    /// 🛡️ An extension method is a token, so it must land on `other` rather than
    /// becoming its own series.
    #[test]
    fn an_extension_method_is_not_its_own_label() {
        for name in ["WIBBLE", "PROPFIND", "X", &"M".repeat(512)] {
            let method = Method::from_bytes(name.as_bytes()).expect("a valid token");
            let class = metric_method(&method);
            assert_eq!(class, "other", "{name} became its own label");
            assert!(METHOD_CLASSES.contains(&class));
        }
    }

    /// 👍 The routed methods keep their own names, or the metric would say
    /// `other` for every real request and be useless.
    #[test]
    fn the_routed_methods_keep_their_names() {
        for method in [
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ] {
            assert_eq!(metric_method(&method), method.as_str());
        }
    }

    /// 🎯 The classes are distinct where the router is distinct — a classifier
    /// that answered `unknown` for everything would satisfy the bound above and
    /// tell an operator nothing.
    #[test]
    fn the_real_endpoints_are_told_apart() {
        for (path, expected) in [
            ("/health", "health"),
            ("/live", "live"),
            ("/ready", "ready"),
            ("/metrics", "metrics"),
            ("/config", "config"),
            ("/config/apps", "config_path"),
            ("/cache", "cache"),
            ("/cache/purge", "cache_purge"),
            ("/load", "load"),
            ("/adapt", "adapt"),
            ("/stop", "stop"),
            ("/id/xyz", "id_path"),
            ("/nothing", "unknown"),
        ] {
            assert_eq!(metric_endpoint(path), expected, "for {path}");
        }
    }
}

#[cfg(test)]
mod caddy_document_tests {
    use super::*;

    /// 🚫 `{"apps":{}}` is the smallest possible Caddy config and the one a
    /// caller is most likely to POST. It must be recognised as such rather than
    /// reported as an unknown field in a document its author believes is valid.
    #[test]
    fn a_caddy_document_is_recognised_by_its_top_level() {
        assert!(looks_like_caddy_document(br#"{"apps":{}}"#));
        assert!(looks_like_caddy_document(
            br#"{"apps":{"http":{"servers":{}}},"admin":{"listen":":2019"}}"#
        ));
    }

    /// 🎯 A pingclair document, and anything that is not a JSON object, must not
    /// be claimed as Caddy's — the message would then replace a precise parse
    /// error with a misleading explanation of a different mistake.
    #[test]
    fn a_pingclair_document_is_not_mistaken_for_caddys() {
        assert!(!looks_like_caddy_document(
            br#"{"debug":false,"servers":[]}"#
        ));
        assert!(!looks_like_caddy_document(b"not json at all"));
        assert!(!looks_like_caddy_document(b"[]"));
        // 📌 A Caddyfile body reaches this only when the client sent the wrong
        // Content-Type; it is not a JSON document at all.
        assert!(!looks_like_caddy_document(b":8080 {\n\trespond \"hi\"\n}"));
    }

    /// 🔁 Upstreams nest inside `handle`, `route` and `handle_path` blocks, so
    /// the walk has to descend. A top-level-only scan would answer `[]` for a
    /// site whose upstreams are all inside a `handle` — an empty list where a
    /// full one was available, which is the failure this endpoint exists to
    /// avoid.
    #[test]
    fn upstreams_are_collected_from_nested_handlers() {
        let document = serde_json::json!({
            "servers": [
                {
                    "routes": [
                        {
                            "handler": {
                                "type": "handle_path",
                                "handlers": [
                                    {
                                        "handler": {
                                            "type": "reverse_proxy",
                                            "upstreams": ["10.0.1.1:8080", "10.0.1.2:8080"]
                                        }
                                    }
                                ]
                            }
                        },
                        {
                            "handler": {
                                "type": "reverse_proxy",
                                "upstreams": ["10.0.1.1:8080", "10.0.2.1:9000"]
                            }
                        }
                    ]
                }
            ]
        });
        assert_eq!(
            collected_upstreams(&document),
            ["10.0.1.1:8080", "10.0.1.2:8080", "10.0.2.1:9000"],
            "every upstream once, in document order"
        );
    }

    /// 🩺 A configuration with no reverse proxy at all reports an empty list,
    /// which is the answer a health check needs — and it is the one this
    /// endpoint used to give as a `404`, indistinguishable from a missing route.
    #[test]
    fn a_site_without_upstreams_yields_an_empty_list() {
        let document = serde_json::json!({
            "servers": [{ "routes": [{ "handler": { "type": "respond", "body": "hi" } }] }]
        });
        assert!(collected_upstreams(&document).is_empty());
    }
}

#[cfg(test)]
mod admin_limits_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn test_state(listen: &str) -> Arc<AdminState> {
        let admin: AdminConfig = serde_json::from_value(serde_json::json!({
            "enabled": true,
            "listen": listen,
        }))
        .unwrap();
        let policy = Arc::new(AdminPolicy::new(
            listen.to_string(),
            Some(&admin),
            true,
            serde_json::json!({ "servers": [] }),
        ));
        Arc::new(AdminState {
            shutdown: Arc::new(Notify::new()),
            autosave: None,
            publisher: None,
            policy,
        })
    }

    #[tokio::test]
    async fn slow_header_times_out_before_connection_ceiling() {
        let (mut client, server) = tokio::io::duplex(1024);
        let state = test_state("127.0.0.1:2019");
        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();

        client
            .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1:2019\r\n")
            .await
            .unwrap();
        let result = serve_admin_connection(
            TokioIo::new(server),
            state,
            peer,
            Duration::from_millis(50),
            Duration::from_secs(5),
        )
        .await;

        assert!(
            matches!(result, Ok(Err(ref err)) if err.is_timeout()),
            "expected hyper header read timeout, got {result:?}"
        );
    }

    #[tokio::test]
    async fn idle_connection_hits_connection_timeout() {
        let (mut client, server) = tokio::io::duplex(1024);
        let state = test_state("127.0.0.1:2019");
        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();

        client
            .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1:2019\r\n\r\n")
            .await
            .unwrap();
        let result = serve_admin_connection(
            TokioIo::new(server),
            state,
            peer,
            Duration::from_secs(5),
            Duration::from_millis(80),
        )
        .await;

        assert!(
            result.is_err(),
            "expected connection timeout, got {result:?}"
        );
    }

    #[tokio::test]
    async fn connection_cap_drops_excess_and_recovers() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let state = test_state(&addr.to_string());
        let server_task = tokio::spawn(run_admin_server(
            listener,
            AdminServerOptions {
                shutdown: state.shutdown.clone(),
                autosave: None,
                publisher: None,
                policy: state.policy.clone(),
            },
        ));

        let mut held = Vec::with_capacity(MAX_ADMIN_CONNECTIONS);
        for _ in 0..MAX_ADMIN_CONNECTIONS {
            held.push(tokio::net::TcpStream::connect(addr).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut excess = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 16];
        let dropped = tokio::time::timeout(Duration::from_secs(2), excess.read(&mut buf))
            .await
            .expect("excess connection must be closed promptly");
        assert!(
            matches!(dropped, Ok(0) | Err(_)),
            "excess connection should be dropped, got {dropped:?}"
        );

        drop(held);
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut recovered = tokio::net::TcpStream::connect(addr).await.unwrap();
        recovered
            .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        recovered.read_to_string(&mut response).await.unwrap();
        assert!(
            response.starts_with("HTTP/1.1 200 OK"),
            "expected 200 OK after releasing permits, got {response:?}"
        );

        server_task.abort();
    }

    #[test]
    fn duplicate_keys_are_rejected_before_building_value() {
        let err = parse_json_no_duplicate_keys(br#"{"servers":[],"servers":[]}"#)
            .expect_err("duplicate top-level key must fail");
        assert!(
            err.to_string().contains("duplicate JSON object key"),
            "unexpected error: {err}"
        );

        let nested_err = parse_json_no_duplicate_keys(br#"{"servers":[{"name":"a","name":"b"}]}"#)
            .expect_err("duplicate nested key must fail");
        assert!(
            nested_err.to_string().contains("duplicate JSON object key"),
            "unexpected error: {nested_err}"
        );

        assert!(
            parse_json_no_duplicate_keys(br#"{"servers":[]} trailing"#).is_err(),
            "trailing garbage must fail"
        );

        let ok = parse_json_no_duplicate_keys(br#"{"servers":[{"name":"a.example.test"}]}"#)
            .expect("unique keys should parse");
        assert_eq!(ok["servers"][0]["name"], "a.example.test");
    }

    #[test]
    fn deep_json_value_is_rejected_without_stack_overflow() {
        let mut at_limit = Value::Null;
        for _ in 0..MAX_JSON_DEPTH {
            let mut map = serde_json::Map::new();
            map.insert("n".to_string(), at_limit);
            at_limit = Value::Object(map);
        }
        assert!(check_json_depth(&at_limit, MAX_JSON_DEPTH).is_ok());

        let mut over_limit = at_limit;
        for _ in 0..86 {
            let mut map = serde_json::Map::new();
            map.insert("n".to_string(), over_limit);
            over_limit = Value::Object(map);
        }
        assert!(check_json_depth(&over_limit, MAX_JSON_DEPTH).is_err());

        let running = serde_json::json!({ "servers": [] });
        let (status, message) = commit_document(&over_limit, &running, None, 0, None)
            .expect_err("commit_document must reject overly nested JSON");
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            message.contains("nesting depth"),
            "unexpected error message: {message}"
        );

        let deep_bytes = format!(
            "{}{}{}",
            r#"{"n":"#.repeat(MAX_JSON_DEPTH + 1),
            "null",
            "}".repeat(MAX_JSON_DEPTH + 1)
        );
        let err = parse_json_no_duplicate_keys(deep_bytes.as_bytes())
            .expect_err("strict JSON parser must reject deep nesting");
        assert!(
            err.to_string().contains("nesting depth"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn load_endpoint_rejects_duplicate_json_keys() {
        let (mut client, server) = tokio::io::duplex(4096);
        let state = test_state("127.0.0.1:2019");
        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let body = r#"{"servers":[],"servers":[]}"#;
        let request = format!(
            "POST /load HTTP/1.1\r\nHost: 127.0.0.1:2019\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );

        client.write_all(request.as_bytes()).await.unwrap();

        let _ = serve_admin_connection(
            TokioIo::new(server),
            state,
            peer,
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await;

        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 Bad Request, got {response:?}"
        );
        assert!(
            response.contains("duplicate JSON object key"),
            "expected duplicate key error in body, got {response:?}"
        );
    }

    #[test]
    fn renewal_window_ratio_changes_require_restart() {
        let admin: AdminConfig = serde_json::from_value(serde_json::json!({
            "enabled": true,
            "listen": "127.0.0.1:2019",
        }))
        .unwrap();
        let initial = serde_json::json!({
            "global": { "renewal_window_ratio": 0.25 },
            "servers": [
                {
                    "name": "a.example.test",
                    "names": ["b.example.test", "a.example.test"],
                    "tls": { "renewal_window_ratio": 0.2 }
                },
                {
                    "name": "plain.example.test",
                    "tls": {}
                }
            ]
        });
        let policy = AdminPolicy::new("127.0.0.1:2019".to_string(), Some(&admin), true, initial);

        // Equivalent ratios with reordered servers/names and normalized casing pass.
        let equivalent = serde_json::json!({
            "global": { "renewal_window_ratio": 0.25 },
            "servers": [
                {
                    "name": "plain.example.test",
                    "tls": {}
                },
                {
                    "name": "a.example.test",
                    "names": ["A.EXAMPLE.TEST.", "b.example.test"],
                    "tls": { "renewal_window_ratio": 0.2 }
                }
            ]
        });
        policy
            .prepare(Some(&admin), equivalent)
            .expect("unchanged renewal window ratios must remain hot-compatible");

        let assert_restart_required = |doc: Value, label: &str| {
            let err = match policy.prepare(Some(&admin), doc) {
                Ok(_) => panic!("{label} must require restart"),
                Err(err) => err,
            };
            assert_eq!(
                err.kind,
                pingclair_proxy::server::ConfigApplyErrorKind::RestartRequired,
                "{label}"
            );
            assert_eq!(err.message, "tls renewal_window_ratio changed", "{label}");
        };

        assert_restart_required(
            serde_json::json!({
                "global": { "renewal_window_ratio": 0.3 },
                "servers": [
                    {
                        "name": "a.example.test",
                        "names": ["a.example.test", "b.example.test"],
                        "tls": { "renewal_window_ratio": 0.2 }
                    },
                    { "name": "plain.example.test", "tls": {} }
                ]
            }),
            "changing global ratio",
        );

        assert_restart_required(
            serde_json::json!({
                "servers": [
                    {
                        "name": "a.example.test",
                        "names": ["a.example.test", "b.example.test"],
                        "tls": { "renewal_window_ratio": 0.2 }
                    },
                    { "name": "plain.example.test", "tls": {} }
                ]
            }),
            "removing global ratio",
        );

        assert_restart_required(
            serde_json::json!({
                "global": { "renewal_window_ratio": 0.25 },
                "servers": [
                    {
                        "name": "a.example.test",
                        "names": ["a.example.test", "b.example.test"],
                        "tls": { "renewal_window_ratio": 0.35 }
                    },
                    { "name": "plain.example.test", "tls": {} }
                ]
            }),
            "changing per-site ratio",
        );

        assert_restart_required(
            serde_json::json!({
                "global": { "renewal_window_ratio": 0.25 },
                "servers": [
                    {
                        "name": "a.example.test",
                        "names": ["a.example.test", "b.example.test"],
                        "tls": { "renewal_window_ratio": 0.2 }
                    },
                    {
                        "name": "plain.example.test",
                        "tls": { "renewal_window_ratio": 0.15 }
                    }
                ]
            }),
            "adding per-site ratio",
        );

        assert_restart_required(
            serde_json::json!({
                "global": { "renewal_window_ratio": 0.25 },
                "servers": [
                    {
                        "name": "a.example.test",
                        "names": ["a.example.test", "b.example.test"],
                        "tls": {}
                    },
                    { "name": "plain.example.test", "tls": {} }
                ]
            }),
            "removing per-site ratio",
        );
    }
}

#[cfg(test)]
#[path = "admin_generation_tests.rs"]
mod generation_tests;
