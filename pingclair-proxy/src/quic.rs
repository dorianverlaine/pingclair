// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! HTTP/3 (QUIC) server built on Cloudflare's tokio-quiche (quiche + BoringSSL).
//!
//! 🏗️ ARCHITECTURE
//!
//! The split is between transport and application. `tokio_quiche` owns the
//! transport: the UDP socket, packet parsing, version negotiation, stateless
//! retry and address validation, connection-ID routing, GSO, pacing, and each
//! connection's timers. This module owns what is left, and it is the part
//! that is actually ours.
//!
//! - [`QuicServer::run`] binds the port, hands `tokio_quiche` a
//!   [`ConnectionParams`](tokio_quiche::ConnectionParams), and then does only
//!   what the transport has no opinion about: the L4 blocklist and the
//!   listener's connection limit.
//! - Each accepted connection is driven by an [`H3App`], the crate's
//!   [`ApplicationOverQuic`](tokio_quiche::ApplicationOverQuic)
//!   implementation. Its four callbacks are the old event loop turned inside
//!   out — `process_reads` pumps HTTP/3 events, `process_writes` flushes
//!   pending response bytes, `wait_for_data` waits on the handler channel.
//! - SNI multi-certificate support uses BoringSSL's
//!   `select_certificate_callback` backed by an [`ArcSwap`]-published
//!   [`CertTable`], installed through a
//!   [`ConnectionHook`](tokio_quiche::quic::ConnectionHook). The certificates
//!   live in memory and are never written to disk; see
//!   [`IN_MEMORY_CERT_SENTINEL`]. Because the lookup is a callback rather than
//!   a snapshot, an ACME renewal applies to the next handshake with no
//!   restart.
//! - 🧭 Every HTTP/3 request is dispatched to a tokio task that reuses the
//!   same router as the H1/H2 path. Response bytes flow back over a
//!   per-connection channel and
//!   are written through quiche with real flow control (pending buffers +
//!   writable-stream events), so large static files and upstream responses
//!   are streamed, never buffered whole.
//! - Reverse-proxying goes through Pingora's [`Connector`], i.e. the same
//!   keepalive connection pool, TLS-to-upstream support and timeout
//!   semantics as the H1/H2 path.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use bytes::{Bytes, BytesMut};
use std::borrow::Cow;
use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc, watch};

use pingclair_core::config::HandlerConfig;
use pingclair_static::ServedResponse;
use pingora_core::protocols::http::client::HttpSession;
use pingora_http::RequestHeader;
// 🔗 quiche comes through `tokio-quiche` rather than as a dependency of our
// own. The HTTP/3 protocol types below belong to quiche while the transport
// belongs to tokio-quiche, and `ApplicationOverQuic` is defined in terms of
// quiche's types — so the two crates must be looking at the *same* quiche.
// Declaring it separately made that a promise a human had to keep; taking the
// re-export makes it a fact the compiler enforces. Two quiche versions would
// mean two BoringSSLs, which collide on libcrypto symbols and have crashed
// this binary at startup before.
use tokio_quiche::quiche;
use tokio_quiche::quiche::h3::NameValue;

use crate::client_auth::{
    PublishedListenerPolicy, listener_security_revision, record_listener_security_revision,
};
use crate::connection_filter::PingclairConnectionFilter;
use crate::http_policy::{
    CorsDecision, ResponseContent, ResponseHeaderPolicy, authority_host, evaluate_cors,
    resolve_request_id, rewrite_uri, strip_path_prefix,
};
use crate::server::{
    PingclairProxy, ProxyState, RewriteOperands, error_reason, resolve_caddy_placeholders,
};
use crate::server::{is_streaming_content_type, wants_immediate_flush};
use crate::tls_name_alert::install_name_alert;
use pingclair_core::server::{
    MatcherPrecompile, MatcherRequest, MatcherVerdict, RequestAddresses, evaluate, evaluate_verdict,
};

/// Maximum UDP payload we ask quiche to send (standard Ethernet MTU-safe).
const MAX_DATAGRAM_SIZE: usize = 1350;

/// Bound for the per-stream request-body channel between the event loop
/// and a handler task. When full, the event loop stops draining quiche so
/// QUIC flow control pushes back on the client.
const REQ_BODY_CHANNEL_CAPACITY: usize = 16;

/// Bound for the global response channel shared by all handler tasks.
///
/// Each slot can hold a 64 KiB body chunk, so 256 slots meant a connection
/// could buffer 16 MiB of handler output while the worker paced it into
/// quiche — 100 connections × 20 streams measured ~1.6 GiB RSS. With the
/// worker's per-stream queue cap, 32 slots (2 MiB per connection) keep
/// handler backpressure tight without stalling the pipeline.
const RESP_CHANNEL_CAPACITY: usize = 32;

/// Read size for draining request bodies out of quiche.
const BODY_CHUNK_SIZE: usize = 16 * 1024;

/// 🚦 Paces one H3 body stream without retaining any body chunk.
struct StreamPacer {
    rate: u64,
    bytes: u64,
    started: Instant,
}

impl StreamPacer {
    fn new(rate: u64) -> Self {
        Self {
            rate,
            bytes: 0,
            started: Instant::now(),
        }
    }

    fn delay_for(&mut self, bytes: usize) -> Option<Duration> {
        self.bytes = self.bytes.saturating_add(bytes as u64);
        Duration::from_secs_f64(self.bytes as f64 / self.rate as f64)
            .checked_sub(self.started.elapsed())
    }
}

/// 📥 Pulls the next H3 request body chunk under an optional per-chunk deadline
/// and records an opt-in trace prefix when armed.
async fn recv_h3_body_chunk(
    body_rx: &mut mpsc::Receiver<Bytes>,
    body_notify: &Arc<Notify>,
    body_timeout_ms: Option<u64>,
    resp_tx: &ResponseSink,
) -> Result<Option<Bytes>, HandlerError> {
    let next = match body_timeout_ms {
        Some(timeout_ms) => tokio::time::timeout(Duration::from_millis(timeout_ms), body_rx.recv())
            .await
            .map_err(|_| (408, "Request Body Timeout"))?,
        None => body_rx.recv().await,
    };
    if let Some(chunk) = next.as_ref() {
        // 🔔 Releasing one bounded channel slot lets the QUIC reader resume.
        body_notify.notify_one();
        resp_tx.observe_request_body_chunk(chunk);
    }
    Ok(next)
}

/// 📥 Drains one local H3 request through bounded streaming policy.
async fn drain_local_h3_body(
    body_rx: &mut mpsc::Receiver<Bytes>,
    body_notify: &Arc<Notify>,
    body_limit: u64,
    body_timeout_ms: Option<u64>,
    upload_rate: Option<u64>,
    request_deadline: Option<Instant>,
    resp_tx: &ResponseSink,
) -> Result<(), HandlerError> {
    let mut counted = 0u64;
    let mut pacer = upload_rate.map(StreamPacer::new);
    loop {
        let Some(chunk) =
            recv_h3_body_chunk(body_rx, body_notify, body_timeout_ms, resp_tx).await?
        else {
            break;
        };
        counted = counted.saturating_add(chunk.len() as u64);
        if body_limit > 0 && counted > body_limit {
            return Err((413, "Request Entity Too Large"));
        }
        if let Some(delay) = pacer
            .as_mut()
            .and_then(|pacer| pacer.delay_for(chunk.len()))
        {
            if request_deadline.is_some_and(|deadline| Instant::now() + delay >= deadline) {
                return Err((408, "Request Timeout"));
            }
            tokio::time::sleep(delay).await;
        }
    }
    Ok(())
}

/// 📤 Delays one H3 response chunk without retaining additional body data.
async fn pace_h3_body(
    pacer: &mut Option<StreamPacer>,
    request_deadline: Option<Instant>,
    bytes: usize,
) -> Result<(), HandlerError> {
    if request_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err((408, "Request Timeout"));
    }
    if let Some(delay) = pacer.as_mut().and_then(|pacer| pacer.delay_for(bytes)) {
        if request_deadline.is_some_and(|deadline| Instant::now() + delay >= deadline) {
            return Err((408, "Request Timeout"));
        }
        tokio::time::sleep(delay).await;
    }
    Ok(())
}

// MARK: - Errors

/// QUIC server errors
#[derive(Debug, Error)]
pub enum QuicError {
    #[error("💥 IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("🔐 TLS error: {0}")]
    Tls(String),

    #[error("📡 QUIC error: {0}")]
    Quic(String),

    #[error("🌐 HTTP/3 error: {0}")]
    H3(String),
}

impl From<quiche::Error> for QuicError {
    fn from(e: quiche::Error) -> Self {
        QuicError::Quic(e.to_string())
    }
}

// MARK: - Certificate table (SNI)

/// Parsed certificate material for one SNI name, in BoringSSL form.
///
/// BoringSSL `X509`/`PKey` are `Send + Sync`, so entries can be shared
/// with the handshake callback running inside quiche.
pub struct CertEntry {
    /// Full certificate chain, leaf first.
    pub chain: Vec<boring::x509::X509>,
    /// Private key matching the leaf certificate.
    pub key: boring::pkey::PKey<boring::pkey::Private>,
}

/// 🔤 Every name in a snapshot is canonical — lowercase, no trailing dot —
/// because the handshake looks it up by the canonical SNI. The writers below
/// normalize on the way in, so no caller can publish a spelling that a lookup
/// would never find.
#[derive(Clone, Default)]
struct CertTableSnapshot {
    certs: HashMap<String, Arc<CertEntry>>,
    /// 🚫 Names whose sites turned HTTP/3 off. Checked before any certificate is
    /// chosen, including when the listener's default names an excluded site.
    excluded: HashSet<String>,
}

/// SNI → certificate table for the QUIC handshake callback.
///
/// Published through `ArcSwap` (read-copy-update) because it is read on
/// every new handshake but written only on startup / periodic refresh —
/// the same trade-off as the router tables in `server.rs`. Renewed
/// certificates therefore reach new handshakes with no restart and no
/// locking.
pub struct CertTable {
    inner: ArcSwap<CertTableSnapshot>,
}

/// 📜 Parsed manual-certificate changes awaiting one table publication.
pub struct PreparedCertTableUpdate {
    entries: HashMap<String, Arc<CertEntry>>,
    removed: HashSet<String>,
}

impl CertTable {
    /// Create an empty table.
    pub fn new() -> Self {
        Self {
            inner: ArcSwap::from_pointee(CertTableSnapshot::default()),
        }
    }

    /// 🔐 Publishes a PEM chain and key without changing any listener's default.
    pub fn upsert_pem(&self, name: &str, cert_pem: &str, key_pem: &str) -> Result<(), QuicError> {
        let entry = parse_cert_entry(name, cert_pem, key_pem)?;
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.certs
                .insert(certificate_name(name).into_owned(), Arc::clone(&entry));
            Arc::new(next)
        });
        Ok(())
    }

    /// 🧪 Parses a complete manual-certificate delta without publishing it.
    pub fn prepare_manual_update<'a>(
        &self,
        previous_names: impl IntoIterator<Item = &'a str>,
        next_entries: impl IntoIterator<Item = (&'a str, &'a str, &'a str)>,
    ) -> Result<PreparedCertTableUpdate, QuicError> {
        let mut entries = HashMap::new();
        for (name, cert_pem, key_pem) in next_entries {
            entries.insert(
                certificate_name(name).into_owned(),
                parse_cert_entry(name, cert_pem, key_pem)?,
            );
        }
        let next_names: HashSet<&str> = entries.keys().map(String::as_str).collect();
        let removed = previous_names
            .into_iter()
            .map(|name| certificate_name(name).into_owned())
            .filter(|name| !next_names.contains(name.as_str()))
            .collect();
        Ok(PreparedCertTableUpdate { entries, removed })
    }

    /// 📣 Publishes a manual-certificate delta after all parsing has succeeded.
    pub fn publish_manual_update(&self, prepared: PreparedCertTableUpdate) {
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            for name in &prepared.removed {
                next.certs.remove(name);
            }
            for (name, entry) in &prepared.entries {
                next.certs.insert(name.clone(), Arc::clone(entry));
            }
            Arc::new(next)
        });
    }

    /// 🔐 Looks up only the requested name, with exact matches before wildcards.
    ///
    /// A listener chooses its own `default_sni` before calling this method.
    /// The shared table must never substitute another listener's certificate.
    pub fn lookup(&self, servername: &str) -> Option<Arc<CertEntry>> {
        let normalized = certificate_name(servername);
        let servername = normalized.as_ref();
        let snap = self.inner.load();

        // 🚫 A site that turned HTTP/3 off resolves to no certificate: the
        // handshake fails here, and a client that was told this port speaks
        // HTTP/3 falls back to TCP instead of reaching a site that did not ask
        // to be served over QUIC. This also applies when the listener's
        // configured default names an excluded site.
        if covered_by(&snap.excluded, servername) {
            return None;
        }

        if let Some(entry) = snap.certs.get(servername) {
            return Some(Arc::clone(entry));
        }

        for (pattern, entry) in &snap.certs {
            if let Some(suffix) = pattern.strip_prefix("*.")
                && covers_suffix(servername, suffix)
            {
                return Some(Arc::clone(entry));
            }
        }

        None
    }

    /// 🚫 Publishes the names whose sites turned HTTP/3 off.
    ///
    /// Set once at startup from the configuration, because a reload that
    /// changes a site's HTTP/3 policy is refused as `restart_required`
    /// (`runtime_listeners`), so the set cannot drift from the listeners it
    /// belongs to.
    pub fn set_excluded_names<I, S>(&self, names: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let excluded: HashSet<String> = names
            .into_iter()
            .map(|name| certificate_name(name.as_ref()).into_owned())
            .collect();
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.excluded = excluded.clone();
            Arc::new(next)
        });
    }

    /// Number of entries currently published.
    pub fn len(&self) -> usize {
        self.inner.load().certs.len()
    }

    /// Whether the table has no entries at all.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// 🔤 DNS spelling must not change certificate selection or exclusion.
pub(crate) fn certificate_name(name: &str) -> std::borrow::Cow<'_, str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(name.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(name)
    }
}

/// 🧭 Whether any pattern in `patterns` covers `servername`.
///
/// The rule the certificate lookup already uses: an exact match, or a
/// `*.suffix` pattern the name ends with. Kept next to `lookup` so the two
/// cannot disagree about what a site name means. 📣 The `Alt-Svc` writer asks
/// the same question, so a name refused here is never advertised either.
pub(crate) fn covered_by(patterns: &HashSet<String>, servername: &str) -> bool {
    if patterns.contains(servername) {
        return true;
    }
    patterns.iter().any(|pattern| {
        pattern
            .strip_prefix("*.")
            .is_some_and(|suffix| covers_suffix(servername, suffix))
    })
}

/// 🃏 Whether `servername` has exactly one label under `suffix`.
///
/// RFC 6125 §6.4.3 and Caddy's `*.example.com` both mean one label:
/// `a.example.com` matches, `a.b.example.com` does not. The previous
/// one-or-more rule made the certificate table answer for names the router
/// treats as a different site, and made the `Alt-Svc` exclusion apply too
/// broadly.
///
/// 🏎️ Checked in place rather than by building `.{suffix}` with `format!`:
/// this runs once per wildcard per handshake, including the handshakes that
/// match nothing, which is exactly the traffic a stranger can generate.
fn covers_suffix(servername: &str, suffix: &str) -> bool {
    let Some(prefix) = servername.strip_suffix(suffix) else {
        return false;
    };
    let Some(label) = prefix.strip_suffix('.') else {
        return false;
    };
    !label.is_empty() && !label.contains('.')
}

/// 🔌 Binds an HTTP/3 UDP socket synchronously, ready for [`QuicServer::with_socket`].
///
/// Only the bind happens here; nothing reads the socket until
/// [`QuicServer::run`], and the kernel queues what arrives in between. Binding
/// at startup is what lets the process answer "is this port served over QUIC"
/// with a fact rather than an intention: a port someone else holds stops
/// startup, instead of a log line beside a day-long `Alt-Svc` promise (#106).
pub fn bind_udp(listen: SocketAddr) -> Result<std::net::UdpSocket, QuicError> {
    let socket = std::net::UdpSocket::bind(listen)?;
    // 🌊 Tokio requires a non-blocking socket; a blocking one would stall a
    // runtime thread on the first empty read.
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// 🔐 Parses one certificate pair before it reaches the handshake table.
fn parse_cert_entry(
    name: &str,
    cert_pem: &str,
    key_pem: &str,
) -> Result<Arc<CertEntry>, QuicError> {
    let chain = boring::x509::X509::stack_from_pem(cert_pem.as_bytes()).map_err(|error| {
        QuicError::Tls(format!(
            "failed to parse certificate PEM for {name}: {error}"
        ))
    })?;
    if chain.is_empty() {
        return Err(QuicError::Tls(format!("no certificates in PEM for {name}")));
    }
    let key = boring::pkey::PKey::private_key_from_pem(key_pem.as_bytes()).map_err(|error| {
        QuicError::Tls(format!(
            "failed to parse private key PEM for {name}: {error}"
        ))
    })?;
    Ok(Arc::new(CertEntry { chain, key }))
}

impl Default for CertTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Build an SNI-aware BoringSSL context that serves certificates out of
/// `certs` at handshake time.
///
/// The certificate lookup is a callback, not a snapshot, so it observes every
/// [`CertTable`] publication — an ACME renewal applies to the next handshake
/// without rebuilding the context. BoringSSL builds this context once per
/// socket, so that indirection is the only thing that makes reload work.
fn build_ssl_context_builder(
    certs: Arc<CertTable>,
    listener_policy: Arc<PublishedListenerPolicy>,
) -> Result<boring::ssl::SslContextBuilder, QuicError> {
    use boring::ssl::{NameType, SelectCertError, SslContext, SslMethod, SslVersion};

    let mut builder = SslContext::builder(SslMethod::tls())
        .map_err(|e| QuicError::Tls(format!("failed to create SSL context: {e}")))?;

    // QUIC requires TLS 1.3.
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|e| QuicError::Tls(format!("failed to set min TLS version: {e}")))?;

    // 🚫 Same trade the TCP listener makes, and for the same reason: a resumed
    // TLS 1.3 handshake sends no `CertificateRequest`, so BoringSSL restores
    // the peer's chain from the ticket and never re-checks it. A ticket would
    // keep admitting its holder after the certificate behind it expired or the
    // trust pool changed. 0-RTT is already off (`enable_early_data`), which is
    // a different question — that one is about replaying requests.
    //
    // ⚠️ `NO_TICKET` and *only* `NO_TICKET`. Setting the session cache mode
    // here would read as belt and braces and would in fact be nothing: quiche
    // 0.30.1 overwrites it a moment later, in `Context::from_boring`, which
    // unconditionally calls `SSL_CTX_set_session_cache_mode(ctx,
    // SSL_SESS_CACHE_CLIENT)` to install its client-side session callback
    // (`src/tls/mod.rs:153` and `:271-275`). Options, by contrast, accumulate and
    // quiche never clears them. A comment claiming two protections where one
    // is silently reverted is worse than the single one that works, so the
    // call is gone and the reason is here.
    if listener_policy.client_auth_reload_capable() {
        builder.set_options(boring::ssl::SslOptions::NO_TICKET);
    }

    let table = certs;
    let default_sni: Option<Arc<str>> = listener_policy.default_sni().map(Arc::from);
    builder.set_select_certificate_callback(move |mut hello| {
        // 🪪 Installed before the certificate is chosen, which is well before
        // the `CertificateRequest` is written — the same window the TCP
        // listener uses, reached through a different callback because QUIC
        // never runs BoringSSL's `cert_cb`.
        //
        // The policy is picked from the name the client actually sent, so a
        // client that named nothing gets the catch-all and is then refused any
        // named site by the SNI-against-`:authority` check below.
        // 📦 One complete generation, published atomically, so a reload never
        // leaves a handshake without a policy to admit it under.
        let snapshot = listener_policy.handshake_snapshot();

        // 🔤 Everything the name decides is looked up inside this block, while
        // the SNI is still borrowed from the hello, so a handshake no longer
        // copies it; `hello.ssl_mut()` below needs the borrow to have ended.
        // Both lookups canonicalize the spelling themselves.
        let (client_auth, entry) = {
            let sni = hello.servername(NameType::HOST_NAME).unwrap_or("");
            // 🏷️ Only an absent SNI uses the listener's default. Authentication
            // still uses the actual offered name, exactly as TCP does.
            let certificate_name = if sni.is_empty() {
                listener_policy.default_sni()
            } else {
                Some(sni)
            };
            // 🏷️ No certificate is not refused here. Refusing from this
            // callback can only ever send `handshake_failure`; returning
            // without a certificate lets the servername callback installed
            // below refuse with the alert that names the problem.
            let Some(entry) = certificate_name.and_then(|name| table.lookup(name)) else {
                return Ok(());
            };
            (snapshot.client_auth().policy_for(sni).cloned(), entry)
        };
        if let Err(error) = record_listener_security_revision(hello.ssl_mut(), snapshot.revision())
        {
            tracing::error!(%error, "❌ H3: failed to record the listener-security generation");
            return Err(SelectCertError::ERROR);
        }
        if let Some(policy) = client_auth {
            policy.install(hello.ssl_mut());
        }

        let ssl = hello.ssl_mut();
        let installed = (|| {
            ssl.set_certificate(&entry.chain[0])?;
            for cert in &entry.chain[1..] {
                ssl.add_chain_cert(cert)?;
            }
            ssl.set_private_key(&entry.key)?;
            Ok::<(), boring::error::ErrorStack>(())
        })();

        match installed {
            Ok(()) => Ok(()),
            Err(e) => {
                tracing::warn!(
                    "🔐 H3: failed to install certificate for SNI '{}': {}",
                    ssl.servername(NameType::HOST_NAME).unwrap_or(""),
                    e
                );
                Err(SelectCertError::ERROR)
            }
        }
    });

    // 🚫 Runs after the selection above, so "a certificate was installed" is
    // exactly "this name is served here". The default is copied out once per
    // context rather than read per handshake; a reload that changes it is
    // refused as `restart_required`, so the copy cannot go stale.
    install_name_alert(&mut builder, default_sni, |ssl, _name| {
        ssl.certificate().is_some()
    });

    Ok(builder)
}

/// Sentinel handed to `tokio_quiche` in place of on-disk certificate paths.
///
/// `tokio-quiche` only calls [`ConnectionHook::create_custom_ssl_context_builder`]
/// when `ConnectionParams::tls_cert` is `Some` — verified in 0.23.0 at
/// `settings/config.rs:131`, the `.zip(params.tls_cert)`. But the paths are
/// only ever *passed to* the hook: the sole reader is `quiche_config_with_tls`
/// (`settings/config.rs:245`), which is the `else` branch taken when the hook
/// returns `None`. A hook that returns `Some(builder)` means these strings are
/// never opened.
///
/// 🔐 That is what keeps private keys in the in-memory [`CertTable`] and off
/// the filesystem. Writing keys to temp files to satisfy the type would be a
/// regression, not a workaround.
pub const IN_MEMORY_CERT_SENTINEL: &str = "<pingclair:in-memory-cert-table>";

/// Serves certificates to `tokio_quiche` from an in-memory [`CertTable`].
pub struct CertTableSslHook {
    certs: Arc<CertTable>,
    /// 🔐 The versioned handshake policy shared with routing and TCP TLS.
    listener_policy: Arc<PublishedListenerPolicy>,
}

impl CertTableSslHook {
    pub fn new(certs: Arc<CertTable>, listener_policy: Arc<PublishedListenerPolicy>) -> Self {
        Self {
            certs,
            listener_policy,
        }
    }
}

impl tokio_quiche::quic::ConnectionHook for CertTableSslHook {
    fn create_custom_ssl_context_builder(
        &self,
        _settings: tokio_quiche::settings::TlsCertificatePaths<'_>,
    ) -> Option<boring::ssl::SslContextBuilder> {
        // The paths are deliberately ignored; see `IN_MEMORY_CERT_SENTINEL`.
        match build_ssl_context_builder(Arc::clone(&self.certs), Arc::clone(&self.listener_policy))
        {
            Ok(builder) => Some(builder),
            Err(e) => {
                // Returning `None` makes tokio-quiche fall back to reading the
                // sentinel path, which cannot open — so the listener fails to
                // start rather than serving without our certificates.
                tracing::error!("🔐 H3: failed to build TLS context, listener will not start: {e}");
                None
            }
        }
    }
}

// MARK: - Request/response plumbing

/// One parsed HTTP/3 request, handed to a handler task.
struct H3Request {
    method: String,
    /// Path including the query string.
    path: String,
    /// `:authority` (or `host` header) value, may include a port.
    authority: String,
    /// Regular (non-pseudo) headers, as bytes: a field value may legitimately
    /// carry obs-text (`0x80..=0xFF`), and rebuilding it as a `String` replaced
    /// those bytes with U+FFFD before they reached the origin (#236).
    headers: Vec<(http::HeaderName, http::HeaderValue)>,
}

/// Parse the pseudo-headers of an HTTP/3 request into an [`H3Request`].
///
/// # 🛡️ Why this validates rather than merely extracts
///
/// `None` becomes a stream reset with `H3_MESSAGE_ERROR` (RFC 9114 §4.1.2),
/// and a request this cannot read unambiguously has to get one. The previous version took the last copy of a repeated pseudo-header,
/// never looked at `:scheme`, accepted pseudo-headers interleaved with regular
/// fields, and let `:authority` silently outrank a contradicting `Host` that it
/// then left in the field list. Every one of those is a way for this proxy and
/// something behind it to reach different conclusions about the same request,
/// which is the ground request smuggling grows in. RFC 9114 §4.3.1's answer to
/// all of them is the same: the request is malformed, so nobody has to choose.
///
/// Five rules, in the order they are cheapest to check:
///
/// 1. **No duplicates.** A repeated pseudo-header is malformed.
/// 2. **Pseudo-headers first.** One appearing after a regular field is malformed
///    (§4.3).
/// 3. **Lowercase field names** (§4.2). An uppercase name is malformed, and
///    treating it as data would let two parsers disagree about whether a header
///    was even present.
/// 4. **`:scheme` is required and must be `https`.** There is no cleartext
///    HTTP/3, so a request claiming `http` here would be treated as secure by
///    everything downstream of this function — the same disagreement about one
///    request that the TCP path's port-guessed scheme produced.
/// 5. **`:authority` and `Host` must agree** when both are sent.
/// 6. **`:method` must be a token.**
/// 7. **No connection-specific fields** (§4.2), apart from `TE: trailers`.
/// 8. **`:path` and `:authority` must not be empty**, and `:path` must start
///    with `/` (or be `*` for `OPTIONS`).
///
/// 🔌 Classic `CONNECT` is the one request without `:scheme` and `:path`
/// (§4.4); it is accepted here so the handler can refuse it with 405, and a
/// `CONNECT` that sends either field is malformed. Extended CONNECT (RFC 9220)
/// is refused by rejecting `:protocol`: this server never offers it.
#[cfg(test)]
fn parse_h3_request(list: &[quiche::h3::Header]) -> Option<H3Request> {
    parse_h3_request_with_policy(list, &crate::header_alias::HeaderAliasPolicy::default())
}

fn parse_h3_request_with_policy(
    list: &[quiche::h3::Header],
    policy: &crate::header_alias::HeaderAliasPolicy,
) -> Option<H3Request> {
    let mut method = None;
    let mut path = None;
    let mut authority = None;
    let mut scheme = None;
    let mut headers = Vec::new();
    let mut seen_regular_field = false;

    for h in list {
        let name = h.name();
        if name.starts_with(b":") {
            if seen_regular_field {
                return None;
            }
            let slot = match name {
                b":method" => &mut method,
                b":path" => &mut path,
                b":authority" => &mut authority,
                b":scheme" => &mut scheme,
                // 🔌 `:protocol` exists only for extended CONNECT, which a
                // client may use only after the server sent
                // SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 9220 §3, RFC 8441 §3).
                // This server never sends it, so the field is as unknown here
                // as any other pseudo-header.
                //
                // 🚫 An unknown pseudo-header is malformed, and refusing it was
                // already the one thing this function got right.
                _ => return None,
            };
            if slot.is_some() {
                return None;
            }
            // 🛡️ Refused rather than lossily repaired: these decide which site
            // and which resource, and U+FFFD would route somewhere nobody asked
            // for.
            *slot = Some(std::str::from_utf8(h.value()).ok()?.to_owned());
            continue;
        }

        seen_regular_field = true;
        if name.iter().any(|byte| byte.is_ascii_uppercase()) {
            return None;
        }
        // 🛡️ RFC 9114 §10.3 forbids a field value that starts or ends with
        // SP/HTAB. Rejecting it here keeps request matchers and the upstream
        // from ever disagreeing about a padded value, and resets the stream
        // with `H3_MESSAGE_ERROR`.
        if crate::http_policy::trim_field_value_ows(h.value()).len() != h.value().len() {
            return None;
        }
        // 🔌 Connection-specific fields make the message malformed (§4.2).
        // They describe one hop of an HTTP/1.1 connection, and HTTP/3 has no
        // such hop. Refusing them here, rather than stripping them later,
        // matters for `Connection: upgrade` plus `Upgrade: websocket`: the
        // shared outbound filter keeps hop-by-hop fields for an upgrade, which
        // is right for H1 and let an H3 client push them to the origin. HTTP/3
        // has no Upgrade mechanism at all (§4.5), so there is nothing to keep.
        // `TE` is the one exception, and only with the value `trailers`.
        match name {
            b"connection" | b"upgrade" | b"keep-alive" | b"proxy-connection"
            | b"transfer-encoding" => return None,
            b"te" if !h.value().trim_ascii().eq_ignore_ascii_case(b"trailers") => return None,
            _ => {}
        }
        // 🛡️ A name that is not a token, or a value carrying NUL, CR or LF,
        // makes the field invalid and the message malformed (RFC 9114 §4.1.2).
        // Both used to be repaired instead: an unparseable name was dropped and
        // a value's bytes were replaced with U+FFFD before the origin saw them
        // (#236). Everything else — including obs-text — goes through as the
        // bytes the client sent.
        headers.push((
            http::HeaderName::from_bytes(name).ok()?,
            http::HeaderValue::from_bytes(h.value()).ok()?,
        ));
    }

    // 🛡️ Inspect all occurrences before keeping an allowlisted name: duplicates drop together.
    let dropped = policy.dropped(headers.iter().map(|(name, _)| name));
    if !dropped.is_empty() {
        headers.retain(|(name, _)| !dropped.contains(name));
    }

    // 🔌 RFC 9114 §4.4: a `CONNECT` carries only `:method` and `:authority`,
    // and one that also sends `:scheme` or `:path` is malformed. A well-formed
    // one is not malformed at all — it asks for a tunnel this server does not
    // open — so it continues to the handler and gets the same 405 with `Allow`
    // as on HTTP/1.1 and HTTP/2. Its authority stands in for the path, which
    // is what the authority-form target of an HTTP/1.1 `CONNECT` does too.
    let connect = method.as_deref() == Some("CONNECT");
    if connect {
        if scheme.is_some() || path.is_some() {
            return None;
        }
        path.clone_from(&authority);
    }

    // 🔐 A scheme is case-insensitive per RFC 3986, so `HTTPS` is the same
    // request and refusing it would be stricter than the specification.
    if !connect
        && !scheme
            .as_deref()
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https"))
    {
        return None;
    }

    // 🌐 `Host` is already lowercase here, because an uppercase field name was
    // refused above. Refuse duplicate, invalid, or non-UTF-8 `Host` values
    // rather than skipping the `:authority` comparison.
    let mut host: Option<&str> = None;
    for (name, value) in &headers {
        if name != http::header::HOST {
            continue;
        }
        if host.is_some() || !crate::http_policy::request_host_is_valid(value.as_bytes()) {
            return None;
        }
        host = Some(value.to_str().ok()?);
    }
    match (authority.as_deref(), host) {
        (Some(authority), Some(host)) if !authority.eq_ignore_ascii_case(host) => return None,
        (None, Some(host)) => authority = Some(host.to_owned()),
        _ => {}
    }

    // 🔤 A `:method` that is not a token is malformed too (RFC 9114 §4.3.1),
    // and deciding that here keeps it on the same stream-reset path as every
    // other malformed field instead of a `400` from inside the handler. Known
    // methods parse without allocating.
    let method = method?;
    if http::Method::from_bytes(method.as_bytes()).is_err() {
        return None;
    }

    // 🧭 Present is not enough: an empty `:authority` (or an empty `Host` that
    // stood in for it) names no site, and an empty `:path` names no resource
    // (§4.3.1: "MUST NOT be empty"). The router used to match the empty path
    // as-is while Pingora sent `/` upstream, so the two disagreed about which
    // resource was asked for. Refused rather than repaired to `/`, because
    // repairing is guessing and the RFC calls the request malformed.
    // A path must also be origin-form; `*` is the one exception, and only
    // for `OPTIONS` (RFC 9110 §7.1).
    let path = path?;
    let authority = authority?;
    if authority.is_empty() {
        return None;
    }
    if !(connect || path.starts_with('/') || (path == "*" && method == "OPTIONS")) {
        return None;
    }

    Some(H3Request {
        method,
        path,
        authority,
        headers,
    })
}

/// 🧭 Builds the transport-neutral view of an HTTP/3 request.
///
/// Routing, matchers, placeholder resolution and every upstream client read the
/// request through Pingora's [`RequestHeader`] rather than through
/// [`H3Request`], so this conversion is on the path of every single HTTP/3
/// request and is the only place it happens.
///
/// # 🏷️ Why `build_no_case` and not `build`
///
/// `build` attaches a side table that remembers the original spelling of each
/// field name, so an `H1` upstream can be handed back exactly the case the
/// client sent. HTTP/3 has no such thing to remember: RFC 9114 §4.2 requires
/// lowercase field names on the wire, and [`parse_h3_request`] refuses a
/// request that breaks the rule. So the table was being built, filled and
/// carried to record an answer that is fixed by the specification.
///
/// It was not free. Per request it cost one map allocation, and per field a
/// cloned name `String`, a cloned `HeaderName` and a hash insert.
///
/// 📌 This also closes a gap rather than opening one. Pingora builds its own
/// HTTP/2 sessions with no case table (`header_name_map: None`), for the same
/// reason — HTTP/2 has no header case either — and its own documentation says
/// to use `build_no_case` "if reading from or writing to HTTP/2 sessions where
/// header case doesn't matter anyway". So before this change the two transports
/// disagreed about what an H1 upstream saw: an HTTP/2 request arrived as
/// `Host:`, the identical HTTP/3 request as `host:`. Now both spell it the same
/// way, because both now reach the wire through the same branch — the one that
/// title-cases the twelve names Pingora keeps a table for and leaves every
/// other name lowercase.
///
/// 🔤 Names go in as `HeaderName` rather than as cloned `String`s because a
/// standard name — `host`, `accept`, `user-agent`, the ones real traffic is
/// made of — resolves through `http`'s static table and allocates nothing at
/// all. A name outside that table costs one allocation more than the clone did;
/// that trade is deliberate, and it is the right way round for every request a
/// browser sends.
fn h3_request_header(req: &H3Request, method: http::Method) -> Result<RequestHeader, HandlerError> {
    // 🧮 One slot for each field the client sent, plus the `host` this may have
    // to synthesise from `:authority`, so the map is sized once instead of
    // growing underneath the loop.
    let mut header = RequestHeader::build_no_case(
        method,
        req.path.as_bytes(),
        Some(req.headers.len().saturating_add(1)),
    )
    .map_err(|_| (400, "Bad Request"))?;
    // 🏷️ `RequestHeader::build_no_case` defaults to HTTP/1.1, and this header is
    // the transport-neutral view of the request that shared code reads. Leaving
    // the default here made every HTTP/3 request describe itself as HTTP/1.1 —
    // visible to a FastCGI application as `SERVER_PROTOCOL`.
    header.set_version(http::Version::HTTP_3);
    // 🍪 `Cookie` is gathered rather than forwarded piece by piece. RFC 9114
    // §4.2.1 lets a client split it across field lines — browsers do, because
    // it compresses better — and requires the pieces to be rejoined with
    // `"; "` before the request reaches anything that is not HTTP/2 or
    // HTTP/3. An HTTP/1 upstream is exactly that.
    //
    // 🍃 The fold borrows the one-cookie common case and allocates only for a
    // request that actually split it.
    let mut cookie = crate::http_policy::CookieFold::default();
    // 🍪 Folding needs every piece as text; one that is not leaves the cookie
    // lines exactly as the client sent them, as on H1/H2.
    let fold_cookies = req
        .headers
        .iter()
        .filter(|(name, _)| name == http::header::COOKIE)
        .all(|(_, value)| value.to_str().is_ok());
    for (name, value) in &req.headers {
        if fold_cookies
            && name == http::header::COOKIE
            && let Ok(piece) = value.to_str()
        {
            cookie.push(piece);
            continue;
        }
        // 📋 Appended, not inserted. `insert_header` replaces every value under
        // the name, so a field the client sent twice arrived as whichever copy
        // came last — a list header such as `Accept-Encoding` reached the
        // origin describing something the client never said.
        header.append_header(name.clone(), value.clone()).ok();
    }
    if let Some(cookie) = cookie.finish() {
        header
            .insert_header(http::header::COOKIE, cookie.as_ref())
            .ok();
    }
    if !req.authority.is_empty() && !header.headers.contains_key("host") {
        header.insert_header("host", &req.authority).ok();
    }
    Ok(header)
}

/// Messages from handler tasks back to the event loop.
enum RespMsg {
    /// 📋 Carries response headers and whether they end the stream.
    Headers(Vec<quiche::h3::Header>, bool),
    /// 💡 Carries an informational response (a `103` hint) to write before
    /// the answer. It is not an answer: it has no body, it must not become the
    /// status the access log and metrics see, and the exchange continues.
    Informational(Vec<quiche::h3::Header>),
    /// 🌊 Carries one body chunk and whether it ends the stream.
    Body(Bytes, bool),
    /// 🧾 Carries response trailers that end the stream.
    Trailers(Vec<quiche::h3::Header>),
    /// 🏁 Marks that the handler task finished and dropped its request-body
    /// receiver. Waking the worker on this ordered event lets a deferred
    /// drain observe the closed channel even when the client is blocked by
    /// QUIC flow control and sends no packets.
    HandlerDone,
    /// 🔪 Reset this stream with the given HTTP/3 error code.
    ///
    /// The handler task cannot touch the QUIC connection — only the worker
    /// owns it — so a reset has to travel as an event like everything else.
    /// It is a distinct variant rather than a status because every status is
    /// an answer, and a reset exists to give none. Two callers need it: the
    /// `abort` handler, which answers nothing on purpose, and a response that
    /// fails after its headers left, which can no longer answer truthfully.
    /// A clean FIN there would tell the client a short body is complete.
    Abort(quiche::h3::WireErrorCode),
}

/// One handler task's output, on this connection's own channel.
struct RespEvent {
    stream_id: u64,
    msg: RespMsg,
}

type RespSender = mpsc::Sender<RespEvent>;

/// 🚚 The per-request response channel, which records what it carried.
///
/// HTTP/3 had no access log at all: a site that enabled it stopped producing
/// records for that share of its traffic, silently. Writing one needs the
/// status, the body size and the time to first byte — none of which any single
/// place in the H3 path knows, because a response can leave from a dozen
/// different branches.
///
/// Rather than thread three counters through every one of them, the channel
/// they all already share observes what passes through it. Call sites are
/// unchanged; only the type they hold is.
pub(crate) struct ResponseSink {
    tx: RespSender,
    started: Instant,
    /// 📟 The `:status` of the response headers, or 0 if none was ever sent.
    status: std::sync::atomic::AtomicU16,
    /// 📏 Body bytes handed to quiche, excluding headers — the same meaning as
    /// the H1/H2 counter, which deliberately avoids Pingora's own because that
    /// one changes meaning with the client's protocol.
    body_bytes: std::sync::atomic::AtomicU64,
    /// ⏱️ Microseconds from request start to the first response event, or 0
    /// when nothing was ever sent.
    first_byte_us: std::sync::atomic::AtomicU64,
    /// 🏷️ Why the latest upstream attempt failed, as a `ProxyError`
    /// discriminant, or 0 when it has not. Read only by the generated error
    /// response, so a `Proxy-Status` field is tied to the failure that caused
    /// it rather than to every error this stream could produce.
    proxy_error: std::sync::atomic::AtomicU8,
    /// 🔬 Lazily armed response header and bounded body-prefix collector for `trace` (#363).
    trace_sink: std::sync::OnceLock<std::sync::Mutex<H3TraceSink>>,
}

struct H3TraceSink {
    capture_headers: bool,
    resp_headers: http::HeaderMap,
    max_body_bytes: usize,
    req_body: Option<crate::trace_inspector::BoundedBodyPrefix>,
    resp_body: Option<crate::trace_inspector::BoundedBodyPrefix>,
}

struct H3TraceSnapshot {
    resp_headers: Option<http::HeaderMap>,
    req_body: Option<crate::trace_inspector::BoundedBodyPrefix>,
    resp_body: Option<crate::trace_inspector::BoundedBodyPrefix>,
}

impl ResponseSink {
    fn new(tx: RespSender, started: Instant) -> Self {
        Self {
            tx,
            started,
            status: std::sync::atomic::AtomicU16::new(0),
            body_bytes: std::sync::atomic::AtomicU64::new(0),
            first_byte_us: std::sync::atomic::AtomicU64::new(0),
            proxy_error: std::sync::atomic::AtomicU8::new(0),
            trace_sink: std::sync::OnceLock::new(),
        }
    }

    /// 🔬 Enables lazy response-header and optional bounded body-prefix capture on this H3 stream.
    fn enable_trace(&self, capture_headers: bool, max_body_bytes: usize) {
        let sink = self.trace_sink.get_or_init(|| {
            std::sync::Mutex::new(H3TraceSink {
                capture_headers,
                resp_headers: http::HeaderMap::new(),
                max_body_bytes,
                req_body: (max_body_bytes > 0)
                    .then(|| crate::trace_inspector::BoundedBodyPrefix::new(max_body_bytes)),
                resp_body: (max_body_bytes > 0)
                    .then(|| crate::trace_inspector::BoundedBodyPrefix::new(max_body_bytes)),
            })
        });
        let mut guard = sink.lock().unwrap_or_else(|e| e.into_inner());
        guard.capture_headers |= capture_headers;
        if max_body_bytes > guard.max_body_bytes {
            guard.max_body_bytes = max_body_bytes;
            match &mut guard.req_body {
                Some(buf) => buf.raise_limit(max_body_bytes),
                None => {
                    guard.req_body = Some(crate::trace_inspector::BoundedBodyPrefix::new(
                        max_body_bytes,
                    ))
                }
            }
            match &mut guard.resp_body {
                Some(buf) => buf.raise_limit(max_body_bytes),
                None => {
                    guard.resp_body = Some(crate::trace_inspector::BoundedBodyPrefix::new(
                        max_body_bytes,
                    ))
                }
            }
        }
    }

    /// 📥 Records an incoming request body chunk up to the configured trace prefix cap.
    fn observe_request_body_chunk(&self, chunk: &[u8]) {
        let Some(lock) = self.trace_sink.get() else {
            return;
        };
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(req_body) = &mut guard.req_body {
            req_body.record_chunk(chunk);
        }
    }

    /// 🔬 Reads captured response headers and bounded body prefixes once the H3 exchange finishes.
    fn trace_snapshot(&self) -> Option<H3TraceSnapshot> {
        let lock = self.trace_sink.get()?;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        Some(H3TraceSnapshot {
            resp_headers: guard.capture_headers.then(|| guard.resp_headers.clone()),
            req_body: guard.req_body.clone(),
            resp_body: guard.resp_body.clone(),
        })
    }

    /// 🏷️ Records why an upstream exchange failed, for `Proxy-Status`.
    fn note_upstream_failure(&self, error: &pingora_core::Error) {
        let error = crate::proxy_status::ProxyError::from_upstream_error(error);
        self.proxy_error
            .store(error as u8, std::sync::atomic::Ordering::Relaxed);
    }

    /// 🩺 Records that no backend could be chosen because every candidate is
    /// in its failure cooldown — unless an earlier attempt of this request
    /// already recorded a more specific reason, which then stands.
    fn note_no_available_upstream(&self) {
        let _ = self.proxy_error.compare_exchange(
            0,
            crate::proxy_status::ProxyError::DestinationUnavailable as u8,
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// 🧹 Forgets an earlier attempt's failure once a later attempt
    /// connects, so an error unrelated to the next hop is not blamed on it.
    fn clear_upstream_failure(&self) {
        self.proxy_error
            .store(0, std::sync::atomic::Ordering::Relaxed);
    }

    /// 🏷️ The recorded upstream failure, if any.
    fn upstream_failure(&self) -> Option<crate::proxy_status::ProxyError> {
        crate::proxy_status::ProxyError::from_u8(
            self.proxy_error.load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// ⏱️ Stamps the first byte, if this is the first thing to leave.
    ///
    /// Relaxed throughout: one task owns a request, so these counters never
    /// race — the atomics exist so the sink can be shared behind `&` across
    /// await points, not to order anything.
    fn mark_first_byte(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        if self.first_byte_us.load(Relaxed) == 0 {
            let elapsed = self.started.elapsed().as_micros().min(u64::MAX as u128) as u64;
            self.first_byte_us.store(elapsed.max(1), Relaxed);
        }
    }

    /// 📟 Records the status and optional response headers carried by an outgoing header block.
    fn observe_headers(&self, headers: &[quiche::h3::Header]) {
        use std::sync::atomic::Ordering::Relaxed;
        self.mark_first_byte();
        if self.status.load(Relaxed) != 0 {
            return;
        }
        if let Some(status) = headers
            .iter()
            .find(|header| header.name() == b":status")
            .and_then(|header| std::str::from_utf8(header.value()).ok())
            .and_then(|value| value.parse::<u16>().ok())
        {
            self.status.store(status, Relaxed);
        }
        if let Some(lock) = self.trace_sink.get() {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if guard.capture_headers {
                for header in headers {
                    let raw_name = header.name();
                    if raw_name.starts_with(b":") {
                        continue;
                    }
                    if let (Ok(name), Ok(value)) = (
                        http::header::HeaderName::from_bytes(raw_name),
                        http::header::HeaderValue::from_bytes(header.value()),
                    ) {
                        guard.resp_headers.append(name, value);
                    }
                }
            }
        }
    }

    /// 📟 Whether a response header block has already been sent, after which
    /// the only way to report a failure is a reset.
    fn response_started(&self) -> bool {
        self.status.load(std::sync::atomic::Ordering::Relaxed) != 0
    }

    /// 📏 Adds one body chunk to the byte count and trace prefix capture when armed.
    fn observe_body_bytes(&self, bytes: &[u8]) {
        use std::sync::atomic::Ordering::Relaxed;
        self.mark_first_byte();
        self.body_bytes.fetch_add(bytes.len() as u64, Relaxed);
        if let Some(lock) = self.trace_sink.get() {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(resp_body) = &mut guard.resp_body {
                resp_body.record_chunk(bytes);
            }
        }
    }

    /// 📊 What actually went out: status, body bytes, and time to first byte.
    fn observed(&self) -> (u16, u64, Option<f64>) {
        use std::sync::atomic::Ordering::Relaxed;
        let first_byte = self.first_byte_us.load(Relaxed);
        (
            self.status.load(Relaxed),
            self.body_bytes.load(Relaxed),
            // ⏱️ Microsecond resolution kept as fractional milliseconds, the
            // same shape the H1/H2 record writes (#160).
            (first_byte > 0).then(|| first_byte as f64 / 1000.0),
        )
    }
}

/// 🌊 Per-stream cap on response bytes waiting to enter quiche.
///
/// Without a bound, a handler that produces a 1 MiB body hands the whole
/// body to quiche before the client acknowledges it; 2,000 concurrent
/// streams then hold ~2 GiB of QUIC send buffers (measured 1.63 GiB vs
/// nginx's 0.4 GiB on the same 100×20 workload). Two 64 KiB chunks per
/// stream bound the same workload near nginx's footprint while flow control
/// still paces the actual wire rate.
const BODY_QUEUE_CAP: usize = 128 * 1024;

/// 🧮 Per-connection caps on response events parked in `deferred`.
///
/// Without a budget, draining `resp_rx` into `deferred` bypassed the channel's
/// bound and let slow streams pin unbounded handler output. Once either cap is
/// reached, the worker stops draining `resp_rx` so handlers block on the
/// channel instead. Sized beside `RESP_CHANNEL_CAPACITY` (32 slots ≈ 2 MiB).
const DEFERRED_MAX_EVENTS: usize = 64;
const DEFERRED_MAX_BYTES: usize = BODY_QUEUE_CAP * 16;

/// 🧮 Counts the payload bytes retained by one queued response event.
fn resp_event_bytes(event: &RespEvent) -> usize {
    fn headers_bytes(headers: &[quiche::h3::Header]) -> usize {
        headers.iter().fold(0usize, |acc, header| {
            acc.saturating_add(header.name().len())
                .saturating_add(header.value().len())
        })
    }

    match &event.msg {
        RespMsg::Body(bytes, _) => bytes.len(),
        RespMsg::Headers(headers, _)
        | RespMsg::Informational(headers)
        | RespMsg::Trailers(headers) => headers_bytes(headers),
        RespMsg::HandlerDone | RespMsg::Abort(_) => 0,
    }
}

/// 🧮 Bounded FIFO buffer of response events waiting on a stream's body cap.
///
/// All mutations keep `bytes` synchronized with `queue` so accounting cannot
/// drift across pushes, selective pops, and dead-stream cleanups.
#[derive(Default)]
struct DeferredEvents {
    queue: VecDeque<RespEvent>,
    bytes: usize,
}

impl DeferredEvents {
    fn new() -> Self {
        Self::default()
    }

    /// 🧮 Whether parking another event stays within the connection budget.
    fn can_defer(&self) -> bool {
        self.queue.len() < DEFERRED_MAX_EVENTS && self.bytes < DEFERRED_MAX_BYTES
    }

    fn is_stream_blocked(&self, stream_id: u64) -> bool {
        self.queue.iter().any(|event| event.stream_id == stream_id)
    }

    fn push(&mut self, event: RespEvent) {
        self.bytes = self.bytes.saturating_add(resp_event_bytes(&event));
        self.queue.push_back(event);
    }

    /// 🌊 Releases the first queued event of any stream that has room again,
    /// preserving per-stream FIFO ordering.
    fn take_next_fitting(&mut self, streams: &HashMap<u64, StreamState>) -> Option<RespEvent> {
        let mut index = 0;
        while index < self.queue.len() {
            let stream_id = self.queue[index].stream_id;
            let first_for_stream = !self
                .queue
                .iter()
                .take(index)
                .any(|event| event.stream_id == stream_id);
            if first_for_stream && H3App::event_fits(streams, &self.queue[index]) {
                let event = self.queue.remove(index)?;
                self.bytes = self.bytes.saturating_sub(resp_event_bytes(&event));
                return Some(event);
            }
            index += 1;
        }
        None
    }

    /// 🧮 Checks parked events first, then drains `rx` only while budget remains.
    fn take_appliable(
        &mut self,
        rx: &mut mpsc::Receiver<RespEvent>,
        streams: &HashMap<u64, StreamState>,
    ) -> Option<RespEvent> {
        if let Some(event) = self.take_next_fitting(streams) {
            return Some(event);
        }

        while self.can_defer() {
            let Ok(event) = rx.try_recv() else {
                break;
            };
            if !self.is_stream_blocked(event.stream_id) && H3App::event_fits(streams, &event) {
                return Some(event);
            }
            self.push(event);
        }
        None
    }

    /// 🧹 Drops every parked event belonging to a closed or unknown stream.
    fn drop_stream(&mut self, stream_id: u64) {
        let mut bytes = self.bytes;
        self.queue.retain(|event| {
            if event.stream_id == stream_id {
                bytes = bytes.saturating_sub(resp_event_bytes(event));
                false
            } else {
                true
            }
        });
        self.bytes = bytes;
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.queue.len()
    }

    #[cfg(test)]
    fn bytes(&self) -> usize {
        self.bytes
    }
}

// MARK: - Connection / stream state

/// Per-stream state owned by the event loop.
#[derive(Default)]
struct StreamState {
    /// 📤 Holds response headers until QUIC flow control accepts them.
    pending_headers: Option<(Vec<quiche::h3::Header>, bool)>,
    /// 💡 Holds informational responses (a `103` hint) until QUIC accepts
    /// them; bounded upstream by `MAX_INTERIM_RESPONSES`.
    pending_informational: VecDeque<Vec<quiche::h3::Header>>,
    /// 💡 Records that a hint already left this stream. quiche allows exactly
    /// one `send_response` per stream, so the answer must use
    /// `send_additional_headers` once this is set.
    informational_sent: bool,
    headers_sent: bool,
    /// 🌊 Holds response chunks that quiche has not accepted yet.
    ///
    /// Chunks keep the event loop from copying a 1 MiB body byte-by-byte
    /// through a `VecDeque<u8>` ring: the handler's `Vec<u8>` moves in, and
    /// `flush_stream` hands the front slice to quiche. `pending_body_head`
    /// tracks partial progress through the front chunk.
    pending_body: VecDeque<Bytes>,
    /// 🌊 Total unconsumed bytes across all queued chunks.
    pending_body_bytes: usize,
    /// 🌊 Bytes already handed to quiche from the front chunk.
    pending_body_head: usize,
    /// 🧾 Holds response trailers until body bytes and QUIC capacity are ready.
    pending_trailers: Option<Vec<quiche::h3::Header>>,
    /// 🏁 Records that the handler signaled the end of the response body.
    body_fin: bool,
    /// 🏁 Records that the response FIN reached the QUIC stream.
    fin_sent: bool,
    /// 📥 Feeds bounded request-body chunks to the handler task.
    req_body_tx: Option<mpsc::Sender<Bytes>>,
    /// 🧹 Records that quiche reported the request stream as finished.
    req_stream_finished: bool,
    /// ⏳ Records that request-body draining is waiting for channel capacity.
    body_read_pending: bool,
    /// 🛑 Cancels the handler when the client or transport abandons the stream.
    cancel_tx: Option<watch::Sender<bool>>,
    /// 🚫 Prevents a rejected request from accepting late handler responses.
    handler_cancelled: bool,
    /// 🔪 The handler asked for this stream to be reset, with this code,
    /// instead of being finished with a FIN.
    abort_requested: Option<quiche::h3::WireErrorCode>,
    /// 🤐 The request was `HEAD`, so the response gets a header and no content.
    head_request: bool,
    /// 🤐 The response's status or method forbids content, so its header went out with
    /// the FIN and any body or trailers the handler still sends are dropped.
    no_content: bool,
    /// 🧹 Marks a terminated stream so later response messages are ignored.
    dead: bool,
    /// 🚰 Keeps a graceful stop waiting until this request's stream is gone;
    /// see [`crate::drain`]. `None` for streams this server answered without
    /// running a handler.
    in_flight: Option<crate::drain::InFlight>,
    /// ⏱️ Maximum stall allowed between successive response writes; `None`
    /// disables the bound (`send_timeout 0`).
    send_timeout: Option<Duration>,
    /// ⏱️ Start of the current unsent write stall, armed when output waits on
    /// QUIC flow control and cleared whenever quiche accepts bytes or no
    /// output remains pending.
    write_stalled_since: Option<tokio::time::Instant>,
}

impl StreamState {
    /// 🌊 Whether this stream currently has response output waiting to enter quiche.
    fn has_pending_write(&self) -> bool {
        if !self.headers_sent && self.pending_headers.is_none() {
            return !self.pending_informational.is_empty();
        }
        !self.pending_informational.is_empty()
            || self.pending_headers.is_some()
            || self.pending_body_bytes > 0
            || self.pending_trailers.is_some()
            || (self.body_fin && !self.fin_sent)
    }

    /// ⏱️ Updates the stalled-write clock after one flush attempt.
    fn record_write_attempt(&mut self, made_progress: bool, now: tokio::time::Instant) {
        if self.send_timeout.is_none() || !self.has_pending_write() {
            self.write_stalled_since = None;
            return;
        }
        if made_progress || self.write_stalled_since.is_none() {
            self.write_stalled_since = Some(now);
        }
    }

    /// ⏱️ Deadline after which a stalled write aborts this stream.
    fn write_stall_deadline(&self) -> Option<tokio::time::Instant> {
        let timeout = self.send_timeout?;
        let since = self.write_stalled_since?;
        since.checked_add(timeout)
    }
}

/// 🚦 One connection's HTTP/3 layer, driven by tokio-quiche's worker loop.
///
/// The worker owns the socket, the `quiche::Connection`, pacing, timers,
/// address validation and connection-ID routing, and hands the connection in
/// as `qconn` on every callback — which is why this type holds no transport
/// state of its own. What stays here is what the worker has no opinion about:
/// the HTTP/3 connection, per-stream response assembly, and the channels back
/// from the handler tasks.
struct H3App {
    proxy: Arc<PingclairProxy>,
    connector: Arc<pingora_core::connectors::http::Connector>,
    h3_config: Arc<quiche::h3::Config>,
    h3: Option<quiche::h3::Connection>,
    remote_addr: SocketAddr,
    local_addr: SocketAddr,
    streams: HashMap<u64, StreamState>,
    resp_tx: RespSender,
    resp_rx: mpsc::Receiver<RespEvent>,
    /// 🧮 Events that did not fit their stream's body cap.
    ///
    /// Events for different streams are independent, so one blocked stream
    /// must not stop a sibling from making progress. The queue keeps arrival
    /// order and [`Self::take_appliable_event`] only releases the first
    /// deferred event for a stream; once `DEFERRED_MAX_EVENTS` or
    /// `DEFERRED_MAX_BYTES` is reached, remaining events stay in the bounded
    /// `resp_rx`, whose capacity applies real backpressure.
    deferred: DeferredEvents,
    /// 🌊 Events applied since the last flush still need a write pass.
    response_write_pending: bool,
    body_notify: Arc<Notify>,
    /// 🪪 The server name this connection's handshake asked for.
    ///
    /// Read once when the handshake completes rather than per request: it
    /// belongs to the connection and cannot change between its requests.
    /// Only listeners that demand a client certificate ever consult it, and
    /// only those record it — everywhere else this stays `None` and no
    /// allocation happens.
    tls_identity: Option<crate::tls_identity::DownstreamTlsIdentity>,
    /// 🔢 Releases this connection's slot against the listener's connection
    /// ceiling.
    _slot: ConnectionSlot,
    /// 🛑 The first request stream id this connection will no longer serve,
    /// once it has sent `GOAWAY` during a graceful stop.
    goaway_from: Option<u64>,
    /// 🛑 The highest request stream id this connection accepted, which is
    /// what `GOAWAY` has to promise is still being served.
    last_request_stream: Option<u64>,
    /// 🌊 Streams whose response is fully handed to quiche but not yet
    /// acknowledged by the client, during a graceful stop.
    ///
    /// Handing the last bytes to quiche is not delivering them: they still
    /// wait in its send buffer for the network and for loss recovery. If the
    /// in-flight token ended there, the process could exit, or this
    /// connection close, with the tail of a response unsent. So each finished
    /// stream keeps its token here until quiche has collected the stream,
    /// which it does only once every byte is acked — from the moment it
    /// finishes, because a stop can begin while those bytes are in flight.
    lingering: Vec<(u64, crate::drain::InFlight)>,
    /// 🔌 Holds the process exit until this connection's close is on the
    /// wire; see [`crate::drain::stop`]. Taken once quiche has written the
    /// close, and dropped with the app on every other ending.
    open: Option<crate::drain::OpenConnection>,
    /// 🔌 The drain's "close now" has woken this connection once already.
    close_woken: bool,
    /// ⏱️ Request streams whose HEADERS frame has not finished arriving, each
    /// on the clock of `limits { header_timeout }`; see
    /// [`crate::h3_header_deadline`].
    pending_headers: crate::h3_header_deadline::PendingHeaders,
}

impl Drop for H3App {
    fn drop(&mut self) {
        // 🛑 Cancels every handler before a closed QUIC connection releases its stream state.
        for stream in self.streams.values_mut() {
            cancel_stream_handler(stream);
        }
        // 🚀 Paired with the increment in `on_conn_established`. Decrementing
        // on drop rather than at an explicit close covers every way a
        // connection ends — idle timeout, client GOAWAY, worker panic — which
        // an explicit path would have to enumerate and would eventually miss,
        // leaving the gauge drifting upward forever.
        //
        // 📌 Guarded on `h3`, so a connection dropped before the handshake
        // completed does not decrement a count it never incremented.
        if self.h3.is_some() {
            crate::metrics::H3_CONNECTIONS.dec();
        }
    }
}

/// 🔢 Holds one connection's admission against the listener's connection
/// ceiling.
///
/// The count has to fall when the worker task ends, not when the accept loop
/// moves on, so this rides along inside [`H3App`] and releases on drop.
struct ConnectionSlot(Arc<AtomicUsize>);

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

impl tokio_quiche::ApplicationOverQuic for H3App {
    /// 🤝 Builds the HTTP/3 layer once TLS and the QUIC handshake are done.
    fn on_conn_established(
        &mut self,
        qconn: &mut tokio_quiche::quic::QuicheConnection,
        _handshake_info: &tokio_quiche::quic::HandshakeInfo,
    ) -> tokio_quiche::QuicResult<()> {
        self.h3 = Some(quiche::h3::Connection::with_transport(
            qconn,
            &self.h3_config,
        )?);
        // 🪪 Admission was decided from the ClientHello and routing is decided
        // from `:authority`; capture the one so a request can be checked
        // against the other. Only on listeners that ask for a certificate —
        // elsewhere there is nothing to enforce and nothing to pay for.
        if self.proxy.requires_strict_sni_host() {
            let server_name = qconn.server_name().unwrap_or("").to_string();
            if let Some(security_revision) = listener_security_revision(qconn.as_mut()) {
                self.tls_identity = Some(crate::tls_identity::DownstreamTlsIdentity::new(
                    &server_name,
                    security_revision,
                ));
            }
        }
        // 🚀 Tracked here rather than at socket accept: a QUIC connection that
        // never completes its handshake is not one this server is serving, and
        // counting it would make the gauge drift upward on scanning traffic.
        crate::metrics::H3_CONNECTIONS.inc();
        // 🔌 From here on the client believes it has a connection, so it is
        // owed a close before the process may exit.
        self.open = Some(crate::drain::OpenConnection::enter());
        Ok(())
    }

    fn should_act(&self) -> bool {
        true
    }

    /// ⏳ Waits for a handler task to produce output.
    ///
    /// The worker races this against inbound packets and the connection's
    /// timers, so it must only report events this layer originates: responses
    /// from handler tasks, and the notification that a handler freed
    /// request-body channel capacity.
    ///
    /// # Cancel safety
    /// `mpsc::Receiver::recv` and `Notify::notified` are both cancel safe, and
    /// an event taken from the channel is applied to `self` before this returns
    /// — so a cancelled future has either not yet dequeued, or fully applied.
    async fn wait_for_data(
        &mut self,
        qconn: &mut tokio_quiche::quic::QuicheConnection,
    ) -> tokio_quiche::QuicResult<()> {
        // 🔌 The worker calls this only after it has flushed the packets it
        // gathered, and quiche enters draining the moment it writes a close
        // into one. So once draining shows here, the close has left the
        // process and the exit no longer has to wait for this connection.
        if self.open.is_some() && (qconn.is_draining() || qconn.is_closed()) {
            self.open = None;
        }
        // 🔌 Woken once by the drain's "close now"; `process_writes` closes on
        // the iteration that follows. Only once, or every later wait would
        // return at once while the close is still on its way out.
        let watch_close = self.open.is_some() && !self.close_woken;
        // 🧲 Applies deferred or channel-head events first: a previous
        // iteration may have parked one while its stream was over the body
        // cap, and capacity may have opened since.
        if std::mem::take(&mut self.response_write_pending) || self.apply_available_events() {
            return Ok(());
        }
        // 🛑 A parked event means the channel head cannot be applied yet.
        // Receiving anything else would violate ordering, so wait for the
        // next worker iteration (an inbound packet) instead; `process_writes`
        // frees capacity and retries the parked event there. A close is the
        // one thing that must not wait for the client to send something.
        //
        // ⏱️ Nor is a header or stalled-write deadline: a quiet connection
        // would otherwise never reset the stream that ran out of time.
        let write_deadline = self.next_write_stall_deadline();
        let timer_deadline = match (self.pending_headers.next_deadline(), write_deadline) {
            (Some(header), Some(write)) => Some(header.min(write)),
            (Some(header), None) => Some(header),
            (None, Some(write)) => Some(write),
            (None, None) => None,
        };
        let timer_expiry = async move {
            match timer_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            event = self.resp_rx.recv(), if self.deferred.can_defer() => {
                // 🧯 The sender is held by this app, so the channel outlives
                // every handler; `None` cannot mean "no more work".
                if let Some(event) = event {
                    let blocked = self.deferred.is_stream_blocked(event.stream_id);
                    if !blocked && Self::event_fits(&self.streams, &event) {
                        self.apply_resp_event(event);
                    } else {
                        self.deferred.push(event);
                    }
                }
            }
            _ = self.body_notify.notified() => {
                // A handler freed request-body channel capacity; the deferred
                // drains are retried in `process_reads`.
            }
            // 🛑 A graceful stop began. Waking the worker is all this does:
            // `process_writes` sends `GOAWAY` on the iteration that follows.
            // Only until it has, or every later wait would return at once.
            _ = crate::drain::stopping(), if self.goaway_from.is_none() => {}
            _ = crate::drain::closing(), if watch_close => self.close_woken = true,
            // ⏱️ Waking is all this does too: `process_writes` resets streams
            // whose header or stalled-write deadline has passed.
            _ = timer_expiry => {}
        }
        // 🧲 Applies anything that queued behind the event that woke us.
        self.apply_available_events();
        Ok(())
    }

    /// 📥 Turns received packets into HTTP/3 work.
    fn process_reads(
        &mut self,
        qconn: &mut tokio_quiche::quic::QuicheConnection,
    ) -> tokio_quiche::QuicResult<()> {
        if self.h3.is_none() {
            return Ok(());
        }

        // 🔁 Retries drains that stopped on a full handler channel before
        // polling, so the Finished event that ends a request body is not
        // observed until its bytes have been handed over.
        self.retry_pending_body_drains(qconn);

        // ⏱️ Puts every request stream the client just opened on the header
        // clock, before quiche consumes the bytes and an unfinished HEADERS
        // frame disappears into its buffer without an event.
        for stream_id in qconn.readable() {
            match self.pending_headers.opened(stream_id) {
                crate::h3_header_deadline::Arrival::Timed => {}
                crate::h3_header_deadline::Arrival::Overdue => {
                    tracing::debug!(
                        "⏱️ H3 {}: stream {} refused, it arrived after its header deadline",
                        qconn.trace_id(),
                        stream_id
                    );
                    Self::reset_request_incomplete(qconn, stream_id);
                }
            }
        }

        self.pump_h3_events(qconn);
        Ok(())
    }

    /// 📤 Hands quiche everything the handlers have produced.
    ///
    /// Called on every worker iteration, immediately before packets go to the
    /// socket, so this is the only place stream writes need to happen.
    fn process_writes(
        &mut self,
        qconn: &mut tokio_quiche::quic::QuicheConnection,
    ) -> tokio_quiche::QuicResult<()> {
        if self.h3.is_none() {
            return Ok(());
        }

        // 🧲 Retries deferred body drains on every worker iteration, not
        // only when a packet arrived: tokio-quiche calls `process_reads`
        // solely on inbound packets, while handler events resolve
        // `wait_for_data`. A client whose upload is blocked by flow control
        // stops sending, so without this the drain (and its WINDOW_UPDATE)
        // would wait for the next packet or PTO and hang the request.
        self.retry_pending_body_drains(qconn);
        self.reset_streams_past_header_deadline(qconn);
        self.abort_stalled_streams();

        // 🧮 Applies deferred events whose streams may have room again.
        self.apply_available_events();
        // 🌊 This pass attempts every queued write. Events applied after
        // flushing set the flag again so the worker cannot sleep over them.
        self.response_write_pending = false;

        let dirty: Vec<u64> = self
            .streams
            .iter_mut()
            .filter_map(|(id, s)| {
                // 🛑 STOP_SENDING must cancel an idle handler without waiting for
                // another body chunk. Check every live stream here because quiche's
                // writable iterator is empty when connection send credit is exhausted.
                if !s.dead
                    && matches!(
                        qconn.stream_capacity(*id),
                        Err(quiche::Error::StreamStopped(_))
                    )
                {
                    cancel_stream_handler(s);
                    if !s.req_stream_finished {
                        let _ = qconn.stream_shutdown(
                            *id,
                            quiche::Shutdown::Read,
                            quiche::h3::WireErrorCode::RequestCancelled as u64,
                        );
                    }
                    s.dead = true;
                }
                stream_needs_flush(s).then_some(*id)
            })
            .collect();
        for stream_id in dirty {
            self.flush_stream(qconn, stream_id);
        }

        // 🌊 Flow control may have opened up on streams with nothing newly
        // queued, which is what lets a blocked large response resume.
        for stream_id in qconn.writable() {
            self.flush_stream(qconn, stream_id);
        }

        // 🧮 Handing chunks to quiche frees per-stream capacity, so apply
        // deferred events again before the worker goes back to waiting.
        self.apply_available_events();

        // 🌊 A finished stream keeps its in-flight token until quiche has
        // every byte acknowledged, whether or not a stop has begun. Moving it
        // only once stopping had begun missed the response whose last bytes
        // entered quiche just before SIGTERM: its token was already gone, the
        // drain saw zero requests and exited, and the unacknowledged tail —
        // including anything that needed retransmitting — was discarded
        // although `grace_period` had time to spare.
        let lingering = &mut self.lingering;
        let deferred = &mut self.deferred;
        self.streams.retain(|id, s| {
            if s.dead {
                if let Some(token) = s.in_flight.take() {
                    lingering.push((*id, token));
                }
                deferred.drop_stream(*id);
            }
            !s.dead
        });
        // 🌊 quiche forgets a stream once it is complete, so "no such stream"
        // is the signal that every byte of that response was acknowledged.
        // 🏎️ The list holds only responses still awaiting acknowledgement,
        // usually a round trip's worth, and an empty one costs one length
        // check per iteration.
        if !self.lingering.is_empty() {
            self.lingering.retain(|(stream_id, _)| {
                !matches!(
                    qconn.stream_capacity(*stream_id),
                    Err(quiche::Error::InvalidStreamState(_))
                )
            });
        }
        self.stop_gracefully(qconn);
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
enum TrailerRejection {
    ResponseQueued,
    ResetRequired,
}

/// 🚦 Whether a stream has pending output or a reset that `flush_stream` must
/// emit even when QUIC send credit is closed.
fn stream_needs_flush(stream: &StreamState) -> bool {
    !stream.dead
        && (stream.abort_requested.is_some()
            || stream.pending_headers.is_some()
            || stream.pending_body_bytes > 0
            || stream.pending_trailers.is_some()
            || (stream.body_fin && !stream.fin_sent))
}

/// 🛑 Signals structured cancellation without treating normal stream cleanup as an abort.
fn cancel_stream_handler(stream: &mut StreamState) {
    if let Some(cancel_tx) = stream.cancel_tx.as_ref() {
        let _ = cancel_tx.send(true);
    }
    stream.req_body_tx = None;
    stream.body_read_pending = false;
}

/// 🛑 Propagates a client `RESET_STREAM` consumed during `recv_body` so the
/// handler exits instead of hanging with an `InFlight` token.
fn handle_consumed_stream_reset(stream: &mut StreamState) {
    cancel_stream_handler(stream);
    stream.req_stream_finished = true;
    stream.handler_cancelled = true;
    stream.dead = true;
}

/// 🚫 Replaces an uncommitted handler response or requests a reset after commitment.
fn reject_request_trailers(stream: &mut StreamState) -> TrailerRejection {
    cancel_stream_handler(stream);
    stream.handler_cancelled = true;
    // 🚀 A client abandoning a stream is normal in small numbers; in large ones
    // it means responses are arriving too slowly to be worth waiting for, which
    // no other metric here would show.
    crate::metrics::H3_REQUESTS_TOTAL
        .with_label_values(&["cancelled"])
        .inc();
    stream.req_stream_finished = true;

    if stream.headers_sent {
        stream.dead = true;
        return TrailerRejection::ResetRequired;
    }

    let body = b"Request Trailers Not Supported";
    stream.pending_headers = Some((
        vec![
            quiche::h3::Header::new(b":status", b"501"),
            quiche::h3::Header::new(b"content-type", b"text/plain"),
            quiche::h3::Header::new(b"content-length", body.len().to_string().as_bytes()),
            quiche::h3::Header::new(b"server", b"Pingclair"),
        ],
        false,
    ));
    stream.pending_body = VecDeque::from([Bytes::copy_from_slice(body)]);
    stream.pending_body_bytes = body.len();
    stream.body_fin = true;
    stream.fin_sent = false;
    stream.dead = false;
    TrailerRejection::ResponseQueued
}

// MARK: - Server

/// 🚀 HTTP/3 (QUIC) server for one listen port.
pub struct QuicServer {
    listen: SocketAddr,
    proxy: Arc<PingclairProxy>,
    certs: Arc<CertTable>,
    connector: Arc<pingora_core::connectors::http::Connector>,
    filter: PingclairConnectionFilter,
    /// 🧵 Worker threads this service runs with; sizes the default downstream
    /// connection ceiling when no site sets `limits(maxConnections:)`.
    worker_threads: usize,
    /// 🔌 A socket bound ahead of time by [`bind_udp`]. Startup binds
    /// it synchronously, next to the TCP listeners, so a port that is already
    /// taken stops the process instead of leaving it advertising HTTP/3 it
    /// cannot serve. `None` means `run` binds the address itself.
    socket: Option<std::net::UdpSocket>,
}

impl QuicServer {
    /// Create a new HTTP/3 server.
    ///
    /// - `listen`: UDP socket address (the HTTPS port).
    /// - `proxy`: shared routing logic (same object as the H1/H2 listener).
    /// - `certs`: SNI certificate table consulted by every new handshake.
    /// - `upstream_keepalive_pool_size`: Pingora upstream pool size, kept
    ///   consistent with the H1/H2 path.
    /// - `worker_threads`: 🧵 The threads this service runs with, so the
    ///   default connection ceiling means the same number here as on the
    ///   H1/H2 listener when no site sets `limits(maxConnections:)`.
    /// - `blocked_networks`: 🛡️ L4 blocklist, parsed once at startup and
    ///   shared in meaning with the TCP listener's connection filter.
    pub fn new(
        listen: SocketAddr,
        proxy: Arc<PingclairProxy>,
        certs: Arc<CertTable>,
        upstream_keepalive_pool_size: usize,
        worker_threads: usize,
        blocked_networks: Vec<ipnet::IpNet>,
    ) -> Self {
        let options = pingora_core::connectors::ConnectorOptions::new(upstream_keepalive_pool_size);
        Self {
            listen,
            proxy,
            certs,
            connector: Arc::new(pingora_core::connectors::http::Connector::new(Some(
                options,
            ))),
            filter: PingclairConnectionFilter::new(blocked_networks),
            worker_threads,
            socket: None,
        }
    }

    /// 🔌 Serves on a socket the caller already bound with [`bind_udp`].
    pub fn with_socket(mut self, socket: std::net::UdpSocket) -> Self {
        self.socket = Some(socket);
        self
    }

    /// Serve HTTP/3 on this listener until the task is aborted.
    ///
    /// tokio-quiche owns the UDP socket, packet parsing, version negotiation,
    /// address validation (stateless retry), connection-ID routing, pacing and
    /// per-connection timers. Everything this server still decides — who is
    /// allowed to connect, how many at once, and what HTTP/3 means — lives in
    /// the accept loop below and in [`H3App`].
    pub async fn run(mut self) -> Result<(), QuicError> {
        use futures::StreamExt;

        let limits = self.proxy.listener_limits();
        let transport_idle_ms = limits
            .long_connections
            .idle_timeout_ms
            .filter(|value| *value > 0)
            .or(limits.idle_timeout_ms)
            .unwrap_or(30_000);

        let mut h3_config = quiche::h3::Config::new().map_err(|e| QuicError::H3(e.to_string()))?;
        // 🧾 Deliberately looser than `max_header_bytes`: quiche answers an
        // oversized section by closing the whole connection, so the real
        // per-site check runs in `handle_request_inner` and refuses only the
        // one stream. See `protocol_header_list_limit` for the bound.
        if let Some(section_limit) = crate::header_limits::protocol_header_list_limit(&limits) {
            h3_config.set_max_field_section_size(section_limit as u64);
        }
        let h3_config = Arc::new(h3_config);

        // `QuicSettings` is `#[non_exhaustive]`, so these are assignments and
        // not a struct literal — which also keeps every value we deliberately
        // choose sitting next to the reason for it.
        let mut quic_settings = tokio_quiche::settings::QuicSettings::default();
        quic_settings.alpn = vec![quiche::h3::APPLICATION_PROTOCOL[0].to_vec()];
        quic_settings.max_idle_timeout = Some(Duration::from_millis(transport_idle_ms));
        quic_settings.max_recv_udp_payload_size = MAX_DATAGRAM_SIZE;
        quic_settings.max_send_udp_payload_size = MAX_DATAGRAM_SIZE;
        // ⚡ Acknowledges every inbound packet immediately. The 25 ms default
        // delayed-ACK batches replies, which is fine for downloads but makes
        // an upload the server keeps draining (for example an oversized body
        // answered with 413) trickle at one packet per 25 ms round trip —
        // nginx drains the same body at full speed.
        quic_settings.max_ack_delay = 0;
        quic_settings.initial_max_data = 10_000_000;
        quic_settings.initial_max_stream_data_bidi_local = 1_000_000;
        quic_settings.initial_max_stream_data_bidi_remote = 1_000_000;
        quic_settings.initial_max_stream_data_uni = 1_000_000;
        quic_settings.initial_max_streams_bidi = 100;
        quic_settings.initial_max_streams_uni = 100;
        quic_settings.disable_active_migration = true;
        // 🚀 Accept a valid Initial without adding a mandatory stateless Retry
        // round trip. nginx and Caddy use the same default latency tradeoff,
        // while QUIC's pre-validation amplification limit still bounds bytes
        // sent to a spoofed address. Deployment connection limits remain
        // independent of this transport address-validation policy.
        quic_settings.disable_client_ip_validation = true;
        // 🛡️ Two 2^16-entry DATAGRAM queues per connection buy nothing without
        // MASQUE or WebTransport, and quiche turns them on by default — so this
        // must be set, not left alone.
        quic_settings.enable_dgram = false;
        // 🛡️ Keeps 0-RTT disabled until replay-safe route and method policies
        // are explicit.
        quic_settings.enable_early_data = false;

        let socket = match self.socket.take() {
            Some(socket) => UdpSocket::from_std(socket)?,
            None => UdpSocket::bind(self.listen).await?,
        };
        let local_addr = socket.local_addr()?;

        let hooks = tokio_quiche::settings::Hooks {
            // 🔐 Certificates come from the in-memory table, never from disk;
            // see `IN_MEMORY_CERT_SENTINEL`.
            connection_hook: Some(Arc::new(CertTableSslHook::new(
                Arc::clone(&self.certs),
                self.proxy.listener_policy(),
            ))),
        };

        let mut listeners = tokio_quiche::listen(
            [socket],
            tokio_quiche::ConnectionParams::new_server(
                quic_settings,
                tokio_quiche::settings::TlsCertificatePaths {
                    cert: IN_MEMORY_CERT_SENTINEL,
                    private_key: IN_MEMORY_CERT_SENTINEL,
                    kind: tokio_quiche::settings::CertificateKind::X509,
                },
                hooks,
            ),
            tokio_quiche::metrics::DefaultMetrics,
        )?;

        tracing::info!("🚀 HTTP/3 server listening on {} (UDP)", local_addr);

        let live_connections = Arc::new(AtomicUsize::new(0));
        let mut incoming = listeners.remove(0);

        while let Some(connection) = incoming.next().await {
            let connection = match connection {
                Ok(connection) => connection,
                // 🧯 A failed QUIC initial is one client's problem, not the
                // listener's; the stream keeps producing after this.
                Err(e) => {
                    tracing::debug!("H3: dropping an inbound connection: {}", e);
                    continue;
                }
            };

            // 🛑 A draining process takes no new connections. The TCP listeners
            // are closed outright; this socket cannot be, because the
            // connections already open still receive their packets through it.
            if crate::drain::is_stopping() {
                continue;
            }

            let remote_addr = connection.peer_addr();

            // 🚫 L4 blocklist, same semantics and same list as the TCP
            // listener's connection filter. The handshake has already begun by
            // the time we see this, so dropping the connection here refuses
            // service rather than refusing the packet.
            if !self.filter.allows(&remote_addr) {
                continue;
            }

            // 🔢 Only this loop increments, so a load-then-add cannot race
            // itself; drops of `ConnectionSlot` are the only decrements.
            //
            // ⏱️ Read once per connection, so a reload's limits apply to the
            // connections that open after it.
            let limits = self.proxy.listener_limits();
            let ceiling = crate::connection_limit::resolve(&limits, self.worker_threads);
            if live_connections.load(Ordering::Acquire) >= ceiling {
                tracing::warn!("🚫 Rejecting an HTTP/3 connection at the connection ceiling");
                continue;
            }
            live_connections.fetch_add(1, Ordering::AcqRel);

            let (resp_tx, resp_rx) = mpsc::channel::<RespEvent>(RESP_CHANNEL_CAPACITY);
            connection.start(H3App {
                tls_identity: None,
                proxy: Arc::clone(&self.proxy),
                connector: Arc::clone(&self.connector),
                h3_config: Arc::clone(&h3_config),
                h3: None,
                remote_addr,
                local_addr,
                streams: HashMap::with_capacity(32),
                resp_tx,
                resp_rx,
                deferred: DeferredEvents::new(),
                response_write_pending: false,
                body_notify: Arc::new(Notify::new()),
                _slot: ConnectionSlot(Arc::clone(&live_connections)),
                goaway_from: None,
                last_request_stream: None,
                lingering: Vec::new(),
                open: None,
                close_woken: false,
                pending_headers: crate::h3_header_deadline::PendingHeaders::new(
                    crate::header_timeout::resolve(&limits),
                ),
            });
        }

        Ok(())
    }
}

/// 🧯 Drops a request-body channel whose handler task has ended.
///
/// A handler that finished early (for example the 413 answer for an
/// oversized body) may leave its channel full and its receiver dropped.
/// A full channel alone would defer the drain forever — nobody can free
/// capacity once the receiver is gone — so the drain loop clears the
/// channel and discards the remaining bytes to keep QUIC flow control
/// moving. Returns true when the channel was cleared.
fn drop_closed_handler_channel(tx: &mut Option<mpsc::Sender<Bytes>>) -> bool {
    if tx.as_ref().is_some_and(|sender| sender.is_closed()) {
        *tx = None;
        true
    } else {
        false
    }
}

/// 🔁 Returns the stream ids whose request-body drains are deferred.
fn pending_body_drain_ids(streams: &HashMap<u64, StreamState>) -> Vec<u64> {
    streams
        .iter()
        .filter(|(_, s)| s.body_read_pending)
        .map(|(id, _)| *id)
        .collect()
}

impl H3App {
    /// Pump queued HTTP/3 events until quiche reports `Error::Done`.
    ///
    /// Must be called after every `conn.recv` AND from the event loop's
    /// maintenance pass: `h3::Connection::recv_body` queues the `Finished`
    /// event internally once the final body bytes are consumed, so a drain
    /// triggered by the maintenance pass (request-body backpressure retry)
    /// can produce events even when no new packet arrived. Without the
    /// maintenance-pass pump a large request body would deadlock: the
    /// handler waits for end-of-body that never gets signaled.
    /// 🛑 Sends `GOAWAY` once a graceful stop begins, and closes the
    /// connection when its last request is done.
    ///
    /// `GOAWAY` tells the client which of its requests this server will still
    /// answer and which it may safely retry elsewhere, so a restart never
    /// leaves it guessing whether a request ran (RFC 9114 §5.2). The id is the
    /// first stream *not* served: every request up to the last one accepted
    /// finishes, and anything newer is refused. quiche documents the argument
    /// as "the highest processed request", but its only check is that the id
    /// is a multiple of four that never grows, and RFC 9114 §5.2 defines the
    /// frame's id as the first refused one, so the RFC's meaning is used.
    ///
    /// 📌 Closing is what lets an idle connection go at once rather than when
    /// the process exits; a busy one closes once its last response has been
    /// acknowledged (see `lingering`).
    ///
    /// 🔌 Once the grace period is over, the drain says "close now" and a busy
    /// connection closes too, with its unfinished responses cut. The client
    /// sees the close within a round trip and its incomplete streams end
    /// without a FIN, which is the honest answer. Exiting without it left
    /// curl waiting about seventy seconds for an idle timeout (#211).
    fn stop_gracefully(&mut self, qconn: &mut tokio_quiche::quic::QuicheConnection) {
        if !crate::drain::is_stopping() {
            return;
        }
        let Some(h3) = self.h3.as_mut() else {
            return;
        };
        let closing = crate::drain::is_closing();
        if self.goaway_from.is_none() {
            let first_refused = self.last_request_stream.map_or(0, |last| last + 4);
            match h3.send_goaway(qconn, first_refused) {
                Ok(()) => {
                    tracing::debug!(
                        "🛑 H3 {}: sent GOAWAY({}) for a graceful stop",
                        qconn.trace_id(),
                        first_refused
                    );
                    self.goaway_from = Some(first_refused);
                }
                // 🔁 A control stream without room this iteration is retried
                // on the next one; the flag keeps this method coming back.
                // A close that is due does not wait for it.
                Err(quiche::h3::Error::StreamBlocked) if !closing => return,
                Err(e) => {
                    tracing::debug!("🛑 H3 {}: GOAWAY not sent: {:?}", qconn.trace_id(), e);
                    self.goaway_from = Some(first_refused);
                }
            }
        }
        // 🌊 `lingering` was just pruned by `process_writes`, so an empty one
        // means every response this connection sent has been acknowledged.
        let finished = self.streams.is_empty() && self.lingering.is_empty();
        if (finished || closing) && !qconn.is_closed() && !qconn.is_draining() {
            if !finished {
                tracing::debug!(
                    "🔪 H3 {}: grace period over, closing with {} unfinished stream(s)",
                    qconn.trace_id(),
                    self.streams.len()
                );
                // 🛑 Their handlers would otherwise keep an upstream busy
                // until the process is gone.
                for stream in self.streams.values_mut() {
                    cancel_stream_handler(stream);
                }
            }
            let _ = qconn.close(true, quiche::h3::WireErrorCode::NoError as u64, b"");
        }
    }

    /// ⏱️ Resets every request stream whose header missed its deadline.
    ///
    /// RFC 9114 §4.1 names H3_REQUEST_INCOMPLETE for a stream that ends
    /// without a whole request, which is what this stream is now. Both halves
    /// are shut so the client hears it whichever way it is looking: STOP_SENDING
    /// on the half it is trickling into, RESET_STREAM on the half it reads.
    /// Only that stream ends; the connection's other requests carry on.
    fn reset_streams_past_header_deadline(
        &mut self,
        qconn: &mut tokio_quiche::quic::QuicheConnection,
    ) {
        if self.pending_headers.next_deadline().is_none() {
            return;
        }
        let now = tokio::time::Instant::now();
        while let Some(stream_id) = self.pending_headers.pop_expired(now) {
            tracing::debug!(
                "⏱️ H3 {}: stream {} reset, its header missed the deadline",
                qconn.trace_id(),
                stream_id
            );
            if !Self::reset_request_incomplete(qconn, stream_id) {
                self.pending_headers.not_yet_open(stream_id);
            }
        }
    }

    /// ⏱️ Returns the earliest stalled-write deadline across live streams.
    fn next_write_stall_deadline(&self) -> Option<tokio::time::Instant> {
        self.streams
            .values()
            .filter(|ss| !ss.dead && ss.abort_requested.is_none())
            .filter_map(StreamState::write_stall_deadline)
            .min()
    }

    /// 🚫 Aborts streams whose queued response output stalled past `send_timeout`.
    fn abort_stalled_streams(&mut self) -> usize {
        if !self
            .streams
            .values()
            .any(|ss| !ss.dead && ss.abort_requested.is_none() && ss.write_stalled_since.is_some())
        {
            return 0;
        }
        self.abort_stalled_streams_at(tokio::time::Instant::now())
    }

    fn abort_stalled_streams_at(&mut self, now: tokio::time::Instant) -> usize {
        let mut aborted = 0;
        for (&stream_id, ss) in &mut self.streams {
            if ss.dead || ss.abort_requested.is_some() {
                continue;
            }
            if ss
                .write_stall_deadline()
                .is_some_and(|deadline| deadline <= now)
            {
                tracing::debug!(
                    "⏱️ H3: aborting stream {stream_id}, response writes stalled past {:?}",
                    ss.send_timeout
                );
                cancel_stream_handler(ss);
                ss.abort_requested = Some(quiche::h3::WireErrorCode::RequestCancelled);
                ss.write_stalled_since = None;
                aborted += 1;
            }
        }
        aborted
    }

    /// 🚫 Shuts both halves of a request stream with H3_REQUEST_INCOMPLETE,
    /// returning `false` when quiche has no such stream yet.
    ///
    /// 📌 quiche answers `Done` for a stream it has not instantiated: one the
    /// client opened only implicitly, by opening a higher one, and has not
    /// sent on (quiche 0.30.1 `Connection::stream_shutdown`). It also answers
    /// `Done` for a read half already shut, which this never asks for twice;
    /// were it to, the extra overdue entry would wait for bytes quiche no
    /// longer delivers and cost nothing else. Any other error is a stream that
    /// already ended, which needs nothing more.
    fn reset_request_incomplete(
        qconn: &mut tokio_quiche::quic::QuicheConnection,
        stream_id: u64,
    ) -> bool {
        let code = quiche::h3::WireErrorCode::RequestIncomplete as u64;
        let read = qconn.stream_shutdown(stream_id, quiche::Shutdown::Read, code);
        let _ = qconn.stream_shutdown(stream_id, quiche::Shutdown::Write, code);
        !matches!(read, Err(quiche::Error::Done))
    }

    fn pump_h3_events(&mut self, qconn: &mut tokio_quiche::quic::QuicheConnection) {
        loop {
            let poll_result = {
                let h3 = self.h3.as_mut().expect("checked by the caller");
                h3.poll(qconn)
            };

            match poll_result {
                Ok((stream_id, quiche::h3::Event::Headers { list, .. })) => {
                    self.pending_headers.settled(stream_id);
                    self.handle_h3_headers(qconn, stream_id, list);
                }
                Ok((stream_id, quiche::h3::Event::Data)) => {
                    self.drain_request_body(qconn, stream_id);
                }
                Ok((stream_id, quiche::h3::Event::Finished)) => {
                    // 🧹 Drains buffered bytes before closing the handler's request channel.
                    if let Some(ss) = self.streams.get_mut(&stream_id) {
                        ss.req_stream_finished = true;
                    }
                    self.drain_request_body(qconn, stream_id);
                }
                Ok((stream_id, quiche::h3::Event::Reset(_))) => {
                    self.pending_headers.settled(stream_id);
                    if let Some(ss) = self.streams.get_mut(&stream_id) {
                        cancel_stream_handler(ss);
                        ss.dead = true;
                    }
                }
                Ok((_, quiche::h3::Event::PriorityUpdate)) => (),
                Ok((_, quiche::h3::Event::GoAway)) => (),
                Err(quiche::h3::Error::Done) => break,
                Err(e) => {
                    let error_code = Self::h3_connection_close_code(&e);
                    tracing::error!(
                        error = ?e,
                        error_code,
                        "🌐 {} HTTP/3 connection error",
                        qconn.trace_id()
                    );
                    // 🧯 quiche validates the message and returns the H3 error,
                    // but its caller owns the connection-close frame. Leaving
                    // this as a log-only break makes a malformed peer wait for
                    // its idle timeout instead of learning why it was refused.
                    if let Some(error_code) = error_code {
                        let _ = qconn.close(true, error_code, b"HTTP/3 protocol error");
                    }
                    break;
                }
            }
        }
    }

    /// 🧾 Maps an HTTP/3 protocol error to the application close code its peer
    /// expects. Transport and flow-control errors either already carry a
    /// quiche-generated close or are recoverable, so they stay `None`.
    fn h3_connection_close_code(error: &quiche::h3::Error) -> Option<u64> {
        use quiche::h3::{Error, WireErrorCode};

        Some(match error {
            Error::Done | Error::StreamBlocked | Error::TransportError(_) => return None,
            Error::InternalError => WireErrorCode::InternalError as u64,
            Error::StreamCreationError => WireErrorCode::StreamCreationError as u64,
            Error::ClosedCriticalStream => WireErrorCode::ClosedCriticalStream as u64,
            Error::FrameUnexpected => WireErrorCode::FrameUnexpected as u64,
            Error::FrameError => WireErrorCode::FrameError as u64,
            Error::ExcessiveLoad => WireErrorCode::ExcessiveLoad as u64,
            Error::IdError => WireErrorCode::IdError as u64,
            Error::SettingsError => WireErrorCode::SettingsError as u64,
            Error::MissingSettings => WireErrorCode::MissingSettings as u64,
            Error::RequestRejected => WireErrorCode::RequestRejected as u64,
            Error::RequestCancelled => WireErrorCode::RequestCancelled as u64,
            Error::RequestIncomplete => WireErrorCode::RequestIncomplete as u64,
            Error::MessageError => WireErrorCode::MessageError as u64,
            Error::ConnectError => WireErrorCode::ConnectError as u64,
            Error::VersionFallback => WireErrorCode::VersionFallback as u64,
            Error::QpackDecompressionFailed => 0x200,
            Error::QpackEncoderStreamError => 0x201,
            Error::QpackDecoderStreamError => 0x202,
            // 🛡️ A local buffer failure is ours, not a peer violation.
            Error::BufferTooShort => WireErrorCode::InternalError as u64,
        })
    }

    /// Handle a request HEADERS event: parse the request, register stream
    /// state, and spawn the handler task.
    fn handle_h3_headers(
        &mut self,
        qconn: &mut tokio_quiche::quic::QuicheConnection,
        stream_id: u64,
        list: Vec<quiche::h3::Header>,
    ) {
        // 🧭 Accepts requests only on client-initiated bidirectional streams.
        if !stream_id.is_multiple_of(4) {
            return;
        }

        // 🛑 A request the client opened before it read our `GOAWAY` is
        // refused with REQUEST_REJECTED, which RFC 9114 §4.1.1 lets it retry
        // elsewhere because nothing was processed.
        if self
            .goaway_from
            .is_some_and(|first_refused| stream_id >= first_refused)
            && !self.streams.contains_key(&stream_id)
        {
            let code = quiche::h3::WireErrorCode::RequestRejected as u64;
            let _ = qconn.stream_shutdown(stream_id, quiche::Shutdown::Read, code);
            let _ = qconn.stream_shutdown(stream_id, quiche::Shutdown::Write, code);
            return;
        }
        self.last_request_stream = Some(
            self.last_request_stream
                .map_or(stream_id, |last| last.max(stream_id)),
        );

        // 🚫 Rejects request trailers explicitly because upstream forwarding is unsupported.
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            tracing::debug!(
                "🚫 H3 request trailers are unsupported on stream {}; rejecting request",
                stream_id
            );
            match reject_request_trailers(stream) {
                TrailerRejection::ResponseQueued => self.flush_stream(qconn, stream_id),
                TrailerRejection::ResetRequired => {
                    let _ = qconn.stream_shutdown(
                        stream_id,
                        quiche::Shutdown::Write,
                        quiche::h3::WireErrorCode::RequestCancelled as u64,
                    );
                }
            }
            return;
        }

        let Some(req) = parse_h3_request_with_policy(&list, &self.proxy.header_alias_policy) else {
            tracing::debug!("🚫 H3: malformed request headers on stream {}", stream_id);
            self.reset_malformed_request(qconn, stream_id);
            return;
        };
        // 🤐 Recorded once, before any response can be queued, so every exit
        // below answers `HEAD` with a header and no content.
        let head_request = req.method == "HEAD";
        // 🏠 Validate before routing or URI construction can reinterpret an
        // invalid authority as a path, using the same grammar as H1/H2.
        if !crate::http_policy::request_host_is_valid(req.authority.as_bytes()) {
            self.queue_simple_response(
                qconn,
                stream_id,
                400,
                "Malformed Host Header",
                head_request,
            );
            return;
        }

        // 📦 Routes and client-auth policy come from one generation, loaded
        // once here and handed to the request task, so a reload that lands
        // mid-request changes neither under it and never has to refuse it.
        let generation = self.proxy.listener_policy_ref().generation();

        // 🛡️ HTTP/3 carries its own framing, so `Transfer-Encoding` is forbidden
        // outright here rather than merely discouraged, and `Content-Length`
        // still has to be `1*DIGIT`. Same rule set as H1/H2, one implementation
        // — validated over the raw header list so the request is not parsed
        // into a throwaway `HeaderMap` before the handler needs it.
        if let Err(rejection) = crate::http_policy::check_h3_request_framing(&req.headers) {
            tracing::warn!(
                "🚫 H3: rejected a request with untrustworthy message framing: {}",
                rejection.reason()
            );
            self.reset_malformed_request(qconn, stream_id);
            return;
        }

        // 🪪 On a listener where some site demands a client certificate, the
        // name in the handshake and the name in `:authority` have to be the
        // same one — the identical rule the TCP listener applies to `Host`,
        // for the identical reason. A client that offered the unprotected
        // site's name proved nothing about the protected one.
        //
        // 🛡️ Parity is the whole point of doing this here. If HTTP/3 skipped
        // the check, an attacker would simply use HTTP/3.
        if generation.requires_client_auth() {
            let current_revision = generation.security().revision();
            let rejection = match &self.tls_identity {
                Some(identity) if identity.security_revision != current_revision => {
                    Some("TLS client-auth policy changed; reconnect")
                }
                Some(identity)
                    if !identity
                        .may_request_host(crate::http_policy::authority_host(&req.authority)) =>
                {
                    Some("TLS server name and :authority values differ")
                }
                Some(_) => None,
                None => Some("TLS handshake recorded no server name"),
            };
            if let Some(reason) = rejection {
                tracing::warn!(
                    authority = %req.authority,
                    "🚫 H3: rejected a request on a mutual-TLS listener: {reason}"
                );
                self.queue_simple_response(qconn, stream_id, 421, reason, head_request);
                return;
            }
        }

        // 🛡️ Refuse a traversal spelled in escapes before normalization can
        // move it outside the route that owns it; see the H1/H2 counterpart.
        if crate::http_policy::contains_encoded_traversal(&req.path) {
            self.queue_simple_response(qconn, stream_id, 404, "Not Found", head_request);
            return;
        }

        // 🧭 Same resolution as H1/H2, from the same function, so the two
        // transports cannot drift on which resource a path names.
        let mut req = req;
        if let Some(normalized) = crate::http_policy::normalize_request_path(&req.path) {
            tracing::debug!("🧭 H3: normalized request path to {}", normalized);
            req.path = normalized;
        }

        let send_timeout = generation
            .routes()
            .get(crate::http_policy::request_host(&req.authority).as_ref())
            .map_or(Some(crate::send_timeout::DEFAULT_SEND_TIMEOUT), |state| {
                crate::send_timeout::downstream_write_timeout(&state.config.limits)
            });
        let (req_body_tx, req_body_rx) = mpsc::channel::<Bytes>(REQ_BODY_CHANNEL_CAPACITY);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        self.streams.insert(
            stream_id,
            StreamState {
                req_body_tx: Some(req_body_tx),
                cancel_tx: Some(cancel_tx),
                head_request,
                in_flight: Some(crate::drain::InFlight::enter()),
                send_timeout,
                ..Default::default()
            },
        );

        let proxy = Arc::clone(&self.proxy);
        let connector = Arc::clone(&self.connector);
        let resp_tx = self.resp_tx.clone();
        let done_tx = resp_tx.clone();
        let notify = Arc::clone(&self.body_notify);
        // 🛡️ Same canonicalisation the H1/H2 path applies: a QUIC socket bound
        // dual-stack reports an IPv4 client as `::ffff:…`, and an IPv4 CIDR does
        // not contain an IPv6 address. Parity matters here specifically because
        // `remote_ip` is an access-control matcher — a rule that holds on
        // HTTP/1.1 and not on HTTP/3 is worse than one that fails everywhere.
        let remote_addr = self.remote_addr;
        let local_addr = self.local_addr;

        tokio::spawn(async move {
            handle_request(
                proxy,
                generation,
                connector,
                req,
                remote_addr,
                local_addr,
                stream_id,
                req_body_rx,
                resp_tx,
                notify,
                cancel_rx,
            )
            .await;
            // 🧲 The request-body receiver is dropped here. Queue an ordered
            // completion event so the worker wakes up even when no packet
            // arrives — a client blocked by QUIC flow control sends nothing
            // — and a deferred drain can observe the closed channel. A
            // bare `Notify` would be lost when the worker is between
            // wakeups, which is exactly the race that hung 413 uploads.
            let _ = done_tx
                .send(RespEvent {
                    stream_id,
                    msg: RespMsg::HandlerDone,
                })
                .await;
        });
    }

    /// 🚫 Resets a malformed request's stream with `H3_MESSAGE_ERROR`.
    ///
    /// RFC 9114 §4.1.2 says a malformed request "MUST be treated as a stream
    /// error of type H3_MESSAGE_ERROR". A `400` followed by a clean FIN looked
    /// to the client exactly like an application that chose to refuse, so a
    /// client or intermediary could not tell "you broke the protocol" from
    /// "the site said no". The optional error response the RFC allows is not
    /// sent: a reset discards unsent data anyway, so it would rarely arrive.
    ///
    /// 📌 Every malformed-request site goes through this one function, so a
    /// future rejection cannot quietly fall back to a FIN.
    fn reset_malformed_request(
        &mut self,
        qconn: &mut tokio_quiche::quic::QuicheConnection,
        stream_id: u64,
    ) {
        self.streams.insert(
            stream_id,
            StreamState {
                abort_requested: Some(quiche::h3::WireErrorCode::MessageError),
                ..Default::default()
            },
        );
        self.flush_stream(qconn, stream_id);
    }

    /// 🚫 Queues a plain-text response without spawning a handler task.
    fn queue_simple_response(
        &mut self,
        qconn: &mut tokio_quiche::quic::QuicheConnection,
        stream_id: u64,
        status: u16,
        body: &str,
        head_request: bool,
    ) {
        let headers = vec![
            quiche::h3::Header::new(b":status", status.to_string().as_bytes()),
            quiche::h3::Header::new(b"content-type", b"text/plain"),
            quiche::h3::Header::new(b"content-length", body.len().to_string().as_bytes()),
            quiche::h3::Header::new(b"server", b"Pingclair"),
        ];
        self.streams.insert(
            stream_id,
            StreamState {
                pending_headers: Some((headers, false)),
                pending_body: VecDeque::from([Bytes::copy_from_slice(body.as_bytes())]),
                pending_body_bytes: body.len(),
                body_fin: true,
                head_request,
                send_timeout: Some(crate::send_timeout::DEFAULT_SEND_TIMEOUT),
                ..Default::default()
            },
        );
        self.flush_stream(qconn, stream_id);
    }

    /// Drain request-body bytes out of quiche into the handler's channel.
    ///
    /// When the channel is full we stop draining and let QUIC flow control
    /// push back on the client; the drain is retried from the maintenance
    /// pass once the handler frees capacity.
    fn drain_request_body(
        &mut self,
        qconn: &mut tokio_quiche::quic::QuicheConnection,
        stream_id: u64,
    ) {
        let Self {
            h3,
            streams,
            pending_headers,
            ..
        } = self;
        let conn = qconn;
        let Some(h3) = h3.as_mut() else { return };
        let Some(ss) = streams.get_mut(&stream_id) else {
            return;
        };

        ss.body_read_pending = false;
        let mut tmp = [0u8; BODY_CHUNK_SIZE];

        loop {
            drop_closed_handler_channel(&mut ss.req_body_tx);

            if let Some(tx) = &ss.req_body_tx
                && tx.capacity() == 0
            {
                // Channel full: retry from the maintenance pass once the
                // handler frees capacity. QUIC flow control pushes back
                // on the client in the meantime.
                ss.body_read_pending = true;
                return;
            }

            match h3.recv_body(conn, stream_id, &mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    if let Some(tx) = &ss.req_body_tx {
                        // Capacity was checked above and this task is the
                        // only sender, so try_send can only fail if the
                        // handler is gone.
                        if tx.try_send(Bytes::copy_from_slice(&tmp[..n])).is_err() {
                            ss.req_body_tx = None;
                        }
                    }
                    // No handler channel (e.g. Respond/FileServer handler
                    // that ignores bodies): discard the bytes to keep flow
                    // control moving.
                }
                Err(quiche::h3::Error::Done) => break,
                Err(quiche::h3::Error::TransportError(quiche::Error::StreamReset(code))) => {
                    // quiche already consumed the reset inside `recv_body`, so
                    // `poll()` will never deliver `Event::Reset` for this stream.
                    tracing::debug!(
                        "H3: request stream {} reset during recv_body ({})",
                        stream_id,
                        code
                    );
                    pending_headers.settled(stream_id);
                    handle_consumed_stream_reset(ss);
                    if !ss.fin_sent {
                        let _ = conn.stream_shutdown(
                            stream_id,
                            quiche::Shutdown::Write,
                            quiche::h3::WireErrorCode::RequestCancelled as u64,
                        );
                    }
                    return;
                }
                Err(e) => {
                    tracing::debug!("H3: recv_body failed on stream {}: {:?}", stream_id, e);
                    break;
                }
            }
        }

        // 🧹 Closes the request channel only after every received body byte is drained.
        if ss.req_stream_finished {
            ss.req_body_tx = None;
            if ss.fin_sent {
                ss.dead = true;
            }
        }
    }

    /// 🔁 Resumes every request-body drain that stopped on a full or closed
    /// handler channel.
    ///
    /// Shared by [`Self::process_reads`] (packet wakeups) and
    /// [`Self::process_writes`] (event wakeups) so the retry cannot depend
    /// on the client sending more data — which a flow-control-blocked
    /// upload will not do.
    fn retry_pending_body_drains(&mut self, qconn: &mut tokio_quiche::quic::QuicheConnection) {
        let pending_reads = pending_body_drain_ids(&self.streams);
        for stream_id in pending_reads {
            self.drain_request_body(qconn, stream_id);
        }
    }

    /// Apply one response message from a handler task and try to flush it.
    ///
    /// The write itself waits for `process_writes`, which the worker calls on
    /// every iteration right before it drains packets to the socket.
    fn apply_resp_event(&mut self, ev: RespEvent) {
        {
            let Some(ss) = self.streams.get_mut(&ev.stream_id) else {
                self.deferred.drop_stream(ev.stream_id);
                return;
            };
            if ss.dead || ss.handler_cancelled {
                return;
            }
            self.response_write_pending = true;
            match ev.msg {
                RespMsg::Headers(headers, fin) => {
                    // 🔪 A second header block means someone tried to answer
                    // again after the response started. Dropping it alone
                    // would still let its body join the first response, so
                    // the stream is reset instead; `flush_stream` checks the
                    // reset before it writes any queued byte.
                    if ss.headers_sent || ss.pending_headers.is_some() {
                        ss.abort_requested = Some(quiche::h3::WireErrorCode::InternalError);
                        return;
                    }
                    ss.pending_headers = Some((headers, fin));
                }
                RespMsg::Informational(headers) => {
                    // 💡 Only in front of the answer: once the final header
                    // block is queued or sent there is nothing left for a
                    // hint to precede, and a `1xx` that arrives after the
                    // answer is an upstream protocol error — dropping it is
                    // the quiet half of that error, and all the client can
                    // observe either way.
                    if !ss.headers_sent && ss.pending_headers.is_none() {
                        ss.pending_informational.push_back(headers);
                    }
                }
                RespMsg::Body(_, _) | RespMsg::Trailers(_) if ss.no_content => {}
                RespMsg::Body(bytes, fin) => {
                    // 🌊 An empty chunk at the queue head makes quiche return
                    // `Done` forever, blocking every later non-empty chunk.
                    if !bytes.is_empty() {
                        ss.pending_body_bytes += bytes.len();
                        ss.pending_body.push_back(bytes);
                    }
                    if fin {
                        ss.body_fin = true;
                    }
                }
                RespMsg::Trailers(headers) => {
                    ss.pending_trailers = Some(headers);
                }
                RespMsg::HandlerDone => {}
                RespMsg::Abort(code) => {
                    // 🔪 Marked, not shut down here: this function only
                    // collects handler events, and the connection is not
                    // available to it. `flush_stream` performs the reset.
                    ss.abort_requested = Some(code);
                }
            }
        }
    }

    /// 🧮 Applies handler events up to each stream's body cap.
    ///
    /// Events stay FIFO per stream: a blocked event is parked, and a later
    /// event of the same stream cannot overtake it. Events for other streams
    /// keep flowing, so one slow reader cannot stall the whole connection.
    /// Returns whether anything was applied, which the caller uses to avoid
    /// sleeping while work is still possible.
    fn apply_available_events(&mut self) -> bool {
        let mut applied = false;
        while let Some(event) = self.take_appliable_event() {
            self.apply_resp_event(event);
            applied = true;
        }
        applied
    }

    /// 🧮 Returns the next response event that can be applied right now.
    ///
    /// Deferred events are checked first; then the channel is drained only
    /// while the deferred budget has room, so the bounded channel remains the
    /// real backpressure.
    fn take_appliable_event(&mut self) -> Option<RespEvent> {
        self.deferred
            .take_appliable(&mut self.resp_rx, &self.streams)
    }

    /// 🧮 Whether a response event fits its stream's body-queue cap.
    fn event_fits(streams: &HashMap<u64, StreamState>, event: &RespEvent) -> bool {
        match &event.msg {
            RespMsg::Body(bytes, _) => Self::body_event_fits(streams, event.stream_id, bytes.len()),
            _ => true,
        }
    }

    /// 🧮 Whether a response chunk fits the stream's body-queue cap.
    fn body_event_fits(streams: &HashMap<u64, StreamState>, stream_id: u64, bytes: usize) -> bool {
        streams.get(&stream_id).is_none_or(|ss| {
            // 🌊 An empty queue accepts any single chunk (a handler may
            // legitimately produce one 512 KiB body event); the cap only
            // gates appending more while bytes are already queued.
            ss.pending_body_bytes == 0
                || ss.pending_body_bytes.saturating_add(bytes) <= BODY_QUEUE_CAP
        })
    }

    /// Write as much of a stream's pending response as quiche currently
    /// accepts. Body bytes are always sent with `fin = false`; once the
    /// queue drains and the handler signaled end-of-body, a final empty
    /// `fin = true` write terminates the stream. Retried from the
    /// maintenance pass / writable events whenever flow control opens up.
    fn flush_stream(&mut self, qconn: &mut tokio_quiche::quic::QuicheConnection, stream_id: u64) {
        let Self { h3, streams, .. } = self;
        let conn = qconn;
        let Some(h3) = h3.as_mut() else { return };
        let Some(ss) = streams.get_mut(&stream_id) else {
            return;
        };
        if ss.dead {
            return;
        }

        // 🔪 A reset ends this stream in both directions, and any body still
        // queued is discarded rather than flushed: RESET_STREAM abandons
        // unsent data anyway, and the point is that the client sees an
        // unfinished message. Only this stream: an HTTP/3 connection carries
        // other requests that did nothing wrong, and tearing the connection
        // down would abort them too. That is the one place this transport
        // must differ from H1/H2, where the request and the connection are
        // the same thing.
        if let Some(code) = ss.abort_requested {
            let _ = conn.stream_shutdown(stream_id, quiche::Shutdown::Write, code as u64);
            if !ss.req_stream_finished {
                let _ = conn.stream_shutdown(stream_id, quiche::Shutdown::Read, code as u64);
            }
            ss.dead = true;
            return;
        }

        let mut made_progress = false;
        let now = tokio::time::Instant::now;

        // 💡 Hints leave before the answer. quiche permits exactly one
        // `send_response` per stream, so the first hint takes it and every
        // later header block — further hints, then the answer — is an
        // "additional headers" send. A hint that QUIC has no room for stays
        // queued for the next writable event; one that fails outright is
        // dropped, because the answer still matters and a hint is an
        // optimization.
        while let Some(headers) = ss.pending_informational.front().cloned() {
            let sent = if ss.informational_sent {
                h3.send_additional_headers(conn, stream_id, &headers, false, false)
            } else {
                h3.send_response(conn, stream_id, &headers, false)
            };
            match sent {
                Ok(()) => {
                    ss.informational_sent = true;
                    ss.pending_informational.pop_front();
                    made_progress = true;
                }
                Err(quiche::h3::Error::StreamBlocked) => break,
                Err(error) => {
                    tracing::debug!(
                        "📤 H3 informational headers failed on stream {stream_id}: {error:?}"
                    );
                    ss.pending_informational.pop_front();
                }
            }
        }

        if !ss.headers_sent {
            let Some((mut headers, mut fin)) = ss.pending_headers.take() else {
                ss.record_write_attempt(made_progress, now());
                return;
            };
            trim_h3_field_padding(&mut headers);
            let status = response_status(&headers);
            stamp_date(&mut headers, status);
            // 🤐 Decided here, at the one exit every H3 response takes, rather
            // than by each handler: a 204, a 304 or an answer to `HEAD` ends
            // with its header no matter what body was built for it. Whatever is queued behind the header,
            // or still on its way from the handler, is discarded.
            let content = ResponseContent::for_response(status, ss.head_request);
            if !content.has_body() {
                if !content.allows_content_length() {
                    headers.retain(|header| !header.name().eq_ignore_ascii_case(b"content-length"));
                }
                ss.no_content = true;
                ss.pending_body.clear();
                ss.pending_body_bytes = 0;
                ss.pending_body_head = 0;
                ss.pending_trailers = None;
                ss.body_fin = true;
                fin = true;
            }
            // 🛑 An error response ends the exchange while the client may
            // still be uploading. Tell it to stop sending with H3_NO_ERROR —
            // ngtcp2/curl treat a `RequestRejected` STOP_SENDING as a
            // transport failure (exit 56), while `NoError` lets it conclude
            // the aborted upload cleanly, matching nginx's behavior.
            let is_error_response = headers.iter().any(|header| {
                header.name() == b":status"
                    && (header.value().starts_with(b"4") || header.value().starts_with(b"5"))
            });
            if is_error_response && !ss.req_stream_finished {
                let _ = conn.stream_shutdown(
                    stream_id,
                    quiche::Shutdown::Read,
                    quiche::h3::WireErrorCode::NoError as u64,
                );
            }
            // 💡 After a hint the answer is an "additional headers" send:
            // quiche permits exactly one `send_response` per stream and the
            // hint above already used it.
            let sent = if ss.informational_sent {
                h3.send_additional_headers(conn, stream_id, &headers, false, fin)
            } else {
                h3.send_response(conn, stream_id, &headers, fin)
            };
            match sent {
                Ok(()) => {
                    ss.headers_sent = true;
                    made_progress = true;
                    if fin {
                        ss.fin_sent = true;
                    }
                }
                Err(quiche::h3::Error::StreamBlocked) => {
                    ss.pending_headers = Some((headers, fin));
                    ss.record_write_attempt(made_progress, now());
                    return;
                }
                Err(e) => {
                    tracing::debug!(
                        "📤 H3 response headers failed on stream {}: {:?}",
                        stream_id,
                        e
                    );
                    cancel_stream_handler(ss);
                    ss.dead = true;
                    return;
                }
            }
        }

        while ss.pending_body_bytes > 0 {
            let chunk_len = ss.pending_body.front().map_or(0, Bytes::len);
            let head = ss.pending_body_head;
            let sent = {
                let Some(chunk) = ss.pending_body.front() else {
                    break;
                };
                h3.send_body(conn, stream_id, &chunk[head..], false)
            };
            match sent {
                Ok(0) => break,
                Ok(n) => {
                    ss.pending_body_bytes -= n;
                    ss.pending_body_head += n;
                    made_progress = true;
                    if ss.pending_body_head == chunk_len {
                        ss.pending_body.pop_front();
                        ss.pending_body_head = 0;
                    }
                }
                Err(quiche::h3::Error::Done) => break,
                Err(e) => {
                    tracing::debug!(
                        "🌊 H3 response body failed on stream {}: {:?}",
                        stream_id,
                        e
                    );
                    cancel_stream_handler(ss);
                    ss.dead = true;
                    return;
                }
            }
        }

        if ss.pending_body_bytes == 0
            && !ss.fin_sent
            && let Some(trailers) = ss.pending_trailers.take()
        {
            match h3.send_additional_headers(conn, stream_id, &trailers, true, true) {
                Ok(()) => {
                    ss.fin_sent = true;
                    made_progress = true;
                }
                Err(quiche::h3::Error::StreamBlocked) => {
                    ss.pending_trailers = Some(trailers);
                    ss.record_write_attempt(made_progress, now());
                    return;
                }
                Err(e) => {
                    tracing::debug!(
                        "🧾 H3 response trailers failed on stream {}: {:?}",
                        stream_id,
                        e
                    );
                    cancel_stream_handler(ss);
                    ss.dead = true;
                    return;
                }
            }
        }

        if ss.body_fin && ss.pending_body_bytes == 0 && !ss.fin_sent {
            match h3.send_body(conn, stream_id, b"", true) {
                Ok(_) => {
                    ss.fin_sent = true;
                    made_progress = true;
                }
                Err(quiche::h3::Error::Done) => {}
                Err(e) => {
                    tracing::debug!("🏁 H3 response FIN failed on stream {}: {:?}", stream_id, e);
                    cancel_stream_handler(ss);
                    ss.dead = true;
                    return;
                }
            }
        }

        ss.record_write_attempt(made_progress, now());

        // 🌊 Keeps early-response streams alive until the request body is fully drained.
        if ss.fin_sent && ss.req_stream_finished {
            ss.dead = true;
        }
    }
}

/// 🕰️ Gives a final response the `Date` field RFC 9110 §6.6.1 requires.
///
/// Every H3 response, whether a handler built it or `queue_simple_response`
/// did, passes through `flush_stream` exactly once on its way out, so stamping
/// it here covers static files, `respond`, redirects, error pages and proxied
/// replies without four copies at four write sites. An upstream's own `Date`
/// is replaced rather than kept, matching what Pingora does on H1/H2: the
/// field describes when this server produced the message it is sending. The
/// clock is Pingora's per-thread cache, so both transports read the same
/// second and neither formats a date string per request. Interim (1xx)
/// responses are left alone, as on H1/H2.
fn stamp_date(headers: &mut Vec<quiche::h3::Header>, status: u16) {
    if (100..200).contains(&status) {
        return;
    }
    headers.retain(|header| !header.name().eq_ignore_ascii_case(b"date"));
    let date = pingora_core::protocols::http::date::get_cached_date();
    headers.push(quiche::h3::Header::new(b"date", date.as_bytes()));
}

/// 🔢 The numeric `:status` of an outgoing header list.
///
/// Every list this file builds starts with `:status`, so the scan stops at
/// the first entry in practice. A list without a parseable one is treated as
/// `200`, the status that restricts nothing, because refusing to send it here
/// would turn a formatting slip into a hung stream.
fn response_status(headers: &[quiche::h3::Header]) -> u16 {
    headers
        .iter()
        .find(|header| header.name() == b":status")
        .and_then(|header| std::str::from_utf8(header.value()).ok()?.parse().ok())
        .unwrap_or(200)
}

// MARK: - Handler task

/// 🧭 Represents the next transport-neutral action produced by middleware.
enum H3Plan {
    Continue,
    Terminal(H3Terminal),
    Respond(H3ImmediateResponse),
    /// 🔪 Write nothing and reset the stream (`abort`).
    ///
    /// Distinct from every other plan because every other plan produces a
    /// status, and a status is an answer. On HTTP/3 the connection carries
    /// other streams that must survive, so this resets one stream rather than
    /// tearing down the connection the way the H1/H2 path does.
    Abort,
}

/// 🎯 Retains only transport-relevant data after middleware planning completes.
enum H3Terminal {
    Respond {
        status: u16,
        body: Option<String>,
        headers: BTreeMap<String, String>,
    },
    Redirect {
        to: String,
        code: u16,
    },
    Templates {
        root: Option<String>,
    },
    /// 📂 Serves a file; `error` names the error route and status when the
    /// `file_server` sits inside `handle_errors`.
    FileServer {
        error: Option<crate::error_routes::ErrorScope>,
    },
    ReverseProxy {
        proxy_index: usize,
    },
    /// 🧵 Streams a FastCGI exchange without coupling it to Pingora's HTTP session.
    FastCgi,
    /// 🚫 Streams a non-continuing inline proxy response to the H3 client.
    Subrequest(Box<crate::subrequest::SubrequestResponse>),
}

/// ✉️ Describes a local response without coupling policy to a QUIC stream.
struct H3ImmediateResponse {
    status: u16,
    body: String,
    headers: Vec<(String, String)>,
}

/// 🛡️ The path part of a request target, which is all a matcher may see.
///
/// `effective_uri` carries the query string so a rewrite can keep it, but
/// matchers compare the path alone, as the router and HTTP/1-2 already do.
/// Handing over `/secret?x=1` made a `basic_auth /secret` step miss a request
/// the `/secret` route had just accepted, so a query string was enough to
/// skip the guard. Borrowed, so the request path pays a scan and nothing more.
fn uri_path(effective_uri: &str) -> &str {
    effective_uri
        .split_once('?')
        .map_or(effective_uri, |(path, _)| path)
}

/// 🎯 Evaluates one H3 pipeline element's precompiled matcher.
///
/// 🚨 Returns the *verdict*, not a boolean, because a `file` matcher can raise
/// a status rather than answer yes or no: `try_files {path} =404` says "serve
/// the request path, and 404 if it is not there." This used to collapse to
/// no-match here while H1/H2 raised the status, so the same site answered 404
/// over HTTP/2 and fell through to the next handler over HTTP/3 — a difference
/// no operator wrote and none could see from the configuration. It was only
/// reachable through a `php_fastcgi` expansion until 2026-08-11, when
/// `try_files` started expanding into this matcher and made it a documented
/// spelling.
fn h3_element_matcher_verdict(
    element_precompile: Option<&MatcherPrecompile>,
    request_header: &RequestHeader,
    effective_uri: &str,
    addresses: RequestAddresses,
    request_vars: &mut crate::http_policy::RequestVars,
) -> MatcherVerdict {
    let Some(compiled) = element_precompile.and_then(|node| node.element_matcher.as_ref()) else {
        return MatcherVerdict::Match;
    };
    let host = authority_host(crate::http_policy::request_authority(request_header));
    let (vars, auth_claims) = request_vars.matcher_parts();
    let mut request = MatcherRequest {
        path: uri_path(effective_uri),
        method: request_header.method.as_str(),
        headers: &request_header.headers,
        host,
        addresses,
        protocol: "https",
        vars: Some(vars),
        auth_claims,
    };
    evaluate_verdict(compiled, &mut request)
}

/// 🗂️ Runs the `file` matcher for the JSON-only `try_files` handler.
///
/// The H1/H2 twin is `ProxyService::resolve_try_files`. Both call the same
/// matcher with the same arguments, which is the only reason the two
/// transports cannot answer differently — the resolver they used to share was
/// itself the second implementation of a lookup the matcher already did.
fn h3_resolve_try_files(
    files: &[String],
    root: Option<&str>,
    request_header: &RequestHeader,
    effective_uri: &str,
    addresses: RequestAddresses,
    request_vars: &mut crate::http_policy::RequestVars,
) -> Option<String> {
    let host = authority_host(crate::http_policy::request_authority(request_header));
    let (vars, auth_claims) = request_vars.matcher_parts();
    let mut request = MatcherRequest {
        path: uri_path(effective_uri),
        method: request_header.method.as_str(),
        headers: &request_header.headers,
        host,
        addresses,
        protocol: "https",
        vars: Some(vars),
        auth_claims,
    };
    match pingclair_core::server::evaluate_file_matcher(&mut request, files, root, None, &[]) {
        MatcherVerdict::Match => request_vars
            .values_mut()
            .get("http.matchers.file.relative")
            .cloned(),
        MatcherVerdict::NoMatch | MatcherVerdict::Error(_) => None,
    }
}

/// 🔁 Executes one inline proxy while leaving QUIC framing to the caller.
async fn plan_h3_subrequest(
    prepared: &crate::subrequest::PreparedSubrequest,
    connector: Option<&pingora_core::connectors::http::Connector>,
    request_header: &mut RequestHeader,
    verified_client_ip: &str,
    request_vars: &crate::http_policy::RequestVars,
    downstream_proxy: Option<crate::outbound_proxy_protocol::OutboundProxyEndpoints>,
) -> Result<H3Plan, HandlerError> {
    let connector = connector.ok_or((500, "Missing H3 Subrequest Connector"))?;
    match crate::subrequest::execute(
        connector,
        prepared,
        request_header,
        Some(verified_client_ip),
        "https",
        request_vars,
        downstream_proxy,
    )
    .await?
    {
        crate::subrequest::SubrequestOutcome::Continue => Ok(H3Plan::Continue),
        crate::subrequest::SubrequestOutcome::Respond(response) => {
            Ok(H3Plan::Terminal(H3Terminal::Subrequest(response)))
        }
    }
}

/// 🚨 Raises a status a `file` matcher asked for, through the error routes.
///
/// Going back through `HandlerConfig::Error` rather than answering here is the
/// point: a raised status has to meet `handle_errors` and the site's error
/// pages, which is what H1/H2 does when it sets `ctx.error_status`. Answering
/// inline would give the two transports different bodies for the same status.
#[allow(clippy::too_many_arguments)]
async fn h3_raise_status(
    status: u16,
    state: &ProxyState,
    connector: Option<&pingora_core::connectors::http::Connector>,
    route_index: usize,
    request_header: &mut RequestHeader,
    effective_uri: &mut String,
    response_policy: &mut ResponseHeaderPolicy,
    verified_client_ip: &str,
    addresses: RequestAddresses,
    downstream_proxy: Option<crate::outbound_proxy_protocol::OutboundProxyEndpoints>,
    // 🚨 The error route this plan is running inside, if any: it carries both
    // the re-entry guard and the route's own compiled patterns (#245).
    error_scope: Option<crate::error_routes::ErrorScope>,
    request_vars: &mut crate::http_policy::RequestVars,
    response_handlers: &mut Option<Vec<pingclair_core::config::ResponseHandlerConfig>>,
) -> Result<H3Plan, HandlerError> {
    request_vars.clear_response_replacements();
    let raised = HandlerConfig::Error {
        status,
        message: None,
    };
    plan_h3_handler_with_connector(
        &raised,
        state,
        connector,
        route_index,
        request_header,
        effective_uri,
        response_policy,
        verified_client_ip,
        addresses,
        downstream_proxy,
        None,
        error_scope,
        request_vars,
        response_handlers,
        // 📥 An error route runs after the request body is finished with, so a
        // `request_body` handler inside one has nothing left to bound or
        // replace. What it decides is discarded rather than leaking back into
        // the request that raised the status.
        &mut RequestBodyPlan::default(),
    )
    .await
}

/// 🧭 The `Content-Type` a local body carries by default on every transport.
///
/// Caddy answers `respond` and `error` with `text/plain; charset=utf-8` unless
/// the configuration names another type, and the HTTP/1.1 and HTTP/2 paths
/// have applied that rule since they were written. HTTP/3 builds its own
/// header map, and it never did: the same route served a typed body on two
/// transports and an untyped one on the third (#306).
fn default_local_headers(mut headers: BTreeMap<String, String>) -> BTreeMap<String, String> {
    if !headers
        .keys()
        .any(|name| name.eq_ignore_ascii_case("content-type"))
    {
        headers.insert(
            "Content-Type".to_string(),
            "text/plain; charset=utf-8".to_string(),
        );
    }
    headers
}

/// 🧩 Executes non-terminal middleware before selecting an H3 terminal handler.
#[async_recursion::async_recursion]
#[allow(clippy::too_many_arguments)]
async fn plan_h3_handler_with_connector(
    handler: &HandlerConfig,
    state: &ProxyState,
    connector: Option<&pingora_core::connectors::http::Connector>,
    route_index: usize,
    request_header: &mut RequestHeader,
    effective_uri: &mut String,
    response_policy: &mut ResponseHeaderPolicy,
    verified_client_ip: &str,
    addresses: RequestAddresses,
    downstream_proxy: Option<crate::outbound_proxy_protocol::OutboundProxyEndpoints>,
    precompile: Option<&MatcherPrecompile>,
    // 🚨 The error route this plan is running inside, if any (#245).
    error_scope: Option<crate::error_routes::ErrorScope>,
    request_vars: &mut crate::http_policy::RequestVars,
    response_handlers: &mut Option<Vec<pingclair_core::config::ResponseHandlerConfig>>,
    // 📥 What this request's `request_body` handlers decided, if any ran.
    body_plan: &mut RequestBodyPlan,
) -> Result<H3Plan, HandlerError> {
    match handler {
        HandlerConfig::Pipeline { handlers } => {
            let has_proxy = handlers
                .iter()
                .any(|element| crate::server::contains_reverse_proxy(&element.handler));
            for (index, element) in handlers.iter().enumerate() {
                let handler = &element.handler;
                let element_precompile = precompile.and_then(|node| node.children.get(index));
                match h3_element_matcher_verdict(
                    element_precompile,
                    request_header,
                    effective_uri,
                    addresses,
                    request_vars,
                ) {
                    MatcherVerdict::Match => {}
                    MatcherVerdict::NoMatch => continue,
                    MatcherVerdict::Error(status) => {
                        return h3_raise_status(
                            status,
                            state,
                            connector,
                            route_index,
                            request_header,
                            effective_uri,
                            response_policy,
                            verified_client_ip,
                            addresses,
                            downstream_proxy,
                            error_scope,
                            request_vars,
                            response_handlers,
                        )
                        .await;
                    }
                }
                if has_proxy && matches!(handler, HandlerConfig::FileServer { .. }) {
                    continue;
                }
                match plan_h3_handler_with_connector(
                    handler,
                    state,
                    connector,
                    route_index,
                    request_header,
                    effective_uri,
                    response_policy,
                    verified_client_ip,
                    addresses,
                    downstream_proxy,
                    element_precompile,
                    error_scope,
                    request_vars,
                    response_handlers,
                    body_plan,
                )
                .await?
                {
                    H3Plan::Continue => {}
                    completed => return Ok(completed),
                }
            }
            Ok(H3Plan::Continue)
        }
        HandlerConfig::FirstMatch { handlers } => {
            let has_proxy = handlers
                .iter()
                .any(|element| crate::server::contains_reverse_proxy(&element.handler));
            for (index, element) in handlers.iter().enumerate() {
                let element_precompile = precompile.and_then(|node| node.children.get(index));
                match h3_element_matcher_verdict(
                    element_precompile,
                    request_header,
                    effective_uri,
                    addresses,
                    request_vars,
                ) {
                    MatcherVerdict::Match => {}
                    MatcherVerdict::NoMatch => continue,
                    MatcherVerdict::Error(status) => {
                        return h3_raise_status(
                            status,
                            state,
                            connector,
                            route_index,
                            request_header,
                            effective_uri,
                            response_policy,
                            verified_client_ip,
                            addresses,
                            downstream_proxy,
                            error_scope,
                            request_vars,
                            response_handlers,
                        )
                        .await;
                    }
                }
                if has_proxy && matches!(&element.handler, HandlerConfig::FileServer { .. }) {
                    continue;
                }
                // 🧭 A `handle` group is mutually exclusive: the first
                // matching element owns the request.
                return plan_h3_handler_with_connector(
                    &element.handler,
                    state,
                    connector,
                    route_index,
                    request_header,
                    effective_uri,
                    response_policy,
                    verified_client_ip,
                    addresses,
                    downstream_proxy,
                    element_precompile,
                    error_scope,
                    request_vars,
                    response_handlers,
                    body_plan,
                )
                .await;
            }
            Ok(H3Plan::Continue)
        }
        HandlerConfig::HandlePath { prefix, handlers } => {
            // 🔤 The route matcher chose this group without regard to case, so
            // the strip compares the same way (#214).
            if strip_path_prefix(uri_path(effective_uri), prefix).is_some() {
                *effective_uri =
                    rewrite_uri(effective_uri, Some(prefix.as_str()), None, None, None, None);
                request_header
                    .set_raw_path(effective_uri.as_bytes())
                    .map_err(|_| (500, "Rewrite Failed"))?;
            }
            let has_proxy = handlers
                .iter()
                .any(|element| crate::server::contains_reverse_proxy(&element.handler));
            for (index, element) in handlers.iter().enumerate() {
                let element_precompile = precompile.and_then(|node| node.children.get(index));
                match h3_element_matcher_verdict(
                    element_precompile,
                    request_header,
                    effective_uri,
                    addresses,
                    request_vars,
                ) {
                    MatcherVerdict::Match => {}
                    MatcherVerdict::NoMatch => continue,
                    MatcherVerdict::Error(status) => {
                        return h3_raise_status(
                            status,
                            state,
                            connector,
                            route_index,
                            request_header,
                            effective_uri,
                            response_policy,
                            verified_client_ip,
                            addresses,
                            downstream_proxy,
                            error_scope,
                            request_vars,
                            response_handlers,
                        )
                        .await;
                    }
                }
                if has_proxy && matches!(&element.handler, HandlerConfig::FileServer { .. }) {
                    continue;
                }
                // 🧭 `handle_path` is a `handle` under another name: the
                // first matching element owns the group.
                return plan_h3_handler_with_connector(
                    &element.handler,
                    state,
                    connector,
                    route_index,
                    request_header,
                    effective_uri,
                    response_policy,
                    verified_client_ip,
                    addresses,
                    downstream_proxy,
                    element_precompile,
                    error_scope,
                    request_vars,
                    response_handlers,
                    body_plan,
                )
                .await;
            }
            Ok(H3Plan::Continue)
        }
        HandlerConfig::Headers {
            set,
            add,
            remove,
            replace,
            default_set,
            require,
        } => {
            // 🧭 Collected apart from the route's policy and merged at the end,
            // the same shape the H1/H2 path uses: a block written with
            // `match { … }` has to stay identifiable as one block, or its gate
            // would end up gating everything the route sets.
            let mut block = ResponseHeaderPolicy::default();
            for entry in replace {
                if let Some((pattern, replacement)) = crate::server::compiled_header_replacement(
                    state,
                    route_index,
                    error_scope.map(|scope| scope.route),
                    entry,
                    request_header,
                    Some(verified_client_ip),
                    "https",
                    request_vars,
                ) {
                    block.replace_template(
                        entry.field.clone(),
                        pattern,
                        pingclair_core::config::ConfigText::Template(entry.replace.clone()),
                        replacement,
                    );
                }
            }
            // 📝 Use the same literal/template gate as the H1/H2 response path.
            let resolve = |value: &pingclair_core::config::ConfigText| {
                resolve_caddy_placeholders(
                    value,
                    request_header,
                    Some(verified_client_ip),
                    "https",
                    request_vars,
                )
                .into_owned()
            };
            for (name, value) in set {
                block.set_template(name, value, resolve(value));
            }
            // 📋 Every value of every `+Name` line, in order (#276).
            for (name, values) in add {
                for value in values {
                    block.add_template(name, value, resolve(value));
                }
            }
            for (name, value) in default_set {
                block.set_if_absent_template(name, value, resolve(value));
            }
            for name in remove {
                block.remove(name);
            }
            response_policy.merge_block(require.clone(), block);
            Ok(H3Plan::Continue)
        }
        HandlerConfig::RequestHeaders {
            set,
            add,
            remove,
            replace,
        } => {
            // 🏷️ Same order as H1/H2: sets and adds, then replacements over
            // what is now there, then removals last.
            for (name, template, is_add) in
                set.iter().map(|(name, value)| (name, value, false)).chain(
                    add.iter().flat_map(|(name, values)| {
                        values.iter().map(move |value| (name, value, true))
                    }),
                )
            {
                let value = if template.needs_resolution() {
                    resolve_caddy_placeholders(
                        template,
                        request_header,
                        Some(verified_client_ip),
                        "https",
                        request_vars,
                    )
                    .into_owned()
                } else {
                    template.as_static_str().unwrap_or_default().to_owned()
                };
                let failed = if is_add {
                    request_header.append_header(name.clone(), value).is_err()
                } else {
                    request_header.insert_header(name.clone(), value).is_err()
                };
                if failed {
                    tracing::warn!(header = %name, "🚫 request_header names an invalid header");
                }
            }
            for replacement in replace {
                // ⚡ A literal pattern is a lookup into the per-route table
                // built at load; one carrying a placeholder is compiled here.
                let Some((regex, resolved_replacement)) =
                    crate::server::compiled_header_replacement(
                        state,
                        route_index,
                        error_scope.map(|scope| scope.route),
                        replacement,
                        request_header,
                        Some(verified_client_ip),
                        "https",
                        request_vars,
                    )
                else {
                    continue;
                };
                let existing: Vec<String> = request_header
                    .headers
                    .get_all(&replacement.field)
                    .iter()
                    .filter_map(|value| value.to_str().ok().map(str::to_owned))
                    .collect();
                if existing.is_empty() {
                    continue;
                }
                let _ = request_header.remove_header(&replacement.field);
                for value in existing {
                    let rewritten = regex.replace_all(&value, resolved_replacement.as_str());
                    if request_header
                        .append_header(replacement.field.clone(), rewritten.as_ref())
                        .is_err()
                    {
                        tracing::warn!(
                            header = %replacement.field,
                            "🚫 request_header replacement produced an invalid value"
                        );
                    }
                }
            }
            for name in remove {
                let _ = request_header.remove_header(name.as_str());
            }
            Ok(H3Plan::Continue)
        }
        HandlerConfig::RequestBody {
            max_size,
            read_timeout_ms,
            write_timeout_ms,
            set,
        } => {
            if let Some(limit) = max_size {
                body_plan.limit = Some(*limit);
            }
            if let Some(millis) = read_timeout_ms {
                body_plan.read_timeout_ms = Some(*millis);
            }
            if let Some(millis) = write_timeout_ms {
                body_plan.write_timeout_ms = Some(*millis);
            }
            if let Some(template) = set {
                // 🧾 The template stays unresolved here: this function has the
                // request header but the replacement is used after planning
                // finishes, where the request vars are final. See
                // `handle_request_inner`.
                body_plan.set_template = Some(template.clone());
            }
            Ok(H3Plan::Continue)
        }
        // 🔪 No status, no body — the stream is reset and the peer learns
        // nothing. `H3Plan::Abort` is the only plan that writes nothing at all;
        // every status-carrying plan would be an answer.
        HandlerConfig::Abort => Ok(H3Plan::Abort),
        // 📊 Same numbers, same registry, same media type as H1/H2 — the
        // scrape is a local response and nothing about it is transport-shaped.
        HandlerConfig::Metrics { .. } => Ok(H3Plan::Respond(H3ImmediateResponse {
            status: 200,
            body: crate::metrics::gather(),
            headers: vec![(
                "content-type".to_string(),
                crate::metrics::SCRAPE_CONTENT_TYPE.to_string(),
            )],
        })),
        HandlerConfig::LogSkip => Ok(H3Plan::Continue),
        HandlerConfig::Intercept { handlers } => {
            *response_handlers = Some(handlers.clone());
            Ok(H3Plan::Continue)
        }
        HandlerConfig::CopyResponse { .. } | HandlerConfig::CopyResponseHeaders { .. } => {
            Ok(H3Plan::Continue)
        }
        // 🔐 Legacy JSON enters the exact proxy subrequest used by Pingclairfiles.
        HandlerConfig::ForwardAuth(config) => {
            let prepared = state
                .prepared_forward_auth_subrequest(route_index, config)
                .ok_or((500, "Subrequest Plan Was Not Prepared"))?;
            plan_h3_subrequest(
                &prepared,
                connector,
                request_header,
                verified_client_ip,
                request_vars,
                downstream_proxy,
            )
            .await
        }
        HandlerConfig::Vars { values } => {
            // 🧰 Values are templates resolved against the same request, so
            // a value may reference placeholders and earlier vars.
            for (name, template) in values {
                let resolved = resolve_caddy_placeholders(
                    template,
                    request_header,
                    Some(verified_client_ip),
                    "https",
                    request_vars,
                );
                request_vars.set(name.clone(), resolved.into_owned());
            }
            Ok(H3Plan::Continue)
        }
        HandlerConfig::Map(config) => {
            let plan = state
                .map_plan_for(config)
                .cloned()
                .ok_or((500, "Map Handler Was Not Prepared"))?;
            crate::server::apply_map(
                &plan,
                request_header,
                Some(verified_client_ip),
                "https",
                request_vars,
            );
            Ok(H3Plan::Continue)
        }
        HandlerConfig::LogAppend(config) => {
            request_vars.append_log_field(config.clone());
            Ok(H3Plan::Continue)
        }
        HandlerConfig::LogName { names } => {
            request_vars.set_log_names(names);
            Ok(H3Plan::Continue)
        }
        HandlerConfig::Rewrite {
            strip_prefix,
            strip_suffix,
            replace,
            regex,
            regex_replace,
            method,
        } => {
            // 🔤 Same setter as H1/H2, upper-cased after the template is
            // resolved: a method is case-sensitive on the wire, so `method
            // post` has to reach the upstream as `POST`.
            if let Some(template) = method {
                let verified = template.contains('{').then_some(verified_client_ip);
                let resolved = resolve_caddy_placeholders(
                    template,
                    request_header,
                    verified,
                    "https",
                    request_vars,
                );
                request_header.set_method(
                    http::Method::from_bytes(resolved.to_ascii_uppercase().as_bytes())
                        .map_err(|_| (500, "Rewritten Method Is Not A Method"))?,
                );
            }
            // 🧭 A rewrite target is a template, and it has to be resolved on
            // this transport too. `try_files` and `php_fastcgi` both rewrite to
            // `{http.matchers.file.relative}`, and operators write `{host}` and
            // friends; H1/H2 has resolved these since the handler was written.
            //
            // 🤡 Until 2026-08-11 this arm passed the template through
            // verbatim, so HTTP/3 rewrote the URI to the literal text
            // `{http.matchers.file.relative}` and the file server behind it
            // answered 404 for every request — the whole single-page
            // application pattern, silent, and only over HTTP/3.
            //
            // 🤡 Until #278 only `replace` was resolved, on both transports: a
            // `uri strip_prefix /api/{re.tenant.1}` compared against literal
            // braces, never matched, and forwarded the path untouched.
            let (resolved_prefix, resolved_suffix, resolved_replace, resolved_regex_replace) = {
                let operands = RewriteOperands {
                    req: request_header,
                    verified_client_ip: Some(verified_client_ip),
                    scheme: "https",
                    vars: request_vars,
                };
                (
                    operands.resolve(strip_prefix.as_deref()),
                    operands.resolve(strip_suffix.as_deref()),
                    operands.resolve(replace.as_deref()),
                    operands.resolve(regex_replace.as_deref()),
                )
            };
            *effective_uri = state
                .rewrite_request_uri(
                    route_index,
                    error_scope.map(|scope| scope.route),
                    effective_uri,
                    resolved_prefix.as_deref(),
                    resolved_suffix.as_deref(),
                    resolved_replace.as_deref(),
                    regex.as_deref(),
                    resolved_regex_replace.as_deref(),
                )
                .map_err(|_| (500, "Rewrite Failed"))?;
            request_header
                .set_raw_path(effective_uri.as_bytes())
                .map_err(|_| (500, "Rewrite Failed"))?;
            Ok(H3Plan::Continue)
        }
        HandlerConfig::Cors {
            allowed_origins,
            allowed_methods,
            allowed_headers,
            exposed_headers,
            allow_credentials,
            max_age,
        } => match evaluate_cors(
            &request_header.method,
            &request_header.headers,
            allowed_origins,
            allowed_methods,
            allowed_headers,
            exposed_headers,
            *allow_credentials,
            *max_age,
        ) {
            CorsDecision::PassThrough => Ok(H3Plan::Continue),
            CorsDecision::Continue(policy) => {
                response_policy.merge(policy);
                Ok(H3Plan::Continue)
            }
            CorsDecision::Respond {
                status,
                body,
                headers,
            } => {
                response_policy.merge(headers);
                Ok(H3Plan::Respond(H3ImmediateResponse {
                    status,
                    body: body.to_string(),
                    headers: Vec::new(),
                }))
            }
        },
        HandlerConfig::BasicAuth { realm, credentials } => {
            if pingclair_core::server::verify_basic_auth_async(&request_header.headers, credentials)
                .await
            {
                Ok(H3Plan::Continue)
            } else {
                Ok(H3Plan::Respond(H3ImmediateResponse {
                    status: 401,
                    body: "Unauthorized".to_string(),
                    headers: vec![(
                        "www-authenticate".to_string(),
                        pingclair_core::server::basic_auth_challenge(realm),
                    )],
                }))
            }
        }
        HandlerConfig::Jwt(jwt) => {
            match state
                .jwt_plan_for(jwt)
                .map(|plan| plan.verify_request(&request_header.headers))
            {
                Some(Ok(claims)) => {
                    request_vars.set_auth_claims(claims);
                    if response_policy.has_deferred_auth() {
                        response_policy.refresh_auth_placeholders(&|template| {
                            resolve_caddy_placeholders(
                                template,
                                request_header,
                                Some(verified_client_ip),
                                "https",
                                request_vars,
                            )
                            .into_owned()
                        });
                    }
                    Ok(H3Plan::Continue)
                }
                Some(Err(rejection)) => Ok(H3Plan::Respond(H3ImmediateResponse {
                    status: 401,
                    body: "Unauthorized".to_string(),
                    headers: vec![(
                        "www-authenticate".to_string(),
                        rejection.www_authenticate.to_string(),
                    )],
                })),
                None => {
                    tracing::error!(
                        "🚫 jwt handler missing precompiled ProxyState plan on H3; failing closed with 401"
                    );
                    Ok(H3Plan::Respond(H3ImmediateResponse {
                        status: 401,
                        body: "Unauthorized".to_string(),
                        headers: vec![("www-authenticate".to_string(), "Bearer".to_string())],
                    }))
                }
            }
        }
        HandlerConfig::Trace(trace) => {
            request_vars.arm_trace(trace);
            Ok(H3Plan::Continue)
        }
        HandlerConfig::ResponseReplace(config) => {
            if let Some(plan) = state.response_replace_plan_for(config) {
                request_vars.arm_response_replace(Arc::clone(plan));
            }
            Ok(H3Plan::Continue)
        }
        HandlerConfig::ResponseStatusReplace(config) => {
            if let Some(plan) = state.status_replace_plan_for(config) {
                request_vars.arm_status_replace(Arc::clone(plan));
            }
            Ok(H3Plan::Continue)
        }
        HandlerConfig::AccessControl(_) | HandlerConfig::RateLimit { .. } => {
            // 🛡️🚦 Hoisted into `ProxyState` and enforced in `handle_request_inner`
            // via `allows_access` / `charge_rate_limits` before handler dispatch,
            // matching `server.rs` (`request_filter`).
            Ok(H3Plan::Continue)
        }
        HandlerConfig::HandleErrors { .. } => Ok(H3Plan::Continue),
        HandlerConfig::Respond {
            status,
            body,
            headers,
        } => {
            // 🏷️ The body is a template exactly as it is for H1/H2: `respond
            // "hello {host}"` expands placeholders from the same request.
            // Until 2026-08-07 HTTP/3 wrote the raw text while H1/H2
            // resolved it, so a site served `path={path}` over HTTP/3 and
            // the value over HTTP/1 and HTTP/2.
            let body = body.as_ref().map(|raw| {
                let verified = raw.needs_resolution().then_some(verified_client_ip);
                resolve_caddy_placeholders(raw, request_header, verified, "https", request_vars)
                    .into_owned()
            });
            Ok(H3Plan::Terminal(H3Terminal::Respond {
                status: crate::http_policy::respond_status(
                    *status,
                    error_scope.map(|scope| scope.status),
                ),
                body,
                headers: default_local_headers(headers.clone()),
            }))
        }
        // 🚨 A static error answers with its status and message on HTTP/3
        // exactly as on H1/H2 — same default body, same placeholder rules —
        // but only after the matching error routes have had their say.
        HandlerConfig::Error { status, message } => {
            // 🚨 The `{err.*}` values are published before the routes run, the
            // same as on H1/H2 — an error page that names the status on one
            // transport and not the other is exactly the parity gap this crate
            // keeps having to close.
            if error_scope.is_none() {
                let resolved = message.as_ref().map(|text| {
                    let verified = text.needs_resolution().then_some(verified_client_ip);
                    resolve_caddy_placeholders(
                        text,
                        request_header,
                        verified,
                        "https",
                        request_vars,
                    )
                    .into_owned()
                });
                request_vars.set_error(*status, resolved.as_deref());
            }
            let default_message = pingclair_core::config::ConfigText::literal(
                http::StatusCode::from_u16(*status)
                    .ok()
                    .and_then(|code| code.canonical_reason())
                    .unwrap_or(""),
            );
            let raw = message.as_ref().unwrap_or(&default_message);
            let verified = raw.needs_resolution().then_some(verified_client_ip);
            let body = Some(
                resolve_caddy_placeholders(raw, request_header, verified, "https", request_vars)
                    .into_owned(),
            );
            // 🚫 Inside an error route a second raise responds directly —
            // routing it again is the infinite recursion this guard stops.
            if error_scope.is_none() {
                request_vars.clear_response_replacements();
                for (index, route) in state.config.error_routes.iter().enumerate() {
                    if !route.matches(*status) {
                        continue;
                    }
                    let Some(prepared) = state.error_routes.get(index) else {
                        continue;
                    };
                    let plan = plan_h3_handler_with_connector(
                        &prepared.pipeline,
                        state,
                        connector,
                        route_index,
                        request_header,
                        effective_uri,
                        response_policy,
                        verified_client_ip,
                        addresses,
                        downstream_proxy,
                        Some(&prepared.precompile),
                        Some(crate::error_routes::ErrorScope {
                            route: index,
                            status: *status,
                        }),
                        request_vars,
                        response_handlers,
                        body_plan,
                    )
                    .await?;
                    return Ok(match plan {
                        H3Plan::Continue => H3Plan::Terminal(H3Terminal::Respond {
                            status: *status,
                            body: body.clone(),
                            headers: default_local_headers(BTreeMap::new()),
                        }),
                        // 🚨 A `file_server` anywhere in the error route serves
                        // that route's page, with the raised status — the
                        // same choice the H1/H2 path makes from `error_scope`.
                        H3Plan::Terminal(H3Terminal::FileServer { .. }) => {
                            H3Plan::Terminal(H3Terminal::FileServer {
                                error: Some(crate::error_routes::ErrorScope {
                                    route: index,
                                    status: *status,
                                }),
                            })
                        }
                        completed => completed,
                    });
                }
            }
            Ok(H3Plan::Terminal(H3Terminal::Respond {
                status: *status,
                body,
                headers: default_local_headers(BTreeMap::new()),
            }))
        }
        // 🧭 Resolved here rather than at send time so H3 and H1/H2 expand the
        // same templates from the same request; a redirect that only works on
        // one transport is the parity gap this crate keeps having to fix.
        HandlerConfig::Redirect { to, code } => Ok(H3Plan::Terminal(H3Terminal::Redirect {
            // 🚀 An HTTP/3 request always arrived over TLS, so the scheme is a
            // constant here rather than something to thread through.
            to: resolve_caddy_placeholders(
                to,
                request_header,
                Some(verified_client_ip),
                "https",
                request_vars,
            )
            .into_owned(),
            code: *code,
        })),
        HandlerConfig::Templates { root } => {
            // 🧭 Only files that actually contain template syntax are
            // intercepted; everything else falls through to FileServer.
            let root = root.clone().unwrap_or_else(|| ".".to_string());
            let relative = effective_uri.split('?').next().unwrap_or("/");
            // 🔤 The same helper the H1/H2 path uses, so both transports decode
            // and confine identically — this pair is exactly where "fixed it, but
            // only on one protocol" happens.
            let Some(mut file_path) =
                pingclair_core::percent::resolve_under_root(std::path::Path::new(&root), relative)
            else {
                return Ok(H3Plan::Continue);
            };
            if file_path.is_dir() {
                file_path = file_path.join("index.html");
            }
            let is_template = std::fs::read_to_string(&file_path)
                .map(|source| source.contains("{{"))
                .unwrap_or(false);
            if is_template {
                Ok(H3Plan::Terminal(H3Terminal::Templates { root: Some(root) }))
            } else {
                Ok(H3Plan::Continue)
            }
        }
        HandlerConfig::FileServer { .. } => {
            Ok(H3Plan::Terminal(H3Terminal::FileServer { error: None }))
        }
        HandlerConfig::ReverseProxy(config) if config.fastcgi.is_some() => {
            Ok(H3Plan::Terminal(H3Terminal::FastCgi))
        }
        HandlerConfig::ReverseProxy(config) => {
            if config.subrequest.is_some() {
                let prepared = state
                    .prepared_reverse_proxy_subrequest(route_index, config)
                    .ok_or((500, "Subrequest Plan Was Not Prepared"))?;
                plan_h3_subrequest(
                    &prepared,
                    connector,
                    request_header,
                    verified_client_ip,
                    request_vars,
                    downstream_proxy,
                )
                .await
            } else {
                let proxy_index = state
                    .proxy_index_for(config)
                    .ok_or((500, "Reverse Proxy Was Not Prepared"))?;
                Ok(H3Plan::Terminal(H3Terminal::ReverseProxy { proxy_index }))
            }
        }
        // 🗂️ Parity with H1/H2 comes from sharing the resolver, not from
        // reproducing its rules here. This arm used to answer 501, which was
        // defensible while only JSON could reach the handler and indefensible
        // the moment a Pingclairfile could: the same site would then serve a
        // single-page application over HTTP/2 and refuse it over HTTP/3,
        // depending on nothing the operator wrote.
        HandlerConfig::TryFiles {
            files,
            root,
            fallback,
        } => match h3_resolve_try_files(
            files,
            root.as_deref(),
            request_header,
            effective_uri,
            addresses,
            request_vars,
        ) {
            Some(target) => {
                *effective_uri =
                    rewrite_uri(effective_uri, None, None, Some(target.as_str()), None, None);
                request_header
                    .set_raw_path(effective_uri.as_bytes())
                    .map_err(|_| (500, "Rewrite Failed"))?;
                Ok(H3Plan::Continue)
            }
            None => match fallback {
                Some(fallback) => {
                    let fallback_precompile = precompile.and_then(|node| node.children.first());
                    plan_h3_handler_with_connector(
                        fallback,
                        state,
                        connector,
                        route_index,
                        request_header,
                        effective_uri,
                        response_policy,
                        verified_client_ip,
                        addresses,
                        downstream_proxy,
                        fallback_precompile,
                        error_scope,
                        request_vars,
                        response_handlers,
                        body_plan,
                    )
                    .await
                }
                None => Ok(H3Plan::Continue),
            },
        },
        // 🚫 Unreachable: startup refuses a configuration carrying an ACME
        // server. Answered rather than ignored so loosening that refusal
        // without finishing this shows up as a status, not as a fall-through.
        HandlerConfig::AcmeServer(_) => Err((501, "ACME Server Not Implemented")),
    }
}

/// 🧪 Plans non-subrequest handlers without constructing an unused connector.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn plan_h3_handler(
    handler: &HandlerConfig,
    state: &ProxyState,
    route_index: usize,
    request_header: &mut RequestHeader,
    effective_uri: &mut String,
    response_policy: &mut ResponseHeaderPolicy,
    verified_client_ip: &str,
    precompile: Option<&MatcherPrecompile>,
    // 🚨 The error route this plan is running inside, if any (#245).
    error_scope: Option<crate::error_routes::ErrorScope>,
    request_vars: &mut crate::http_policy::RequestVars,
    response_handlers: &mut Option<Vec<pingclair_core::config::ResponseHandlerConfig>>,
    // 📥 What this request's `request_body` handlers decided, if any ran.
    body_plan: &mut RequestBodyPlan,
) -> Result<H3Plan, HandlerError> {
    plan_h3_handler_with_connector(
        handler,
        state,
        None,
        route_index,
        request_header,
        effective_uri,
        response_policy,
        verified_client_ip,
        // 🧪 Unit tests plan handlers with no connection, so the one address
        // they name stands for both.
        {
            let address = verified_client_ip.parse().ok();
            RequestAddresses {
                client_ip: address,
                remote_ip: address,
            }
        },
        None,
        precompile,
        error_scope,
        request_vars,
        response_handlers,
        body_plan,
    )
    .await
}

/// 📥 What the `request_body` handlers that actually ran decided for one
/// request.
///
/// One value rather than four threaded parameters: the handlers are walked
/// recursively, so each field is "whichever matching block ran last wins", and
/// keeping them together is what makes that order visible. `None` everywhere
/// means no `request_body` handler ran, which is the common case and leaves the
/// site's `limits` in charge.
#[derive(Default)]
struct RequestBodyPlan {
    /// Per-request override of the site's `client_max_body_size`.
    limit: Option<u64>,
    /// Deadline for reading the body. Honoured on the H3 path as the body-read
    /// timeout, which is the transport's only place a deadline can land —
    /// QUIC has no socket write deadline for `write_timeout` to set.
    read_timeout_ms: Option<u64>,
    /// Deadline for writing the response. Accepted and carried, so the plan is
    /// the whole decision, but H3 has no per-stream write deadline to arm.
    write_timeout_ms: Option<u64>,
    /// Replacement body template, unresolved because placeholders need the
    /// request vars to be final.
    set_template: Option<String>,
}

/// 🛑 Waits for an explicit abort while allowing normal sender cleanup to finish.
async fn wait_for_request_cancellation(cancel_rx: &mut watch::Receiver<bool>) {
    loop {
        if *cancel_rx.borrow() {
            return;
        }
        if cancel_rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// 🧩 Runs one handler future until it finishes or its QUIC stream is abandoned.
async fn run_until_request_cancelled<T>(
    cancel_rx: &mut watch::Receiver<bool>,
    future: impl Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        _ = wait_for_request_cancellation(cancel_rx) => None,
        result = future => Some(result),
    }
}

/// 🌊 Routes one request and streams its response back to the event loop.
#[allow(clippy::too_many_arguments)]
async fn handle_request(
    proxy: Arc<PingclairProxy>,
    generation: Arc<crate::listener_generation::ListenerGeneration>,
    connector: Arc<pingora_core::connectors::http::Connector>,
    req: H3Request,
    remote_addr: SocketAddr,
    local_addr: SocketAddr,
    stream_id: u64,
    mut body_rx: mpsc::Receiver<Bytes>,
    resp_tx: RespSender,
    body_notify: Arc<Notify>,
    mut cancel_rx: watch::Receiver<bool>,
) {
    let request_started = Instant::now();
    let resp_tx = ResponseSink::new(resp_tx, request_started);
    let remote_ip = crate::server::canonical_client_ip(remote_addr.ip());
    // 🧭 The verified client identity is resolved inside the route handler
    // (where the header map exists); the access-log path below needs the same
    // answer rather than the raw QUIC peer.
    let mut verified_client_ip = remote_ip;
    let request_id = resolve_request_id(
        req.headers
            .iter()
            .find(|(name, _)| name.as_str() == "x-request-id")
            .and_then(|(_, value)| value.to_str().ok()),
    );
    let mut error_state = None;
    let mut matched_route = None;
    let mut response_policy = ResponseHeaderPolicy::default();
    let mut request_vars = crate::http_policy::RequestVars::default();
    let result = run_until_request_cancelled(
        &mut cancel_rx,
        Box::pin(handle_request_inner(
            &proxy,
            &generation,
            &connector,
            &req,
            remote_ip,
            remote_addr.port(),
            local_addr,
            stream_id,
            &mut verified_client_ip,
            &mut body_rx,
            &resp_tx,
            &body_notify,
            &request_id,
            &mut error_state,
            &mut matched_route,
            &mut response_policy,
            &mut request_vars,
        )),
    )
    .await;
    let body_drain_blocked = !body_rx.is_empty();
    drop(body_rx);
    if body_drain_blocked {
        // 🔔 An early response can drop a full body channel before consuming
        // it. Wake the event loop so it observes the closed receiver and
        // resumes discarding bytes instead of leaving the client flow-control
        // blocked forever.
        body_notify.notify_one();
    }
    // 🧾 Every outcome reaches the access log, which is the point: a request
    // that failed, or one the client abandoned, is exactly the one an operator
    // goes looking for afterwards.
    let error_text: Option<&str> = match result {
        Some(Err((_, msg))) if resp_tx.response_started() => {
            // 🔪 The response is already on the wire, so an error page can
            // only be appended to it — a second header block the client
            // never sees and a body glued onto the first one. Resetting is
            // the one truthful signal left.
            let _ = run_until_request_cancelled(
                &mut cancel_rx,
                send_reset(
                    &resp_tx,
                    stream_id,
                    quiche::h3::WireErrorCode::InternalError,
                ),
            )
            .await;
            Some(msg)
        }
        Some(Err((status, msg))) => {
            // 🧯 Applies the virtual host error policy only while the client
            // still owns the stream.
            let _ = run_until_request_cancelled(
                &mut cancel_rx,
                send_error_response(
                    &resp_tx,
                    stream_id,
                    status,
                    None,
                    error_state.as_deref(),
                    &response_policy,
                    &request_id,
                ),
            )
            .await;
            Some(msg)
        }
        Some(Ok(())) => None,
        // 🚪 `None` means the client went away mid-request. Nothing more can be
        // sent, but the attempt is still worth a record.
        None => Some("client cancelled the request"),
    };

    record_h3_request_metrics(
        &req,
        &resp_tx,
        request_started,
        matches!(&result, Some(Err(_))),
    );

    let needs_log_header = !request_vars.traces().is_empty()
        || error_state
            .as_ref()
            .is_some_and(|state| !state.log_targets().is_empty());
    let log_header = if needs_log_header {
        http::Method::from_bytes(req.method.as_bytes())
            .ok()
            .and_then(|method| h3_request_header(&req, method).ok())
    } else {
        None
    };
    let trace_snapshot = resp_tx.trace_snapshot();
    if !request_vars.traces().is_empty() {
        let (status, response_bytes, _) = resp_tx.observed();
        let host = authority_host(&req.authority);
        let fallback_headers = http::HeaderMap::new();
        let req_headers = log_header
            .as_ref()
            .map(|hdr| &hdr.headers)
            .unwrap_or(&fallback_headers);
        crate::trace_inspector::emit_trace_records(
            request_vars.traces(),
            &request_id,
            "HTTP/3",
            verified_client_ip,
            &req.method,
            host,
            &req.path,
            req_headers,
            trace_snapshot
                .as_ref()
                .and_then(|snap| snap.resp_headers.as_ref()),
            status,
            response_bytes,
            request_started.elapsed().as_secs_f64() * 1000.0,
            trace_snapshot
                .as_ref()
                .and_then(|snap| snap.req_body.as_ref()),
            trace_snapshot
                .as_ref()
                .and_then(|snap| snap.resp_body.as_ref()),
        );
    }
    if let Some(state) = error_state.as_ref() {
        write_h3_access_log(
            state,
            &req,
            &request_id,
            verified_client_ip,
            matched_route,
            &resp_tx,
            request_started,
            error_text,
            &request_vars,
            log_header.as_ref(),
            trace_snapshot
                .as_ref()
                .and_then(|snap| snap.resp_headers.as_ref()),
        );
    }
}

/// 📊 Records the same request family H1/H2 records.
///
/// The H3 path used to log an access record but leave Prometheus unaware of
/// the request, so a deployment serving mostly H3 showed almost no request
/// rate, latency or error series. The labels and host policy are the shared
/// ones; only the collection point differs.
fn record_h3_request_metrics(
    req: &H3Request,
    sink: &ResponseSink,
    request_started: Instant,
    errored: bool,
) {
    if !crate::metrics::enabled() {
        return;
    }
    let (status, bytes, _) = sink.observed();
    let status = status.to_string();
    let capped_host = crate::metrics::host_label(authority_host(&req.authority));
    let method = pingclair_core::server::metric_method_str(&req.method);
    let labels = [method, status.as_str(), capped_host.as_ref()];
    crate::metrics::REQUESTS_TOTAL
        .with_label_values(&labels)
        .inc();
    crate::metrics::REQUEST_DURATION_SECONDS
        .with_label_values(&labels)
        .observe(request_started.elapsed().as_secs_f64());
    crate::metrics::RESPONSE_SIZE_BYTES
        .with_label_values(&labels)
        .observe(bytes as f64);
    let request_size = req
        .headers
        .iter()
        .find(|(name, _)| *name == http::header::CONTENT_LENGTH)
        .and_then(|(_, value)| value.to_str().ok())
        .and_then(|value| value.parse::<f64>().ok())
        .unwrap_or(0.0);
    crate::metrics::REQUEST_SIZE_BYTES
        .with_label_values(&labels)
        .observe(request_size);
    if errored {
        crate::metrics::REQUEST_ERRORS_TOTAL
            .with_label_values(&[method, capped_host.as_ref()])
            .inc();
    }
}

/// 🧾 Writes one HTTP/3 access record to the destinations this host selects.
///
/// The record is built from the same [`pingclair_runtime::access_log::AccessEntry`] the
/// H1/H2 path uses and goes through the same [`pingclair_runtime::access_log::LogTargets`],
/// so `hostnames` and the record's shape cannot drift between transports —
/// which is the failure mode this project keeps hitting whenever the two
/// transports grow their own answer to the same question.
#[allow(clippy::too_many_arguments)]
fn write_h3_access_log(
    state: &ProxyState,
    req: &H3Request,
    request_id: &str,
    client_ip: IpAddr,
    matched_route: Option<usize>,
    sink: &ResponseSink,
    request_started: Instant,
    error: Option<&str>,
    request_vars: &crate::http_policy::RequestVars,
    request_header: Option<&RequestHeader>,
    captured_response_headers: Option<&http::HeaderMap>,
) {
    let host = authority_host(&req.authority);
    let log_names = request_vars.log_names();
    let destinations: Vec<_> = if log_names.is_empty() {
        state.log_targets().select(host).collect()
    } else {
        state.log_targets().select_named(log_names).collect()
    };
    if destinations.is_empty() {
        return;
    }

    let (status, body_bytes, ttfb_ms) = sink.observed();
    // 🙈 The target can carry a credential in its query string, and `Referer`
    // carries the *previous* page's URL, so it can leak a token this request
    // never contained. Both go through the same redaction the H1/H2 record uses.
    let logged_path = pingclair_runtime::redaction::redact_target(&req.path);
    let header = |wanted: &str| {
        req.headers
            .iter()
            .find(|(name, _)| name.as_str().eq_ignore_ascii_case(wanted))
            .map(|(_, value)| value.to_str().unwrap_or(""))
            .unwrap_or("")
    };
    let redacted_referer = pingclair_runtime::redaction::redact_referer(header("referer"));
    let mut extra = Vec::new();
    let verified_ip = client_ip.to_string();
    for append in request_vars.log_appends() {
        let value = if append.value.starts_with('{')
            && append.value.ends_with('}')
            && append.value.matches('{').count() == 1
        {
            request_header
                .map(|request_header| {
                    resolve_caddy_placeholders(
                        &pingclair_core::config::ConfigText::from(append.value.clone()),
                        request_header,
                        Some(verified_ip.as_str()),
                        "https",
                        request_vars,
                    )
                    .into_owned()
                })
                .unwrap_or_else(|| append.value.clone())
        } else {
            request_vars
                .get(&append.value)
                .map(str::to_owned)
                .unwrap_or_else(|| append.value.clone())
        };
        extra.push((append.key.clone(), value));
    }
    let route = matched_route
        .and_then(|index| state.config.routes.get(index))
        .map(|route| route.path.as_str());

    let entry = pingclair_runtime::access_log::AccessEntry {
        // 🕰️ Both transports derive `ts` the same way from their own start
        // `Instant`, so the H3 record and the H1/H2 record place a request at the
        // same moment. A timestamp produced only on one of them would be the
        // parity gap this field exists to close.
        started_unix: pingclair_runtime::access_log::unix_started_at(request_started),
        request_id,
        method: &req.method,
        host,
        path: logged_path.as_ref(),
        status,
        bytes: body_bytes,
        // ⏱️ Fractional milliseconds, as on H1/H2: whole milliseconds round
        // every fast response to `0` (#160).
        duration_ms: request_started.elapsed().as_secs_f64() * 1000.0,
        ttfb_ms,
        client_ip,
        route,
        // 🧭 The upstream a request reached is not published out of the H3
        // handler yet, so this field is absent rather than wrong.
        upstream: None,
        user_agent: header("user-agent"),
        referer: redacted_referer.as_ref(),
        protocol: "HTTP/3",
        error,
        extra: &extra,
        request_headers: request_header
            .map(|hdr| pingclair_runtime::access_log::LogHeaders::new(&hdr.headers)),
        response_headers: captured_response_headers
            .map(pingclair_runtime::access_log::LogHeaders::new),
        tls_version: None,
        tls_cipher: None,
    };

    for destination in destinations {
        destination.log(&entry);
    }
}

/// 🧯 Carries an HTTP failure to the wrapper before response bytes are queued.
type HandlerError = (u16, &'static str);

/// 🧭 Sends the answer this hop gives itself, with `Allow` and an empty body.
///
/// `state` is the matched site, or `None` for a `CONNECT` whose authority
/// named no site; the response policy then has no site headers to add.
async fn send_local_hop_answer(
    resp_tx: &ResponseSink,
    stream_id: u64,
    answer: crate::http_policy::LocalHopAnswer,
    response_policy: &ResponseHeaderPolicy,
    request_id: &str,
    state: Option<&ProxyState>,
) {
    let mut headers = vec![
        quiche::h3::Header::new(b":status", answer.status().to_string().as_bytes()),
        quiche::h3::Header::new(b"allow", crate::http_policy::ALLOWED_METHODS.as_bytes()),
        quiche::h3::Header::new(b"content-length", b"0"),
    ];
    apply_h3_response_policy(&mut headers, response_policy, request_id, state);
    send_headers(resp_tx, stream_id, headers, true).await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_request_inner(
    proxy: &PingclairProxy,
    generation: &crate::listener_generation::ListenerGeneration,
    connector: &pingora_core::connectors::http::Connector,
    req: &H3Request,
    peer_ip: IpAddr,
    peer_port: u16,
    local_addr: SocketAddr,
    stream_id: u64,
    verified_client_ip_out: &mut IpAddr,
    body_rx: &mut mpsc::Receiver<Bytes>,
    resp_tx: &ResponseSink,
    body_notify: &Arc<Notify>,
    request_id: &str,
    error_state: &mut Option<Arc<ProxyState>>,
    // 🧭 The matched route, published so the access log can name it the way the
    // H1/H2 record does. Stays `None` when nothing matched.
    matched_route: &mut Option<usize>,
    response_policy: &mut ResponseHeaderPolicy,
    request_vars: &mut crate::http_policy::RequestVars,
) -> Result<(), HandlerError> {
    let request_started = Instant::now();
    // 🧭 Builds one Pingora header map for routing and placeholder resolution.
    let method =
        http::Method::from_bytes(req.method.as_bytes()).map_err(|_| (400, "Bad Request"))?;
    let path_only = req.path.split('?').next().unwrap_or("/");

    let mut header = h3_request_header(req, method.clone())?;

    // 🛡️ QUIC uses the same trusted-proxy identity policy as H1 and H2.
    let peer_address = peer_ip;
    let verified_client_ip = proxy.verified_client_ip(peer_address, &header.headers);
    *verified_client_ip_out = verified_client_ip;
    let verified_client_ip_text = verified_client_ip.to_string();
    // 🌐 QUIC has no PROXY-protocol ingress, so the connection's peer is
    // always the `remote_ip` address.
    let addresses = RequestAddresses {
        client_ip: Some(verified_client_ip),
        remote_ip: Some(peer_address),
    };

    // 🔤 Canonical once, then used for the virtual-host map, the route matchers
    // and the access log alike — the three had to agree and only the first was
    // ever normalised.
    let host_bare = crate::http_policy::request_host(&req.authority).into_owned();

    // 🧭 Routes through the shared matcher used by the H1 and H2 path. The
    // state is resolved by host first so site-level `vars` rules can run
    // before route matching, exactly as they do on H1/H2.
    // 🔌 `{remote_host}` and friends name the QUIC peer, as on H1/H2.
    request_vars.set_remote(std::net::SocketAddr::new(peer_address, peer_port));
    let (state, route_index) = {
        let Some(state) = generation.routes().get(&host_bare) else {
            // 🔌 A `CONNECT` naming no site gets the same refusal as on a
            // matched one, as on H1/H2, rather than a 404 that differs by
            // transport.
            if method == http::Method::CONNECT
                && let Some(answer) =
                    crate::http_policy::local_hop_answer(&method, &req.authority, &header.headers)
            {
                send_local_hop_answer(
                    resp_tx,
                    stream_id,
                    answer,
                    response_policy,
                    request_id,
                    None,
                )
                .await;
                return Ok(());
            }
            return Err((404, "No Matching Virtual Host"));
        };
        // 🧾 The selected virtual host's decoded field bounds are enforced
        // here, before any matcher runs, exactly where H1/H2 enforces them
        // (`early_request_filter`). An oversized section is then refused on
        // its own terms instead of as a 404 from a path it never got to
        // match, and site variables and matchers never run on headers that
        // were already refused (#229).
        //
        // 📌 quiche was given a looser section limit (`QuicServer::run`), so
        // an oversized section reaches this check and is refused on this
        // stream alone, instead of quiche closing the connection with
        // H3_EXCESSIVE_LOAD and failing every other request on it.
        // 🧾 Pseudo-headers are head bytes the field iterator never sees:
        // `:method`, `:path` and `:authority` count toward the budget the same
        // way the HTTP/1 request line does, with the version token the line
        // would have carried. Without them a 256 KiB `:path` was admitted with
        // `200` exactly as its HTTP/1 twin was (#326).
        let head = req.method.len() + 1 + req.path.len() + 1 + "HTTP/3".len() + req.authority.len();
        if let Some(breach) = crate::header_limits::check(
            &state.config.limits,
            head,
            req.headers.len(),
            req.headers
                .iter()
                .map(|(name, value)| (name.as_str(), value.len())),
        ) {
            // 🔎 RFC 6585 §5: name the one field at fault. A refusal before
            // routing never enters `handle_errors` on any transport (#288);
            // `send_error_response` still applies a configured
            // `error_page 431`, exactly as H1/H2 do.
            // 🧾 The same record the H1/H2 refusal writes: this path builds
            // the 431 itself, and before the record existed a QUIC refusal
            // left nothing in the log at all (#308).
            crate::header_limits::log_refusal("h3", breach.status(), breach.detail().as_deref());
            send_error_response(
                resp_tx,
                stream_id,
                breach.status(),
                breach.detail().as_deref(),
                Some(&state),
                response_policy,
                request_id,
            )
            .await;
            return Ok(());
        }
        state.init_request_geoip2(request_vars, peer_address, verified_client_ip);
        for (index, rule) in state.config.vars_routes.iter().enumerate() {
            let compiled = state.vars_precompiles.get(index).and_then(Option::as_ref);
            let matches = match compiled {
                Some(compiled) => {
                    let mut request = MatcherRequest {
                        path: path_only,
                        method: req.method.as_str(),
                        headers: &header.headers,
                        host: &host_bare,
                        addresses,
                        protocol: "https",
                        vars: Some(request_vars.values_mut()),
                        auth_claims: None,
                    };
                    evaluate(compiled, &mut request)
                }
                None => true,
            };
            if matches {
                for (name, template) in &rule.values {
                    let resolved = resolve_caddy_placeholders(
                        template,
                        &header,
                        Some(&verified_client_ip_text),
                        "https",
                        request_vars,
                    );
                    request_vars.set(name.clone(), resolved.into_owned());
                }
            }
        }
        let route_index = state
            .router
            .match_normalized_request(
                path_only,
                req.method.as_str(),
                &header.headers,
                &host_bare,
                addresses,
                "https",
                Some(request_vars.values_mut()),
            )
            .map(|route| route.index);
        (state, route_index)
    };
    // 🧭 The same hop decision H1/H2 makes once the virtual host is known —
    // `CONNECT` and `TRACE` refused, a spent `OPTIONS` (RFC 9110 §7.6.2)
    // answered here.
    if let Some(answer) =
        crate::http_policy::local_hop_answer(&method, &req.authority, &header.headers)
    {
        send_local_hop_answer(
            resp_tx,
            stream_id,
            answer,
            response_policy,
            request_id,
            Some(&state),
        )
        .await;
        *error_state = Some(state);
        return Ok(());
    }
    let Some(route_index) = route_index else {
        *error_state = Some(state);
        return Err((404, "No Matching Route"));
    };
    *error_state = Some(Arc::clone(&state));
    *matched_route = Some(route_index);
    let handler = &state
        .config
        .routes
        .get(route_index)
        .ok_or((500, "Missing Route Handler"))?
        .handler;

    // 🚫 Rejects advertised request trailers before a handler can consume an incomplete message.
    if header.headers.contains_key("trailer") {
        return Err((501, "Request Trailers Not Supported"));
    }

    // 📦 Rejects declared oversized bodies before opening an upstream connection.
    // 📥 A route can raise this for itself with `request_body`, and that
    // handler has not run yet — planning happens below. So the early rejection
    // uses the widest limit this route could grant, precomputed at load; the
    // exact per-request limit is applied to `body_limit` once planning is
    // done, and it is what the streaming checks enforce. Same reasoning, same
    // precomputed value, as the H1/H2 path.
    let site_body_limit = state.config.client_max_body_size;
    let mut raised = None;
    let declared_limit = match state.route_body_ceiling(route_index) {
        Some(ceiling) if ceiling > site_body_limit => ceiling,
        Some(0) => 0,
        _ => site_body_limit,
    };
    if declared_limit > 0
        && let Some(content_length) = header
            .headers
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
        && content_length > declared_limit
    {
        // 🚨 A `handle_errors` route that answers 413 renders it, as on
        // H1/H2; without one the site's error page answers as before. The
        // rest of the route then does not run: no guard, no handler, and the
        // body is never read.
        if !state.has_error_route_for(413) {
            return Err((413, "Request Entity Too Large"));
        }
        raised = Some(413);
    }

    // 🛡️ HTTP/3 enforces the same compiled access policy before authentication
    // or dispatch, re-checking each guard's element matcher exactly as H1/H2
    // does (issue #314).
    if raised.is_none() {
        let access = {
            let mut guard_request = MatcherRequest {
                path: path_only,
                method: req.method.as_str(),
                headers: &header.headers,
                host: &host_bare,
                addresses,
                protocol: "https",
                vars: Some(request_vars.values_mut()),
                auth_claims: None,
            };
            state.allows_access(route_index, &verified_client_ip_text, &mut guard_request)
        };
        match access {
            Ok(true) => {}
            Ok(false) => return Err((403, "Forbidden")),
            // 🚨 A `=code` fallback in a guard matcher raises its status like
            // any other early rejection, so the error routes can answer it.
            Err(code) => raised = Some(code),
        }
    }

    // 🚦 HTTP/3 charges the same exact limiters and identity source as H1 and
    // H2, and only for the guards whose matchers accept the request.
    if raised.is_none() {
        let charged = {
            let mut guard_request = MatcherRequest {
                path: path_only,
                method: req.method.as_str(),
                headers: &header.headers,
                host: &host_bare,
                addresses,
                protocol: "https",
                vars: Some(request_vars.values_mut()),
                auth_claims: None,
            };
            state.charge_rate_limits(route_index, &verified_client_ip_text, &mut guard_request)
        };
        match charged {
            Ok(verdict) => {
                for (name, value) in verdict.headers {
                    response_policy.set(name, value);
                }
                if verdict.reject {
                    // 🚫 Raised like any other early rejection so the answer
                    // carries a body that explains it (RFC 6585 §4) or the
                    // site's configured error page. The `Retry-After` and
                    // `RateLimit` fields set above live in the response policy,
                    // which the error path applies.
                    return Err((429, "Too Many Requests"));
                }
            }
            Err(code) => raised = Some(code),
        }
    }

    let mut effective_uri = req.path.clone();
    let route_precompile = state
        .router
        .compiled_route(route_index)
        .map(|route| &route.matcher_precompile);
    let mut response_handlers = None;
    let mut body_plan = RequestBodyPlan::default();
    let downstream_proxy = crate::outbound_proxy_protocol::OutboundProxyEndpoints::resolve(
        Some(SocketAddr::new(peer_ip, peer_port)),
        Some(local_addr),
    );
    let plan = match raised {
        Some(status) => {
            h3_raise_status(
                status,
                &state,
                Some(connector),
                route_index,
                &mut header,
                &mut effective_uri,
                response_policy,
                &verified_client_ip_text,
                addresses,
                Some(downstream_proxy),
                None,
                request_vars,
                &mut response_handlers,
            )
            .await?
        }
        None => {
            plan_h3_handler_with_connector(
                handler,
                &state,
                Some(connector),
                route_index,
                &mut header,
                &mut effective_uri,
                response_policy,
                &verified_client_ip_text,
                addresses,
                Some(downstream_proxy),
                route_precompile,
                None,
                request_vars,
                &mut response_handlers,
                &mut body_plan,
            )
            .await?
        }
    };

    // 📥 Planning is done, so whichever `request_body` handler actually ran
    // has had its say. Everything that reads the body from here on uses these.
    let body_limit = body_plan.limit.unwrap_or(site_body_limit);
    //
    // ⏱️ With nothing configured, a body that stops arriving still gets let go
    // of, as on HTTP/1 and HTTP/2; see `body_timeout`. An immediate-flush
    // proxy route is a long connection there and keeps no default here either,
    // because its client may be quiet on purpose.
    let long_connection = proxy
        .get_proxy_config(&state, route_index)
        .is_some_and(|config| crate::server::wants_immediate_flush(config.flush_interval));
    let body_timeout_ms = body_plan
        .read_timeout_ms
        .or(state.config.limits.body_timeout_ms)
        .or((!long_connection)
            .then_some(crate::body_timeout::DEFAULT_BODY_TIMEOUT.as_millis() as u64));

    // 🧾 A `request_body { set … }` handler replaces the body, so the rest of
    // this function reads from a channel that yields the configured string
    // instead of the connection's bytes. Swapping the *source* here — rather
    // than teaching each consumer about a replacement — is what keeps the
    // streaming property: every consumer downstream still pulls from a bounded
    // channel, the replacement is one small configured string, and the only
    // price is that the client's own bytes are never read.
    //
    // 📌 Not reading them is deliberate, and is the one place this differs from
    // Caddy: Caddy discards up to 256 KiB of the original body after the
    // response and then closes the connection. QUIC flow control makes the same
    // thing happen here for free — the body channel fills, the event loop stops
    // draining quiche, and the peer is pushed back on.
    let mut replacement_rx = None;
    let mut replacement_len = None;
    let route_trace_max = request_vars
        .traces()
        .iter()
        .map(|spec| spec.body_bytes)
        .max()
        .unwrap_or(0);
    let err_trace_max =
        crate::trace_inspector::max_trace_body_in_error_routes(&state.config.error_routes);
    let trace_max_body = route_trace_max.max(err_trace_max);
    let capture_response_headers =
        !request_vars.traces().is_empty() || state.log_targets().wants_response_headers();
    if capture_response_headers || trace_max_body > 0 {
        resp_tx.enable_trace(capture_response_headers, trace_max_body);
    }
    if let Some(template) = body_plan.set_template.as_deref() {
        let resolved = resolve_caddy_placeholders(
            template,
            &header,
            Some(&verified_client_ip_text),
            "https",
            request_vars,
        );
        // 🧾 The replacement body is what reaches the upstream, so its length
        // is the upstream `Content-Length`. The original request header still
        // names the client's body; using that number here made H3 truncate the
        // replacement at the client's length, then reset the stream on the
        // resulting mismatch.
        replacement_len = Some(resolved.len() as u64);
        let (tx, rx) = mpsc::channel::<Bytes>(1);
        // 🔔 Capacity 1 holds exactly the one chunk, so this cannot block, and
        // dropping `tx` at the end of this scope closes the stream after it.
        let _ = tx.try_send(Bytes::from(resolved.into_owned()));
        replacement_rx = Some(rx);
    }
    let body_rx = match replacement_rx.as_mut() {
        Some(rx) => rx,
        None => body_rx,
    };

    let request_deadline = state
        .config
        .limits
        .request_timeout_ms
        .map(|value| request_started + Duration::from_millis(value));
    let handler = match plan {
        H3Plan::Terminal(handler) => handler,
        H3Plan::Respond(response) => {
            if trace_max_body > 0 {
                while let Ok(chunk) = body_rx.try_recv() {
                    body_notify.notify_one();
                    resp_tx.observe_request_body_chunk(&chunk);
                }
            }
            send_immediate_response(
                resp_tx,
                stream_id,
                response,
                response_policy,
                request_id,
                &state,
                &header,
                &effective_uri,
                &verified_client_ip_text,
                request_vars,
                response_handlers.as_deref(),
            )
            .await?;
            return Ok(());
        }
        H3Plan::Continue => return Err((501, "Handler Pipeline Produced No Response")),
        H3Plan::Abort => {
            // 🔪 The worker owns the connection, so the reset travels as an
            // event. Nothing is written before it, which is the point.
            send_reset(
                resp_tx,
                stream_id,
                quiche::h3::WireErrorCode::RequestCancelled,
            )
            .await;
            return Ok(());
        }
    };

    // 🚨 An error raised by now has not read the body, and must not: it was
    // refused for its size.
    let drained = if raised.is_none()
        && !matches!(
            &handler,
            H3Terminal::ReverseProxy { .. } | H3Terminal::FastCgi
        ) {
        drain_local_h3_body(
            body_rx,
            body_notify,
            body_limit,
            body_timeout_ms,
            state.config.limits.upload_bytes_per_sec,
            request_deadline,
            resp_tx,
        )
        .await
    } else {
        Ok(())
    };
    let mut download_pacer = state
        .config
        .limits
        .download_bytes_per_sec
        .map(StreamPacer::new);

    // 🚨 The terminal runs at most twice: once for the route, and once more
    // for the `handle_errors` route that answers an error it raised — a proxy
    // that could not reach its upstream, a body over its limit. The second
    // run is never routed again, which is the guard against an error route
    // that fails itself; it is answered the way any error is.
    let mut next = drained.map(|()| handler);
    let mut error_routed = raised.is_some();
    loop {
        let outcome = match next {
            Err(error) => Err(error),
            Ok(handler) => match handler {
                H3Terminal::Respond {
                    status,
                    body,
                    headers,
                } => {
                    let body = body.unwrap_or_default();
                    let mut hdrs = http::HeaderMap::new();
                    for (k, v) in &headers {
                        if let (Ok(name), Ok(value)) = (
                            http::header::HeaderName::from_bytes(k.as_bytes()),
                            http::HeaderValue::from_str(v),
                        ) {
                            hdrs.insert(name, value);
                        }
                    }
                    send_h3_local_response(
                        resp_tx,
                        stream_id,
                        &state,
                        &header,
                        &effective_uri,
                        &verified_client_ip_text,
                        request_vars,
                        response_handlers.as_deref(),
                        status,
                        hdrs,
                        H3LocalBody::Bytes(Bytes::from(body)),
                        response_policy,
                        request_id,
                        request_deadline,
                        &mut download_pacer,
                    )
                    .await
                }

                H3Terminal::Redirect { to, code } => 'redirect_err: {
                    let Some(value) = crate::http_policy::validated_redirect_location(&to) else {
                        tracing::warn!(
                            code,
                            "⚠️ H3 redirect target contained an invalid header value"
                        );
                        break 'redirect_err Err((500, "Invalid Redirect Location"));
                    };
                    let mut hdrs = http::HeaderMap::new();
                    hdrs.insert("location", value);
                    send_h3_local_response(
                        resp_tx,
                        stream_id,
                        &state,
                        &header,
                        &effective_uri,
                        &verified_client_ip_text,
                        request_vars,
                        response_handlers.as_deref(),
                        code,
                        hdrs,
                        H3LocalBody::Bytes(Bytes::new()),
                        response_policy,
                        request_id,
                        request_deadline,
                        &mut download_pacer,
                    )
                    .await
                }

                H3Terminal::Templates { root } => 'templates: {
                    let root = root.unwrap_or_else(|| ".".to_string());
                    let relative = effective_uri.split('?').next().unwrap_or("/");
                    // 🛡️ Confined here as well as in the plan that selected this
                    // terminal. The plan always runs first today, so this is the second
                    // line that does not depend on the first having run — the same reason
                    // the static file server re-checks a configured index. It used to
                    // join the request path with no `..` check of its own at all.
                    // 🚨 Every failure below leaves through the block's value
                    // rather than the function's: an error raised here has to
                    // meet `handle_errors` like any other, and returning from
                    // the function skipped the routing loop entirely (#245).
                    let Some(mut file_path) = pingclair_core::percent::resolve_under_root(
                        std::path::Path::new(&root),
                        relative,
                    ) else {
                        break 'templates Err((404, "Not Found"));
                    };
                    if file_path.is_dir() {
                        file_path = file_path.join("index.html");
                    }
                    let Ok(source) = std::fs::read_to_string(&file_path) else {
                        break 'templates Err((404, "Not Found"));
                    };
                    let Ok(body) = crate::server::render_template(&source, &root) else {
                        break 'templates Err((500, "Template Rendering Failed"));
                    };
                    let mut hdrs = http::HeaderMap::new();
                    hdrs.insert(
                        "content-type",
                        http::HeaderValue::from_static("text/html; charset=utf-8"),
                    );
                    send_h3_local_response(
                        resp_tx,
                        stream_id,
                        &state,
                        &header,
                        &effective_uri,
                        &verified_client_ip_text,
                        request_vars,
                        response_handlers.as_deref(),
                        200,
                        hdrs,
                        H3LocalBody::Bytes(Bytes::from(body)),
                        response_policy,
                        request_id,
                        request_deadline,
                        &mut download_pacer,
                    )
                    .await
                }

                H3Terminal::FileServer { error } => 'file_server: {
                    // 🚨 Inside an error route the file server is that route's own,
                    // and the page goes out with the error's status, as on H1/H2.
                    let maybe_fs = match error {
                        Some(scope) => state
                            .error_routes
                            .get(scope.route)
                            .and_then(|route| route.file_server.clone()),
                        None => state.file_servers.get(route_index).and_then(|f| f.clone()),
                    };
                    let Some(fs) = maybe_fs else {
                        // 🚨 The block's value, not the function's: the 503 has
                        // to meet `handle_errors` like every other error the
                        // terminal raises (#245).
                        break 'file_server Err((503, "File Server Unavailable"));
                    };
                    let status_for = |own: u16| error.map_or(own, |scope| scope.status);

                    // 🏷️ The method and header fields go over whole, exactly as on
                    // H1/H2; pingclair-static reads `Range`, `If-Range`, and the four
                    // preconditions from them itself. An error page is read plainly
                    // instead; see `error_page_method`. The encode policy sees the
                    // status that actually goes out, which for an error page is the
                    // error's.
                    let encode_policy = |status, headers: &mut http::HeaderMap| {
                        http::HeaderValue::from_str(request_id).is_ok_and(|request_id| {
                            crate::static_encode::apply_policy(
                                response_policy,
                                &state,
                                &request_id,
                                true,
                                status_for(status),
                                headers,
                            )
                        })
                    };
                    let no_fields = http::HeaderMap::new();
                    let request = match error {
                        Some(_) => pingclair_static::FileRequest::new(
                            crate::error_routes::error_page_method(&header.method),
                            &no_fields,
                        ),
                        None => pingclair_static::FileRequest::new(&header.method, &header.headers),
                    }
                    .with_response_policy(&encode_policy);
                    let bypass_static_encoding = !request_vars.response_replaces().is_empty()
                        || !request_vars.status_replaces().is_empty();
                    let accept_encoding = if bypass_static_encoding {
                        None
                    } else {
                        header
                            .headers
                            .get("accept-encoding")
                            .and_then(|v| v.to_str().ok())
                    };

                    let effective_path = effective_uri.split('?').next().unwrap_or("/");
                    // 🔁 `req.path` is what the client asked for, before any rewrite:
                    // the canonical redirect is decided against it and points back to
                    // it, or a `try_files` that already produced the canonical form
                    // would be redirected away from — see `serve_auto`.
                    let original_path = match error {
                        Some(_) => effective_path,
                        None => req.path.as_str(),
                    };
                    match fs
                        .serve_auto(effective_path, original_path, request, accept_encoding)
                        .await
                    {
                        // 🧊 Same fields as the H1/H2 304: validators and `Vary`, no
                        // content and no `Content-Length`.
                        Ok(Some(ServedResponse::NotModified(not_modified))) => {
                            let mut hdrs = http::HeaderMap::new();
                            hdrs.insert("etag", not_modified.etag);
                            if let Some(lm) = not_modified.last_modified {
                                hdrs.insert("last-modified", lm);
                            }
                            if not_modified.vary_accept_encoding {
                                crate::response_encoding::vary_map_on_accept_encoding(&mut hdrs);
                            }
                            if not_modified.vary_accept {
                                crate::response_encoding::vary_map_on_accept(&mut hdrs);
                            }
                            send_h3_local_response(
                                resp_tx,
                                stream_id,
                                &state,
                                &header,
                                &effective_uri,
                                &verified_client_ip_text,
                                request_vars,
                                response_handlers.as_deref(),
                                304,
                                hdrs,
                                H3LocalBody::Bytes(Bytes::new()),
                                response_policy,
                                request_id,
                                request_deadline,
                                &mut download_pacer,
                            )
                            .await
                        }
                        // 🚫 Same answer as H1/H2, `Allow` included.
                        Ok(Some(ServedResponse::MethodNotAllowed)) => {
                            let mut hdrs = http::HeaderMap::new();
                            hdrs.insert("allow", http::HeaderValue::from_static("GET, HEAD"));
                            send_h3_local_response(
                                resp_tx,
                                stream_id,
                                &state,
                                &header,
                                &effective_uri,
                                &verified_client_ip_text,
                                request_vars,
                                response_handlers.as_deref(),
                                405,
                                hdrs,
                                H3LocalBody::Bytes(Bytes::new()),
                                response_policy,
                                request_id,
                                request_deadline,
                                &mut download_pacer,
                            )
                            .await
                        }
                        // 🚫 Same answer as the file server decided: the page
                        // exists, and no representation of it matches `Accept`.
                        Ok(Some(ServedResponse::NotAcceptable)) => {
                            let mut hdrs = http::HeaderMap::new();
                            hdrs.insert(
                                "content-type",
                                http::HeaderValue::from_static("text/plain; charset=utf-8"),
                            );
                            hdrs.insert(
                                "content-length",
                                http::HeaderValue::from(
                                    pingclair_static::NOT_ACCEPTABLE_BODY.len() as u64,
                                ),
                            );
                            crate::response_encoding::vary_map_on_accept(&mut hdrs);
                            send_h3_local_response(
                                resp_tx,
                                stream_id,
                                &state,
                                &header,
                                &effective_uri,
                                &verified_client_ip_text,
                                request_vars,
                                response_handlers.as_deref(),
                                406,
                                hdrs,
                                H3LocalBody::Bytes(Bytes::from_static(
                                    pingclair_static::NOT_ACCEPTABLE_BODY.as_bytes(),
                                )),
                                response_policy,
                                request_id,
                                request_deadline,
                                &mut download_pacer,
                            )
                            .await
                        }
                        Ok(Some(ServedResponse::PreconditionFailed)) => {
                            send_h3_local_response(
                                resp_tx,
                                stream_id,
                                &state,
                                &header,
                                &effective_uri,
                                &verified_client_ip_text,
                                request_vars,
                                response_handlers.as_deref(),
                                412,
                                http::HeaderMap::new(),
                                H3LocalBody::Bytes(Bytes::new()),
                                response_policy,
                                request_id,
                                request_deadline,
                                &mut download_pacer,
                            )
                            .await
                        }
                        Ok(Some(ServedResponse::Redirect(location))) => {
                            let mut hdrs = http::HeaderMap::new();
                            if let Ok(value) = http::HeaderValue::from_str(&location) {
                                hdrs.insert("location", value);
                            }
                            send_h3_local_response(
                                resp_tx,
                                stream_id,
                                &state,
                                &header,
                                &effective_uri,
                                &verified_client_ip_text,
                                request_vars,
                                response_handlers.as_deref(),
                                308,
                                hdrs,
                                H3LocalBody::Bytes(Bytes::new()),
                                response_policy,
                                request_id,
                                request_deadline,
                                &mut download_pacer,
                            )
                            .await
                        }
                        Ok(Some(ServedResponse::Stream(stream))) => {
                            let mut hdrs = http::HeaderMap::new();
                            hdrs.insert("content-type", stream.content_type.clone());
                            hdrs.insert("content-length", stream.content_length.clone());
                            hdrs.insert("accept-ranges", http::HeaderValue::from_static("bytes"));
                            // 🪟 A streamed body can be partial or already compressed, so
                            // its status and these two headers come from the stream rather
                            // than being assumed. Answering 200 with no `Content-Range` to
                            // a range request tells the client it received the whole file.
                            if let Some(range) = &stream.content_range {
                                hdrs.insert("content-range", range.clone());
                            }
                            if let Some(encoding) = &stream.content_encoding {
                                hdrs.insert("content-encoding", encoding.clone());
                            }
                            // 🧊 The file server already decided whether this path's
                            // representation depends on `Accept-Encoding`; H1/H2 reads
                            // the same flag, so a cache keys both transports alike.
                            if stream.vary_accept_encoding {
                                crate::response_encoding::vary_map_on_accept_encoding(&mut hdrs);
                            }
                            if stream.vary_accept {
                                crate::response_encoding::vary_map_on_accept(&mut hdrs);
                            }
                            if let Some(lm) = &stream.last_modified {
                                hdrs.insert("last-modified", lm.clone());
                            }
                            if let Some(etag) = &stream.etag {
                                hdrs.insert("etag", etag.clone());
                            }
                            let stream_status = status_for(stream.status);
                            send_h3_local_response(
                                resp_tx,
                                stream_id,
                                &state,
                                &header,
                                &effective_uri,
                                &verified_client_ip_text,
                                request_vars,
                                response_handlers.as_deref(),
                                stream_status,
                                hdrs,
                                H3LocalBody::File(Box::new(stream)),
                                response_policy,
                                request_id,
                                request_deadline,
                                &mut download_pacer,
                            )
                            .await
                        }
                        Ok(Some(ServedResponse::Buffered(file))) => {
                            let mut hdrs = http::HeaderMap::new();
                            hdrs.insert("content-type", file.content_type.clone());
                            hdrs.insert("content-length", file.content_length.clone());
                            hdrs.insert("accept-ranges", http::HeaderValue::from_static("bytes"));
                            if let Some(range) = &file.content_range
                                && let Ok(value) = http::HeaderValue::from_str(range)
                            {
                                hdrs.insert("content-range", value);
                            }
                            if let Some(lm) = &file.last_modified {
                                hdrs.insert("last-modified", lm.clone());
                            }
                            if let Some(etag) = &file.etag {
                                hdrs.insert("etag", etag.clone());
                            }
                            if let Some(enc) = &file.content_encoding
                                && let Ok(value) = http::HeaderValue::from_str(enc)
                            {
                                hdrs.insert("content-encoding", value);
                            }
                            // 🧊 Same flag, same rule as the streamed branch above.
                            if file.vary_accept_encoding {
                                crate::response_encoding::vary_map_on_accept_encoding(&mut hdrs);
                            }
                            if file.vary_accept {
                                crate::response_encoding::vary_map_on_accept(&mut hdrs);
                            }
                            send_h3_local_response(
                                resp_tx,
                                stream_id,
                                &state,
                                &header,
                                &effective_uri,
                                &verified_client_ip_text,
                                request_vars,
                                response_handlers.as_deref(),
                                status_for(file.status),
                                hdrs,
                                H3LocalBody::Bytes(file.content),
                                response_policy,
                                request_id,
                                request_deadline,
                                &mut download_pacer,
                            )
                            .await
                        }
                        // 🚨 A missing file is a 404 the handler chain raised, so
                        // an error route that answers it renders its page, as on
                        // H1/H2. Inside an error route it is answered directly.
                        Ok(None) if error.is_none() && state.has_error_route_for(404) => {
                            Err((404, "Not Found"))
                        }
                        Ok(None) => {
                            // 🧾 The built-in 404 is the same sentence H1/H2
                            // write from `serve_error_page`; an empty body here
                            // was the one place the transports disagreed about
                            // a missing file (#253).
                            let mut hdrs = http::HeaderMap::new();
                            hdrs.insert(
                                "content-type",
                                http::HeaderValue::from_static("text/plain"),
                            );
                            send_h3_local_response(
                                resp_tx,
                                stream_id,
                                &state,
                                &header,
                                &effective_uri,
                                &verified_client_ip_text,
                                request_vars,
                                response_handlers.as_deref(),
                                404,
                                hdrs,
                                H3LocalBody::Bytes(Bytes::from(crate::server::builtin_error_body(
                                    404, None,
                                ))),
                                response_policy,
                                request_id,
                                request_deadline,
                                &mut download_pacer,
                            )
                            .await
                        }
                        Err(e) => {
                            tracing::error!("❌ H3 FileServer error: {}", e);
                            Err((500, "File Server Error"))
                        }
                    }
                }

                H3Terminal::Subrequest(response) => {
                    stream_h3_subrequest_response(
                        connector,
                        response,
                        &state,
                        &header,
                        &effective_uri,
                        &verified_client_ip_text,
                        request_vars,
                        response_handlers.as_deref(),
                        response_policy,
                        request_id,
                        stream_id,
                        resp_tx,
                        request_deadline,
                        &mut download_pacer,
                    )
                    .await
                }

                H3Terminal::ReverseProxy { proxy_index } => {
                    reverse_proxy_upstream(
                        proxy,
                        connector,
                        &state,
                        route_index,
                        proxy_index,
                        req,
                        &header,
                        &effective_uri,
                        peer_ip,
                        downstream_proxy,
                        &verified_client_ip_text,
                        request_id,
                        response_policy,
                        body_limit,
                        body_timeout_ms,
                        replacement_len,
                        stream_id,
                        body_rx,
                        resp_tx,
                        body_notify,
                        request_started,
                        request_vars,
                        response_handlers.as_deref(),
                    )
                    .await
                }
                H3Terminal::FastCgi => {
                    fastcgi_upstream(
                        proxy,
                        &state,
                        route_index,
                        req,
                        &header,
                        &effective_uri,
                        peer_ip,
                        peer_port,
                        &verified_client_ip_text,
                        request_id,
                        response_policy,
                        body_limit,
                        body_timeout_ms,
                        replacement_len,
                        stream_id,
                        body_rx,
                        resp_tx,
                        body_notify,
                        request_started,
                        request_vars,
                        response_handlers.as_deref(),
                    )
                    .await
                }
            },
        };
        let Err((status, _)) = outcome else {
            return outcome;
        };
        if error_routed || resp_tx.response_started() || !state.has_error_route_for(status) {
            return outcome;
        }
        error_routed = true;
        // 🧭 A `handle_response` belongs to the upstream response that never
        // arrived; it must not wrap the error page.
        response_handlers = None;
        let plan = h3_raise_status(
            status,
            &state,
            Some(connector),
            route_index,
            &mut header,
            &mut effective_uri,
            response_policy,
            &verified_client_ip_text,
            addresses,
            Some(downstream_proxy),
            None,
            request_vars,
            &mut response_handlers,
        )
        .await?;
        let active_trace_max = request_vars
            .traces()
            .iter()
            .map(|spec| spec.body_bytes)
            .max()
            .unwrap_or(0);
        if !request_vars.traces().is_empty() || active_trace_max > 0 {
            resp_tx.enable_trace(!request_vars.traces().is_empty(), active_trace_max);
        }
        next = match plan {
            H3Plan::Terminal(handler) => Ok(handler),
            H3Plan::Respond(response) => {
                send_immediate_response(
                    resp_tx,
                    stream_id,
                    response,
                    response_policy,
                    request_id,
                    &state,
                    &header,
                    &effective_uri,
                    &verified_client_ip_text,
                    request_vars,
                    None,
                )
                .await?;
                return Ok(());
            }
            H3Plan::Continue => return outcome,
            H3Plan::Abort => {
                send_reset(
                    resp_tx,
                    stream_id,
                    quiche::h3::WireErrorCode::RequestCancelled,
                )
                .await;
                return Ok(());
            }
        };
    }
}

/// 🌊 Streams an inline proxy rejection through the bounded H3 response channel.
#[allow(clippy::too_many_arguments)]
async fn stream_h3_subrequest_response(
    connector: &pingora_core::connectors::http::Connector,
    response: Box<crate::subrequest::SubrequestResponse>,
    state: &ProxyState,
    request_header: &RequestHeader,
    effective_uri: &str,
    verified_client_ip: &str,
    request_vars: &crate::http_policy::RequestVars,
    response_handlers: Option<&[pingclair_core::config::ResponseHandlerConfig]>,
    response_policy: &ResponseHeaderPolicy,
    request_id: &str,
    stream_id: u64,
    resp_tx: &ResponseSink,
    request_deadline: Option<Instant>,
    download_pacer: &mut Option<StreamPacer>,
) -> Result<(), HandlerError> {
    let mut response = *response;
    let (mut status, mut upstream_headers, upstream_version) = response
        .session
        .response_header()
        .map(|upstream| {
            (
                upstream.status.as_u16(),
                upstream.headers.clone(),
                upstream.version,
            )
        })
        .unwrap_or((502, http::HeaderMap::new(), http::Version::HTTP_11));

    if let Some(handlers) = response_handlers.filter(|handlers| !handlers.is_empty()) {
        // 🧹 Strip origin `Connection`-nominated fields before `handle_response`
        // or `copy_response_headers` reads them (RFC 9110 §7.6.1).
        strip_connection_named_response_headers(&mut upstream_headers);
        let mut eval_vars = request_vars.clone();
        eval_vars.set("http.reverse_proxy.status_code", status.to_string());
        if let Some(outcome) = crate::http_policy::evaluate_response_handlers(
            handlers,
            status,
            &upstream_headers,
            &mut eval_vars,
        ) {
            if let Some(file_server) = outcome.file_server {
                let mut request_path = effective_uri.to_string();
                if let Some(template) = outcome.request_rewrite {
                    let resolved = resolve_caddy_placeholders(
                        &template,
                        request_header,
                        Some(verified_client_ip),
                        "https",
                        &eval_vars,
                    );
                    request_path = rewrite_uri(
                        &request_path,
                        None,
                        None,
                        Some(resolved.as_ref()),
                        None,
                        None,
                    );
                }
                let root = if file_server.root == "." {
                    eval_vars.get("root").unwrap_or(".").to_string()
                } else {
                    file_server.root.clone()
                };
                let server = state.response_file_server(&file_server, &root);
                let Some(stream) = server
                    .serve_streaming(request_path.split('?').next().unwrap_or("/"))
                    .await
                    .map_err(|_| (500, "Response File Server Error"))?
                else {
                    response.session.shutdown().await;
                    return Err((404, "Not Found"));
                };
                response.session.shutdown().await;
                let mut headers = http::HeaderMap::new();
                headers.insert("content-type", stream.content_type.clone());
                headers.insert("content-length", stream.content_length.clone());
                if let Some(value) = &stream.last_modified {
                    headers.insert("last-modified", value.clone());
                }
                if let Some(value) = &stream.etag {
                    headers.insert("etag", value.clone());
                }
                // 🧊 A response-side file server negotiates encodings too.
                if stream.vary_accept_encoding {
                    crate::response_encoding::vary_map_on_accept_encoding(&mut headers);
                }
                return send_h3_local_response(
                    resp_tx,
                    stream_id,
                    state,
                    request_header,
                    &request_path,
                    verified_client_ip,
                    &eval_vars,
                    None,
                    200,
                    headers,
                    H3LocalBody::File(Box::new(stream)),
                    response_policy,
                    request_id,
                    request_deadline,
                    download_pacer,
                )
                .await;
            }
            if let Some(replacement) = outcome.replacement {
                response.session.shutdown().await;
                let mut headers = http::HeaderMap::new();
                for (name, template) in replacement.headers {
                    let resolved = resolve_caddy_placeholders(
                        &template,
                        request_header,
                        Some(verified_client_ip),
                        "https",
                        &eval_vars,
                    );
                    if let (Ok(name), Ok(value)) = (
                        http::header::HeaderName::from_bytes(name.as_bytes()),
                        http::HeaderValue::from_str(resolved.as_ref()),
                    ) {
                        headers.insert(name, value);
                    }
                }
                return send_h3_local_response(
                    resp_tx,
                    stream_id,
                    state,
                    request_header,
                    effective_uri,
                    verified_client_ip,
                    &eval_vars,
                    None,
                    replacement.status,
                    headers,
                    H3LocalBody::Bytes(Bytes::from(replacement.body)),
                    response_policy,
                    request_id,
                    request_deadline,
                    download_pacer,
                )
                .await;
            }
            if let Some(replacement_status) = outcome.passthrough_status {
                status = replacement_status;
            }
            for name in outcome.header_remove {
                upstream_headers.remove(name);
            }
            for (name, template) in outcome.header_set {
                let resolved = resolve_caddy_placeholders(
                    &template,
                    request_header,
                    Some(verified_client_ip),
                    "https",
                    &eval_vars,
                );
                if let (Ok(name), Ok(value)) = (
                    http::header::HeaderName::from_bytes(name.as_bytes()),
                    http::HeaderValue::from_str(resolved.as_ref()),
                ) {
                    upstream_headers.insert(name, value);
                }
            }
        }
    }
    if state.intercepts_error_status(status) {
        response.session.shutdown().await;
        return Err((status, error_reason(status)));
    }

    let mut headers = vec![quiche::h3::Header::new(
        b":status",
        status.to_string().as_bytes(),
    )];
    for (name, value) in &upstream_headers {
        let lower = name.as_str();
        if is_h3_hop_by_hop_response_header_lower(lower, &[]) {
            continue;
        }
        headers.push(quiche::h3::Header::new(lower.as_bytes(), value.as_bytes()));
    }
    if !response_policy.suppresses_via() {
        headers.push(quiche::h3::Header::new(
            b"via",
            crate::http_policy::via_value(upstream_version).as_bytes(),
        ));
    }
    apply_h3_response_policy(&mut headers, response_policy, request_id, Some(state));
    let subreq_has_body = request_header.method != http::Method::HEAD
        && ResponseContent::for_status(status).has_body();
    let header_view = if !request_vars.status_replaces().is_empty()
        || !request_vars.response_replaces().is_empty()
    {
        Some(h3_headers_to_map(&headers))
    } else {
        None
    };
    let mut status_matcher = match header_view.as_ref() {
        Some(view) => {
            match build_h3_status_matcher(&request_header.method, status, view, request_vars) {
                Ok(matcher) => matcher,
                Err(err) => {
                    response.session.shutdown().await;
                    return Err(err);
                }
            }
        }
        None => None,
    };
    let mut prefetched_chunks: Vec<Bytes> = Vec::new();
    let mut subreq_eof = false;
    let mut clean = true;
    if subreq_has_body && let Some(matcher) = status_matcher.as_mut() {
        loop {
            match response.session.read_response_body().await {
                Ok(Some(chunk)) => match matcher.offer(chunk, false) {
                    crate::response_replace::StatusMatchVerdict::Pending => continue,
                    crate::response_replace::StatusMatchVerdict::Decided {
                        status_override,
                        buffered,
                    } => {
                        if let Some(code) = status_override {
                            status = code;
                            set_h3_status(&mut headers, code);
                        }
                        prefetched_chunks = buffered;
                        break;
                    }
                },
                Ok(None) => {
                    subreq_eof = true;
                    if let crate::response_replace::StatusMatchVerdict::Decided {
                        status_override,
                        buffered,
                    } = matcher.offer(Bytes::new(), true)
                    {
                        if let Some(code) = status_override {
                            status = code;
                            set_h3_status(&mut headers, code);
                        }
                        prefetched_chunks = buffered;
                    }
                    break;
                }
                Err(error) => {
                    tracing::debug!(%error, "🔌 H3 subrequest response stream failed while scanning replace_status");
                    clean = false;
                    break;
                }
            }
        }
    }
    let effective_has_body = request_header.method != http::Method::HEAD
        && ResponseContent::for_status(status).has_body();
    let mut rewriter = match header_view.as_ref() {
        Some(view) => {
            match build_h3_rewriter(
                &request_header.method,
                status,
                view,
                effective_has_body,
                request_vars,
            ) {
                Ok(rewriter) => rewriter,
                Err(err) => {
                    response.session.shutdown().await;
                    return Err(err);
                }
            }
        }
        None => None,
    };
    let rewrote = rewriter.is_some();
    if let Some(active) = rewriter.as_ref() {
        crate::response_encoding::prepare_rewritten_h3_headers(
            &mut headers,
            active.is_length_preserving(),
        );
    }
    send_headers(resp_tx, stream_id, headers, false).await;

    if effective_has_body {
        for chunk in prefetched_chunks {
            if let Some(out) = transform_h3_chunk(&mut rewriter, &mut None, Some(chunk), false)? {
                pace_h3_body(download_pacer, request_deadline, out.len()).await?;
                send_body(resp_tx, stream_id, out, false).await;
            }
        }
        if clean && !subreq_eof {
            loop {
                match response.session.read_response_body().await {
                    Ok(Some(bytes)) => {
                        if let Some(out) =
                            transform_h3_chunk(&mut rewriter, &mut None, Some(bytes), false)?
                        {
                            pace_h3_body(download_pacer, request_deadline, out.len()).await?;
                            send_body(resp_tx, stream_id, out, false).await;
                        }
                    }
                    Ok(None) => break,
                    Err(error) => {
                        tracing::debug!(%error, "🔌 H3 subrequest response stream failed");
                        clean = false;
                        break;
                    }
                }
            }
        }
        if clean && let Some(tail) = transform_h3_chunk(&mut rewriter, &mut None, None, true)? {
            pace_h3_body(download_pacer, request_deadline, tail.len()).await?;
            send_body(resp_tx, stream_id, tail, false).await;
        }
    }

    let mut trailers = None;
    if clean && let HttpSession::H2(h2) = &mut response.session {
        match h2.read_trailers().await {
            Ok(Some(values)) => {
                let mut converted = Vec::with_capacity(values.len());
                for (name, value) in &values {
                    let lower = name.as_str();
                    if matches!(
                        lower,
                        "connection"
                            | "proxy-connection"
                            | "keep-alive"
                            | "transfer-encoding"
                            | "te"
                            | "trailer"
                            | "upgrade"
                    ) || (rewrote
                        && matches!(
                            lower,
                            "content-digest" | "repr-digest" | "digest" | "content-md5"
                        ))
                    {
                        continue;
                    }
                    converted.push(quiche::h3::Header::new(lower.as_bytes(), value.as_bytes()));
                }
                trailers = Some(converted);
            }
            Ok(None) => {}
            Err(error) => {
                tracing::debug!(%error, "🔌 H3 subrequest trailer stream failed");
                clean = false;
            }
        }
    }
    let completion = if clean {
        H3BodyCompletion::Complete
    } else {
        H3BodyCompletion::Truncated
    };
    finish_h3_response(resp_tx, stream_id, completion, trailers).await;
    if clean {
        connector
            .release_http_session(response.session, &response.peer, None)
            .await;
    } else {
        response.session.shutdown().await;
    }
    Ok(())
}

/// 📏 Reads an H3 FastCGI request body that arrived without a `Content-Length`.
///
/// The same policy as the H1/H2 half of the transport: PHP-FPM reads exactly
/// `CONTENT_LENGTH` bytes from STDIN, so a body that did not declare a length
/// is read here — through the same body limit, deadline, and upload pacer as
/// the streaming path — and its length is what the environment will say (#248).
/// The ceiling is the route's own `request_buffers` when it set one, and the
/// module's hard ceiling otherwise; past it the body cannot be measured without
/// unbounded memory, so the request fails closed with 413 rather than reaching
/// php-fpm as a body the responder would read as empty.
#[allow(clippy::too_many_arguments)]
async fn read_lengthless_h3_fastcgi_body(
    body_limit: u64,
    body_timeout_ms: Option<u64>,
    request_deadline: Option<Instant>,
    upload_bytes_per_sec: Option<u64>,
    ceiling: usize,
    body_rx: &mut mpsc::Receiver<Bytes>,
    body_notify: &Arc<Notify>,
    resp_tx: &ResponseSink,
) -> Result<Bytes, HandlerError> {
    let mut upload_pacer = upload_bytes_per_sec.map(StreamPacer::new);
    let mut counted = 0u64;
    let mut held = BytesMut::new();
    loop {
        let Some(chunk) =
            recv_h3_body_chunk(body_rx, body_notify, body_timeout_ms, resp_tx).await?
        else {
            break;
        };
        counted = counted.saturating_add(chunk.len() as u64);
        if body_limit > 0 && counted > body_limit {
            return Err((413, "Request Entity Too Large"));
        }
        if let Some(delay) = upload_pacer
            .as_mut()
            .and_then(|pacer| pacer.delay_for(chunk.len()))
        {
            if request_deadline.is_some_and(|deadline| Instant::now() + delay >= deadline) {
                return Err((408, "Request Timeout"));
            }
            tokio::time::sleep(delay).await;
        }
        if held.len() + chunk.len() > ceiling {
            return Err((413, "FastCGI Body Too Large To Measure"));
        }
        held.extend_from_slice(&chunk);
    }
    Ok(held.freeze())
}

/// 🧵 Proxies one HTTP/3 request through the shared FastCGI exchange.
#[allow(clippy::too_many_arguments)]
async fn fastcgi_upstream(
    proxy: &PingclairProxy,
    state: &ProxyState,
    route_index: usize,
    req: &H3Request,
    request_header: &RequestHeader,
    effective_uri: &str,
    peer_ip: IpAddr,
    peer_port: u16,
    verified_client_ip: &str,
    request_id: &str,
    response_policy: &ResponseHeaderPolicy,
    body_limit: u64,
    body_timeout_ms: Option<u64>,
    replacement_len: Option<u64>,
    stream_id: u64,
    body_rx: &mut mpsc::Receiver<Bytes>,
    resp_tx: &ResponseSink,
    body_notify: &Arc<Notify>,
    request_started: Instant,
    request_vars: &crate::http_policy::RequestVars,
    standalone_response_handlers: Option<&[pingclair_core::config::ResponseHandlerConfig]>,
) -> Result<(), HandlerError> {
    let method = request_header.method.as_str().to_ascii_uppercase();
    // 🧾 A configured replacement is a body even when the client's method
    // normally carries none; refusing to send it while declaring its length
    // would leave PHP-FPM waiting for bytes that never arrive.
    let bodyless =
        replacement_len.is_none() && matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS");
    let content_length = replacement_len.or_else(|| {
        request_header
            .headers
            .get("content-length")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
    });
    // 🧾 PHP-FPM reads exactly `CONTENT_LENGTH` bytes from STDIN, so the number
    // has to exist before the exchange opens. A client that declared one has
    // given it to us; an H3 body only supplies bytes, so it is read and
    // measured here, before the dial (#248). A request with no body simply
    // measures zero. Measuring before admission also keeps a body this server
    // cannot carry from occupying an upstream slot or a queue permit.
    let measuring = content_length.is_none() && !bodyless;
    let measured = if measuring {
        let limits = &state.config.limits;
        let request_deadline = limits
            .request_timeout_ms
            .filter(|value| *value > 0)
            .map(|value| request_started + Duration::from_millis(value));
        let ceiling = crate::body_buffer::measure_ceiling(state.buffering(route_index).request);
        Some(
            read_lengthless_h3_fastcgi_body(
                body_limit,
                body_timeout_ms,
                request_deadline,
                limits.upload_bytes_per_sec,
                ceiling,
                body_rx,
                body_notify,
                resp_tx,
            )
            .await?,
        )
    } else {
        None
    };
    let content_length = content_length.or_else(|| measured.as_ref().map(|body| body.len() as u64));
    let _route_admission = match proxy.admit_route(state, route_index).await {
        Ok(admission) => admission,
        Err(crate::overload::AdmissionError::QueueFull) => {
            return Err((429, "Too Many Requests"));
        }
        Err(_) => return Err((503, "Service Unavailable")),
    };
    let proxy_config = proxy
        .get_proxy_config(state, route_index)
        .ok_or((500, "Missing FastCGI Route"))?;
    let fastcgi = proxy_config
        .fastcgi
        .as_ref()
        .ok_or((500, "Missing FastCGI Transport"))?;
    let balance_key = PingclairProxy::balancing_identity_for_request(
        state,
        route_index,
        None,
        request_header,
        Some(peer_ip),
    );
    let (upstream, mut upstream_admission) = proxy
        .select_admitted_upstream(state, route_index, balance_key.as_deref(), &HashSet::new())
        .map_err(|error| match error {
            crate::server::UpstreamSelectionError::NoUpstream => {
                (502, "FastCGI Upstream Unavailable")
            }
            crate::server::UpstreamSelectionError::Unavailable => {
                (503, "FastCGI Upstream Overloaded")
            }
        })?;
    let mut exchange = match crate::fastcgi::Exchange::connect(&upstream, fastcgi).await {
        Ok(exchange) => exchange,
        Err(error) => {
            if let Some(admission) = &mut upstream_admission {
                admission.report_failure();
            }
            // 🩺 Same two limits as the H1/H2 path, from the same function:
            // the health map is keyed by `std::net::SocketAddr`, so a
            // Unix-socket responder cannot be marked down and keeps its turn;
            // and a failure this process caused is not evidence about the
            // responder at all.
            if error.origin().implicates_backend()
                && let pingora_core::protocols::l4::socket::SocketAddr::Inet(address) =
                    &upstream.addr
            {
                proxy.mark_upstream_unhealthy(state, route_index, address);
            }
            tracing::warn!(
                %error,
                upstream = %upstream.addr,
                origin = ?error.origin(),
                "🔌 H3 FastCGI dial failed"
            );
            return Err(match error {
                crate::fastcgi::ExchangeError::DialTimedOut => {
                    (504, "FastCGI Upstream Connection Timed Out")
                }
                _ => (502, "FastCGI Upstream Connection Failed"),
            });
        }
    };

    let mut prepared_request = crate::fastcgi::prepare_request_header(
        request_header,
        &proxy_config.headers_up,
        &proxy_config.headers_up_add,
        &proxy_config.headers_up_remove,
        Some(verified_client_ip),
        "https",
        request_vars,
    )
    .map_err(|()| (500, "FastCGI Upstream Header Is Invalid"))?;
    crate::fastcgi::apply_request_replacements(
        &mut prepared_request,
        &proxy_config.headers_up_replace,
        state,
        route_index,
        Some(verified_client_ip),
        "https",
        request_vars,
    )
    .map_err(|()| (500, "FastCGI Upstream Header Is Invalid"))?;
    let mut environment = crate::fastcgi::build_environment(
        crate::fastcgi::EnvironmentInput {
            request: &prepared_request,
            remote_ip: peer_ip,
            remote_port: Some(peer_port),
            verified_client_ip: Some(verified_client_ip),
            scheme: "https",
            original_uri: &req.path,
            request_vars,
        },
        fastcgi,
    )
    .map_err(|error| {
        tracing::warn!(%error, "⚠️ H3 FastCGI environment preparation failed");
        (502, "FastCGI Document Root Could Not Be Resolved")
    })?;
    environment.insert("REQUEST_METHOD".to_string(), method.into());
    environment.insert(
        "CONTENT_LENGTH".to_string(),
        content_length.unwrap_or(0).to_string().into(),
    );

    let exchange_error = |error: crate::fastcgi::ExchangeError| {
        tracing::warn!(%error, "🧵 H3 FastCGI exchange failed");
        (error.http_status(), "FastCGI Exchange Failed")
    };
    exchange.begin(&environment).await.map_err(exchange_error)?;
    let limits = &state.config.limits;
    let request_deadline = limits
        .request_timeout_ms
        .filter(|value| *value > 0)
        .map(|value| request_started + Duration::from_millis(value));
    let mut counted = 0u64;
    let mut upload_pacer = limits.upload_bytes_per_sec.map(StreamPacer::new);
    // 🧱 `request_buffers`, the same state machine and ceiling as the H1/H2
    // FastCGI exchange and the HTTP proxy paths. Limits, pacing and the 413
    // still apply to each chunk as it arrives, before it is held.
    let buffering = state.buffering(route_index);
    let mut request_buffer = buffering.request.map(crate::body_buffer::BufferedBody::new);
    if let Some(measured) = measured {
        // 📏 This body was read to measure it, so the body limit, deadline, and
        // upload pacer already ran while it was held; hand it over as it
        // arrived rather than reading it a second time.
        if !measured.is_empty() {
            exchange
                .send_body(&measured)
                .await
                .map_err(exchange_error)?;
        }
    } else if !bodyless {
        loop {
            let Some(chunk) =
                recv_h3_body_chunk(body_rx, body_notify, body_timeout_ms, resp_tx).await?
            else {
                break;
            };
            counted = counted.saturating_add(chunk.len() as u64);
            if body_limit > 0 && counted > body_limit {
                exchange.abort().await;
                return Err((413, "Request Entity Too Large"));
            }
            if let Some(delay) = upload_pacer
                .as_mut()
                .and_then(|pacer| pacer.delay_for(chunk.len()))
            {
                if request_deadline.is_some_and(|deadline| Instant::now() + delay >= deadline) {
                    exchange.abort().await;
                    return Err((408, "Request Timeout"));
                }
                tokio::time::sleep(delay).await;
            }
            let chunk = match request_buffer.as_mut() {
                Some(buffer) => match buffer.offer_reporting(chunk, "request") {
                    Some(released) => released,
                    None => continue,
                },
                None => chunk,
            };
            exchange.send_body(&chunk).await.map_err(exchange_error)?;
        }
    }
    if !measuring
        && !bodyless
        && let Some(content_length) = content_length
        && counted != content_length
    {
        tracing::warn!(
            content_length,
            streamed = counted,
            "⚠️ H3 FastCGI request body length mismatch"
        );
        exchange.abort().await;
        // 📏 RFC 9114 §4.1.2: a body that ends before its declared length is a
        // malformed request, not an answer this hop gives (#237).
        send_reset(resp_tx, stream_id, quiche::h3::WireErrorCode::MessageError).await;
        return Ok(());
    }
    if let Some(held) = request_buffer.as_mut().and_then(|buffer| buffer.finish()) {
        exchange.send_body(&held).await.map_err(exchange_error)?;
    }
    exchange.finish_body().await.map_err(exchange_error)?;
    let response = exchange
        .read_response_header()
        .await
        .map_err(exchange_error)?;
    if let Some(admission) = &mut upstream_admission {
        admission.report_status(response.status);
    }

    let mut status = response.status;
    let mut headers = http::HeaderMap::new();
    for (name, value) in response.headers {
        if let (Ok(name), Ok(value)) = (
            http::header::HeaderName::from_bytes(name.as_bytes()),
            http::HeaderValue::from_str(&value),
        ) {
            headers.append(name, value);
        }
    }
    // 🧹 Fields the origin named in its own `Connection` are scoped to that
    // hop: RFC 9110 §7.6.1 makes forwarding one a MUST NOT (#263).
    for name in crate::http_policy::connection_named_fields(&headers) {
        headers.remove(name.as_ref());
    }
    let mut effective_response_policy = response_policy.clone();
    crate::server::merge_proxy_down(
        &mut effective_response_policy,
        proxy_config,
        request_header,
        "https",
        Some(verified_client_ip),
        request_vars,
    );
    let handlers = (!proxy_config.handle_response.is_empty())
        .then_some(proxy_config.handle_response.as_slice())
        .or(standalone_response_handlers)
        .unwrap_or(&[]);
    let mut eval_vars = request_vars.clone();
    eval_vars.set("http.reverse_proxy.status_code", status.to_string());
    if let Some(outcome) =
        crate::http_policy::evaluate_response_handlers(handlers, status, &headers, &mut eval_vars)
    {
        if let Some(file_server) = outcome.file_server {
            let mut request_path = effective_uri.to_string();
            if let Some(template) = outcome.request_rewrite {
                let resolved = resolve_caddy_placeholders(
                    &template,
                    request_header,
                    Some(verified_client_ip),
                    "https",
                    &eval_vars,
                );
                request_path = rewrite_uri(
                    &request_path,
                    None,
                    None,
                    Some(resolved.as_ref()),
                    None,
                    None,
                );
            }
            let root = if file_server.root == "." {
                eval_vars.get("root").unwrap_or(".").to_string()
            } else {
                file_server.root.clone()
            };
            let server = state.response_file_server(&file_server, &root);
            let Some(stream) = server
                .serve_streaming(request_path.split('?').next().unwrap_or("/"))
                .await
                .map_err(|_| (500, "Response File Server Error"))?
            else {
                exchange.abort().await;
                return Err((404, "Not Found"));
            };
            exchange.abort().await;
            let mut local_headers = http::HeaderMap::new();
            local_headers.insert("content-type", stream.content_type.clone());
            local_headers.insert("content-length", stream.content_length.clone());
            if let Some(value) = &stream.last_modified {
                local_headers.insert("last-modified", value.clone());
            }
            if let Some(value) = &stream.etag {
                local_headers.insert("etag", value.clone());
            }
            // 🧊 A response-side file server negotiates encodings too.
            if stream.vary_accept_encoding {
                crate::response_encoding::vary_map_on_accept_encoding(&mut local_headers);
            }
            let mut download_pacer = limits.download_bytes_per_sec.map(StreamPacer::new);
            return send_h3_local_response(
                resp_tx,
                stream_id,
                state,
                request_header,
                &request_path,
                verified_client_ip,
                &eval_vars,
                None,
                200,
                local_headers,
                H3LocalBody::File(Box::new(stream)),
                &effective_response_policy,
                request_id,
                request_deadline,
                &mut download_pacer,
            )
            .await;
        }
        if let Some(replacement) = outcome.replacement {
            exchange.abort().await;
            let mut local_headers = http::HeaderMap::new();
            for (name, template) in replacement.headers {
                let resolved = resolve_caddy_placeholders(
                    &template,
                    request_header,
                    Some(verified_client_ip),
                    "https",
                    &eval_vars,
                );
                if let (Ok(name), Ok(value)) = (
                    http::header::HeaderName::from_bytes(name.as_bytes()),
                    http::HeaderValue::from_str(resolved.as_ref()),
                ) {
                    local_headers.append(name, value);
                }
            }
            let mut download_pacer = limits.download_bytes_per_sec.map(StreamPacer::new);
            return send_h3_local_response(
                resp_tx,
                stream_id,
                state,
                request_header,
                effective_uri,
                verified_client_ip,
                &eval_vars,
                None,
                replacement.status,
                local_headers,
                H3LocalBody::Bytes(Bytes::from(replacement.body)),
                &effective_response_policy,
                request_id,
                request_deadline,
                &mut download_pacer,
            )
            .await;
        }
        if let Some(replacement_status) = outcome.passthrough_status {
            status = replacement_status;
        }
        for name in outcome.header_remove {
            headers.remove(name);
        }
        for (name, template) in outcome.header_set {
            let resolved = resolve_caddy_placeholders(
                &template,
                request_header,
                Some(verified_client_ip),
                "https",
                &eval_vars,
            );
            if let (Ok(name), Ok(value)) = (
                http::header::HeaderName::from_bytes(name.as_bytes()),
                http::HeaderValue::from_str(resolved.as_ref()),
            ) {
                headers.insert(name, value);
            }
        }
    }
    if state.intercepts_error_status(status) {
        exchange.abort().await;
        return Err((status, error_reason(status)));
    }

    let mut h3_headers = vec![quiche::h3::Header::new(
        b":status",
        status.to_string().as_bytes(),
    )];
    for (name, value) in &headers {
        let lower = name.as_str();
        if matches!(
            lower,
            "connection"
                | "proxy-connection"
                | "keep-alive"
                | "transfer-encoding"
                | "te"
                | "trailer"
                | "upgrade"
        ) {
            continue;
        }
        h3_headers.push(quiche::h3::Header::new(lower.as_bytes(), value.as_bytes()));
    }
    apply_h3_response_policy(
        &mut h3_headers,
        &effective_response_policy,
        request_id,
        Some(state),
    );

    let mut download_pacer = limits.download_bytes_per_sec.map(StreamPacer::new);
    // 🧱 `response_buffers` holds records until the responder finishes or the
    // ceiling is reached, so a slow reader stops pinning the php-fpm worker.
    let mut response_buffer = buffering
        .response
        .map(crate::body_buffer::BufferedBody::new);
    let fcgi_has_body = request_header.method != http::Method::HEAD
        && ResponseContent::for_status(status).has_body();
    let header_view = if !request_vars.status_replaces().is_empty()
        || !request_vars.response_replaces().is_empty()
    {
        Some(h3_headers_to_map(&h3_headers))
    } else {
        None
    };
    let mut status_matcher = match header_view.as_ref() {
        Some(view) => {
            match build_h3_status_matcher(&request_header.method, status, view, request_vars) {
                Ok(matcher) => matcher,
                Err(err) => {
                    exchange.abort().await;
                    return Err(err);
                }
            }
        }
        None => None,
    };
    let mut prefetched_chunks: Vec<Bytes> = Vec::new();
    let mut fastcgi_eof = false;
    let mut pre_failed = false;
    if fcgi_has_body && let Some(matcher) = status_matcher.as_mut() {
        loop {
            match exchange.read_body_chunk().await {
                Ok(Some(bytes)) => {
                    let chunk = match response_buffer.as_mut() {
                        Some(buffer) => match buffer.offer_reporting(bytes, "response") {
                            Some(released) => released,
                            None => continue,
                        },
                        None => bytes,
                    };
                    match matcher.offer(chunk, false) {
                        crate::response_replace::StatusMatchVerdict::Pending => continue,
                        crate::response_replace::StatusMatchVerdict::Decided {
                            status_override,
                            buffered,
                        } => {
                            if let Some(code) = status_override {
                                status = code;
                                set_h3_status(&mut h3_headers, code);
                            }
                            prefetched_chunks = buffered;
                            break;
                        }
                    }
                }
                Ok(None) => {
                    fastcgi_eof = true;
                    let held = response_buffer
                        .as_mut()
                        .and_then(|buffer| buffer.finish())
                        .unwrap_or_default();
                    if let crate::response_replace::StatusMatchVerdict::Decided {
                        status_override,
                        buffered,
                    } = matcher.offer(held, true)
                    {
                        if let Some(code) = status_override {
                            status = code;
                            set_h3_status(&mut h3_headers, code);
                        }
                        prefetched_chunks = buffered;
                    }
                    break;
                }
                Err(error) => {
                    tracing::warn!(%error, "🧵 H3 FastCGI response stream failed while scanning replace_status");
                    pre_failed = true;
                    break;
                }
            }
        }
    }
    let effective_has_body = request_header.method != http::Method::HEAD
        && ResponseContent::for_status(status).has_body();
    let mut rewriter = match header_view.as_ref() {
        Some(view) => {
            match build_h3_rewriter(
                &request_header.method,
                status,
                view,
                effective_has_body,
                request_vars,
            ) {
                Ok(rewriter) => rewriter,
                Err(err) => {
                    exchange.abort().await;
                    return Err(err);
                }
            }
        }
        None => None,
    };
    if let Some(active) = rewriter.as_ref() {
        crate::response_encoding::prepare_rewritten_h3_headers(
            &mut h3_headers,
            active.is_length_preserving(),
        );
    }
    send_headers(resp_tx, stream_id, h3_headers, false).await;

    for chunk in prefetched_chunks {
        if let Some(out) = transform_h3_chunk(&mut rewriter, &mut None, Some(chunk), false)? {
            pace_h3_body(&mut download_pacer, request_deadline, out.len()).await?;
            send_body(resp_tx, stream_id, out, false).await;
        }
    }
    let mut completion = if pre_failed {
        H3BodyCompletion::Truncated
    } else if fastcgi_eof {
        H3BodyCompletion::Complete
    } else {
        loop {
            match exchange.read_body_chunk().await {
                Ok(Some(bytes)) => {
                    let bytes = match response_buffer.as_mut() {
                        Some(buffer) => match buffer.offer_reporting(bytes, "response") {
                            Some(released) => released,
                            None => continue,
                        },
                        None => bytes,
                    };
                    if let Some(out) =
                        transform_h3_chunk(&mut rewriter, &mut None, Some(bytes), false)?
                    {
                        pace_h3_body(&mut download_pacer, request_deadline, out.len()).await?;
                        send_body(resp_tx, stream_id, out, false).await;
                    }
                }
                Ok(None) => {
                    // 📤 End of stream releases whatever is still held.
                    if let Some(held) = response_buffer.as_mut().and_then(|buffer| buffer.finish())
                        && let Some(out) =
                            transform_h3_chunk(&mut rewriter, &mut None, Some(held), false)?
                    {
                        pace_h3_body(&mut download_pacer, request_deadline, out.len()).await?;
                        send_body(resp_tx, stream_id, out, false).await;
                    }
                    break H3BodyCompletion::Complete;
                }
                Err(error) => {
                    tracing::warn!(%error, "🧵 H3 FastCGI response stream failed");
                    break H3BodyCompletion::Truncated;
                }
            }
        }
    };
    if matches!(completion, H3BodyCompletion::Complete)
        && let Some(tail) = transform_h3_chunk(&mut rewriter, &mut None, None, true)?
    {
        pace_h3_body(&mut download_pacer, request_deadline, tail.len()).await?;
        send_body(resp_tx, stream_id, tail, false).await;
    }
    let _ = &mut completion;
    finish_h3_response(resp_tx, stream_id, completion, None).await;
    let stderr = exchange.take_stderr();
    if !stderr.is_empty() {
        let text = String::from_utf8_lossy(&stderr);
        if status >= 400 {
            tracing::error!(body = %text, "⚠️ H3 FastCGI responder stderr");
        } else {
            tracing::warn!(body = %text, "⚠️ H3 FastCGI responder stderr");
        }
    }
    Ok(())
}

/// Reverse-proxy an HTTP/3 request to an upstream through Pingora's
/// pooled [`Connector`], streaming both bodies.
#[allow(clippy::too_many_arguments)]
async fn reverse_proxy_upstream(
    proxy: &PingclairProxy,
    connector: &pingora_core::connectors::http::Connector,
    state: &crate::server::ProxyState,
    route_index: usize,
    proxy_index: usize,
    req: &H3Request,
    client_header: &RequestHeader,
    effective_uri: &str,
    peer_ip: IpAddr,
    proxy_endpoints: crate::outbound_proxy_protocol::OutboundProxyEndpoints,
    verified_client_ip: &str,
    request_id: &str,
    response_policy: &ResponseHeaderPolicy,
    body_limit: u64,
    body_timeout_ms: Option<u64>,
    replacement_len: Option<u64>,
    stream_id: u64,
    body_rx: &mut mpsc::Receiver<Bytes>,
    resp_tx: &ResponseSink,
    body_notify: &Arc<Notify>,
    request_started: Instant,
    request_vars: &crate::http_policy::RequestVars,
    standalone_response_handlers: Option<&[pingclair_core::config::ResponseHandlerConfig]>,
) -> Result<(), HandlerError> {
    let _route_admission = match proxy.admit_proxy(state, proxy_index).await {
        Ok(admission) => admission,
        Err(crate::overload::AdmissionError::QueueFull) => {
            return Err((429, "Too Many Requests"));
        }
        Err(_) => return Err((503, "Service Unavailable")),
    };
    // ⚖️ Selects the upstream with the verified client IP for IP-hash routing.
    let ip_bytes: Vec<u8> = match verified_client_ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.octets().to_vec(),
        Ok(IpAddr::V6(v6)) => v6.octets().to_vec(),
        Err(_) => Vec::new(),
    };
    let proxy_config = state.proxy_config_at(proxy_index);
    let limits = &state.config.limits;
    let immediate_stream = proxy_config
        .as_ref()
        .is_some_and(|config| wants_immediate_flush(config.flush_interval));
    let request_timeout_ms = if immediate_stream {
        limits
            .long_connections
            .request_timeout_ms
            .or(limits.request_timeout_ms)
    } else {
        limits.request_timeout_ms
    };
    let base_request_deadline = request_timeout_ms
        .filter(|value| *value > 0)
        .map(|value| request_started + Duration::from_millis(value));
    // 🔤 Taken from the planned request, not from the raw QUIC one. A `method`
    // handler rewrites the request before it is proxied, and re-reading
    // `req.method` here would quietly discard that: the upstream would be
    // asked with whatever verb the client used, on HTTP/3 only, while
    // HTTP/1.1 and HTTP/2 honoured the rewrite. `client_header` is the request
    // as the handler chain left it.
    let method = client_header.method.clone();
    // 📦 Preserves a trusted content length while selecting framing for the upstream protocol.
    let client_content_length: Option<u64> = replacement_len.or_else(|| {
        req.headers
            .iter()
            .find(|(name, _)| *name == http::header::CONTENT_LENGTH)
            .and_then(|(_, value)| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
    });
    let retry_policy = proxy_config
        .as_ref()
        .map(|config| config.retry.clone())
        .unwrap_or_default();
    let retry_deadline = crate::retry::deadline(request_started, &retry_policy);
    let mut attempts = 0usize;
    let mut excluded = HashSet::new();

    // 🔐 The H3 bridge answers the same routes as the Pingora path, so it
    // enforces the same rule: a route whose upstream TLS material did not load
    // refuses rather than connecting without the trust it was configured with.
    let tls_policy = state.upstream_tls_for_proxy(proxy_index).map_err(|()| {
        tracing::error!(
            route = route_index,
            "🚫 Refusing to dispatch: this route's upstream TLS material did not load"
        );
        (500, "Upstream TLS Configuration Error")
    })?;

    // 🧊 Consult the shared response cache before resolving or dialing an upstream.
    let mut cache_driver = match crate::h3_cache::prepare_and_lookup(
        state,
        route_index,
        proxy_index,
        client_header,
        effective_uri,
        verified_client_ip,
        immediate_stream,
        request_vars,
    )
    .await
    {
        crate::h3_cache::H3CacheLookup::Hit(driver) => {
            return Box::pin(serve_h3_cached_response(
                driver,
                state,
                route_index,
                proxy_config,
                client_header,
                effective_uri,
                verified_client_ip,
                request_id,
                response_policy,
                stream_id,
                resp_tx,
                base_request_deadline,
                request_vars,
                standalone_response_handlers,
            ))
            .await;
        }
        crate::h3_cache::H3CacheLookup::ProceedUpstream(driver) => driver,
    };

    // 🧭 Replaceable dial templates get the same per-request treatment as on
    // H1/H2: expand against the request variables, resolve through the shared
    // bounded cache, and reuse that peer for every retry attempt.
    let mut dynamic_upstream = None;
    if let Some(dial_plan) = state
        .proxy_slot(proxy_index)
        .and_then(|slot| slot.dynamic_dial.as_ref())
    {
        let Some(spec) = dial_plan.resolve(client_header, Some(verified_client_ip), request_vars)
        else {
            return Err((502, "Dynamic Upstream Not Resolved"));
        };
        let Some(resolved_upstream) = crate::upstream::resolve_dynamic_dial(spec).await else {
            if let Some(mut driver) = cache_driver.take()
                && driver.on_upstream_error()
            {
                return Box::pin(serve_h3_cached_response(
                    driver,
                    state,
                    route_index,
                    proxy_config,
                    client_header,
                    effective_uri,
                    verified_client_ip,
                    request_id,
                    response_policy,
                    stream_id,
                    resp_tx,
                    base_request_deadline,
                    request_vars,
                    standalone_response_handlers,
                ))
                .await;
            }
            return Err((502, "Dynamic Upstream Not Resolved"));
        };
        dynamic_upstream = Some(resolved_upstream);
    }

    // 🧭 The reverse_proxy `method`/`rewrite` subdirectives change the
    // upstream request, mirroring the H1/H2 path; the downstream request
    // object stays untouched.
    let mut upstream_method = method.clone();
    let mut upstream_uri = effective_uri.to_string();
    if let Some(proxy_config) = proxy_config.as_ref() {
        if let Some(rewritten) = &proxy_config.rewrite_method
            && let Ok(rewritten) = http::Method::from_bytes(rewritten.as_bytes())
        {
            upstream_method = rewritten;
        }
        if let Some(template) = &proxy_config.rewrite_uri {
            // 🔐 `https`, like every other placeholder site on this transport.
            // This one said `http`, so a `rewrite` template resolving
            // `{http.request.scheme}` disagreed with the eight sites around it
            // about the same request. HTTP/3 runs on QUIC, which carries TLS by
            // construction — there is no cleartext H3 for this to have described.
            let resolved = crate::server::resolve_caddy_placeholders(
                template,
                client_header,
                Some(verified_client_ip),
                "https",
                request_vars,
            );
            upstream_uri = resolved.into_owned();
        }
    }

    let upstream_exchange = loop {
        if attempts > 0 {
            let delay = crate::retry::backoff(&retry_policy);
            if !delay.is_zero() {
                tracing::debug!(
                    route = route_index,
                    attempt = attempts + 1,
                    backoff_ms = delay.as_millis(),
                    "💤 Waiting before the next H3 upstream attempt"
                );
                tokio::time::sleep(delay).await;
            }
        }
        if retry_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            break Err((504, "Upstream Retry Timeout"));
        }

        let (upstream, mut admission) = if let Some(upstream) = &dynamic_upstream {
            (upstream.clone(), None)
        } else {
            let mut selected =
                proxy.select_admitted_upstream_at(state, proxy_index, Some(&ip_bytes), &excluded);
            if matches!(
                selected,
                Err(crate::server::UpstreamSelectionError::NoUpstream)
            ) && !excluded.is_empty()
            {
                // ♻️ A status policy may revisit a backend after every candidate was tried once.
                excluded.clear();
                selected = proxy.select_admitted_upstream_at(
                    state,
                    proxy_index,
                    Some(&ip_bytes),
                    &excluded,
                );
            }
            match selected {
                Ok(selected) => selected,
                Err(crate::server::UpstreamSelectionError::NoUpstream) => {
                    resp_tx.note_no_available_upstream();
                    break Err((502, "No Upstream Available"));
                }
                Err(crate::server::UpstreamSelectionError::Unavailable) => {
                    break Err((503, "Upstream Overloaded"));
                }
            }
        };
        attempts += 1;

        let request_budget = base_request_deadline
            .and_then(|deadline| deadline.checked_duration_since(Instant::now()));
        if request_timeout_ms.is_some() && request_budget.is_none() {
            break Err((408, "Request Timeout"));
        }
        // ⌛ `lb_try_duration` only gates the start of an attempt (the check at
        // the top of this loop), exactly as on H1/H2 and in Caddy. Bounding the
        // attempt's own timers by it turned an origin that answered late into
        // a 504 and cut event streams at the budget.
        let mut peer = match PingclairProxy::build_http_peer(
            &upstream,
            proxy_config,
            request_budget,
            request_budget,
            tls_policy,
        ) {
            Ok(peer) => peer,
            Err(_) => break Err((500, "Upstream Peer Configuration Error")),
        };
        crate::outbound_proxy_protocol::apply_outbound_proxy_protocol(
            &mut peer,
            proxy_config,
            proxy_endpoints,
        );

        let (mut session, _reused) = match connector.get_http_session(&peer).await {
            Ok(result) => {
                // 🧹 This attempt reached its backend, so an earlier attempt's
                // failure no longer explains how the request ends. Cleared
                // here rather than at the top of the loop: a retry that finds
                // no backend left must still report why the last one failed.
                resp_tx.clear_upstream_failure();
                result
            }
            Err(error) => {
                if let Some(admission) = &mut admission {
                    admission.report_failure();
                }
                tracing::warn!(
                    attempt = attempts,
                    error = %error,
                    "🔌 H3 upstream connection attempt failed"
                );
                resp_tx.note_upstream_failure(&error);
                // 🩺 Same policy as H1/H2, from the same function, because
                // these two paths reach the identical error: H3 dials through
                // Pingora's connector too, so a local `EMFILE` arrives here as
                // the same collapsed `InternalError`. Two copies of this rule
                // would be two chances for the transports to disagree about
                // whether a backend is healthy.
                let origin = crate::upstream_failure::classify_connect_error(&error);
                if let pingora_core::protocols::l4::socket::SocketAddr::Inet(address) =
                    &upstream.addr
                {
                    if origin.implicates_backend() {
                        excluded.insert(*address);
                        proxy.mark_upstream_at(state, proxy_index, address, false);
                        tracing::warn!(
                            error_type = ?error.etype(),
                            "🔻 Marking H3 upstream {} down after connect failure (cooldown {:?})",
                            address,
                            crate::FAIL_COOLDOWN
                        );
                    } else if let Some(suppressed) =
                        crate::upstream_failure::LOCAL_FAILURE_LOG.admit_now()
                    {
                        tracing::warn!(
                            upstream = %address,
                            error_type = ?error.etype(),
                            suppressed,
                            cause = %error,
                            "🧯 Local resource failure on H3 connect — backend left in rotation"
                        );
                    }
                }
                if crate::retry::permits_another_attempt(&retry_policy, attempts, retry_deadline) {
                    continue;
                }
                break Err((502, "Upstream Connect Failed"));
            }
        };
        let upstream_is_h2 = matches!(&session, HttpSession::H2(_));
        if crate::server::peer_requires_h2_alpn(&peer) && !upstream_is_h2 {
            if let Some(admission) = &mut admission {
                admission.report_failure();
            }
            tracing::error!("🔒 H3 bridge rejected a TLS upstream without h2 ALPN");
            session.shutdown().await;
            if let pingora_core::protocols::l4::socket::SocketAddr::Inet(address) = &upstream.addr {
                excluded.insert(*address);
                proxy.mark_upstream_at(state, proxy_index, address, false);
            }
            if crate::retry::permits_another_attempt(&retry_policy, attempts, retry_deadline) {
                continue;
            }
            break Err((502, "TLS H2 Upstream Negotiation Failed"));
        }

        // 📤 Builds the upstream request with every middleware rewrite already applied.
        let mut up_req =
            match RequestHeader::build(upstream_method.clone(), upstream_uri.as_bytes(), None) {
                Ok(req) => req,
                Err(_) => break Err((400, "Bad Request")),
            };

        // 🏷️ Forwards the name the client asked for, because that is the name
        // the origin routes by.
        //
        // 🤡 This used to send the upstream's own dial address. An origin doing
        // virtual-host routing therefore served the default site to every
        // HTTP/3 request, while the identical request over HTTP/1.1 or HTTP/2 —
        // which forward the downstream `Host` untouched — reached the right
        // one. Nothing reported an error; the status stayed 200, so only a
        // field-by-field comparison across the three transports could see it.
        //
        // 📌 `peer.sni` stays the name used for the TLS handshake. The two were
        // one value here and they are not the same question: one is who the
        // proxy is talking to, the other is which site the client wants.
        // An explicit `header_up Host …` still wins — those are applied below.
        let downstream_host = crate::http_policy::request_authority(client_header);
        let forwarded_host = if downstream_host.is_empty() {
            peer.sni.as_str()
        } else {
            downstream_host
        };
        if up_req
            .insert_header(http::header::HOST, forwarded_host)
            .is_err()
        {
            break Err((502, "Upstream Request Error"));
        }

        // 🧹 Forward the mutable policy header map so an authorizing
        // subrequest's identity fields reach the backend on H3 too.
        //
        // 🛡️ The same filter the HTTP/1.1 and HTTP/2 path uses, rather than a
        // list maintained here. This loop used to have its own, and it was
        // missing the ones that matter: proxy credentials addressed to this
        // server, the fields a client's `Connection` header names, and the
        // client's own `Forwarded` — which the origin has no way to tell from
        // one this server wrote.
        let outbound_filter =
            crate::http_policy::OutboundRequestFilter::for_client(&client_header.headers);
        for (key, value) in &client_header.headers {
            let name = key.as_str();
            if name == "te" {
                // 🎫 HTTP/2 upstreams accept exactly one `TE` value, and only
                // this one; anything else is refused by the h2 crate.
                if upstream_is_h2
                    && value
                        .to_str()
                        .unwrap_or_default()
                        .split(',')
                        .any(|token| token.trim().eq_ignore_ascii_case("trailers"))
                {
                    up_req.insert_header("te", "trailers").ok();
                }
                continue;
            }
            // 🧾 Framing fields, which are this sink's own business: QUIC has no
            // chunked encoding, and the length is set from
            // `client_content_length` below.
            if matches!(
                name,
                "host" | "transfer-encoding" | "trailer" | "content-length"
            ) {
                continue;
            }
            // 🚫 This bridge writes the whole request body before it reads a
            // single response header, so an upstream's `100 Continue` would
            // arrive after the question it answers. Forwarding `Expect` only
            // invites an interim response nobody is waiting for.
            if name == "expect" {
                continue;
            }
            if outbound_filter.blocks(name) {
                continue;
            }
            up_req.append_header(key.clone(), value.clone()).ok();
        }

        match client_content_length {
            Some(content_length) => {
                up_req
                    .insert_header("Content-Length", content_length.to_string())
                    .ok();
            }
            None if !upstream_is_h2
                && matches!(req.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") =>
            {
                up_req.insert_header("Transfer-Encoding", "chunked").ok();
            }
            None => {}
        }

        // 🧊 Prepare conditional/range/HEAD headers for cache fill or revalidation,
        // right before `header_up` and automatic forwarding headers (matching `proxy_h2.rs`).
        if let Some(driver) = cache_driver.as_mut() {
            driver.prepare_upstream_request(&mut up_req);
        }
        let wire_method = up_req.method.clone();

        // 🧩 Resolves configured upstream header placeholders for each selected peer.
        if let Some(config) = &proxy_config {
            for (key, template, append) in
                config
                    .headers_up
                    .iter()
                    .map(|(key, value)| (key, value, false))
                    .chain(config.headers_up_add.iter().flat_map(|(key, values)| {
                        values.iter().map(move |value| (key, value, true))
                    }))
            {
                let resolved = resolve_caddy_placeholders(
                    template,
                    client_header,
                    Some(verified_client_ip),
                    "https",
                    request_vars,
                );
                if append {
                    up_req.append_header(key.clone(), resolved.as_ref()).ok();
                } else {
                    up_req.insert_header(key.clone(), resolved.as_ref()).ok();
                }
            }
            // 🔁 Rewrites run after sets/adds and before deletions, matching
            // `ProxyService::apply_request_header_ops` in `server.rs`.
            if !config.headers_up_replace.is_empty() {
                apply_h3_request_header_replacements(
                    &mut up_req,
                    &config.headers_up_replace,
                    state,
                    route_index,
                    state
                        .proxy_slot(proxy_index)
                        .and_then(|slot| slot.error_route),
                    Some(verified_client_ip),
                    request_vars,
                );
            }
            // 🚫 Deletions run after the sets and before the automatic headers
            // below, the order Caddy's `HeaderOps` applies them in, so
            // `header_up -Name` also removes what the client sent.
            for name in &config.headers_up_remove {
                up_req.remove_header(name.as_str());
            }
        }

        // 🚫 A deleted name counts as configured, so the automatic header
        // below is not re-added behind the operator's back.
        let has_header_up = |name: &str| {
            proxy_config
                .as_ref()
                .map(|config| {
                    config
                        .headers_up
                        .keys()
                        .chain(config.headers_up_add.keys())
                        .any(|key| key.eq_ignore_ascii_case(name))
                        || config
                            .headers_up_remove
                            .iter()
                            .any(|key| key.eq_ignore_ascii_case(name))
                        || config
                            .headers_up_replace
                            .iter()
                            .any(|replacement| replacement.field.eq_ignore_ascii_case(name))
                })
                .unwrap_or(false)
        };

        if !has_header_up("X-Forwarded-Proto") {
            up_req.insert_header("X-Forwarded-Proto", "https").ok();
        }
        if !has_header_up("X-Forwarded-Host") {
            up_req
                .insert_header("X-Forwarded-Host", req.authority.as_str())
                .ok();
        }
        if !has_header_up("X-Forwarded-For") {
            up_req
                .insert_header(
                    "X-Forwarded-For",
                    proxy
                        .forwarded_for(peer_ip, &client_header.headers)
                        .as_str(),
                )
                .ok();
        }
        if !has_header_up("X-Real-IP") {
            up_req.insert_header("X-Real-IP", verified_client_ip).ok();
        }
        // 🛡️ `CF-Connecting-IP` is an identity header for deployments whose
        // origin or WAF reads it. Rebuilt from the verified identity so an
        // untrusted client cannot choose the address the origin trusts, while
        // a configured `header_up CF-Connecting-IP` still wins. Matches H1/H2
        // in `server.rs`.
        if !has_header_up("CF-Connecting-IP") {
            up_req
                .insert_header("CF-Connecting-IP", verified_client_ip)
                .ok();
        }
        // 🛡️ Rebuilt from the verified identity, because the client's own
        // `Forwarded` was dropped as unverifiable. HTTP/1.1 and HTTP/2 have
        // always set this; HTTP/3 dropped the client's copy and put nothing
        // back, which left the origin with no forwarding identity at all in the
        // one format RFC 7239 actually standardises.
        if !has_header_up("Forwarded") {
            let identity = verified_client_ip.parse::<IpAddr>().unwrap_or(peer_ip);
            up_req
                .insert_header("Forwarded", crate::server::forwarded_header_value(identity))
                .ok();
        }
        if !has_header_up("X-Request-Id") {
            up_req.insert_header("X-Request-Id", request_id).ok();
        }
        // 🔀 RFC 9110 §7.6.3 uses the downstream HTTP/3 version for this received-by hop.
        if !response_policy.suppresses_via() {
            up_req
                .append_header("via", crate::http_policy::via_value(http::Version::HTTP_3))
                .ok();
        }
        // 🧭 RFC 9110 §7.6.2: spend one unit of an `OPTIONS` hop budget, as H1/H2 do.
        if let Some(remaining) =
            crate::http_policy::forwarded_max_forwards(&up_req.method, &up_req.headers)
        {
            up_req
                .insert_header(http::header::MAX_FORWARDS, remaining)
                .ok();
        }

        // 🧼 A value that arrived padded over H3 is trimmed before it reaches
        // the origin, so the three transports hand over the same field (#256).
        crate::http_policy::trim_pingora_request_padding(&mut up_req);

        if let Err(error) = session.write_request_header(Box::new(up_req)).await {
            tracing::error!("❌ H3 upstream write header failed: {}", error);
            resp_tx.note_upstream_failure(&error);
            session.shutdown().await;
            break Err((502, "Upstream Write Failed"));
        }

        // 🌊 Streams request chunks after the upstream has accepted the headers.
        let mut counted = 0u64;
        let mut upload_pacer = limits.upload_bytes_per_sec.map(StreamPacer::new);
        // 🧱 `request_buffers` on this route holds the body here instead of on
        // the Pingora path, but it is the same state machine with the same
        // ceiling, so the two transports overflow into streaming at the same
        // byte. Built per attempt: a buffer half-drained by a failed attempt
        // must not be reused, or the replay would start mid-body.
        let mut request_buffer = state
            .proxy_buffering_at(proxy_index)
            .unwrap_or_default()
            .request
            .map(crate::body_buffer::BufferedBody::new);
        loop {
            let Some(chunk) =
                recv_h3_body_chunk(body_rx, body_notify, body_timeout_ms, resp_tx).await?
            else {
                break;
            };

            counted += chunk.len() as u64;
            if body_limit > 0 && counted > body_limit {
                // 🛑 Aborts the upstream exchange before returning the body-limit response.
                session.shutdown().await;
                return Err((413, "Request Entity Too Large"));
            }
            if let Some(delay) = upload_pacer
                .as_mut()
                .and_then(|pacer| pacer.delay_for(chunk.len()))
            {
                if base_request_deadline.is_some_and(|deadline| Instant::now() + delay >= deadline)
                {
                    session.shutdown().await;
                    return Err((408, "Request Timeout"));
                }
                tokio::time::sleep(delay).await;
            }
            // 🧱 The limit, the deadline and the pacer all ran against the
            // bytes as they arrived, above; only the write is deferred.
            let outgoing = match request_buffer.as_mut() {
                Some(buffer) => {
                    let was_streaming = buffer.overflowed();
                    let released = buffer.offer(chunk);
                    if !was_streaming && buffer.overflowed() {
                        crate::body_buffer::report_overflow("request", buffer.limit());
                    }
                    released
                }
                None => Some(chunk),
            };
            let Some(chunk) = outgoing else { continue };
            if let Err(error) = session.write_request_body(chunk, false).await {
                tracing::error!("❌ H3 upstream write body failed: {}", error);
                resp_tx.note_upstream_failure(&error);
                session.shutdown().await;
                return Err((502, "Upstream Write Failed"));
            }
        }
        // 🧱 Whatever the buffer still holds is the whole point of holding it.
        if let Some(chunk) = request_buffer.as_mut().and_then(|buffer| buffer.finish())
            && let Err(error) = session.write_request_body(chunk, false).await
        {
            tracing::error!("❌ H3 upstream write buffered body failed: {}", error);
            resp_tx.note_upstream_failure(&error);
            session.shutdown().await;
            return Err((502, "Upstream Write Failed"));
        }
        // 📏 Rejects a body length mismatch before it can poison a reused connection.
        // RFC 9114 §4.1.2 makes it a malformed request, so the client is told
        // "you broke the protocol" with a stream reset rather than handed an
        // application's `400` — the same signal the header path sends (#237).
        if let Some(content_length) = client_content_length
            && counted != content_length
        {
            tracing::warn!(
                "⚠️ H3 request body length mismatch (content-length {}, streamed {})",
                content_length,
                counted
            );
            session.shutdown().await;
            send_reset(resp_tx, stream_id, quiche::h3::WireErrorCode::MessageError).await;
            return Ok(());
        }

        if let Err(error) = session.finish_request_body().await {
            tracing::error!("❌ H3 upstream finish body failed: {}", error);
            resp_tx.note_upstream_failure(&error);
            session.shutdown().await;
            break Err((502, "Upstream Write Failed"));
        }

        // 📥 Reads upstream response metadata before committing an H3 response.
        //
        // 🔁 An HTTP/1.1 upstream may send any number of interim responses
        // (`100 Continue`, `103 Early Hints`) before the one that answers the
        // request. Each read returns one of them, so stopping at the first
        // read sent the client a bodiless `:status: 103` and threw the real
        // answer away. Everything downstream of this loop — the `:status` the
        // client sees, the circuit breaker's verdict, and the retry predicate —
        // must be fed the final status and nothing earlier.
        //
        // 💡 Interim responses are relayed, not swallowed: the client is the
        // one that benefits from a hint, and an informational response can
        // never be mistaken for the answer because it is a separate header
        // block with no body. The field list is built the way the answer's is
        // — `:status` first, hop-by-hop fields dropped, and no
        // `content-length` (RFC 9114 §4.1: a 1xx has no body).
        const MAX_INTERIM_RESPONSES: u32 = 32;
        let mut interim_responses = 0u32;
        let upstream_status = loop {
            if let Err(error) = session.read_response_header().await {
                tracing::error!("❌ H3 upstream read response header failed: {}", error);
                resp_tx.note_upstream_failure(&error);
                session.shutdown().await;
                break Err((502, "Upstream Read Failed"));
            }
            let status = session
                .response_header()
                .map(|response| response.status.as_u16())
                .unwrap_or(502);
            match status {
                // 🚫 The request asked for no upgrade (HTTP/3 has no
                // `Upgrade`), so a `101` means the upstream now speaks some
                // other protocol on this connection. There is nothing
                // left to relay, and the connection must not be reused.
                101 => {
                    tracing::error!("🚫 H3 upstream switched protocols without being asked");
                    if let Some(admission) = &mut admission {
                        admission.report_failure();
                    }
                    session.shutdown().await;
                    break Err((502, "Unexpected Upstream Upgrade"));
                }
                // 🛡️ Each interim read is cheap for the upstream, so an
                // origin that never stops sending them would hold this
                // request open forever. The ceiling is far above what any
                // real origin sends in front of one response.
                100..=199 if interim_responses < MAX_INTERIM_RESPONSES => {
                    // 🚫 RFC 9110 §15.2.1: a proxy that received the request
                    // in full must not forward `100 Continue` — the client is
                    // not waiting for permission it has already used. It
                    // still counts against the ceiling above.
                    if status == 100 {
                        interim_responses += 1;
                        continue;
                    }
                    interim_responses += 1;
                    if let Some(response) = session.response_header() {
                        let mut headers = vec![quiche::h3::Header::new(
                            b":status",
                            status.to_string().as_bytes(),
                        )];
                        for (name, value) in &response.headers {
                            let lower = name.as_str();
                            if matches!(
                                lower,
                                "connection"
                                    | "proxy-connection"
                                    | "keep-alive"
                                    | "transfer-encoding"
                                    | "te"
                                    | "trailer"
                                    | "upgrade"
                                    | "content-length"
                            ) {
                                continue;
                            }
                            headers
                                .push(quiche::h3::Header::new(lower.as_bytes(), value.as_bytes()));
                        }
                        send_informational(resp_tx, stream_id, headers).await;
                    }
                }
                100..=199 => {
                    tracing::error!("🚫 H3 upstream sent too many interim responses");
                    if let Some(admission) = &mut admission {
                        admission.report_failure();
                    }
                    session.shutdown().await;
                    break Err((502, "Too Many Interim Responses"));
                }
                _ => break Ok(status),
            }
        };
        let upstream_status = match upstream_status {
            Ok(status) => status,
            Err(err) => break Err(err),
        };
        if let Some(admission) = &mut admission {
            admission.report_status(upstream_status);
        }
        // 🔁 The same facts and the same predicates the H1/H2 path builds. The
        // two transports have shipped "fixed, but only on one protocol" often
        // enough that a policy layer they do not literally share is a defect
        // waiting to be reported — so the evaluation lives in `retry.rs` and
        // only the fact-gathering is written twice, because only the
        // fact-gathering is genuinely transport-shaped.
        // 📤 Split from `upstream_uri`, not from `effective_uri`, and paired with
        // `upstream_method` rather than `method`. Those are the values that went
        // out on the wire — `reverse_proxy { method … }` and `rewrite` change
        // both, and H1/H2 gets the post-rewrite view for free because it mutates
        // the request header in place. Reading the client's version here is how
        // HTTP/3 came to evaluate `lb_retry_match method GET` against a request
        // the origin received as a DELETE.
        let (upstream_path, upstream_query) = match upstream_uri.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (upstream_uri.as_str(), None),
        };
        let facts = crate::retry::AttemptFacts {
            upstream_method: &wire_method,
            upstream_path,
            upstream_query,
            host: client_header
                .uri
                .host()
                .or_else(|| {
                    client_header
                        .headers
                        .get(http::header::HOST)
                        .and_then(|value| value.to_str().ok())
                })
                .unwrap_or(""),
            // 🔐 HTTP/3 only ever runs over QUIC, so the scheme is not in doubt.
            scheme: "https",
            request_headers: &client_header.headers,
            status: Some(upstream_status),
            response_headers: session.response_header().map(|response| &response.headers),
        };
        let resolve_regex = |pattern: &str| state.route_regex_arc(route_index, pattern);
        if crate::retry::permits_retry(
            &retry_policy,
            &facts,
            counted == 0,
            attempts,
            retry_deadline,
            &resolve_regex,
        ) {
            tracing::warn!(
                status = upstream_status,
                // 📤 The method the origin saw, which is the one the policy
                // just reasoned about. Logging the client's would make a
                // rewritten route impossible to debug from the log alone.
                method = %upstream_method,
                attempt = attempts,
                max_attempts = retry_policy.max_attempts,
                "🔁 Redispatching a bodyless H3 request after an upstream status"
            );
            session.shutdown().await;
            if let pingora_core::protocols::l4::socket::SocketAddr::Inet(address) = &upstream.addr {
                excluded.insert(*address);
            }
            continue;
        }

        break Ok((session, peer, base_request_deadline, admission));
    };

    let (mut session, peer, mut request_deadline, _upstream_admission) = match upstream_exchange {
        Ok(exchange) => exchange,
        Err(err) => {
            if let Some(mut driver) = cache_driver.take()
                && driver.on_upstream_error()
            {
                return Box::pin(serve_h3_cached_response(
                    driver,
                    state,
                    route_index,
                    proxy_config,
                    client_header,
                    effective_uri,
                    verified_client_ip,
                    request_id,
                    response_policy,
                    stream_id,
                    resp_tx,
                    base_request_deadline,
                    request_vars,
                    standalone_response_handlers,
                ))
                .await;
            }
            return Err(err);
        }
    };

    // 🚨 A 5xx from a site route may hand the same request to a
    // `handle_errors` proxy. The response header has been read but nothing has
    // been sent yet, so the original exchange can be abandoned and the same
    // `reverse_proxy_upstream` path reused with the error proxy's slot.
    let status = session
        .response_header()
        .map(|response| response.status.as_u16())
        .unwrap_or(502);
    if state
        .proxy_slot(proxy_index)
        .and_then(|slot| slot.error_route)
        .is_none()
        && (500..=599).contains(&status)
        && let Some((_error_route, error_proxy_index)) = state.error_proxy_for_status(status)
    {
        if let Some(driver) = cache_driver.as_mut() {
            driver.disable_for_error_route();
        }
        session.shutdown().await;
        return Box::pin(reverse_proxy_upstream(
            proxy,
            connector,
            state,
            route_index,
            error_proxy_index,
            req,
            client_header,
            effective_uri,
            peer_ip,
            proxy_endpoints,
            verified_client_ip,
            request_id,
            response_policy,
            body_limit,
            body_timeout_ms,
            None,
            stream_id,
            body_rx,
            resp_tx,
            body_notify,
            request_started,
            request_vars,
            standalone_response_handlers,
        ))
        .await;
    }

    // 🧊 Run cache admission, `304` revalidation, and `stale-if-error` before
    // building downstream headers so `private="..."`/`no-cache="..."` removals
    // and revalidated hits match H1/H2.
    let mut sanitized_cache_header: Option<Box<pingora_http::ResponseHeader>> = None;
    let mut ignore_downstream_range = false;
    if let Some(driver) = cache_driver.as_mut()
        && let Some(raw_resp) = session.response_header()
    {
        let mut cache_resp = raw_resp.clone();
        for name in crate::http_policy::connection_named_fields(&cache_resp.headers) {
            cache_resp.remove_header(name.as_ref());
        }
        match driver
            .on_upstream_response_header(client_header, &cache_resp, false)
            .await
        {
            crate::h3_cache::UpstreamHeaderOutcome::ServeCachedHit => {
                if status == http::StatusCode::NOT_MODIFIED.as_u16() {
                    connector.release_http_session(session, &peer, None).await;
                } else {
                    session.shutdown().await;
                }
                let driver = cache_driver.take().ok_or((500, "Cache State Missing"))?;
                return Box::pin(serve_h3_cached_response(
                    driver,
                    state,
                    route_index,
                    proxy_config,
                    client_header,
                    effective_uri,
                    verified_client_ip,
                    request_id,
                    response_policy,
                    stream_id,
                    resp_tx,
                    request_deadline,
                    request_vars,
                    standalone_response_handlers,
                ))
                .await;
            }
            crate::h3_cache::UpstreamHeaderOutcome::Continue {
                sanitized_header,
                ignore_downstream_range: ignore_range,
            } => {
                sanitized_cache_header = sanitized_header;
                ignore_downstream_range = ignore_range;
            }
        }
    }

    let response_streaming = session
        .response_header()
        .and_then(|response| response.headers.get("content-type"))
        .and_then(|value| value.to_str().ok())
        .is_some_and(is_streaming_content_type);
    if response_streaming && let Some(request_ms) = limits.long_connections.request_timeout_ms {
        request_deadline =
            (request_ms > 0).then(|| request_started + Duration::from_millis(request_ms));
    }
    let between_reads_ms = if response_streaming || immediate_stream {
        limits
            .long_connections
            .idle_timeout_ms
            .filter(|value| *value > 0)
            .map(|value| value as i64)
            .or_else(|| {
                proxy_config
                    .as_ref()
                    .and_then(|config| config.between_reads_timeout.or(config.read_timeout))
            })
    } else {
        proxy_config
            .as_ref()
            .and_then(|config| config.between_reads_timeout.or(config.read_timeout))
    };
    let between_reads = between_reads_ms
        .filter(|value| *value > 0)
        .map(|value| Duration::from_millis(value as u64));
    let request_remaining =
        request_deadline.and_then(|deadline| deadline.checked_duration_since(Instant::now()));
    if request_deadline.is_some() && request_remaining.is_none() {
        session.shutdown().await;
        return Err((408, "Request Timeout"));
    }
    // ⌛ The retry budget is spent once an answer is in hand: a response that
    // arrived after it is still the answer, and its body streams under the
    // request's own deadline and read timers only.
    session.set_read_timeout(match (between_reads, request_remaining) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(value), None) | (None, Some(value)) => Some(value),
        (None, None) => None,
    });

    let upstream_status = session
        .response_header()
        .map(|response| response.status.as_u16())
        .unwrap_or(502);

    // 🧭 `handle_response` evaluates from the response header alone — status
    // and headers, never the body — so the H3 path stays streaming-safe just
    // like the H1/H2 response_filter.
    let mut intercept_remove: Vec<String> = Vec::new();
    let mut intercept_set: Vec<(String, String)> = Vec::new();
    let mut intercept_status: Option<u16> = None;
    let mut intercept_replacement: Option<crate::http_policy::InterceptedResponse> = None;
    let mut intercept_file: Option<pingclair_static::StreamingFile> = None;
    let mut eval_vars: Option<crate::http_policy::RequestVars> = None;
    {
        let handlers = state
            .config
            .routes
            .get(route_index)
            .and_then(|route| crate::server::find_reverse_proxy_config(&route.handler))
            .map(|config| config.handle_response.as_slice())
            .filter(|handlers| !handlers.is_empty())
            .or(standalone_response_handlers)
            .unwrap_or(&[]);
        if !handlers.is_empty()
            && let Some(resp) = session.response_header()
        {
            // 🧹 Strip origin `Connection`-nominated fields before
            // `handle_response` or `copy_response_headers` reads them
            // (RFC 9110 §7.6.1), matching H1/H2 `upstream_response_filter`.
            let mut upstream_headers = resp.headers.clone();
            strip_connection_named_response_headers(&mut upstream_headers);
            let vars = eval_vars.insert(request_vars.clone());
            if let Some(outcome) = crate::http_policy::evaluate_response_handlers(
                handlers,
                resp.status.as_u16(),
                &upstream_headers,
                vars,
            ) {
                if let Some(file_server) = outcome.file_server {
                    let mut request_path = effective_uri.to_string();
                    if let Some(template) = outcome.request_rewrite {
                        let resolved = crate::server::resolve_caddy_placeholders(
                            &template,
                            client_header,
                            Some(verified_client_ip),
                            "https",
                            vars,
                        );
                        request_path = rewrite_uri(
                            &request_path,
                            None,
                            None,
                            Some(resolved.as_ref()),
                            None,
                            None,
                        );
                    }
                    let root = if file_server.root == "." {
                        vars.get("root").unwrap_or(".").to_string()
                    } else {
                        file_server.root.clone()
                    };
                    let server = state.response_file_server(&file_server, &root);
                    intercept_file = server
                        .serve_streaming(request_path.split('?').next().unwrap_or("/"))
                        .await
                        .map_err(|_| (500, "Response File Server Error"))?;
                    if intercept_file.is_none() {
                        tracing::warn!(
                            path = request_path,
                            root,
                            "⚠️ H3 proxy response file server found no file; raising a routable 404"
                        );
                        if let Some(driver) = cache_driver.as_mut() {
                            driver.disable_for_error_route();
                        }
                        session.shutdown().await;
                        return Err((404, "Not Found"));
                    }
                }
                intercept_remove = outcome.header_remove;
                intercept_set = outcome.header_set;
                intercept_status = outcome.passthrough_status;
                intercept_replacement = outcome.replacement;
            }
        }
    }
    let mut effective_status = if intercept_file.is_some() {
        200
    } else {
        intercept_status.unwrap_or(upstream_status)
    };
    if intercept_replacement.is_none()
        && intercept_file.is_none()
        && state.intercepts_error_status(effective_status)
    {
        if let Some(driver) = cache_driver.as_mut() {
            driver.disable_for_error_route();
        }
        session.shutdown().await;
        return Err((effective_status, error_reason(effective_status)));
    }

    // 🧊 Apply downstream conditional (`304`) and byte-range (`206`/`416`) filtering
    // when the cache layer stripped those headers from the upstream request.
    let upstream_version = session.response_header().map(|resp| resp.version);
    let mut effective_resp = sanitized_cache_header
        .map(|header| *header)
        .or_else(|| session.response_header().cloned());
    let mut cache_header_only = false;
    let mut range_plan = crate::h3_cache::RangePlan::new(pingora_proxy::RangeType::None, 0);
    if intercept_file.is_none()
        && intercept_replacement.is_none()
        && cache_driver
            .as_deref()
            .is_some_and(crate::h3_cache::H3CacheDriver::upstream_headers_mutated)
        && let Some(resp) = effective_resp.as_mut()
    {
        let _ = resp.set_status(
            http::StatusCode::from_u16(effective_status).unwrap_or(http::StatusCode::OK),
        );
        let (header_only, plan) = crate::h3_cache::apply_conditional_and_range(
            client_header,
            resp,
            !ignore_downstream_range,
        );
        effective_status = resp.status.as_u16();
        cache_header_only = header_only;
        range_plan = plan;
    }

    // 🧾 A `Trailer:` announcement is not an invalid response (RFC 9112
    // §7.1.2 makes the trailer section part of the chunked coding, and
    // RFC 9110 §15.6.3 reserves 502 for a response the proxy cannot parse).
    // The response is relayed with the origin's own status; trailer fields
    // that cannot be forwarded are dropped (#273). This is the H3 half of the
    // same rule the H1/H2 response filter applies.

    let intercept_vars = eval_vars.as_ref().unwrap_or(request_vars);
    let mut hdrs = Vec::new();
    if let Some(resp) = effective_resp.as_ref() {
        if let Some(stream) = &intercept_file {
            hdrs.push(quiche::h3::Header::new(b":status", b"200"));
            hdrs.push(quiche::h3::Header::new(
                b"content-type",
                stream.content_type.as_bytes(),
            ));
            hdrs.push(quiche::h3::Header::new(
                b"content-length",
                stream.content_length.as_bytes(),
            ));
            if let Some(value) = &stream.last_modified {
                hdrs.push(quiche::h3::Header::new(b"last-modified", value.as_bytes()));
            }
            if let Some(value) = &stream.etag {
                hdrs.push(quiche::h3::Header::new(b"etag", value.as_bytes()));
            }
            if stream.vary_accept_encoding {
                hdrs.push(quiche::h3::Header::new(b"vary", b"Accept-Encoding"));
            }
            for (name, template) in &intercept_set {
                let resolved = crate::server::resolve_caddy_placeholders(
                    template,
                    client_header,
                    Some(verified_client_ip),
                    "https",
                    intercept_vars,
                );
                append_h3_validated_response_header(&mut hdrs, name, resolved.as_ref(), &[], true);
            }
        } else if let Some(replacement) = &intercept_replacement {
            hdrs = build_h3_replacement_headers(
                replacement.status,
                replacement.body.len(),
                &replacement.headers,
                client_header,
                verified_client_ip,
                intercept_vars,
            );
        } else {
            hdrs.push(quiche::h3::Header::new(
                b":status",
                effective_status.to_string().as_bytes(),
            ));
            // 🚫 RFC 9110 §7.6.1: a field named by the origin's own
            // `Connection` is scoped to that hop and must not be forwarded.
            // H1/H2 and the H3 FastCGI bridge already remove them; the H3
            // reverse-proxy path used to forward the name and its value.
            let connection_named = crate::http_policy::connection_named_fields(&resp.headers);
            for (name, value) in resp.headers.iter() {
                let lower = name.as_str();
                if is_h3_hop_by_hop_response_header_lower(lower, &connection_named)
                    || intercept_remove
                        .iter()
                        .any(|removed| removed.eq_ignore_ascii_case(lower))
                {
                    continue;
                }
                hdrs.push(quiche::h3::Header::new(lower.as_bytes(), value.as_bytes()));
            }
            for (name, value) in &intercept_set {
                let resolved = crate::server::resolve_caddy_placeholders(
                    value,
                    client_header,
                    Some(verified_client_ip),
                    "https",
                    intercept_vars,
                );
                append_h3_validated_response_header(&mut hdrs, name, resolved.as_ref(), &[], false);
            }
        }
    } else {
        hdrs.push(quiche::h3::Header::new(b":status", b"502"));
    }

    // 🧩 Proxy-owned replacements fill gaps without overriding outer middleware.
    let mut effective_policy = response_policy.clone();
    if let Some(cfg) = &proxy_config {
        crate::server::merge_proxy_down(
            &mut effective_policy,
            cfg,
            client_header,
            "https",
            Some(verified_client_ip),
            request_vars,
        );
    }
    // 🔀 Only the proxied path gets a `Via`: the other H3 responses are
    // produced by this server, so there is no hop to record. Appended after
    // the upstream's own value, and describing the version we received the
    // response over rather than the H3 we are about to answer with.
    if !effective_policy.suppresses_via()
        && let Some(version) = upstream_version
    {
        hdrs.push(quiche::h3::Header::new(
            b"via",
            crate::http_policy::via_value(version).as_bytes(),
        ));
    }
    apply_h3_response_policy(&mut hdrs, &effective_policy, request_id, Some(state));
    // 🌊 Run `replace_status` prefix scan and `replace` eligibility before header encoding (#360).
    let bodiless = client_header.method == http::Method::HEAD || cache_header_only;
    let mut response_buffer = state
        .proxy_buffering_at(proxy_index)
        .unwrap_or_default()
        .response
        .map(crate::body_buffer::BufferedBody::new);
    let header_view = if !request_vars.status_replaces().is_empty()
        || !request_vars.response_replaces().is_empty()
    {
        Some(h3_headers_to_map(&hdrs))
    } else {
        None
    };
    let mut current_status = response_status(&hdrs);
    let mut prefetched_chunks: Vec<Bytes> = Vec::new();
    let mut upstream_eof = false;
    let mut pre_clean = true;
    if intercept_file.is_none()
        && intercept_replacement.is_none()
        && !bodiless
        && ResponseContent::for_status(current_status).has_body()
        && let Some(view) = header_view.as_ref()
    {
        let mut status_matcher = match build_h3_status_matcher(
            &client_header.method,
            current_status,
            view,
            request_vars,
        ) {
            Ok(matcher) => matcher,
            Err(err) => {
                session.shutdown().await;
                return Err(err);
            }
        };
        if let Some(matcher) = status_matcher.as_mut() {
            loop {
                match session.read_response_body().await {
                    Ok(Some(bytes)) => {
                        let outgoing = match response_buffer.as_mut() {
                            Some(buffer) => {
                                let was_streaming = buffer.overflowed();
                                let released = buffer.offer(bytes);
                                if !was_streaming && buffer.overflowed() {
                                    crate::body_buffer::report_overflow("response", buffer.limit());
                                }
                                released
                            }
                            None => Some(bytes),
                        };
                        let Some(chunk) = outgoing else { continue };
                        match matcher.offer(chunk, false) {
                            crate::response_replace::StatusMatchVerdict::Pending => continue,
                            crate::response_replace::StatusMatchVerdict::Decided {
                                status_override,
                                buffered,
                            } => {
                                if let Some(code) = status_override {
                                    current_status = code;
                                    set_h3_status(&mut hdrs, code);
                                    if !ResponseContent::for_status(code).has_body() {
                                        upstream_eof = true;
                                    }
                                }
                                prefetched_chunks = buffered;
                                break;
                            }
                        }
                    }
                    Ok(None) => {
                        upstream_eof = true;
                        let held = response_buffer
                            .as_mut()
                            .and_then(|buffer| buffer.finish())
                            .unwrap_or_default();
                        if let crate::response_replace::StatusMatchVerdict::Decided {
                            status_override,
                            buffered,
                        } = matcher.offer(held, true)
                        {
                            if let Some(code) = status_override {
                                current_status = code;
                                set_h3_status(&mut hdrs, code);
                                if !ResponseContent::for_status(code).has_body() {
                                    upstream_eof = true;
                                }
                            }
                            prefetched_chunks = buffered;
                        }
                        break;
                    }
                    Err(error) => {
                        tracing::error!(
                            "❌ H3 upstream read body failed while scanning replace_status: {error}"
                        );
                        pre_clean = false;
                        break;
                    }
                }
            }
        }
    }
    let has_rewritable_body = intercept_file.is_none()
        && intercept_replacement.is_none()
        && !bodiless
        && ResponseContent::for_status(current_status).has_body();
    let mut rewriter = match header_view.as_ref() {
        Some(view) => {
            match build_h3_rewriter(
                &client_header.method,
                current_status,
                view,
                has_rewritable_body,
                request_vars,
            ) {
                Ok(rewriter) => rewriter,
                Err(err) => {
                    session.shutdown().await;
                    return Err(err);
                }
            }
        }
        None => None,
    };
    let rewrote = rewriter.is_some();
    if let Some(active) = rewriter.as_ref() {
        crate::response_encoding::prepare_rewritten_h3_headers(
            &mut hdrs,
            active.is_length_preserving(),
        );
    }

    // 🗜️ Final headers decide encoding, so outer policy cannot restore a strong validator.
    // 🤐 A `HEAD` describes the response its `GET` would receive and has no
    // body: the same decision runs, and the encoder it builds is dropped
    // instead of installed (#264).
    let encode_decision =
        if pingclair_core::encoding::request_allows_encoding(&client_header.headers)
            && intercept_file.is_none()
            && intercept_replacement.is_none()
            && !immediate_stream
        {
            let accepted = client_header
                .headers
                .get("accept-encoding")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            crate::encoding::negotiate(accepted, &state.config.encodings).filter(|_| {
                crate::response_encoding::eligible_h3(&state.config, &state.encode_policy, &hdrs)
            })
        } else {
            None
        };
    let mut encoder = None;
    let mut coding = None;
    if let Some(encoding) = encode_decision {
        match crate::encoding::ResponseEncoder::at_gzip_level(
            encoding,
            state.config.encode.gzip_level,
        ) {
            Ok(built) => {
                coding = Some(built.token());
                if !bodiless {
                    encoder = Some(built);
                }
            }
            Err(error) => tracing::warn!("⚠️ Could not initialize H3 encoder: {error}"),
        }
    }
    let reencoded = coding.is_some();
    if let Some(coding) = coding {
        crate::response_encoding::reencode_h3_headers(&mut hdrs, coding);
    }

    let mut download_pacer = limits.download_bytes_per_sec.map(StreamPacer::new);

    // 🌊 A response-subroute file is a controlled takeover: stream the
    // bounded local body and tear down the unused upstream response instead
    // of making file progress depend on upstream body callbacks.
    if let Some(mut stream) = intercept_file {
        if let Some(driver) = cache_driver.as_mut() {
            driver.disable_for_error_route();
        }
        send_headers(resp_tx, stream_id, hdrs, false).await;
        let mut fin_sent = false;
        while let Some(chunk) = stream
            .read_chunk()
            .map_err(|_| (500, "Response File Read Failed"))?
        {
            let last = stream.is_complete();
            if let Some(delay) = download_pacer
                .as_mut()
                .and_then(|pacer| pacer.delay_for(chunk.len()))
            {
                if request_deadline.is_some_and(|deadline| Instant::now() + delay >= deadline) {
                    session.shutdown().await;
                    return Err((408, "Request Timeout"));
                }
                tokio::time::sleep(delay).await;
            }
            send_body(resp_tx, stream_id, Bytes::from(chunk), last).await;
            fin_sent = last;
        }
        if !fin_sent {
            send_body(resp_tx, stream_id, Bytes::new(), true).await;
        }
        session.shutdown().await;
        return Ok(());
    }

    // 🧊 On a bodyless client answer (`HEAD`, conditional `304`, or `416`) whose
    // upstream request was upgraded to `GET` to fill the cache, send the H3
    // headers with FIN immediately and still drain the upstream body into storage.
    if cache_header_only {
        send_headers(resp_tx, stream_id, hdrs, true).await;
        let mut clean = pre_clean;
        let upstream_mutated = cache_driver
            .as_deref()
            .is_some_and(crate::h3_cache::H3CacheDriver::upstream_headers_mutated);
        let drain_for_cache = cache_driver
            .as_deref()
            .is_some_and(crate::h3_cache::H3CacheDriver::is_miss_streaming);
        if drain_for_cache {
            if clean && !upstream_eof {
                loop {
                    if request_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                        tracing::warn!(
                            "⏱️ H3 whole-request timeout reached while draining cache fill body"
                        );
                        clean = false;
                        break;
                    }
                    match session.read_response_body().await {
                        Ok(Some(bytes)) => {
                            if let Some(driver) = cache_driver.as_mut() {
                                driver.on_upstream_body_chunk(&bytes).await;
                                if !driver.is_miss_streaming() {
                                    // 📏 Caching was disabled mid-stream (for example
                                    // `max_size` exceeded); stop draining a body the
                                    // bodyless client will never receive.
                                    clean = false;
                                    break;
                                }
                            }
                        }
                        Ok(None) => break,
                        Err(error) => {
                            tracing::error!(
                                "❌ H3 upstream read body failed while filling cache: {error}"
                            );
                            clean = false;
                            break;
                        }
                    }
                }
            }
            if let Some(driver) = cache_driver.as_mut() {
                driver.on_upstream_eof(clean).await;
            }
        }
        // 🔒 Never return an undrained `GET`-upgraded session to the keepalive pool.
        if clean
            && (drain_for_cache
                || (!upstream_mutated && client_header.method == http::Method::HEAD))
        {
            connector.release_http_session(session, &peer, None).await;
        } else {
            session.shutdown().await;
        }
        return Ok(());
    }

    send_headers(resp_tx, stream_id, hdrs, false).await;

    // 🌊 Streams the upstream response without committing the final H3 frame early.
    let mut clean = pre_clean;
    let mut replacement_sent = false;
    for chunk in prefetched_chunks {
        if let Some(driver) = cache_driver.as_mut() {
            driver.on_upstream_body_chunk(&chunk).await;
        }
        let Some(chunk) = range_plan.filter_chunk(chunk) else {
            continue;
        };
        match transform_h3_chunk(&mut rewriter, &mut encoder, Some(chunk), false) {
            Ok(Some(bytes)) => {
                pace_h3_body(&mut download_pacer, request_deadline, bytes.len()).await?;
                send_body(resp_tx, stream_id, bytes, false).await;
            }
            Ok(None) => {}
            Err((_, msg)) => {
                tracing::warn!("🚫 {msg}");
                clean = false;
                break;
            }
        }
    }
    if clean && !upstream_eof {
        loop {
            match session.read_response_body().await {
                Ok(Some(bytes)) => {
                    if let Some(replacement) = &intercept_replacement {
                        // 🧭 Feed raw upstream bytes into the cache before emitting
                        // the replacement so hits re-evaluate `handle_response` like H1/H2.
                        if let Some(driver) = cache_driver.as_mut() {
                            driver.on_upstream_body_chunk(&bytes).await;
                        }
                        // 🧭 The static replacement is emitted once; upstream
                        // chunks are drained and discarded so memory stays
                        // bounded by the replacement, not the upstream body.
                        if !replacement_sent {
                            replacement_sent = true;
                            send_body(
                                resp_tx,
                                stream_id,
                                Bytes::from(replacement.body.clone()),
                                false,
                            )
                            .await;
                        }
                        continue;
                    }
                    let outgoing = match response_buffer.as_mut() {
                        Some(buffer) => {
                            let was_streaming = buffer.overflowed();
                            let released = buffer.offer(bytes);
                            if !was_streaming && buffer.overflowed() {
                                crate::body_buffer::report_overflow("response", buffer.limit());
                            }
                            released
                        }
                        None => Some(bytes),
                    };
                    let Some(bytes) = outgoing else { continue };
                    if let Some(driver) = cache_driver.as_mut() {
                        driver.on_upstream_body_chunk(&bytes).await;
                    }
                    let Some(bytes) = range_plan.filter_chunk(bytes) else {
                        continue;
                    };
                    let bytes =
                        match transform_h3_chunk(&mut rewriter, &mut encoder, Some(bytes), false) {
                            Ok(Some(out)) => out,
                            Ok(None) => continue,
                            Err((_, msg)) => {
                                tracing::warn!("🚫 {msg}");
                                clean = false;
                                break;
                            }
                        };

                    if let Some(delay) = download_pacer
                        .as_mut()
                        .and_then(|pacer| pacer.delay_for(bytes.len()))
                    {
                        if request_deadline
                            .is_some_and(|deadline| Instant::now() + delay >= deadline)
                        {
                            tracing::warn!(
                                "⏱️ H3 whole-request timeout reached during response body"
                            );
                            clean = false;
                            break;
                        }
                        tokio::time::sleep(delay).await;
                    }
                    send_body(resp_tx, stream_id, bytes, false).await;
                }
                Ok(None) => {
                    if let Some(replacement) = &intercept_replacement
                        && !replacement_sent
                    {
                        send_body(
                            resp_tx,
                            stream_id,
                            Bytes::from(replacement.body.clone()),
                            false,
                        )
                        .await;
                    }
                    break;
                }
                Err(e) => {
                    tracing::error!("❌ H3 upstream read body failed: {}", e);
                    clean = false;
                    break;
                }
            }
        }
    }

    // 🧱 Release what the response buffer held. This runs on the failed path
    // too: the bytes are already in hand, and dropping them would hand the
    // client a body that is short but framed as complete — a worse failure
    // than the truncation the error path already reports.
    if let Some(bytes) = response_buffer.as_mut().and_then(|buffer| buffer.finish()) {
        if let Some(driver) = cache_driver.as_mut() {
            driver.on_upstream_body_chunk(&bytes).await;
        }
        if let Some(bytes) = range_plan.filter_chunk(bytes) {
            match transform_h3_chunk(&mut rewriter, &mut encoder, Some(bytes), false) {
                Ok(Some(bytes)) => {
                    let delay = download_pacer
                        .as_mut()
                        .and_then(|pacer| pacer.delay_for(bytes.len()));
                    match delay {
                        Some(delay)
                            if request_deadline
                                .is_some_and(|deadline| Instant::now() + delay >= deadline) =>
                        {
                            tracing::warn!(
                                "⏱️ H3 whole-request timeout reached before the buffered response could be sent"
                            );
                            clean = false;
                        }
                        Some(delay) => {
                            tokio::time::sleep(delay).await;
                            send_body(resp_tx, stream_id, bytes, false).await;
                        }
                        None => send_body(resp_tx, stream_id, bytes, false).await,
                    }
                }
                Ok(None) => {}
                Err((_, msg)) => {
                    tracing::warn!("🚫 H3 buffered compression/rewrite failed: {msg}");
                    clean = false;
                }
            }
        }
    }

    if clean && let Some(footer) = range_plan.finish() {
        match transform_h3_chunk(&mut rewriter, &mut encoder, Some(footer), false) {
            Ok(Some(bytes)) => send_body(resp_tx, stream_id, bytes, false).await,
            Ok(None) => {}
            Err((_, msg)) => {
                tracing::warn!("🚫 H3 range footer transform failed: {msg}");
                clean = false;
            }
        }
    }

    if clean && (rewriter.is_some() || encoder.is_some()) {
        match transform_h3_chunk(&mut rewriter, &mut encoder, None, true) {
            Ok(Some(tail)) => send_body(resp_tx, stream_id, tail, false).await,
            Ok(None) => {}
            Err((_, msg)) => {
                tracing::warn!("🚫 H3 compression/rewrite trailer failed: {msg}");
                clean = false;
            }
        }
    }

    // 🧊 Commit complete misses or discard truncated entries before finishing downstream.
    if let Some(driver) = cache_driver.as_mut() {
        driver.on_upstream_eof(clean).await;
    }

    let mut response_trailers = None;
    if clean
        && intercept_replacement.is_none()
        && let HttpSession::H2(h2) = &mut session
    {
        match h2.read_trailers().await {
            Ok(Some(headers)) => {
                let mut trailers = Vec::with_capacity(headers.len());
                for (name, value) in headers.iter() {
                    let lower = name.as_str();
                    if matches!(
                        lower,
                        "connection"
                            | "keep-alive"
                            | "transfer-encoding"
                            | "te"
                            | "trailer"
                            | "upgrade"
                    ) || ((reencoded || rewrote)
                        && matches!(
                            lower,
                            "content-digest" | "repr-digest" | "digest" | "content-md5"
                        ))
                    {
                        continue;
                    }
                    trailers.push(quiche::h3::Header::new(lower.as_bytes(), value.as_bytes()));
                }
                response_trailers = Some(trailers);
            }
            Ok(None) => {}
            Err(e) => {
                tracing::error!("❌ H3 upstream response trailer read failed: {}", e);
                clean = false;
            }
        }
    }

    let completion = if clean {
        H3BodyCompletion::Complete
    } else {
        H3BodyCompletion::Truncated
    };
    finish_h3_response(resp_tx, stream_id, completion, response_trailers).await;

    if clean {
        // ♻️ Returns a fully consumed session to the keepalive pool.
        connector.release_http_session(session, &peer, None).await;
    } else {
        session.shutdown().await;
    }

    Ok(())
}

/// 🧊 Streams a cached, revalidated, or stale HTTP/3 response through the same
/// `handle_response`, conditional/range, `header_down`, `replace`, and `encode`
/// pipeline as a live upstream response.
#[allow(clippy::too_many_arguments)]
async fn serve_h3_cached_response(
    mut driver: Box<crate::h3_cache::H3CacheDriver>,
    state: &crate::server::ProxyState,
    route_index: usize,
    proxy_config: Option<&pingclair_core::config::ReverseProxyConfig>,
    client_header: &RequestHeader,
    effective_uri: &str,
    verified_client_ip: &str,
    request_id: &str,
    response_policy: &ResponseHeaderPolicy,
    stream_id: u64,
    resp_tx: &ResponseSink,
    request_deadline: Option<Instant>,
    request_vars: &crate::http_policy::RequestVars,
    standalone_response_handlers: Option<&[pingclair_core::config::ResponseHandlerConfig]>,
) -> Result<(), HandlerError> {
    let mut base_header = driver.hit_response_header();
    let cached_status = base_header.status.as_u16();

    // 🧭 Evaluate `handle_response` / standalone `intercept` on the stored header.
    let mut intercept_remove: Vec<String> = Vec::new();
    let mut intercept_set: Vec<(String, String)> = Vec::new();
    let mut intercept_status: Option<u16> = None;
    let mut intercept_replacement: Option<crate::http_policy::InterceptedResponse> = None;
    let mut intercept_file: Option<pingclair_static::StreamingFile> = None;
    let mut eval_vars: Option<crate::http_policy::RequestVars> = None;
    {
        let handlers = state
            .config
            .routes
            .get(route_index)
            .and_then(|route| crate::server::find_reverse_proxy_config(&route.handler))
            .map(|config| config.handle_response.as_slice())
            .filter(|handlers| !handlers.is_empty())
            .or(standalone_response_handlers)
            .unwrap_or(&[]);
        if !handlers.is_empty() {
            let mut upstream_headers = base_header.headers.clone();
            strip_connection_named_response_headers(&mut upstream_headers);
            let vars = eval_vars.insert(request_vars.clone());
            if let Some(outcome) = crate::http_policy::evaluate_response_handlers(
                handlers,
                cached_status,
                &upstream_headers,
                vars,
            ) {
                if let Some(file_server) = outcome.file_server {
                    let mut request_path = effective_uri.to_string();
                    if let Some(template) = outcome.request_rewrite {
                        let resolved = crate::server::resolve_caddy_placeholders(
                            &template,
                            client_header,
                            Some(verified_client_ip),
                            "https",
                            vars,
                        );
                        request_path = rewrite_uri(
                            &request_path,
                            None,
                            None,
                            Some(resolved.as_ref()),
                            None,
                            None,
                        );
                    }
                    let root = if file_server.root == "." {
                        vars.get("root").unwrap_or(".").to_string()
                    } else {
                        file_server.root.clone()
                    };
                    let server = state.response_file_server(&file_server, &root);
                    intercept_file = server
                        .serve_streaming(request_path.split('?').next().unwrap_or("/"))
                        .await
                        .map_err(|_| (500, "Response File Server Error"))?;
                    if intercept_file.is_none() {
                        driver.finish_hit().await;
                        return Err((404, "Not Found"));
                    }
                }
                intercept_remove = outcome.header_remove;
                intercept_set = outcome.header_set;
                intercept_status = outcome.passthrough_status;
                intercept_replacement = outcome.replacement;
            }
        }
    }

    let mut effective_status = if intercept_file.is_some() {
        200
    } else {
        intercept_status.unwrap_or(cached_status)
    };
    if intercept_replacement.is_none()
        && intercept_file.is_none()
        && state.intercepts_error_status(effective_status)
    {
        driver.finish_hit().await;
        return Err((effective_status, error_reason(effective_status)));
    }

    let _ = base_header
        .set_status(http::StatusCode::from_u16(effective_status).unwrap_or(http::StatusCode::OK));
    let (header_only, mut range_plan) =
        if intercept_file.is_none() && intercept_replacement.is_none() {
            crate::h3_cache::apply_conditional_and_range(client_header, &mut base_header, true)
        } else {
            (
                client_header.method == http::Method::HEAD,
                crate::h3_cache::RangePlan::new(pingora_proxy::RangeType::None, 0),
            )
        };
    effective_status = base_header.status.as_u16();

    let intercept_vars = eval_vars.as_ref().unwrap_or(request_vars);
    let mut hdrs = Vec::new();
    if let Some(stream) = &intercept_file {
        hdrs.push(quiche::h3::Header::new(b":status", b"200"));
        hdrs.push(quiche::h3::Header::new(
            b"content-type",
            stream.content_type.as_bytes(),
        ));
        hdrs.push(quiche::h3::Header::new(
            b"content-length",
            stream.content_length.as_bytes(),
        ));
        if let Some(value) = &stream.last_modified {
            hdrs.push(quiche::h3::Header::new(b"last-modified", value.as_bytes()));
        }
        if let Some(value) = &stream.etag {
            hdrs.push(quiche::h3::Header::new(b"etag", value.as_bytes()));
        }
        if stream.vary_accept_encoding {
            hdrs.push(quiche::h3::Header::new(b"vary", b"Accept-Encoding"));
        }
        for (name, template) in &intercept_set {
            let resolved = crate::server::resolve_caddy_placeholders(
                template,
                client_header,
                Some(verified_client_ip),
                "https",
                intercept_vars,
            );
            append_h3_validated_response_header(&mut hdrs, name, resolved.as_ref(), &[], true);
        }
    } else if let Some(replacement) = &intercept_replacement {
        hdrs = build_h3_replacement_headers(
            replacement.status,
            replacement.body.len(),
            &replacement.headers,
            client_header,
            verified_client_ip,
            intercept_vars,
        );
    } else {
        hdrs.push(quiche::h3::Header::new(
            b":status",
            effective_status.to_string().as_bytes(),
        ));
        let connection_named = crate::http_policy::connection_named_fields(&base_header.headers);
        for (name, value) in base_header.headers.iter() {
            let lower = name.as_str();
            if is_h3_hop_by_hop_response_header_lower(lower, &connection_named)
                || intercept_remove
                    .iter()
                    .any(|removed| removed.eq_ignore_ascii_case(lower))
            {
                continue;
            }
            hdrs.push(quiche::h3::Header::new(lower.as_bytes(), value.as_bytes()));
        }
        for (name, value) in &intercept_set {
            let resolved = crate::server::resolve_caddy_placeholders(
                value,
                client_header,
                Some(verified_client_ip),
                "https",
                intercept_vars,
            );
            append_h3_validated_response_header(&mut hdrs, name, resolved.as_ref(), &[], false);
        }
    }

    let mut effective_policy = response_policy.clone();
    if let Some(cfg) = &proxy_config {
        crate::server::merge_proxy_down(
            &mut effective_policy,
            cfg,
            client_header,
            "https",
            Some(verified_client_ip),
            request_vars,
        );
    }
    if !effective_policy.suppresses_via() {
        hdrs.push(quiche::h3::Header::new(
            b"via",
            crate::http_policy::via_value(base_header.version).as_bytes(),
        ));
    }
    apply_h3_response_policy(&mut hdrs, &effective_policy, request_id, Some(state));

    let bodiless = client_header.method == http::Method::HEAD || header_only;
    let current_status = response_status(&hdrs);
    let has_rewritable_body = intercept_file.is_none()
        && intercept_replacement.is_none()
        && !bodiless
        && ResponseContent::for_status(current_status).has_body();
    let header_view =
        (!request_vars.response_replaces().is_empty()).then(|| h3_headers_to_map(&hdrs));
    let mut rewriter = match header_view.as_ref() {
        Some(view) => {
            match build_h3_rewriter(
                &client_header.method,
                current_status,
                view,
                has_rewritable_body,
                request_vars,
            ) {
                Ok(rewriter) => rewriter,
                Err(err) => {
                    driver.finish_hit().await;
                    return Err(err);
                }
            }
        }
        None => None,
    };
    if let Some(active) = rewriter.as_ref() {
        crate::response_encoding::prepare_rewritten_h3_headers(
            &mut hdrs,
            active.is_length_preserving(),
        );
    }

    let encode_decision =
        if pingclair_core::encoding::request_allows_encoding(&client_header.headers)
            && intercept_file.is_none()
            && intercept_replacement.is_none()
        {
            let accepted = client_header
                .headers
                .get("accept-encoding")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            crate::encoding::negotiate(accepted, &state.config.encodings).filter(|_| {
                crate::response_encoding::eligible_h3(&state.config, &state.encode_policy, &hdrs)
            })
        } else {
            None
        };
    let mut encoder = None;
    let mut coding = None;
    if let Some(encoding) = encode_decision {
        match crate::encoding::ResponseEncoder::at_gzip_level(
            encoding,
            state.config.encode.gzip_level,
        ) {
            Ok(built) => {
                coding = Some(built.token());
                if !bodiless {
                    encoder = Some(built);
                }
            }
            Err(error) => tracing::warn!("⚠️ Could not initialize H3 encoder: {error}"),
        }
    }
    if let Some(coding) = coding {
        crate::response_encoding::reencode_h3_headers(&mut hdrs, coding);
    }

    if let Some(mut stream) = intercept_file {
        send_headers(resp_tx, stream_id, hdrs, false).await;
        let mut fin_sent = false;
        while let Some(chunk) = stream
            .read_chunk()
            .map_err(|_| (500, "Response File Read Failed"))?
        {
            let last = stream.is_complete();
            send_body(resp_tx, stream_id, Bytes::from(chunk), last).await;
            fin_sent = last;
        }
        if !fin_sent {
            send_body(resp_tx, stream_id, Bytes::new(), true).await;
        }
        driver.finish_hit().await;
        return Ok(());
    }

    if bodiless {
        send_headers(resp_tx, stream_id, hdrs, true).await;
        driver.finish_hit().await;
        return Ok(());
    }

    send_headers(resp_tx, stream_id, hdrs, false).await;

    if let Some(replacement) = &intercept_replacement {
        send_body(
            resp_tx,
            stream_id,
            Bytes::from(replacement.body.clone()),
            false,
        )
        .await;
        driver.finish_hit().await;
        finish_h3_response(resp_tx, stream_id, H3BodyCompletion::Complete, None).await;
        return Ok(());
    }

    let mut clean = true;
    let use_seek_single = range_plan.single_range().is_some() && driver.can_seek_hit();
    let use_seek_multi = range_plan.is_multipart() && driver.can_seek_hit_multipart();
    if use_seek_single && let Some(range) = range_plan.single_range().cloned() {
        if let Err(error) = driver.seek_hit(&range) {
            tracing::error!("❌ H3 cache hit single-range seek failed: {error}");
            clean = false;
        } else {
            range_plan.clear_after_single_seek();
        }
    }

    if clean && use_seek_multi {
        while let Some(range) = range_plan.next_multipart_range() {
            if let Some(part_hdr) = range_plan.multipart_header_for(&range) {
                send_body(resp_tx, stream_id, part_hdr, false).await;
            }
            if let Err(error) = driver.seek_hit_multipart(&range) {
                tracing::error!("❌ H3 cache hit multipart seek failed: {error}");
                clean = false;
                break;
            }
            loop {
                if request_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                    clean = false;
                    break;
                }
                match driver.read_hit_chunk().await {
                    Ok(Some(chunk)) => send_body(resp_tx, stream_id, chunk, false).await,
                    Ok(None) => break,
                    Err(error) => {
                        tracing::error!("❌ H3 cache hit read failed: {error}");
                        clean = false;
                        break;
                    }
                }
            }
            if !clean || !range_plan.should_seek_multipart_again() {
                break;
            }
        }
        if clean && let Some(footer) = range_plan.finish() {
            send_body(resp_tx, stream_id, footer, false).await;
        }
    } else if clean {
        loop {
            if request_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                clean = false;
                break;
            }
            match driver.read_hit_chunk().await {
                Ok(Some(chunk)) => {
                    let Some(bytes) = range_plan.filter_chunk(chunk) else {
                        continue;
                    };
                    match transform_h3_chunk(&mut rewriter, &mut encoder, Some(bytes), false) {
                        Ok(Some(out)) => send_body(resp_tx, stream_id, out, false).await,
                        Ok(None) => {}
                        Err((_, msg)) => {
                            tracing::warn!("🚫 {msg}");
                            clean = false;
                            break;
                        }
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    tracing::error!("❌ H3 cache hit read failed: {error}");
                    clean = false;
                    break;
                }
            }
        }
        if clean && let Some(footer) = range_plan.finish() {
            match transform_h3_chunk(&mut rewriter, &mut encoder, Some(footer), false) {
                Ok(Some(bytes)) => send_body(resp_tx, stream_id, bytes, false).await,
                Ok(None) => {}
                Err((_, msg)) => {
                    tracing::warn!("🚫 H3 cache hit range footer transform failed: {msg}");
                    clean = false;
                }
            }
        }
        if clean && (rewriter.is_some() || encoder.is_some()) {
            match transform_h3_chunk(&mut rewriter, &mut encoder, None, true) {
                Ok(Some(tail)) => send_body(resp_tx, stream_id, tail, false).await,
                Ok(None) => {}
                Err((_, msg)) => {
                    tracing::warn!("🚫 H3 cache hit compression/rewrite trailer failed: {msg}");
                    clean = false;
                }
            }
        }
    }

    driver.finish_hit().await;
    let completion = if clean {
        H3BodyCompletion::Complete
    } else {
        H3BodyCompletion::Truncated
    };
    finish_h3_response(resp_tx, stream_id, completion, None).await;
    Ok(())
}

// MARK: - Response channel helpers

/// 🧭 Converts H3 response header slice into a `HeaderMap` for matcher/eligibility checks (#360).
/// 🧹 Removes fields nominated by an origin's `Connection` header before
/// `handle_response` or `copy_response_headers` reads them (RFC 9110 §7.6.1).
fn strip_connection_named_response_headers(headers: &mut http::HeaderMap) {
    for name in crate::http_policy::connection_named_fields(headers) {
        headers.remove(name.as_ref());
    }
}

/// 🚫 Whether a lowercased response field name belongs to the origin hop and
/// must not be forwarded over HTTP/3 (RFC 9110 §7.6.1 / RFC 9114 §4.2).
fn is_h3_hop_by_hop_response_header_lower(lower: &str, connection_named: &[Box<str>]) -> bool {
    crate::http_policy::HOP_BY_HOP_RESPONSE.contains(&lower)
        || matches!(
            lower,
            "connection" | "keep-alive" | "transfer-encoding" | "te" | "trailer" | "upgrade"
        )
        || connection_named
            .iter()
            .any(|removed| removed.as_ref().eq_ignore_ascii_case(lower))
}

/// 🛡️ Validates a response header name and value before encoding it for H3,
/// rejecting control characters (CR/LF/NUL) and hop-by-hop fields.
fn append_h3_validated_response_header(
    headers: &mut Vec<quiche::h3::Header>,
    name: &str,
    value: &str,
    origin_connection_named: &[Box<str>],
    skip_content_length: bool,
) {
    let Ok(header_name) = http::header::HeaderName::from_bytes(name.as_bytes()) else {
        tracing::warn!(header = %name, "🚫 H3 handle_response names an invalid header");
        return;
    };
    let Ok(header_value) = http::HeaderValue::from_str(value) else {
        tracing::warn!(header = %name, "🚫 H3 handle_response produced an invalid header value");
        return;
    };
    let lower = header_name.as_str();
    if (skip_content_length && lower == "content-length")
        || is_h3_hop_by_hop_response_header_lower(lower, origin_connection_named)
    {
        return;
    }
    headers.push(quiche::h3::Header::new(
        lower.as_bytes(),
        header_value.as_bytes(),
    ));
}

/// 🧩 Builds validated, hop-by-hop-filtered H3 headers for a
/// `handle_response` replacement, matching H1/H2 placeholder resolution.
fn build_h3_replacement_headers(
    status: u16,
    body_len: usize,
    replacement_headers: &BTreeMap<String, String>,
    request_header: &RequestHeader,
    verified_client_ip: &str,
    vars: &crate::http_policy::RequestVars,
) -> Vec<quiche::h3::Header> {
    let mut headers = Vec::with_capacity(replacement_headers.len() + 2);
    headers.push(quiche::h3::Header::new(
        b":status",
        status.to_string().as_bytes(),
    ));
    for (name, template) in replacement_headers {
        let resolved = crate::server::resolve_caddy_placeholders(
            template,
            request_header,
            Some(verified_client_ip),
            "https",
            vars,
        );
        append_h3_validated_response_header(&mut headers, name, resolved.as_ref(), &[], true);
    }
    headers.push(quiche::h3::Header::new(
        b"content-length",
        body_len.to_string().as_bytes(),
    ));
    headers
}

/// 🔁 Applies `header_up >Field` regex replacements on the outbound H3 request,
/// matching `ProxyService::apply_request_header_ops` in `server.rs`.
fn apply_h3_request_header_replacements(
    target: &mut RequestHeader,
    replacements: &[pingclair_core::config::HeaderReplacement],
    state: &ProxyState,
    route_index: usize,
    error_route: Option<usize>,
    verified_client_ip: Option<&str>,
    request_vars: &crate::http_policy::RequestVars,
) {
    for replacement in replacements {
        let Some((regex, resolved_replacement)) = crate::server::compiled_header_replacement(
            state,
            route_index,
            error_route,
            replacement,
            target,
            verified_client_ip,
            "https",
            request_vars,
        ) else {
            continue;
        };
        let existing: Vec<String> = target
            .headers
            .get_all(&replacement.field)
            .iter()
            .filter_map(|value| value.to_str().ok().map(str::to_owned))
            .collect();
        if existing.is_empty() {
            continue;
        }
        let _ = target.remove_header(&replacement.field);
        for value in existing {
            let rewritten = regex.replace_all(&value, resolved_replacement.as_str());
            if target
                .append_header(replacement.field.clone(), rewritten.as_ref())
                .is_err()
            {
                tracing::warn!(
                    header = %replacement.field,
                    "🚫 header_up replacement produced an invalid value"
                );
            }
        }
    }
}

fn h3_headers_to_map(headers: &[quiche::h3::Header]) -> http::HeaderMap {
    let mut map = http::HeaderMap::new();
    for header in headers {
        if header.name().starts_with(b":") {
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            http::header::HeaderName::from_bytes(header.name()),
            http::header::HeaderValue::from_bytes(header.value()),
        ) {
            map.append(name, value);
        }
    }
    map
}

/// 🔢 Rewrites the `:status` pseudo-header in an H3 header list and clears length
/// fields if the target status is bodiless (#360).
fn set_h3_status(headers: &mut Vec<quiche::h3::Header>, status: u16) {
    let code_str = status.to_string();
    let mut replaced = false;
    for header in headers.iter_mut() {
        if header.name() == b":status" {
            *header = quiche::h3::Header::new(b":status", code_str.as_bytes());
            replaced = true;
            break;
        }
    }
    if !replaced {
        headers.insert(0, quiche::h3::Header::new(b":status", code_str.as_bytes()));
    }
    if !ResponseContent::for_status(status).allows_content_length() {
        headers.retain(|h| !h.name().eq_ignore_ascii_case(b"content-length"));
    }
}

/// 🔢 Builds an H3 [`StatusBodyMatcher`] when `replace_status` applies, or rejects compressed origins (#360).
fn build_h3_status_matcher(
    method: &http::Method,
    status: u16,
    headers: &http::HeaderMap,
    request_vars: &crate::http_policy::RequestVars,
) -> Result<Option<crate::response_replace::StatusBodyMatcher>, HandlerError> {
    let plans = request_vars.status_replaces();
    if plans.is_empty() {
        return Ok(None);
    }
    let mut eligible = Vec::new();
    for plan in plans {
        match crate::response_replace::evaluate_response_eligibility(
            method,
            status,
            headers,
            plan.matcher.as_ref(),
            plan.on_compressed,
            true,
        ) {
            crate::response_replace::ReplaceEligibility::Eligible => {
                eligible.push(Arc::clone(plan));
            }
            crate::response_replace::ReplaceEligibility::Skip => {}
            crate::response_replace::ReplaceEligibility::RefuseCompressed => {
                return Err((502, "Bad Gateway"));
            }
        }
    }
    Ok(crate::response_replace::StatusBodyMatcher::new(&eligible))
}

/// 🌊 Builds an H3 [`ResponseBodyRewriter`] when `replace` applies, or rejects compressed origins (#360).
fn build_h3_rewriter(
    method: &http::Method,
    status: u16,
    headers: &http::HeaderMap,
    has_body: bool,
    request_vars: &crate::http_policy::RequestVars,
) -> Result<Option<crate::response_replace::ResponseBodyRewriter>, HandlerError> {
    let plans = request_vars.response_replaces();
    if plans.is_empty() {
        return Ok(None);
    }
    let mut eligible = Vec::new();
    for plan in plans {
        match crate::response_replace::evaluate_response_eligibility(
            method,
            status,
            headers,
            plan.matcher.as_ref(),
            plan.on_compressed,
            false,
        ) {
            crate::response_replace::ReplaceEligibility::Eligible => {
                eligible.push(Arc::clone(plan));
            }
            crate::response_replace::ReplaceEligibility::Skip => {}
            crate::response_replace::ReplaceEligibility::RefuseCompressed => {
                return Err((502, "Bad Gateway"));
            }
        }
    }
    if !has_body || eligible.is_empty() {
        return Ok(None);
    }
    let is_sse = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(crate::server::is_streaming_content_type);
    Ok(crate::response_replace::ResponseBodyRewriter::new(
        &eligible, is_sse,
    ))
}

/// 🌊 Runs streaming body replacement ahead of H3 compression on one chunk or EOF (#360).
fn transform_h3_chunk(
    rewriter: &mut Option<crate::response_replace::ResponseBodyRewriter>,
    encoder: &mut Option<crate::encoding::ResponseEncoder>,
    bytes: Option<Bytes>,
    end_of_stream: bool,
) -> Result<Option<Bytes>, HandlerError> {
    let mut staged = if end_of_stream {
        if let Some(mut active) = rewriter.take() {
            let out = active.feed(bytes.unwrap_or_default(), true);
            (!out.is_empty()).then_some(out)
        } else {
            bytes
        }
    } else if let Some(active) = rewriter.as_mut() {
        let Some(chunk) = bytes else {
            return Ok(None);
        };
        if chunk.is_empty() {
            return Ok(None);
        }
        let out = active.feed(chunk, false);
        if out.is_empty() {
            return Ok(None);
        }
        Some(out)
    } else {
        bytes
    };

    if encoder.is_none() && staged.is_none() && !end_of_stream {
        return Ok(None);
    }
    crate::encoding::stream_chunk(encoder, &mut staged, end_of_stream)
        .map_err(|_| (500, "H3 Compression Failed"))?;
    Ok(staged.filter(|out| !out.is_empty()))
}

/// 🌊 A local HTTP/3 body that stays bounded while response policy runs.
enum H3LocalBody {
    Bytes(Bytes),
    /// 📂 Boxed: `StreamingFile` carries a file handle and its response
    /// metadata, and the bytes variant should not pay for that in padding.
    File(Box<pingclair_static::StreamingFile>),
}

/// 🧭 Evaluates and sends one local HTTP/3 response through shared interception policy.
#[allow(clippy::too_many_arguments)]
async fn send_h3_local_response(
    resp_tx: &ResponseSink,
    stream_id: u64,
    state: &ProxyState,
    request_header: &RequestHeader,
    effective_uri: &str,
    verified_client_ip: &str,
    request_vars: &crate::http_policy::RequestVars,
    response_handlers: Option<&[pingclair_core::config::ResponseHandlerConfig]>,
    mut status: u16,
    mut headers: http::HeaderMap,
    mut body: H3LocalBody,
    policy: &ResponseHeaderPolicy,
    request_id: &str,
    request_deadline: Option<Instant>,
    download_pacer: &mut Option<StreamPacer>,
) -> Result<(), HandlerError> {
    if let Some(handlers) = response_handlers.filter(|handlers| !handlers.is_empty()) {
        let mut eval_vars = request_vars.clone();
        eval_vars.set("http.reverse_proxy.status_code", status.to_string());
        if let Some(outcome) = crate::http_policy::evaluate_response_handlers(
            handlers,
            status,
            &headers,
            &mut eval_vars,
        ) {
            if let Some(file_server) = outcome.file_server {
                let mut request_path = effective_uri.to_string();
                if let Some(template) = outcome.request_rewrite {
                    let resolved = crate::server::resolve_caddy_placeholders(
                        &template,
                        request_header,
                        Some(verified_client_ip),
                        "https",
                        &eval_vars,
                    );
                    request_path = rewrite_uri(
                        &request_path,
                        None,
                        None,
                        Some(resolved.as_ref()),
                        None,
                        None,
                    );
                }
                let root = if file_server.root == "." {
                    eval_vars.get("root").unwrap_or(".").to_string()
                } else {
                    file_server.root.clone()
                };
                let server = state.response_file_server(&file_server, &root);
                let Some(stream) = server
                    .serve_streaming(request_path.split('?').next().unwrap_or("/"))
                    .await
                    .map_err(|_| (500, "Response File Server Error"))?
                else {
                    tracing::warn!(
                        path = request_path,
                        root,
                        "⚠️ H3 response file server found no file; raising a routable 404"
                    );
                    return Err((404, "Not Found"));
                };
                status = 200;
                headers.clear();
                headers.insert("content-type", stream.content_type.clone());
                headers.insert("content-length", stream.content_length.clone());
                if let Some(value) = &stream.last_modified {
                    headers.insert("last-modified", value.clone());
                }
                if let Some(value) = &stream.etag {
                    headers.insert("etag", value.clone());
                }
                if stream.vary_accept_encoding {
                    crate::response_encoding::vary_map_on_accept_encoding(&mut headers);
                }
                body = H3LocalBody::File(Box::new(stream));
            } else if let Some(replacement) = outcome.replacement {
                status = replacement.status;
                headers.clear();
                for (name, template) in replacement.headers {
                    let resolved = crate::server::resolve_caddy_placeholders(
                        &template,
                        request_header,
                        Some(verified_client_ip),
                        "https",
                        &eval_vars,
                    );
                    if let (Ok(name), Ok(value)) = (
                        http::header::HeaderName::from_bytes(name.as_bytes()),
                        http::HeaderValue::from_str(resolved.as_ref()),
                    ) {
                        headers.insert(name, value);
                    }
                }
                body = H3LocalBody::Bytes(Bytes::from(replacement.body));
            } else {
                if let Some(replacement_status) = outcome.passthrough_status {
                    status = replacement_status;
                }
                for name in outcome.header_remove {
                    headers.remove(name);
                }
                for (name, template) in outcome.header_set {
                    let resolved = crate::server::resolve_caddy_placeholders(
                        &template,
                        request_header,
                        Some(verified_client_ip),
                        "https",
                        &eval_vars,
                    );
                    if let (Ok(name), Ok(value)) = (
                        http::header::HeaderName::from_bytes(name.as_bytes()),
                        http::HeaderValue::from_str(resolved.as_ref()),
                    ) {
                        headers.insert(name, value);
                    }
                }
            }
        }
    }

    headers.remove("content-length");
    let content_length = match &body {
        H3LocalBody::Bytes(bytes) => bytes.len() as u64,
        H3LocalBody::File(stream) => stream.content_length(),
    };
    // 🧊 Only a status that carries content gets a length measured from the
    // body built here. A 304's empty body is not its representation, so
    // `content-length: 0` on it would tell a cache the file is empty
    // (RFC 9110 §8.6).
    if ResponseContent::for_status(status).has_body() {
        headers.insert(
            "content-length",
            http::HeaderValue::from_str(&content_length.to_string())
                .map_err(|_| (500, "Invalid Response Content Length"))?,
        );
    }
    let mut status_matcher =
        build_h3_status_matcher(&request_header.method, status, &headers, request_vars)?;
    let mut prefetched_file_chunks: Vec<Bytes> = Vec::new();
    let mut file_eof = false;
    if let Some(matcher) = status_matcher.as_mut() {
        match &mut body {
            H3LocalBody::Bytes(bytes) => {
                if let crate::response_replace::StatusMatchVerdict::Decided {
                    status_override: Some(code),
                    ..
                } = matcher.offer(bytes.clone(), true)
                {
                    status = code;
                }
            }
            H3LocalBody::File(stream) => loop {
                match stream
                    .read_chunk()
                    .map_err(|_| (500, "Response File Read Failed"))?
                {
                    Some(chunk) => {
                        let last = stream.is_complete();
                        match matcher.offer(Bytes::from(chunk), last) {
                            crate::response_replace::StatusMatchVerdict::Pending => {
                                if last {
                                    file_eof = true;
                                    break;
                                }
                            }
                            crate::response_replace::StatusMatchVerdict::Decided {
                                status_override,
                                buffered,
                            } => {
                                if let Some(code) = status_override {
                                    status = code;
                                }
                                prefetched_file_chunks = buffered;
                                file_eof = last;
                                break;
                            }
                        }
                    }
                    None => {
                        file_eof = true;
                        if let crate::response_replace::StatusMatchVerdict::Decided {
                            status_override,
                            buffered,
                        } = matcher.offer(Bytes::new(), true)
                        {
                            if let Some(code) = status_override {
                                status = code;
                            }
                            prefetched_file_chunks = buffered;
                        }
                        break;
                    }
                }
            },
        }
    }
    if !ResponseContent::for_status(status).allows_content_length() {
        headers.remove("content-length");
    }
    let mut h3_headers = vec![quiche::h3::Header::new(
        b":status",
        status.to_string().as_bytes(),
    )];
    for (name, value) in &headers {
        let lower = name.as_str();
        if is_h3_hop_by_hop_response_header_lower(lower, &[]) {
            continue;
        }
        h3_headers.push(quiche::h3::Header::new(lower.as_bytes(), value.as_bytes()));
    }
    apply_h3_response_policy(&mut h3_headers, policy, request_id, Some(state));
    let bodiless = request_header.method == http::Method::HEAD
        || !ResponseContent::for_status(status).has_body()
        || match &body {
            H3LocalBody::Bytes(bytes) => bytes.is_empty(),
            H3LocalBody::File(_) => false,
        };
    let mut rewriter = build_h3_rewriter(
        &request_header.method,
        status,
        &h3_headers_to_map(&h3_headers),
        !bodiless,
        request_vars,
    )?;
    if let Some(active) = rewriter.as_ref() {
        crate::response_encoding::prepare_rewritten_h3_headers(
            &mut h3_headers,
            active.is_length_preserving(),
        );
    }
    let mut encoder = None;
    if (!request_vars.response_replaces().is_empty() || !request_vars.status_replaces().is_empty())
        && !bodiless
        && pingclair_core::encoding::request_allows_encoding(&request_header.headers)
        && let accepted = request_header
            .headers
            .get("accept-encoding")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
        && let Some(encoding) = crate::encoding::negotiate(accepted, &state.config.encodings)
            .filter(|_| {
                crate::response_encoding::eligible_h3(
                    &state.config,
                    &state.encode_policy,
                    &h3_headers,
                )
            })
        && let Ok(built) = crate::encoding::ResponseEncoder::at_gzip_level(
            encoding,
            state.config.encode.gzip_level,
        )
    {
        crate::response_encoding::reencode_h3_headers(&mut h3_headers, built.token());
        encoder = Some(built);
    }
    let header_ends_stream = bodiless
        || (content_length == 0
            && rewriter.is_none()
            && encoder.is_none()
            && matches!(&body, H3LocalBody::Bytes(_)));
    send_headers(resp_tx, stream_id, h3_headers, header_ends_stream).await;

    // 🤐 The worker would discard these bytes for `HEAD` anyway; returning
    // here means a large file is never read just to be thrown away.
    if request_header.method == http::Method::HEAD || header_ends_stream {
        return Ok(());
    }

    match body {
        H3LocalBody::Bytes(bytes) => {
            if let Some(out) = transform_h3_chunk(&mut rewriter, &mut encoder, Some(bytes), true)? {
                pace_h3_body(download_pacer, request_deadline, out.len()).await?;
                send_body(resp_tx, stream_id, out, true).await;
            } else {
                send_body(resp_tx, stream_id, Bytes::new(), true).await;
            }
        }
        H3LocalBody::File(mut stream) => {
            for chunk in prefetched_file_chunks {
                if let Some(out) =
                    transform_h3_chunk(&mut rewriter, &mut encoder, Some(chunk), false)?
                {
                    pace_h3_body(download_pacer, request_deadline, out.len()).await?;
                    send_body(resp_tx, stream_id, out, false).await;
                }
            }
            if !file_eof {
                while let Some(chunk) = stream
                    .read_chunk()
                    .map_err(|_| (500, "Response File Read Failed"))?
                {
                    if let Some(out) = transform_h3_chunk(
                        &mut rewriter,
                        &mut encoder,
                        Some(Bytes::from(chunk)),
                        false,
                    )? {
                        pace_h3_body(download_pacer, request_deadline, out.len()).await?;
                        send_body(resp_tx, stream_id, out, false).await;
                    }
                }
            }
            if let Some(tail) = transform_h3_chunk(&mut rewriter, &mut encoder, None, true)? {
                pace_h3_body(download_pacer, request_deadline, tail.len()).await?;
                send_body(resp_tx, stream_id, tail, true).await;
            } else {
                send_body(resp_tx, stream_id, Bytes::new(), true).await;
            }
        }
    }
    Ok(())
}

/// 🧩 Replaces one H3 response header while preserving unrelated values.
///
/// 🍃 The lowercase copy is only made when the name is not already lowercase,
/// which it almost never is: every call site inside this file passes a literal
/// (`server`, `x-request-id`, the security headers), and a `HeaderName` is
/// stored lowercase to begin with. `apply_h3_response_policy` calls this
/// roughly ten times per response, so the unconditional `to_ascii_lowercase`
/// this replaces was ten allocations per response, each byte-identical to its
/// input. HTTP/3 still requires the lowercase form, so the conversion stays —
/// it just stops running when there is nothing to convert.
fn set_h3_header(headers: &mut Vec<quiche::h3::Header>, name: &str, value: &str) {
    let normalized = if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(name.to_ascii_lowercase())
    } else {
        Cow::Borrowed(name)
    };
    headers.retain(|header| !header.name().eq_ignore_ascii_case(normalized.as_bytes()));
    headers.push(quiche::h3::Header::new(
        normalized.as_bytes(),
        value.as_bytes(),
    ));
}

/// 🧼 Trims SP/HTAB padding from every H3 field value.
///
/// RFC 9114 §10.3 forbids a field value that starts or ends with SP/HTAB, and
/// the value may come from the origin or from a configured `header`
/// directive. The HTTP/1 path never sees the padding because its parser strips
/// it; H2/H3 have to strip it themselves (#256).
fn trim_h3_field_padding(headers: &mut Vec<quiche::h3::Header>) {
    let padded = |header: &quiche::h3::Header| {
        crate::http_policy::trim_field_value_ows(header.value()).len() != header.value().len()
    };
    if !headers.iter().any(padded) {
        return;
    }
    *headers = std::mem::take(headers)
        .into_iter()
        .map(|header| {
            let value = crate::http_policy::trim_field_value_ows(header.value()).to_vec();
            quiche::h3::Header::new(header.name(), &value)
        })
        .collect();
}

/// 🔎 The header view a response matcher asks for, and nothing else.
///
/// 📌 Only the names the matcher mentions are copied. A `match { header
/// Content-Type … }` gate does not need the other fifteen fields of the
/// response, and copying all of them would put a map allocation on every gated
/// H3 response — on the transport whose whole point is that the response is
/// handed over as a list of borrowed byte slices.
fn gate_header_view(
    headers: &[quiche::h3::Header],
    matcher: &pingclair_core::config::ResponseMatcher,
) -> http::HeaderMap {
    let mut view = http::HeaderMap::new();
    for name in matcher.headers.keys() {
        let Ok(header_name) = http::HeaderName::from_bytes(name.as_bytes()) else {
            continue;
        };
        for header in headers {
            if header.name().eq_ignore_ascii_case(name.as_bytes())
                && let Ok(value) = http::HeaderValue::from_bytes(header.value())
            {
                view.append(header_name.clone(), value);
            }
        }
    }
    view
}

/// 🛡️ Applies transport-neutral middleware and vhost security headers to H3.
///
/// Mirrors [`ResponseHeaderPolicy::apply_pingora`] step for step — unconditional
/// operations, then gated blocks in application order, then the fields every
/// response carries — because a configuration has to mean one thing on both
/// transports.
fn apply_h3_response_policy(
    headers: &mut Vec<quiche::h3::Header>,
    policy: &ResponseHeaderPolicy,
    request_id: &str,
    state: Option<&ProxyState>,
) {
    let varies_by_encoding = crate::response_encoding::vary_h3_covers_accept_encoding(headers);
    apply_h3_ops(headers, policy);

    let mut suppress_server = policy.suppresses_server();
    for block in policy.gated_blocks() {
        // 🧭 The gate is evaluated against the response as it stands, which is
        // what upstream's wrapper nesting leaves in place by the time each
        // block's turn comes. H3's response *is* this list: `:status` is
        // written into it before the policy is applied, so the status is read
        // back rather than threaded through eleven call sites as a second copy
        // of the same fact.
        let matches = crate::http_policy::response_matcher_matches(
            &block.require,
            response_status(headers),
            &gate_header_view(headers, &block.require),
        );
        if !matches {
            continue;
        }
        apply_h3_ops(headers, &block.ops);
        // 🧭 `-Server` inside a block that did not apply must not remove the
        // field, so the flag is read from the block rather than the policy.
        suppress_server |= block.ops.suppresses_server();
    }

    apply_h3_trailer_headers(headers, suppress_server, request_id, state);
    // 🧊 Final header policy must preserve the selected body's cache key.
    if varies_by_encoding
        || state.is_some_and(|state| {
            crate::response_encoding::should_vary(&state.config, response_status(headers))
        })
    {
        crate::response_encoding::vary_h3_on_accept_encoding(headers);
    }
}

/// 🧩 One block's operations on an H3 response, in upstream's order.
///
/// Split out so a gated block runs the same code as an unconditional one; the
/// two would otherwise be a pair of sequences to keep in step by hand.
fn apply_h3_ops(headers: &mut Vec<quiche::h3::Header>, policy: &ResponseHeaderPolicy) {
    // 🧾 The body's own writer declared this before the policy runs; it is the
    // only value the message can honour (#261).
    let written_length = headers
        .iter()
        .find(|header| header.name().eq_ignore_ascii_case(b"content-length"))
        .map(|header| header.value().to_vec());
    for (name, value) in policy.set_headers() {
        set_h3_header(headers, name, value);
    }
    for (name, value) in policy.add_headers() {
        headers.push(quiche::h3::Header::new(name.as_bytes(), value.as_bytes()));
    }
    // 🔁 After set and add, before remove — the same order the H1/H2 policy
    // applies, so the same configuration cannot mean two things.
    for (field, pattern, replacement) in policy.replacements() {
        let mut rewritten = Vec::new();
        headers.retain(|header| {
            if !header.name().eq_ignore_ascii_case(field.as_bytes()) {
                return true;
            }
            if let Ok(value) = std::str::from_utf8(header.value()) {
                rewritten.push(pattern.replace_all(value, replacement).into_owned());
            }
            false
        });
        for value in rewritten {
            headers.push(quiche::h3::Header::new(field.as_bytes(), value.as_bytes()));
        }
    }
    for (name, value) in policy.default_headers() {
        if !headers
            .iter()
            .any(|header| header.name().eq_ignore_ascii_case(name.as_bytes()))
        {
            headers.push(quiche::h3::Header::new(name.as_bytes(), value.as_bytes()));
        }
    }
    for name in policy.removed_headers() {
        headers.retain(|header| !header.name().eq_ignore_ascii_case(name.as_bytes()));
    }
    match crate::http_policy::content_length_verdict(
        written_length.as_deref(),
        headers
            .iter()
            .find(|header| header.name().eq_ignore_ascii_case(b"content-length"))
            .map(|header| header.value()),
    ) {
        crate::http_policy::ContentLengthVerdict::Keep => {}
        crate::http_policy::ContentLengthVerdict::Restore => {
            if let Some(written) = written_length.as_deref() {
                set_h3_header(headers, "content-length", &String::from_utf8_lossy(written));
            }
        }
        crate::http_policy::ContentLengthVerdict::Drop => {
            headers.retain(|header| !header.name().eq_ignore_ascii_case(b"content-length"));
        }
    }
}

/// 🏁 The fields that go on every H3 response once the policy has run.
///
/// `suppress_server` arrives decided rather than read from the policy, because
/// only the caller knows which gated blocks matched: a `-Server` inside a block
/// that did not apply must not remove the field.
fn apply_h3_trailer_headers(
    headers: &mut Vec<quiche::h3::Header>,
    suppress_server: bool,
    request_id: &str,
    state: Option<&ProxyState>,
) {
    if suppress_server {
        headers.retain(|header| !header.name().eq_ignore_ascii_case(b"server"));
    } else if !headers
        .iter()
        .any(|header| header.name().eq_ignore_ascii_case(b"server"))
    {
        // 🏷️ Same rule as the H1/H2 path: the upstream's own `Server` field
        // line survives, and ours appears only when nothing else identified
        // the response (#159).
        set_h3_header(headers, "server", "Pingclair");
    }
    set_h3_header(headers, "x-request-id", request_id);

    let Some(state) = state.filter(|state| state.config.security.enabled) else {
        return;
    };
    let security = &state.config.security;
    set_h3_header(
        headers,
        "x-content-type-options",
        &security.x_content_type_options,
    );
    set_h3_header(headers, "x-frame-options", &security.x_frame_options);
    set_h3_header(headers, "x-xss-protection", &security.x_xss_protection);
    set_h3_header(
        headers,
        "x-permitted-cross-domain-policies",
        &security.x_permitted_cross_domain,
    );
    set_h3_header(headers, "referrer-policy", &security.referrer_policy);
    set_h3_header(headers, "permissions-policy", &security.permissions_policy);
    // 🔐 HTTP/3 is always encrypted, so the only question is whether a value
    // is already there; an operator's `header` or the upstream's wins.
    if let Some(value) = state.strict_transport.builtin()
        && !headers.iter().any(|header| {
            header
                .name()
                .eq_ignore_ascii_case(b"strict-transport-security")
        })
    {
        headers.push(quiche::h3::Header::new(
            b"strict-transport-security",
            value.as_bytes(),
        ));
    }
    if let Some(csp) = &security.csp {
        set_h3_header(headers, "content-security-policy", csp);
    }
}

/// 📤 Sends one middleware-generated H3 response with the shared header policy.
#[allow(clippy::too_many_arguments)]
async fn send_immediate_response(
    resp_tx: &ResponseSink,
    stream_id: u64,
    response: H3ImmediateResponse,
    policy: &ResponseHeaderPolicy,
    request_id: &str,
    state: &ProxyState,
    request_header: &RequestHeader,
    effective_uri: &str,
    verified_client_ip: &str,
    request_vars: &crate::http_policy::RequestVars,
    response_handlers: Option<&[pingclair_core::config::ResponseHandlerConfig]>,
) -> Result<(), HandlerError> {
    let body = response.body.into_bytes();
    let mut pacer = state
        .config
        .limits
        .download_bytes_per_sec
        .map(StreamPacer::new);
    let has_content_type = response
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("content-type"));
    let mut headers = http::HeaderMap::new();
    if !body.is_empty() && !has_content_type {
        headers.insert("content-type", http::HeaderValue::from_static("text/plain"));
    }
    for (name, value) in response.headers {
        if let (Ok(name), Ok(value)) = (
            http::header::HeaderName::from_bytes(name.as_bytes()),
            http::HeaderValue::from_str(&value),
        ) {
            headers.insert(name, value);
        }
    }
    let request_deadline = state
        .config
        .limits
        .request_timeout_ms
        .map(|value| Instant::now() + Duration::from_millis(value));
    send_h3_local_response(
        resp_tx,
        stream_id,
        state,
        request_header,
        effective_uri,
        verified_client_ip,
        request_vars,
        response_handlers,
        response.status,
        headers,
        H3LocalBody::Bytes(Bytes::from(body)),
        policy,
        request_id,
        request_deadline,
        &mut pacer,
    )
    .await
}

async fn send_headers(
    resp_tx: &ResponseSink,
    stream_id: u64,
    headers: Vec<quiche::h3::Header>,
    fin: bool,
) {
    resp_tx.observe_headers(&headers);
    let _ = resp_tx
        .tx
        .send(RespEvent {
            stream_id,
            msg: RespMsg::Headers(headers, fin),
        })
        .await;
}

/// 💡 Hands one informational response to the worker.
///
/// Deliberately does not call `observe_headers`: a hint is not the answer, so
/// it must not become the status the access log and the metrics report.
async fn send_informational(
    resp_tx: &ResponseSink,
    stream_id: u64,
    headers: Vec<quiche::h3::Header>,
) {
    let _ = resp_tx
        .tx
        .send(RespEvent {
            stream_id,
            msg: RespMsg::Informational(headers),
        })
        .await;
}

async fn send_body(resp_tx: &ResponseSink, stream_id: u64, bytes: Bytes, fin: bool) {
    resp_tx.observe_body_bytes(&bytes);
    let _ = resp_tx
        .tx
        .send(RespEvent {
            stream_id,
            msg: RespMsg::Body(bytes, fin),
        })
        .await;
}

/// 🔪 Asks the worker to reset this stream instead of finishing it.
///
/// `RequestCancelled` is for `abort`, which declines to answer at all.
/// `InternalError` is for a response that broke after it started (RFC 9114
/// §8.1: "an internal error has occurred in the HTTP stack") — the upstream
/// or a deadline failed, not the client, so no request-side code fits.
///
/// Deliberately does not call `observe_headers`/`observe_body`: nothing more
/// goes out, so the access log keeps whatever status (possibly zero) was
/// already sent — the truthful record, and how the H1/H2 side logs it too.
async fn send_reset(resp_tx: &ResponseSink, stream_id: u64, code: quiche::h3::WireErrorCode) {
    let _ = resp_tx
        .tx
        .send(RespEvent {
            stream_id,
            msg: RespMsg::Abort(code),
        })
        .await;
}

/// 🏁 Ends a streamed response: trailers or a clean FIN when every byte
/// arrived, a reset when it did not.
///
/// 🚫 A failed upstream read or a missed deadline leaves the body short, and
/// a FIN would frame that short body as the whole message — RFC 9114 §4.1.2
/// makes it malformed when a `content-length` was sent, and without one the
/// client cannot tell at all. Resetting is the only signal HTTP/3 has left
/// once the headers are out.
async fn finish_h3_response(
    resp_tx: &ResponseSink,
    stream_id: u64,
    completion: H3BodyCompletion,
    trailers: Option<Vec<quiche::h3::Header>>,
) {
    match completion {
        H3BodyCompletion::Truncated => {
            send_reset(resp_tx, stream_id, quiche::h3::WireErrorCode::InternalError).await;
        }
        H3BodyCompletion::Complete => match trailers.filter(|trailers| !trailers.is_empty()) {
            Some(trailers) => send_trailers(resp_tx, stream_id, trailers).await,
            None => send_body(resp_tx, stream_id, Bytes::new(), true).await,
        },
    }
}

/// 🏁 Whether a streamed response body reached its end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum H3BodyCompletion {
    Complete,
    Truncated,
}

/// 🧾 Queues H3 response trailers after every response body chunk.
async fn send_trailers(resp_tx: &ResponseSink, stream_id: u64, headers: Vec<quiche::h3::Header>) {
    let _ = resp_tx
        .tx
        .send(RespEvent {
            stream_id,
            msg: RespMsg::Trailers(headers),
        })
        .await;
}

/// 🧯 Sends a custom or built-in error response before an H3 stream is committed.
#[allow(clippy::too_many_arguments)]
async fn send_error_response(
    resp_tx: &ResponseSink,
    stream_id: u64,
    status: u16,
    detail: Option<&str>,
    state: Option<&ProxyState>,
    policy: &ResponseHeaderPolicy,
    request_id: &str,
) {
    // 💬 The same sentence H1/H2 write for a status this hop generated —
    // "413 Request Entity Too Large", plus a detail when there is one, like the
    // field a 431 names (#252, #253). The handler's own phrase goes to the
    // access log, not into the client's body.
    let text = crate::server::builtin_error_body(status, detail);
    let (body, content_type) = state
        .and_then(|state| state.read_error_page(status))
        .map_or_else(
            || (Bytes::from(text), "text/plain"),
            |(page, content_type)| (Bytes::from(page), content_type),
        );
    let mut headers = vec![
        quiche::h3::Header::new(b":status", status.to_string().as_bytes()),
        quiche::h3::Header::new(b"content-type", content_type.as_bytes()),
        quiche::h3::Header::new(b"content-length", body.len().to_string().as_bytes()),
    ];
    apply_h3_response_policy(&mut headers, policy, request_id, state);
    // 🏷️ After the site policy, as on H1/H2, so a `header` rule cannot strip
    // the one field that says this error is this hop's own. Only on a gateway
    // status: a 408 or 413 raised after a failed attempt is about the client,
    // and blaming the earlier attempt for it would be false.
    if (502..=504).contains(&status)
        && let Some(error) = resp_tx.upstream_failure()
    {
        headers.push(quiche::h3::Header::new(
            crate::proxy_status::HEADER_NAME.as_bytes(),
            error.header_value().as_bytes(),
        ));
    }
    send_headers(resp_tx, stream_id, headers, body.is_empty()).await;
    if !body.is_empty() {
        send_body(resp_tx, stream_id, body, true).await;
    }
}

// MARK: - Tests

#[cfg(test)]
#[path = "quic/response_wakeup_tests.rs"]
mod response_wakeup_tests;

#[cfg(test)]
#[path = "quic/security_tests.rs"]
mod security_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use pingclair_core::config::{
        BasicAuthCredential, HandlerElement, Matcher, RetryConfig, RetryPredicate,
        ReverseProxyConfig, RouteConfig, ServerConfig,
    };

    pub(super) fn proxy_state(handler: HandlerConfig) -> ProxyState {
        ProxyState::new(ServerConfig {
            routes: vec![RouteConfig {
                path: "/*".to_string(),
                handler,
                methods: None,
                matcher: None,
            }],
            ..Default::default()
        })
    }

    /// Generate a self-signed PEM cert+key for the given names.
    fn self_signed_pem(names: &[&str]) -> (String, String) {
        let rcgen::CertifiedKey { cert, signing_key } = rcgen::generate_simple_self_signed(
            names.iter().map(|s| s.to_string()).collect::<Vec<String>>(),
        )
        .unwrap();
        (cert.pem(), signing_key.serialize_pem())
    }

    #[test]
    fn cert_table_exact_lookup() {
        let table = CertTable::new();
        let (cert, key) = self_signed_pem(&["example.com"]);
        table.upsert_pem("example.com", &cert, &key).unwrap();

        assert!(table.lookup("example.com").is_some());
        // 🔐 An unrelated name cannot borrow the first site's certificate.
        assert!(table.lookup("other.test").is_none());
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn cert_table_wildcard_lookup() {
        let table = CertTable::new();
        let (cert, key) = self_signed_pem(&["*.example.com"]);
        table.upsert_pem("*.example.com", &cert, &key).unwrap();

        assert!(table.lookup("foo.example.com").is_some());
    }

    #[test]
    fn cert_table_selects_the_named_entry() {
        let table = CertTable::new();
        let (cert_a, key_a) = self_signed_pem(&["a.example.com"]);
        let (cert_b, key_b) = self_signed_pem(&["b.example.com"]);
        table.upsert_pem("a.example.com", &cert_a, &key_a).unwrap();
        table.upsert_pem("b.example.com", &cert_b, &key_b).unwrap();

        let entry = table.lookup("b.example.com").unwrap();
        let expected = boring::x509::X509::from_pem(cert_b.as_bytes())
            .unwrap()
            .to_der()
            .unwrap();
        assert_eq!(entry.chain[0].to_der().unwrap(), expected);
    }

    #[test]
    fn cert_table_miss_without_certificates() {
        // Empty table: nothing to serve, lookup must fail so the handshake
        // is rejected instead of silently serving the wrong certificate.
        let table = CertTable::new();
        assert!(table.lookup("example.com").is_none());
        assert!(table.is_empty());
    }

    /// 🚫 A site that turned HTTP/3 off must not be reachable over QUIC.
    ///
    /// The option was documented and inert: the guide tells an operator
    /// `tls { http3 off }` takes one site out of HTTP/3 without stopping the
    /// listener, and the site answered over HTTP/3 anyway. The listener staying
    /// up is the point — it serves the other names on the port — so the
    /// exclusion is per name, including when `default_sni` names that site.
    #[test]
    fn cert_table_refuses_a_site_that_turned_http3_off() {
        let table = CertTable::new();
        let (cert, key) = self_signed_pem(&["kept.local", "opted-out.local"]);
        table.upsert_pem("kept.local", &cert, &key).unwrap();
        table.upsert_pem("opted-out.local", &cert, &key).unwrap();

        assert!(table.lookup("opted-out.local").is_some());
        table.set_excluded_names(["opted-out.local"]);

        assert!(
            table.lookup("opted-out.local").is_none(),
            "a site with `http3 off` must not resolve to a certificate"
        );
        // 🧭 The other site on the same listener remains available.
        assert!(table.lookup("kept.local").is_some());
    }

    /// 🃏 An exclusion follows the same name rule as the certificates it hides.
    #[test]
    fn cert_table_exclusion_covers_the_names_a_pattern_stands_for() {
        let table = CertTable::new();
        let (cert, key) = self_signed_pem(&["*.wild.local"]);
        table.upsert_pem("*.wild.local", &cert, &key).unwrap();
        table.set_excluded_names(["*.wild.local"]);

        assert!(table.lookup("a.wild.local").is_none());
    }

    /// 🔤 A site configured with a capital letter keeps its own certificate.
    ///
    /// The table used to be keyed on the configured spelling while the
    /// handshake asks with the canonical one, so `Mixed.Example` missed its own
    /// entry and fell through to the default: another site's certificate.
    #[test]
    fn cert_table_keys_a_mixed_case_name_canonically() {
        let table = CertTable::new();
        let (cert_default, key_default) = self_signed_pem(&["first.example"]);
        let (cert_mixed, key_mixed) = self_signed_pem(&["mixed.example"]);
        table
            .upsert_pem("first.example", &cert_default, &key_default)
            .unwrap();
        table
            .upsert_pem("Mixed.Example.", &cert_mixed, &key_mixed)
            .unwrap();

        let entry = table.lookup("mixed.example").unwrap();
        let expected = boring::x509::X509::from_pem(cert_mixed.as_bytes())
            .unwrap()
            .to_der()
            .unwrap();
        assert_eq!(entry.chain[0].to_der().unwrap(), expected);
    }

    /// 🚫 An `http3 off` site spelled with a capital letter stays excluded.
    ///
    /// The exclusion set was compared byte for byte, so a lowercase SNI walked
    /// past `Opted-Out.local` and reached the default certificate.
    #[test]
    fn cert_table_exclusion_ignores_the_configured_spelling() {
        let table = CertTable::new();
        let (cert, key) = self_signed_pem(&["kept.local", "opted-out.local"]);
        table.upsert_pem("kept.local", &cert, &key).unwrap();
        table.set_excluded_names(["Opted-Out.local"]);

        assert!(table.lookup("opted-out.local").is_none());
        assert!(table.lookup("kept.local").is_some());
    }

    #[test]
    fn cert_table_rejects_bad_pem() {
        let table = CertTable::new();
        assert!(
            table
                .upsert_pem("bad", "not a pem", "also not a pem")
                .is_err()
        );
        assert!(table.is_empty());
    }

    #[test]
    fn cert_table_replacement_updates_lookup() {
        // Simulates an ACME renewal: same name, new material. The lookup
        // must return the replacement.
        let table = CertTable::new();
        let (cert1, key1) = self_signed_pem(&["example.com"]);
        table.upsert_pem("example.com", &cert1, &key1).unwrap();
        let first = table.lookup("example.com").unwrap();

        let (cert2, key2) = self_signed_pem(&["example.com"]);
        table.upsert_pem("example.com", &cert2, &key2).unwrap();
        let second = table.lookup("example.com").unwrap();

        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn parse_h3_request_extracts_pseudo_headers() {
        let list = vec![
            quiche::h3::Header::new(b":method", b"POST"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"example.com:443"),
            quiche::h3::Header::new(b":path", b"/upload?x=1"),
            quiche::h3::Header::new(b"content-type", b"text/plain"),
        ];
        let req = parse_h3_request(&list).unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/upload?x=1");
        assert_eq!(req.authority, "example.com:443");
        assert_eq!(
            req.headers,
            vec![(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("text/plain")
            )]
        );
    }

    /// 🛡️ An underscore-named field is dropped before routing, exactly like
    /// the H1/H2 filter drops it; the hyphenated spelling beside it survives,
    /// which is what makes the two transports agree (#269).
    /// 🚫 An invalid field name or value makes the request malformed.
    ///
    /// The name used to be dropped with `from_utf8_lossy` and the value
    /// repaired byte by byte, so a request RFC 9114 §4.1.2 makes malformed
    /// was served — with the origin seeing different bytes than the client
    /// sent (#236).
    #[test]
    fn parse_h3_request_refuses_invalid_field_bytes() {
        let request = |name: &'static [u8], value: &'static [u8]| {
            vec![
                quiche::h3::Header::new(b":method", b"GET"),
                quiche::h3::Header::new(b":scheme", b"https"),
                quiche::h3::Header::new(b":authority", b"example.com"),
                quiche::h3::Header::new(b":path", b"/"),
                quiche::h3::Header::new(name, value),
            ]
        };

        // 🛡️ A name that is not a token, and a value carrying a control byte,
        // are both malformed — the reset is `H3_MESSAGE_ERROR`.
        assert!(parse_h3_request(&request(b"x bad", b"value")).is_none());
        assert!(parse_h3_request(&request(b"x-probe", b"bad\x01")).is_none());

        // 📋 Obs-text is legal in a field value (RFC 9110 §5.5) and has to
        // reach the origin as the bytes the client sent, not as U+FFFD.
        let parsed = parse_h3_request(&request(b"x-probe", b"caf\xe9")).unwrap();
        assert_eq!(parsed.headers[0].1.as_bytes(), b"caf\xe9");
    }

    #[test]
    fn parse_h3_request_drops_underscore_named_fields() {
        let list = vec![
            quiche::h3::Header::new(b":method", b"GET"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"example.com"),
            quiche::h3::Header::new(b":path", b"/"),
            quiche::h3::Header::new(b"x_probe", b"present"),
            quiche::h3::Header::new(b"x-probe", b"present"),
        ];
        let req = parse_h3_request(&list).unwrap();
        assert_eq!(
            req.headers,
            vec![(
                http::header::HeaderName::from_static("x-probe"),
                http::HeaderValue::from_static("present")
            )],
            "the underscore spelling is dropped, the hyphenated one kept"
        );
    }

    /// 🌐 A request with no `:authority` takes its host from `Host`.
    ///
    /// 📌 `:scheme` was added to this fixture when the parser started requiring
    /// it. The subject here is the authority fallback, not scheme omission — the
    /// original list happened to omit `:scheme` because nothing looked at it, and
    /// a request without one is malformed per RFC 9114 §4.3.1 whatever else it
    /// carries.
    #[test]
    fn parse_h3_request_falls_back_to_host_header() {
        let list = vec![
            quiche::h3::Header::new(b":method", b"GET"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":path", b"/"),
            quiche::h3::Header::new(b"host", b"fallback.example.com"),
        ];
        let req = parse_h3_request(&list).unwrap();
        assert_eq!(req.authority, "fallback.example.com");
    }

    /// 🔌 Extended CONNECT was never offered (no
    /// SETTINGS_ENABLE_CONNECT_PROTOCOL), so `:protocol` is malformed.
    #[test]
    fn parse_h3_request_refuses_extended_connect_protocol() {
        let list = vec![
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":protocol", b"websocket"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"example.com"),
            quiche::h3::Header::new(b":path", b"/socket"),
        ];

        assert!(parse_h3_request(&list).is_none());
    }

    /// 🔌 A §4.4 `CONNECT` parses, with its authority standing in for the
    /// path; one that also sends `:scheme` or `:path` is malformed.
    #[test]
    fn parse_h3_request_accepts_only_a_well_formed_connect() {
        let connect = parse_h3_request(&[
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":authority", b"example.com:443"),
        ])
        .expect("a well-formed CONNECT is not malformed");
        assert_eq!(
            (
                connect.method.as_str(),
                connect.path.as_str(),
                connect.authority.as_str()
            ),
            ("CONNECT", "example.com:443", "example.com:443")
        );
        for extra in [
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":path", b"/"),
        ] {
            assert!(
                parse_h3_request(&[
                    quiche::h3::Header::new(b":method", b"CONNECT"),
                    quiche::h3::Header::new(b":authority", b"example.com:443"),
                    extra,
                ])
                .is_none()
            );
        }
        assert!(
            parse_h3_request(&[quiche::h3::Header::new(b":method", b"CONNECT")]).is_none(),
            "CONNECT without :authority names no destination"
        );
    }

    /// 🧭 `*` is a valid `:path` only for `OPTIONS`; any other path must be
    /// origin-form.
    #[test]
    fn parse_h3_request_accepts_asterisk_only_for_options() {
        let request = |method: &'static [u8], path: &'static [u8]| {
            parse_h3_request(&[
                quiche::h3::Header::new(b":method", method),
                quiche::h3::Header::new(b":scheme", b"https"),
                quiche::h3::Header::new(b":authority", b"example.com"),
                quiche::h3::Header::new(b":path", path),
            ])
            .map(|req| req.path)
        };
        assert_eq!(request(b"OPTIONS", b"*"), Some("*".to_string()));
        assert_eq!(request(b"GET", b"*"), None);
        assert_eq!(request(b"GET", b"index.html"), None);
    }

    /// 🛡️ A duplicate pseudo-header is malformed (RFC 9114 §4.3.1) and must be
    /// refused, not resolved.
    ///
    /// The loop assigned into a slot, so the *last* copy won. Whether an
    /// intermediary and an origin pick the same copy is exactly the ambiguity
    /// request smuggling lives in, and the specification's answer is that nobody
    /// picks: the request is malformed.
    #[test]
    fn parse_h3_request_refuses_duplicate_pseudo_headers() {
        for duplicate in [
            &b":method"[..],
            &b":path"[..],
            &b":authority"[..],
            &b":scheme"[..],
        ] {
            let mut list = vec![
                quiche::h3::Header::new(b":method", b"GET"),
                quiche::h3::Header::new(b":scheme", b"https"),
                quiche::h3::Header::new(b":authority", b"example.com"),
                quiche::h3::Header::new(b":path", b"/"),
            ];
            list.push(quiche::h3::Header::new(duplicate, b"second"));
            assert!(
                parse_h3_request(&list).is_none(),
                "a duplicate {} was accepted",
                String::from_utf8_lossy(duplicate)
            );
        }
    }

    /// 🛡️ Pseudo-headers must precede the regular fields (RFC 9114 §4.3).
    #[test]
    fn parse_h3_request_refuses_a_pseudo_header_after_a_regular_one() {
        let list = vec![
            quiche::h3::Header::new(b":method", b"GET"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"example.com"),
            quiche::h3::Header::new(b"content-type", b"text/plain"),
            quiche::h3::Header::new(b":path", b"/late"),
        ];
        assert!(parse_h3_request(&list).is_none());
    }

    /// 🔐 `:scheme` is required, and on this transport it can only be `https`.
    ///
    /// It used to be matched and thrown away, so a request could claim `http` on a
    /// QUIC connection and every other part of the stack would treat it as
    /// secure — the same disagreement about one request that the port-guessing
    /// scheme bug produced on the TCP path.
    #[test]
    fn parse_h3_request_requires_an_https_scheme() {
        let base = |scheme: Option<&[u8]>| {
            let mut list = vec![quiche::h3::Header::new(b":method", b"GET")];
            if let Some(scheme) = scheme {
                list.push(quiche::h3::Header::new(b":scheme", scheme));
            }
            list.push(quiche::h3::Header::new(b":authority", b"example.com"));
            list.push(quiche::h3::Header::new(b":path", b"/"));
            list
        };

        assert!(
            parse_h3_request(&base(None)).is_none(),
            "a request with no :scheme was accepted"
        );
        assert!(
            parse_h3_request(&base(Some(b"http"))).is_none(),
            "a cleartext scheme was accepted on QUIC"
        );
        assert!(parse_h3_request(&base(Some(b"https"))).is_some());
        // 🔤 A scheme is case-insensitive per RFC 3986, so this is a real request
        // and refusing it would be stricter than the specification.
        assert!(parse_h3_request(&base(Some(b"HTTPS"))).is_some());
    }

    /// 🌐 `:authority` and `Host` must agree when both are present.
    ///
    /// `:authority` silently won and `Host` stayed in the field list, so a handler
    /// reading `Host` and the router reading `:authority` could disagree about
    /// which site was addressed.
    #[test]
    fn parse_h3_request_refuses_a_host_that_contradicts_the_authority() {
        let conflicting = vec![
            quiche::h3::Header::new(b":method", b"GET"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"real.example.com"),
            quiche::h3::Header::new(b":path", b"/"),
            quiche::h3::Header::new(b"host", b"other.example.com"),
        ];
        assert!(parse_h3_request(&conflicting).is_none());

        // 👍 Agreeing is fine, including in a different case — a host name is
        // case-insensitive and refusing that would break real clients.
        let agreeing = vec![
            quiche::h3::Header::new(b":method", b"GET"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"real.example.com"),
            quiche::h3::Header::new(b":path", b"/"),
            quiche::h3::Header::new(b"host", b"REAL.example.com"),
        ];
        assert!(parse_h3_request(&agreeing).is_some());
    }

    /// 🔤 A field name must be lowercase (RFC 9114 §4.2); an uppercase one is
    /// malformed, and treating it as data would let two parsers disagree about
    /// whether a header was present.
    #[test]
    fn parse_h3_request_refuses_an_uppercase_field_name() {
        let list = vec![
            quiche::h3::Header::new(b":method", b"GET"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"example.com"),
            quiche::h3::Header::new(b":path", b"/"),
            quiche::h3::Header::new(b"Content-Type", b"text/plain"),
        ];
        assert!(parse_h3_request(&list).is_none());
    }

    /// 🛡️ A pseudo-header that is not valid UTF-8 is refused rather than
    /// lossily repaired — these decide routing, and U+FFFD would route somewhere
    /// nobody asked for.
    #[test]
    fn parse_h3_request_refuses_invalid_utf8_in_a_pseudo_header() {
        let list = vec![
            quiche::h3::Header::new(b":method", b"GET"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"example.com"),
            quiche::h3::Header::new(b":path", &[b'/', 0xff, 0xfe]),
        ];
        assert!(parse_h3_request(&list).is_none());
    }

    /// 🏷️ The transport-neutral view keeps no header case, because HTTP/3 has
    /// none to keep — and because Pingora's own HTTP/2 sessions keep none
    /// either, which is what makes the two transports hand an H1 upstream the
    /// same bytes.
    #[test]
    fn h3_request_header_carries_no_case_table() {
        let req = H3Request {
            method: "GET".to_string(),
            path: "/resource?q=1".to_string(),
            authority: "example.test".to_string(),
            headers: vec![
                (
                    http::header::USER_AGENT,
                    http::HeaderValue::from_static("probe/1"),
                ),
                (
                    http::header::HeaderName::from_static("x-custom-field"),
                    http::HeaderValue::from_static("kept"),
                ),
            ],
        };

        let header = h3_request_header(&req, http::Method::GET).expect("valid request");

        assert!(
            !header.has_case(),
            "an HTTP/3 request has no field-name case to preserve, so building \
             the table only costs allocations"
        );
        assert_eq!(header.version, http::Version::HTTP_3);
        assert_eq!(header.uri.path(), "/resource");
        assert_eq!(
            header.headers.get("user-agent").map(|v| v.as_bytes()),
            Some(b"probe/1".as_slice())
        );
        // 🔤 A name outside `http`'s static table still round-trips; it is only
        // the allocation count that differs, never the value.
        assert_eq!(
            header.headers.get("x-custom-field").map(|v| v.as_bytes()),
            Some(b"kept".as_slice())
        );

        // 🌐 `:authority` becomes `Host` when the client sent no `host` field,
        // because everything downstream resolves the site by that name.
        assert_eq!(
            header.headers.get("host").map(|v| v.as_bytes()),
            Some(b"example.test".as_slice())
        );

        // 📌 The property an operator actually sees. Without a case table the H1
        // wire form goes through Pingora's own fallback, which title-cases the
        // twelve names it keeps a table for and leaves the rest lowercase. That
        // is not a rule this code chose — it is byte for byte what a request
        // arriving over HTTP/2 already produced, which is the whole point.
        let mut wire = bytes::BytesMut::new();
        header.header_to_h1_wire(&mut wire);
        let wire = String::from_utf8(wire.to_vec()).expect("valid UTF-8");
        assert!(wire.contains("Host: example.test"), "{wire}");
        assert!(wire.contains("user-agent: probe/1"), "{wire}");
        assert!(wire.contains("x-custom-field: kept"), "{wire}");
    }

    /// 🍪 A cookie split across several field lines arrives whole.
    ///
    /// 🤡 It did not. Every field went in with `insert_header`, which replaces
    /// rather than adds, so only the last line survived and the origin received
    /// a truncated cookie with nothing reporting a problem. RFC 9114 §4.2.1
    /// says a client MAY split `Cookie` — browsers do, because it compresses
    /// better — and that the pieces MUST be rejoined with `"; "` before the
    /// request reaches anything that is not HTTP/2 or HTTP/3. An HTTP/1
    /// upstream is exactly that.
    #[test]
    fn a_cookie_split_across_field_lines_is_rejoined() {
        let req = H3Request {
            method: "GET".to_string(),
            path: "/".to_string(),
            authority: "example.test".to_string(),
            headers: vec![
                (http::header::COOKIE, http::HeaderValue::from_static("a=1")),
                (http::header::COOKIE, http::HeaderValue::from_static("b=2")),
                (http::header::COOKIE, http::HeaderValue::from_static("c=3")),
            ],
        };

        let header = h3_request_header(&req, http::Method::GET).expect("valid request");

        assert_eq!(
            header.headers.get_all("cookie").iter().count(),
            1,
            "the pieces must arrive as one field, not three"
        );
        assert_eq!(
            header.headers.get("cookie").map(|v| v.as_bytes()),
            Some(b"a=1; b=2; c=3".as_slice())
        );
    }

    /// 📋 A field that may legitimately repeat keeps every value.
    ///
    /// `Accept-Encoding` and friends are lists; collapsing them to the last
    /// line changes what the origin is told the client accepts.
    #[test]
    fn a_repeatable_field_keeps_every_value() {
        let req = H3Request {
            method: "GET".to_string(),
            path: "/".to_string(),
            authority: "example.test".to_string(),
            headers: vec![
                (
                    http::header::ACCEPT_ENCODING,
                    http::HeaderValue::from_static("gzip"),
                ),
                (
                    http::header::ACCEPT_ENCODING,
                    http::HeaderValue::from_static("br"),
                ),
            ],
        };

        let header = h3_request_header(&req, http::Method::GET).expect("valid request");

        let values: Vec<&[u8]> = header
            .headers
            .get_all("accept-encoding")
            .iter()
            .map(|v| v.as_bytes())
            .collect();
        assert_eq!(values, vec![b"gzip".as_slice(), b"br".as_slice()]);
    }

    /// 🌐 A client that sent its own `Host` keeps it; the `:authority` fallback
    /// only fills a gap, and `parse_h3_request` already refused the case where
    /// the two disagree.
    #[test]
    fn h3_request_header_keeps_a_client_sent_host() {
        let req = H3Request {
            method: "GET".to_string(),
            path: "/".to_string(),
            authority: "example.test".to_string(),
            headers: vec![(
                http::header::HOST,
                http::HeaderValue::from_static("example.test"),
            )],
        };

        let header = h3_request_header(&req, http::Method::GET).expect("valid request");

        assert_eq!(
            header.headers.get_all("host").iter().count(),
            1,
            "the fallback must not append a second Host"
        );
    }

    #[test]
    fn parse_h3_request_rejects_missing_pseudo_headers() {
        let list = vec![quiche::h3::Header::new(b":method", b"GET")];
        assert!(parse_h3_request(&list).is_none());
    }

    #[test]
    fn h3_request_trailers_cancel_handler_and_queue_clear_error() {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let mut stream = StreamState {
            cancel_tx: Some(cancel_tx),
            req_body_tx: Some(mpsc::channel(1).0),
            pending_body: VecDeque::from([Bytes::from_static(b"stale")]),
            pending_body_bytes: 5,
            ..Default::default()
        };

        assert_eq!(
            reject_request_trailers(&mut stream),
            TrailerRejection::ResponseQueued
        );
        assert!(*cancel_rx.borrow());
        assert!(stream.handler_cancelled);
        assert!(stream.req_stream_finished);
        assert!(stream.req_body_tx.is_none());
        assert_eq!(
            stream
                .pending_body
                .iter()
                .flatten()
                .copied()
                .collect::<Vec<_>>(),
            b"Request Trailers Not Supported"
        );
        assert_eq!(
            stream.pending_body_bytes,
            b"Request Trailers Not Supported".len()
        );
        let (headers, fin) = stream.pending_headers.as_ref().unwrap();
        assert!(!fin);
        assert!(
            headers
                .iter()
                .any(|header| header.name() == b":status" && header.value() == b"501")
        );
    }

    #[test]
    fn full_closed_body_channel_switches_to_discard_mode() {
        // 🧠 Regression: a handler that answered 413 for an oversized body can
        // leave its request-body channel full with its receiver dropped. The
        // drain loop must detect the closed channel and clear it even when
        // `capacity() == 0`, or the deferred drain never resumes and the
        // client's upload hangs forever on closed QUIC flow control.
        let (tx, rx) = mpsc::channel::<Bytes>(1);
        tx.try_send(Bytes::from_static(&[0x42])).unwrap();
        drop(rx);

        let mut stream = StreamState {
            req_body_tx: Some(tx),
            body_read_pending: true,
            ..Default::default()
        };

        assert!(drop_closed_handler_channel(&mut stream.req_body_tx));
        assert!(stream.req_body_tx.is_none());
        assert!(stream.body_read_pending, "cleared by the next drain pass");
    }

    #[test]
    fn alive_full_body_channel_is_not_dropped() {
        // 🧠 A live handler may still be draining: dropping its channel now
        // would discard bytes the handler still needs. Only a closed
        // receiver may be cleared.
        let (tx, _rx) = mpsc::channel::<Bytes>(1);
        tx.try_send(Bytes::from_static(&[0x42])).unwrap();

        let mut stream = StreamState {
            req_body_tx: Some(tx),
            ..Default::default()
        };

        assert!(!drop_closed_handler_channel(&mut stream.req_body_tx));
        assert!(stream.req_body_tx.is_some());
    }

    #[test]
    fn pending_drain_ids_only_include_deferred_streams() {
        // 🧠 The retry pass must resume exactly the streams whose drain
        // stopped on a full channel, leaving healthy streams untouched.
        let mut streams = HashMap::new();
        streams.insert(0, StreamState::default());
        streams.insert(
            4,
            StreamState {
                body_read_pending: true,
                ..Default::default()
            },
        );
        streams.insert(
            8,
            StreamState {
                body_read_pending: true,
                req_stream_finished: true,
                ..Default::default()
            },
        );

        let mut pending = pending_body_drain_ids(&streams);
        pending.sort_unstable();
        assert_eq!(pending, vec![4, 8]);
    }

    #[test]
    fn body_event_fits_respects_the_per_stream_cap() {
        // 🧠 The backlog must defer body chunks that would push a stream over
        // `BODY_QUEUE_CAP`; unknown streams are treated as fitting so their
        // events drain to a harmless no-op. An empty queue always fits so a
        // single oversized chunk (e.g. one 512 KiB handler body) cannot be
        // stranded in the backlog forever.
        let mut streams = HashMap::new();
        streams.insert(
            0,
            StreamState {
                pending_body_bytes: BODY_QUEUE_CAP,
                ..Default::default()
            },
        );
        streams.insert(
            4,
            StreamState {
                pending_body_bytes: BODY_QUEUE_CAP - 1,
                ..Default::default()
            },
        );
        streams.insert(12, StreamState::default());

        assert!(!H3App::body_event_fits(&streams, 0, 1));
        assert!(H3App::body_event_fits(&streams, 4, 1));
        assert!(!H3App::body_event_fits(&streams, 4, BODY_QUEUE_CAP));
        assert!(H3App::body_event_fits(&streams, 8, usize::MAX / 2));
        assert!(H3App::body_event_fits(&streams, 12, BODY_QUEUE_CAP * 4));
    }

    #[test]
    fn h3_request_trailers_reset_a_committed_response() {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let mut stream = StreamState {
            headers_sent: true,
            cancel_tx: Some(cancel_tx),
            ..Default::default()
        };

        assert_eq!(
            reject_request_trailers(&mut stream),
            TrailerRejection::ResetRequired
        );
        assert!(*cancel_rx.borrow());
        assert!(stream.dead);
    }

    #[tokio::test]
    async fn h3_request_cancellation_preempts_handler_work() {
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        cancel_tx.send(true).unwrap();

        let result = run_until_request_cancelled(&mut cancel_rx, async { 7 }).await;

        assert_eq!(result, None);
    }

    #[tokio::test]
    async fn h3_normal_stream_cleanup_does_not_cancel_completed_work() {
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        drop(cancel_tx);

        let result = run_until_request_cancelled(&mut cancel_rx, async { 7 }).await;

        assert_eq!(result, Some(7));
    }

    #[tokio::test]
    async fn h3_bridge_retries_a_configured_bodyless_status() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            for attempt in 1..=2 {
                let (mut stream, _) = upstream.accept().await.unwrap();
                let mut request = Vec::new();
                let mut chunk = [0u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    let read = stream.read(&mut chunk).await.unwrap();
                    assert!(read > 0, "H3 bridge request closed before its headers");
                    request.extend_from_slice(&chunk[..read]);
                }
                let (status, body) = if attempt == 1 {
                    ("503 Service Unavailable", "retry")
                } else {
                    ("200 OK", "ok")
                };
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        });

        let state = proxy_state(HandlerConfig::ReverseProxy(Box::new(ReverseProxyConfig {
            upstreams: vec![format!("http://{upstream_address}")],
            retry: Box::new(RetryConfig {
                max_attempts: 2,
                retry_match: vec![RetryPredicate::All {
                    of: vec![
                        RetryPredicate::Status { any_of: vec![503] },
                        RetryPredicate::Method {
                            any_of: vec!["GET".to_string()],
                        },
                    ],
                }],
                ..Default::default()
            }),
            ..Default::default()
        })));
        let proxy = PingclairProxy::new();
        let connector = pingora_core::connectors::http::Connector::new(Some(
            pingora_core::connectors::ConnectorOptions::new(16),
        ));
        let request = H3Request {
            method: "GET".to_string(),
            path: "/retry".to_string(),
            authority: "example.test".to_string(),
            headers: Vec::new(),
        };
        let client_header = RequestHeader::build(http::Method::GET, b"/retry", None).unwrap();
        let (body_tx, mut body_rx) = mpsc::channel(1);
        drop(body_tx);
        let (resp_tx, mut resp_rx) = mpsc::channel(8);
        // 🧪 Handlers write through the observing sink, so tests build one too.
        let resp_tx = ResponseSink::new(resp_tx, Instant::now());
        let body_notify = Arc::new(Notify::new());

        reverse_proxy_upstream(
            &proxy,
            &connector,
            &state,
            0,
            state.first_proxy_index(0).unwrap(),
            &request,
            &client_header,
            &request.path,
            "127.0.0.1".parse().unwrap(),
            crate::outbound_proxy_protocol::OutboundProxyEndpoints::resolve(None, None),
            "127.0.0.1",
            "retry-request-id",
            &ResponseHeaderPolicy::default(),
            0,
            None,
            None,
            0,
            &mut body_rx,
            &resp_tx,
            &body_notify,
            Instant::now(),
            &crate::http_policy::RequestVars::default(),
            None,
        )
        .await
        .unwrap();

        let response = resp_rx.recv().await.unwrap();
        let RespMsg::Headers(headers, false) = response.msg else {
            panic!("expected H3 response headers");
        };
        assert!(
            headers
                .iter()
                .any(|header| header.name() == b":status" && header.value() == b"200")
        );
        let body = resp_rx.recv().await.unwrap();
        assert!(matches!(
            body.msg,
            RespMsg::Body(ref bytes, false) if bytes.as_ref() == b"ok"
        ));
        upstream_task.await.unwrap();
    }

    /// 🌊 An H3 proxy response file streams independently of the upstream body.
    #[tokio::test]
    async fn h3_bridge_streams_response_subroute_file_to_completion() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut chunk).await.unwrap();
                assert!(read > 0, "H3 bridge request closed before its headers");
                request.extend_from_slice(&chunk[..read]);
            }
            stream
                .write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        });

        let root = tempfile::tempdir().unwrap();
        let replacement = vec![b'x'; 512 * 1024];
        std::fs::write(root.path().join("500.html"), &replacement).unwrap();
        let handlers = vec![pingclair_core::config::ResponseHandlerConfig {
            matcher: Some(pingclair_core::config::ResponseMatcher {
                status_codes: vec![500],
                headers: BTreeMap::new(),
            }),
            status_code: None,
            handlers: vec![
                HandlerConfig::Rewrite {
                    strip_prefix: None,
                    strip_suffix: None,
                    replace: Some("/500.html".to_string()),
                    regex: None,
                    regex_replace: None,
                    method: None,
                },
                HandlerConfig::FileServer {
                    root: root.path().to_string_lossy().into_owned(),
                    index: Vec::new(),
                    browse: false,
                    browse_limit: None,
                    compress: false,
                    precompressed: Vec::new(),
                    hide: Vec::new(),
                    status: None,
                    pass_thru: false,
                    canonical_uris: true,
                    etag_file_extensions: Vec::new(),
                    negotiate: Vec::new(),
                },
            ],
        }];
        let state = proxy_state(HandlerConfig::ReverseProxy(Box::new(ReverseProxyConfig {
            upstreams: vec![format!("http://{upstream_address}")],
            ..Default::default()
        })));
        let proxy = PingclairProxy::new();
        let connector = pingora_core::connectors::http::Connector::new(Some(
            pingora_core::connectors::ConnectorOptions::new(16),
        ));
        let request = H3Request {
            method: "GET".to_string(),
            path: "/probe".to_string(),
            authority: "example.test".to_string(),
            headers: Vec::new(),
        };
        let client_header = RequestHeader::build(http::Method::GET, b"/probe", None).unwrap();
        let (body_tx, mut body_rx) = mpsc::channel(1);
        drop(body_tx);
        let (resp_tx, mut resp_rx) = mpsc::channel(4);
        // 🧪 Handlers write through the observing sink, so tests build one too.
        let resp_tx = ResponseSink::new(resp_tx, Instant::now());
        let body_notify = Arc::new(Notify::new());
        let response_policy = ResponseHeaderPolicy::default();
        let request_vars = crate::http_policy::RequestVars::default();

        let bridge = reverse_proxy_upstream(
            &proxy,
            &connector,
            &state,
            0,
            state.first_proxy_index(0).unwrap(),
            &request,
            &client_header,
            &request.path,
            "127.0.0.1".parse().unwrap(),
            crate::outbound_proxy_protocol::OutboundProxyEndpoints::resolve(None, None),
            "127.0.0.1",
            "response-file-request-id",
            &response_policy,
            0,
            None,
            None,
            0,
            &mut body_rx,
            &resp_tx,
            &body_notify,
            Instant::now(),
            &request_vars,
            Some(&handlers),
        );
        let collect = async {
            let mut status = None;
            let mut body = Vec::new();
            while let Some(event) = resp_rx.recv().await {
                match event.msg {
                    RespMsg::Headers(headers, _) => {
                        status = headers
                            .iter()
                            .find(|header| header.name() == b":status")
                            .map(|header| header.value().to_vec());
                    }
                    RespMsg::Body(bytes, fin) => {
                        body.extend_from_slice(&bytes);
                        if fin {
                            break;
                        }
                    }
                    RespMsg::Informational(_)
                    | RespMsg::Trailers(_)
                    | RespMsg::HandlerDone
                    | RespMsg::Abort(_) => {}
                }
            }
            (status, body)
        };
        let (result, (status, body)) = tokio::join!(bridge, collect);

        result.unwrap();
        assert_eq!(status.as_deref(), Some(b"200".as_slice()));
        assert_eq!(body, replacement);
        upstream_task.await.unwrap();
    }

    /// 🏷️ The origin decides which site to serve by the name the client asked
    /// for, so that name has to survive the proxy — on HTTP/3 exactly as it
    /// does on HTTP/1.1 and HTTP/2.
    ///
    /// 🤡 It did not. This path set `Host` to the upstream's own dial address,
    /// so an origin doing virtual-host routing served the default site to every
    /// HTTP/3 request while the identical request over HTTP/1.1 reached the
    /// right one. Measured on a public host: the origin saw
    /// `Host: 127.0.0.1`. Nothing reported an error — the status stayed 200,
    /// which is why a matrix that checked only status codes never saw it.
    #[tokio::test]
    async fn h3_bridge_forwards_the_host_the_client_asked_for() {
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let upstream_task = tokio::spawn(async move {
            let (stream, _) = upstream.accept().await.unwrap();
            let mut connection = h2::server::handshake(stream).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            // 🌐 An h2 upstream carries the name in `:authority`, which is
            // where Pingora puts the `Host` it was handed.
            let seen = request
                .uri()
                .authority()
                .map(|authority| authority.to_string())
                .or_else(|| {
                    request
                        .headers()
                        .get("host")
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_string)
                })
                .unwrap_or_default();
            let _ = seen_tx.send(seen);
            let response = http::Response::builder().status(200).body(()).unwrap();
            respond.send_response(response, true).unwrap();
            while connection.accept().await.is_some() {}
        });

        let state = proxy_state(HandlerConfig::ReverseProxy(Box::new(ReverseProxyConfig {
            upstreams: vec![format!("h2c://{upstream_address}")],
            ..Default::default()
        })));
        let proxy = PingclairProxy::new();
        let connector = pingora_core::connectors::http::Connector::new(Some(
            pingora_core::connectors::ConnectorOptions::new(16),
        ));
        let request = H3Request {
            method: "GET".to_string(),
            path: "/resource".to_string(),
            authority: "shop.example.test".to_string(),
            headers: vec![(
                http::header::HOST,
                http::HeaderValue::from_static("shop.example.test"),
            )],
        };
        let client_header = h3_request_header(&request, http::Method::GET).unwrap();
        let (body_tx, mut body_rx) = mpsc::channel(1);
        drop(body_tx);
        let (resp_tx, mut resp_rx) = mpsc::channel(8);
        let resp_tx = ResponseSink::new(resp_tx, Instant::now());
        let body_notify = Arc::new(Notify::new());

        reverse_proxy_upstream(
            &proxy,
            &connector,
            &state,
            0,
            state.first_proxy_index(0).unwrap(),
            &request,
            &client_header,
            &request.path,
            "127.0.0.1".parse().unwrap(),
            crate::outbound_proxy_protocol::OutboundProxyEndpoints::resolve(None, None),
            "127.0.0.1",
            "test-request-id",
            &ResponseHeaderPolicy::default(),
            0,
            None,
            None,
            0,
            &mut body_rx,
            &resp_tx,
            &body_notify,
            Instant::now(),
            &crate::http_policy::RequestVars::default(),
            None,
        )
        .await
        .unwrap();

        let _ = resp_rx.recv().await;
        let seen = seen_rx.await.unwrap();
        assert_eq!(
            seen, "shop.example.test",
            "the origin must be told the site the client asked for, not the \
             address this proxy happened to dial"
        );
        upstream_task.abort();
    }

    #[tokio::test]
    async fn h3_bridge_respects_an_open_upstream_circuit() {
        use pingclair_core::config::CircuitBreakerConfig;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut chunk).await.unwrap();
                assert!(read > 0, "H3 bridge request closed before its headers");
                request.extend_from_slice(&chunk[..read]);
            }
            stream
                .write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 6\r\nConnection: close\r\n\r\nfailed",
                )
                .await
                .unwrap();
        });

        let state = proxy_state(HandlerConfig::ReverseProxy(Box::new(ReverseProxyConfig {
            upstreams: vec![format!("http://{upstream_address}")],
            retry: Box::new(RetryConfig {
                max_attempts: 1,
                ..Default::default()
            }),
            circuit_breaker: Box::new(CircuitBreakerConfig {
                consecutive_failures: Some(1),
                open_duration_ms: 30_000,
                ..Default::default()
            }),
            ..Default::default()
        })));
        let proxy = PingclairProxy::new();
        let connector = pingora_core::connectors::http::Connector::new(Some(
            pingora_core::connectors::ConnectorOptions::new(16),
        ));
        let request = H3Request {
            method: "GET".to_string(),
            path: "/circuit".to_string(),
            authority: "example.test".to_string(),
            headers: Vec::new(),
        };
        let client_header = RequestHeader::build(http::Method::GET, b"/circuit", None).unwrap();

        let (body_tx, mut body_rx) = mpsc::channel(1);
        drop(body_tx);
        let (resp_tx, _resp_rx) = mpsc::channel(8);
        // 🧪 Handlers write through the observing sink, so tests build one too.
        let resp_tx = ResponseSink::new(resp_tx, Instant::now());
        reverse_proxy_upstream(
            &proxy,
            &connector,
            &state,
            0,
            state.first_proxy_index(0).unwrap(),
            &request,
            &client_header,
            &request.path,
            "127.0.0.1".parse().unwrap(),
            crate::outbound_proxy_protocol::OutboundProxyEndpoints::resolve(None, None),
            "127.0.0.1",
            "circuit-request-id",
            &ResponseHeaderPolicy::default(),
            0,
            None,
            None,
            0,
            &mut body_rx,
            &resp_tx,
            &Arc::new(Notify::new()),
            Instant::now(),
            &crate::http_policy::RequestVars::default(),
            None,
        )
        .await
        .unwrap();
        upstream_task.await.unwrap();

        let (body_tx, mut body_rx) = mpsc::channel(1);
        drop(body_tx);
        let (resp_tx, _resp_rx) = mpsc::channel(8);
        // 🧪 Handlers write through the observing sink, so tests build one too.
        let resp_tx = ResponseSink::new(resp_tx, Instant::now());
        let result = reverse_proxy_upstream(
            &proxy,
            &connector,
            &state,
            0,
            state.first_proxy_index(0).unwrap(),
            &request,
            &client_header,
            &request.path,
            "127.0.0.1".parse().unwrap(),
            crate::outbound_proxy_protocol::OutboundProxyEndpoints::resolve(None, None),
            "127.0.0.1",
            "circuit-request-id",
            &ResponseHeaderPolicy::default(),
            0,
            None,
            None,
            4,
            &mut body_rx,
            &resp_tx,
            &Arc::new(Notify::new()),
            Instant::now(),
            &crate::http_policy::RequestVars::default(),
            None,
        )
        .await;
        assert_eq!(result, Err((503, "Upstream Overloaded")));
    }

    #[tokio::test]
    async fn h3_bridge_preserves_h2c_grpc_response_trailers() {
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let (response_read_tx, response_read_rx) = tokio::sync::oneshot::channel();
        let upstream_task = tokio::spawn(async move {
            let (stream, _) = upstream.accept().await.unwrap();
            let mut connection = h2::server::handshake(stream).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(
                request.headers().get("te").unwrap(),
                http::HeaderValue::from_static("trailers")
            );

            let response = http::Response::builder()
                .status(200)
                .header(http::header::CONTENT_TYPE, "application/grpc")
                .body(())
                .unwrap();
            let mut body = respond.send_response(response, false).unwrap();
            body.send_data(Bytes::from_static(b"\0\0\0\0\0"), false)
                .unwrap();
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
            trailers.insert("grpc-message", http::HeaderValue::from_static("healthy"));
            body.send_trailers(trailers).unwrap();

            tokio::select! {
                _ = async {
                    while connection.accept().await.is_some() {}
                } => {}
                _ = response_read_rx => {}
            }
        });

        let state = proxy_state(HandlerConfig::ReverseProxy(Box::new(ReverseProxyConfig {
            upstreams: vec![format!("h2c://{upstream_address}")],
            ..Default::default()
        })));
        let proxy = PingclairProxy::new();
        let connector = pingora_core::connectors::http::Connector::new(Some(
            pingora_core::connectors::ConnectorOptions::new(16),
        ));
        let request = H3Request {
            method: "POST".to_string(),
            path: "/grpc.health.v1.Health/Check".to_string(),
            authority: "example.test".to_string(),
            headers: vec![
                (
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/grpc"),
                ),
                (http::header::TE, http::HeaderValue::from_static("trailers")),
            ],
        };
        let mut client_header =
            RequestHeader::build(http::Method::POST, b"/grpc.health.v1.Health/Check", None)
                .unwrap();
        client_header
            .insert_header(http::header::CONTENT_TYPE, "application/grpc")
            .unwrap();
        client_header.insert_header("te", "trailers").unwrap();
        let (body_tx, mut body_rx) = mpsc::channel(1);
        drop(body_tx);
        let (resp_tx, mut resp_rx) = mpsc::channel(8);
        // 🧪 Handlers write through the observing sink, so tests build one too.
        let resp_tx = ResponseSink::new(resp_tx, Instant::now());
        let body_notify = Arc::new(Notify::new());

        reverse_proxy_upstream(
            &proxy,
            &connector,
            &state,
            0,
            state.first_proxy_index(0).unwrap(),
            &request,
            &client_header,
            &request.path,
            "127.0.0.1".parse().unwrap(),
            crate::outbound_proxy_protocol::OutboundProxyEndpoints::resolve(None, None),
            "127.0.0.1",
            "test-request-id",
            &ResponseHeaderPolicy::default(),
            0,
            None,
            None,
            0,
            &mut body_rx,
            &resp_tx,
            &body_notify,
            Instant::now(),
            &crate::http_policy::RequestVars::default(),
            None,
        )
        .await
        .unwrap();

        let headers = resp_rx.recv().await.unwrap();
        assert!(matches!(headers.msg, RespMsg::Headers(_, false)));
        let body = resp_rx.recv().await.unwrap();
        assert!(matches!(
            body.msg,
            RespMsg::Body(ref bytes, false) if bytes.as_ref() == b"\0\0\0\0\0"
        ));
        let trailers = resp_rx.recv().await.unwrap();
        let RespMsg::Trailers(trailers) = trailers.msg else {
            panic!("expected H3 response trailers");
        };
        assert!(
            trailers
                .iter()
                .any(|header| header.name() == b"grpc-status" && header.value() == b"0")
        );
        assert!(
            trailers
                .iter()
                .any(|header| header.name() == b"grpc-message" && header.value() == b"healthy")
        );

        response_read_tx.send(()).unwrap();
        upstream_task.await.unwrap();
    }

    #[tokio::test]
    async fn h3_pipeline_applies_cors_regex_rewrite_and_terminal_response() {
        let handler = HandlerConfig::Pipeline {
            handlers: vec![
                HandlerElement::plain(HandlerConfig::Cors {
                    allowed_origins: vec!["https://app.example".to_string()],
                    allowed_methods: vec!["GET".to_string()],
                    allowed_headers: vec!["content-type".to_string()],
                    exposed_headers: vec!["x-request-id".to_string()],
                    allow_credentials: true,
                    max_age: 600,
                }),
                HandlerElement::plain(HandlerConfig::Rewrite {
                    strip_prefix: None,
                    strip_suffix: None,
                    replace: None,
                    regex: Some(r"^/old/(.*)$".to_string()),
                    regex_replace: Some("/new/$1".to_string()),
                    method: None,
                }),
                HandlerElement::plain(HandlerConfig::Respond {
                    status: Some(200),
                    body: Some(pingclair_core::config::ConfigText::Template(
                        "ok".to_string(),
                    )),
                    headers: BTreeMap::new(),
                }),
            ],
        };
        let state = proxy_state(handler.clone());
        let mut request = RequestHeader::build(http::Method::GET, b"/old/item?q=1", None).unwrap();
        request
            .insert_header("origin", "https://app.example")
            .unwrap();
        let mut uri = "/old/item?q=1".to_string();
        let mut policy = ResponseHeaderPolicy::default();

        let plan = plan_h3_handler(
            &state.config.routes[0].handler,
            &state,
            0,
            &mut request,
            &mut uri,
            &mut policy,
            "203.0.113.7",
            None,
            None,
            &mut crate::http_policy::RequestVars::default(),
            &mut None,
            &mut RequestBodyPlan::default(),
        )
        .await
        .unwrap();

        assert!(matches!(
            plan,
            H3Plan::Terminal(H3Terminal::Respond { status: 200, .. })
        ));
        assert_eq!(uri, "/new/item?q=1");
        assert_eq!(
            request.uri.path_and_query().unwrap().as_str(),
            "/new/item?q=1"
        );
        assert!(policy.set_headers().any(|(name, value)| {
            name == "access-control-allow-origin" && value == "https://app.example"
        }));
    }

    /// 🧭 A local body carries `text/plain; charset=utf-8` on HTTP/3 too.
    ///
    /// `respond` and `error` build their own header maps on this path, and
    /// the default Caddy applies to those bodies was only wired into the
    /// HTTP/1.1 and HTTP/2 builders: one route carried the field on two
    /// transports and no field at all on the third (#306). A configured
    /// `Content-Type` still wins, exactly as it does on H1/H2.
    #[tokio::test]
    async fn h3_local_bodies_default_to_text_plain() {
        let default_expected = Some("text/plain; charset=utf-8");
        let cases = [
            (
                "respond",
                HandlerConfig::Respond {
                    status: Some(200),
                    body: Some(pingclair_core::config::ConfigText::Template(
                        "hello".to_string(),
                    )),
                    headers: BTreeMap::new(),
                },
            ),
            (
                "error",
                HandlerConfig::Error {
                    status: 500,
                    message: None,
                },
            ),
        ];

        for (name, handler) in cases {
            let state = proxy_state(handler.clone());
            let mut request = RequestHeader::build(http::Method::GET, b"/", None).unwrap();
            let mut uri = "/".to_string();
            let mut policy = ResponseHeaderPolicy::default();
            let plan = plan_h3_handler(
                &handler,
                &state,
                0,
                &mut request,
                &mut uri,
                &mut policy,
                "203.0.113.7",
                None,
                None,
                &mut crate::http_policy::RequestVars::default(),
                &mut None,
                &mut RequestBodyPlan::default(),
            )
            .await
            .unwrap();

            let H3Plan::Terminal(H3Terminal::Respond { headers, .. }) = plan else {
                panic!("{name} must terminate with a local response");
            };
            assert_eq!(
                headers.get("Content-Type").map(String::as_str),
                default_expected,
                "{name} must carry Caddy's default Content-Type on HTTP/3"
            );
        }

        // 🎛️ The operator's own type is the answer when they write one.
        let handler = HandlerConfig::Respond {
            status: Some(200),
            body: Some(pingclair_core::config::ConfigText::Template(
                "{}".to_string(),
            )),
            headers: BTreeMap::from([("content-type".to_string(), "application/json".to_string())]),
        };
        let state = proxy_state(handler.clone());
        let mut request = RequestHeader::build(http::Method::GET, b"/", None).unwrap();
        let mut uri = "/".to_string();
        let mut policy = ResponseHeaderPolicy::default();
        let plan = plan_h3_handler(
            &handler,
            &state,
            0,
            &mut request,
            &mut uri,
            &mut policy,
            "203.0.113.7",
            None,
            None,
            &mut crate::http_policy::RequestVars::default(),
            &mut None,
            &mut RequestBodyPlan::default(),
        )
        .await
        .unwrap();
        let H3Plan::Terminal(H3Terminal::Respond { headers, .. }) = plan else {
            panic!("a configured respond must terminate with a local response");
        };
        assert_eq!(
            headers.get("content-type").map(String::as_str),
            Some("application/json"),
            "a configured Content-Type must not be replaced by the default"
        );
    }

    #[tokio::test]
    async fn h3_preflight_rejects_before_terminal_handler() {
        let handler = HandlerConfig::Pipeline {
            handlers: vec![
                HandlerElement::plain(HandlerConfig::Cors {
                    allowed_origins: vec!["https://app.example".to_string()],
                    allowed_methods: vec!["GET".to_string()],
                    allowed_headers: vec!["content-type".to_string()],
                    exposed_headers: Vec::new(),
                    allow_credentials: false,
                    max_age: 600,
                }),
                HandlerElement::plain(HandlerConfig::Respond {
                    status: Some(200),
                    body: Some(pingclair_core::config::ConfigText::Template(
                        "must not run".to_string(),
                    )),
                    headers: BTreeMap::new(),
                }),
            ],
        };
        let state = proxy_state(handler.clone());
        let mut request = RequestHeader::build(http::Method::OPTIONS, b"/resource", None).unwrap();
        request
            .insert_header("origin", "https://app.example")
            .unwrap();
        request
            .insert_header("access-control-request-method", "DELETE")
            .unwrap();
        let mut uri = "/resource".to_string();
        let mut policy = ResponseHeaderPolicy::default();

        let plan = plan_h3_handler(
            &state.config.routes[0].handler,
            &state,
            0,
            &mut request,
            &mut uri,
            &mut policy,
            "203.0.113.7",
            None,
            None,
            &mut crate::http_policy::RequestVars::default(),
            &mut None,
            &mut RequestBodyPlan::default(),
        )
        .await
        .unwrap();

        assert!(matches!(
            plan,
            H3Plan::Respond(H3ImmediateResponse { status: 403, .. })
        ));
    }

    #[tokio::test]
    async fn h3_vars_set_values_visible_to_later_placeholders() {
        let handler = HandlerConfig::Pipeline {
            handlers: vec![
                HandlerElement::plain(HandlerConfig::Vars {
                    values: BTreeMap::from([("who".to_string(), "h3".to_string())]),
                }),
                HandlerElement::plain(HandlerConfig::Respond {
                    status: Some(200),
                    body: Some(pingclair_core::config::ConfigText::Template(
                        "{http.vars.who}".to_string(),
                    )),
                    headers: BTreeMap::new(),
                }),
            ],
        };
        let state = proxy_state(handler.clone());
        let mut request = RequestHeader::build(http::Method::GET, b"/", None).unwrap();
        let mut uri = "/".to_string();
        let mut policy = ResponseHeaderPolicy::default();

        let plan = plan_h3_handler(
            &handler,
            &state,
            0,
            &mut request,
            &mut uri,
            &mut policy,
            "203.0.113.7",
            None,
            None,
            &mut crate::http_policy::RequestVars::default(),
            &mut None,
            &mut RequestBodyPlan::default(),
        )
        .await
        .unwrap();
        assert!(matches!(
            plan,
            H3Plan::Terminal(H3Terminal::Respond {
                body: Some(ref body),
                ..
            }) if body == "h3"
        ));
    }

    #[tokio::test]
    async fn h3_header_policy_survives_basic_auth_rejection() {
        let handler = HandlerConfig::Pipeline {
            handlers: vec![
                HandlerElement::plain(HandlerConfig::Headers {
                    set: BTreeMap::from([("x-policy".to_string(), "active".into())]),
                    add: BTreeMap::new(),
                    remove: Vec::new(),
                    replace: Vec::new(),
                    default_set: Default::default(),
                    require: None,
                }),
                HandlerElement::plain(HandlerConfig::BasicAuth {
                    realm: "Restricted".to_string(),
                    credentials: vec![BasicAuthCredential {
                        username: "alice".to_string(),
                        password: "$2y$04$BjuNmKvAV.mEi7.yFrazX.S6w6OO7H0BzQfyVVFZBq/qbVXCVNX4W"
                            .to_string(),
                        algorithm: pingclair_core::config::BasicAuthAlgorithm::Bcrypt,
                    }],
                }),
            ],
        };
        let state = proxy_state(handler.clone());
        let mut request = RequestHeader::build(http::Method::GET, b"/private", None).unwrap();
        let mut uri = "/private".to_string();
        let mut policy = ResponseHeaderPolicy::default();

        let plan = plan_h3_handler(
            &handler,
            &state,
            0,
            &mut request,
            &mut uri,
            &mut policy,
            "203.0.113.7",
            None,
            None,
            &mut crate::http_policy::RequestVars::default(),
            &mut None,
            &mut RequestBodyPlan::default(),
        )
        .await
        .unwrap();

        assert!(matches!(
            plan,
            H3Plan::Respond(H3ImmediateResponse { status: 401, .. })
        ));
        assert!(
            policy
                .set_headers()
                .any(|(name, value)| name == "x-policy" && value == "active")
        );
    }

    /// 🧭 A `header` block gated by `match { … }` on the HTTP/3 side.
    ///
    /// The two transports must not disagree about what one configuration
    /// means, and this is the half the H1/H2 unit tests cannot see: H3's
    /// response is a header list rather than a `ResponseHeader`, so the gate is
    /// evaluated through `gate_header_view` instead.
    #[test]
    fn a_gated_header_block_applies_on_h3_only_to_the_response_it_names() {
        let mut policy = ResponseHeaderPolicy::default();
        let mut ops = ResponseHeaderPolicy::default();
        ops.set("x-conditional", "yes");
        policy.merge_block(
            Some(pingclair_core::config::ResponseMatcher {
                status_codes: vec![404],
                headers: std::collections::BTreeMap::new(),
            }),
            ops,
        );

        let mut not_found = vec![quiche::h3::Header::new(b":status", b"404")];
        apply_h3_response_policy(&mut not_found, &policy, "req-1", None);
        assert!(
            h3_values(&not_found, "x-conditional") == ["yes"],
            "the gate named 404, so the block applies: {not_found:?}"
        );

        let mut ok = vec![quiche::h3::Header::new(b":status", b"200")];
        apply_h3_response_policy(&mut ok, &policy, "req-1", None);
        assert!(
            h3_values(&ok, "x-conditional").is_empty(),
            "the same block on a 200 must do nothing: {ok:?}"
        );
    }

    /// 🧭 The `header` form of the gate, on the transport that reads it back.
    #[test]
    fn an_h3_gate_can_name_a_response_header() {
        let mut policy = ResponseHeaderPolicy::default();
        let mut ops = ResponseHeaderPolicy::default();
        ops.set("x-follows", "yes");
        policy.merge_block(
            Some(pingclair_core::config::ResponseMatcher {
                status_codes: Vec::new(),
                headers: [("x-backend".to_string(), vec!["plain".to_string()])]
                    .into_iter()
                    .collect(),
            }),
            ops,
        );

        let mut tagged = vec![
            quiche::h3::Header::new(b":status", b"200"),
            quiche::h3::Header::new(b"x-backend", b"plain"),
        ];
        apply_h3_response_policy(&mut tagged, &policy, "req-1", None);
        assert_eq!(h3_values(&tagged, "x-follows"), ["yes"]);

        let mut untagged = vec![quiche::h3::Header::new(b":status", b"200")];
        apply_h3_response_policy(&mut untagged, &policy, "req-1", None);
        assert!(
            h3_values(&untagged, "x-follows").is_empty(),
            "a response without the named header must not be edited: {untagged:?}"
        );
    }

    /// 🔎 The values one H3 header carries, in order.
    pub(super) fn h3_values(headers: &[quiche::h3::Header], name: &str) -> Vec<String> {
        headers
            .iter()
            .filter(|header| header.name().eq_ignore_ascii_case(name.as_bytes()))
            .map(|header| String::from_utf8_lossy(header.value()).into_owned())
            .collect()
    }

    #[tokio::test]
    async fn h3_handle_path_rewrites_the_terminal_uri() {
        let handler = HandlerConfig::HandlePath {
            prefix: "/api".to_string(),
            handlers: vec![HandlerElement::plain(HandlerConfig::ReverseProxy(
                Default::default(),
            ))],
        };
        let state = proxy_state(handler.clone());
        let mut request = RequestHeader::build(http::Method::GET, b"/api/users?q=1", None).unwrap();
        let mut uri = "/api/users?q=1".to_string();
        let mut policy = ResponseHeaderPolicy::default();

        let plan = plan_h3_handler(
            &state.config.routes[0].handler,
            &state,
            0,
            &mut request,
            &mut uri,
            &mut policy,
            "203.0.113.7",
            None,
            None,
            &mut crate::http_policy::RequestVars::default(),
            &mut None,
            &mut RequestBodyPlan::default(),
        )
        .await
        .unwrap();

        assert!(matches!(
            plan,
            H3Plan::Terminal(H3Terminal::ReverseProxy { .. })
        ));
        assert_eq!(uri, "/users?q=1");
    }

    /// 🔤 `handle_path /API/*` is chosen for `/api/users` because route paths
    /// ignore case (#198), so HTTP/3 must strip that prefix too (#214).
    #[tokio::test]
    async fn h3_handle_path_strips_a_prefix_spelled_in_another_case() {
        let handler = HandlerConfig::HandlePath {
            prefix: "/API".to_string(),
            handlers: vec![HandlerElement::plain(HandlerConfig::ReverseProxy(
                Default::default(),
            ))],
        };
        let state = proxy_state(handler.clone());
        let mut request = RequestHeader::build(http::Method::GET, b"/api/users?q=1", None).unwrap();
        let mut uri = "/api/users?q=1".to_string();
        let mut policy = ResponseHeaderPolicy::default();

        let plan = plan_h3_handler(
            &state.config.routes[0].handler,
            &state,
            0,
            &mut request,
            &mut uri,
            &mut policy,
            "203.0.113.7",
            None,
            None,
            &mut crate::http_policy::RequestVars::default(),
            &mut None,
            &mut RequestBodyPlan::default(),
        )
        .await
        .unwrap();

        assert!(matches!(
            plan,
            H3Plan::Terminal(H3Terminal::ReverseProxy { .. })
        ));
        assert_eq!(
            (uri.as_str(), request.uri.to_string()),
            ("/users?q=1", "/users?q=1".to_string())
        );
    }

    /// 🧭 A standalone interceptor survives planning until the proxied response arrives.
    #[tokio::test]
    async fn h3_standalone_intercept_registers_response_handlers() {
        let response_handler = pingclair_core::config::ResponseHandlerConfig {
            matcher: Some(pingclair_core::config::ResponseMatcher {
                status_codes: vec![418],
                headers: BTreeMap::new(),
            }),
            status_code: Some("201".to_string()),
            handlers: Vec::new(),
        };
        let handler = HandlerConfig::Pipeline {
            handlers: vec![
                HandlerElement::plain(HandlerConfig::Intercept {
                    handlers: vec![response_handler.clone()],
                }),
                HandlerElement::plain(HandlerConfig::ReverseProxy(Default::default())),
            ],
        };
        let state = proxy_state(handler.clone());
        let mut request = RequestHeader::build(http::Method::GET, b"/probe", None).unwrap();
        let mut uri = "/probe".to_string();
        let mut policy = ResponseHeaderPolicy::default();
        let mut registered = None;

        let plan = plan_h3_handler(
            &state.config.routes[0].handler,
            &state,
            0,
            &mut request,
            &mut uri,
            &mut policy,
            "203.0.113.7",
            None,
            None,
            &mut crate::http_policy::RequestVars::default(),
            &mut registered,
            &mut RequestBodyPlan::default(),
        )
        .await
        .unwrap();

        assert!(matches!(
            plan,
            H3Plan::Terminal(H3Terminal::ReverseProxy { .. })
        ));
        let registered = registered.expect("the intercept handlers must survive planning");
        assert_eq!(registered.len(), 1);
        assert_eq!(registered[0].status_code.as_deref(), Some("201"));
        assert_eq!(
            registered[0]
                .matcher
                .as_ref()
                .map(|matcher| matcher.status_codes.as_slice()),
            Some([418].as_slice())
        );
    }

    /// 🧭 A local H3 response enters the same standalone response decision.
    #[tokio::test]
    async fn h3_standalone_intercept_replaces_local_response() {
        let handlers = vec![pingclair_core::config::ResponseHandlerConfig {
            matcher: Some(pingclair_core::config::ResponseMatcher {
                status_codes: vec![418],
                headers: BTreeMap::new(),
            }),
            status_code: None,
            handlers: vec![HandlerConfig::Respond {
                status: Some(201),
                body: Some(pingclair_core::config::ConfigText::Template(
                    "wrapped-local".to_string(),
                )),
                headers: BTreeMap::new(),
            }],
        }];
        let state = proxy_state(HandlerConfig::Respond {
            status: Some(418),
            body: Some(pingclair_core::config::ConfigText::Template(
                "original".to_string(),
            )),
            headers: BTreeMap::new(),
        });
        let request = RequestHeader::build(http::Method::GET, b"/probe", None).unwrap();
        let (resp_tx, mut resp_rx) = mpsc::channel(8);
        // 🧪 Handlers write through the observing sink, so tests build one too.
        let resp_tx = ResponseSink::new(resp_tx, Instant::now());

        send_h3_local_response(
            &resp_tx,
            0,
            &state,
            &request,
            "/probe",
            "203.0.113.7",
            &crate::http_policy::RequestVars::default(),
            Some(&handlers),
            418,
            http::HeaderMap::new(),
            H3LocalBody::Bytes(Bytes::from_static(b"original")),
            &ResponseHeaderPolicy::default(),
            "request-id",
            None,
            &mut None,
        )
        .await
        .unwrap();

        let headers = resp_rx.recv().await.unwrap();
        let RespMsg::Headers(headers, false) = headers.msg else {
            panic!("expected replacement response headers");
        };
        assert!(
            headers
                .iter()
                .any(|header| header.name() == b":status" && header.value() == b"201")
        );
        let body = resp_rx.recv().await.unwrap();
        assert!(matches!(
            body.msg,
            RespMsg::Body(ref bytes, true) if bytes.as_ref() == b"wrapped-local"
        ));
    }

    #[tokio::test]
    async fn h3_respond_expands_placeholders_like_h1_h2() {
        let handler = HandlerConfig::Respond {
            status: Some(200),
            body: Some(pingclair_core::config::ConfigText::Template(
                "path={path} scheme={scheme} host={host} remote={client_ip}".to_string(),
            )),
            headers: BTreeMap::new(),
        };
        let state = proxy_state(handler.clone());
        let mut request = RequestHeader::build(http::Method::GET, b"/probe?q=1", None).unwrap();
        request.insert_header("host", "probe.example").unwrap();
        let mut uri = "/probe?q=1".to_string();
        let mut policy = ResponseHeaderPolicy::default();

        let plan = plan_h3_handler(
            &state.config.routes[0].handler,
            &state,
            0,
            &mut request,
            &mut uri,
            &mut policy,
            "203.0.113.7",
            None,
            None,
            &mut crate::http_policy::RequestVars::default(),
            &mut None,
            &mut RequestBodyPlan::default(),
        )
        .await
        .unwrap();

        match plan {
            H3Plan::Terminal(H3Terminal::Respond { body, .. }) => {
                assert_eq!(
                    body.as_deref(),
                    Some("path=/probe scheme=https host=probe.example remote=203.0.113.7")
                );
            }
            _ => panic!("expected a respond terminal"),
        }
    }

    #[tokio::test]
    async fn h3_redirect_expands_the_verified_client_ip() {
        let handler = HandlerConfig::Redirect {
            to: pingclair_core::config::ConfigText::Template(
                "https://{host}/from/{client_ip}".to_string(),
            ),
            code: 302,
        };
        let state = proxy_state(handler.clone());
        let mut request = RequestHeader::build(http::Method::GET, b"/probe", None).unwrap();
        request.insert_header("host", "probe.example").unwrap();
        let mut uri = "/probe".to_string();
        let mut policy = ResponseHeaderPolicy::default();

        let plan = plan_h3_handler(
            &state.config.routes[0].handler,
            &state,
            0,
            &mut request,
            &mut uri,
            &mut policy,
            "203.0.113.9",
            None,
            None,
            &mut crate::http_policy::RequestVars::default(),
            &mut None,
            &mut RequestBodyPlan::default(),
        )
        .await
        .unwrap();

        match plan {
            H3Plan::Terminal(H3Terminal::Redirect { to, .. }) => {
                assert_eq!(to, "https://probe.example/from/203.0.113.9");
            }
            _ => panic!("expected a redirect terminal"),
        }
    }

    #[tokio::test]
    async fn h3_pipeline_elements_respect_their_own_matchers() {
        let handler = HandlerConfig::Pipeline {
            handlers: vec![
                HandlerElement::with_matcher(
                    Matcher::Path {
                        patterns: vec!["/admin/*".to_string()],
                    },
                    HandlerConfig::Respond {
                        status: Some(200),
                        body: Some(pingclair_core::config::ConfigText::Template(
                            "SECRET".to_string(),
                        )),
                        headers: BTreeMap::new(),
                    },
                ),
                HandlerElement::plain(HandlerConfig::Respond {
                    status: Some(200),
                    body: Some(pingclair_core::config::ConfigText::Template(
                        "public".to_string(),
                    )),
                    headers: BTreeMap::new(),
                }),
            ],
        };
        let state = proxy_state(handler.clone());
        let precompile = state
            .router
            .compiled_route(0)
            .map(|route| &route.matcher_precompile);

        let mut request = RequestHeader::build(http::Method::GET, b"/admin/secrets", None).unwrap();
        let mut uri = "/admin/secrets".to_string();
        let mut policy = ResponseHeaderPolicy::default();
        let plan = plan_h3_handler(
            &state.config.routes[0].handler,
            &state,
            0,
            &mut request,
            &mut uri,
            &mut policy,
            "203.0.113.7",
            precompile,
            None,
            &mut crate::http_policy::RequestVars::default(),
            &mut None,
            &mut RequestBodyPlan::default(),
        )
        .await
        .unwrap();
        let H3Plan::Terminal(H3Terminal::Respond { body, .. }) = plan else {
            panic!("expected a respond terminal");
        };
        assert_eq!(body.as_deref(), Some("SECRET"));

        let mut request = RequestHeader::build(http::Method::GET, b"/public", None).unwrap();
        let mut uri = "/public".to_string();
        let mut policy = ResponseHeaderPolicy::default();
        let plan = plan_h3_handler(
            &state.config.routes[0].handler,
            &state,
            0,
            &mut request,
            &mut uri,
            &mut policy,
            "203.0.113.7",
            precompile,
            None,
            &mut crate::http_policy::RequestVars::default(),
            &mut None,
            &mut RequestBodyPlan::default(),
        )
        .await
        .unwrap();
        let H3Plan::Terminal(H3Terminal::Respond { body, .. }) = plan else {
            panic!("expected the second respond terminal");
        };
        assert_eq!(body.as_deref(), Some("public"));
    }

    /// 🔐 HTTP/3 is always encrypted, so the built-in HSTS value reaches a
    /// site with no ACME or certificate policy (the `tls internal` shape),
    /// and yields to a value the operator already set.
    #[test]
    fn h3_builtin_hsts_needs_no_tls_policy_and_yields_to_the_operator() {
        let state = ProxyState::new(ServerConfig {
            tls: None,
            security: pingclair_core::config::SecurityConfig {
                enabled: true,
                hsts: Some(pingclair_core::config::HstsConfig {
                    max_age: 60,
                    include_subdomains: false,
                    preload: false,
                }),
                ..Default::default()
            },
            ..Default::default()
        });
        let sts = |headers: &[quiche::h3::Header]| -> Vec<Vec<u8>> {
            headers
                .iter()
                .filter(|header| header.name() == b"strict-transport-security")
                .map(|header| header.value().to_vec())
                .collect()
        };
        let policy = ResponseHeaderPolicy::default();
        let mut headers = vec![quiche::h3::Header::new(b":status", b"200")];
        apply_h3_response_policy(&mut headers, &policy, "request-123", Some(&state));
        assert_eq!(sts(&headers), [b"max-age=60".to_vec()]);

        let mut operator = ResponseHeaderPolicy::default();
        operator.set("Strict-Transport-Security", "max-age=5");
        let mut headers = vec![quiche::h3::Header::new(b":status", b"200")];
        apply_h3_response_policy(&mut headers, &operator, "request-123", Some(&state));
        assert_eq!(sts(&headers), [b"max-age=5".to_vec()]);
    }

    #[test]
    fn h3_response_policy_replaces_removes_and_appends_headers() {
        let mut headers = vec![
            quiche::h3::Header::new(b":status", b"200"),
            quiche::h3::Header::new(b"x-old", b"remove-me"),
            quiche::h3::Header::new(b"x-set", b"old"),
        ];
        let mut policy = ResponseHeaderPolicy::default();
        policy.set("x-set", "new");
        policy.add("vary", "Origin");
        policy.remove("x-old");
        apply_h3_response_policy(&mut headers, &policy, "request-123", None);

        assert!(!headers.iter().any(|header| header.name() == b"x-old"));
        assert!(
            headers
                .iter()
                .any(|header| header.name() == b"x-set" && header.value() == b"new")
        );
        assert!(
            headers
                .iter()
                .any(|header| header.name() == b"vary" && header.value() == b"Origin")
        );
        assert!(headers.iter().any(|header| {
            header.name() == b"x-request-id" && header.value() == b"request-123"
        }));
    }

    // MARK: - Cross-transport policy parity

    /// 🔀 Renders a policy the way the HTTP/1.1 and HTTP/2 path renders it.
    ///
    /// `via_hop` is `None` on purpose: H3 appends `Via` at its own call sites
    /// rather than inside [`apply_h3_response_policy`], so including it here
    /// would compare two things that were never meant to line up. Everything
    /// else in the shared policy — replacements, appends, removals, the
    /// `Server` decision and the request id — is common ground.
    fn rendered_by_pingora(policy: &ResponseHeaderPolicy) -> Vec<(String, String)> {
        let mut response = pingora_http::ResponseHeader::build(200, None).unwrap();
        policy
            .apply_pingora(
                &mut response,
                &http::HeaderValue::from_static("request-123"),
                None,
            )
            .expect("the policy must apply cleanly");
        let mut rendered: Vec<(String, String)> = response
            .headers
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_ascii_lowercase(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect();
        rendered.sort();
        rendered
    }

    /// 🔀 Renders the same policy the way the HTTP/3 path renders it.
    fn rendered_by_h3(policy: &ResponseHeaderPolicy) -> Vec<(String, String)> {
        let mut headers = vec![quiche::h3::Header::new(b":status", b"200")];
        apply_h3_response_policy(&mut headers, policy, "request-123", None);
        let mut rendered: Vec<(String, String)> = headers
            .iter()
            // 🚫 `:status` has no HeaderMap counterpart; it is framing, not a field.
            .filter(|header| !header.name().starts_with(b":"))
            .map(|header| {
                (
                    String::from_utf8_lossy(header.name()).to_ascii_lowercase(),
                    String::from_utf8_lossy(header.value()).into_owned(),
                )
            })
            .collect();
        rendered.sort();
        rendered
    }

    /// 🛡️ The shared policy layer must mean the same thing on both transports.
    ///
    /// This exists because it keeps not being true. The most recent instance:
    /// `apply_pingora` looked an appended header's precomputed value up by
    /// name instead of by position, so a route with `header +Vary
    /// Accept-Encoding` merged with CORS emitted `Vary: Accept-Encoding`
    /// twice and dropped `Vary: Origin` — while H3, which reads the pairs
    /// directly, stayed correct. Both transports had their own passing tests;
    /// nothing compared them to each other.
    ///
    /// Comparison is over the sorted multiset rather than the sequence,
    /// because `set` is a `HashMap` and its iteration order is not stable.
    /// A multiset still distinguishes the failure above: emitting one value
    /// twice is not the same bag as emitting two different values once each.
    #[test]
    fn both_transports_render_the_same_policy_identically() {
        let cases: Vec<(&str, ResponseHeaderPolicy)> = vec![
            ("empty", ResponseHeaderPolicy::default()),
            ("one replacement", {
                let mut policy = ResponseHeaderPolicy::default();
                policy.set("x-set", "value");
                policy
            }),
            ("one append", {
                let mut policy = ResponseHeaderPolicy::default();
                policy.add("vary", "Origin");
                policy
            }),
            // 🚨 The regression that motivated this test.
            ("the same name appended twice", {
                let mut policy = ResponseHeaderPolicy::default();
                policy.add("vary", "Accept-Encoding");
                policy.add("vary", "Origin");
                policy
            }),
            ("the same name appended three times", {
                let mut policy = ResponseHeaderPolicy::default();
                policy.add("link", "</a.css>; rel=preload");
                policy.add("link", "</b.js>; rel=preload");
                policy.add("link", "</c.png>; rel=preload");
                policy
            }),
            // 🔗 The reachable shape: a route policy merged with a CORS decision.
            ("a merged route and CORS policy", {
                let mut route = ResponseHeaderPolicy::default();
                route.add("vary", "Accept-Encoding");
                route.set("cache-control", "public, max-age=60");
                let mut cors = ResponseHeaderPolicy::default();
                cors.add("vary", "Origin");
                cors.set("access-control-allow-origin", "https://example.test");
                route.merge(cors);
                route
            }),
            ("a replacement that is also removed", {
                let mut policy = ResponseHeaderPolicy::default();
                policy.set("x-temp", "value");
                policy.remove("x-temp");
                policy
            }),
            ("a suppressed Server header", {
                let mut policy = ResponseHeaderPolicy::default();
                policy.remove("server");
                policy
            }),
            ("appends and removals of unrelated names", {
                let mut policy = ResponseHeaderPolicy::default();
                policy.add("x-keep", "one");
                policy.add("x-keep", "two");
                policy.remove("x-gone");
                policy.set("x-set", "final");
                policy
            }),
        ];

        for (description, policy) in cases {
            assert_eq!(
                rendered_by_pingora(&policy),
                rendered_by_h3(&policy),
                "H1/H2 and H3 disagreed on the policy for: {description}"
            );
        }
    }

    #[test]
    fn both_transports_resolve_geoip2_vars_and_modes_identically() {
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../pingclair-core/tests/fixtures");
        let city = fixtures
            .join("city_primary.mmdb")
            .to_string_lossy()
            .into_owned();
        let asn = fixtures
            .join("asn_primary.mmdb")
            .to_string_lossy()
            .into_owned();

        let make_state = |mode| {
            ProxyState::new(ServerConfig {
                routes: vec![RouteConfig {
                    path: "/*".to_string(),
                    matcher: Some(pingclair_core::config::Matcher::Vars {
                        name: "{geoip2.city_name}".to_string(),
                        values: vec!["San Francisco".to_string()],
                    }),
                    handler: HandlerConfig::Respond {
                        status: Some(200),
                        body: Some(pingclair_core::config::ConfigText::Template(
                            "{geoip2.country_code}:{geoip2.city_name}:{geoip2.autonomous_system_number}"
                                .to_string(),
                        )),
                        headers: Default::default(),
                    },
                    methods: None,
                }],
                geoip2_vars: Some(pingclair_core::config::Geoip2VarsConfig {
                    mode,
                    db_paths: vec![city.clone(), asn.clone()],
                }),
                ..Default::default()
            })
        };

        let peer_ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let client_ip: std::net::IpAddr = "203.0.113.42".parse().unwrap();
        let req = pingora_http::RequestHeader::build("GET", b"/", None).unwrap();

        // TrustedProxies uses `verified_client_ip`, populates matcher vars, and resolves template placeholders identically across H1/H2 and H3.
        let trusted_state = make_state(pingclair_core::config::Geoip2VarsMode::TrustedProxies);
        let mut vars_h12 = crate::http_policy::RequestVars::default();
        trusted_state.init_request_geoip2(&mut vars_h12, peer_ip, client_ip);
        let mut vars_h3 = crate::http_policy::RequestVars::default();
        trusted_state.init_request_geoip2(&mut vars_h3, peer_ip, client_ip);

        assert_eq!(vars_h12.get("geoip2.city_name"), Some("San Francisco"));
        assert_eq!(vars_h3.get("geoip2.city_name"), Some("San Francisco"));
        assert_eq!(
            crate::server::resolve_caddy_placeholders(
                &pingclair_core::config::ConfigText::Template(
                    "{geoip2.country_code}:{geoip2.city_name}:{geoip2.autonomous_system_number}"
                        .to_string(),
                ),
                &req,
                Some("203.0.113.42"),
                "https",
                &vars_h3,
            )
            .as_ref(),
            "US:San Francisco:64496"
        );

        // Strict mode ignores `verified_client_ip` and looks up `peer_ip` (`127.0.0.1`), returning empty.
        let strict_state = make_state(pingclair_core::config::Geoip2VarsMode::Strict);
        let mut strict_vars = crate::http_policy::RequestVars::default();
        strict_state.init_request_geoip2(&mut strict_vars, peer_ip, client_ip);
        assert_eq!(strict_vars.resolve_geoip2("geoip2.country_code"), "");
        assert_eq!(strict_vars.get("geoip2.city_name"), Some(""));
    }

    #[tokio::test]
    async fn h3_bridge_emits_proxy_protocol_v2_before_tls_client_hello_and_disables_reuse() {
        use pingclair_core::config::{ProxyProtocolVersion, UpstreamTlsConfig};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (cert_pem, key_pem) = self_signed_pem(&["mail.example.com"]);
        let staging = tempfile::tempdir().unwrap();
        let cert_path = staging.path().join("stalwart.crt");
        let key_path = staging.path().join("stalwart.key");
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();

        let mut builder =
            pingora_core::tls::ssl::SslContext::builder(pingora_core::tls::ssl::SslMethod::tls())
                .unwrap();
        builder.set_certificate_chain_file(&cert_path).unwrap();
        builder
            .set_private_key_file(&key_path, pingora_core::tls::ssl::SslFiletype::PEM)
            .unwrap();
        let tls_ctx = builder.build();

        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();

        let seen = Arc::new(tokio::sync::Mutex::new(Vec::<(u16, u16, [u8; 4])>::new()));
        let seen_clone = Arc::clone(&seen);
        let upstream_task = tokio::spawn(async move {
            let _staging = staging;
            for idx in 0..2usize {
                let (mut stream, _) = upstream.accept().await.unwrap();
                let mut hdr = [0u8; 28];
                stream.read_exact(&mut hdr).await.unwrap();
                assert_eq!(&hdr[..12], b"\r\n\r\n\0\r\nQUIT\n");
                assert_eq!(hdr[12], 0x21);
                assert_eq!(hdr[13], 0x11);
                assert_eq!(&hdr[14..16], &[0x00, 0x0c]);
                let mut peek_ch = [0u8; 2];
                stream.peek(&mut peek_ch).await.unwrap();
                assert_eq!(
                    peek_ch[0], 0x16,
                    "TLS ClientHello handshake record must follow PROXY v2"
                );
                assert_eq!(peek_ch[1], 0x03);

                let src_ip: [u8; 4] = hdr[16..20].try_into().unwrap();
                let src_port = u16::from_be_bytes([hdr[24], hdr[25]]);
                let dst_port = u16::from_be_bytes([hdr[26], hdr[27]]);
                seen_clone.lock().await.push((src_port, dst_port, src_ip));

                let ssl = pingora_core::tls::ssl::Ssl::new(&tls_ctx).unwrap();
                let mut tls = pingora_core::tls::tokio_ssl::SslStream::new(ssl, stream).unwrap();
                std::pin::Pin::new(&mut tls).accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = tls.read(&mut buf).await.unwrap();
                assert!(n > 0);
                let body = format!("h3-proxy-ok-{idx}");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                    body.len(),
                    body
                );
                tls.write_all(response.as_bytes()).await.unwrap();
                tls.flush().await.unwrap();
            }
        });

        let state = proxy_state(HandlerConfig::ReverseProxy(Box::new(ReverseProxyConfig {
            upstreams: vec![format!("https://{upstream_address}")],
            proxy_protocol: Some(ProxyProtocolVersion::V2),
            upstream_tls: Box::new(UpstreamTlsConfig {
                server_name: Some("mail.example.com".to_string()),
                trusted_ca_certs: vec![cert_path.to_string_lossy().into_owned()],
                ..Default::default()
            }),
            ..Default::default()
        })));
        let proxy = PingclairProxy::new();
        let connector = pingora_core::connectors::http::Connector::new(Some(
            pingora_core::connectors::ConnectorOptions::new(16),
        ));

        let endpoints_one = crate::outbound_proxy_protocol::OutboundProxyEndpoints::resolve(
            Some("198.51.100.11:51001".parse().unwrap()),
            Some("127.0.0.1:8443".parse().unwrap()),
        );
        let endpoints_two = crate::outbound_proxy_protocol::OutboundProxyEndpoints::resolve(
            Some("203.0.113.22:51002".parse().unwrap()),
            Some("127.0.0.1:8443".parse().unwrap()),
        );

        for (idx, endpoints) in [(0, endpoints_one), (1, endpoints_two)] {
            let request = H3Request {
                method: "GET".to_string(),
                path: "/mail".to_string(),
                authority: "mail.example.com".to_string(),
                headers: Vec::new(),
            };
            let client_header = RequestHeader::build(http::Method::GET, b"/mail", None).unwrap();
            let (body_tx, mut body_rx) = mpsc::channel(1);
            drop(body_tx);
            let (resp_tx, mut resp_rx) = mpsc::channel(8);
            let resp_tx = ResponseSink::new(resp_tx, Instant::now());
            let body_notify = Arc::new(Notify::new());

            reverse_proxy_upstream(
                &proxy,
                &connector,
                &state,
                0,
                state.first_proxy_index(0).unwrap(),
                &request,
                &client_header,
                &request.path,
                endpoints.client.ip(),
                endpoints,
                &endpoints.client.ip().to_string(),
                "h3-proxy-v2",
                &ResponseHeaderPolicy::default(),
                0,
                None,
                None,
                idx,
                &mut body_rx,
                &resp_tx,
                &body_notify,
                Instant::now(),
                &crate::http_policy::RequestVars::default(),
                None,
            )
            .await
            .unwrap();

            let hdrs = resp_rx.recv().await.unwrap();
            assert!(matches!(hdrs.msg, RespMsg::Headers(_, false)));
            let body = resp_rx.recv().await.unwrap();
            let expected = format!("h3-proxy-ok-{idx}");
            assert!(matches!(
                body.msg,
                RespMsg::Body(ref bytes, false) if bytes.as_ref() == expected.as_bytes()
            ));
        }

        upstream_task.await.unwrap();
        let recorded = seen.lock().await;
        assert_eq!(
            recorded.as_slice(),
            &[
                (51001, 8443, [198, 51, 100, 11]),
                (51002, 8443, [203, 0, 113, 22]),
            ]
        );
    }
}
