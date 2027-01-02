// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! 🔒 BoringSSL callback helpers and dedicated listener app for ACME
//! TLS-ALPN-01 (`acme-tls/1`, RFC 8737).
//!
//! In BoringSSL 5.7.2, `ssl_negotiate_alpn` runs inside `do_tls13` /
//! `do_select_parameters` **after** `cert_cb` returns, so
//! `ssl.selected_alpn_protocol()` is still `None` inside `certificate_callback`.
//! We therefore detect `acme-tls/1` in `select_certificate_cb` (the first
//! callback, which receives the raw ClientHello extensions), disable session
//! tickets for that single handshake, and record a per-`Ssl` `ex_data` flag
//! that `servername_cb`, `certificate_callback`, and `handshake_complete_callback`
//! all read consistently.

use boring::ex_data::Index;
use boring::ssl::{
    AlpnError, ExtensionType, SelectCertError, Ssl, SslContextBuilder, SslOptions, SslRef,
    select_next_proto,
};
use pingclair_tls::acme::{
    ACME_TLS_ALPN_PROTO, alpn_extension_offers_acme_tls, alpn_list_offers_acme_tls,
    find_alpn_protocol,
};
use pingora_core::apps::ServerApp;
use pingora_core::protocols::Stream;
use pingora_core::server::ShutdownWatch;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;

/// ⏱️ Upper bound on sending TLS `close_notify` after an `acme-tls/1` handshake.
pub(crate) const ACME_TLS_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// 🧱 Default connection cap for a dedicated `alt_tlsalpn_port` listener.
pub(crate) const ALT_TLSALPN_MAX_CONNECTIONS: usize = 256;

/// 🧷 BoringSSL slot marking handshakes that offered ALPN `acme-tls/1`.
static ACME_TLS_ALPN_INDEX: OnceLock<Result<Index<Ssl, bool>, String>> = OnceLock::new();

fn acme_tls_alpn_index() -> Result<Index<Ssl, bool>, String> {
    ACME_TLS_ALPN_INDEX
        .get_or_init(|| Ssl::new_ex_index().map_err(|error| error.to_string()))
        .clone()
}

/// 🧷 Marks a single TLS handshake as an `acme-tls/1` validation attempt.
pub(crate) fn mark_acme_tls_alpn(ssl: &mut SslRef) -> Result<(), String> {
    let index = acme_tls_alpn_index()?;
    ssl.set_ex_data(index, true);
    Ok(())
}

/// 🔎 Returns whether `select_certificate_cb` detected ALPN `acme-tls/1`.
pub(crate) fn is_acme_tls_alpn(ssl: &SslRef) -> bool {
    acme_tls_alpn_index()
        .ok()
        .and_then(|index| ssl.ex_data(index).copied())
        .unwrap_or(false)
}

/// 🧭 ALPN selection mode for non-ACME traffic on a TCP TLS listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpAlpnMode {
    /// Advertise `h2` then `http/1.1`, plus `acme-tls/1`.
    H2H1,
    /// Advertise `http/1.1` only, plus `acme-tls/1`.
    #[cfg_attr(not(test), allow(dead_code))]
    H1Only,
    /// Dedicated `alt_tlsalpn_port` responder: accept `acme-tls/1` only.
    AcmeTlsOnly,
}

/// 🔎 Selects `acme-tls/1` when offered in the client ALPN list; otherwise
/// applies the listener's normal HTTP ALPN preference.
pub(crate) fn select_alpn(alpn_in: &[u8], mode: TcpAlpnMode) -> Result<&[u8], AlpnError> {
    if alpn_list_offers_acme_tls(alpn_in) {
        return find_alpn_protocol(alpn_in, ACME_TLS_ALPN_PROTO).ok_or(AlpnError::ALERT_FATAL);
    }
    match mode {
        TcpAlpnMode::AcmeTlsOnly => Err(AlpnError::ALERT_FATAL),
        TcpAlpnMode::H2H1 => {
            select_next_proto(b"\x02h2\x08http/1.1", alpn_in).ok_or(AlpnError::NOACK)
        }
        TcpAlpnMode::H1Only => select_next_proto(b"\x08http/1.1", alpn_in).ok_or(AlpnError::NOACK),
    }
}

/// 🔐 Installs the early `select_certificate_cb` that detects `acme-tls/1`
/// before `servername_cb` and `cert_cb` run, and disables session tickets on
/// those handshakes.
///
/// When `require_acme_tls` is `true` (dedicated `alt_tlsalpn_port` responders),
/// ClientHellos with no ALPN extension, non-`acme-tls/1` ALPN lists, or
/// malformed ALPN framing are rejected immediately before `servername_cb` or
/// `cert_cb` run.
pub(crate) fn install_select_cert_callback(
    builder: &mut SslContextBuilder,
    require_acme_tls: bool,
) {
    builder.set_select_certificate_callback(move |mut hello| {
        let offers_acme_tls = hello
            .get_extension(ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION)
            .is_some_and(alpn_extension_offers_acme_tls);
        if offers_acme_tls {
            let ssl = hello.ssl_mut();
            // 🚫 Disable session tickets on this handshake so an earlier HTTP
            // ticket cannot resume into an `acme-tls/1` validation attempt (or
            // mint a ticket carrying the ephemeral challenge certificate).
            ssl.set_options(SslOptions::NO_TICKET);
            if let Err(error) = mark_acme_tls_alpn(ssl) {
                tracing::error!(%error, "❌ Failed to mark acme-tls/1 handshake state");
                return Err(SelectCertError::ERROR);
            }
        } else if require_acme_tls {
            tracing::debug!("🚫 Refused non-acme-tls/1 handshake on alt_tlsalpn_port");
            return Err(SelectCertError::ERROR);
        }
        Ok(())
    });
}

/// 🔐 Installs the `acme-tls/1`-aware ALPN select callback.
///
/// Must be called **after** `tls_settings.enable_h2()` so Pingora's
/// `prefer_h2` callback does not overwrite it.
pub(crate) fn install_alpn_select_callback(builder: &mut SslContextBuilder, mode: TcpAlpnMode) {
    builder.set_alpn_select_callback(move |_ssl, alpn_in| select_alpn(alpn_in, mode));
}

/// 🔒 Minimal Pingora `ServerApp` for dedicated `alt_tlsalpn_port` listeners.
///
/// Completes the TLS handshake with the active challenge certificate (via
/// `DynamicCertResolver`), sends TLS `close_notify` with a short deadline, and
/// writes zero HTTP bytes.
pub(crate) struct AcmeTlsAlpnApp {
    connections: Arc<Semaphore>,
}

impl AcmeTlsAlpnApp {
    pub(crate) fn new(max_connections: usize) -> Self {
        Self {
            connections: Arc::new(Semaphore::new(max_connections.max(1))),
        }
    }
}

#[async_trait::async_trait]
impl ServerApp for AcmeTlsAlpnApp {
    async fn process_new(
        self: &Arc<Self>,
        mut stream: Stream,
        _shutdown: &ShutdownWatch,
    ) -> Option<Stream> {
        let Ok(_permit) = self.connections.try_acquire() else {
            return None;
        };
        let _ = tokio::time::timeout(ACME_TLS_CLOSE_TIMEOUT, stream.shutdown()).await;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boring::pkey::PKey;
    use boring::ssl::{NameType, SniError, SslAcceptor, SslConnector, SslMethod, SslVerifyMode};
    use boring::x509::X509;
    use pingora_core::tls::tokio_ssl::SslStream;
    use std::pin::Pin;
    use std::sync::Mutex;

    fn make_self_signed(domain: &str, key_auth: &str) -> (X509, PKey<boring::pkey::Private>) {
        let (cert_pem, key_pem) =
            pingclair_tls::acme::generate_tls_alpn_cert(domain, key_auth).expect("generate cert");
        (
            X509::from_pem(cert_pem.as_bytes()).expect("parse cert"),
            PKey::private_key_from_pem(key_pem.as_bytes()).expect("parse key"),
        )
    }

    /// 🔬 Empirically proves BoringSSL 5.7.2 callback ordering over a real TLS
    /// handshake: `select_certificate_cb` -> `servername_cb` -> `cert_cb` ->
    /// `alpn_select_cb`, and confirms `selected_alpn_protocol()` is still
    /// `None` inside `cert_cb`.
    #[tokio::test]
    async fn boringssl_callback_order_and_alpn_selection() {
        use pingora_core::listeners::TlsAccept;
        use pingora_core::protocols::tls::TlsRef;
        use pingora_core::protocols::tls::server::ResumableAccept;

        struct RecordingCertCb {
            events: Arc<Mutex<Vec<String>>>,
            cert: X509,
            key: PKey<boring::pkey::Private>,
        }

        #[async_trait::async_trait]
        impl TlsAccept for RecordingCertCb {
            async fn certificate_callback(&self, ssl: &mut TlsRef) {
                let selected = ssl.selected_alpn_protocol().map(|p| p.to_vec());
                let flagged = is_acme_tls_alpn(ssl);
                self.events
                    .lock()
                    .unwrap()
                    .push(format!("cert_cb(selected={selected:?},flagged={flagged})"));
                ssl.set_certificate(&self.cert).expect("set cert");
                ssl.set_private_key(&self.key).expect("set key");
            }
        }

        let events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let (challenge_cert, challenge_key) = make_self_signed("alpn.example.test", "tok.thumb");

        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).expect("acceptor");

        let ev_select = Arc::clone(&events);
        builder.set_select_certificate_callback(move |mut hello| {
            ev_select.lock().unwrap().push("select_cert".to_string());
            let offers = hello
                .get_extension(ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION)
                .is_some_and(alpn_extension_offers_acme_tls);
            if offers {
                let ssl = hello.ssl_mut();
                ssl.set_options(SslOptions::NO_TICKET);
                mark_acme_tls_alpn(ssl).expect("mark flag");
            }
            Ok(())
        });

        let ev_sni = Arc::clone(&events);
        builder.set_servername_callback(move |ssl, _alert| {
            let selected = ssl.selected_alpn_protocol().map(|p| p.to_vec());
            let flagged = is_acme_tls_alpn(ssl);
            ev_sni.lock().unwrap().push(format!(
                "servername(selected={selected:?},flagged={flagged})"
            ));
            if ssl.servername(NameType::HOST_NAME).is_none() {
                return Err(SniError::ALERT_FATAL);
            }
            Ok(())
        });

        let ev_alpn = Arc::clone(&events);
        builder.set_alpn_select_callback(move |_ssl, alpn_in| {
            ev_alpn.lock().unwrap().push("alpn_select".to_string());
            select_alpn(alpn_in, TcpAlpnMode::H2H1)
        });

        let acceptor = builder.build();
        let cb = RecordingCertCb {
            events: Arc::clone(&events),
            cert: challenge_cert,
            key: challenge_key,
        };
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let ssl = Ssl::new(acceptor.context()).expect("server ssl");
            let mut tls = pingora_core::protocols::tls::SslStream::new(ssl, server_io)
                .expect("server stream");
            let done = Pin::new(&mut tls)
                .start_accept()
                .await
                .expect("start_accept");
            assert!(!done, "handshake must pause for cert_cb");
            {
                let ssl_mut = unsafe { pingora_core::tls::ext::ssl_mut(tls.ssl()) };
                cb.certificate_callback(ssl_mut).await;
            }
            Pin::new(&mut tls)
                .resume_accept()
                .await
                .expect("resume_accept");
            assert_eq!(
                tls.ssl().selected_alpn_protocol(),
                Some(ACME_TLS_ALPN_PROTO)
            );
        });

        let mut connector = SslConnector::builder(SslMethod::tls()).expect("connector");
        connector.set_verify(SslVerifyMode::NONE);
        connector
            .set_alpn_protos(b"\x0aacme-tls/1")
            .expect("client alpn");
        let connector = connector.build();
        let mut config = connector.configure().expect("client config");
        config.set_use_server_name_indication(true);
        let client_ssl = config.into_ssl("alpn.example.test").expect("client ssl");
        let mut client_tls = SslStream::new(client_ssl, client_io).expect("client stream");
        Pin::new(&mut client_tls)
            .connect()
            .await
            .expect("client connect");
        assert_eq!(
            client_tls.ssl().selected_alpn_protocol(),
            Some(ACME_TLS_ALPN_PROTO)
        );
        server_task.await.expect("server task");

        let recorded = events.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec![
                "select_cert",
                "servername(selected=None,flagged=true)",
                "cert_cb(selected=None,flagged=true)",
                "alpn_select",
            ]
        );
    }

    #[test]
    fn select_alpn_modes_cover_h2h1_h1_only_and_acme_tls_only() {
        assert_eq!(
            select_alpn(b"\x0aacme-tls/1", TcpAlpnMode::H2H1),
            Ok(ACME_TLS_ALPN_PROTO)
        );
        assert_eq!(
            select_alpn(b"\x02h2\x08http/1.1", TcpAlpnMode::H2H1),
            Ok(&b"h2"[..])
        );
        assert_eq!(
            select_alpn(b"\x0aacme-tls/1", TcpAlpnMode::H1Only),
            Ok(ACME_TLS_ALPN_PROTO)
        );
        assert_eq!(
            select_alpn(b"\x02h2\x08http/1.1", TcpAlpnMode::H1Only),
            Ok(&b"http/1.1"[..])
        );
        assert_eq!(
            select_alpn(b"\x0aacme-tls/1", TcpAlpnMode::AcmeTlsOnly),
            Ok(ACME_TLS_ALPN_PROTO)
        );
        assert_eq!(
            select_alpn(b"\x02h2\x08http/1.1", TcpAlpnMode::AcmeTlsOnly),
            Err(AlpnError::ALERT_FATAL)
        );
        assert_eq!(
            select_alpn(b"\x02h2\x0aacme-tls/1", TcpAlpnMode::AcmeTlsOnly),
            Ok(ACME_TLS_ALPN_PROTO)
        );
    }

    #[tokio::test]
    async fn h1_only_listener_answers_acme_tls_and_falls_back_to_h1() {
        let (challenge_cert, challenge_key) = make_self_signed("h1-alpn.example.test", "tok.h1");
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).expect("acceptor");
        builder.set_certificate(&challenge_cert).expect("cert");
        builder.set_private_key(&challenge_key).expect("key");
        install_select_cert_callback(&mut builder, false);
        install_alpn_select_callback(&mut builder, TcpAlpnMode::H1Only);
        let acceptor = builder.build();

        for (offered, expected) in [
            (&b"\x0aacme-tls/1"[..], &b"acme-tls/1"[..]),
            (&b"\x02h2\x08http/1.1"[..], &b"http/1.1"[..]),
        ] {
            let acceptor = acceptor.clone();
            let (server_io, client_io) = tokio::io::duplex(32 * 1024);
            let server = tokio::spawn(async move {
                let ssl = Ssl::new(acceptor.context()).expect("ssl");
                let mut tls = pingora_core::protocols::tls::SslStream::new(ssl, server_io)
                    .expect("server stream");
                Pin::new(&mut tls).accept().await.expect("accept");
                tls.ssl().selected_alpn_protocol().map(|p| p.to_vec())
            });

            let mut connector = SslConnector::builder(SslMethod::tls()).expect("connector");
            connector.set_verify(SslVerifyMode::NONE);
            connector.set_alpn_protos(offered).expect("alpn");
            let connector = connector.build();
            let mut cfg = connector.configure().expect("cfg");
            cfg.set_use_server_name_indication(true);
            let client_ssl = cfg.into_ssl("h1-alpn.example.test").expect("client ssl");
            let mut client_tls = SslStream::new(client_ssl, client_io).expect("client stream");
            Pin::new(&mut client_tls).connect().await.expect("connect");

            assert_eq!(client_tls.ssl().selected_alpn_protocol(), Some(expected));
            assert_eq!(server.await.expect("server").as_deref(), Some(expected));
        }
    }
}
