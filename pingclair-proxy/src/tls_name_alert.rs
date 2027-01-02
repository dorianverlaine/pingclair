//! 🏷️ The TLS alert a handshake ends with when its server name cannot be served.
//!
//! A client that asks for a name this listener has no certificate for should
//! be told exactly that, because the alert is the only diagnosis it gets: RFC
//! 9846 §6.2 names `unrecognized_name` for "no server exists" under the
//! offered name, and §9.2 names `missing_extension` for a ClientHello that
//! offered no name where one is required. Left to itself, BoringSSL reaches
//! the same dead end by a side road and reports it as something else — on TCP
//! an empty credential list becomes `internal_error`, and on QUIC a refused
//! certificate selection becomes `handshake_failure` — so a client and its
//! operator went looking for a broken server instead of a wrong hostname.
//!
//! 🧭 Both transports install the same decision through BoringSSL's
//! servername callback. That callback is the one place the library lets a
//! server choose the alert, and it runs at the right moment for both: after
//! QUIC's certificate selection (so HTTP/3 can ask whether a certificate was
//! installed) and before TCP's asynchronous certificate callback (so HTTP/1
//! and HTTP/2 ask the certificate manager whether the name is configured).
//! The order is `do_read_client_hello_after_ech` in BoringSSL as pinned by
//! `boring-sys` 5.7.2: `select_certificate_cb`, then
//! `ssl_parse_clienthello_tlsext` (which runs this callback), then `cert_cb`,
//! and finally `ssl_negotiate_alpn` (in `tls13_server.cc:477` and
//! `handshake_server.cc:822`).

use std::sync::Arc;

use boring::ssl::{NameType, SniError, SslAlert, SslContextBuilder, SslRef};

/// 🎯 Decides whether a handshake's name can be served, and if not, which
/// alert says why.
///
/// `offered` is the SNI exactly as the client sent it; `default_sni` is the
/// listener's name for clients that send none; `serves` answers whether a
/// certificate exists for a name. The three refusals match three different
/// parties at fault:
///
/// - the client named something nobody configured → `unrecognized_name`;
/// - the client named nothing and the listener has no default →
///   `missing_extension`, since without a name there is nothing to choose by;
/// - the listener's own default has no certificate → `internal_error`,
///   because the client did everything it could and the configuration is
///   what is broken.
pub fn name_alert(
    offered: Option<&str>,
    default_sni: Option<&str>,
    serves: impl FnOnce(&str) -> bool,
) -> Result<(), SslAlert> {
    name_alert_with_ip_fallback(offered, default_sni, None, serves)
}

/// 🎯 Like [`name_alert`], allowing an SNI-less ClientHello when this listener
/// is bound to a concrete IP address and owns a certificate for that IP.
///
/// RFC 6066 §3 forbids literal IPv4 and IPv6 addresses in SNI `HostName`, so
/// clients connecting to `https://127.0.0.1:<port>` or `https://[::1]:<port>`
/// omit the extension. Callers must pass `listener_ip_cert` only for a
/// non-unspecified bound listener IP that is explicitly configured on the same
/// listener; hostname-only and wildcard listeners pass `None` and continue to
/// refuse SNI-less handshakes with `missing_extension`.
pub fn name_alert_with_ip_fallback(
    offered: Option<&str>,
    default_sni: Option<&str>,
    listener_ip_cert: Option<&str>,
    serves: impl FnOnce(&str) -> bool,
) -> Result<(), SslAlert> {
    match (
        offered.filter(|name| !name.is_empty()),
        default_sni,
        listener_ip_cert,
    ) {
        (Some(name), _, _) => serves(name)
            .then_some(())
            .ok_or(SslAlert::UNRECOGNIZED_NAME),
        (None, Some(default), _) => serves(default)
            .then_some(())
            .ok_or(SslAlert::INTERNAL_ERROR),
        // Without an explicit `default_sni`, an absent SNI on a listener that
        // does not serve its bound IP (for example a hostname-only listener or
        // an IP cert excluded from HTTP/3 via `http3 off`) stays a missing
        // client extension rather than a server-side `internal_error`.
        (None, None, Some(ip_cert)) => serves(ip_cert)
            .then_some(())
            .ok_or(SslAlert::MISSING_EXTENSION),
        (None, None, None) => Err(SslAlert::MISSING_EXTENSION),
    }
}

/// 🔐 Installs [`name_alert_with_ip_fallback`] as the context's servername callback.
///
/// `serves` receives the handshake as well as the name, because the two
/// transports answer from different places: HTTP/3 has already chosen its
/// certificate by the time this runs and only needs to look at the handshake,
/// while TCP has not yet and asks its certificate manager about the name.
///
/// 📌 A served name is now acknowledged in the server's reply (an empty
/// `server_name` extension), as RFC 6066 §3 asks of a server that used the
/// name. Without a callback BoringSSL never acknowledged it; clients do not
/// act on the acknowledgement, so this changes bytes rather than behaviour.
pub fn install_name_alert<F>(
    builder: &mut SslContextBuilder,
    default_sni: Option<Arc<str>>,
    listener_ip_cert: Option<Arc<str>>,
    serves: F,
) where
    F: Fn(&SslRef, &str) -> bool + Send + Sync + 'static,
{
    install_name_alert_with_fallback_guard(
        builder,
        default_sni,
        listener_ip_cert,
        |_ssl| false,
        serves,
    );
}

/// 🔐 Like [`install_name_alert`], except handshakes where `require_sni(ssl)`
/// returns `true` (such as ACME `tls-alpn-01`, RFC 8737) never fall back to
/// `default_sni` or `listener_ip_cert` and fail with `missing_extension` when
/// no SNI is offered.
pub fn install_name_alert_with_fallback_guard<R, F>(
    builder: &mut SslContextBuilder,
    default_sni: Option<Arc<str>>,
    listener_ip_cert: Option<Arc<str>>,
    require_sni: R,
    serves: F,
) where
    R: Fn(&SslRef) -> bool + Send + Sync + 'static,
    F: Fn(&SslRef, &str) -> bool + Send + Sync + 'static,
{
    builder.set_servername_callback(move |ssl, alert| {
        let ssl: &SslRef = ssl;
        let offered = ssl.servername(NameType::HOST_NAME);
        let (effective_default, effective_ip) = if require_sni(ssl) {
            (None, None)
        } else {
            (default_sni.as_deref(), listener_ip_cert.as_deref())
        };
        match name_alert_with_ip_fallback(offered, effective_default, effective_ip, |name| {
            serves(ssl, name)
        }) {
            Ok(()) => Ok(()),
            Err(refusal) => {
                // 📉 `debug`, because any stranger can make this line appear
                // as often as they can open connections.
                tracing::debug!(
                    alert = ?refusal,
                    sni = offered.unwrap_or(""),
                    "🚫 Refused a TLS handshake whose server name this listener does not serve"
                );
                *alert = refusal;
                Err(SniError::ALERT_FATAL)
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 🧾 Every combination of offered name and default lands on the alert
    /// that names whoever is at fault.
    #[test]
    fn each_unservable_case_has_its_own_alert() {
        let serves = |name: &str| name == "known.test";
        let outcomes = [
            name_alert(Some("known.test"), None, serves),
            name_alert(Some("stranger.test"), Some("known.test"), serves),
            name_alert(None, Some("known.test"), serves),
            name_alert(Some(""), Some("known.test"), serves),
            name_alert(None, Some("gone.test"), serves),
            name_alert(None, None, serves),
        ];
        assert_eq!(
            outcomes,
            [
                Ok(()),
                Err(SslAlert::UNRECOGNIZED_NAME),
                Ok(()),
                Ok(()),
                Err(SslAlert::INTERNAL_ERROR),
                Err(SslAlert::MISSING_EXTENSION),
            ]
        );
    }

    /// 🔌 RFC 6066 §3: SNI-less clients succeed only when the listener owns a
    /// certificate for its bound IP literal; unknown SNI and unservable IP
    /// fallbacks remain refused with the matching alert.
    #[test]
    fn ip_fallback_allows_sni_less_only_when_listener_ip_cert_is_served() {
        let serves = |name: &str| name == "127.0.0.1" || name == "known.test";
        let outcomes = [
            name_alert_with_ip_fallback(None, None, Some("127.0.0.1"), serves),
            name_alert_with_ip_fallback(Some(""), None, Some("127.0.0.1"), serves),
            name_alert_with_ip_fallback(None, None, Some("192.0.2.1"), serves),
            name_alert_with_ip_fallback(Some("stranger.test"), None, Some("127.0.0.1"), serves),
            name_alert_with_ip_fallback(None, Some("gone.test"), Some("127.0.0.1"), serves),
            name_alert_with_ip_fallback(None, None, None, serves),
        ];
        assert_eq!(
            outcomes,
            [
                Ok(()),
                Ok(()),
                Err(SslAlert::MISSING_EXTENSION),
                Err(SslAlert::UNRECOGNIZED_NAME),
                Err(SslAlert::INTERNAL_ERROR),
                Err(SslAlert::MISSING_EXTENSION),
            ]
        );
    }
}
