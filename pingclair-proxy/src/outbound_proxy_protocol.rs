// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🪪 Outbound HAProxy PROXY protocol v1 and v2 for HTTP reverse-proxy transports (#346).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use pingclair_core::config::{ProxyProtocolVersion, ReverseProxyConfig};
use pingora_core::connectors::L4Connect;
use pingora_core::protocols::l4::ext::{connect as pingora_tcp_connect, connect_uds};
use pingora_core::protocols::l4::socket::SocketAddr as PingoraSocketAddr;
use pingora_core::protocols::l4::stream::Stream;
use pingora_core::upstreams::peer::HttpPeer;
use pingora_core::{Error, ErrorType};
use tokio::io::AsyncWriteExt;

/// 🪪 Downstream client and listener addresses encoded into an upstream PROXY header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OutboundProxyEndpoints {
    pub(crate) client: SocketAddr,
    pub(crate) dest: SocketAddr,
}

impl OutboundProxyEndpoints {
    /// 🧭 Normalizes optional client and listener addresses into an encoding pair.
    ///
    /// Canonicalizes IPv4-mapped IPv6 addresses so dual-stack listeners emit clean
    /// IPv4 metadata, and falls back to same-family unspecified `:0` when an
    /// endpoint has no Internet socket address.
    pub(crate) fn resolve(client: Option<SocketAddr>, listener: Option<SocketAddr>) -> Self {
        let client = match client {
            Some(SocketAddr::V6(v6)) => SocketAddr::new(
                crate::server::canonical_client_ip(IpAddr::V6(*v6.ip())),
                v6.port(),
            ),
            Some(SocketAddr::V4(v4)) => SocketAddr::V4(v4),
            None => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        };
        let dest = match listener {
            Some(SocketAddr::V6(v6)) => SocketAddr::new(
                crate::server::canonical_client_ip(IpAddr::V6(*v6.ip())),
                v6.port(),
            ),
            Some(SocketAddr::V4(v4)) => SocketAddr::V4(v4),
            None => match client {
                SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            },
        };
        Self { client, dest }
    }
}

/// 🔌 Configures an upstream [`HttpPeer`] for outbound PROXY protocol emission.
///
/// Uses Pingora's native [`PeerOptions::custom_l4`] hook so the PROXY preamble
/// is written strictly after TCP/UDS connect and strictly before any TLS
/// handshake (`tls::connect`) or HTTP request bytes. Upstream connection reuse
/// is disabled via [`PeerOptions::disable_reuse`] because every PROXY header
/// binds the upstream socket to the single downstream connection that triggered
/// the dial; reusing it across requests would attribute later clients to the
/// first client's IP address.
pub(crate) fn apply_outbound_proxy_protocol(
    peer: &mut HttpPeer,
    config: Option<&ReverseProxyConfig>,
    endpoints: OutboundProxyEndpoints,
) {
    let Some(version) = config.and_then(|cfg| cfg.proxy_protocol) else {
        return;
    };
    peer.options.disable_reuse = true;
    peer.options.custom_l4 = Some(Arc::new(ProxyProtocolConnector {
        version,
        endpoints,
        connect_timeout: peer.options.connection_timeout,
    }));
}

#[derive(Debug)]
struct ProxyProtocolConnector {
    version: ProxyProtocolVersion,
    endpoints: OutboundProxyEndpoints,
    connect_timeout: Option<Duration>,
}

#[async_trait]
impl L4Connect for ProxyProtocolConnector {
    async fn connect(&self, addr: &PingoraSocketAddr) -> pingora_core::Result<Stream> {
        let connect_timeout = self.connect_timeout;
        let version = self.version;
        let endpoints = self.endpoints;

        let io_future = async {
            let mut stream: Stream = match addr {
                PingoraSocketAddr::Inet(inet) => pingora_tcp_connect(inet, None).await?.into(),
                #[cfg(unix)]
                PingoraSocketAddr::Unix(unix_addr) => {
                    let path = unix_addr.as_pathname().ok_or_else(|| {
                        Error::explain(
                            ErrorType::SocketError,
                            "non-pathname unix sockets not supported as peer",
                        )
                    })?;
                    connect_uds(path).await?.into()
                }
            };

            let header = pingclair_runtime::proxy_protocol::encode_proxy_protocol_header(
                version,
                endpoints.client,
                endpoints.dest,
            );
            async {
                stream.write_all(header.as_slice()).await?;
                stream.flush().await
            }
            .await
            .map_err(|err| {
                Error::because(
                    ErrorType::WriteError,
                    format!("writing outbound PROXY protocol header to {addr}"),
                    err,
                )
            })?;
            Ok(stream)
        };

        match connect_timeout {
            Some(limit) => match tokio::time::timeout(limit, io_future).await {
                Ok(result) => result,
                Err(_) => Error::e_explain(
                    ErrorType::ConnectTimedout,
                    format!("timeout {limit:?} connecting to PROXY protocol upstream {addr}"),
                ),
            },
            None => io_future.await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingclair_core::config::ProxyProtocolVersion;

    #[test]
    fn resolve_canonicalizes_mapped_ipv4_and_fills_matching_unspecified_dest() {
        let v4_client: SocketAddr = "[::ffff:203.0.113.7]:51234".parse().unwrap();
        let endpoints = OutboundProxyEndpoints::resolve(Some(v4_client), None);
        assert_eq!(endpoints.client, "203.0.113.7:51234".parse().unwrap());
        assert_eq!(endpoints.dest, "0.0.0.0:0".parse().unwrap());

        let v6_client: SocketAddr = "[2001:db8::9]:51234".parse().unwrap();
        let endpoints_v6 = OutboundProxyEndpoints::resolve(Some(v6_client), None);
        assert_eq!(endpoints_v6.client, v6_client);
        assert_eq!(endpoints_v6.dest, "[::]:0".parse().unwrap());
    }

    #[test]
    fn apply_sets_custom_l4_and_disables_reuse_only_when_configured() {
        let upstream = crate::upstream::create_upstream("https://127.0.0.1:10443").unwrap();
        let mut plain_peer =
            crate::server::PingclairProxy::build_http_peer(&upstream, None, None, None, None)
                .unwrap();
        let endpoints = OutboundProxyEndpoints::resolve(
            Some("192.0.2.10:40000".parse().unwrap()),
            Some("127.0.0.1:8443".parse().unwrap()),
        );
        apply_outbound_proxy_protocol(&mut plain_peer, None, endpoints);
        assert!(!plain_peer.options.disable_reuse);
        assert!(plain_peer.options.custom_l4.is_none());

        let cfg = ReverseProxyConfig {
            upstreams: vec!["https://127.0.0.1:10443".to_string()],
            proxy_protocol: Some(ProxyProtocolVersion::V2),
            ..Default::default()
        };
        let mut proxy_peer =
            crate::server::PingclairProxy::build_http_peer(&upstream, Some(&cfg), None, None, None)
                .unwrap();
        apply_outbound_proxy_protocol(&mut proxy_peer, Some(&cfg), endpoints);
        assert!(proxy_peer.options.disable_reuse);
        assert!(proxy_peer.options.custom_l4.is_some());
    }
}
