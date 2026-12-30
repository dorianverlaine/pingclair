// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔌 Wire helpers and UDP/TCP exchange for the RFC 2136 DNS-01 provider.

use super::DnsError;
use base64::Engine;
use hickory_proto::op::Message;
use hickory_proto::rr::Name;
use hickory_proto::rr::rdata::TXT;
use hickory_proto::rr::rdata::tsig::TsigAlgorithm;
use ring::rand::{SecureRandom, SystemRandom};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::Instant;

/// 📦 Standard DNS-over-UDP buffer size when querying authoritative servers.
const MAX_UDP_RESPONSE_BYTES: usize = 4096;

/// 📦 Maximum length-prefixed TCP DNS message size (RFC 1035 §4.2.2).
const MAX_TCP_RESPONSE_BYTES: usize = u16::MAX as usize;

/// 🏷️ Supported transport modes for RFC 2136 exchanges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Rfc2136Transport {
    /// 📡 Send over UDP first and transparently retry over TCP on `TC=1`.
    #[default]
    Udp,
    /// 🔌 Always open a length-prefixed TCP connection to the nameserver.
    Tcp,
}

impl Rfc2136Transport {
    /// 🏷️ Parses `"udp"` or `"tcp"` case-insensitively.
    pub fn parse(raw: &str) -> Result<Self, DnsError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "udp" => Ok(Self::Udp),
            "tcp" => Ok(Self::Tcp),
            other => Err(DnsError::Config(format!(
                "dns rfc2136 `transport` must be `udp` or `tcp`, got `{other}`"
            ))),
        }
    }
}

/// 🌐 Validated target authoritative nameserver (`ip[:port]` or `host[:port]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ServerEndpoint {
    Socket(SocketAddr),
    HostPort(String, u16),
}

impl ServerEndpoint {
    /// 🧭 Parses `192.0.2.1`, `192.0.2.1:5353`, `[::1]:53`, `ns1.example.com`,
    /// or `ns1.example.com:5353` (default port 53).
    pub(super) fn parse(raw: &str) -> Result<Self, DnsError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(DnsError::Config(
                "dns rfc2136 `server` cannot be empty".into(),
            ));
        }
        if let Ok(addr) = trimmed.parse::<SocketAddr>() {
            if addr.port() == 0 {
                return Err(DnsError::Config(
                    "dns rfc2136 `server` port cannot be 0".into(),
                ));
            }
            return Ok(Self::Socket(addr));
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(Self::Socket(SocketAddr::new(ip, 53)));
        }
        if let Some(bracketed) = trimmed.strip_prefix('[') {
            let Some((ip_part, rest)) = bracketed.split_once(']') else {
                return Err(DnsError::Config(format!(
                    "dns rfc2136 `server` `{trimmed}` has a malformed IPv6 address"
                )));
            };
            let ip: IpAddr = ip_part.parse().map_err(|_| {
                DnsError::Config(format!(
                    "dns rfc2136 `server` `{trimmed}` has an invalid IPv6 address"
                ))
            })?;
            return match rest {
                "" => Ok(Self::Socket(SocketAddr::new(ip, 53))),
                _ => {
                    let port = rest
                        .strip_prefix(':')
                        .and_then(|p| p.parse::<u16>().ok())
                        .filter(|p| *p != 0)
                        .ok_or_else(|| {
                            DnsError::Config(format!(
                                "dns rfc2136 `server` `{trimmed}` has an invalid port"
                            ))
                        })?;
                    Ok(Self::Socket(SocketAddr::new(ip, port)))
                }
            };
        }
        if trimmed.matches(':').count() > 1 {
            return Err(DnsError::Config(format!(
                "dns rfc2136 `server` `{trimmed}` must wrap bare IPv6 addresses in `[...]`"
            )));
        }
        let (host, port) = match trimmed.rsplit_once(':') {
            Some((host, port_str)) => {
                let port = port_str
                    .parse::<u16>()
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or_else(|| {
                        DnsError::Config(format!(
                            "dns rfc2136 `server` `{trimmed}` has an invalid port"
                        ))
                    })?;
                (host, port)
            }
            None => (trimmed, 53),
        };
        if host.is_empty() || !host.is_ascii() || host.chars().any(char::is_whitespace) {
            return Err(DnsError::Config(format!(
                "dns rfc2136 `server` `{trimmed}` is not a valid ASCII hostname or IP address"
            )));
        }
        Ok(Self::HostPort(host.to_ascii_lowercase(), port))
    }

    pub(super) fn display_label(&self) -> String {
        match self {
            Self::Socket(addr) => addr.to_string(),
            Self::HostPort(host, port) => format!("{host}:{port}"),
        }
    }
}

/// 🔐 Parses the TSIG algorithm name supported via `ring`.
pub(super) fn parse_tsig_algorithm(raw: &str) -> Result<TsigAlgorithm, DnsError> {
    match raw
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .as_str()
    {
        "hmac-sha256" => Ok(TsigAlgorithm::HmacSha256),
        "hmac-sha384" => Ok(TsigAlgorithm::HmacSha384),
        "hmac-sha512" => Ok(TsigAlgorithm::HmacSha512),
        other => Err(DnsError::Config(format!(
            "dns rfc2136 `key_alg` `{other}` is unsupported; use `hmac-sha256`, `hmac-sha384`, \
             or `hmac-sha512`"
        ))),
    }
}

/// 🔐 Decodes a Base64 TSIG key (padded or unpadded) without echoing key bytes.
pub(super) fn decode_tsig_key(raw: &str) -> Result<Vec<u8>, DnsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DnsError::Config("dns rfc2136 `key` cannot be empty".into()));
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .map_err(|_| DnsError::Config("dns rfc2136 `key` is not valid Base64".into()))?;
    if decoded.is_empty() {
        return Err(DnsError::Config(
            "dns rfc2136 `key` decoded to zero bytes".into(),
        ));
    }
    Ok(decoded)
}

/// 🏷️ Turns a canonical domain name into an absolute `hickory_proto::rr::Name`.
pub(super) fn fqdn_name(name: &str) -> Result<Name, DnsError> {
    let trimmed = name.trim().trim_end_matches('.');
    Name::from_ascii(format!("{trimmed}."))
        .map_err(|error| DnsError::Config(format!("invalid DNS name `{trimmed}`: {error}")))
}

/// 🧾 Encodes `value` into <= 255-byte character strings for an RFC 1035 TXT RR.
pub(super) fn txt_rdata(value: &str) -> Result<TXT, DnsError> {
    let chunks: Vec<&[u8]> = value.as_bytes().chunks(255).collect();
    TXT::try_new(chunks.into_iter())
        .map_err(|error| DnsError::Config(format!("invalid TXT record data: {error}")))
}

/// 🎲 Generates a random non-zero DNS transaction identifier.
pub(super) fn next_message_id() -> Result<u16, DnsError> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 2];
    for _ in 0..4 {
        rng.fill(&mut bytes).map_err(|_| {
            DnsError::Transport("failed to draw random DNS transaction identifier".into())
        })?;
        let id = u16::from_be_bytes(bytes);
        if id != 0 {
            return Ok(id);
        }
    }
    Ok(1)
}

/// 📡 Sends a serialized DNS message to `endpoint` and returns the matching raw
/// response bytes, bounded by `timeout`.
pub(super) async fn exchange_message(
    endpoint: &ServerEndpoint,
    transport: Rfc2136Transport,
    expected_id: u16,
    payload: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, DnsError> {
    let deadline = Instant::now() + timeout;
    let addrs = resolve_addrs(endpoint, deadline).await?;
    let mut last_transport_err = None;

    for addr in addrs {
        let attempt = match transport {
            Rfc2136Transport::Udp => {
                exchange_udp_then_tcp(addr, expected_id, payload, deadline).await
            }
            Rfc2136Transport::Tcp => exchange_tcp(addr, expected_id, payload, deadline).await,
        };
        match attempt {
            Ok(bytes) => return Ok(bytes),
            Err(error @ DnsError::Transport(_)) => last_transport_err = Some(error),
            Err(other) => return Err(other),
        }
    }

    Err(last_transport_err.unwrap_or_else(|| {
        DnsError::Transport(format!(
            "no reachable address found for RFC 2136 server `{}`",
            endpoint.display_label()
        ))
    }))
}

async fn resolve_addrs(
    endpoint: &ServerEndpoint,
    deadline: Instant,
) -> Result<Vec<SocketAddr>, DnsError> {
    match endpoint {
        ServerEndpoint::Socket(addr) => Ok(vec![*addr]),
        ServerEndpoint::HostPort(host, port) => {
            let remaining = remaining_budget(deadline, &endpoint.display_label())?;
            let resolved =
                tokio::time::timeout(remaining, tokio::net::lookup_host((host.as_str(), *port)))
                    .await
                    .map_err(|_| {
                        DnsError::Transport(format!(
                            "resolving RFC 2136 server `{host}:{port}` timed out"
                        ))
                    })?
                    .map_err(|error| {
                        DnsError::Transport(format!(
                            "failed to resolve RFC 2136 server `{host}:{port}`: {error}"
                        ))
                    })?;
            let addrs: Vec<SocketAddr> = resolved.collect();
            if addrs.is_empty() {
                return Err(DnsError::Transport(format!(
                    "RFC 2136 server `{host}:{port}` resolved to no addresses"
                )));
            }
            Ok(addrs)
        }
    }
}

async fn exchange_udp_then_tcp(
    addr: SocketAddr,
    expected_id: u16,
    payload: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, DnsError> {
    if payload.len() <= MAX_UDP_RESPONSE_BYTES {
        let udp_result = exchange_udp(addr, expected_id, payload, deadline).await?;
        // ✂️ Check the raw DNS header `TC` bit (byte 2, mask 0x02) before
        // full message decoding so a mid-RR truncated UDP response still falls
        // back to TCP instead of aborting decode.
        let header_truncated = udp_result.len() >= 12 && (udp_result[2] & 0x02) != 0;
        if !header_truncated {
            let parsed = Message::from_vec(&udp_result).map_err(|error| {
                DnsError::Api(format!(
                    "RFC 2136 server {addr} sent malformed UDP response: {error}"
                ))
            })?;
            if !parsed.truncation {
                return Ok(udp_result);
            }
        }
    }
    // 🔄 Retry over TCP when the response carries `TC=1` or an unusually large
    // TXT update exceeds UDP limits.
    exchange_tcp(addr, expected_id, payload, deadline).await
}

async fn exchange_udp(
    addr: SocketAddr,
    expected_id: u16,
    payload: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, DnsError> {
    let bind_addr = match addr {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket = UdpSocket::bind(bind_addr).await.map_err(|error| {
        DnsError::Transport(format!("failed to bind UDP socket for {addr}: {error}"))
    })?;
    socket.connect(addr).await.map_err(|error| {
        DnsError::Transport(format!("failed to connect UDP to {addr}: {error}"))
    })?;

    let remaining = remaining_budget(deadline, &addr.to_string())?;
    tokio::time::timeout(remaining, async {
        socket
            .send(payload)
            .await
            .map_err(|error| DnsError::Transport(format!("UDP send to {addr} failed: {error}")))?;
        let mut buf = vec![0u8; MAX_UDP_RESPONSE_BYTES];
        loop {
            let read = socket.recv(&mut buf).await.map_err(|error| {
                DnsError::Transport(format!("UDP receive from {addr} failed: {error}"))
            })?;
            let packet = &buf[..read];
            // 🛡️ Ignore sub-header datagrams or stray queries (`QR=0`) on the
            // ephemeral socket even if their first two bytes match `expected_id`.
            if packet.len() >= 12
                && (packet[2] & 0x80) != 0
                && u16::from_be_bytes([packet[0], packet[1]]) == expected_id
            {
                return Ok(packet.to_vec());
            }
        }
    })
    .await
    .map_err(|_| DnsError::Transport(format!("RFC 2136 UDP request to {addr} timed out")))?
}

async fn exchange_tcp(
    addr: SocketAddr,
    expected_id: u16,
    payload: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, DnsError> {
    let len = u16::try_from(payload.len())
        .map_err(|_| DnsError::Config("RFC 2136 DNS message exceeds 65535 bytes".into()))?;
    let remaining = remaining_budget(deadline, &addr.to_string())?;

    tokio::time::timeout(remaining, async {
        let mut stream = TcpStream::connect(addr).await.map_err(|error| {
            DnsError::Transport(format!(
                "TCP connect to RFC 2136 server {addr} failed: {error}"
            ))
        })?;
        stream
            .write_all(&len.to_be_bytes())
            .await
            .map_err(|error| DnsError::Transport(format!("TCP write to {addr} failed: {error}")))?;
        stream
            .write_all(payload)
            .await
            .map_err(|error| DnsError::Transport(format!("TCP write to {addr} failed: {error}")))?;

        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await.map_err(|error| {
            DnsError::Transport(format!("TCP length read from {addr} failed: {error}"))
        })?;
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        if resp_len == 0 || resp_len > MAX_TCP_RESPONSE_BYTES {
            return Err(DnsError::Api(format!(
                "RFC 2136 server {addr} sent empty or oversized TCP frame ({resp_len} bytes)"
            )));
        }

        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await.map_err(|error| {
            DnsError::Transport(format!("TCP body read from {addr} failed: {error}"))
        })?;
        if resp.len() < 2 || u16::from_be_bytes([resp[0], resp[1]]) != expected_id {
            return Err(DnsError::Api(format!(
                "RFC 2136 server {addr} answered with a mismatched transaction ID"
            )));
        }
        Ok(resp)
    })
    .await
    .map_err(|_| DnsError::Transport(format!("RFC 2136 TCP request to {addr} timed out")))?
}

fn remaining_budget(deadline: Instant, target: &str) -> Result<Duration, DnsError> {
    deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| DnsError::Transport(format!("RFC 2136 request to {target} timed out")))
}
