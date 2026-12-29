// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🪪 Zero-allocation HAProxy PROXY protocol v1 and v2 wire codec (#345, #346, #416).

use pingclair_core::config::ProxyProtocolVersion;
use std::fmt::Write as _;
use std::io::{self, Error, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt};

const MAX_V1_HEADER_BYTES: usize = 108;
const MAX_V2_PAYLOAD_BYTES: usize = 512;

/// 🪪 Client and original destination addresses parsed from an inbound PROXY header.
///
/// Callers performing IP-based policy or logging checks must canonicalize both
/// addresses (`.to_canonical()`) so IPv4-mapped IPv6 forms are handled uniformly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedProxyProtocolHeader {
    pub client: SocketAddr,
    pub destination: SocketAddr,
}

/// 📦 Stack-allocated wire buffer holding one complete PROXY v1 or v2 header.
///
/// Avoids per-connection heap allocations on outbound dials while fitting the
/// largest possible PROXY v1 line and PROXY v2 binary header comfortably.
#[derive(Debug, Clone, Copy)]
pub struct ProxyHeaderBuf {
    bytes: [u8; 128],
    len: usize,
}

impl ProxyHeaderBuf {
    /// 📏 Returns the exact encoded header bytes to write before application data.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

struct StackWriter<'a> {
    buf: &'a mut [u8; 128],
    pos: usize,
}

impl std::fmt::Write for StackWriter<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let src = s.as_bytes();
        let end = self.pos + src.len();
        if end > self.buf.len() {
            return Err(std::fmt::Error);
        }
        self.buf[self.pos..end].copy_from_slice(src);
        self.pos = end;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
enum CanonicalPair {
    V4 {
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
    },
    V6 {
        src_ip: Ipv6Addr,
        src_port: u16,
        dst_ip: Ipv6Addr,
        dst_port: u16,
    },
}

fn canonicalize_pair(client: SocketAddr, dest: SocketAddr) -> CanonicalPair {
    let src_port = client.port();
    let dst_port = dest.port();
    match (client.ip().to_canonical(), dest.ip().to_canonical()) {
        (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) => CanonicalPair::V4 {
            src_ip,
            src_port,
            dst_ip,
            dst_port,
        },
        (IpAddr::V6(src_ip), IpAddr::V6(dst_ip)) => CanonicalPair::V6 {
            src_ip,
            src_port,
            dst_ip,
            dst_port,
        },
        (IpAddr::V4(src_ip), IpAddr::V6(dst_ip)) => {
            if dst_ip.is_unspecified() {
                CanonicalPair::V4 {
                    src_ip,
                    src_port,
                    dst_ip: Ipv4Addr::UNSPECIFIED,
                    dst_port,
                }
            } else {
                CanonicalPair::V6 {
                    src_ip: src_ip.to_ipv6_mapped(),
                    src_port,
                    dst_ip,
                    dst_port,
                }
            }
        }
        (IpAddr::V6(src_ip), IpAddr::V4(dst_ip)) => {
            if dst_ip.is_unspecified() {
                CanonicalPair::V6 {
                    src_ip,
                    src_port,
                    dst_ip: Ipv6Addr::UNSPECIFIED,
                    dst_port,
                }
            } else {
                CanonicalPair::V6 {
                    src_ip,
                    src_port,
                    dst_ip: dst_ip.to_ipv6_mapped(),
                    dst_port,
                }
            }
        }
    }
}

const V2_SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";

/// 🪪 Encodes an outbound HAProxy PROXY protocol v1 or v2 header for TCP/stream dials.
///
/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are canonicalized first so dual-stack
/// sockets emit clean IPv4 (`TCP4` / `AF_INET`) metadata unless paired with a real
/// non-unspecified IPv6 peer/destination.
pub fn encode_proxy_protocol_header(
    version: ProxyProtocolVersion,
    client: SocketAddr,
    dest: SocketAddr,
) -> ProxyHeaderBuf {
    let mut bytes = [0u8; 128];
    let pair = canonicalize_pair(client, dest);

    let len = match version {
        ProxyProtocolVersion::V1 => {
            let mut writer = StackWriter {
                buf: &mut bytes,
                pos: 0,
            };
            match pair {
                CanonicalPair::V4 {
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                } => {
                    write!(
                        writer,
                        "PROXY TCP4 {src_ip} {dst_ip} {src_port} {dst_port}\r\n"
                    )
                    .expect("IPv4 PROXY v1 line fits stack buffer");
                }
                CanonicalPair::V6 {
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                } => {
                    write!(
                        writer,
                        "PROXY TCP6 {src_ip} {dst_ip} {src_port} {dst_port}\r\n"
                    )
                    .expect("IPv6 PROXY v1 line fits stack buffer");
                }
            }
            writer.pos
        }
        ProxyProtocolVersion::V2 => {
            bytes[..12].copy_from_slice(&V2_SIGNATURE);
            // 🪪 `0x21` = version 2 (high nibble), PROXY command `1` (low nibble).
            bytes[12] = 0x21;
            match pair {
                CanonicalPair::V4 {
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                } => {
                    // 📏 `0x11` = `AF_INET` (`1`) | `STREAM` (`1`); address block length = 12 bytes.
                    bytes[13] = 0x11;
                    bytes[14..16].copy_from_slice(&12u16.to_be_bytes());
                    bytes[16..20].copy_from_slice(&src_ip.octets());
                    bytes[20..24].copy_from_slice(&dst_ip.octets());
                    bytes[24..26].copy_from_slice(&src_port.to_be_bytes());
                    bytes[26..28].copy_from_slice(&dst_port.to_be_bytes());
                    28
                }
                CanonicalPair::V6 {
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                } => {
                    // 📏 `0x21` = `AF_INET6` (`2`) | `STREAM` (`1`); address block length = 36 bytes.
                    bytes[13] = 0x21;
                    bytes[14..16].copy_from_slice(&36u16.to_be_bytes());
                    bytes[16..32].copy_from_slice(&src_ip.octets());
                    bytes[32..48].copy_from_slice(&dst_ip.octets());
                    bytes[48..50].copy_from_slice(&src_port.to_be_bytes());
                    bytes[50..52].copy_from_slice(&dst_port.to_be_bytes());
                    52
                }
            }
        }
    };

    ProxyHeaderBuf { bytes, len }
}

/// 🪪 Reads and validates one inbound HAProxy PROXY protocol v1 or v2 header without heap allocation.
///
/// The first byte decides whether the stream carries a binary v2 signature, a
/// text v1 prefix, or neither, so non-PROXY inputs fail immediately instead of
/// stalling for 12 bytes. Framing bytes are consumed exactly through the header
/// terminator (including any v2 TLV payload) so subsequent protocol bytes remain
/// untouched for TLS ClientHello preread or server-first forwarding.
pub async fn read_proxy_protocol_header<R>(stream: &mut R) -> io::Result<ParsedProxyProtocolHeader>
where
    R: AsyncRead + Unpin,
{
    let first = stream.read_u8().await?;
    match first {
        b'\r' => {
            let mut rest = [0u8; 11];
            stream.read_exact(&mut rest).await?;
            if rest != V2_SIGNATURE[1..] {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "missing PROXY protocol v1 or v2 signature",
                ));
            }
            read_v2_header(stream).await
        }
        b'P' => {
            let mut prefix = [0u8; 6];
            prefix[0] = b'P';
            stream.read_exact(&mut prefix[1..]).await?;
            if &prefix != b"PROXY " {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "missing PROXY protocol v1 or v2 signature",
                ));
            }
            read_v1_header(stream, prefix).await
        }
        _ => Err(Error::new(
            ErrorKind::InvalidData,
            "missing PROXY protocol v1 or v2 signature",
        )),
    }
}

fn parse_strict_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return None;
    }
    raw.parse::<u16>().ok()
}

async fn read_v1_header<R>(stream: &mut R, prefix: [u8; 6]) -> io::Result<ParsedProxyProtocolHeader>
where
    R: AsyncRead + Unpin,
{
    let mut line = [0u8; MAX_V1_HEADER_BYTES];
    line[..6].copy_from_slice(&prefix);
    let mut len = 6usize;
    loop {
        if len >= MAX_V1_HEADER_BYTES {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "PROXY protocol v1 header exceeds 108 bytes",
            ));
        }
        let byte = stream.read_u8().await?;
        line[len] = byte;
        len += 1;
        if byte == b'\n' {
            break;
        }
    }
    if line[len - 2] != b'\r' {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "PROXY v1 header must end with CRLF",
        ));
    }
    let body = &line[..len - 2];
    if body.contains(&b'\r') {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "PROXY v1 header must not contain bare CR bytes",
        ));
    }
    if !body.is_ascii() {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "PROXY v1 header is not ASCII",
        ));
    }
    let text = std::str::from_utf8(body)
        .map_err(|_| Error::new(ErrorKind::InvalidData, "PROXY v1 header is not ASCII"))?;
    let mut parts = text.split(' ');
    let (Some("PROXY"), Some(proto), Some(src), Some(dst), Some(src_port), Some(dst_port), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "PROXY v1 header must contain six space-separated fields",
        ));
    };
    let source = src
        .parse::<IpAddr>()
        .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid PROXY v1 source address"))?;
    let destination = dst.parse::<IpAddr>().map_err(|_| {
        Error::new(
            ErrorKind::InvalidData,
            "invalid PROXY v1 destination address",
        )
    })?;
    let family_matches = matches!(
        (proto, source, destination),
        ("TCP4", IpAddr::V4(_), IpAddr::V4(_)) | ("TCP6", IpAddr::V6(_), IpAddr::V6(_))
    );
    if !family_matches {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "PROXY v1 address family does not match its addresses",
        ));
    }
    let source_port = parse_strict_port(src_port)
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "invalid PROXY v1 source port"))?;
    let destination_port = parse_strict_port(dst_port)
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "invalid PROXY v1 destination port"))?;
    Ok(ParsedProxyProtocolHeader {
        client: SocketAddr::new(source, source_port),
        destination: SocketAddr::new(destination, destination_port),
    })
}

async fn read_v2_header<R>(stream: &mut R) -> io::Result<ParsedProxyProtocolHeader>
where
    R: AsyncRead + Unpin,
{
    let mut meta = [0u8; 4];
    stream.read_exact(&mut meta).await?;
    let version_command = meta[0];
    let family_protocol = meta[1];
    let payload_length = u16::from_be_bytes([meta[2], meta[3]]) as usize;
    if version_command != 0x21 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "PROXY v2 requires version 2 and the PROXY command",
        ));
    }
    if payload_length > MAX_V2_PAYLOAD_BYTES {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "PROXY v2 payload exceeds 512 bytes",
        ));
    }
    let mut payload = [0u8; MAX_V2_PAYLOAD_BYTES];
    let payload = &mut payload[..payload_length];
    stream.read_exact(payload).await?;
    match family_protocol {
        0x11 if payload.len() >= 12 => {
            validate_v2_tlvs(&payload[12..])?;
            let source = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
            let destination = Ipv4Addr::new(payload[4], payload[5], payload[6], payload[7]);
            let source_port = u16::from_be_bytes([payload[8], payload[9]]);
            let destination_port = u16::from_be_bytes([payload[10], payload[11]]);
            Ok(ParsedProxyProtocolHeader {
                client: SocketAddr::new(IpAddr::V4(source), source_port),
                destination: SocketAddr::new(IpAddr::V4(destination), destination_port),
            })
        }
        0x21 if payload.len() >= 36 => {
            validate_v2_tlvs(&payload[36..])?;
            let source = Ipv6Addr::from(
                <[u8; 16]>::try_from(&payload[..16])
                    .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid PROXY v2 IPv6"))?,
            );
            let destination = Ipv6Addr::from(
                <[u8; 16]>::try_from(&payload[16..32])
                    .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid PROXY v2 IPv6"))?,
            );
            let source_port = u16::from_be_bytes([payload[32], payload[33]]);
            let destination_port = u16::from_be_bytes([payload[34], payload[35]]);
            Ok(ParsedProxyProtocolHeader {
                client: SocketAddr::new(IpAddr::V6(source), source_port),
                destination: SocketAddr::new(IpAddr::V6(destination), destination_port),
            })
        }
        _ => Err(Error::new(
            ErrorKind::InvalidData,
            "PROXY v2 requires a TCP over IPv4 or IPv6 address block",
        )),
    }
}

fn validate_v2_tlvs(mut rest: &[u8]) -> io::Result<()> {
    while !rest.is_empty() {
        if rest.len() < 3 {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "truncated PROXY v2 TLV header",
            ));
        }
        let len = u16::from_be_bytes([rest[1], rest[2]]) as usize;
        let Some(next) = rest.get(3 + len..) else {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "truncated PROXY v2 TLV value",
            ));
        };
        rest = next;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_v1_ipv4_and_ipv6_headers() {
        let v4 = encode_proxy_protocol_header(
            ProxyProtocolVersion::V1,
            "198.51.100.7:54321".parse().unwrap(),
            "203.0.113.2:25".parse().unwrap(),
        );
        assert_eq!(
            v4.as_slice(),
            b"PROXY TCP4 198.51.100.7 203.0.113.2 54321 25\r\n"
        );

        let v6 = encode_proxy_protocol_header(
            ProxyProtocolVersion::V1,
            "[2001:db8::1]:40000".parse().unwrap(),
            "[2001:db8::2]:993".parse().unwrap(),
        );
        assert_eq!(
            v6.as_slice(),
            b"PROXY TCP6 2001:db8::1 2001:db8::2 40000 993\r\n"
        );
    }

    #[test]
    fn encodes_v2_ipv4_with_exact_signature_family_and_ports() {
        let buf = encode_proxy_protocol_header(
            ProxyProtocolVersion::V2,
            "192.0.2.10:44321".parse().unwrap(),
            "192.0.2.20:10025".parse().unwrap(),
        );
        let bytes = buf.as_slice();
        assert_eq!(bytes.len(), 28);
        assert_eq!(&bytes[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(bytes[12], 0x21);
        assert_eq!(bytes[13], 0x11);
        assert_eq!(&bytes[14..16], &[0x00, 0x0c]);
        assert_eq!(&bytes[16..20], &[192, 0, 2, 10]);
        assert_eq!(&bytes[20..24], &[192, 0, 2, 20]);
        assert_eq!(u16::from_be_bytes([bytes[24], bytes[25]]), 44321);
        assert_eq!(u16::from_be_bytes([bytes[26], bytes[27]]), 10025);
    }

    #[test]
    fn encodes_v2_ipv6_with_exact_signature_family_and_ports() {
        let src_ip: Ipv6Addr = "2001:db8::cafe".parse().unwrap();
        let dst_ip: Ipv6Addr = "2001:db8::beef".parse().unwrap();
        let buf = encode_proxy_protocol_header(
            ProxyProtocolVersion::V2,
            SocketAddr::new(IpAddr::V6(src_ip), 55000),
            SocketAddr::new(IpAddr::V6(dst_ip), 465),
        );
        let bytes = buf.as_slice();
        assert_eq!(bytes.len(), 52);
        assert_eq!(&bytes[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(bytes[12], 0x21);
        assert_eq!(bytes[13], 0x21);
        assert_eq!(&bytes[14..16], &[0x00, 0x24]);
        assert_eq!(&bytes[16..32], &src_ip.octets());
        assert_eq!(&bytes[32..48], &dst_ip.octets());
        assert_eq!(u16::from_be_bytes([bytes[48], bytes[49]]), 55000);
        assert_eq!(u16::from_be_bytes([bytes[50], bytes[51]]), 465);
    }

    #[test]
    fn canonicalizes_v4_mapped_v6_and_dual_stack_wildcard_destination() {
        // 🌐 Dual-stack IPv4 client against `[::]:25` emits pure IPv4 `TCP4` / `AF_INET`.
        let v1 = encode_proxy_protocol_header(
            ProxyProtocolVersion::V1,
            "[::ffff:192.0.2.10]:44321".parse().unwrap(),
            "[::]:25".parse().unwrap(),
        );
        assert_eq!(v1.as_slice(), b"PROXY TCP4 192.0.2.10 0.0.0.0 44321 25\r\n");

        let v2 = encode_proxy_protocol_header(
            ProxyProtocolVersion::V2,
            "192.0.2.10:44321".parse().unwrap(),
            "[::]:10443".parse().unwrap(),
        );
        assert_eq!(v2.as_slice().len(), 28);
        assert_eq!(v2.as_slice()[13], 0x11);
        assert_eq!(&v2.as_slice()[20..24], &[0, 0, 0, 0]);
    }

    #[tokio::test]
    async fn round_trips_v1_and_v2_and_preserves_trailing_payload_after_tlvs() {
        use tokio::io::AsyncWriteExt;

        for (version, client, dest) in [
            (
                ProxyProtocolVersion::V1,
                "203.0.113.10:54321".parse::<SocketAddr>().unwrap(),
                "198.51.100.1:443".parse::<SocketAddr>().unwrap(),
            ),
            (
                ProxyProtocolVersion::V1,
                "[2001:db8::1]:40000".parse().unwrap(),
                "[2001:db8::2]:993".parse().unwrap(),
            ),
            (
                ProxyProtocolVersion::V2,
                "203.0.113.10:54321".parse().unwrap(),
                "198.51.100.1:443".parse().unwrap(),
            ),
            (
                ProxyProtocolVersion::V2,
                "[2001:db8::cafe]:55000".parse().unwrap(),
                "[2001:db8::beef]:465".parse().unwrap(),
            ),
        ] {
            let encoded = encode_proxy_protocol_header(version, client, dest);
            let (mut writer, mut reader) = tokio::io::duplex(256);
            writer.write_all(encoded.as_slice()).await.unwrap();
            writer.write_all(b"HELLO").await.unwrap();
            let parsed = read_proxy_protocol_header(&mut reader).await.unwrap();
            assert_eq!(
                parsed,
                ParsedProxyProtocolHeader {
                    client,
                    destination: dest,
                }
            );
            let mut next = [0u8; 5];
            reader.read_exact(&mut next).await.unwrap();
            assert_eq!(&next, b"HELLO");
        }

        // 📏 Trailing v2 TLV bytes must be consumed without losing the first app byte.
        let mut v2_tlv = V2_SIGNATURE.to_vec();
        v2_tlv.extend_from_slice(&[0x21, 0x11, 0, 17]);
        v2_tlv.extend_from_slice(&[203, 0, 113, 7, 192, 0, 2, 1]);
        v2_tlv.extend_from_slice(&4567u16.to_be_bytes());
        v2_tlv.extend_from_slice(&443u16.to_be_bytes());
        // Type 0x05 (PP2_TYPE_UNIQUE_ID), len 2, value "ab"
        v2_tlv.extend_from_slice(&[0x05, 0x00, 0x02, b'a', b'b']);
        v2_tlv.extend_from_slice(b"TLS!");
        let (mut writer, mut reader) = tokio::io::duplex(256);
        writer.write_all(&v2_tlv).await.unwrap();
        let parsed = read_proxy_protocol_header(&mut reader).await.unwrap();
        assert_eq!(
            parsed,
            ParsedProxyProtocolHeader {
                client: "203.0.113.7:4567".parse().unwrap(),
                destination: "192.0.2.1:443".parse().unwrap(),
            }
        );
        let mut next = [0u8; 4];
        reader.read_exact(&mut next).await.unwrap();
        assert_eq!(&next, b"TLS!");
    }

    #[tokio::test]
    async fn fails_immediately_on_short_non_proxy_input_and_rejects_malformed_headers() {
        use tokio::io::AsyncWriteExt;

        // ⚡ First byte `Q` fails immediately even while the peer keeps the stream open.
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer.write_all(b"QUIT\r\n").await.unwrap();
        let err = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            read_proxy_protocol_header(&mut reader),
        )
        .await
        .expect("short non-PROXY input must fail immediately")
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        drop(writer);

        let mut bad_cases: Vec<(&str, Vec<u8>)> = vec![
            ("v1 unknown", b"PROXY UNKNOWN\r\n".to_vec()),
            (
                "v1 bare lf",
                b"PROXY TCP4 203.0.113.7 192.0.2.1 4567 443\n".to_vec(),
            ),
            (
                "v1 embedded cr",
                b"PROXY TCP4 203.0.113.7\r192.0.2.1 4567 443\r\n".to_vec(),
            ),
            (
                "v1 double space",
                b"PROXY TCP4  203.0.113.7 192.0.2.1 4567 443\r\n".to_vec(),
            ),
            (
                "v1 plus port",
                b"PROXY TCP4 203.0.113.7 192.0.2.1 +80 443\r\n".to_vec(),
            ),
            (
                "v1 leading zero port",
                b"PROXY TCP4 203.0.113.7 192.0.2.1 0080 443\r\n".to_vec(),
            ),
            (
                "v1 family mismatch",
                b"PROXY TCP4 2001:db8::1 192.0.2.1 80 443\r\n".to_vec(),
            ),
            (
                "v1 overflow",
                [b"PROXY TCP4 ".as_slice(), &[b'1'; 100], b"\r\n"].concat(),
            ),
            ("v2 bad sig", b"\r\n\r\n\0\r\nNOPE\n".to_vec()),
            (
                "v2 local command",
                [V2_SIGNATURE.as_slice(), &[0x20, 0x00, 0, 0]].concat(),
            ),
            (
                "v2 udp family",
                [V2_SIGNATURE.as_slice(), &[0x21, 0x12, 0, 12], &[0u8; 12]].concat(),
            ),
            (
                "v2 short ipv4",
                [V2_SIGNATURE.as_slice(), &[0x21, 0x11, 0, 11], &[0u8; 11]].concat(),
            ),
            (
                "v2 payload overflow",
                [V2_SIGNATURE.as_slice(), &[0x21, 0x11, 0x02, 0x01]].concat(),
            ),
            (
                "v2 truncated tlv header",
                [
                    V2_SIGNATURE.as_slice(),
                    &[0x21, 0x11, 0, 14],
                    &[0u8; 12],
                    &[0x05, 0x00],
                ]
                .concat(),
            ),
            (
                "v2 truncated tlv value",
                [
                    V2_SIGNATURE.as_slice(),
                    &[0x21, 0x11, 0, 16],
                    &[0u8; 12],
                    &[0x05, 0x00, 0x02, b'a'],
                ]
                .concat(),
            ),
        ];
        bad_cases.push((
            "v1 non-ascii",
            b"PROXY TCP4 203.0.113.7 192.0.2.1 80 \xff\r\n".to_vec(),
        ));

        for (label, bytes) in bad_cases {
            let (mut writer, mut reader) = tokio::io::duplex(1024);
            writer.write_all(&bytes).await.unwrap();
            drop(writer);
            let err = read_proxy_protocol_header(&mut reader)
                .await
                .expect_err(label);
            assert_eq!(err.kind(), ErrorKind::InvalidData, "{label}");
        }
    }
}
