// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🪪 Zero-allocation HAProxy PROXY protocol v1 and v2 outbound header encoder (#345, #346).

use pingclair_core::config::ProxyProtocolVersion;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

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
}
