// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! 🎭 Upstream TCP dialing with optional Linux transparent source-IP binding (#418).
//!
//! When `transparent_source` is `None`, dialing delegates straight to Tokio with
//! no extra syscalls or allocations. When `Some(source)` is requested, this
//! module either configures `IP_TRANSPARENT` / `IPV6_TRANSPARENT` on Linux or
//! fails closed — it never falls back to a non-transparent connect.

use std::io;
use std::net::{IpAddr, SocketAddr};

/// 📋 Shared diagnostic describing platform and privilege prerequisites.
pub(crate) const LINUX_REQUIREMENT: &str = "layer4 transparent source binding (IP_TRANSPARENT / IPV6_TRANSPARENT) requires Linux with CAP_NET_ADMIN or CAP_NET_RAW and policy routing (ip rule / ip route local)";

/// 🧭 Canonicalizes source and target addresses and enforces matching IP families.
///
/// Linux applies `IP_TRANSPARENT` to IPv4 sockets and `IPV6_TRANSPARENT` to IPv6
/// sockets, so cross-family binding cannot preserve the client source address.
pub(crate) fn prepare_transparent_bind_addr(
    source: IpAddr,
    target: SocketAddr,
) -> io::Result<(SocketAddr, SocketAddr)> {
    let source_ip = source.to_canonical();
    let target_ip = target.ip().to_canonical();
    if source_ip.is_unspecified() || source_ip.is_multicast() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("transparent source IP {source_ip} must be a unicast address"),
        ));
    }
    match (source_ip, target_ip) {
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => Ok((
            SocketAddr::new(source_ip, 0),
            SocketAddr::new(target_ip, target.port()),
        )),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "transparent source IP family mismatch: client {source_ip} cannot bind for upstream {target_ip}"
            ),
        )),
    }
}

/// 🔌 Opens an upstream TCP stream, optionally binding the client's source IP.
pub(crate) async fn dial_tcp(
    target: SocketAddr,
    transparent_source: Option<IpAddr>,
) -> io::Result<tokio::net::TcpStream> {
    let Some(source) = transparent_source else {
        return tokio::net::TcpStream::connect(target).await;
    };
    let (bind_addr, target_addr) = prepare_transparent_bind_addr(source, target)?;
    platform::dial_transparent(target_addr, bind_addr).await
}

/// 🛡️ Verifies at load or reload time that required transparent socket options work.
pub(crate) fn probe_transparent_support(needs_v4: bool, needs_v6: bool) -> io::Result<()> {
    if !needs_v4 && !needs_v6 {
        return Ok(());
    }
    platform::probe(needs_v4, needs_v6)
}

#[cfg(target_os = "linux")]
mod platform {
    use super::LINUX_REQUIREMENT;
    use std::io;
    use std::net::SocketAddr;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    pub(super) fn probe(needs_v4: bool, needs_v6: bool) -> io::Result<()> {
        if needs_v4 {
            let fd = open_tcp_socket(libc::AF_INET)?;
            enable_transparent(&fd, libc::SOL_IP, libc::IP_TRANSPARENT, "IP_TRANSPARENT")?;
        }
        if needs_v6 {
            let fd = open_tcp_socket(libc::AF_INET6)?;
            enable_transparent(
                &fd,
                libc::SOL_IPV6,
                libc::IPV6_TRANSPARENT,
                "IPV6_TRANSPARENT",
            )?;
        }
        Ok(())
    }

    pub(super) async fn dial_transparent(
        target: SocketAddr,
        bind_addr: SocketAddr,
    ) -> io::Result<tokio::net::TcpStream> {
        let fd = match bind_addr {
            SocketAddr::V4(_) => {
                let fd = open_tcp_socket(libc::AF_INET)?;
                set_sockopt_int(&fd, libc::SOL_SOCKET, libc::SO_REUSEADDR)?;
                enable_transparent(&fd, libc::SOL_IP, libc::IP_TRANSPARENT, "IP_TRANSPARENT")?;
                // ⚡ Defer ephemeral port reservation until `connect()` so distinct
                // 4-tuples do not exhaust ports for a single client source IP.
                if let Err(error) =
                    set_sockopt_int(&fd, libc::SOL_IP, libc::IP_BIND_ADDRESS_NO_PORT)
                    && error.raw_os_error() != Some(libc::ENOPROTOOPT)
                {
                    return Err(error);
                }
                bind_socket(&fd, bind_addr)?;
                fd
            }
            SocketAddr::V6(_) => {
                let fd = open_tcp_socket(libc::AF_INET6)?;
                set_sockopt_int(&fd, libc::SOL_SOCKET, libc::SO_REUSEADDR)?;
                enable_transparent(
                    &fd,
                    libc::SOL_IPV6,
                    libc::IPV6_TRANSPARENT,
                    "IPV6_TRANSPARENT",
                )?;
                bind_socket(&fd, bind_addr)?;
                fd
            }
        };
        let std_stream = std::net::TcpStream::from(fd);
        let socket = tokio::net::TcpSocket::from_std_stream(std_stream);
        socket.connect(target).await
    }

    fn open_tcp_socket(domain: libc::c_int) -> io::Result<OwnedFd> {
        // 🛡️ Create the descriptor non-blocking and close-on-exec in one syscall
        // so there is no race window in multi-threaded processes.
        let raw_fd = unsafe {
            libc::socket(
                domain,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::IPPROTO_TCP,
            )
        };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // 🛡️ Wrap immediately so any subsequent error path closes the descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
    }

    fn set_sockopt_int(fd: &OwnedFd, level: libc::c_int, option: libc::c_int) -> io::Result<()> {
        let value: libc::c_int = 1;
        // Safety: `value` lives for the duration of the syscall and matches `sizeof(c_int)`.
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                level,
                option,
                std::ptr::from_ref(&value).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn enable_transparent(
        fd: &OwnedFd,
        level: libc::c_int,
        option: libc::c_int,
        name: &str,
    ) -> io::Result<()> {
        set_sockopt_int(fd, level, option).map_err(|error| {
            if matches!(error.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("cannot enable {name}: {error}; {LINUX_REQUIREMENT}"),
                )
            } else {
                io::Error::new(error.kind(), format!("cannot enable {name}: {error}"))
            }
        })
    }

    fn bind_socket(fd: &OwnedFd, address: SocketAddr) -> io::Result<()> {
        let rc = match address {
            SocketAddr::V4(v4) => {
                // Safety: `sockaddr_in` is plain old data; zeroing initializes `sin_zero`.
                let mut raw: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                raw.sin_family = libc::AF_INET as libc::sa_family_t;
                raw.sin_port = v4.port().to_be();
                raw.sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                };
                // Safety: `raw` is initialized and matches `size_of::<sockaddr_in>()`.
                unsafe {
                    libc::bind(
                        fd.as_raw_fd(),
                        std::ptr::from_ref(&raw).cast::<libc::sockaddr>(),
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                }
            }
            SocketAddr::V6(v6) => {
                // Safety: `sockaddr_in6` is plain old data; zeroing initializes flowinfo/scope.
                let mut raw: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                raw.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                raw.sin6_port = v6.port().to_be();
                raw.sin6_addr = libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                };
                // Safety: `raw` is initialized and matches `size_of::<sockaddr_in6>()`.
                unsafe {
                    libc::bind(
                        fd.as_raw_fd(),
                        std::ptr::from_ref(&raw).cast::<libc::sockaddr>(),
                        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    )
                }
            }
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::LINUX_REQUIREMENT;
    use std::io;
    use std::net::SocketAddr;

    pub(super) fn probe(_needs_v4: bool, _needs_v6: bool) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            LINUX_REQUIREMENT,
        ))
    }

    pub(super) async fn dial_transparent(
        _target: SocketAddr,
        _bind_addr: SocketAddr,
    ) -> io::Result<tokio::net::TcpStream> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            LINUX_REQUIREMENT,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_bind_addr_canonicalizes_and_matches_families() {
        let (bind, target) = prepare_transparent_bind_addr(
            "::ffff:203.0.113.10".parse().unwrap(),
            "[::ffff:198.51.100.20]:443".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(bind, "203.0.113.10:0".parse().unwrap());
        assert_eq!(target, "198.51.100.20:443".parse().unwrap());

        let (bind6, target6) = prepare_transparent_bind_addr(
            "2001:db8::1".parse().unwrap(),
            "[2001:db8::2]:8443".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(bind6, "[2001:db8::1]:0".parse().unwrap());
        assert_eq!(target6, "[2001:db8::2]:8443".parse().unwrap());
    }

    #[test]
    fn prepare_bind_addr_rejects_family_mismatch_and_non_unicast_sources() {
        for (source, target, expected) in [
            ("203.0.113.10", "[2001:db8::2]:443", "family mismatch"),
            ("2001:db8::1", "198.51.100.20:443", "family mismatch"),
            (
                "::ffff:203.0.113.10",
                "[2001:db8::2]:443",
                "family mismatch",
            ),
            ("0.0.0.0", "198.51.100.20:443", "unicast"),
            ("::", "[2001:db8::2]:443", "unicast"),
            ("224.0.0.1", "198.51.100.20:443", "unicast"),
            ("ff02::1", "[2001:db8::2]:443", "unicast"),
        ] {
            let err =
                prepare_transparent_bind_addr(source.parse().unwrap(), target.parse().unwrap())
                    .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(
                err.to_string().contains(expected),
                "{source} -> {target}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn dial_tcp_without_transparent_connects_normally() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stream, accepted) = tokio::try_join!(dial_tcp(addr, None), listener.accept()).unwrap();
        assert_eq!(stream.peer_addr().unwrap(), addr);
        assert_eq!(accepted.1, stream.local_addr().unwrap());
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn non_linux_fails_closed_for_probe_and_dial() {
        let probe_err = probe_transparent_support(true, false).unwrap_err();
        assert_eq!(probe_err.kind(), io::ErrorKind::Unsupported);
        assert!(probe_err.to_string().contains("Linux"), "{probe_err}");
        assert!(
            probe_err.to_string().contains("CAP_NET_ADMIN"),
            "{probe_err}"
        );

        assert!(probe_transparent_support(false, false).is_ok());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let err = dial_tcp(
            listener.local_addr().unwrap(),
            Some("203.0.113.10".parse().unwrap()),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(err.to_string().contains("Linux"), "{err}");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_rejects_family_mismatch_before_socket_creation() {
        let err = dial_tcp(
            "[2001:db8::2]:443".parse().unwrap(),
            Some("203.0.113.10".parse().unwrap()),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("family mismatch"), "{err}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_probe_reports_actionable_error_when_unprivileged() {
        match probe_transparent_support(true, false) {
            Ok(()) => {
                // Privileged runners with CAP_NET_ADMIN/CAP_NET_RAW succeed here.
            }
            Err(err) => {
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
                let message = err.to_string();
                assert!(message.contains("IP_TRANSPARENT"), "{message}");
                assert!(message.contains("CAP_NET_ADMIN"), "{message}");
                assert!(message.contains("ip route local"), "{message}");
            }
        }
    }
}
