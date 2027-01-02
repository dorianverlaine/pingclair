// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 📣 The two sentences this process says to systemd, plus `LISTEN_FDS` socket activation.
//!
//! `sd_notify` is one datagram to one socket named by `NOTIFY_SOCKET`, and
//! `sd_listen_fds` is three environment variables describing inherited
//! descriptors starting at fd 3. Both are hand-written rather than adding a
//! dependency that would be larger than the code. When the variables are unset
//! — every other init system, every local run, every platform that is not
//! Linux — the functions do nothing at all, so callers never have to ask where
//! they are running.

#[cfg(unix)]
use std::collections::BTreeMap;
#[cfg(unix)]
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// 🔌 First descriptor number systemd uses for `LISTEN_FDS` socket activation.
#[cfg(unix)]
const SD_LISTEN_FDS_START: RawFd = 3;

/// 🛡️ Hard upper bound on inherited descriptors parsed from `LISTEN_FDS`.
#[cfg(unix)]
const MAX_LISTEN_FDS: usize = 1024;

/// 🔌 Process-wide slot holding descriptors harvested before any thread spawned.
#[cfg(unix)]
static HARVESTED_LISTEN_FDS: parking_lot::Mutex<Option<Result<InheritedSockets, String>>> =
    parking_lot::Mutex::new(None);

/// 🔌 One inherited socket descriptor alongside its optional `LISTEN_FDNAMES` label.
#[cfg(unix)]
#[derive(Debug)]
struct InheritedFd {
    fd: OwnedFd,
    label: Option<String>,
}

/// 🔌 Validated TCP and UDP listening sockets inherited from systemd (`LISTEN_FDS`).
///
/// Unclaimed descriptors — including non-IP sockets such as `AF_UNIX` — are
/// closed deterministically by [`Self::close_unclaimed`] (or on `Drop`), so a
/// mismatched unit file never leaks an open listening socket across restarts.
#[derive(Debug, Default)]
pub(crate) struct InheritedSockets {
    #[cfg(unix)]
    tcp: BTreeMap<SocketAddr, InheritedFd>,
    #[cfg(unix)]
    udp: BTreeMap<SocketAddr, InheritedFd>,
    #[cfg(unix)]
    other: Vec<(OwnedFd, Option<String>)>,
}

impl InheritedSockets {
    /// 🔌 Returns an empty socket table (no socket activation).
    pub(crate) fn empty() -> Self {
        Self::default()
    }

    /// 🔢 Total number of inherited descriptors currently held (claimed sockets removed).
    pub(crate) fn len(&self) -> usize {
        #[cfg(unix)]
        {
            self.tcp.len() + self.udp.len() + self.other.len()
        }
        #[cfg(not(unix))]
        {
            0
        }
    }

    /// 🔎 Reports whether no inherited descriptors remain.
    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 🧾 Human-readable summary of held descriptors for startup logs.
    pub(crate) fn describe(&self) -> String {
        #[cfg(unix)]
        {
            let mut parts = Vec::with_capacity(self.len());
            for (addr, entry) in &self.tcp {
                parts.push(format_entry(
                    "tcp",
                    &addr.to_string(),
                    entry.label.as_deref(),
                ));
            }
            for (addr, entry) in &self.udp {
                parts.push(format_entry(
                    "udp",
                    &addr.to_string(),
                    entry.label.as_deref(),
                ));
            }
            for (_, label) in &self.other {
                parts.push(format_entry("other", "non-ip", label.as_deref()));
            }
            parts.join(", ")
        }
        #[cfg(not(unix))]
        {
            String::new()
        }
    }

    /// 🔎 Checks whether an inherited TCP listening socket matches `addr` without consuming it.
    pub(crate) fn has_tcp(&self, addr: &str) -> bool {
        #[cfg(unix)]
        {
            let Some(parsed) = pingclair_core::config::parse_listen_addr(addr) else {
                return false;
            };
            resolve_inherited_key(&self.tcp, parsed).is_some()
        }
        #[cfg(not(unix))]
        {
            let _ = addr;
            false
        }
    }

    /// 💡 Returns a bind-mismatch hint when TCP binding fails with `AddrInUse`
    /// while an unclaimed inherited socket sits on the same port.
    pub(crate) fn eaddrinuse_hint_tcp(&self, addr: &str, error: &std::io::Error) -> Option<String> {
        #[cfg(unix)]
        {
            let parsed = pingclair_core::config::parse_listen_addr(addr)?;
            eaddrinuse_hint_for(&self.tcp, "TCP", "ListenStream", parsed, error)
        }
        #[cfg(not(unix))]
        {
            let _ = (addr, error);
            None
        }
    }

    /// 💡 Returns a bind-mismatch hint when UDP binding fails with `AddrInUse`
    /// while an unclaimed inherited socket sits on the same port.
    pub(crate) fn eaddrinuse_hint_udp(
        &self,
        addr: std::net::SocketAddr,
        error: &std::io::Error,
    ) -> Option<String> {
        #[cfg(unix)]
        {
            eaddrinuse_hint_for(&self.udp, "UDP", "ListenDatagram", addr, error)
        }
        #[cfg(not(unix))]
        {
            let _ = (addr, error);
            None
        }
    }

    /// 🔌 Takes ownership of an inherited TCP listener matching `addr`, if any.
    pub(crate) fn take_tcp(&mut self, addr: &str) -> anyhow::Result<Option<std::net::TcpListener>> {
        #[cfg(unix)]
        {
            let Some(parsed) = pingclair_core::config::parse_listen_addr(addr) else {
                return Ok(None);
            };
            let Some(key) = resolve_inherited_key(&self.tcp, parsed) else {
                return Ok(None);
            };
            let entry = self.tcp.remove(&key).expect("key came from map");
            let listener = std::net::TcpListener::from(entry.fd);
            listener.set_nonblocking(true).map_err(|error| {
                anyhow::anyhow!(
                    "failed to configure inherited TCP socket {} as non-blocking: {error}",
                    key
                )
            })?;
            tracing::info!(
                "🔌 Adopted inherited TCP listener {} (requested as {addr}{})",
                key,
                format_label_suffix(entry.label.as_deref())
            );
            Ok(Some(listener))
        }
        #[cfg(not(unix))]
        {
            let _ = addr;
            Ok(None)
        }
    }

    /// 🔌 Takes ownership of an inherited UDP socket matching `addr`, if any.
    pub(crate) fn take_udp(
        &mut self,
        addr: std::net::SocketAddr,
    ) -> anyhow::Result<Option<std::net::UdpSocket>> {
        #[cfg(unix)]
        {
            let Some(key) = resolve_inherited_key(&self.udp, addr) else {
                return Ok(None);
            };
            let entry = self.udp.remove(&key).expect("key came from map");
            let socket = std::net::UdpSocket::from(entry.fd);
            socket.set_nonblocking(true).map_err(|error| {
                anyhow::anyhow!(
                    "failed to configure inherited UDP socket {} as non-blocking: {error}",
                    key
                )
            })?;
            tracing::info!(
                "🔌 Adopted inherited UDP listener {} (requested as {addr}{})",
                key,
                format_label_suffix(entry.label.as_deref())
            );
            Ok(Some(socket))
        }
        #[cfg(not(unix))]
        {
            let _ = addr;
            Ok(None)
        }
    }

    /// 🧹 Closes every inherited descriptor no configured listener claimed.
    pub(crate) fn close_unclaimed(&mut self) {
        #[cfg(unix)]
        {
            if self.is_empty() {
                return;
            }
            let summary = self.describe();
            let count = self.len();
            self.tcp.clear();
            self.udp.clear();
            self.other.clear();
            tracing::warn!("⚠️ Closed {count} unclaimed inherited systemd socket(s): {summary}");
        }
    }

    /// 🧪 Classifies already-owned descriptors using the exact `LISTEN_FDS` validation rules.
    #[cfg(all(unix, test))]
    pub(crate) fn from_owned_fds(fds: Vec<(OwnedFd, Option<String>)>) -> Result<Self, String> {
        let mut sockets = Self::empty();
        for (fd, label) in fds {
            configure_fd_flags(fd.as_raw_fd())?;
            classify_and_insert(&mut sockets, fd, label)?;
        }
        Ok(sockets)
    }
}

#[cfg(unix)]
fn format_label_suffix(label: Option<&str>) -> String {
    match label {
        Some(name) if !name.is_empty() => format!(", name={name}"),
        _ => String::new(),
    }
}

#[cfg(unix)]
fn format_entry(kind: &str, addr: &str, label: Option<&str>) -> String {
    match label {
        Some(name) if !name.is_empty() => format!("{kind} {addr} ({name})"),
        _ => format!("{kind} {addr}"),
    }
}

/// 💡 Explains an `EADDRINUSE` failure caused by an unclaimed inherited FD on the same port.
#[cfg(unix)]
fn eaddrinuse_hint_for(
    map: &BTreeMap<SocketAddr, InheritedFd>,
    proto: &str,
    systemd_directive: &str,
    requested: SocketAddr,
    error: &std::io::Error,
) -> Option<String> {
    if error.kind() != std::io::ErrorKind::AddrInUse {
        return None;
    }
    let port = requested.port();
    let matches: Vec<(SocketAddr, Option<&str>)> = map
        .iter()
        .filter(|(addr, _)| addr.port() == port && **addr != requested)
        .map(|(addr, entry)| (*addr, entry.label.as_deref()))
        .collect();
    if matches.is_empty() {
        return None;
    }
    let rendered: Vec<String> = matches
        .iter()
        .map(|(addr, label)| match label {
            Some(name) if !name.is_empty() => format!("{addr} ({name})"),
            _ => addr.to_string(),
        })
        .collect();
    if matches.len() == 1 {
        let ip = matches[0].0.ip();
        Some(format!(
            " (hint: unclaimed inherited systemd {proto} socket {} is listening on port {port}; add `bind {ip}` or update `{systemd_directive}` to match {requested})",
            rendered[0]
        ))
    } else {
        Some(format!(
            " (hint: unclaimed inherited systemd {proto} sockets {} are listening on port {port}; add a matching `bind <ip>` or update `{systemd_directive}` to match {requested})",
            rendered.join(", ")
        ))
    }
}

#[cfg(unix)]
fn resolve_inherited_key(
    map: &BTreeMap<SocketAddr, InheritedFd>,
    requested: SocketAddr,
) -> Option<SocketAddr> {
    if map.contains_key(&requested) {
        return Some(requested);
    }
    // 🧭 Fallback strictly for IPv6-disabled hosts: a `[::]:port` request may
    // adopt an inherited `0.0.0.0:port` socket. Never widen an explicit
    // `0.0.0.0:port` request to an inherited `[::]:port` socket.
    if let SocketAddr::V6(v6) = requested
        && v6.ip().is_unspecified()
        && ipv6_disabled_on_host()
    {
        let v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, v6.port()));
        if map.contains_key(&v4) {
            return Some(v4);
        }
    }
    None
}

#[cfg(unix)]
fn ipv6_disabled_on_host() -> bool {
    matches!(
        std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)),
        Err(error) if error.raw_os_error() == Some(libc::EAFNOSUPPORT)
    )
}

#[cfg(unix)]
fn parse_strict_ascii_usize(raw: &str) -> Option<usize> {
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse::<usize>().ok()
}

#[cfg(unix)]
fn parse_strict_ascii_u32(raw: &str) -> Option<u32> {
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u32>().ok()
}

/// 🔌 Harvests and unsets `LISTEN_PID`, `LISTEN_FDS`, and `LISTEN_FDNAMES`.
///
/// Must run in `main()` **before** any thread is spawned so `remove_var` is
/// sound and child processes never inherit systemd's activation variables.
pub(crate) fn harvest_listen_fds_from_env() {
    #[cfg(unix)]
    {
        let listen_pid = std::env::var_os("LISTEN_PID");
        let listen_fds = std::env::var_os("LISTEN_FDS");
        let listen_fdnames = std::env::var_os("LISTEN_FDNAMES");

        // SAFETY: Called once at the very start of `main()`, before the logging
        // thread, Tokio runtime, or any worker thread is spawned, so no other
        // thread can read or mutate the process environment concurrently.
        unsafe {
            std::env::remove_var("LISTEN_PID");
            std::env::remove_var("LISTEN_FDS");
            std::env::remove_var("LISTEN_FDNAMES");
        }

        let pid_str = listen_pid.as_deref().and_then(std::ffi::OsStr::to_str);
        let parsed = match (pid_str, listen_fds.as_deref()) {
            (Some(raw_pid), Some(raw_fds))
                if parse_strict_ascii_u32(raw_pid) == Some(std::process::id()) =>
            {
                let Some(count_str) = raw_fds.to_str() else {
                    *HARVESTED_LISTEN_FDS.lock() =
                        Some(Err("LISTEN_FDS is not valid UTF-8".to_string()));
                    return;
                };
                harvest_from_values(
                    std::process::id(),
                    Some(raw_pid),
                    Some(count_str),
                    listen_fdnames.as_deref().and_then(std::ffi::OsStr::to_str),
                )
            }
            _ => Ok(InheritedSockets::empty()),
        };
        *HARVESTED_LISTEN_FDS.lock() = Some(parsed);
    }
}

/// 🔌 Consumes sockets harvested at process start.
///
/// Returns an empty table when `LISTEN_FDS` was unset or belonged to another PID.
pub(crate) fn take_inherited_sockets() -> anyhow::Result<InheritedSockets> {
    #[cfg(unix)]
    {
        let result = HARVESTED_LISTEN_FDS
            .lock()
            .take()
            .unwrap_or_else(|| Ok(InheritedSockets::empty()));
        let sockets =
            result.map_err(|reason| anyhow::anyhow!("🚫 Invalid systemd LISTEN_FDS: {reason}"))?;
        if !sockets.is_empty() {
            tracing::info!(
                "🔌 Inherited {} socket(s) from systemd LISTEN_FDS: {}",
                sockets.len(),
                sockets.describe()
            );
        }
        Ok(sockets)
    }
    #[cfg(not(unix))]
    {
        Ok(InheritedSockets::empty())
    }
}

#[cfg(unix)]
fn harvest_from_values(
    current_pid: u32,
    listen_pid: Option<&str>,
    listen_fds: Option<&str>,
    listen_fdnames: Option<&str>,
) -> Result<InheritedSockets, String> {
    let (Some(raw_pid), Some(raw_count)) = (listen_pid, listen_fds) else {
        return Ok(InheritedSockets::empty());
    };
    let Some(pid) = parse_strict_ascii_u32(raw_pid) else {
        return Ok(InheritedSockets::empty());
    };
    if pid != current_pid {
        return Ok(InheritedSockets::empty());
    }
    let Some(count) = parse_strict_ascii_usize(raw_count) else {
        return Err(format!(
            "LISTEN_FDS value {raw_count:?} is not a valid non-negative integer"
        ));
    };
    if count > MAX_LISTEN_FDS {
        return Err(format!(
            "LISTEN_FDS count {count} exceeds maximum {MAX_LISTEN_FDS}"
        ));
    }
    if count == 0 {
        return Ok(InheritedSockets::empty());
    }

    let names: Vec<&str> = listen_fdnames
        .map(|raw| raw.split(':').collect())
        .unwrap_or_default();

    let mut sockets = InheritedSockets::empty();
    for offset in 0..count {
        let fd_num = SD_LISTEN_FDS_START + offset as RawFd;
        let label = names
            .get(offset)
            .copied()
            .filter(|name| !name.is_empty())
            .map(ToOwned::to_owned);

        // 🛡️ Verify the descriptor exists and is a socket *before* wrapping it
        // in `OwnedFd`, so an invalid `LISTEN_FDS` value never closes an
        // unrelated internal file, pipe, or already-closed descriptor.
        let fd_flags = unsafe { libc::fcntl(fd_num, libc::F_GETFD) };
        if fd_flags < 0 {
            return Err(format!(
                "descriptor fd {fd_num} listed by LISTEN_FDS is not open: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd_num, &mut stat) } != 0 {
            return Err(format!(
                "fstat failed for inherited fd {fd_num}: {}",
                std::io::Error::last_os_error()
            ));
        }
        if (stat.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
            return Err(format!(
                "inherited fd {fd_num} listed by LISTEN_FDS is not a socket"
            ));
        }

        configure_fd_flags(fd_num)?;
        // SAFETY: `fd_num` was verified open and a socket, belongs to this
        // process via systemd's `LISTEN_FDS` contract for `current_pid`, and is
        // visited at most once in `0..count`.
        let owned = unsafe { OwnedFd::from_raw_fd(fd_num) };
        classify_and_insert(&mut sockets, owned, label)?;
    }

    Ok(sockets)
}

#[cfg(unix)]
fn configure_fd_flags(fd: RawFd) -> Result<(), String> {
    let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if fd_flags < 0 {
        return Err(format!(
            "fcntl(F_GETFD) failed for fd {fd}: {}",
            std::io::Error::last_os_error()
        ));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0 {
        return Err(format!(
            "fcntl(F_SETFD, FD_CLOEXEC) failed for fd {fd}: {}",
            std::io::Error::last_os_error()
        ));
    }
    let fl_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if fl_flags < 0 {
        return Err(format!(
            "fcntl(F_GETFL) failed for fd {fd}: {}",
            std::io::Error::last_os_error()
        ));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, fl_flags | libc::O_NONBLOCK) } < 0 {
        return Err(format!(
            "fcntl(F_SETFL, O_NONBLOCK) failed for fd {fd}: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn classify_and_insert(
    sockets: &mut InheritedSockets,
    fd: OwnedFd,
    label: Option<String>,
) -> Result<(), String> {
    let raw = fd.as_raw_fd();
    let mut sock_type: libc::c_int = 0;
    let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            raw,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut sock_type as *mut libc::c_int).cast(),
            &mut opt_len,
        )
    } != 0
    {
        return Err(format!(
            "getsockopt(SO_TYPE) failed for inherited fd {raw}: {}",
            std::io::Error::last_os_error()
        ));
    }
    #[cfg(target_os = "linux")]
    let sock_type = sock_type & !(libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC);

    let local_addr = read_local_sockaddr(raw)?;

    match sock_type {
        libc::SOCK_STREAM => {
            if !is_stream_listening(raw)? {
                return Err(format!(
                    "inherited stream fd {raw} is not in listening state"
                ));
            }
            match local_addr {
                Some(addr) => {
                    if sockets.tcp.contains_key(&addr) {
                        return Err(format!(
                            "duplicate inherited TCP listening socket for {addr}"
                        ));
                    }
                    sockets.tcp.insert(addr, InheritedFd { fd, label });
                }
                None => sockets.other.push((fd, label)),
            }
        }
        libc::SOCK_DGRAM => {
            if is_dgram_connected(raw)? {
                return Err(format!(
                    "inherited datagram fd {raw} is connected; expected an unbound listener"
                ));
            }
            match local_addr {
                Some(addr) => {
                    if sockets.udp.contains_key(&addr) {
                        return Err(format!(
                            "duplicate inherited UDP listening socket for {addr}"
                        ));
                    }
                    sockets.udp.insert(addr, InheritedFd { fd, label });
                }
                None => sockets.other.push((fd, label)),
            }
        }
        other => {
            return Err(format!(
                "inherited socket fd {raw} has unsupported SO_TYPE {other}"
            ));
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn is_stream_listening(raw: RawFd) -> Result<bool, String> {
    let mut accept_conn: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            raw,
            libc::SOL_SOCKET,
            libc::SO_ACCEPTCONN,
            (&mut accept_conn as *mut libc::c_int).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(format!(
            "getsockopt(SO_ACCEPTCONN) failed for inherited stream fd {raw}: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(accept_conn != 0)
}

/// XNU/macOS does not implement `SO_ACCEPTCONN` (`ENOPROTOOPT`), so reject
/// connected stream sockets via `getpeername` on non-Linux Unix targets;
/// Pingora's `from_raw_fd` invokes `listen()` when adopting the descriptor.
#[cfg(all(unix, not(target_os = "linux")))]
fn is_stream_listening(raw: RawFd) -> Result<bool, String> {
    Ok(!is_dgram_connected(raw)?)
}

#[cfg(unix)]
fn is_dgram_connected(raw: RawFd) -> Result<bool, String> {
    let mut peer: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let rc = unsafe {
        libc::getpeername(
            raw,
            (&mut peer as *mut libc::sockaddr_storage).cast(),
            &mut len,
        )
    };
    if rc == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ENOTCONN) | Some(libc::EINVAL) => Ok(false),
        _ => Err(format!(
            "getpeername failed for inherited datagram fd {raw}: {err}"
        )),
    }
}

#[cfg(unix)]
fn read_local_sockaddr(raw: RawFd) -> Result<Option<SocketAddr>, String> {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    if unsafe {
        libc::getsockname(
            raw,
            (&mut storage as *mut libc::sockaddr_storage).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(format!(
            "getsockname failed for inherited fd {raw}: {}",
            std::io::Error::last_os_error()
        ));
    }

    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            if (len as usize) < std::mem::size_of::<libc::sockaddr_in>() {
                return Err(format!("truncated AF_INET sockaddr on inherited fd {raw}"));
            }
            // SAFETY: `ss_family == AF_INET` and `len >= size_of::<sockaddr_in>()`.
            let sin: libc::sockaddr_in = unsafe {
                std::ptr::read_unaligned((&storage as *const libc::sockaddr_storage).cast())
            };
            let port = u16::from_be(sin.sin_port);
            if port == 0 {
                return Err(format!(
                    "inherited IPv4 socket fd {raw} is unbound (port 0)"
                ));
            }
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            Ok(Some(SocketAddr::V4(SocketAddrV4::new(ip, port))))
        }
        libc::AF_INET6 => {
            if (len as usize) < std::mem::size_of::<libc::sockaddr_in6>() {
                return Err(format!("truncated AF_INET6 sockaddr on inherited fd {raw}"));
            }
            // SAFETY: `ss_family == AF_INET6` and `len >= size_of::<sockaddr_in6>()`.
            let sin6: libc::sockaddr_in6 = unsafe {
                std::ptr::read_unaligned((&storage as *const libc::sockaddr_storage).cast())
            };
            let port = u16::from_be(sin6.sin6_port);
            if port == 0 {
                return Err(format!(
                    "inherited IPv6 socket fd {raw} is unbound (port 0)"
                ));
            }
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            Ok(Some(SocketAddr::V6(SocketAddrV6::new(
                ip,
                port,
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            ))))
        }
        _ => Ok(None),
    }
}

/// 📣 Tells systemd this unit has finished starting.
///
/// Written by hand against the `sd_notify` protocol rather than pulling in a
/// crate: the protocol is one datagram to one socket, and the dependency would
/// be larger than the code. `NOTIFY_SOCKET` is unset unless the unit declares
/// `Type=notify`, so on every other platform and every other launch method
/// this is a no-op.
///
/// **Why it matters**: with `Type=simple` systemd considers the unit started
/// the moment the process is forked, so anything ordered `After=pingclair`
/// races against the listeners being bound. With `Type=notify` the unit is not
/// started until this datagram arrives — which happens after the listeners are
/// added, not after the config is parsed.
#[cfg(unix)]
fn notify_systemd(state: &str) {
    use std::os::unix::net::UnixDatagram;

    let Ok(socket_path) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    if socket_path.is_empty() {
        return;
    }
    // 🔌 A leading `@` means an abstract socket, which Rust spells with a NUL.
    let addr = if let Some(rest) = socket_path.strip_prefix('@') {
        format!("\0{rest}")
    } else {
        socket_path
    };

    match UnixDatagram::unbound().and_then(|socket| socket.send_to(state.as_bytes(), &addr)) {
        Ok(_) => tracing::debug!(state = %state, "📣 Notified systemd"),
        // 🚫 Never fatal. Failing to talk to systemd is not a reason to refuse
        // to serve traffic; the worst case is a unit that looks slower to
        // start than it is.
        Err(error) => tracing::debug!(error = %error, "📣 Could not notify systemd"),
    }
}

#[cfg(not(unix))]
fn notify_systemd(_state: &str) {}

pub(crate) fn notify_systemd_ready() {
    notify_systemd("READY=1\nSTATUS=Serving\n");
}

pub(crate) fn notify_systemd_stopping() {
    notify_systemd("STOPPING=1\nSTATUS=Draining\n");
}

/// 🔁 `STATUS=` prefix when a reload was rejected and requires a process restart.
pub(crate) const STATUS_RELOAD_REJECTED_RESTART_PREFIX: &str =
    "Reload rejected (restart required):";
/// 🚫 `STATUS=` prefix when a reload was rejected without needing a restart.
pub(crate) const STATUS_RELOAD_REJECTED_PREFIX: &str = "Reload rejected:";
/// ❌ `STATUS=` prefix when reload config loading or compilation failed.
pub(crate) const STATUS_RELOAD_FAILED_PREFIX: &str = "Reload failed:";
/// ⏭️ `STATUS=` marker when disk reload was ignored (for example, Admin API ownership).
pub(crate) const STATUS_RELOAD_IGNORED_MARKER: &str = "reload ignored:";

/// 📣 Replaces the unit's status line, which is what `systemctl status` shows
/// next to `Status:`.
///
/// **Why it matters**: synchronous `ExecReload=` exits with the control verdict,
/// and `pc service reload` still reads `StatusText` from `systemctl show` so it
/// can explain rejections and distinguish `restart required` refusals from
/// fixable in-place failures (`Serving (reloaded …)`,
/// `Reload rejected (restart required): …`, `Reload rejected: …`, or
/// `Reload failed: …`).
pub(crate) fn notify_systemd_status(status: &str) {
    notify_systemd(&status_datagram(status));
}

/// 🧪 One `STATUS=` datagram, with newlines folded into spaces.
///
/// The text comes from error messages, and a compiler or validation error is
/// routinely several lines long. `sd_notify` is line-oriented: a `\n` inside
/// the value would start a second directive, so a rejection message would be
/// able to say something other than what it meant.
fn status_datagram(status: &str) -> String {
    let folded: String = status
        .chars()
        .map(|character| match character {
            '\n' | '\r' | '\t' => ' ',
            other => other,
        })
        .collect();
    format!("STATUS={folded}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_line_is_one_directive() {
        assert_eq!(status_datagram("Serving"), "STATUS=Serving\n");
        assert_eq!(
            status_datagram("Reload rejected: listener topology changed"),
            "STATUS=Reload rejected: listener topology changed\n"
        );
    }

    /// 🚫 A multi-line rejection must not be able to smuggle in a second
    /// `sd_notify` directive, so the newline becomes a space.
    #[test]
    fn a_multiline_status_stays_one_line() {
        let datagram = status_datagram("Reload failed: line one\nline two\nREADY=1");
        assert_eq!(
            datagram,
            "STATUS=Reload failed: line one line two READY=1\n"
        );
        assert_eq!(datagram.matches('\n').count(), 1);
        assert!(datagram.ends_with('\n'));
    }

    #[cfg(unix)]
    #[test]
    fn harvest_ignores_missing_or_foreign_listen_pid_and_rejects_invalid_counts() {
        assert!(
            harvest_from_values(100, None, Some("1"), None)
                .unwrap()
                .is_empty()
        );
        assert!(
            harvest_from_values(100, Some("100"), None, None)
                .unwrap()
                .is_empty()
        );
        assert!(
            harvest_from_values(100, Some("99"), Some("bad"), None)
                .unwrap()
                .is_empty()
        );
        assert!(
            harvest_from_values(100, Some("+100"), Some("1"), None)
                .unwrap()
                .is_empty()
        );
        assert!(
            harvest_from_values(100, Some("100"), Some("0"), None)
                .unwrap()
                .is_empty()
        );
        assert!(harvest_from_values(100, Some("100"), Some("+1"), None).is_err());
        assert!(harvest_from_values(100, Some("100"), Some("99999"), None).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn from_owned_fds_classifies_tcp_udp_other_and_closes_unclaimed() {
        use std::os::unix::net::UnixListener;

        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_addr = tcp.local_addr().unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = udp.local_addr().unwrap();
        let unclaimed_tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let unclaimed_tcp_addr = unclaimed_tcp.local_addr().unwrap();
        let tmp = std::env::temp_dir().join(format!(
            "pingclair-systemd-test-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);
        let unix_listener = UnixListener::bind(&tmp).unwrap();

        let mut inherited = InheritedSockets::from_owned_fds(vec![
            (OwnedFd::from(tcp), Some("http".into())),
            (OwnedFd::from(udp), Some("quic".into())),
            (OwnedFd::from(unclaimed_tcp), Some("unused-tcp".into())),
            (OwnedFd::from(unix_listener), Some("extra".into())),
        ])
        .unwrap();

        assert_eq!(inherited.len(), 4);
        assert!(inherited.has_tcp(&tcp_addr.to_string()));
        assert!(!inherited.has_tcp("0.0.0.0:1"));
        assert!(inherited.take_tcp(&tcp_addr.to_string()).unwrap().is_some());
        assert!(inherited.take_udp(udp_addr).unwrap().is_some());
        assert_eq!(inherited.len(), 2);
        assert!(std::net::TcpStream::connect(unclaimed_tcp_addr).is_ok());

        inherited.close_unclaimed();
        assert!(inherited.is_empty());
        assert!(std::net::TcpStream::connect(unclaimed_tcp_addr).is_err());
        let _ = std::fs::remove_file(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn from_owned_fds_rejects_non_listening_stream_connected_udp_and_duplicates() {
        use std::os::unix::net::UnixStream;

        let (a, _b) = UnixStream::pair().unwrap();
        assert!(
            InheritedSockets::from_owned_fds(vec![(OwnedFd::from(a), None)])
                .unwrap_err()
                .contains("not in listening state")
        );

        let connected_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        connected_udp.connect(target.local_addr().unwrap()).unwrap();
        assert!(
            InheritedSockets::from_owned_fds(vec![(OwnedFd::from(connected_udp), None)])
                .unwrap_err()
                .contains("connected")
        );

        let tcp1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp2 = tcp1.try_clone().unwrap();
        assert!(
            InheritedSockets::from_owned_fds(vec![
                (OwnedFd::from(tcp1), None),
                (OwnedFd::from(tcp2), None),
            ])
            .unwrap_err()
            .contains("duplicate")
        );
    }

    #[cfg(unix)]
    #[test]
    fn explicit_ipv4_never_widens_to_inherited_ipv6_wildcard() {
        let Ok(v6) = std::net::TcpListener::bind("[::]:0") else {
            return;
        };
        let port = v6.local_addr().unwrap().port();
        let mut inherited =
            InheritedSockets::from_owned_fds(vec![(OwnedFd::from(v6), None)]).unwrap();
        assert!(inherited.has_tcp(&format!("[::]:{port}")));
        assert!(inherited.has_tcp(&format!("[0::0]:{port}")));
        assert!(!inherited.has_tcp(&format!("0.0.0.0:{port}")));
        assert!(
            inherited
                .take_tcp(&format!("0.0.0.0:{port}"))
                .unwrap()
                .is_none()
        );
    }

    #[cfg(unix)]
    #[test]
    fn eaddrinuse_hint_reports_unclaimed_inherited_socket_on_same_port() {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_port = tcp.local_addr().unwrap().port();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_port = udp.local_addr().unwrap().port();
        let inherited = InheritedSockets::from_owned_fds(vec![
            (OwnedFd::from(tcp), Some("http".into())),
            (OwnedFd::from(udp), None),
        ])
        .unwrap();

        let in_use = std::io::Error::from(std::io::ErrorKind::AddrInUse);
        let tcp_hint = inherited
            .eaddrinuse_hint_tcp(&format!("[::]:{tcp_port}"), &in_use)
            .expect("expected TCP EADDRINUSE hint");
        assert!(
            tcp_hint.contains(&format!("127.0.0.1:{tcp_port} (http)"))
                && tcp_hint.contains("bind 127.0.0.1")
                && tcp_hint.contains("ListenStream")
                && tcp_hint.contains(&format!("[::]:{tcp_port}")),
            "{tcp_hint}"
        );

        let udp_hint = inherited
            .eaddrinuse_hint_udp(format!("[::]:{udp_port}").parse().unwrap(), &in_use)
            .expect("expected UDP EADDRINUSE hint");
        assert!(
            udp_hint.contains(&format!("127.0.0.1:{udp_port}"))
                && udp_hint.contains("bind 127.0.0.1")
                && udp_hint.contains("ListenDatagram")
                && udp_hint.contains(&format!("[::]:{udp_port}")),
            "{udp_hint}"
        );

        // 🚫 Unrelated port or unrelated errno must not emit a misleading hint.
        assert!(
            inherited
                .eaddrinuse_hint_tcp(&format!("[::]:{}", tcp_port.wrapping_add(1)), &in_use)
                .is_none()
        );
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(
            inherited
                .eaddrinuse_hint_tcp(&format!("[::]:{tcp_port}"), &denied)
                .is_none()
        );
    }
}
