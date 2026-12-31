// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 📡 The subcommands that reach outside this process.
//!
//! `reload`, `stop`, `trust` and `untrust` are the odd ones out: every other
//! subcommand either starts a server or reads a file, while these three talk to
//! something that already exists — a Pingclair already running on the admin
//! port, or the operating system's trust store.
//!
//! That is why the HTTP client here is thirty lines of `TcpStream` rather than
//! a dependency. Two requests with no body to parse do not justify pulling an
//! HTTP client into the production binary, and the dependency tree of a TLS
//! server is a thing worth keeping small on purpose.

use crate::paths::tls_store_dir;

/// 🧾 Parses a `Field: value` CLI argument into a header pair, like Caddy's
/// `--header-up "X-Foo: bar"`.
pub(crate) fn parse_header_pair(raw: &str) -> Result<(String, String), String> {
    let Some((name, value)) = raw.split_once(':') else {
        return Err(format!(
            "expected `Field: value`, got `{raw}` (the colon is required)"
        ));
    };
    Ok((name.trim().to_string(), value.trim().to_string()))
}

/// 🌐 Normalizes an Admin API `--address` argument (`host:port`, `[::1]:port`,
/// `http://host:port`, or `http://host:port/`) into a validated `host:port`
/// suitable for both `TcpStream::connect` and the HTTP `Host` header.
pub(crate) fn parse_admin_address(raw: &str) -> anyhow::Result<String> {
    if raw.is_empty() {
        anyhow::bail!("❌ Admin API --address must not be empty");
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        anyhow::bail!("❌ Admin API --address must not contain whitespace or control characters");
    }

    let authority = if let Some((scheme, rest)) = raw.split_once("://") {
        if scheme.eq_ignore_ascii_case("https") {
            anyhow::bail!(
                "❌ HTTPS is not supported for --address (`{raw}`); use `host:port` or `http://host:port`"
            );
        }
        if !scheme.eq_ignore_ascii_case("http") {
            anyhow::bail!(
                "❌ Unsupported scheme `{scheme}://` in --address (`{raw}`); use `host:port` or `http://host:port`"
            );
        }
        if rest.contains('?') {
            anyhow::bail!("❌ Admin API --address must not contain a query string (`{raw}`)");
        }
        if rest.contains('#') {
            anyhow::bail!("❌ Admin API --address must not contain a fragment (`{raw}`)");
        }
        let authority = match rest.split_once('/') {
            Some((authority, "")) => authority,
            Some((_, path)) => {
                anyhow::bail!("❌ Admin API --address must not contain a path (`/{path}`)");
            }
            None => rest,
        };
        if authority.contains('@') {
            anyhow::bail!("❌ Admin API --address must not contain userinfo (`{raw}`)");
        }
        authority
    } else {
        if raw.contains('@') {
            anyhow::bail!("❌ Admin API --address must not contain userinfo (`{raw}`)");
        }
        if raw.contains('?') {
            anyhow::bail!("❌ Admin API --address must not contain a query string (`{raw}`)");
        }
        if raw.contains('#') {
            anyhow::bail!("❌ Admin API --address must not contain a fragment (`{raw}`)");
        }
        if raw.contains('/') {
            anyhow::bail!("❌ Admin API --address must not contain a path (`{raw}`)");
        }
        raw
    };

    if authority.is_empty() {
        anyhow::bail!("❌ Admin API --address is missing a host and port (`{raw}`)");
    }

    if authority.starts_with('[') {
        let addr = authority.parse::<std::net::SocketAddrV6>().map_err(|_| {
            anyhow::anyhow!(
                "❌ Invalid bracketed IPv6 admin API address `{raw}`; expected `[::1]:2019` or `http://[::1]:2019`"
            )
        })?;
        if addr.port() == 0 {
            anyhow::bail!("❌ Admin API --address port must be between 1 and 65535 (`{raw}`)");
        }
    } else {
        let Some((host, port_str)) = authority.rsplit_once(':') else {
            anyhow::bail!(
                "❌ Admin API --address must include a port (`{raw}`), e.g. `127.0.0.1:2019` or `http://127.0.0.1:2019`"
            );
        };
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            anyhow::bail!(
                "❌ Invalid admin API host in `{raw}`; use an ASCII hostname/IPv4 or bracketed IPv6 as `[::1]:2019`"
            );
        }
        let port = (!port_str.is_empty() && port_str.bytes().all(|b| b.is_ascii_digit()))
            .then(|| port_str.parse::<u16>().ok())
            .flatten()
            .filter(|&port| port > 0);
        if port.is_none() {
            anyhow::bail!("❌ Admin API --address port must be between 1 and 65535 (`{raw}`)");
        }
    }

    Ok(authority.to_string())
}

/// 📡 Minimal HTTP/1.1 client for the Admin API (`reload`/`stop`).
///
/// The production binary has no HTTP client dependency; a tiny request is
/// enough for these two commands and keeps the dependency tree unchanged.
/// The second half of the returned pair is the response *body* — the part
/// that names a failure — not the raw response including its status line.
pub(crate) fn admin_request(
    method: &str,
    path: &str,
    content_type: Option<&str>,
    body: Option<&str>,
    address: &str,
) -> anyhow::Result<(u16, String)> {
    use std::io::{Read, Write};

    let host_port = parse_admin_address(address)?;
    let body_bytes = body.unwrap_or("");
    let mut stream = std::net::TcpStream::connect(&host_port)
        .map_err(|error| anyhow::anyhow!("❌ Cannot reach admin API at {host_port}: {error}"))?;
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n");
    if let Some(content_type) = content_type {
        request.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    request.push_str(&format!("Content-Length: {}\r\n\r\n", body_bytes.len()));
    stream.write_all(request.as_bytes())?;
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes.as_bytes())?;
    }

    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    let status = response
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, response_body(&response)))
}

/// 🧾 The part of a raw HTTP response that follows the header block.
///
/// Callers print this when a request fails, because the status line only says
/// *that* something went wrong. The body is where the server names the reason
/// — a masked secret, a matcher it could not read — and it used to be dropped
/// on the floor here, which is how a 400 became `HTTP/1.1 400 Bad Request`.
fn response_body(response: &str) -> String {
    response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or("")
        .to_string()
}

/// 🔐 Installs or removes the internal CA root from the system trust store.
///
/// Caddy's `trust`/`untrust` do the same for its local CA. Linux needs the
/// root CA copied under `/usr/local/share/ca-certificates` (hence sudo) and
/// `update-ca-certificates`; macOS uses the `security` tool.
pub(crate) fn trust_internal_ca(trust: bool) -> anyhow::Result<()> {
    let root = tls_store_dir().join("pki/authorities/local/root.crt");
    if !root.is_file() {
        anyhow::bail!(
            "❌ No internal CA root at {} (start a localhost site first)",
            root.display()
        );
    }

    #[cfg(target_os = "macos")]
    {
        let action = if trust {
            "add-trusted-cert"
        } else {
            "remove-trusted-cert"
        };
        let status = std::process::Command::new("security")
            .args([action, "-d", "-r", "trustRoot", root.to_str().unwrap()])
            .status()
            .map_err(|error| anyhow::anyhow!("❌ Failed to run security: {error}"))?;
        if !status.success() {
            anyhow::bail!("❌ `security {action}` failed (exit {status})");
        }
        println!(
            "✅ Internal CA root {} the macOS trust store",
            if trust { "added to" } else { "removed from" }
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let destination = "/usr/local/share/ca-certificates/pingclair-root.crt";
        if trust {
            let status = std::process::Command::new("sudo")
                .args(["install", "-m", "644", root.to_str().unwrap(), destination])
                .status()
                .map_err(|error| anyhow::anyhow!("❌ Failed to run sudo install: {error}"))?;
            if !status.success() {
                anyhow::bail!(
                    "❌ Failed to install the root certificate (exit {status}); \
                     run with sudo"
                );
            }
            let status = std::process::Command::new("sudo")
                .args(["update-ca-certificates"])
                .status()
                .map_err(|error| {
                    anyhow::anyhow!("❌ Failed to run update-ca-certificates: {error}")
                })?;
            if !status.success() {
                anyhow::bail!("❌ update-ca-certificates failed (exit {status})");
            }
            println!("✅ Internal CA root installed into the system trust store");
        } else {
            let status = std::process::Command::new("sudo")
                .args(["rm", "-f", destination])
                .status()
                .map_err(|error| {
                    anyhow::anyhow!("❌ Failed to remove the root certificate: {error}")
                })?;
            if !status.success() {
                anyhow::bail!("❌ Failed to remove the root certificate (exit {status})");
            }
            let status = std::process::Command::new("sudo")
                .args(["update-ca-certificates", "--fresh"])
                .status()
                .map_err(|error| {
                    anyhow::anyhow!("❌ Failed to run update-ca-certificates: {error}")
                })?;
            if !status.success() {
                anyhow::bail!("❌ update-ca-certificates failed (exit {status})");
            }
            println!("✅ Internal CA root removed from the system trust store");
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (trust, root);
        anyhow::bail!("❌ System trust management is only supported on macOS and Linux");
    }
}

#[cfg(test)]
mod tests {
    use super::{admin_request, parse_admin_address, response_body};
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// 🧾 The body, not the status line, is what a caller can act on.
    #[test]
    fn test_response_body_is_what_follows_the_header_block() {
        let response = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\n\r\nInvalid config: a \
             tagged matcher";
        assert_eq!(response_body(response), "Invalid config: a tagged matcher");
        // A response that never finished its headers has no body to print.
        assert_eq!(response_body("HTTP/1.1 400 Bad Request\r\n"), "");
    }

    #[test]
    fn parse_admin_address_accepts_bare_and_http_urls() {
        for (input, expected) in [
            ("127.0.0.1:2019", "127.0.0.1:2019"),
            ("http://127.0.0.1:2019", "127.0.0.1:2019"),
            ("http://127.0.0.1:2019/", "127.0.0.1:2019"),
            ("HTTP://127.0.0.1:2019", "127.0.0.1:2019"),
            ("localhost:2019", "localhost:2019"),
            ("http://localhost:2019/", "localhost:2019"),
            ("[::1]:2019", "[::1]:2019"),
            ("http://[::1]:2019", "[::1]:2019"),
            ("http://[::1]:2019/", "[::1]:2019"),
        ] {
            assert_eq!(
                parse_admin_address(input).unwrap_or_else(|e| panic!("failed `{input}`: {e}")),
                expected,
                "input: {input}"
            );
        }
    }

    #[test]
    fn parse_admin_address_refuses_invalid_schemes_components_and_control_bytes() {
        for (input, needle) in [
            ("", "empty"),
            ("http://", "missing"),
            ("https://127.0.0.1:2019", "HTTPS"),
            ("HTTPS://[::1]:2019", "HTTPS"),
            ("ftp://127.0.0.1:2019", "Unsupported scheme"),
            ("http://user:pass@127.0.0.1:2019", "userinfo"),
            ("http://user@[::1]:2019", "userinfo"),
            ("user@127.0.0.1:2019", "userinfo"),
            ("http://127.0.0.1:2019/load", "path"),
            ("http://127.0.0.1:2019//", "path"),
            ("http://[::1]:2019/stop", "path"),
            ("127.0.0.1:2019/load", "path"),
            ("http://127.0.0.1:2019?a=1", "query"),
            ("http://127.0.0.1:2019/?", "query"),
            ("http://[::1]:2019?a=1", "query"),
            ("127.0.0.1:2019?a=1", "query"),
            ("http://127.0.0.1:2019#frag", "fragment"),
            ("http://[::1]:2019#frag", "fragment"),
            ("127.0.0.1:2019#frag", "fragment"),
            ("http://127.0.0.1", "port"),
            ("http://[::1]", "IPv6"),
            ("::1:2019", "IPv6"),
            ("http://127.0.0.1:0", "port"),
            ("http://[::1]:0", "port"),
            ("http://127.0.0.1:99999", "port"),
            ("127.0.0.1:+2019", "port"),
            ("http://127.0.0.1:+2019", "port"),
            ("http://127.0.0.1:2019\r\nX-Injected: 1", "control"),
            ("127.0.0.1:2019\n", "control"),
            ("127.0.0.1:2019\0", "control"),
            ("http://127.0.0.1:2019 ", "whitespace"),
            ("http://127.0.0.1\\:2019", "Invalid"),
            ("127.0.0.1,evil:2019", "Invalid"),
            ("http://host;evil:2019", "Invalid"),
            ("http://host\"evil:2019", "Invalid"),
            ("http://höst:2019", "Invalid"),
            ("http://:2019", "Invalid"),
        ] {
            let err = parse_admin_address(input)
                .expect_err(&format!("expected `{input}` to fail"))
                .to_string();
            assert!(
                err.contains(needle),
                "input `{input}` produced `{err}`, expected substring `{needle}`"
            );
        }
    }

    #[test]
    fn admin_request_normalizes_http_url_for_host_header() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 1024];
            let read = stream.read(&mut buf).expect("read request");
            let req = String::from_utf8_lossy(&buf[..read]).to_string();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .expect("write response");
            req
        });

        let url = format!("http://{addr}/");
        let (status, body) = admin_request("POST", "/stop", None, None, &url).expect("request");
        let received = server.join().expect("server thread");
        assert_eq!(status, 200);
        assert_eq!(body, "ok");
        assert!(
            received.contains(&format!("\r\nHost: {addr}\r\n")),
            "unexpected raw request: {received:?}"
        );
    }
}
