// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧵 Transport-neutral FastCGI request preparation and exchange.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use bytes::Bytes;
use pingclair_core::config::FastCgiTransportConfig;
use pingora_http::RequestHeader;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::http_policy::{RequestVars, authority_host};
use crate::upstream::Upstream;

/// 🧵 A boxed stream lets the same exchange own TCP and Unix sockets.
trait FastCgiStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> FastCgiStream for T {}

/// 🚨 A failure category callers can translate into their downstream transport.
#[derive(Debug)]
pub(crate) enum ExchangeError {
    /// 🔌 The selected peer could not be reached.
    Dial(std::io::Error),
    /// ⏱️ The configured connection deadline elapsed.
    DialTimedOut,
    /// 📡 The FastCGI record exchange failed after connection establishment.
    Protocol(pingclair_fastcgi::FastCgiError),
    /// 🏗️ The selected backend does not expose a usable socket path.
    InvalidTarget,
}

impl ExchangeError {
    /// 🧾 Oversized client parameters are a 431, not a responder failure.
    pub(crate) fn http_status(&self) -> u16 {
        match self {
            Self::Protocol(pingclair_fastcgi::FastCgiError::ParamsTooLarge) => 431,
            Self::Dial(_) | Self::DialTimedOut | Self::Protocol(_) | Self::InvalidTarget => 502,
        }
    }

    /// 🩺 Whether this failure is evidence about the responder, or about us.
    ///
    /// FastCGI dials the responder itself rather than going through Pingora's
    /// connector, so the original errno survives intact and needs none of the
    /// cause-chain archaeology documented in
    /// [`crate::upstream_failure::classify_connect_error`]. The two paths must
    /// still agree: an operator reading the log cannot be expected to know
    /// which upstream kind rewrote their error on the way out.
    pub(crate) fn origin(&self) -> crate::upstream_failure::FailureOrigin {
        use crate::upstream_failure::FailureOrigin;
        match self {
            Self::Dial(error) => crate::upstream_failure::classify_dial_error(error),
            // ⏱️ A deadline that elapsed is the responder failing to answer in
            // time, which is exactly what a health signal is for.
            Self::DialTimedOut => FailureOrigin::Remote,
            // 📡 Framing errors happen after the connection is up, so the
            // responder is the one that misbehaved.
            // 🧾 A client environment that cannot be encoded says nothing
            // about the responder's health.
            Self::Protocol(pingclair_fastcgi::FastCgiError::ParamsTooLarge) => FailureOrigin::Local,
            Self::Protocol(_) => FailureOrigin::Remote,
            // 🏗️ A backend with no usable socket path is a configuration
            // problem on this side. Benching it would not make the next
            // request find a path that was never there.
            Self::InvalidTarget => FailureOrigin::Local,
        }
    }
}

impl std::fmt::Display for ExchangeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dial(error) => write!(formatter, "FastCGI dial failed: {error}"),
            Self::DialTimedOut => formatter.write_str("FastCGI dial timed out"),
            Self::Protocol(error) => write!(formatter, "{error}"),
            Self::InvalidTarget => formatter.write_str("FastCGI target is invalid"),
        }
    }
}

impl From<pingclair_fastcgi::FastCgiError> for ExchangeError {
    fn from(error: pingclair_fastcgi::FastCgiError) -> Self {
        Self::Protocol(error)
    }
}

/// 🧵 One selected FastCGI connection shared by the H1/H2 and H3 paths.
pub(crate) struct Exchange {
    client: pingclair_fastcgi::Client<Box<dyn FastCgiStream>>,
}

impl Exchange {
    /// 🔌 Dials one load-balanced backend with the route's configured deadline.
    pub(crate) async fn connect(
        upstream: &Upstream,
        config: &FastCgiTransportConfig,
    ) -> Result<Self, ExchangeError> {
        let timeout = Duration::from_millis(config.dial_timeout_ms.unwrap_or(3_000));
        let stream: Box<dyn FastCgiStream> = match &upstream.addr {
            pingora_core::protocols::l4::socket::SocketAddr::Inet(address) => {
                match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(address)).await {
                    Ok(Ok(stream)) => Box::new(stream),
                    Ok(Err(error)) => return Err(ExchangeError::Dial(error)),
                    Err(_) => return Err(ExchangeError::DialTimedOut),
                }
            }
            #[cfg(unix)]
            pingora_core::protocols::l4::socket::SocketAddr::Unix(address) => {
                let path = address.as_pathname().ok_or(ExchangeError::InvalidTarget)?;
                match tokio::time::timeout(timeout, tokio::net::UnixStream::connect(path)).await {
                    Ok(Ok(stream)) => Box::new(stream),
                    Ok(Err(error)) => return Err(ExchangeError::Dial(error)),
                    Err(_) => return Err(ExchangeError::DialTimedOut),
                }
            }
        };
        Ok(Self {
            client: pingclair_fastcgi::Client::new(
                stream,
                1,
                config.read_timeout_ms.map(Duration::from_millis),
                config.write_timeout_ms.map(Duration::from_millis),
                config.capture_stderr,
            ),
        })
    }

    /// 🚀 Opens the responder request and sends its complete CGI environment.
    pub(crate) async fn begin(&mut self, environment: &Environment) -> Result<(), ExchangeError> {
        self.client.begin_request().await?;
        self.client.send_params(environment).await?;
        Ok(())
    }

    /// 📥 Streams one downstream request-body chunk as FastCGI `STDIN`.
    pub(crate) async fn send_body(&mut self, chunk: &[u8]) -> Result<(), ExchangeError> {
        self.client.send_stdin(chunk).await.map_err(Into::into)
    }

    /// 🏁 Completes the request body before the response header is read.
    pub(crate) async fn finish_body(&mut self) -> Result<(), ExchangeError> {
        self.client.finish_stdin().await.map_err(Into::into)
    }

    /// 🧾 Reads the CGI response header before downstream commitment.
    pub(crate) async fn read_response_header(
        &mut self,
    ) -> Result<pingclair_fastcgi::ResponseHeader, ExchangeError> {
        self.client.read_response_header().await.map_err(Into::into)
    }

    /// 📤 Reads one bounded response record.
    pub(crate) async fn read_body_chunk(&mut self) -> Result<Option<Bytes>, ExchangeError> {
        self.client.read_body_chunk().await.map_err(Into::into)
    }

    /// 🛑 Requests responder cancellation before the socket is dropped.
    pub(crate) async fn abort(&mut self) {
        self.client.abort().await;
    }

    /// ⚠️ Returns the bounded stderr captured by the protocol client.
    pub(crate) fn take_stderr(&mut self) -> Vec<u8> {
        self.client.take_stderr()
    }
}

/// 🧾 Request metadata needed to build a CGI environment without a transport session.
pub(crate) struct EnvironmentInput<'a> {
    pub(crate) request: &'a RequestHeader,
    pub(crate) remote_ip: IpAddr,
    pub(crate) remote_port: Option<u16>,
    /// 🛡️ The client after `trusted_proxies`, which `{client_ip}` in an `env`
    /// template reports. `REMOTE_ADDR` stays the socket peer, as in Caddy.
    pub(crate) verified_client_ip: Option<&'a str>,
    pub(crate) scheme: &'static str,
    pub(crate) original_uri: &'a str,
    pub(crate) request_vars: &'a RequestVars,
}

/// 🧰 Applies configured upstream header templates before CGI conversion.
///
/// 🚫 `headers_up_remove` is a separate list because a CGI environment has no
/// notion of a header the request does not carry: `header_up -X` on a
/// `php_fastcgi` route has to take the name out of the prepared request, or the
/// directive would compile and mean nothing on this transport alone.
pub(crate) fn prepare_request_header(
    request: &RequestHeader,
    headers_up: &BTreeMap<String, pingclair_core::config::ConfigText>,
    headers_up_add: &BTreeMap<String, Vec<pingclair_core::config::ConfigText>>,
    headers_up_remove: &[String],
    verified_client_ip: Option<&str>,
    scheme: &'static str,
    request_vars: &RequestVars,
) -> Result<RequestHeader, ()> {
    let mut prepared = request.clone();
    // 🧹 Defense in depth: ingress already removes the client's
    // `Connection`-named fields, but a configured `header_up` value must not
    // depend on that pass having run. `build_environment` consults the same
    // client-derived filter, so reduce `Connection` before adding our fields.
    crate::http_policy::strip_connection_nominated_fields(&mut prepared);
    for (name, template) in headers_up {
        let resolved = crate::server::resolve_caddy_placeholders(
            template,
            request,
            verified_client_ip,
            scheme,
            request_vars,
        );
        prepared
            .insert_header(name.clone(), resolved.as_ref())
            .map_err(|_| ())?;
    }
    // 📋 `header_up +Name` appends every value in order, the same shape the
    // HTTP path gives it (#311).
    for (name, templates) in headers_up_add {
        for template in templates {
            let resolved = crate::server::resolve_caddy_placeholders(
                template,
                request,
                verified_client_ip,
                scheme,
                request_vars,
            );
            prepared
                .append_header(name.clone(), resolved.as_ref())
                .map_err(|_| ())?;
        }
    }
    crate::http_policy::remove_matching_request_headers(&mut prepared, headers_up_remove);
    Ok(prepared)
}

/// 🔁 Applies `header_up >Name find replacement` to a prepared request.
///
/// The pattern comes from the route's compiled table — a `header_up` rewrite
/// searches with a regex exactly as the response side does, and pays the
/// per-request build only when the pattern itself carries a placeholder
/// (#311).
pub(crate) fn apply_request_replacements(
    prepared: &mut RequestHeader,
    replacements: &[pingclair_core::config::HeaderReplacement],
    state: &crate::server::ProxyState,
    route_index: usize,
    verified_client_ip: Option<&str>,
    scheme: &'static str,
    request_vars: &RequestVars,
) -> Result<(), ()> {
    for replacement in replacements {
        let Some((regex, resolved_replacement)) = crate::server::compiled_header_replacement(
            state,
            route_index,
            None,
            replacement,
            prepared,
            verified_client_ip,
            scheme,
            request_vars,
        ) else {
            continue;
        };
        let existing: Vec<String> = prepared
            .headers
            .get_all(&replacement.field)
            .iter()
            .filter_map(|value| value.to_str().ok().map(str::to_owned))
            .collect();
        if existing.is_empty() {
            continue;
        }
        let _ = prepared.remove_header(&replacement.field);
        for value in existing {
            let rewritten = regex.replace_all(&value, resolved_replacement.as_str());
            if prepared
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
    Ok(())
}

/// 🧾 The CGI environment, name to value.
///
/// 📁 Values are bytes because two of them are filenames. `SCRIPT_FILENAME`
/// and `PATH_TRANSLATED` name files on disk, and on Unix a filename is bytes:
/// a script called `caf\xE9.php` exists, and handing the backend a lossy
/// `caf\u{FFFD}.php` instead would ask it to run a file that does not.
pub(crate) type Environment = BTreeMap<String, Vec<u8>>;

/// 🧾 Builds the CGI variables shared by every downstream HTTP version.
pub(crate) fn build_environment(
    input: EnvironmentInput<'_>,
    config: &FastCgiTransportConfig,
) -> std::io::Result<Environment> {
    let request = input.request;
    let path = request.uri.path();
    let mut root = PathBuf::from(config.root.as_deref().unwrap_or("."));
    if config.resolve_root_symlink {
        // 🔗 This option deliberately resolves on each request: deployment
        // symlinks may move while PHP opcache keeps the resolved script path.
        root = std::fs::canonicalize(&root)?;
    }

    // 🛡️ An encoded separator must not choose the script prefix. The path
    // matcher decodes it, so splitting the raw path here would execute a
    // script the guard never saw (`/admin.php/..%2fnope.php` is `/nope.php`
    // to the guard but `/admin.php` to a raw split). Refusing the split makes
    // `join_root` resolve the whole path under the root, which can only yield
    // a path the matcher also sees.
    let encoded_separator = path
        .as_bytes()
        .windows(3)
        .any(|window| window.eq_ignore_ascii_case(b"%2f") || window.eq_ignore_ascii_case(b"%5c"));
    let split_position = if encoded_separator {
        None
    } else {
        split_position(path, &config.split_path)
    };
    let (document_uri, mut path_info) = match split_position {
        Some(position) => (&path[..position], path[position..].to_string()),
        None => (path, String::new()),
    };
    if path_info.is_empty() {
        path_info = input
            .request_vars
            .get("http.matchers.file.remainder")
            .unwrap_or("")
            .to_string();
    }
    let script_name = if path_info.is_empty() {
        path.to_string()
    } else {
        path.trim_end_matches(&path_info).to_string()
    };
    let script_name = if script_name.starts_with('/') {
        script_name
    } else {
        format!("/{script_name}")
    };

    let authority = crate::http_policy::request_authority(request);
    let host = authority_host(authority);
    let port = http::uri::Authority::from_str(authority)
        .ok()
        .and_then(|authority| authority.port_u16())
        .unwrap_or(if input.scheme == "https" { 443 } else { 80 });
    let protocol = match request.version {
        http::Version::HTTP_2 => "HTTP/2.0",
        http::Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    };
    let request_uri = if input.original_uri.is_empty() {
        request.uri.to_string()
    } else {
        input.original_uri.to_string()
    };

    let mut environment = BTreeMap::new();
    environment.insert("AUTH_TYPE".to_string(), String::new().into());
    environment.insert(
        "CONTENT_TYPE".to_string(),
        request
            .headers
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_string()
            .into(),
    );
    environment.insert(
        "GATEWAY_INTERFACE".to_string(),
        "CGI/1.1".to_string().into(),
    );
    environment.insert("PATH_INFO".to_string(), path_info.clone().into());
    environment.insert(
        "QUERY_STRING".to_string(),
        request.uri.query().unwrap_or("").to_string().into(),
    );
    environment.insert(
        "REMOTE_ADDR".to_string(),
        input.remote_ip.to_string().into(),
    );
    environment.insert(
        "REMOTE_HOST".to_string(),
        input.remote_ip.to_string().into(),
    );
    environment.insert(
        "REMOTE_PORT".to_string(),
        input
            .remote_port
            .map_or_else(String::new, |port| port.to_string())
            .into(),
    );
    environment.insert("REMOTE_IDENT".to_string(), String::new().into());
    environment.insert(
        "REMOTE_USER".to_string(),
        input
            .request_vars
            .get("http.auth.user.id")
            .or_else(|| input.request_vars.auth_claim("sub"))
            .unwrap_or("")
            .to_string()
            .into(),
    );
    environment.insert(
        "REQUEST_METHOD".to_string(),
        request.method.as_str().to_string().into(),
    );
    environment.insert(
        "REQUEST_SCHEME".to_string(),
        input.scheme.to_string().into(),
    );
    environment.insert("SERVER_NAME".to_string(), host.to_string().into());
    environment.insert("SERVER_PORT".to_string(), port.to_string().into());
    environment.insert("SERVER_PROTOCOL".to_string(), protocol.to_string().into());
    environment.insert(
        "SERVER_SOFTWARE".to_string(),
        pingclair_core::SERVER_SOFTWARE.into(),
    );
    environment.insert("DOCUMENT_ROOT".to_string(), path_value(&root));
    environment.insert("DOCUMENT_URI".to_string(), document_uri.to_string().into());
    environment.insert("HTTP_HOST".to_string(), authority.to_string().into());
    environment.insert("REQUEST_URI".to_string(), request_uri.into());
    environment.insert(
        "SCRIPT_FILENAME".to_string(),
        path_value(&join_root(&root, &script_name)),
    );
    environment.insert("SCRIPT_NAME".to_string(), script_name.into());
    if !path_info.is_empty() {
        environment.insert(
            "PATH_TRANSLATED".to_string(),
            path_value(&join_root(&root, &path_info)),
        );
    }
    if input.scheme == "https" {
        environment.insert("HTTPS".to_string(), "on".to_string().into());
    }

    // 🧾 End-to-end fields exclude hop-by-hop and dedicated CGI variables.
    //
    // 🛡️ CGI is the sink where a forwarded field stops being data and becomes
    // configuration: every request header arrives as an `HTTP_*` environment
    // variable, and environment variables are what libraries read to decide how
    // to behave. `Proxy: http://attacker` becomes `HTTP_PROXY`, which an HTTP
    // client inside the script will then route its own outbound requests
    // through. That is why the shared filter refuses `proxy` outright rather
    // than only here — but here is where it would have done the damage.
    // Written before `config.env` so client headers cannot overwrite
    // operator-fixed `HTTP_*` variables.
    let filter = crate::http_policy::OutboundRequestFilter::for_client(&request.headers);
    for name in request.headers.keys() {
        let lower = name.as_str().to_ascii_lowercase();
        // 🧾 Framing and CGI-reserved names: the script is told the length
        // through `CONTENT_LENGTH` and the host through `HTTP_HOST`, and an
        // underscore in a field name would alias a variable the server sets.
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "transfer-encoding" | "trailer"
        ) || lower.contains('_')
        {
            continue;
        }
        if filter.blocks(&lower) {
            continue;
        }
        let variable = format!(
            "HTTP_{}",
            name.as_str().to_ascii_uppercase().replace('-', "_")
        );
        let values = request
            .headers
            .get_all(name)
            .iter()
            .filter_map(|value| value.to_str().ok());
        // 🍪 `Cookie` has its own separator. Only an HTTP/1.1 client can
        // arrive here with several lines (HTTP/2 and HTTP/3 are folded
        // earlier), and joining them with the list separator `", "` handed
        // the script `a=1, b=2` — one cookie `a` with the value `1, b=2`.
        let joined = if name == http::header::COOKIE {
            let mut fold = crate::http_policy::CookieFold::default();
            values.for_each(|value| fold.push(value));
            fold.finish()
                .map(std::borrow::Cow::into_owned)
                .unwrap_or_default()
        } else {
            values.collect::<Vec<_>>().join(", ")
        };
        environment.insert(variable, joined.into());
    }

    // 🧰 Operator variables override both CGI defaults and client `HTTP_*`
    // headers after placeholder expansion.
    for (key, template) in &config.env {
        let resolved = crate::server::resolve_caddy_placeholders(
            template,
            request,
            input.verified_client_ip,
            input.scheme,
            input.request_vars,
        );
        environment.insert(key.clone(), resolved.into_owned().into());
    }
    Ok(environment)
}

/// 🪚 Finds the first ASCII case-insensitive path split delimiter that ends a
/// path segment, matching `pingclair_core::server::router::first_split`.
fn split_position(path: &str, split_path: &[String]) -> Option<usize> {
    let bytes = path.as_bytes();
    for split in split_path {
        if split.is_empty() || split.len() > bytes.len() {
            continue;
        }
        let needle = split.as_bytes();
        for index in 0..=bytes.len() - needle.len() {
            if bytes[index..index + needle.len()]
                .iter()
                .zip(needle)
                .all(|(left, right)| left.eq_ignore_ascii_case(right))
            {
                let end = index + needle.len();
                if end == bytes.len() || bytes[end] == b'/' {
                    return Some(end);
                }
            }
        }
    }
    None
}

/// 📂 Joins a CGI path below its document root without allowing `..` escape.
///
/// 🔤 Percent-escapes are decoded here because this produces a *filename*.
/// CGI draws that line itself: `SCRIPT_NAME` and `PATH_INFO` are URI parts and
/// stay encoded, while `SCRIPT_FILENAME` and `PATH_TRANSLATED` name files on
/// disk. Without decoding, a script whose name is not plain ASCII was handed to
/// the backend under its encoded spelling and simply could not be found.
///
/// A path this cannot resolve falls back to the document root, which is the
/// answer this function has always given for a plain `..`. The backend then
/// fails to execute a directory — a clear failure rather than one chosen by
/// whoever wrote the escapes.
///
/// 📁 The result stays a path, the same byte path the `file` matcher and
/// `templates` resolve for this request, so `try_files` and the backend agree
/// on which script a request names.
fn join_root(root: &Path, path: &str) -> PathBuf {
    pingclair_core::percent::resolve_under_root(root, path).unwrap_or_else(|| {
        tracing::warn!("🚫 Refused a CGI script path that could not stay under the root");
        root.to_path_buf()
    })
}

/// 📁 A filesystem path as a CGI value, byte for byte.
///
/// Off Unix a path has no byte view unless it is text, and there
/// `resolve_under_root` has already refused anything that is not, so the empty
/// fallback is not reached by a resolved script path.
fn path_value(path: &Path) -> Vec<u8> {
    pingclair_core::percent::path_bytes(path).map_or_else(Vec::new, <[u8]>::to_vec)
}

#[cfg(test)]
mod join_root_tests {
    use std::path::Path;

    /// 🧪 The joined path as text, for readable assertions on text names.
    fn join_root(root: &str, path: &str) -> String {
        super::join_root(Path::new(root), path)
            .to_str()
            .expect("a text name joins to text")
            .to_string()
    }

    /// 📁 A script whose name is not valid UTF-8 reaches the backend as the
    /// exact bytes on disk. It used to go through `to_string_lossy`, so the
    /// backend was told to run `caf\u{FFFD}.php`, a file that does not exist.
    #[cfg(unix)]
    #[test]
    fn a_non_utf8_script_name_is_sent_as_its_bytes() {
        assert_eq!(
            super::path_value(&super::join_root(Path::new("/srv/www"), "/caf%E9.php")),
            b"/srv/www/caf\xe9.php"
        );
    }

    /// 🔤 `SCRIPT_FILENAME` is a filesystem path, not a URI, so the escapes are
    /// decoded before the backend is told which file to execute.
    ///
    /// CGI draws this line itself: `SCRIPT_NAME` and `PATH_INFO` are URI parts
    /// and stay encoded, while `SCRIPT_FILENAME` and `PATH_TRANSLATED` name
    /// files. Without decoding, a PHP file whose name is not plain ASCII was
    /// handed to the backend under its encoded spelling and could not be found.
    #[test]
    fn an_escaped_script_name_becomes_the_file_it_spells() {
        assert_eq!(
            join_root("/srv/www", "/文件.php"),
            "/srv/www/文件.php",
            "an unencoded name must still work"
        );
        assert_eq!(
            join_root("/srv/www", "/%E6%96%87%E4%BB%B6.php"),
            "/srv/www/文件.php"
        );
        assert_eq!(
            join_root("/srv/www", "/my%20app/index.php"),
            "/srv/www/my app/index.php"
        );
    }

    /// 🚫 An escaped traversal or separator does not become one.
    ///
    /// A refused path falls back to the document root, which is the same answer
    /// this function has always given for a plain `..` — the backend then fails
    /// to execute a directory, rather than executing something chosen by escape.
    #[test]
    fn escaped_structure_never_reaches_the_backend() {
        for path in [
            "/%2e%2e/%2e%2e/etc/passwd",
            "/a%2fb.php",
            "/a%00.php",
            "/../../etc/passwd",
        ] {
            assert_eq!(
                join_root("/srv/www", path),
                "/srv/www",
                "{path} must not resolve to a script"
            );
        }
    }

    /// 👍 An ordinary path is untouched, or the decode would have been bought by
    /// breaking every request that needed none.
    #[test]
    fn an_ordinary_script_path_is_unchanged() {
        assert_eq!(join_root("/srv/www", "/index.php"), "/srv/www/index.php");
        assert_eq!(
            join_root("/srv/www/", "/app/index.php"),
            "/srv/www/app/index.php"
        );
        assert_eq!(join_root("/srv/www", "/"), "/srv/www");
        assert_eq!(join_root("/srv/www", ""), "/srv/www");
    }
}

#[cfg(test)]
mod tests {
    use super::{
        EnvironmentInput, Exchange, FastCgiStream, build_environment, prepare_request_header,
    };
    use crate::http_policy::RequestVars;
    use pingclair_core::config::FastCgiTransportConfig;
    use pingora_http::RequestHeader;
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::io::AsyncReadExt;

    /// 🧪 Shared preparation preserves H3 protocol and original-URI semantics.
    #[test]
    fn h3_environment_uses_the_rewritten_script_and_original_uri() {
        let mut request =
            RequestHeader::build(http::Method::POST, b"/index.php/tail?x=1", None).unwrap();
        request.set_version(http::Version::HTTP_3);
        request.insert_header("host", "example.test:8443").unwrap();
        request.insert_header("x-role", "admin").unwrap();
        let config = FastCgiTransportConfig {
            root: Some("/srv/www".to_string()),
            split_path: vec![".php".to_string()],
            ..Default::default()
        };
        let environment = build_environment(
            EnvironmentInput {
                request: &request,
                remote_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4)),
                remote_port: Some(44321),
                verified_client_ip: None,
                scheme: "https",
                original_uri: "/original.php?x=1",
                request_vars: &RequestVars::default(),
            },
            &config,
        )
        .unwrap();

        assert_eq!(environment["SERVER_PROTOCOL"], b"HTTP/3.0");
        assert_eq!(environment["SCRIPT_FILENAME"], b"/srv/www/index.php");
        assert_eq!(environment["PATH_INFO"], b"/tail");
        assert_eq!(environment["REQUEST_URI"], b"/original.php?x=1");
        assert_eq!(environment["REMOTE_PORT"], b"44321");
        assert_eq!(environment["HTTP_X_ROLE"], b"admin");
    }

    /// 🛡️ An encoded separator must not let the raw split pick a protected
    /// prefix script; the whole path resolves under the root instead.
    #[test]
    fn an_encoded_separator_never_selects_a_script_prefix() {
        let config = FastCgiTransportConfig {
            root: Some("/srv/www".to_string()),
            split_path: vec![".php".to_string()],
            ..Default::default()
        };
        for path in [
            b"/admin.php/..%2fnope.php".as_slice(),
            b"/admin.php/..%5Cnope.php".as_slice(),
        ] {
            let mut request = RequestHeader::build(http::Method::GET, path, None).unwrap();
            request.insert_header("host", "example.test").unwrap();
            let environment = build_environment(
                EnvironmentInput {
                    request: &request,
                    remote_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4)),
                    remote_port: Some(44321),
                    verified_client_ip: None,
                    scheme: "http",
                    original_uri: "",
                    request_vars: &RequestVars::default(),
                },
                &config,
            )
            .unwrap();
            let script = &environment["SCRIPT_FILENAME"];
            assert_ne!(
                script,
                b"/srv/www/admin.php",
                "{:?} selected the protected script",
                String::from_utf8_lossy(path)
            );
            assert!(
                script.starts_with(b"/srv/www"),
                "{:?} left the document root: {}",
                String::from_utf8_lossy(path),
                String::from_utf8_lossy(script)
            );
        }
    }

    /// 🛡️ No client field becomes an environment variable it should not.
    ///
    /// The `HTTP_PROXY` case is the one worth naming. CGI turns every request
    /// field into an `HTTP_*` variable, and environment variables are how
    /// libraries are configured rather than how they are told about data — so
    /// `Proxy: http://attacker` used to arrive as `HTTP_PROXY`, and an HTTP
    /// client inside the script would route its own outbound calls through it.
    /// The field has no legitimate sender; there is nothing to preserve.
    #[test]
    fn the_shared_matrix_becomes_only_the_variables_it_should() {
        let mut request = RequestHeader::build(http::Method::GET, b"/index.php", None).unwrap();
        request.insert_header("host", "example.test").unwrap();
        for (name, value, _) in crate::http_policy::SANITIZER_MATRIX {
            request.append_header(*name, *value).unwrap();
        }
        let config = FastCgiTransportConfig {
            root: Some("/srv/www".to_string()),
            ..Default::default()
        };
        let environment = build_environment(
            EnvironmentInput {
                request: &request,
                remote_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4)),
                remote_port: Some(44321),
                verified_client_ip: None,
                scheme: "https",
                original_uri: "/index.php",
                request_vars: &RequestVars::default(),
            },
            &config,
        )
        .unwrap();

        for (name, _value, expect_blocked) in crate::http_policy::SANITIZER_MATRIX {
            let variable = format!("HTTP_{}", name.to_ascii_uppercase().replace('-', "_"));
            assert_eq!(
                !environment.contains_key(&variable),
                *expect_blocked,
                "`{name}` became `{variable}` the wrong way"
            );
        }

        // 🧭 The verified identity is still what the script is told, and it
        // comes from the socket rather than from anything the client wrote.
        assert_eq!(environment["REMOTE_ADDR"], b"192.0.2.4");
    }

    /// 🧰 Header templates are resolved once before they become CGI variables.
    #[test]
    fn configured_upstream_headers_reach_the_shared_environment() {
        let mut request = RequestHeader::build(http::Method::GET, b"/index.php", None).unwrap();
        request.insert_header("host", "example.test").unwrap();
        let headers_up = BTreeMap::from([(
            "X-Request-Method".to_string(),
            "{http.request.method}".into(),
        )]);
        let variables = RequestVars::default();
        let prepared = prepare_request_header(
            &request,
            &headers_up,
            &BTreeMap::new(),
            &[],
            Some("192.0.2.4"),
            "https",
            &variables,
        )
        .unwrap();
        let environment = build_environment(
            EnvironmentInput {
                request: &prepared,
                remote_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4)),
                remote_port: Some(44321),
                verified_client_ip: None,
                scheme: "https",
                original_uri: "/index.php",
                request_vars: &variables,
            },
            &FastCgiTransportConfig::default(),
        )
        .unwrap();

        assert_eq!(environment["HTTP_X_REQUEST_METHOD"], b"GET");
    }

    /// 🛡️ A client naming a configured field in `Connection` must not suppress
    /// the `header_up` value that replaces its own.
    ///
    /// The environment is the place the deletion actually did damage: FastCGI
    /// turns each field into an `HTTP_*` variable, so losing one means the
    /// script never sees the secret the operator configured for it.
    #[test]
    fn a_client_connection_token_cannot_suppress_a_header_up_variable() {
        let mut request = RequestHeader::build(http::Method::GET, b"/index.php", None).unwrap();
        request.insert_header("host", "example.test").unwrap();
        request.insert_header("connection", "X-Api-Key").unwrap();
        request
            .insert_header("x-api-key", "client-supplied")
            .unwrap();
        let headers_up = BTreeMap::from([("X-Api-Key".to_string(), "server-secret".into())]);
        let variables = RequestVars::default();
        let prepared = prepare_request_header(
            &request,
            &headers_up,
            &BTreeMap::new(),
            &[],
            None,
            "http",
            &variables,
        )
        .unwrap();
        let environment = build_environment(
            EnvironmentInput {
                request: &prepared,
                remote_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4)),
                remote_port: Some(44321),
                verified_client_ip: None,
                scheme: "http",
                original_uri: "/index.php",
                request_vars: &variables,
            },
            &FastCgiTransportConfig::default(),
        )
        .unwrap();

        assert_eq!(
            environment["HTTP_X_API_KEY"], b"server-secret",
            "the configured value must replace the client's, not vanish with it"
        );
    }

    /// 🪚 Split matching must stop at a path segment boundary (EOF or `/`).
    #[test]
    fn split_position_requires_a_path_segment_boundary() {
        let splits = vec![".php".to_string()];
        assert_eq!(super::split_position("/admin.php", &splits), Some(10));
        assert_eq!(super::split_position("/admin.php/info", &splits), Some(10));
        assert_eq!(super::split_position("/admin.php.bak", &splits), None);
    }

    /// 🛡️ Operator `config.env` entries must override colliding client `HTTP_*` headers.
    #[test]
    fn operator_env_overrides_client_http_headers() {
        let mut request = RequestHeader::build(http::Method::GET, b"/index.php", None).unwrap();
        request.insert_header("host", "example.test").unwrap();
        request
            .insert_header("x-server-token", "client-spoof")
            .unwrap();
        request
            .insert_header("x-client-only", "kept-value")
            .unwrap();
        request
            .insert_header("proxy", "http://attacker.invalid")
            .unwrap();
        let config = FastCgiTransportConfig {
            root: Some("/srv/www".to_string()),
            env: BTreeMap::from([("HTTP_X_SERVER_TOKEN".to_string(), "operator-fixed".into())]),
            ..Default::default()
        };
        let environment = build_environment(
            EnvironmentInput {
                request: &request,
                remote_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4)),
                remote_port: Some(44321),
                verified_client_ip: None,
                scheme: "https",
                original_uri: "/index.php",
                request_vars: &RequestVars::default(),
            },
            &config,
        )
        .unwrap();

        assert_eq!(environment["HTTP_X_SERVER_TOKEN"], b"operator-fixed");
        assert_eq!(environment["HTTP_X_CLIENT_ONLY"], b"kept-value");
        assert!(!environment.contains_key("HTTP_PROXY"));
    }

    /// 🛑 Both downstream transports emit an explicit responder abort before teardown.
    #[tokio::test]
    async fn exchange_abort_writes_the_fastcgi_abort_record() {
        let (client_stream, mut responder_stream) = tokio::io::duplex(128);
        let stream: Box<dyn FastCgiStream> = Box::new(client_stream);
        let mut exchange = Exchange {
            client: pingclair_fastcgi::Client::new(stream, 1, None, None, false),
        };

        exchange.abort().await;
        let mut header = [0u8; 8];
        responder_stream.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], 1, "the record must use FastCGI version 1");
        assert_eq!(header[1], 2, "record type 2 is ABORT_REQUEST");
        assert_eq!(u16::from_be_bytes([header[2], header[3]]), 1);
        assert_eq!(u16::from_be_bytes([header[4], header[5]]), 0);
    }

    #[test]
    fn prepare_request_header_supports_wildcard_deletes_and_preserves_framing() {
        let mut request = RequestHeader::build("POST", b"/index.php", None).unwrap();
        request.insert_header("Host", "example.test").unwrap();
        request.insert_header("Content-Length", "4").unwrap();
        request
            .insert_header("Transfer-Encoding", "chunked")
            .unwrap();
        request.insert_header("X-Secret-One", "1").unwrap();
        request.insert_header("X-Tail-Secret", "2").unwrap();
        request.insert_header("X-Keep", "ok").unwrap();

        let prepared = prepare_request_header(
            &request,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &[
                "X-Secret-*".to_string(),
                "*-Secret".to_string(),
                "*".to_string(),
            ],
            None,
            "https",
            &RequestVars::default(),
        )
        .unwrap();

        assert!(prepared.headers.get("x-secret-one").is_none());
        assert!(prepared.headers.get("x-tail-secret").is_none());
        assert!(prepared.headers.get("x-keep").is_none());
        assert_eq!(prepared.headers.get("host").unwrap(), "example.test");
        assert_eq!(prepared.headers.get("content-length").unwrap(), "4");
        assert_eq!(
            prepared.headers.get("transfer-encoding").unwrap(),
            "chunked"
        );
    }
}
