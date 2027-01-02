// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔎 Configuration types and precompiled access-log templates for #363.
//!
//! `log { format transform … }` compiles once at configuration load into a flat
//! sequence of [`TemplatePart`] tokens so emitting an access-log line never
//! parses placeholder braces or evaluates dynamic expressions on the hot path.
//! `trace` carries bounded inspection settings with body capture off by default.

use serde::{Deserialize, Serialize};

/// 📏 Default body prefix capture limit (in bytes) when `trace { body }` omits a size.
pub const DEFAULT_TRACE_BODY_BYTES: usize = 1024;

/// 🛡️ Hard upper bound (64 KiB) on per-direction body prefix capture in `trace`.
pub const MAX_TRACE_BODY_BYTES: usize = 64 * 1024;

/// 🕒 Timestamp formatting options supported by `log { format transform { time_format … } }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LogTimeFormat {
    #[default]
    UnixSecondsFloat,
    UnixSeconds,
    UnixMilli,
    UnixNano,
    Wall,
    WallMilli,
    CommonLog,
    Iso8601,
    Rfc3339,
    Rfc3339Nano,
}

impl LogTimeFormat {
    /// 🕒 Parses a Pingclairfile `time_format` keyword.
    pub fn parse_keyword(value: &str) -> Result<Self, String> {
        match value.to_ascii_lowercase().as_str() {
            "unix_seconds_float" => Ok(Self::UnixSecondsFloat),
            "unix_seconds" => Ok(Self::UnixSeconds),
            "unix_milli" | "unix_milli_seconds" | "unix_ms" => Ok(Self::UnixMilli),
            "unix_nano" => Ok(Self::UnixNano),
            "wall" => Ok(Self::Wall),
            "wall_milli" | "wall_milli_seconds" | "wall_ms" => Ok(Self::WallMilli),
            "common_log" => Ok(Self::CommonLog),
            "iso8601" => Ok(Self::Iso8601),
            "rfc3339" => Ok(Self::Rfc3339),
            "rfc3339_nano" => Ok(Self::Rfc3339Nano),
            other => Err(format!(
                "unknown transform time_format `{other}` (expected unix_seconds_float, unix_seconds, unix_milli, unix_nano, wall, wall_milli, common_log, iso8601, rfc3339, or rfc3339_nano)"
            )),
        }
    }
}

/// 📝 Configuration for `log { format transform <template> { … } }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogTransformConfig {
    pub template: String,
    #[serde(default)]
    pub time_format: Option<LogTimeFormat>,
    #[serde(default)]
    pub time_local: bool,
}

/// 🚦 Minimum log severity emitted by a `trace` request/response inspector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TraceLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

impl TraceLevel {
    /// 🚦 Parses a Pingclairfile `trace` severity keyword.
    pub fn parse_keyword(value: &str) -> Result<Self, String> {
        match value.to_ascii_lowercase().as_str() {
            "trace" => Ok(Self::Trace),
            "debug" => Ok(Self::Debug),
            "info" => Ok(Self::Info),
            "warn" | "warning" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            other => Err(format!(
                "unknown trace level `{other}` (expected trace, debug, info, warn, or error)"
            )),
        }
    }

    /// 🏷️ Canonical lowercase name compatible with tracing `EnvFilter` directives.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

/// 🔬 Request/response inspector handler configuration (`trace` directive).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct TraceConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default)]
    pub level: TraceLevel,
    /// 📏 Maximum body prefix bytes captured per direction (`0` = disabled, off by default).
    #[serde(default)]
    pub body_bytes: usize,
}

/// 🔢 Parses a POSIX octal permission string such as `0644`, `644`, or `0o644`.
///
/// Rejects empty strings, repeated `0o` prefixes, signs, non-octal digits, and
/// values above `0o7777` so malformed permission bits fail closed instead of
/// falling back to platform defaults.
pub fn parse_octal_mode(value: &str) -> Option<u32> {
    let trimmed = value.trim();
    let digits = trimmed.strip_prefix("0o").unwrap_or(trimmed);
    if digits.is_empty() || !digits.bytes().all(|byte| (b'0'..=b'7').contains(&byte)) {
        return None;
    }
    u32::from_str_radix(digits, 8)
        .ok()
        .filter(|mode| *mode <= 0o7777)
}

/// 📁 Returns `true` when `value` is a valid `LogRotation::dir_mode` setting.
///
/// Accepts `inherit`, `from_file`, or any octal mode accepted by
/// [`parse_octal_mode`].
pub fn is_valid_log_dir_mode(value: &str) -> bool {
    matches!(value, "inherit" | "from_file") || parse_octal_mode(value).is_some()
}

/// 🔎 Canonical target parsed from one `format filter` `exclude_fields` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogFilterTarget {
    /// Top-level access-log field name (canonical spelling).
    Field(&'static str),
    /// Dynamic `log_append` field from `extra.<key>`.
    Extra(String),
    /// Lowercased request header name.
    RequestHeader(String),
    /// Lowercased response header name.
    ResponseHeader(String),
}

/// 🔎 Parses and validates a `format filter` field path at load time.
///
/// Supports both Caddy-style (`request>headers><Name>`, `resp_headers><Name>`,
/// `response>headers><Name>`) and Pingclair JSON-style
/// (`request_headers><Name>`, `response_headers><Name>`) header paths, plus
/// `extra.<key>` and standard top-level fields.
pub fn parse_log_filter_field(raw: &str) -> Result<LogFilterTarget, String> {
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return Err(format!(
            "invalid log filter field `{raw}`; field names must be non-empty and contain no whitespace"
        ));
    }

    let canonical = match raw {
        "ts" => Some("ts"),
        "request_id" => Some("request_id"),
        "method" | "request>method" => Some("method"),
        "host" | "request>host" => Some("host"),
        "path" | "uri" | "request>uri" => Some("path"),
        "status" => Some("status"),
        "bytes" | "size" | "bytes_sent" => Some("bytes"),
        "bytes_received" => Some("bytes_received"),
        "duration_ms" => Some("duration_ms"),
        "duration" | "session_time" => Some("duration"),
        "ttfb_ms" => Some("ttfb_ms"),
        "client_ip" | "remote_addr" | "request>client_ip" | "request>remote_ip" => {
            Some("client_ip")
        }
        "remote_port" | "request>remote_port" => Some("remote_port"),
        "route" => Some("route"),
        "upstream" | "upstream_addr" => Some("upstream"),
        "protocol" | "proto" | "request>proto" => Some("protocol"),
        "user_agent" => Some("user_agent"),
        "referer" => Some("referer"),
        "error" | "outcome" => Some("error"),
        "tls_version" | "request>tls>version" => Some("tls_version"),
        "tls_cipher" | "request>tls>cipher_suite" => Some("tls_cipher"),
        "listener" => Some("listener"),
        "upstream_bytes_received" => Some("upstream_bytes_received"),
        "upstream_bytes_sent" => Some("upstream_bytes_sent"),
        "upstream_connect_time" => Some("upstream_connect_time"),
        "request_headers" | "request>headers" => Some("request_headers"),
        "response_headers" | "resp_headers" | "response>headers" => Some("response_headers"),
        _ => None,
    };
    if let Some(field) = canonical {
        return Ok(LogFilterTarget::Field(field));
    }

    if let Some(rest) = raw
        .strip_prefix("request>headers>")
        .or_else(|| raw.strip_prefix("request_headers>"))
        .or_else(|| raw.strip_prefix("request_header."))
    {
        return parse_filter_header_name(rest, raw).map(LogFilterTarget::RequestHeader);
    }

    if let Some(rest) = raw
        .strip_prefix("resp_headers>")
        .or_else(|| raw.strip_prefix("response>headers>"))
        .or_else(|| raw.strip_prefix("response_headers>"))
        .or_else(|| raw.strip_prefix("response_header."))
    {
        return parse_filter_header_name(rest, raw).map(LogFilterTarget::ResponseHeader);
    }

    if let Some(key) = raw.strip_prefix("extra.") {
        if key.is_empty() || key.contains('>') {
            return Err(format!(
                "invalid extra field name `{key}` in log filter field `{raw}`"
            ));
        }
        return Ok(LogFilterTarget::Extra(key.to_string()));
    }

    Err(format!(
        "unknown or unsupported log filter field `{raw}`; supported forms include `request>headers><Name>`, `request_headers><Name>`, `request_header.<Name>`, `resp_headers><Name>`, `response>headers><Name>`, `response_headers><Name>`, `response_header.<Name>`, `extra.<key>`, and standard top-level fields (`ts`, `request_id`, `method`, `host`, `path`, `status`, `bytes`, `bytes_received`, `duration_ms`, `duration`, `ttfb_ms`, `client_ip`, `remote_port`, `route`, `upstream`, `protocol`, `user_agent`, `referer`, `error`, `tls_version`, `tls_cipher`, `listener`, `upstream_bytes_received`, `upstream_bytes_sent`, `upstream_connect_time`, `request_headers`, `response_headers`)"
    ))
}

fn parse_filter_header_name(raw: &str, full: &str) -> Result<String, String> {
    if raw.is_empty() || http::header::HeaderName::from_bytes(raw.as_bytes()).is_err() {
        return Err(format!(
            "invalid header name `{raw}` in log filter field `{full}`"
        ));
    }
    Ok(raw.to_ascii_lowercase())
}

/// 🧩 Fixed set of fields a precompiled `format transform` line may render.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateField {
    Ts,
    TsCommonLog,
    RequestId,
    ClientIp,
    RemotePort,
    Method,
    Host,
    Path,
    Protocol,
    Status,
    Bytes,
    BytesReceived,
    DurationMs,
    DurationSecs,
    TtfbMs,
    Route,
    Upstream,
    UserAgent,
    Referer,
    Error,
    TlsVersion,
    TlsCipher,
    RequestHeader(String),
    ResponseHeader(String),
    Extra(String),
}

impl TemplateField {
    /// 🔎 Canonical access-log field name for `format filter` exclusions.
    pub fn filter_key(&self) -> Option<&str> {
        match self {
            Self::Ts | Self::TsCommonLog => Some("ts"),
            Self::RequestId => Some("request_id"),
            Self::ClientIp => Some("client_ip"),
            Self::RemotePort => Some("remote_port"),
            Self::Method => Some("method"),
            Self::Host => Some("host"),
            Self::Path => Some("path"),
            Self::Protocol => Some("protocol"),
            Self::Status => Some("status"),
            Self::Bytes => Some("bytes"),
            Self::BytesReceived => Some("bytes_received"),
            Self::DurationMs => Some("duration_ms"),
            Self::DurationSecs => Some("duration"),
            Self::TtfbMs => Some("ttfb_ms"),
            Self::Route => Some("route"),
            Self::Upstream => Some("upstream"),
            Self::UserAgent => Some("user_agent"),
            Self::Referer => Some("referer"),
            Self::Error => Some("error"),
            Self::TlsVersion => Some("tls_version"),
            Self::TlsCipher => Some("tls_cipher"),
            Self::RequestHeader(_) => Some("request_headers"),
            Self::ResponseHeader(_) => Some("response_headers"),
            Self::Extra(key) => Some(key.as_str()),
        }
    }
}

/// 🧱 One precompiled token of a `format transform` template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplatePart {
    Literal(String),
    Field(TemplateField),
}

/// ⚡ Precompiled representation of `LogTransformConfig`.
///
/// Built once when the logger or validator loads a configuration so formatting
/// an access record walks a static slice without parsing `{...}` braces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledLogTemplate {
    parts: Vec<TemplatePart>,
    time_format: Option<LogTimeFormat>,
    time_local: bool,
    needs_tls: bool,
}

impl CompiledLogTemplate {
    /// ⚡ Parses and validates a transform template once at load time.
    pub fn compile(config: &LogTransformConfig) -> Result<Self, String> {
        let normalized = match config.template.trim() {
            "" => return Err("log format transform template must not be empty".to_string()),
            "COMMON_LOG" => "{common_log}",
            "COMBINED_LOG" => "{combined_log}",
            _ => config.template.as_str(),
        };

        let mut raw_parts = Vec::new();
        let bytes = normalized.as_bytes();
        let mut cursor = 0usize;
        let mut literal_brace_depth = 0usize;
        let mut escaped_open_braces = 0usize;
        let mut in_json_string = false;
        let mut literal = String::new();

        while cursor < bytes.len() {
            match bytes[cursor] {
                b'\\' if cursor + 1 < bytes.len() && bytes[cursor + 1] == b'\\' => {
                    literal.push_str("\\\\");
                    cursor += 2;
                }
                b'\\' if cursor + 1 < bytes.len() && matches!(bytes[cursor + 1], b'{' | b'}') => {
                    literal.push(bytes[cursor + 1] as char);
                    cursor += 2;
                }
                b'\\' if in_json_string && cursor + 1 < bytes.len() => {
                    literal.push('\\');
                    let ch = normalized[cursor + 1..]
                        .chars()
                        .next()
                        .expect("valid utf-8 char");
                    literal.push(ch);
                    cursor += 1 + ch.len_utf8();
                }
                b'"' if literal_brace_depth > 0 => {
                    in_json_string = !in_json_string;
                    literal.push('"');
                    cursor += 1;
                }
                b'{' => {
                    if cursor + 1 < bytes.len() && bytes[cursor + 1] == b'{' {
                        literal.push('{');
                        escaped_open_braces += 1;
                        cursor += 2;
                        continue;
                    }
                    let rest = &normalized[cursor + 1..];
                    // 🧩 Inside a literal JSON object value/key (outside strings),
                    // `{` followed by optional whitespace and `"` starts a nested
                    // JSON object rather than a placeholder.
                    if !in_json_string && rest.trim_start().starts_with('"') {
                        literal.push('{');
                        literal_brace_depth += 1;
                        cursor += 1;
                        continue;
                    }
                    // 🧩 Inside a literal JSON string, a `{` whose text before
                    // `}` contains whitespace or another `{` (or has no `}`) is
                    // literal string text rather than a placeholder.
                    let next_close = rest.find('}');
                    let next_open = rest.find('{');
                    if in_json_string {
                        let is_literal_in_string = match next_close {
                            None => true,
                            Some(rel_end) => {
                                next_open.is_some_and(|open| open < rel_end)
                                    || rest[..rel_end]
                                        .chars()
                                        .any(|ch| ch.is_whitespace() || ch == '"')
                            }
                        };
                        if is_literal_in_string {
                            literal.push('{');
                            cursor += 1;
                            continue;
                        }
                    }
                    let Some(rel_end) = next_close else {
                        return Err(
                            "log format transform template contains an unclosed `{`".to_string()
                        );
                    };
                    let token = &rest[..rel_end];
                    if token.contains('{') {
                        return Err(format!(
                            "nested `{{` is not allowed inside placeholder `{{{token}}}`"
                        ));
                    }
                    if !literal.is_empty() {
                        raw_parts.push(TemplatePart::Literal(std::mem::take(&mut literal)));
                    }
                    push_token_parts(token, &mut raw_parts)?;
                    cursor += 1 + rel_end + 1;
                }
                b'}' => {
                    // 🧩 Inside a JSON string, a lone `}` is literal text and
                    // does not close the enclosing JSON object.
                    if in_json_string {
                        literal.push('}');
                        cursor += 1;
                        continue;
                    }
                    // 🧩 Close an open literal JSON object before checking `}}`
                    // escapes so nested objects ending in `}}` close both levels.
                    if literal_brace_depth > 0 {
                        literal.push('}');
                        literal_brace_depth -= 1;
                        cursor += 1;
                        continue;
                    }
                    if escaped_open_braces > 0
                        && cursor + 1 < bytes.len()
                        && bytes[cursor + 1] == b'}'
                    {
                        literal.push('}');
                        escaped_open_braces -= 1;
                        cursor += 2;
                        continue;
                    }
                    return Err(
                        "log format transform template contains an unmatched `}`".to_string()
                    );
                }
                _ => {
                    let ch = normalized[cursor..]
                        .chars()
                        .next()
                        .expect("valid utf-8 char");
                    literal.push(ch);
                    cursor += ch.len_utf8();
                }
            }
        }

        if literal_brace_depth > 0 {
            return Err("log format transform template contains an unclosed `{`".to_string());
        }

        if !literal.is_empty() {
            raw_parts.push(TemplatePart::Literal(literal));
        }

        // 🧹 Coalesce adjacent literals produced around preset expansions so
        // per-line rendering executes as few pushes as possible.
        let mut parts: Vec<TemplatePart> = Vec::with_capacity(raw_parts.len());
        let mut needs_tls = false;
        for part in raw_parts {
            match part {
                TemplatePart::Literal(text) => {
                    if text.is_empty() {
                        continue;
                    }
                    if let Some(TemplatePart::Literal(prev)) = parts.last_mut() {
                        prev.push_str(&text);
                    } else {
                        parts.push(TemplatePart::Literal(text));
                    }
                }
                TemplatePart::Field(field) => {
                    if matches!(field, TemplateField::TlsVersion | TemplateField::TlsCipher) {
                        needs_tls = true;
                    }
                    parts.push(TemplatePart::Field(field));
                }
            }
        }

        Ok(Self {
            parts,
            time_format: config.time_format,
            time_local: config.time_local,
            needs_tls,
        })
    }

    pub fn parts(&self) -> &[TemplatePart] {
        &self.parts
    }

    pub fn time_format(&self, common_log_default: bool) -> LogTimeFormat {
        self.time_format.unwrap_or(if common_log_default {
            LogTimeFormat::CommonLog
        } else {
            LogTimeFormat::UnixSecondsFloat
        })
    }

    pub fn time_local(&self) -> bool {
        self.time_local
    }

    pub fn needs_tls(&self) -> bool {
        self.needs_tls
    }
}

fn push_common_log_parts(out: &mut Vec<TemplatePart>) {
    out.push(TemplatePart::Field(TemplateField::ClientIp));
    out.push(TemplatePart::Literal(" - - [".to_string()));
    out.push(TemplatePart::Field(TemplateField::TsCommonLog));
    out.push(TemplatePart::Literal("] \"".to_string()));
    out.push(TemplatePart::Field(TemplateField::Method));
    out.push(TemplatePart::Literal(" ".to_string()));
    out.push(TemplatePart::Field(TemplateField::Path));
    out.push(TemplatePart::Literal(" ".to_string()));
    out.push(TemplatePart::Field(TemplateField::Protocol));
    out.push(TemplatePart::Literal("\" ".to_string()));
    out.push(TemplatePart::Field(TemplateField::Status));
    out.push(TemplatePart::Literal(" ".to_string()));
    out.push(TemplatePart::Field(TemplateField::Bytes));
}

fn push_token_parts(token: &str, out: &mut Vec<TemplatePart>) -> Result<(), String> {
    if token.is_empty() {
        return Err("empty `{}` placeholder is not valid in log format transform".to_string());
    }
    match token {
        "common_log" => {
            push_common_log_parts(out);
            return Ok(());
        }
        "combined_log" => {
            push_common_log_parts(out);
            out.push(TemplatePart::Literal(" \"".to_string()));
            out.push(TemplatePart::Field(TemplateField::Referer));
            out.push(TemplatePart::Literal("\" \"".to_string()));
            out.push(TemplatePart::Field(TemplateField::UserAgent));
            out.push(TemplatePart::Literal("\"".to_string()));
            return Ok(());
        }
        "ts" => {
            out.push(TemplatePart::Field(TemplateField::Ts));
            return Ok(());
        }
        "ts_common_log" => {
            out.push(TemplatePart::Field(TemplateField::TsCommonLog));
            return Ok(());
        }
        "request_id" => {
            out.push(TemplatePart::Field(TemplateField::RequestId));
            return Ok(());
        }
        "client_ip" | "remote_addr" | "request>client_ip" | "request>remote_ip" => {
            out.push(TemplatePart::Field(TemplateField::ClientIp));
            return Ok(());
        }
        "remote_port" | "request>remote_port" => {
            out.push(TemplatePart::Field(TemplateField::RemotePort));
            return Ok(());
        }
        "method" | "request>method" => {
            out.push(TemplatePart::Field(TemplateField::Method));
            return Ok(());
        }
        "host" | "request>host" => {
            out.push(TemplatePart::Field(TemplateField::Host));
            return Ok(());
        }
        "path" | "uri" | "request>uri" => {
            out.push(TemplatePart::Field(TemplateField::Path));
            return Ok(());
        }
        "protocol" | "proto" | "request>proto" => {
            out.push(TemplatePart::Field(TemplateField::Protocol));
            return Ok(());
        }
        "status" => {
            out.push(TemplatePart::Field(TemplateField::Status));
            return Ok(());
        }
        "bytes" | "size" | "bytes_sent" => {
            out.push(TemplatePart::Field(TemplateField::Bytes));
            return Ok(());
        }
        "bytes_received" => {
            out.push(TemplatePart::Field(TemplateField::BytesReceived));
            return Ok(());
        }
        "duration_ms" => {
            out.push(TemplatePart::Field(TemplateField::DurationMs));
            return Ok(());
        }
        "duration" | "session_time" => {
            out.push(TemplatePart::Field(TemplateField::DurationSecs));
            return Ok(());
        }
        "ttfb_ms" => {
            out.push(TemplatePart::Field(TemplateField::TtfbMs));
            return Ok(());
        }
        "route" => {
            out.push(TemplatePart::Field(TemplateField::Route));
            return Ok(());
        }
        "upstream" | "upstream_addr" => {
            out.push(TemplatePart::Field(TemplateField::Upstream));
            return Ok(());
        }
        "user_agent" => {
            out.push(TemplatePart::Field(TemplateField::UserAgent));
            return Ok(());
        }
        "referer" => {
            out.push(TemplatePart::Field(TemplateField::Referer));
            return Ok(());
        }
        "error" | "outcome" => {
            out.push(TemplatePart::Field(TemplateField::Error));
            return Ok(());
        }
        "tls_version" | "request>tls>version" => {
            out.push(TemplatePart::Field(TemplateField::TlsVersion));
            return Ok(());
        }
        "tls_cipher" | "request>tls>cipher_suite" => {
            out.push(TemplatePart::Field(TemplateField::TlsCipher));
            return Ok(());
        }
        _ => {}
    }

    if let Some(rest) = token
        .strip_prefix("request>headers>")
        .or_else(|| token.strip_prefix("request_header."))
    {
        let header = parse_header_name(rest, token)?;
        out.push(TemplatePart::Field(TemplateField::RequestHeader(header)));
        return Ok(());
    }

    if let Some(rest) = token
        .strip_prefix("resp_headers>")
        .or_else(|| token.strip_prefix("response>headers>"))
        .or_else(|| token.strip_prefix("response_header."))
    {
        let header = parse_header_name(rest, token)?;
        out.push(TemplatePart::Field(TemplateField::ResponseHeader(header)));
        return Ok(());
    }

    if let Some(key) = token.strip_prefix("extra.") {
        if key.is_empty() {
            return Err(format!(
                "empty extra field name in placeholder `{{{token}}}`"
            ));
        }
        out.push(TemplatePart::Field(TemplateField::Extra(key.to_string())));
        return Ok(());
    }

    Err(format!(
        "unknown log transform placeholder `{{{token}}}`; supported fields include common_log, combined_log, ts, request_id, client_ip, remote_port, method, host, path, uri, protocol, status, bytes, duration_ms, duration, ttfb_ms, route, upstream, user_agent, referer, error, tls_version, tls_cipher, request>headers><Name>[>[0]|>0], resp_headers><Name>[>[0]|>0], and extra.<key>"
    ))
}

fn parse_header_name(raw: &str, full_token: &str) -> Result<String, String> {
    let trimmed = raw
        .strip_suffix(">[0]")
        .or_else(|| raw.strip_suffix(">0"))
        .unwrap_or(raw);
    if trimmed.is_empty()
        || trimmed.contains('>')
        || http::header::HeaderName::from_bytes(trimmed.as_bytes()).is_err()
    {
        return Err(format!(
            "invalid header name `{raw}` in log transform placeholder `{{{full_token}}}`; expected `<Name>`, `<Name>>0`, or `<Name>>[0]`"
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_shorthands_compile_to_apache_lines() {
        let common = CompiledLogTemplate::compile(&LogTransformConfig {
            template: "COMMON_LOG".to_string(),
            time_format: None,
            time_local: false,
        })
        .expect("COMMON_LOG compiles");
        assert!(
            common
                .parts()
                .contains(&TemplatePart::Field(TemplateField::TsCommonLog))
        );
        assert!(!common.needs_tls());

        let combined = CompiledLogTemplate::compile(&LogTransformConfig {
            template: "{combined_log}".to_string(),
            time_format: Some(LogTimeFormat::Iso8601),
            time_local: true,
        })
        .expect("{combined_log} compiles");
        assert!(
            combined
                .parts()
                .contains(&TemplatePart::Field(TemplateField::Referer))
        );
        assert!(
            combined
                .parts()
                .contains(&TemplatePart::Field(TemplateField::UserAgent))
        );
        assert_eq!(combined.time_format(false), LogTimeFormat::Iso8601);
        assert!(combined.time_local());
    }

    #[test]
    fn header_and_tls_tokens_compile_and_reject_typos() {
        let compiled = CompiledLogTemplate::compile(&LogTransformConfig {
            template: "{ts} {request>headers>Authorization>[0]} {resp_headers>X-Cache>[0]} {request>tls>version} {extra.trace_id} {{literal}}".to_string(),
            time_format: None,
            time_local: false,
        })
        .expect("template compiles");
        assert!(compiled.needs_tls());
        assert!(
            compiled
                .parts()
                .contains(&TemplatePart::Field(TemplateField::RequestHeader(
                    "authorization".to_string()
                )))
        );
        assert!(
            compiled
                .parts()
                .contains(&TemplatePart::Field(TemplateField::ResponseHeader(
                    "x-cache".to_string()
                )))
        );
        assert!(
            compiled
                .parts()
                .contains(&TemplatePart::Field(TemplateField::Extra(
                    "trace_id".to_string()
                )))
        );
        assert!(
            compiled
                .parts()
                .contains(&TemplatePart::Literal(" {literal}".to_string()))
        );

        for invalid in [
            "",
            "{unknown_field}",
            "{unclosed",
            "trailing}",
            "{}",
            "{request>headers>}",
            "{extra.}",
        ] {
            let err = CompiledLogTemplate::compile(&LogTransformConfig {
                template: invalid.to_string(),
                time_format: None,
                time_local: false,
            })
            .expect_err("invalid template must be refused");
            assert!(!err.is_empty());
        }
    }

    #[test]
    fn trace_config_defaults_and_roundtrips() {
        let cfg = TraceConfig::default();
        assert_eq!(cfg.level, TraceLevel::Info);
        assert_eq!(cfg.body_bytes, 0);
        assert!(cfg.tag.is_none());
        let json = serde_json::to_string(&cfg).expect("serialize");
        let parsed: TraceConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, cfg);
        assert_eq!(DEFAULT_TRACE_BODY_BYTES, 1024);
        assert_eq!(MAX_TRACE_BODY_BYTES, 65536);
    }

    #[test]
    fn parse_log_filter_field_accepts_aliases_and_refuses_unknown_paths() {
        assert_eq!(
            parse_log_filter_field("request>headers>Cf-Access-Jwt-Assertion").unwrap(),
            LogFilterTarget::RequestHeader("cf-access-jwt-assertion".to_string())
        );
        assert_eq!(
            parse_log_filter_field("request_headers>Authorization").unwrap(),
            LogFilterTarget::RequestHeader("authorization".to_string())
        );
        assert_eq!(
            parse_log_filter_field("request_header.X-Trace-Id").unwrap(),
            LogFilterTarget::RequestHeader("x-trace-id".to_string())
        );
        assert_eq!(
            parse_log_filter_field("response_headers>Set-Cookie").unwrap(),
            LogFilterTarget::ResponseHeader("set-cookie".to_string())
        );
        assert_eq!(
            parse_log_filter_field("resp_headers>X-Cache").unwrap(),
            LogFilterTarget::ResponseHeader("x-cache".to_string())
        );
        assert_eq!(
            parse_log_filter_field("response>headers>Server").unwrap(),
            LogFilterTarget::ResponseHeader("server".to_string())
        );
        assert_eq!(
            parse_log_filter_field("request>remote_ip").unwrap(),
            LogFilterTarget::Field("client_ip")
        );
        assert_eq!(
            parse_log_filter_field("request>headers").unwrap(),
            LogFilterTarget::Field("request_headers")
        );
        assert_eq!(
            parse_log_filter_field("resp_headers").unwrap(),
            LogFilterTarget::Field("response_headers")
        );
        assert_eq!(
            parse_log_filter_field("extra.tenant").unwrap(),
            LogFilterTarget::Extra("tenant".to_string())
        );
        assert_eq!(
            parse_log_filter_field("upstream_connect_time").unwrap(),
            LogFilterTarget::Field("upstream_connect_time")
        );
        assert_eq!(
            parse_log_filter_field("listener").unwrap(),
            LogFilterTarget::Field("listener")
        );

        for invalid in [
            "",
            "request headers>Authorization",
            "request>headers>",
            "request>headers>Bad>Name",
            "response_headers>Bad Header",
            "extra.",
            "extra.a>b",
            "request>nonexistent",
            "unknown_field",
        ] {
            let err =
                parse_log_filter_field(invalid).expect_err(&format!("{invalid:?} must be refused"));
            assert!(!err.is_empty());
        }
    }

    #[test]
    fn json_braces_and_zero_indexed_header_suffix_compile() {
        let compiled = CompiledLogTemplate::compile(&LogTransformConfig {
            template: r#"{"ts":"{ts}","nested":{"status":{status},"referer":"{request>headers>Referer>0}","cache":"{resp_headers>X-Cache>0}"}}"#.to_string(),
            time_format: Some(LogTimeFormat::Rfc3339Nano),
            time_local: false,
        })
        .expect("JSON template must compile");
        assert!(
            compiled
                .parts()
                .contains(&TemplatePart::Literal(r#"{"ts":""#.to_string()))
        );
        assert!(
            compiled
                .parts()
                .contains(&TemplatePart::Field(TemplateField::RequestHeader(
                    "referer".to_string()
                )))
        );
        assert!(
            compiled
                .parts()
                .contains(&TemplatePart::Field(TemplateField::ResponseHeader(
                    "x-cache".to_string()
                )))
        );

        let escaped = CompiledLogTemplate::compile(&LogTransformConfig {
            template: r#"\{status\} {status}"#.to_string(),
            time_format: None,
            time_local: false,
        })
        .expect("escaped braces must compile");
        assert_eq!(
            escaped.parts(),
            &[
                TemplatePart::Literal("{status} ".to_string()),
                TemplatePart::Field(TemplateField::Status),
            ]
        );

        let backslash_and_string_braces = CompiledLogTemplate::compile(&LogTransformConfig {
            template: r#"{"msg":"hello } { world","path":"\\{status}","auth":"{request>headers>Authorization>0}"}"#.to_string(),
            time_format: None,
            time_local: false,
        })
        .expect("escaped backslash and string braces must compile");
        assert!(
            backslash_and_string_braces
                .parts()
                .contains(&TemplatePart::Field(TemplateField::Status))
        );
        assert!(
            backslash_and_string_braces
                .parts()
                .contains(&TemplatePart::Field(TemplateField::RequestHeader(
                    "authorization".to_string()
                )))
        );

        for invalid in [
            r#"{"ts":"{ts}""#,
            r#"{"ts":"{ts}"}}"#,
            r#"{"a":1}}}"#,
            r#"{request>headers>Referer>1}"#,
            r#"{request>headers>Referer>0>0}"#,
            r#"{request>headers>Bad@Header>0}"#,
            r#"{"unknown":"{not_a_field}"}"#,
            r#"{unknown field}"#,
            r#"{foo:bar}"#,
            r#"{"status":{status:invalid}}"#,
            r#"{"empty":{}}"#,
        ] {
            let err = CompiledLogTemplate::compile(&LogTransformConfig {
                template: invalid.to_string(),
                time_format: None,
                time_local: false,
            })
            .expect_err(&format!("{invalid:?} must be refused"));
            assert!(!err.is_empty());
        }
    }

    #[test]
    fn parse_octal_mode_and_dir_mode_validate_strictly() {
        assert_eq!(parse_octal_mode("0644"), Some(0o644));
        assert_eq!(parse_octal_mode("644"), Some(0o644));
        assert_eq!(parse_octal_mode("0o640"), Some(0o640));
        assert_eq!(parse_octal_mode(" 0600 "), Some(0o600));
        assert_eq!(parse_octal_mode("0000"), Some(0));
        assert_eq!(parse_octal_mode("7777"), Some(0o7777));

        for invalid in [
            "",
            "   ",
            "0o",
            "0o0o644",
            "+644",
            "-644",
            "0844",
            "0999",
            "10000",
            "0o10000",
            "0O644",
            "rwx",
            "from_file",
            "inherit",
        ] {
            assert_eq!(parse_octal_mode(invalid), None, "must reject {invalid:?}");
        }

        assert!(is_valid_log_dir_mode("inherit"));
        assert!(is_valid_log_dir_mode("from_file"));
        assert!(is_valid_log_dir_mode("0755"));
        assert!(is_valid_log_dir_mode("0o750"));
        for invalid in ["", "bogus", "0844", "+755", "0o0o755", "10000"] {
            assert!(
                !is_valid_log_dir_mode(invalid),
                "must reject dir_mode {invalid:?}"
            );
        }
    }
}
