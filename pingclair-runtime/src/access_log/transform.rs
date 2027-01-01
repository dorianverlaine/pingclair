// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 📝 Precompiled `format transform` encoder for HTTP and L4 access logs (#363).
//!
//! Templates are parsed once into static [`TemplatePart`] tokens when the
//! logger is constructed. Each emitted line walks those tokens directly with a
//! pooled buffer, escaping control bytes and enforcing sensitive-header and
//! query redaction.

use super::{AccessEntry, AccessLogger, Millis, StreamEntry};
use pingclair_core::config::{CompiledLogTemplate, LogTimeFormat, TemplateField, TemplatePart};
use std::fmt::Write as _;

impl AccessLogger {
    fn is_template_field_excluded(&self, field: &TemplateField) -> bool {
        match field {
            TemplateField::Extra(key) => self.is_extra_excluded(key),
            TemplateField::UserAgent => {
                !self.included("user_agent") || self.is_request_header_excluded("user-agent")
            }
            TemplateField::Referer => {
                !self.included("referer") || self.is_request_header_excluded("referer")
            }
            TemplateField::RequestHeader(name) => {
                !self.included("request_headers") || self.is_request_header_excluded(name)
            }
            TemplateField::ResponseHeader(name) => {
                !self.included("response_headers") || self.is_response_header_excluded(name)
            }
            _ => field.filter_key().is_some_and(|key| !self.included(key)),
        }
    }

    /// 📝 Writes one HTTP access record using a precompiled `transform` template.
    pub(super) fn format_transform(
        &self,
        entry: &AccessEntry<'_>,
        template: &CompiledLogTemplate,
    ) -> String {
        let mut out = self.writer.take_buffer(256);
        for part in template.parts() {
            match part {
                TemplatePart::Literal(text) => out.push_str(text),
                TemplatePart::Field(field) => {
                    if self.is_template_field_excluded(field) {
                        out.push('-');
                        continue;
                    }
                    write_http_field(&mut out, entry, template, field);
                }
            }
        }
        out
    }

    /// 🔌 Writes one L4 stream record using a precompiled `transform` template.
    pub(super) fn format_stream_transform(
        &self,
        entry: &StreamEntry<'_>,
        template: &CompiledLogTemplate,
    ) -> String {
        let mut out = self.writer.take_buffer(256);
        for part in template.parts() {
            match part {
                TemplatePart::Literal(text) => out.push_str(text),
                TemplatePart::Field(field) => {
                    if self.is_template_field_excluded(field) {
                        out.push('-');
                        continue;
                    }
                    write_stream_field(&mut out, entry, template, field);
                }
            }
        }
        out
    }
}

fn write_http_field(
    out: &mut String,
    entry: &AccessEntry<'_>,
    template: &CompiledLogTemplate,
    field: &TemplateField,
) {
    match field {
        TemplateField::Ts => {
            write_timestamp(
                out,
                entry.started_unix,
                template.time_format(false),
                template.time_local(),
            );
        }
        TemplateField::TsCommonLog => {
            write_timestamp(
                out,
                entry.started_unix,
                template.time_format(true),
                template.time_local(),
            );
        }
        TemplateField::RequestId => escape_transform_str(out, non_empty_or_dash(entry.request_id)),
        TemplateField::ClientIp => {
            let _ = write!(out, "{}", entry.client_ip.to_canonical());
        }
        TemplateField::RemotePort => out.push('-'),
        TemplateField::Method => escape_transform_str(out, non_empty_or_dash(entry.method)),
        TemplateField::Host => escape_transform_str(out, non_empty_or_dash(entry.host)),
        TemplateField::Path => {
            let redacted = crate::redaction::redact_target(non_empty_or_dash(entry.path));
            escape_transform_str(out, redacted.as_ref());
        }
        TemplateField::Protocol => escape_transform_str(out, non_empty_or_dash(entry.protocol)),
        TemplateField::Status => {
            let _ = write!(out, "{}", entry.status);
        }
        TemplateField::Bytes => {
            let _ = write!(out, "{}", entry.bytes);
        }
        TemplateField::BytesReceived => out.push('0'),
        TemplateField::DurationMs => {
            let _ = write!(out, "{}", Millis(entry.duration_ms));
        }
        TemplateField::DurationSecs => {
            let _ = write!(out, "{:.6}", (entry.duration_ms.max(0.0)) / 1000.0);
        }
        TemplateField::TtfbMs => match entry.ttfb_ms {
            Some(ttfb) => {
                let _ = write!(out, "{}", Millis(ttfb));
            }
            None => out.push('-'),
        },
        TemplateField::Route => match entry.route {
            Some(route) => escape_transform_str(out, route),
            None => out.push('-'),
        },
        TemplateField::Upstream => match entry.upstream {
            Some(upstream) => escape_transform_display(out, upstream),
            None => out.push('-'),
        },
        TemplateField::UserAgent => escape_transform_str(out, non_empty_or_dash(entry.user_agent)),
        TemplateField::Referer => {
            let redacted = crate::redaction::redact_referer(non_empty_or_dash(entry.referer));
            escape_transform_str(out, redacted.as_ref());
        }
        TemplateField::Error => match entry.error {
            Some(err) => escape_transform_str(out, err),
            None => out.push('-'),
        },
        TemplateField::TlsVersion => match entry.tls_version {
            Some(version) => escape_transform_str(out, version),
            None => out.push('-'),
        },
        TemplateField::TlsCipher => match entry.tls_cipher {
            Some(cipher) => escape_transform_str(out, cipher),
            None => out.push('-'),
        },
        TemplateField::RequestHeader(name) => {
            if let Some(headers) = entry.request_headers {
                write_header_value(out, headers.0, name);
            } else if name == "user-agent" {
                escape_transform_str(out, non_empty_or_dash(entry.user_agent));
            } else if name == "referer" {
                let redacted = crate::redaction::redact_referer(non_empty_or_dash(entry.referer));
                escape_transform_str(out, redacted.as_ref());
            } else {
                out.push('-');
            }
        }
        TemplateField::ResponseHeader(name) => match entry.response_headers {
            Some(headers) => write_header_value(out, headers.0, name),
            None => out.push('-'),
        },
        TemplateField::Extra(key) => match entry.extra.iter().rfind(|(name, _)| name == key) {
            Some((_, value)) => escape_transform_str(out, value),
            None => out.push('-'),
        },
    }
}

fn write_stream_field(
    out: &mut String,
    entry: &StreamEntry<'_>,
    template: &CompiledLogTemplate,
    field: &TemplateField,
) {
    match field {
        TemplateField::Ts => {
            write_timestamp(
                out,
                entry.started_unix,
                template.time_format(false),
                template.time_local(),
            );
        }
        TemplateField::TsCommonLog => {
            write_timestamp(
                out,
                entry.started_unix,
                template.time_format(true),
                template.time_local(),
            );
        }
        TemplateField::ClientIp => {
            let _ = write!(out, "{}", entry.remote.ip().to_canonical());
        }
        TemplateField::RemotePort => {
            let _ = write!(out, "{}", entry.remote.port());
        }
        TemplateField::Protocol => escape_transform_str(out, entry.protocol),
        TemplateField::Host => escape_transform_str(out, entry.listener),
        TemplateField::Status => {
            let _ = write!(out, "{}", entry.status);
        }
        TemplateField::Bytes => {
            let _ = write!(out, "{}", entry.bytes_sent);
        }
        TemplateField::BytesReceived => {
            let _ = write!(out, "{}", entry.bytes_received);
        }
        TemplateField::DurationMs => {
            let _ = write!(out, "{}", Millis(entry.session_time.as_secs_f64() * 1000.0));
        }
        TemplateField::DurationSecs => {
            let _ = write!(out, "{:.3}", entry.session_time.as_secs_f64());
        }
        TemplateField::Route => match entry.route {
            Some(route) => {
                let _ = write!(out, "{}", route + 1);
            }
            None => out.push('-'),
        },
        TemplateField::Upstream => match entry.upstream {
            Some(upstream) => {
                let _ = write!(out, "{upstream}");
            }
            None => out.push('-'),
        },
        TemplateField::Error => escape_transform_str(out, entry.outcome),
        TemplateField::RequestId
        | TemplateField::Method
        | TemplateField::Path
        | TemplateField::TtfbMs
        | TemplateField::UserAgent
        | TemplateField::Referer
        | TemplateField::TlsVersion
        | TemplateField::TlsCipher
        | TemplateField::RequestHeader(_)
        | TemplateField::ResponseHeader(_)
        | TemplateField::Extra(_) => out.push('-'),
    }
}

fn write_header_value(out: &mut String, headers: &http::HeaderMap, name: &str) {
    let Some(value) = headers.get(name) else {
        out.push('-');
        return;
    };
    if crate::redaction::is_sensitive_header(name) {
        out.push_str(crate::redaction::REDACTED);
        return;
    }
    let raw = value.to_str().unwrap_or("<binary>");
    if name == "referer" {
        let redacted = crate::redaction::redact_referer(raw);
        escape_transform_str(out, redacted.as_ref());
    } else {
        escape_transform_str(out, raw);
    }
}

fn non_empty_or_dash(value: &str) -> &str {
    if value.is_empty() { "-" } else { value }
}

fn write_timestamp(out: &mut String, started_unix: f64, format: LogTimeFormat, local: bool) {
    if format == LogTimeFormat::UnixSecondsFloat {
        let _ = write!(out, "{started_unix}");
        return;
    }

    let clamped = started_unix.max(0.0);
    let whole_secs = clamped.trunc() as i64;
    let nanos = (clamped.fract() * 1_000_000_000.0).round() as u32;
    let (secs, nanos) = if nanos >= 1_000_000_000 {
        (whole_secs + 1, nanos - 1_000_000_000)
    } else {
        (whole_secs, nanos)
    };
    let dt_utc =
        chrono::DateTime::from_timestamp(secs, nanos).unwrap_or(chrono::DateTime::UNIX_EPOCH);

    match format {
        LogTimeFormat::UnixSecondsFloat => unreachable!("handled above"),
        LogTimeFormat::UnixSeconds => {
            let _ = write!(out, "{}", dt_utc.timestamp());
        }
        LogTimeFormat::UnixMilli => {
            let _ = write!(out, "{}", dt_utc.timestamp_millis());
        }
        LogTimeFormat::UnixNano => {
            let nanos_total = dt_utc
                .timestamp_nanos_opt()
                .unwrap_or_else(|| dt_utc.timestamp_millis().saturating_mul(1_000_000));
            let _ = write!(out, "{nanos_total}");
        }
        LogTimeFormat::Wall => {
            if local {
                let _ = write!(
                    out,
                    "{}",
                    dt_utc
                        .with_timezone(&chrono::Local)
                        .format("%Y/%m/%d %H:%M:%S")
                );
            } else {
                let _ = write!(out, "{}", dt_utc.format("%Y/%m/%d %H:%M:%S"));
            }
        }
        LogTimeFormat::WallMilli => {
            if local {
                let _ = write!(
                    out,
                    "{}",
                    dt_utc
                        .with_timezone(&chrono::Local)
                        .format("%Y/%m/%d %H:%M:%S%.3f")
                );
            } else {
                let _ = write!(out, "{}", dt_utc.format("%Y/%m/%d %H:%M:%S%.3f"));
            }
        }
        LogTimeFormat::CommonLog => {
            if local {
                let _ = write!(
                    out,
                    "{}",
                    dt_utc
                        .with_timezone(&chrono::Local)
                        .format("%d/%b/%Y:%H:%M:%S %z")
                );
            } else {
                let _ = write!(out, "{}", dt_utc.format("%d/%b/%Y:%H:%M:%S %z"));
            }
        }
        LogTimeFormat::Iso8601 => {
            if local {
                let _ = write!(
                    out,
                    "{}",
                    dt_utc
                        .with_timezone(&chrono::Local)
                        .format("%Y-%m-%dT%H:%M:%S%.3f%z")
                );
            } else {
                let _ = write!(out, "{}", dt_utc.format("%Y-%m-%dT%H:%M:%S%.3f%z"));
            }
        }
        LogTimeFormat::Rfc3339 => {
            if local {
                let _ = write!(
                    out,
                    "{}",
                    dt_utc
                        .with_timezone(&chrono::Local)
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, false)
                );
            } else {
                let _ = write!(
                    out,
                    "{}",
                    dt_utc.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                );
            }
        }
        LogTimeFormat::Rfc3339Nano => {
            if local {
                let _ = write!(
                    out,
                    "{}",
                    dt_utc
                        .with_timezone(&chrono::Local)
                        .to_rfc3339_opts(chrono::SecondsFormat::Nanos, false)
                );
            } else {
                let _ = write!(
                    out,
                    "{}",
                    dt_utc.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
                );
            }
        }
    }
}

/// 🛡️ Escapes control bytes, backslashes, and quotes on interpolated log values
/// so attacker-controlled URIs or headers cannot inject forged log records.
fn escape_transform_str(out: &mut String, value: &str) {
    let bytes = value.as_bytes();
    let mut start = 0usize;
    for (index, byte) in bytes.iter().copied().enumerate() {
        let replacement = match byte {
            b'"' => Some("\\\""),
            b'\\' => Some("\\\\"),
            b'\n' => Some("\\n"),
            b'\r' => Some("\\r"),
            b'\t' => Some("\\t"),
            0x00..=0x1f | 0x7f => Some(""),
            _ => None,
        };
        let Some(replacement) = replacement else {
            continue;
        };
        out.push_str(&value[start..index]);
        if replacement.is_empty() {
            let _ = write!(out, "\\u{byte:04x}");
        } else {
            out.push_str(replacement);
        }
        start = index + 1;
    }
    out.push_str(&value[start..]);
}

struct TransformEscapeWriter<'a>(&'a mut String);

impl std::fmt::Write for TransformEscapeWriter<'_> {
    fn write_str(&mut self, value: &str) -> std::fmt::Result {
        escape_transform_str(self.0, value);
        Ok(())
    }
}

fn escape_transform_display(out: &mut String, value: impl std::fmt::Display) {
    let mut writer = TransformEscapeWriter(out);
    let _ = write!(writer, "{value}");
}

#[cfg(test)]
mod tests {
    use super::super::{LogHeaders, tests as log_tests};
    use super::*;
    use pingclair_core::config::{LogFormat, LogTransformConfig};

    fn transform_logger(template: &str, time_format: Option<LogTimeFormat>) -> AccessLogger {
        let cfg = LogTransformConfig {
            template: template.to_string(),
            time_format,
            time_local: false,
        };
        let mut logger = log_tests::logger(LogFormat::Transform(cfg.clone()), Vec::new());
        logger.compiled_transform = Some(CompiledLogTemplate::compile(&cfg).expect("compile"));
        logger
    }

    #[test]
    fn common_and_combined_log_reproduce_apache_fixtures() {
        let mut e = log_tests::entry();
        // 🕰️ 1758600000.0 = 2025-09-23T04:00:00Z
        e.started_unix = 1_758_600_000.0;
        e.referer = "https://docs.example.com/?token=secret";

        let common_logger = transform_logger("{common_log}", None);
        let common =
            common_logger.format_transform(&e, common_logger.compiled_transform.as_ref().unwrap());
        assert_eq!(
            common,
            "203.0.113.9 - - [23/Sep/2025:04:00:00 +0000] \"GET /api/users HTTP/1.1\" 200 1234"
        );

        let combined_logger = transform_logger("{combined_log}", None);
        let combined = combined_logger
            .format_transform(&e, combined_logger.compiled_transform.as_ref().unwrap());
        assert_eq!(
            combined,
            "203.0.113.9 - - [23/Sep/2025:04:00:00 +0000] \"GET /api/users HTTP/1.1\" 200 1234 \"https://docs.example.com/?token=REDACTED\" \"curl/8\""
        );
    }

    #[test]
    fn custom_template_preserves_separators_redacts_secrets_and_escapes_injection() {
        let mut req = http::HeaderMap::new();
        req.insert("authorization", "Bearer top-secret".parse().unwrap());
        req.insert("cookie", "sid=secret-cookie".parse().unwrap());
        req.insert("x-trace-id", "req-42".parse().unwrap());
        let mut resp = http::HeaderMap::new();
        resp.insert("set-cookie", "sid=new-secret".parse().unwrap());
        resp.insert("x-cache", "HIT".parse().unwrap());

        let mut e = log_tests::entry();
        e.path = "/search?api_key=abc123&q=hello\n\"forged";
        e.request_headers = Some(LogHeaders::new(&req));
        e.response_headers = Some(LogHeaders::new(&resp));

        let logger = transform_logger(
            "{ts}\t{method}\t{path}\t{status}\t{request>headers>Authorization>[0]}\t{request>headers>Cookie>[0]}\t{request>headers>X-Trace-Id>[0]}\t{resp_headers>Set-Cookie>[0]}\t{resp_headers>X-Cache>[0]}",
            Some(LogTimeFormat::UnixMilli),
        );
        let line = logger.format_transform(&e, logger.compiled_transform.as_ref().unwrap());
        assert_eq!(
            line.lines().count(),
            1,
            "newline injection must be escaped: {line}"
        );
        assert!(!line.contains("top-secret"));
        assert!(!line.contains("secret-cookie"));
        assert!(!line.contains("new-secret"));
        assert!(!line.contains("abc123"));
        assert_eq!(
            line,
            "1758600000125\tGET\t/search?api_key=REDACTED&q=hello\\n\\\"forged\t200\tREDACTED\tREDACTED\treq-42\tREDACTED\tHIT"
        );
    }

    #[test]
    fn transform_filter_deletes_individual_headers_and_whole_groups() {
        let mut req = http::HeaderMap::new();
        req.insert("x-user-email", "alice@example.com".parse().unwrap());
        req.insert("x-trace-id", "req-7".parse().unwrap());
        let mut resp = http::HeaderMap::new();
        resp.insert("x-cache", "MISS".parse().unwrap());

        let mut e = log_tests::entry();
        e.request_headers = Some(LogHeaders::new(&req));
        e.response_headers = Some(LogHeaders::new(&resp));

        let mut logger = transform_logger(
            "{request>headers>X-User-Email} {request>headers>X-Trace-Id} {resp_headers>X-Cache}",
            None,
        );
        logger.exclude_request_headers = vec!["x-user-email".to_string()];
        logger.exclude_response_headers = vec!["x-cache".to_string()];

        let line = logger.format_transform(&e, logger.compiled_transform.as_ref().unwrap());
        assert_eq!(line, "- req-7 -");
        assert!(!line.contains("alice@example.com"));
        assert!(!line.contains("MISS"));

        logger.exclude_fields = vec!["request_headers".to_string()];
        let line_all = logger.format_transform(&e, logger.compiled_transform.as_ref().unwrap());
        assert_eq!(line_all, "- - -");
    }

    #[test]
    fn json_transform_template_emits_valid_json_with_control_byte_escaping() {
        let mut req = http::HeaderMap::new();
        req.insert(
            "referer",
            "https://docs.example.com/?token=secret&q=a\"b"
                .parse()
                .unwrap(),
        );
        let mut e = log_tests::entry();
        e.user_agent = "agent\n\r\t\"\\\x00\x08\x0c\x1f\x7fctrl";
        e.request_headers = Some(LogHeaders::new(&req));

        let logger = transform_logger(
            r#"{"ts":"{ts}","nested":{"status":{status},"ua":"{user_agent}","referer":"{request>headers>Referer>0}"}}"#,
            Some(LogTimeFormat::Rfc3339Nano),
        );
        let line = logger.format_transform(&e, logger.compiled_transform.as_ref().unwrap());
        let parsed: serde_json::Value =
            serde_json::from_str(&line).expect("rendered transform line must be valid JSON");
        assert_eq!(parsed["nested"]["status"], 200);
        assert_eq!(
            parsed["nested"]["ua"],
            "agent\n\r\t\"\\\x00\x08\x0c\x1f\x7fctrl"
        );
        assert_eq!(
            parsed["nested"]["referer"],
            "https://docs.example.com/?token=REDACTED&q=a\"b"
        );
    }
}
