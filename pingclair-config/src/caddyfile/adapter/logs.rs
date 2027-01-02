// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

use super::AdapterError;
use super::args::{parse_positive_usize, parse_required_duration};
use crate::caddyfile::parser::ast::*;
use crate::caddyfile::parser::caddy_ast::{Block, Directive};

/// 🔎 Applies one `format filter` field operation.
///
/// Only `delete` is implemented. `mask`, `hash` and `replace` used to be
/// accepted and silently ignored, which is worse than refusing them: an
/// operator who wrote `mask` on a custom credential header got the value
/// written to disk in clear text. A load error is visible; a secret in a log
/// is not.
fn apply_filter_operation(
    filter: &mut LogFilter,
    field: String,
    operation: Option<&str>,
) -> Result<(), AdapterError> {
    match operation {
        Some("delete") => {
            filter.exclude.push(field);
            Ok(())
        }
        Some(operation @ ("mask" | "hash" | "replace")) => Err(AdapterError::UnsupportedFeature(
            "log format filter".into(),
            format!(
                "`{operation}` on `{field}` is not implemented; only `delete` is supported,                      so this configuration is refused instead of logging the value in clear text"
            ),
        )),
        Some(other) => Err(AdapterError::InvalidArgument(
            "log format filter".into(),
            format!("unknown operation `{other}` on `{field}` (expected delete)"),
        )),
        None => Err(AdapterError::InvalidArgument(
            "log format filter".into(),
            format!("`{field}` needs an operation; only `delete` is supported"),
        )),
    }
}

// MARK: - Log Block

/// 📝 Parses a `format transform <template> { time_format ...; time_local }` clause.
fn parse_transform_format(
    args: &[String],
    block: Option<&Block>,
) -> Result<pingclair_core::config::LogTransformConfig, AdapterError> {
    if args.is_empty() {
        return Err(AdapterError::InvalidArgument(
            "log format transform".into(),
            "expected a format template string after `transform`, e.g. `format transform \"{common_log}\"`"
                .into(),
        ));
    }
    let template = args.join(" ");
    let mut time_format = None;
    let mut time_local = false;
    if let Some(sub_block) = block {
        for sub in &sub_block.directives {
            match sub.name.as_str() {
                "time_format" => {
                    let value = super::args::expect_one_argument(sub)?;
                    let parsed = pingclair_core::config::LogTimeFormat::parse_keyword(value)
                        .map_err(|msg| {
                            AdapterError::InvalidArgument("log format transform".into(), msg)
                        })?;
                    time_format = Some(parsed);
                }
                "time_local" => {
                    if !sub.args.is_empty() {
                        return Err(AdapterError::ArgumentCount(
                            "log format transform time_local".into(),
                            0,
                            sub.args.len(),
                        ));
                    }
                    time_local = true;
                }
                other => {
                    return Err(AdapterError::UnknownDirective(format!(
                        "log format transform: {other}"
                    )));
                }
            }
        }
    }
    Ok(pingclair_core::config::LogTransformConfig {
        template,
        time_format,
        time_local,
    })
}

/// 🔢 Refuses a permission value the runtime could not apply.
///
/// A mode that does not parse is not a small mistake: the runtime would leave
/// the platform default in place, so a file meant to be `0600` ends up readable
/// by everyone on the box while the configuration says it is not. Failing at
/// load time is the only point where the operator can still see it.
fn parse_octal_permissions(directive: &str, value: &str) -> Result<u32, AdapterError> {
    pingclair_core::config::parse_octal_mode(value).ok_or_else(|| {
        AdapterError::InvalidArgument(
            format!("log output file {directive}"),
            format!("`{value}` is not an octal permission such as 0644"),
        )
    })
}

pub(super) fn adapt_log_block(block: Block) -> Result<LogBlock, AdapterError> {
    let mut output = LogOutput::Stdout;
    let mut format = LogFormat::default();
    let mut level = None;
    let mut rotation = LogRotationBlock::default();
    let mut request_headers = Vec::new();
    let mut response_headers = Vec::new();
    let mut include_tls = false;
    let mut hostnames = Vec::new();
    let mut include = Vec::new();
    let mut exclude = Vec::new();
    let mut sampling = None;

    for d in block.directives {
        match d.name.as_str() {
            "output" => {
                let kind = d
                    .args
                    .first()
                    .ok_or_else(|| AdapterError::ArgumentCount("log output".into(), 1, 0))?;
                match kind.as_str() {
                    "file" => {
                        let path = d.args.get(1).ok_or_else(|| {
                            AdapterError::ArgumentCount("log output file".into(), 2, 1)
                        })?;
                        output = LogOutput::File(path.clone());
                        // 🔄 Caddy spells the rotation settings as a block on the
                        // destination itself: `output file <path> { roll_size 1mb }`.
                        // This block used to be parsed and then dropped on the
                        // floor, so a pasted Caddy configuration validated green
                        // and then never rotated anything — the log grew until the
                        // device filled, which is the exact failure rotation exists
                        // to prevent. Silence is the worst possible answer here.
                        if let Some(roll) = d.block {
                            parse_caddy_roll_block(roll, &mut rotation)?;
                        }
                    }
                    // 🚫 Only a file has anything to roll. A block on a stream
                    // destination is a misunderstanding worth naming, not
                    // something to accept and ignore.
                    "stdout" | "stderr" if d.block.is_some() => {
                        return Err(AdapterError::InvalidArgument(
                            "log output".into(),
                            format!("`{kind}` takes no block; rotation applies to `output file`"),
                        ));
                    }
                    "stdout" => output = LogOutput::Stdout,
                    "stderr" => output = LogOutput::Stderr,
                    // 🚩 A typo in the log destination used to fall through to
                    // the default sink, so `output stdoutd` wrote to stderr and
                    // nobody could tell why the line went missing.
                    other => {
                        return Err(AdapterError::InvalidArgument(
                            "log output".into(),
                            format!("unknown output `{other}` (expected file, stdout or stderr)"),
                        ));
                    }
                }
            }
            // 🔄 `roll { size 100mb; age 24h; keep 7; compress }` — a log that
            // only grows eventually fills the device, which is exactly the
            // failure the bounded writer exists to survive. Better not to
            // cause it.
            "roll" => {
                let Some(roll) = d.block else {
                    return Err(AdapterError::InvalidArgument(
                        "log roll".into(),
                        "block required, e.g. `roll { size 100mb }`".into(),
                    ));
                };
                for r in roll.directives {
                    match r.name.as_str() {
                        "size" => rotation.max_size_bytes = Some(roll_size_bytes(&r)?),
                        "age" => rotation.max_age_secs = Some(parse_required_duration(&r)? / 1000),
                        "keep" => rotation.keep = Some(parse_positive_usize(&r)?),
                        "compress" => rotation.compress = true,
                        other => {
                            return Err(AdapterError::UnknownDirective(format!("roll: {other}")));
                        }
                    }
                }
                if !rotation.compress && rotation.keep.is_some() && !rotation.is_enabled_block() {
                    return Err(AdapterError::InvalidArgument(
                        "log roll".into(),
                        "`keep` needs a rotation trigger — add `size` or `age`, or nothing \
                         will ever be rotated to keep"
                            .into(),
                    ));
                }
            }
            // 🏷️ `headers { request X-Foo; response Y-Bar; tls }`. Sensitive
            // names are still masked at write time, so naming `authorization`
            // here records that it was present without recording the secret.
            "headers" => {
                let Some(hdrs) = d.block else {
                    return Err(AdapterError::InvalidArgument(
                        "log headers".into(),
                        "block required, e.g. `headers { request X-Request-Id }`".into(),
                    ));
                };
                for h in hdrs.directives {
                    match h.name.as_str() {
                        "request" => {
                            request_headers.extend(h.args.iter().map(|a| a.to_ascii_lowercase()))
                        }
                        "response" => {
                            response_headers.extend(h.args.iter().map(|a| a.to_ascii_lowercase()))
                        }
                        "tls" => include_tls = true,
                        other => {
                            return Err(AdapterError::UnknownDirective(format!(
                                "headers: {other}"
                            )));
                        }
                    }
                }
            }
            "format" => {
                let kind = d
                    .args
                    .first()
                    .ok_or_else(|| AdapterError::ArgumentCount("log format".into(), 1, 0))?;
                match kind.as_str() {
                    "json" => format.format_type = LogFormatType::Json,
                    "text" | "console" => format.format_type = LogFormatType::Text,
                    "filter" => {
                        // `format filter { wrap <json|text> ... }`.
                        // JSON is the default here because a filter block
                        // exists to drop fields, which only structured
                        // output makes meaningful — but an explicit
                        // `wrap text` must still win. This previously
                        // pinned Json before reading `wrap` at all, so
                        // `wrap text` was impossible to express.
                        format.format_type = LogFormatType::Json;
                        if let Some(filter_block) = d.block {
                            let mut filter = LogFilter::default();
                            for fb_d in filter_block.directives {
                                if fb_d.name == "wrap" {
                                    match fb_d.args.first().map(|s| s.as_str()) {
                                        Some("json") => format.format_type = LogFormatType::Json,
                                        Some("text") | Some("console") => {
                                            format.format_type = LogFormatType::Text
                                        }
                                        Some("transform") => {
                                            format.format_type =
                                                LogFormatType::Transform(parse_transform_format(
                                                    &fb_d.args[1..],
                                                    fb_d.block.as_ref(),
                                                )?);
                                        }
                                        // 🚩 `wrap` with an unknown encoder or
                                        // no encoder is a config error, not a
                                        // reason to silently pick JSON.
                                        _ => {
                                            return Err(AdapterError::InvalidArgument(
                                                "log format filter wrap".into(),
                                                format!(
                                                    "expected json, text, console or transform, got {:?}",
                                                    fb_d.args.first()
                                                ),
                                            ));
                                        }
                                    }
                                } else if fb_d.name == "fields"
                                    && let Some(fields_block) = fb_d.block
                                {
                                    for field_d in fields_block.directives {
                                        apply_filter_operation(
                                            &mut filter,
                                            field_d.name,
                                            field_d.args.first().map(String::as_str),
                                        )?;
                                    }
                                } else {
                                    // 🔎 Flat filter directives name a field
                                    // path and an operation, e.g.
                                    // `request>headers>Authorization delete`.
                                    // `delete` is honoured; the other
                                    // operations are refused rather than
                                    // silently logging the value.
                                    apply_filter_operation(
                                        &mut filter,
                                        fb_d.name,
                                        fb_d.args.first().map(String::as_str),
                                    )?;
                                }
                            }
                            format.filter = Some(filter);
                        }
                    }
                    // 📝 `format transform <template> { time_format ...; time_local }` (#363).
                    "transform" => {
                        format.format_type = LogFormatType::Transform(parse_transform_format(
                            &d.args[1..],
                            d.block.as_ref(),
                        )?);
                    }
                    // 🚩 `format jsno` used to fall back to text encoding and
                    // hide the typo behind a working-looking log line.
                    other => {
                        return Err(AdapterError::InvalidArgument(
                            "log format".into(),
                            format!(
                                "unknown format `{other}` (expected json, text, filter or transform)"
                            ),
                        ));
                    }
                }
            }
            "level" => {
                // 🚦 Accepts Caddy's log levels and maps them onto the
                // process levels; the value flows through to the compiled
                // config for tooling and future filtering.
                let raw = d
                    .args
                    .first()
                    .ok_or_else(|| AdapterError::ArgumentCount("log level".into(), 1, 0))?;
                if d.args.len() != 1 {
                    return Err(AdapterError::ArgumentCount(
                        "log level".into(),
                        1,
                        d.args.len(),
                    ));
                }
                level = Some(match raw.to_ascii_lowercase().as_str() {
                    "trace" => LogLevel::Trace,
                    "debug" => LogLevel::Debug,
                    "info" => LogLevel::Info,
                    "warn" | "warning" => LogLevel::Warn,
                    "error" => LogLevel::Error,
                    other => {
                        return Err(AdapterError::InvalidArgument(
                            "log level".into(),
                            format!("unknown level `{other}`"),
                        ));
                    }
                });
            }
            "hostnames" => {
                if d.args.is_empty() {
                    return Err(AdapterError::ArgumentCount("log hostnames".into(), 1, 0));
                }
                hostnames.extend(d.args.iter().cloned());
            }
            "include" => include.extend(d.args.iter().cloned()),
            "exclude" => exclude.extend(d.args.iter().cloned()),
            "sampling" => {
                let Some(sampling_block) = d.block else {
                    return Err(AdapterError::InvalidArgument(
                        "log sampling".into(),
                        "block required, e.g. `sampling { interval 5m; first 50; thereafter 40 }`"
                            .into(),
                    ));
                };
                let mut parsed = LogSampling {
                    interval_secs: 0,
                    first: 0,
                    thereafter: 0,
                };
                let mut saw = false;
                for sub in sampling_block.directives {
                    saw = true;
                    match sub.name.as_str() {
                        "interval" => {
                            parsed.interval_secs = parse_required_duration(&sub)? / 1000;
                        }
                        "first" => {
                            parsed.first = parse_positive_usize(&sub)?;
                        }
                        "thereafter" => {
                            parsed.thereafter = parse_positive_usize(&sub)?;
                        }
                        other => {
                            return Err(AdapterError::UnknownDirective(format!(
                                "log sampling: {other}"
                            )));
                        }
                    }
                }
                if !saw || parsed.interval_secs == 0 {
                    return Err(AdapterError::InvalidArgument(
                        "log sampling".into(),
                        "`interval` is required and must be non-zero".into(),
                    ));
                }
                sampling = Some(parsed);
            }
            // 🚩 Unknown log subdirectives (e.g. `level debug` today) must not
            // vanish: the operator would believe the setting took effect.
            other => {
                return Err(AdapterError::UnknownDirective(format!("log: {other}")));
            }
        }
    }

    Ok(LogBlock {
        name: None,
        output,
        format,
        level,
        rotation,
        request_headers,
        response_headers,
        include_tls,
        hostnames,
        include,
        exclude,
        sampling,
    })
}

/// 📏 Parses a byte size with an optional unit suffix (`100mb`, `4KiB`, `512`).
///
/// 🔄 Reads Caddy's rotation settings from `output file <path> { … }`.
///
/// Caddy puts these on the destination rather than in a sibling block, and
/// spells them with a `roll_` prefix. Both spellings now reach the same
/// `LogRotation`, so a configuration written either way means the same thing.
///
/// One difference is deliberate and worth knowing: Caddy compresses rotated
/// files unless told not to, so a `roll_` block turns compression **on** and
/// `roll_uncompressed` is what turns it off. Our own `roll { … }` block keeps
/// its opt-in `compress`, because changing that would quietly alter what
/// existing configurations do.
pub(super) fn parse_caddy_roll_block(
    block: Block,
    rotation: &mut LogRotationBlock,
) -> Result<(), AdapterError> {
    let mut uncompressed = false;
    let mut saw_setting = false;

    for r in block.directives {
        saw_setting = true;
        match r.name.as_str() {
            "roll_size" => rotation.max_size_bytes = Some(roll_size_bytes(&r)?),
            "roll_keep" => rotation.keep = Some(parse_positive_usize(&r)?),
            "roll_keep_for" => rotation.max_age_secs = Some(parse_required_duration(&r)? / 1000),
            "roll_uncompressed" => uncompressed = true,
            "mode" => {
                let value = r.args.first().cloned().unwrap_or_default();
                parse_octal_permissions("mode", &value)?;
                rotation.mode = Some(value);
            }
            // 🧭 `inherit` copies the nearest existing parent's permissions and
            // `from_file` derives them from the file's own mode. Both are kept
            // as words rather than resolved here, because the answer depends on
            // the filesystem at open time, not on what the configuration said.
            "dir_mode" => {
                let value = r.args.first().cloned().unwrap_or_default();
                if !pingclair_core::config::is_valid_log_dir_mode(&value) {
                    return Err(AdapterError::InvalidArgument(
                        "log output file dir_mode".into(),
                        format!(
                            "`{value}` is not an octal permission such as 0755, `inherit`, or `from_file`"
                        ),
                    ));
                }
                rotation.dir_mode = Some(value);
            }
            // 🗜️ `none` and `gzip` are implemented. `zstd` is refused rather
            // than quietly falling back to gzip, which would hand the operator
            // archives in a format they did not ask for.
            "roll_compression" => {
                let value = r.args.first().cloned().unwrap_or_default();
                match value.as_str() {
                    "none" | "gzip" | "zstd" => rotation.roll_compression = Some(value),
                    other => {
                        return Err(AdapterError::InvalidArgument(
                            "log output file roll_compression".into(),
                            format!("unknown compression `{other}` (expected none, gzip or zstd)"),
                        ));
                    }
                }
            }
            "roll_local_time" => rotation.roll_local_time = true,
            "roll_interval" => {
                rotation.roll_interval_secs = Some(parse_required_duration(&r)? / 1000);
            }
            "roll_at" => rotation.roll_at = Some(r.args.join(" ")),
            "roll_minutes" => rotation.roll_minutes = Some(r.args.join(" ")),
            other => {
                return Err(AdapterError::UnknownDirective(format!(
                    "log output file: {other}"
                )));
            }
        }
    }

    if saw_setting {
        rotation.compress = !uncompressed;
    }
    // 📌 `roll_keep` alone would otherwise be silently inert, which is the same
    // class of failure this whole function exists to remove.
    if rotation.keep.is_some() && !rotation.is_enabled_block() {
        return Err(AdapterError::InvalidArgument(
            "log output file".into(),
            "`roll_keep` needs a rotation trigger — add `roll_size` or \
             `roll_keep_for`, or nothing will ever be rotated to keep"
                .into(),
        ));
    }
    Ok(())
}

/// Sizes are the one place where a bare number is genuinely unambiguous —
/// it means bytes — so unlike durations it is accepted. What is *not*
/// accepted is an unrecognised suffix: `100mbb` must fail loudly rather than
/// silently parse as 100.
///
/// 🔢 **`MB` is a million bytes and `MiB` is 1,048,576**, and the two are not
/// interchangeable here. That distinction is the whole reason this function
/// looks the way it does: the format this DSL is compatible with parses sizes
/// with the SI/IEC split, so a configuration that says `max_size 1MB` means
/// 1,000,000 to the person who wrote it. Rounding that up to a mebibyte is a
/// 4.9 % larger limit than the author asked for, silently, in the one setting
/// whose entire job is to be a limit.
///
/// > 🤡 This function used to map `kb`/`mb`/`gb` onto the 1024-based values,
/// > which made every `roll_size` 4.9 % (or 7.4 %, at `gb`) larger than
/// > written. Corrected 2026-08-11; a fractional value like `1.5mb` is also
/// > accepted now, because the format accepts one and a size that fails to
/// > parse is a configuration that will not load.
pub(super) fn parse_byte_size(directive: &Directive) -> Result<u64, AdapterError> {
    let raw = directive.args.first().ok_or_else(|| {
        AdapterError::ArgumentCount(directive.name.clone(), 1, directive.args.len())
    })?;
    if directive.args.len() != 1 {
        return Err(AdapterError::ArgumentCount(
            directive.name.clone(),
            1,
            directive.args.len(),
        ));
    }
    let lower = raw.trim().to_ascii_lowercase();
    let digits = lower.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c.is_whitespace());
    let suffix = lower[digits.len()..].trim();
    let value: f64 = digits.trim().parse().map_err(|_| {
        AdapterError::InvalidArgument(directive.name.clone(), format!("`{raw}` is not a size"))
    })?;
    if !value.is_finite() || value < 0.0 {
        return Err(AdapterError::InvalidArgument(
            directive.name.clone(),
            format!("`{raw}` is not a size"),
        ));
    }
    let multiplier: u64 = match suffix {
        "" | "b" => 1,
        // 📏 SI: powers of a thousand, which is what a plain `kb` means.
        "k" | "kb" => 1_000,
        "m" | "mb" => 1_000_000,
        "g" | "gb" => 1_000_000_000,
        "t" | "tb" => 1_000_000_000_000,
        // 📐 IEC: powers of 1024, spelled with the `i`.
        "ki" | "kib" => 1 << 10,
        "mi" | "mib" => 1 << 20,
        "gi" | "gib" => 1 << 30,
        "ti" | "tib" => 1 << 40,
        other => {
            return Err(AdapterError::InvalidArgument(
                directive.name.clone(),
                format!(
                    "unknown size unit `{other}` (expected b, kb/mb/gb/tb for powers \
                     of 1000, or kib/mib/gib/tib for powers of 1024)"
                ),
            ));
        }
    };
    let bytes = value * multiplier as f64;
    if bytes > u64::MAX as f64 {
        return Err(AdapterError::InvalidArgument(
            directive.name.clone(),
            format!("`{raw}` overflows"),
        ));
    }
    Ok(bytes as u64)
}

/// 📏 A rotation threshold, rounded up to a whole mebibyte.
///
/// Log rotation has **mebibyte resolution** in the format this DSL follows:
/// the size is parsed, then divided by a mebibyte and rounded up, and the
/// whole number is what gets stored. So `roll_size 1mb` — a million bytes —
/// rotates at 1 MiB, and `roll_size 100kb` also rotates at 1 MiB rather than
/// at a hundred thousand bytes.
///
/// Keeping the byte value verbatim looked more precise and was less accurate:
/// the same configuration would roll at a different point here than where it
/// was written for. Rounding up is the direction that matters — a threshold
/// rounded down would rotate more often than asked, which is the surprising
/// way to be wrong about a log file.
fn roll_size_bytes(directive: &Directive) -> Result<u64, AdapterError> {
    const MIB: u64 = 1 << 20;
    let bytes = parse_byte_size(directive)?;
    Ok(bytes.div_ceil(MIB).max(1) * MIB)
}

#[cfg(test)]
mod log_format_tests {
    use crate::compile;
    use pingclair_core::config::{LogFormat as CoreLogFormat, LogOutput as CoreLogOutput};

    fn log_of(source: &str) -> pingclair_core::config::LogConfig {
        compile(source)
            .unwrap()
            .servers
            .remove(0)
            .log
            .expect("log config")
    }

    #[test]
    fn plain_format_directives_compile() {
        assert!(matches!(
            log_of(":80 {\n log {\n format json\n }\n respond \"ok\" 200\n}").format,
            CoreLogFormat::Json
        ));
        assert!(matches!(
            log_of(":80 {\n log {\n format text\n }\n respond \"ok\" 200\n}").format,
            CoreLogFormat::Text
        ));
    }

    #[test]
    fn transform_format_and_options_compile_and_reject_typos() {
        let common = log_of(
            ":80 {\n log {\n format transform \"{common_log}\" {\n time_format rfc3339\n time_local\n }\n }\n respond \"ok\" 200\n}",
        );
        let CoreLogFormat::Transform(cfg) = common.format else {
            panic!("expected transform format");
        };
        assert_eq!(cfg.template, "{common_log}");
        assert_eq!(
            cfg.time_format,
            Some(pingclair_core::config::LogTimeFormat::Rfc3339)
        );
        assert!(cfg.time_local);

        let wrapped = log_of(
            ":80 {\n log {\n format filter {\n wrap transform \"{combined_log}\"\n fields {\n user_agent delete\n }\n }\n }\n respond \"ok\" 200\n}",
        );
        assert!(matches!(wrapped.format, CoreLogFormat::Transform(_)));
        assert_eq!(wrapped.exclude_fields, vec!["user_agent".to_string()]);

        let err = compile(
            ":80 {\n log {\n format transform \"{definitely_not_a_field}\"\n }\n respond \"ok\" 200\n}",
        )
        .expect_err("unknown transform field must be rejected")
        .to_string();
        assert!(err.contains("definitely_not_a_field"), "{err}");
    }

    /// Regression: `format filter { wrap text }` used to be impossible to
    /// express — the adapter pinned Json before it ever read `wrap`, so a
    /// config asking for text silently got JSON.
    #[test]
    fn filter_block_honors_explicit_wrap() {
        let text = log_of(
            ":80 {\n log {\n format filter {\n wrap text\n fields {\n user_agent delete\n }\n }\n }\n respond \"ok\" 200\n}",
        );
        assert!(
            matches!(text.format, CoreLogFormat::Text),
            "wrap text must win over the filter block's JSON default"
        );

        let json = log_of(
            ":80 {\n log {\n format filter {\n wrap json\n fields {\n user_agent delete\n }\n }\n }\n respond \"ok\" 200\n}",
        );
        assert!(matches!(json.format, CoreLogFormat::Json));
    }

    /// A filter block with no explicit `wrap` still defaults to JSON, since
    /// dropping named fields only means something for structured output.
    #[test]
    fn filter_block_without_wrap_defaults_to_json() {
        let cfg = log_of(
            ":80 {\n log {\n format filter {\n fields {\n referer delete\n }\n }\n }\n respond \"ok\" 200\n}",
        );
        assert!(matches!(cfg.format, CoreLogFormat::Json));
    }

    /// Regression: field exclusions were parsed into the AST and then dropped
    /// by the compiler, so `fields { x delete }` was accepted and ignored.
    #[test]
    fn field_exclusions_survive_compilation() {
        let cfg = log_of(
            ":80 {\n log {\n format filter {\n wrap json\n fields {\n user_agent delete\n referer delete\n }\n }\n }\n respond \"ok\" 200\n}",
        );
        assert!(
            cfg.exclude_fields.contains(&"user_agent".to_string()),
            "{:?}",
            cfg.exclude_fields
        );
        assert!(
            cfg.exclude_fields.contains(&"referer".to_string()),
            "{:?}",
            cfg.exclude_fields
        );
    }

    #[test]
    fn output_targets_compile() {
        assert!(matches!(
            log_of(":80 {\n log {\n output stdout\n }\n respond \"ok\" 200\n}").output,
            CoreLogOutput::Stdout
        ));
        assert!(matches!(
            log_of(":80 {\n log {\n output stderr\n }\n respond \"ok\" 200\n}").output,
            CoreLogOutput::Stderr
        ));
        match log_of(":80 {\n log {\n output file /var/log/x.log\n }\n respond \"ok\" 200\n}")
            .output
        {
            CoreLogOutput::File(p) => assert_eq!(p, "/var/log/x.log"),
            other => panic!("expected file output, got {other:?}"),
        }
    }

    #[test]
    fn hostnames_and_sampling_compile() {
        let cfg = log_of(
            ":80 {\n log {\n hostnames a.example b.example\n sampling {\n interval 5m\n first 50\n thereafter 40\n }\n }\n respond \"ok\" 200\n}",
        );
        assert_eq!(
            cfg.hostnames,
            vec!["a.example".to_string(), "b.example".to_string()]
        );
        let sampling = cfg.sampling.expect("sampling policy");
        assert_eq!(sampling.interval_secs, 300);
        assert_eq!(sampling.first, 50);
        assert_eq!(sampling.thereafter, 40);
    }

    /// 🚫 A global logger has no site block, so `hostnames` can never select
    /// anything and is refused rather than accepted and ignored.
    ///
    /// Confirmed against Caddy v2.11.4, which answers
    /// "hostnames is not allowed in the log global options".
    #[test]
    fn hostnames_in_the_global_log_block_is_refused() {
        let error = crate::compile(
            "{\n\tlog {\n\t\thostnames a.example\n\t\toutput stdout\n\t}\n}\n\n:80 {\n\trespond \"ok\" 200\n}",
        )
        .expect_err("a global logger must not accept hostnames");
        assert!(
            format!("{error}").contains("hostnames is not allowed in the log global options"),
            "the message must name the setting and where it is not allowed: {error}"
        );
    }

    #[test]
    fn output_file_accepts_mode_and_extra_roll_options() {
        let cfg = log_of(
            ":80 {\n log {\n output file /tmp/x.log {\n mode 0644\n dir_mode 0755\n roll_size 1gb\n roll_uncompressed\n roll_compression none\n roll_local_time\n roll_keep 5\n roll_keep_for 90d\n roll_interval 12h\n roll_at 00:00 06:00\n roll_minutes 10 40\n }\n }\n respond \"ok\" 200\n}",
        );
        assert_eq!(cfg.rotation.mode.as_deref(), Some("0644"));
        assert_eq!(cfg.rotation.roll_interval_secs, Some(12 * 3600));
        assert!(cfg.rotation.roll_local_time);
        assert_eq!(cfg.rotation.roll_compression.as_deref(), Some("none"));
    }

    #[test]
    fn flat_filter_delete_fields_compile() {
        let cfg = log_of(
            ":80 {\n log {\n format filter {\n wrap json\n request>headers>Authorization delete\n }\n }\n respond \"ok\" 200\n}",
        );
        assert!(
            cfg.exclude_fields
                .contains(&"request>headers>Authorization".to_string())
        );
    }

    #[test]
    fn filter_delete_accepts_header_aliases_and_rejects_unknown_paths() {
        let cfg = log_of(
            ":80 {\n log {\n format filter {\n wrap json\n fields {\n request>headers>Cf-Access-Jwt-Assertion delete\n request_headers>cf-access-authenticated-user-email delete\n response_headers>set-cookie delete\n }\n }\n }\n respond \"ok\" 200\n}",
        );
        assert_eq!(cfg.exclude_fields.len(), 3);

        let err = compile(
            ":80 {\n log {\n format filter {\n wrap json\n fields {\n request>nonexistent delete\n }\n }\n }\n respond \"ok\" 200\n}",
        )
        .expect_err("unknown filter path must be refused")
        .to_string();
        assert!(err.contains("request>nonexistent"), "{err}");

        let mut json_cfg = cfg;
        json_cfg.exclude_fields.push("bogus_field".to_string());
        let mut config = compile(":80 {\n respond \"ok\" 200\n}").expect("base config");
        config.servers[0].log = Some(json_cfg);
        let json = serde_json::to_string(&config).expect("serialize");
        let parsed: pingclair_core::config::PingclairConfig =
            serde_json::from_str(&json).expect("deserialize");
        let err = crate::compiler::validate_config(&parsed)
            .expect_err("JSON config with unknown filter path must be refused")
            .to_string();
        assert!(err.contains("bogus_field"), "{err}");
    }
}

#[cfg(test)]
mod log_channel_tests {
    use crate::compile;

    /// 🪵 A global channel is declared once and referenced by name.
    #[test]
    fn a_server_can_reference_a_declared_channel() {
        let config = compile(
            "{\n    log errors {\n        output stderr\n        format json\n    }\n}\n\
             http://:8080 {\n    log errors\n    respond \"ok\"\n}\n",
        )
        .expect("a declared channel resolves");
        assert!(config.logging.channels.contains_key("errors"));
        assert_eq!(config.servers[0].log_channels, vec!["errors".to_string()]);
    }

    /// 🚫 A typo must fail closed and say what the real names are.
    ///
    /// The alternative is a site that writes to no channel at all — and the
    /// missing output is exactly what an operator would have used to notice.
    #[test]
    fn referencing_an_undeclared_channel_is_rejected_with_the_known_names() {
        let error = compile(
            "{\n    log errors {\n        output stderr\n    }\n}\n\
             http://:8080 {\n    log erors\n    respond \"ok\"\n}\n",
        )
        .expect_err("a typo must not compile");
        let message = error.to_string();
        assert!(
            message.contains("erors"),
            "name the bad reference: {message}"
        );
        assert!(
            message.contains("errors"),
            "list the declared channels so the typo is obvious: {message}"
        );
    }

    /// 🚫 Declaring one name twice is a mistake, not a merge — the second
    /// block would silently win and the first output would vanish.
    #[test]
    fn a_channel_declared_twice_is_rejected() {
        let error = compile(
            "{\n    log dup {\n        output stderr\n    }\n    log dup {\n        output stdout\n    }\n}\n\
             http://:8080 {\n    respond \"ok\"\n}\n",
        )
        .expect_err("a redeclared channel must not compile");
        assert!(error.to_string().contains("dup"));
    }

    /// 🧾 `log <name> { … }` is upstream's spelling for a *named per-site
    /// logger* — the block configures it. The old refusal treated the name
    /// as a channel reference and rejected the combination.
    #[test]
    fn a_named_site_logger_compiles() {
        let config = compile(
            "http://:8080 {\n    log errors {\n        output stderr\n    }\n    respond \"ok\"\n}\n",
        )
        .expect("a named site logger must compile");
        assert_eq!(config.servers[0].named_logs.len(), 1);
        assert_eq!(config.servers[0].named_logs[0].name, "errors");
        assert!(matches!(
            config.servers[0].named_logs[0].config.output,
            pingclair_core::config::LogOutput::Stderr
        ));
    }

    /// 📝 A bare `log` enables the site's default access sink.
    #[test]
    fn a_bare_log_enables_the_default_sink() {
        let config = compile("http://:8080 {\n    log\n    respond \"ok\"\n}\n")
            .expect("a bare log must compile");
        assert!(config.servers[0].log.is_some());
    }

    /// 🧭 An unnamed global `log { … }` configures the default logger.
    ///
    /// 🤡 It used to compile into `logging.default` while nothing at runtime
    /// read that field: no file appeared, no line was logged, and `validate`
    /// exited 0. The adapter then refused it instead, which at least said so.
    /// Both are now gone — the runtime honours the block, so the assertions
    /// here are about what the operator asked for surviving into the config.
    #[test]
    fn an_unnamed_global_log_configures_the_default_logger() {
        let config = compile(
            "{\n    log {\n        output stderr\n        format json\n        level warn\n    }\n}\n\
             http://:8080 {\n    respond \"ok\"\n}\n",
        )
        .expect("an unnamed global log must compile");
        let default = config
            .logging
            .default
            .as_ref()
            .expect("the block must reach `logging.default`");
        assert!(matches!(
            default.output,
            pingclair_core::config::LogOutput::Stderr
        ));
        assert!(matches!(
            default.format,
            pingclair_core::config::LogFormat::Json
        ));
        assert_eq!(default.level.as_deref(), Some("warn"));
        // 🚫 …and not as a channel, which is what a name would have made it.
        assert!(config.logging.channels.is_empty());
    }

    /// 🚫 A second unnamed global `log` is refused, like a redeclared channel.
    #[test]
    fn the_default_logger_may_not_be_declared_twice() {
        let message = compile(
            "{\n    log {\n        output stdout\n    }\n    log {\n        output stderr\n    }\n}\n\
             http://:8080 {\n    respond \"ok\"\n}\n",
        )
        .expect_err("the second default logger must be refused")
        .to_string();
        assert!(
            message.contains("default logger") && message.contains("twice"),
            "the refusal has to say which setting was declared twice: {message}"
        );
    }

    /// 🔌 Global `include`/`exclude` reach the compiled default logger.
    ///
    /// The fixture carves one logger out of an included tree, which is the only
    /// shape that means anything when both lists are set. It used to include
    /// `some-source` while excluding `a.api b.api` — a pair upstream refuses,
    /// so the test was green while asserting a configuration Caddy v2.11.4
    /// rejects with "each element must be a superspace or subspace of one in
    /// the other list". Confirmed by running that binary, not by reading.
    #[test]
    fn global_include_and_exclude_compile() {
        // 🪵 A *named* channel is the vehicle here. `include`/`exclude` live in
        // `adapt_log_block`, which both shapes share — the unnamed one keeps
        // its own test above, which asserts the settings other than these two.
        let config = compile(
            "{\n    log audit {\n        output stderr\n        include http.log.access\n        exclude http.log.access.noisy\n    }\n}\n\
             http://:8080 {\n    respond \"ok\"\n}\n",
        )
        .expect("include/exclude must compile");
        let channel = config
            .logging
            .channels
            .get("audit")
            .expect("the channel must be declared");
        assert_eq!(channel.include, vec!["http.log.access".to_string()]);
        assert_eq!(channel.exclude, vec!["http.log.access.noisy".to_string()]);
    }

    /// 🚫 Two lists that contradict each other are refused, as upstream does.
    #[test]
    fn global_include_and_exclude_must_be_nested() {
        let error = compile(
            "{\n    log audit {\n        output stderr\n        include some-source\n        exclude a.api b.api\n    }\n}\n\
             http://:8080 {\n    respond \"ok\"\n}\n",
        )
        .expect_err("an unrelated include/exclude pair cannot be honoured either way");
        assert!(
            format!("{error}").contains("superspace or subspace"),
            "the message must say why the pair is impossible: {error}"
        );
    }

    /// 🚫 `log_skip` compiles as request-scoped middleware.
    #[test]
    fn log_skip_compiles_as_middleware() {
        let config = compile(":80 {\n    log\n    log_skip /hidden*\n    respond \"ok\"\n}\n")
            .expect("log_skip must compile");
        let handler = &config.servers[0].routes[0].handler;
        assert!(
            matches!(
                handler,
                pingclair_core::config::HandlerConfig::Pipeline { handlers }
                    if handlers.iter().any(|element| matches!(
                        &element.handler,
                        pingclair_core::config::HandlerConfig::LogSkip
                    ))
            ),
            "the log_skip route must carry the middleware, got {handler:?}"
        );
    }

    /// 🎯 A site keeps its own inline log while also fanning out to a channel.
    #[test]
    fn an_inline_block_and_a_channel_coexist() {
        let config = compile(
            "{\n    log audit {\n        output stderr\n    }\n}\n\
             http://:8080 {\n    log {\n        output stdout\n    }\n    log audit\n    respond \"ok\"\n}\n",
        )
        .expect("a site may have both");
        assert!(config.servers[0].log.is_some(), "the inline sink survives");
        assert_eq!(config.servers[0].log_channels, vec!["audit".to_string()]);
    }
}
