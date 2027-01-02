// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 📝 Per-server access logging driven by each server's `LogConfig`.
//!
//! Before this module, `log { output stdout; format json }` compiled into a
//! `LogConfig` that nothing ever read: every server shared one process-wide
//! `tracing` subscriber, so per-server `output`/`format` were silently
//! ignored. This module makes that configuration actually decide where a
//! request line goes and how it is shaped.
//!
//! Writes leave the request path immediately: [`LogWriter`] owns the sink and
//! drains a bounded queue from its own thread, so a stalled disk costs log
//! lines rather than requests. Size- and age-based rotation, gzip and
//! retention live here too.
//!
//! 🔎 Three layers decide whether and where a line is written, and all three
//! are implemented. [`LogTargets`] decides *which* destinations a request
//! reaches, from each logger's `hostnames`. [`NamespaceFilter`] lets a
//! destination subscribe to particular log-source namespaces through
//! `include`/`exclude`, which is how a global `log` channel picks up the
//! access records it asked for. `SamplingWindow` applies a destination's rate
//! policy. All three are consulted before a record is built, so a line the
//! configuration did not ask for costs a comparison rather than a formatting
//! pass.
//!
//! ⚠️ This note used to claim the namespace and sampling layers "are not
//! implemented yet and are refused rather than accepted". That was true when
//! it was written and stopped being true within the hour, when both landed
//! without the sentence being revisited (`4b1c11c`, `2cedc1b`, 2026-08-10).
//! The shape of that mistake is worth keeping in view: a module comment is
//! read as authoritative, and this one told an operator that a directive they
//! had written was being rejected while the server was honouring it.

mod stream;
mod transform;
pub use stream::StreamEntry;

use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use crossbeam_queue::ArrayQueue;
use prometheus::IntCounter;
use std::sync::LazyLock;

mod writer;
pub use writer::flush_all;

use pingclair_core::config::{LogConfig, LogFormat, LogOutput, LogRotation, parse_octal_mode};

/// 🪵 Access-log lines dropped because the writer could not keep up.
///
/// The only signal that a gap exists. A bounded queue turns "the disk is slow"
/// into "some lines are missing" rather than "the proxy stopped"; this counter
/// is what stops the second outcome from being silent. Any non-zero value means
/// the log is incomplete for that period — alert on the rate, not the total.
///
/// 📌 Owned by this crate because the writers are: the metrics registry in
/// `pingclair-proxy` registers this collector, so the series an operator
/// scrapes does not move when a second transport starts logging through here.
pub static ACCESS_LOG_DROPPED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    IntCounter::new(
        "pingclair_access_log_dropped_total",
        "Access log lines dropped because the writer queue was full",
    )
    .expect("metric can be created")
});

/// 🖊️ Where a formatted access line is written.
///
/// `File` holds a shared handle rather than reopening per request: opening a
/// file per line would both cost a syscall pair on every request and let two
/// servers configured with the same path interleave partial lines.
#[derive(Clone)]
enum LogSink {
    Stdout,
    Stderr,
    File(Arc<Mutex<File>>),
}

impl LogSink {
    /// ✍️ Writes a complete batch to the underlying sink. Called only from the
    /// writer thread, never from a request.
    fn write_batch(&self, batch: &[u8]) -> std::io::Result<()> {
        match self {
            LogSink::Stdout => {
                let stdout = std::io::stdout();
                let mut handle = stdout.lock();
                handle.write_all(batch)?;
                handle.flush()
            }
            LogSink::Stderr => {
                let stderr = std::io::stderr();
                let mut handle = stderr.lock();
                handle.write_all(batch)?;
                handle.flush()
            }
            LogSink::File(file) => {
                let mut guard = file.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.write_all(batch)?;
                guard.flush()
            }
        }
    }
}

/// 🗂️ Process-wide registry of open log files, keyed by canonical path.
///
/// Two servers pointing `output file /var/log/pingclair.log` at the same
/// path must share one handle and one lock, otherwise their writes can
/// interleave mid-line.
fn file_registry() -> &'static Mutex<HashMap<PathBuf, Arc<Mutex<File>>>> {
    static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<File>>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 🔐 Applies a configured mode to a path that already exists.
///
/// Unix only: `mode` and `dir_mode` describe POSIX permission bits, and there
/// is no honest mapping onto Windows ACLs. Pretending otherwise would report
/// success for a restriction that was never applied.
#[cfg(unix)]
fn apply_mode(path: &Path, mode: Option<&String>) {
    use std::os::unix::fs::PermissionsExt;
    let Some(raw) = mode else {
        return;
    };
    // 🚫 `validate_config` rejects invalid modes at load time; warn here if a
    // caller constructed `LogRotation` directly so the skip is never silent.
    let Some(mode) = parse_octal_mode(raw) else {
        tracing::warn!(
            path = %path.display(),
            mode = %raw,
            "🚫 Ignoring invalid configured log file mode"
        );
        return;
    };
    if let Err(error) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)) {
        tracing::warn!(
            error = %error,
            path = %path.display(),
            "🔐 Could not apply the configured log file mode"
        );
    }
}

#[cfg(not(unix))]
fn apply_mode(_path: &Path, _mode: Option<&String>) {}

/// 📁 Whatever mode a newly created log directory should carry.
///
/// A directory needs execute wherever it has read, or its contents cannot be
/// listed — `0644` on a directory is unusable. `from_file` and `inherit` both
/// derive from something else and then normalise that way, which is why the
/// resolution happens here at open time rather than in the adapter: the answer
/// depends on the filesystem, not on what the configuration said.
#[cfg(unix)]
fn resolve_dir_mode(parent: &Path, rotation: &LogRotation) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;

    /// 🔁 Read implies traverse, the rule upstream applies to every derived
    /// directory mode: 0644 becomes 0755, 0600 becomes 0700.
    fn read_implies_execute(mode: u32) -> u32 {
        let mut mode = mode;
        for (read, execute) in [(0o400, 0o100), (0o040, 0o010), (0o004, 0o001)] {
            if mode & read != 0 {
                mode |= execute;
            }
        }
        mode
    }

    match rotation.dir_mode.as_deref()? {
        "from_file" => {
            let raw = rotation.mode.as_deref()?;
            match parse_octal_mode(raw) {
                Some(mode) => Some(read_implies_execute(mode)),
                None => {
                    tracing::warn!(
                        path = %parent.display(),
                        mode = %raw,
                        "🚫 Ignoring invalid configured log file mode for dir_mode `from_file`"
                    );
                    None
                }
            }
        }
        // 🧭 The nearest existing ancestor, since the directory being created
        // has no permissions of its own to copy yet.
        "inherit" => {
            let mut ancestor = parent.parent();
            while let Some(candidate) = ancestor {
                if let Ok(metadata) = std::fs::metadata(candidate) {
                    return Some(read_implies_execute(metadata.permissions().mode() & 0o7777));
                }
                ancestor = candidate.parent();
            }
            None
        }
        explicit => {
            let parsed = parse_octal_mode(explicit);
            if parsed.is_none() {
                tracing::warn!(
                    path = %parent.display(),
                    dir_mode = %explicit,
                    "🚫 Ignoring invalid configured log directory mode"
                );
            }
            parsed
        }
    }
}

/// 📁 Applies the resolved directory mode, if one can be resolved.
#[cfg(unix)]
fn apply_resolved_dir_mode(parent: &Path, rotation: &LogRotation) {
    use std::os::unix::fs::PermissionsExt;
    let Some(mode) = resolve_dir_mode(parent, rotation) else {
        return;
    };
    if let Err(error) = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(mode)) {
        tracing::warn!(
            error = %error,
            path = %parent.display(),
            "🔐 Could not apply the configured log directory mode"
        );
    }
}

#[cfg(not(unix))]
fn apply_resolved_dir_mode(_parent: &Path, _rotation: &LogRotation) {}

fn open_shared_file(path: &str, rotation: &LogRotation) -> std::io::Result<Arc<Mutex<File>>> {
    // Canonicalize the *parent* — the log file itself may not exist yet, so
    // canonicalizing the full path would fail on first run.
    let raw = Path::new(path);
    let key = match (raw.parent(), raw.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
            match parent.canonicalize() {
                Ok(dir) => dir.join(name),
                Err(_) => raw.to_path_buf(),
            }
        }
        _ => raw.to_path_buf(),
    };

    let mut registry = file_registry()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    if let Some(existing) = registry.get(&key) {
        return Ok(Arc::clone(existing));
    }

    if let Some(parent) = raw.parent()
        && !parent.as_os_str().is_empty()
    {
        let existed = parent.exists();
        std::fs::create_dir_all(parent)?;
        // 🔐 Only a directory this process created gets its mode set. Applying
        // `dir_mode` to a pre-existing directory would silently re-permission
        // something the operator may share with other services.
        if !existed {
            apply_resolved_dir_mode(parent, rotation);
        }
    }

    let file = OpenOptions::new().create(true).append(true).open(raw)?;
    // 🔐 A log file carries request paths, client addresses and any headers the
    // operator asked to record, so the default mode is not always the right
    // one. Applied after the open rather than through `OpenOptions::mode`,
    // which only takes effect on creation and would leave an existing file at
    // whatever permissions it already had.
    apply_mode(raw, rotation.mode.as_ref());
    let handle = Arc::new(Mutex::new(file));
    registry.insert(key, Arc::clone(&handle));
    Ok(handle)
}

/// 🔄 Points an already-shared handle at a freshly created file.
///
/// Rotation renames the active file aside, which leaves every holder of the
/// shared handle writing into a file that no longer has that name — the bytes
/// go to the renamed inode and the new `access.log` is never created.
///
/// The fix has to swap the `File` *inside* the mutex rather than hand back a
/// new `Arc`, because the sharing is the point: two servers configured with the
/// same path hold the same handle precisely so their writes cannot interleave.
/// Replacing the Arc would rotate one of them and leave the other writing to
/// the rotated file forever.
fn reopen_shared_file(
    handle: &Arc<Mutex<File>>,
    path: &Path,
    rotation: &LogRotation,
) -> std::io::Result<()> {
    let fresh = OpenOptions::new().create(true).append(true).open(path)?;
    // 🔐 The fresh file is a new inode, so it starts at the platform default
    // rather than inheriting the rotated file's permissions. Reapplying the
    // configured mode here is what stops rotation from quietly widening it.
    apply_mode(path, rotation.mode.as_ref());
    let mut guard = handle
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // 🚿 Flush what the old handle still holds before dropping it, or the tail
    // of the rotated file is lost.
    let _ = guard.flush();
    *guard = fresh;
    Ok(())
}

/// 🕰️ The wall-clock time a request started, as Unix seconds with a fractional
/// part — the value [`AccessEntry::started_unix`] carries and the JSON record
/// renders as `ts`.
///
/// The runtime times a request with `Instant`, the monotonic clock, because that
/// is the one that cannot jump when the system clock is stepped. A log record
/// needs the other clock instead, and the honest way to get it would be a second
/// clock read for every request plus a timestamp threaded through both
/// transports. Deriving it here, at the moment the record is built, costs one
/// read for requests that are actually logged and nothing for the rest: the
/// start is simply now, minus how long this request has been running. The two
/// reads are microseconds apart, which is far below the resolution anything
/// reading a log file cares about.
pub fn unix_started_at(started: std::time::Instant) -> f64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_secs_f64())
        .unwrap_or(0.0);
    // 🚫 A clock set before 1970 makes the subtraction negative; `max(0.0)`
    // reports the epoch rather than a plausible-looking wrong instant.
    (now - started.elapsed().as_secs_f64()).max(0.0)
}

/// 🔢 Milliseconds as a compact decimal: microsecond resolution, trailing
/// zeros trimmed, so a whole millisecond still renders as `42` — byte for byte
/// what the integer field used to produce — and a fast request renders as
/// `0.045` rather than `0` (#160).
///
/// ⚡ Written straight into the caller's formatter: records are formatted on
/// the thread that emits them, so a `String` per field per record would be two
/// allocations on the request path for nothing.
struct Millis(f64);

impl fmt::Display for Millis {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 🔬 Rounded to microseconds first, then re-split, so the digits come
        // from integer arithmetic instead of a float's own spelling.
        let micros = (self.0.max(0.0) * 1000.0).round() as u64;
        let whole = micros / 1000;
        let mut fraction = micros % 1000;
        if fraction == 0 {
            return write!(formatter, "{whole}");
        }
        let mut width = 3;
        while fraction.is_multiple_of(10) {
            fraction /= 10;
            width -= 1;
        }
        write!(formatter, "{whole}.{fraction:0width$}")
    }
}

/// 📋 One access-log record.
///
/// Borrowed rather than owned so the hot path does not allocate a copy of
/// every field just to format one line.
pub struct AccessEntry<'a> {
    pub request_id: &'a str,
    /// 🕰️ Unix seconds, with a fractional part, at which the request started.
    ///
    /// 📌 The key this renders under is `ts`, the same one a Caddy access record
    /// uses, so a shipper that parses both servers' files does not need a
    /// separate rule per server to place a record in time. Everything else about
    /// this record keeps pingclair's own flat shape; `ts` is an addition, not the
    /// start of a schema migration.
    pub started_unix: f64,
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub status: u16,
    pub bytes: u64,
    /// Wall time from request start to response completion, in milliseconds.
    ///
    /// 📌 Fractional: whole milliseconds cannot express a request faster than
    /// one, so every fast server's average rendered as `0` and could not be
    /// compared with the reference implementation's seconds-as-float (#160).
    /// The unit stays in the name, which is the whole reason a pipeline that
    /// renames `duration` by hand cannot silently compare the wrong scale.
    pub duration_ms: f64,
    /// Time to first byte in milliseconds, when the response actually produced
    /// one. `None` for responses that failed before any byte was written.
    pub ttfb_ms: Option<f64>,
    /// Client IP resolved through the trusted-proxy policy, not the raw
    /// socket peer — see `trusted_proxies`.
    pub client_ip: IpAddr,
    /// Matched route pattern, e.g. `/api/*`. `None` when no route matched.
    pub route: Option<&'a str>,
    pub upstream: Option<LogUpstream<'a>>,
    pub user_agent: &'a str,
    pub referer: &'a str,
    pub protocol: &'a str,
    pub error: Option<&'a str>,
    /// 🔇 Fields added by `log_append` handlers, in handler order.
    pub extra: &'a [(String, String)],

    /// 🏷️ Borrowed request and response headers. The wrapper keeps raw values
    /// private so every formatter must pass through the masking helper below.
    pub request_headers: Option<LogHeaders<'a>>,
    pub response_headers: Option<LogHeaders<'a>>,

    /// 🔐 Negotiated TLS version and cipher when the connection had any. Each
    /// destination decides whether to emit them from its precompiled config.
    pub tls_version: Option<&'a str>,
    pub tls_cipher: Option<&'a str>,
}

/// 🏷️ An access entry can lend its headers to a formatter without exposing
/// their unmasked values to other modules.
#[derive(Clone, Copy)]
pub struct LogHeaders<'a>(&'a http::HeaderMap);

impl<'a> LogHeaders<'a> {
    pub fn new(headers: &'a http::HeaderMap) -> Self {
        Self(headers)
    }

    /// 🧾 Serializes the redacted header map as a compact JSON object string.
    ///
    /// Reuses the same sensitive-header check, `Referer` query redaction, and
    /// JSON string escaping as the access-log writer so structured trace logs
    /// never duplicate redaction rules or emit Rust `Debug` formatting.
    pub fn to_json_string(&self) -> String {
        let mut out = String::from("{");
        let mut first = true;
        for (name, value) in self.0 {
            if !first {
                out.push(',');
            }
            first = false;
            write_header_pair_json(&mut out, name.as_str(), value);
        }
        out.push('}');
        out
    }
}

impl fmt::Debug for LogHeaders<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = formatter.debug_map();
        for (name, value) in self.0 {
            let key = name.as_str();
            if crate::redaction::is_sensitive_header(key) {
                map.entry(&key, &crate::redaction::REDACTED);
            } else if key.eq_ignore_ascii_case("referer") {
                match value.to_str() {
                    Ok(raw) => {
                        let redacted = crate::redaction::redact_referer(raw);
                        map.entry(&key, &redacted.as_ref());
                    }
                    Err(_) => {
                        map.entry(&key, &"<binary>");
                    }
                }
            } else {
                map.entry(&key, &value.to_str().unwrap_or("<binary>"));
            }
        }
        map.finish()
    }
}

/// 🧭 An upstream rendered from its typed address without first allocating a
/// temporary `String`. The text variant keeps formatter tests lightweight.
#[derive(Clone, Copy)]
pub enum LogUpstream<'a> {
    Address(&'a pingora_core::protocols::l4::socket::SocketAddr),
    Text(&'a str),
}

impl fmt::Display for LogUpstream<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address(address) => address.fmt(formatter),
            Self::Text(value) => formatter.write_str(value),
        }
    }
}

/// 🧾 A configured per-server access logger.
pub struct AccessLogger {
    format: LogFormat,
    compiled_transform: Option<pingclair_core::config::CompiledLogTemplate>,
    /// Field names the config asked to drop (`format filter { fields { x delete } }`).
    exclude_fields: Vec<String>,
    /// Dynamic `log_append` keys excluded by `extra.<key> delete`.
    exclude_extras: Vec<String>,
    /// Lowercased request header names excluded by `format filter`.
    exclude_request_headers: Vec<String>,
    /// Lowercased response header names excluded by `format filter`.
    exclude_response_headers: Vec<String>,
    /// 🚚 Hands finished lines to the writer thread.
    ///
    /// Bounded and never blocking. See [`LogWriter`] for why both matter.
    writer: Arc<LogWriter>,
    /// 🏷️ Header names to record, lowercased. Empty means every header;
    /// serialization borrows the map so that default does not clone it.
    request_headers: Vec<String>,
    response_headers: Vec<String>,
    /// 🔐 Whether to record the negotiated TLS version and cipher.
    include_tls: bool,
    /// 🔌 Which log sources this destination subscribes to. Empty on both
    /// sides — the common case — admits everything and costs one length check.
    namespaces: NamespaceFilter,
    /// 🎲 Optional rate policy. `None` is the common case and costs one branch.
    sampling: Option<SamplingWindow>,
    /// 🚦 The lowest record severity this logger keeps.
    ///
    /// Access records are informational, the way upstream writes them, so a
    /// level above that silences the log rather than selecting a subset —
    /// which is exactly what an operator asking for `error` is saying.
    level: u8,
}

/// 🚦 Severities, ordered so "at least this" is one comparison.
const LEVEL_TRACE: u8 = 0;
const LEVEL_DEBUG: u8 = 1;
const LEVEL_INFO: u8 = 2;
const LEVEL_WARN: u8 = 3;
const LEVEL_ERROR: u8 = 4;

/// 📝 Every access record is written at info, matching upstream.
const ACCESS_RECORD_LEVEL: u8 = LEVEL_INFO;

// MARK: - Host selection

/// 🏠 One entry of a logger's `hostnames` list, precompiled.
///
/// Upstream stores the pattern verbatim and, per request, walks the host's
/// labels replacing them with `*` one at a time **without restoring the
/// previous one**. For `a.b.c` that yields `*.b.c`, then `*.*.c`, then
/// `*.*.*` — so only a *leading run* of stars can ever match, and a pattern
/// like `a.*.c` is unreachable no matter what host arrives.
///
/// That quirk is copied deliberately. The obvious generalisation — same label
/// count, every non-star label equal — is strictly more permissive, and a
/// configuration that logs on one server and not the other is worse than one
/// that is uselessly strict in the same way on both.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HostPattern {
    /// 🔢 Labels the host must have, since upstream never changes the count.
    label_count: usize,
    /// ⭐ How many leading labels are `*`. Zero means an exact match.
    leading_stars: usize,
    /// 🏷️ The labels after the stars, which must match exactly.
    tail: Vec<String>,
}

impl HostPattern {
    /// 🧭 Compiles one configured pattern, or `None` if no host can match it.
    fn compile(pattern: &str) -> Option<Self> {
        let labels: Vec<&str> = pattern.split('.').collect();
        let leading_stars = labels.iter().take_while(|label| **label == "*").count();
        // 🚫 A star after a non-star label is unreachable upstream, so keeping
        // it would mean carrying a pattern that can never fire.
        if labels[leading_stars..].contains(&"*") {
            return None;
        }
        Some(Self {
            label_count: labels.len(),
            leading_stars,
            tail: labels[leading_stars..]
                .iter()
                .map(|label| label.to_ascii_lowercase())
                .collect(),
        })
    }

    /// 🎯 Whether a request host matches, without allocating.
    fn matches(&self, host: &str) -> bool {
        let mut labels = host.split('.');
        let count = host.split('.').count();
        if count != self.label_count {
            return false;
        }
        for _ in 0..self.leading_stars {
            if labels.next().is_none() {
                return false;
            }
        }
        self.tail
            .iter()
            .zip(labels)
            .all(|(expected, actual)| expected.eq_ignore_ascii_case(actual))
    }
}

// MARK: - Sampling

/// 🎲 Keeps a bounded share of entries inside a rolling window.
///
/// Sampling exists for the load where the log itself becomes the cost: the
/// first `first` entries of each window are kept, and after that one in every
/// `thereafter`. The window then resets, so a burst is represented rather than
/// recorded in full and a quiet period is unaffected.
///
/// 🚫 The lines this drops are **not** counted in
/// [`metrics::ACCESS_LOG_DROPPED_TOTAL`]. That metric means "the writer could
/// not keep up", which is a fault an operator should act on; a sampled line is
/// a line they asked not to have. One counter cannot mean both without making
/// the alerting useless.
struct SamplingWindow {
    /// ⏱️ Monotonic base, because an atomic cannot hold an `Instant` and the
    /// wall clock can step backwards.
    origin: Instant,
    interval_nanos: u64,
    first: u64,
    thereafter: u64,
    /// 🪟 Start of the current window, in nanoseconds since `origin`.
    window_start: AtomicU64,
    /// 🔢 Entries seen in the current window.
    count: AtomicU64,
}

impl SamplingWindow {
    /// 🧭 Builds a window, filling in upstream's defaults for anything unset.
    ///
    /// Zero means "not specified" in the configuration, and upstream substitutes
    /// one second and one hundred. Treating zero literally would mean a window
    /// that expires instantly or a `first` of none, both of which turn a tuning
    /// knob into an outage of the log.
    fn new(policy: pingclair_core::config::LogSampling) -> Self {
        let interval_secs = if policy.interval_secs == 0 {
            1
        } else {
            policy.interval_secs
        };
        Self {
            origin: Instant::now(),
            interval_nanos: interval_secs.saturating_mul(1_000_000_000),
            first: if policy.first == 0 {
                100
            } else {
                policy.first as u64
            },
            thereafter: policy.thereafter as u64,
            window_start: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }

    /// 🎯 Whether this entry survives sampling.
    ///
    /// Lock-free on purpose: this runs on the request path, and a mutex here
    /// would serialise every request behind whichever one is currently deciding
    /// whether to write a log line. The window handover uses one
    /// compare-exchange so exactly one thread resets the counter; a thread that
    /// increments across the boundary is off by one entry, which is the right
    /// trade for a mechanism whose whole purpose is approximation.
    fn admits(&self) -> bool {
        use std::sync::atomic::Ordering::{AcqRel, Acquire, Release};

        let now = self.origin.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        let start = self.window_start.load(Acquire);
        if now.saturating_sub(start) >= self.interval_nanos
            && self
                .window_start
                .compare_exchange(start, now, AcqRel, Acquire)
                .is_ok()
        {
            self.count.store(0, Release);
        }

        let seen = self.count.fetch_add(1, AcqRel) + 1;
        if seen <= self.first {
            return true;
        }
        // 📌 `thereafter 0` means nothing beyond the first entries is kept,
        // which is a meaningful setting rather than a division by zero.
        if self.thereafter == 0 {
            return false;
        }
        (seen - self.first).is_multiple_of(self.thereafter)
    }
}

// MARK: - Namespace selection

/// 🔌 Which log sources a destination subscribes to.
///
/// Upstream names every logger with a dotted namespace — a site's
/// `log access_json` emits under `http.log.access.access_json` — and a global
/// logger says which of those it wants with `include` and `exclude`. Both empty
/// means everything.
///
/// The matching rule is longest-prefix, and the trailing dot is not decoration:
/// without it `foo.b` would match `foo.bar`. `*` in `exclude` means every module
/// logger and `.` means the core's own, which is why they are checked before the
/// prefix walk rather than being treated as ordinary namespaces.
#[derive(Debug, Clone, Default)]
pub struct NamespaceFilter {
    include: Vec<String>,
    exclude: Vec<String>,
}

impl NamespaceFilter {
    pub fn new(include: Vec<String>, exclude: Vec<String>) -> Self {
        Self { include, exclude }
    }

    /// 🎯 Whether a log source may emit into this destination.
    pub fn admits(&self, source: &str) -> bool {
        if self.include.is_empty() && self.exclude.is_empty() {
            return true;
        }
        // 📌 The dot is appended once here and compared against `namespace + "."`
        // below, so an exact namespace and a parent namespace both match while a
        // shared prefix that stops mid-label does not.
        let dotted = if source.is_empty() || source == "*" || source == "." {
            source.to_string()
        } else {
            format!("{source}.")
        };

        let mut longest_accept = 0usize;
        let mut longest_reject = 0usize;

        if !self.include.is_empty() {
            for namespace in &self.include {
                if dotted.starts_with(&format!("{namespace}.")) && namespace.len() > longest_accept
                {
                    longest_accept = namespace.len();
                }
            }
            // 🚫 An `include` list is a requirement, not a hint: no match means
            // this destination did not ask for this source.
            if longest_accept == 0 {
                return false;
            }
        }

        if !self.exclude.is_empty() {
            for namespace in &self.exclude {
                if (namespace == "*" && dotted != ".") || (namespace == "." && dotted == ".") {
                    return false;
                }
                if dotted.starts_with(&format!("{namespace}.")) && namespace.len() > longest_reject
                {
                    longest_reject = namespace.len();
                }
            }
            if longest_reject > longest_accept {
                return false;
            }
        }

        longest_accept > longest_reject || (self.include.is_empty() && longest_reject == 0)
    }
}

trait CompiledLogTemplateExt {
    fn uses_response_headers(&self) -> bool;
}

impl CompiledLogTemplateExt for pingclair_core::config::CompiledLogTemplate {
    fn uses_response_headers(&self) -> bool {
        self.parts().iter().any(|part| {
            matches!(
                part,
                pingclair_core::config::TemplatePart::Field(
                    pingclair_core::config::TemplateField::ResponseHeader(_)
                )
            )
        })
    }
}

/// 🪵 Which destinations a request reaches, resolved once at configuration time.
///
/// The request path used to hand every entry to every logger, which made
/// `hostnames` a field that compiled, serialised, and did nothing. Selection
/// now happens here, and the request path only walks a precomputed list — no
/// name lookups, no pattern parsing, no allocation.
#[derive(Default, Clone)]
pub struct LogTargets {
    /// 🌐 Destinations that take every request to this server, which is what a
    /// logger without `hostnames` means.
    unrestricted: Vec<Arc<AccessLogger>>,
    /// 🏠 Destinations restricted to particular hosts, most specific first.
    restricted: Vec<(HostPattern, Arc<AccessLogger>)>,
    /// 🏷️ Named loggers selectable with `log_name`.
    named: HashMap<String, Arc<AccessLogger>>,
    /// 🔐 Whether any destination needs handshake details. This is compiled
    /// once so the request path skips the session digest in the common case.
    include_tls: bool,
}

impl LogTargets {
    /// 🧭 Builds the selection, ordering restricted entries the way upstream
    /// resolves them: an exact hostname wins over `*.example.com`, which wins
    /// over `*.*.com`.
    pub fn new(entries: Vec<(Vec<String>, Arc<AccessLogger>)>) -> Self {
        let mut targets = Self::default();
        for (hostnames, logger) in entries {
            targets.include_tls |= logger.include_tls;
            if hostnames.is_empty() {
                targets.unrestricted.push(logger);
                continue;
            }
            for hostname in &hostnames {
                match HostPattern::compile(hostname) {
                    Some(pattern) => targets.restricted.push((pattern, Arc::clone(&logger))),
                    None => tracing::warn!(
                        hostname = %hostname,
                        "🚫 Ignoring a log hostname no request can match"
                    ),
                }
            }
        }
        targets
            .restricted
            .sort_by_key(|(pattern, _)| pattern.leading_stars);
        targets
    }

    /// 🏷️ Adds the named loggers a request may select with `log_name`.
    pub fn with_named(mut self, named: HashMap<String, Arc<AccessLogger>>) -> Self {
        self.include_tls |= named.values().any(|logger| logger.include_tls);
        self.named = named;
        self
    }

    /// 📮 Every destination this host's entries belong in.
    ///
    /// A host may reach several: upstream maps one hostname to a list, and a
    /// logger without `hostnames` covers the whole server alongside them.
    pub fn select(&self, host: &str) -> impl Iterator<Item = &Arc<AccessLogger>> {
        let host = host.split(':').next().unwrap_or(host);
        self.unrestricted.iter().chain(
            self.restricted
                .iter()
                .filter(move |(pattern, _)| pattern.matches(host))
                .map(|(_, logger)| logger),
        )
    }

    /// 🏷️ Destinations selected by `log_name`, in the configured order.
    pub fn select_named<'a>(
        &'a self,
        names: &'a [String],
    ) -> impl Iterator<Item = &'a Arc<AccessLogger>> + 'a {
        names.iter().filter_map(|name| self.named.get(name))
    }

    /// 🈳 Whether nothing at all is configured, so callers keep the previous
    /// process-wide `tracing` behaviour instead of silently dropping lines.
    pub fn is_empty(&self) -> bool {
        self.unrestricted.is_empty() && self.restricted.is_empty()
    }

    /// 🔐 Whether entries need to borrow negotiated TLS details.
    pub fn includes_tls(&self) -> bool {
        self.include_tls
    }

    /// 🏷️ Whether any configured destination inspects response headers.
    pub fn wants_response_headers(&self) -> bool {
        self.unrestricted
            .iter()
            .chain(self.restricted.iter().map(|(_, logger)| logger))
            .chain(self.named.values())
            .any(|logger| {
                logger
                    .compiled_transform
                    .as_ref()
                    .is_some_and(CompiledLogTemplateExt::uses_response_headers)
            })
    }
}

/// 🚚 Owns the sink and drains a bounded queue from a dedicated thread.
///
/// **Why the request path must not write the line itself.** Before this, every
/// access-log line was written and flushed inline, holding the sink's lock. A
/// full disk, an NFS mount that stalls, a log file on a device doing GC — any
/// of those blocked the thread that was serving a request, and a proxy that
/// stops proxying because logging is slow has failed at its actual job.
///
/// **Why the queue is bounded.** An unbounded queue does not remove the
/// problem, it converts it: instead of stalling, the process grows until it is
/// killed. A bound turns "we cannot keep up" into a decision — and the decision
/// this project makes is to drop the line and count it, because a proxy that
/// keeps serving with a gap in its logs is better than one that stops.
/// [`metrics::ACCESS_LOG_DROPPED_TOTAL`] is how an operator finds out.
pub struct LogWriter {
    queue: SyncSender<WriterMessage>,
    /// ♻️ Finished records return their allocation here for the next request.
    buffers: Arc<ArrayQueue<String>>,
    /// 🧮 Lines the queue could not accept. Mirrored into a metric, and kept
    /// here so a test can read it without scraping Prometheus.
    dropped: Arc<AtomicU64>,
}

enum WriterMessage {
    Line(String),
    /// 🚿 Drain everything queued and acknowledge, so a test (or a shutdown)
    /// can wait for the sink to catch up without sleeping and hoping.
    Flush(std::sync::mpsc::SyncSender<()>),
}

/// 📦 Do not retain an attacker-inflated log record forever in the reuse pool.
const MAX_REUSABLE_LINE_BYTES: usize = 8 * 1024;

/// 🪵 Process-wide registry of named channels, so several servers referencing
/// one channel share a single writer.
///
/// Sharing is the whole point. Two `AccessLogger`s on one file would each have
/// their own queue and their own thread; the file mutex would keep individual
/// lines intact, but the two queues would drain independently and a burst on
/// one server could sit behind a stall on the other. One channel, one queue.
fn channel_registry() -> &'static Mutex<HashMap<String, Arc<AccessLogger>>> {
    static REGISTRY: OnceLock<Mutex<HashMap<String, Arc<AccessLogger>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 🪵 Returns the shared logger for a named channel, building it once.
///
/// A reload that reuses the same channel name keeps the existing writer rather
/// than spawning a second one — otherwise every reload would leak a thread and
/// leave the old queue draining into the same file.
pub fn register_channels(channels: &std::collections::BTreeMap<String, LogConfig>) {
    let mut registry = channel_registry()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for (name, config) in channels {
        // ♻️ A reload that names the same channel keeps the existing writer.
        // Rebuilding it would spawn a second thread writing the same file and
        // leak the first one, every reload, forever.
        if registry.contains_key(name) {
            continue;
        }
        match AccessLogger::from_config(Some(config)) {
            Ok(Some(logger)) => {
                registry.insert(name.clone(), Arc::new(logger));
            }
            Ok(None) => unreachable!("a channel always carries a config"),
            Err(error) => {
                // 🚫 Reported, not fatal. Losing one log destination must not
                // stop the server from starting and serving traffic.
                tracing::error!(error = %error, channel = %name, "❌ Could not open log channel");
            }
        }
    }
}

/// 🪵 Looks up an already-registered channel.
pub fn channel_logger(name: &str) -> Option<Arc<AccessLogger>> {
    channel_registry()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(name)
        .cloned()
}

/// 🔌 Every registered channel that subscribes to a log source.
///
/// A site block writes to a global channel in two ways, and only one of them
/// used to work at runtime. Naming the channel directly (`log audit` where a
/// global `log audit { … }` exists) resolved by name. The other way — a global
/// logger saying `include http.log.access.audit` — passed validation and then
/// received nothing, because nothing ever consulted `include`.
pub fn channels_admitting(source: &str) -> Vec<Arc<AccessLogger>> {
    channel_registry()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .values()
        .filter(|logger| logger.admits_source(source))
        .cloned()
        .collect()
}

/// 📏 Current size of the active log file, or `None` if it cannot be read.
fn current_size(path: &Path) -> Option<u64> {
    std::fs::metadata(path).ok().map(|m| m.len())
}

/// 🔄 Whether the active file has hit either rotation trigger.
fn should_rotate(rotation: &LogRotation, written: u64, opened_at: std::time::SystemTime) -> bool {
    let by_size = rotation
        .max_size_bytes
        .is_some_and(|limit| written >= limit);
    let by_age = rotation.max_age_secs.is_some_and(|max| {
        opened_at
            .elapsed()
            .is_ok_and(|elapsed| elapsed.as_secs() >= max)
    });
    let by_interval = rotation.roll_interval_secs.is_some_and(|interval| {
        interval > 0
            && opened_at
                .elapsed()
                .is_ok_and(|elapsed| elapsed.as_secs() >= interval)
    });
    // 🕰️ Whichever trigger arrives first wins, so a file with both a size
    // limit and a nightly time rolls on whichever comes up — the operator
    // asked for both bounds, not for one to mask the other.
    by_size || by_age || by_interval || crossed_a_scheduled_time(rotation, opened_at)
}

/// 🕰️ Whether a `roll_at` or `roll_minutes` boundary has passed since the file
/// was opened.
///
/// Both are calendar triggers rather than durations: `roll_at 00:00` means
/// midnight, not "24 hours from whenever this file happened to open". The
/// question is therefore whether a scheduled instant falls in the half-open
/// window between the file's open time and now.
///
/// 📌 Like upstream, this is only consulted when a line arrives. An idle log
/// does not roll at midnight and then sit empty; it rolls when it next has
/// something to write, which is the point at which the boundary matters.
fn crossed_a_scheduled_time(rotation: &LogRotation, opened_at: std::time::SystemTime) -> bool {
    use chrono::{DateTime, Local, Timelike};

    if rotation.roll_at.is_none() && rotation.roll_minutes.is_none() {
        return false;
    }
    let opened: DateTime<Local> = DateTime::from(opened_at);
    let now = Local::now();
    if now <= opened {
        return false;
    }

    // 🕐 `roll_minutes 0 30` rolls at every xx:00 and xx:30. A boundary was
    // crossed when the count of elapsed boundaries differs between the two
    // instants, which avoids enumerating them.
    if let Some(minutes) = &rotation.roll_minutes {
        for minute in parse_minute_list(minutes) {
            let elapsed_hours = |at: &DateTime<Local>| {
                let reached = at.minute() >= minute;
                at.timestamp().div_euclid(3600) + i64::from(reached)
            };
            if elapsed_hours(&now) > elapsed_hours(&opened) {
                return true;
            }
        }
    }

    if let Some(times) = &rotation.roll_at {
        for (hour, minute) in parse_time_list(times) {
            let elapsed_days = |at: &DateTime<Local>| {
                let reached = (at.hour(), at.minute()) >= (hour, minute);
                at.timestamp().div_euclid(86_400) + i64::from(reached)
            };
            if elapsed_days(&now) > elapsed_days(&opened) {
                return true;
            }
        }
    }
    false
}

/// 🕰️ The timestamp a rotated file carries in its name.
///
/// Sortable and human-readable, because that name is what an operator greps
/// when asked which file covers a given hour. It used to be epoch seconds,
/// which is neither, and which made `roll_local_time` meaningless — a Unix
/// timestamp has no timezone to express.
///
/// Colons are avoided on purpose: they are legal on Unix and not on Windows,
/// and a rotated log that cannot be copied to another machine is a poor
/// archive.
fn rotation_stamp(local: bool) -> String {
    const FORMAT: &str = "%Y-%m-%dT%H-%M-%S%.3f";
    if local {
        chrono::Local::now().format(FORMAT).to_string()
    } else {
        chrono::Utc::now().format(FORMAT).to_string()
    }
}

/// 🗜️ How rotated files are compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RotationCompression {
    None,
    Gzip,
    Zstd,
}

/// 🗜️ Resolves the two spellings that can ask for compression.
///
/// The older boolean `compress` says whether, and Caddy's `roll_compression`
/// says which. When both are present the algorithm wins, because naming one is
/// the more specific statement — and an unknown name is refused at
/// configuration time, so it cannot arrive here and quietly become gzip.
fn rotation_compression(rotation: &LogRotation) -> RotationCompression {
    match rotation.roll_compression.as_deref() {
        Some("none") => RotationCompression::None,
        Some("gzip") => RotationCompression::Gzip,
        Some("zstd") => RotationCompression::Zstd,
        _ if rotation.compress => RotationCompression::Gzip,
        _ => RotationCompression::None,
    }
}

/// 🕐 Reads `roll_minutes 0 30` into minute-of-hour values.
///
/// An unreadable entry is skipped with a warning rather than failing the
/// writer, matching upstream — but the warning matters, because a silently
/// ignored `roll_minutes 61` is a rotation the operator believes is armed.
fn parse_minute_list(value: &str) -> Vec<u32> {
    value
        .split_whitespace()
        .filter_map(|token| match token.parse::<u32>() {
            Ok(minute) if minute < 60 => Some(minute),
            _ => {
                tracing::warn!(value = %token, "⚠️ Ignoring an out-of-range roll_minutes entry");
                None
            }
        })
        .collect()
}

/// 🕰️ Reads `roll_at 00:00 12:00` into hour and minute pairs.
fn parse_time_list(value: &str) -> Vec<(u32, u32)> {
    value
        .split_whitespace()
        .filter_map(|token| {
            let (hour, minute) = token.split_once(':')?;
            match (hour.parse::<u32>(), minute.parse::<u32>()) {
                (Ok(hour), Ok(minute)) if hour < 24 && minute < 60 => Some((hour, minute)),
                _ => {
                    tracing::warn!(value = %token, "⚠️ Ignoring an unreadable roll_at entry");
                    None
                }
            }
        })
        .collect()
}

/// 🔄 Renames the active file aside, reopens it, and applies retention.
///
/// Returns the fresh handle, or `None` when anything failed — in which case the
/// caller keeps writing to the file it already has. **Failing to rotate must
/// never mean failing to log**: a permission problem on the directory is not a
/// reason to start dropping lines.
fn rotate(handle: &Arc<Mutex<File>>, path: &Path, rotation: &LogRotation) -> Option<()> {
    let rotated = path.with_extension(format!(
        "{}.{}",
        path.extension().and_then(|e| e.to_str()).unwrap_or("log"),
        rotation_stamp(rotation.roll_local_time)
    ));

    if let Err(error) = std::fs::rename(path, &rotated) {
        tracing::warn!(error = %error, path = %path.display(), "⚠️ Could not rotate access log");
        return None;
    }

    compress_rotated(&rotated, rotation_compression(rotation));
    apply_retention(path, rotation.keep);

    match reopen_shared_file(handle, path, rotation) {
        Ok(()) => Some(()),
        Err(error) => {
            tracing::error!(error = %error, "❌ Could not reopen access log after rotation");
            None
        }
    }
}

/// 🗜️ Gzips a rotated file in place, replacing it with a `.gz`.
///
/// Best effort: a failure leaves the uncompressed file, which is strictly
/// better than losing it.
fn compress_rotated(rotated: &Path, algorithm: RotationCompression) {
    let Ok(raw) = std::fs::read(rotated) else {
        return;
    };
    let (suffix, compressed) = match algorithm {
        RotationCompression::None => return,
        RotationCompression::Gzip => {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            if encoder.write_all(&raw).is_err() {
                return;
            }
            let Ok(bytes) = encoder.finish() else {
                return;
            };
            ("gz", bytes)
        }
        RotationCompression::Zstd => {
            // 📏 Level 3 is zstd's own default: it is the point the algorithm
            // is tuned around, and a rotated log is written once and read
            // rarely, so spending more CPU here buys little.
            let Ok(bytes) = zstd::stream::encode_all(raw.as_slice(), 3) else {
                return;
            };
            ("zst", bytes)
        }
    };

    let target = rotated.with_extension(format!(
        "{}.{suffix}",
        rotated
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("log")
    ));
    if std::fs::write(&target, compressed).is_ok() {
        let _ = std::fs::remove_file(rotated);
    }
}

/// 🗃️ Deletes the oldest rotated files beyond `keep`.
///
/// Rotation without retention only slows the disk filling up; this is the half
/// that actually prevents it. `None` keeps everything, deliberately — an
/// operator shipping logs off the box elsewhere may want exactly that.
fn apply_retention(active: &Path, keep: Option<usize>) {
    let Some(keep) = keep else { return };
    let Some(dir) = active.parent() else { return };
    let Some(stem) = active.file_name().and_then(|n| n.to_str()) else {
        return;
    };

    let mut rotated: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|candidate| {
            candidate
                .file_name()
                .and_then(|n| n.to_str())
                // 🎯 A rotated sibling starts with the active name and has more
                // after it; the active file itself must never be a candidate.
                .is_some_and(|name| name.starts_with(stem) && name != stem)
        })
        .collect();

    if rotated.len() <= keep {
        return;
    }
    // 🕰️ Names carry a unix timestamp, so lexical order is chronological.
    rotated.sort();
    let excess = rotated.len() - keep;
    for stale in rotated.into_iter().take(excess) {
        if let Err(error) = std::fs::remove_file(&stale) {
            tracing::warn!(error = %error, path = %stale.display(), "⚠️ Could not remove rotated log");
        }
    }
}

impl LogWriter {
    /// Spawns the writer thread for one sink.
    ///
    /// `capacity` is in lines, not bytes: the queue holds already-formatted
    /// strings, so a line is the unit an operator can reason about.
    #[cfg(test)]
    fn spawn(sink: LogSink, capacity: usize) -> Arc<Self> {
        Self::spawn_with_rotation(sink, capacity, LogRotation::default(), None)
    }

    /// Spawns the writer thread, optionally rotating a file sink.
    ///
    /// Rotation happens **on the writer thread**, between lines. That is the
    /// only place it can happen safely: renaming and reopening the file while a
    /// request thread held the handle would interleave a rename with a write,
    /// and gzipping a rotated file on the request path would be the same
    /// mistake as writing to it there.
    fn spawn_with_rotation(
        sink: LogSink,
        capacity: usize,
        rotation: LogRotation,
        path: Option<PathBuf>,
    ) -> Arc<Self> {
        let (queue, receiver) = std::sync::mpsc::sync_channel::<WriterMessage>(capacity);
        let dropped = Arc::new(AtomicU64::new(0));
        let buffers = Arc::new(ArrayQueue::new(capacity));
        let writer_buffers = Arc::clone(&buffers);

        // 🧵 A plain OS thread rather than a Tokio task: the work is blocking
        // file I/O, and putting it on the runtime would occupy a worker that
        // requests need. It also keeps logging alive during shutdown, after
        // the runtime has stopped accepting new tasks.
        std::thread::Builder::new()
            .name("pingclair-access-log".into())
            .spawn(move || writer::run(receiver, sink, rotation, path, writer_buffers))
            .expect("access log writer thread can be spawned");

        let writer = Arc::new(Self {
            queue,
            buffers,
            dropped,
        });
        writer::register(&writer);
        writer
    }

    /// 📤 Queues a line, or drops it. **Never blocks.**
    ///
    /// `try_send` is the whole point: `send` would block once the queue filled,
    /// which is exactly the stall this type exists to prevent.
    fn submit(&self, line: String) {
        match self.queue.try_send(WriterMessage::Line(line)) {
            Ok(()) => {}
            Err(TrySendError::Full(message) | TrySendError::Disconnected(message)) => {
                let WriterMessage::Line(line) = message else {
                    unreachable!("submit only sends access-log lines")
                };
                self.recycle_buffer(line);
                self.dropped.fetch_add(1, Ordering::Relaxed);
                ACCESS_LOG_DROPPED_TOTAL.inc();
            }
        }
    }

    /// ♻️ Takes a cleared allocation returned by the writer, or creates one
    /// while the pool is warming up.
    fn take_buffer(&self, minimum_capacity: usize) -> String {
        let mut buffer = self.buffers.pop().unwrap_or_default();
        buffer.clear();
        if buffer.capacity() < minimum_capacity {
            buffer.reserve(minimum_capacity);
        }
        buffer
    }

    /// ♻️ Returns an ordinary record allocation to the bounded pool.
    fn recycle_buffer(&self, mut buffer: String) {
        if buffer.capacity() > MAX_REUSABLE_LINE_BYTES {
            return;
        }
        buffer.clear();
        let _ = self.buffers.push(buffer);
    }

    /// 🧮 How many lines have been dropped since start.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// 🚿 Blocks until everything queued so far has been written.
    ///
    /// For shutdown and for tests. Never called from the request path.
    pub fn flush(&self) {
        let (ack, wait) = std::sync::mpsc::sync_channel(0);
        if self.queue.send(WriterMessage::Flush(ack)).is_ok() {
            let _ = wait.recv();
        }
    }
}

impl AccessLogger {
    /// Build a logger from a server's `LogConfig`.
    ///
    /// Returns `Ok(None)` when the server has no `log` block, so callers keep
    /// the previous process-wide `tracing` behavior instead of silently
    /// losing lines.
    pub fn from_config(config: Option<&LogConfig>) -> std::io::Result<Option<Self>> {
        let Some(config) = config else {
            return Ok(None);
        };

        let sink = match &config.output {
            LogOutput::Stdout => LogSink::Stdout,
            LogOutput::Stderr => LogSink::Stderr,
            LogOutput::File(path) => LogSink::File(open_shared_file(path, &config.rotation)?),
        };
        // 🔄 Rotation only applies to a file we own. Rotating stdout would mean
        // renaming whatever the service manager pointed it at.
        let rotate_path = match &config.output {
            LogOutput::File(path) if config.rotation.is_enabled() => Some(PathBuf::from(path)),
            _ => None,
        };

        // 🚦 `level` filters records by severity. An unknown name is refused
        // rather than treated as the default: a level that silently becomes
        // `info` hides the mistake until someone wonders why the log they
        // meant to silence is still growing.
        let level = match config.level.as_deref() {
            None => LEVEL_INFO,
            Some("trace") => LEVEL_TRACE,
            Some("debug") => LEVEL_DEBUG,
            Some("info") => LEVEL_INFO,
            Some("warn") => LEVEL_WARN,
            Some("error") => LEVEL_ERROR,
            Some(other) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("unknown log level `{other}`"),
                ));
            }
        };

        let compiled_transform = match &config.format {
            LogFormat::Transform(template_cfg) => Some(
                pingclair_core::config::CompiledLogTemplate::compile(template_cfg).map_err(
                    |error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error),
                )?,
            ),
            LogFormat::Text | LogFormat::Json => None,
        };
        let include_tls =
            config.include_tls || compiled_transform.as_ref().is_some_and(|t| t.needs_tls());

        let (exclude_fields, exclude_extras, exclude_request_headers, exclude_response_headers) =
            compile_log_exclusions(&config.exclude_fields)
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
        let request_headers = config
            .request_headers
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .collect();
        let response_headers = config
            .response_headers
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .collect();

        Ok(Some(Self {
            format: config.format.clone(),
            compiled_transform,
            exclude_fields,
            exclude_extras,
            exclude_request_headers,
            exclude_response_headers,
            // 📏 1024 lines. Big enough to absorb a burst that a healthy sink
            // drains in milliseconds, small enough that a stalled sink costs
            // bounded memory rather than growing until the box dies.
            writer: LogWriter::spawn_with_rotation(
                sink,
                1024,
                config.rotation.clone(),
                rotate_path,
            ),
            request_headers,
            response_headers,
            include_tls,
            namespaces: NamespaceFilter::new(config.include.clone(), config.exclude.clone()),
            sampling: config.sampling.map(SamplingWindow::new),
            level,
        }))
    }

    /// 🔌 Whether this destination subscribes to a given log source.
    pub fn admits_source(&self, source: &str) -> bool {
        self.namespaces.admits(source)
    }

    fn included(&self, field: &str) -> bool {
        // ⚡ Most loggers exclude nothing. A tiny linear list avoids hashing
        // every field of every record and returns after one length check.
        !self.exclude_fields.iter().any(|excluded| excluded == field)
    }

    pub(super) fn is_extra_excluded(&self, name: &str) -> bool {
        self.exclude_extras.iter().any(|excluded| excluded == name)
    }

    pub(super) fn is_request_header_excluded(&self, name: &str) -> bool {
        self.exclude_request_headers
            .iter()
            .any(|excluded| excluded == name)
    }

    pub(super) fn is_response_header_excluded(&self, name: &str) -> bool {
        self.exclude_response_headers
            .iter()
            .any(|excluded| excluded == name)
    }

    /// Format and write one entry.
    ///
    /// Failures are reported through `tracing` and then dropped: a log sink
    /// that cannot be written must never take down the request that produced
    /// the line.
    pub fn log(&self, entry: &AccessEntry<'_>) {
        // 🚦 Records are informational; a logger set above that keeps none.
        if ACCESS_RECORD_LEVEL < self.level {
            return;
        }
        // 🎲 Decided before the line is formatted, because formatting is the
        // expensive part and a sampled entry is one nobody will ever read.
        if let Some(sampling) = &self.sampling
            && !sampling.admits()
        {
            return;
        }
        let line = match self.format {
            LogFormat::Json => self.format_json(entry),
            LogFormat::Text => self.format_text(entry),
            LogFormat::Transform(_) => match self.compiled_transform.as_ref() {
                Some(compiled) => self.format_transform(entry, compiled),
                None => self.format_text(entry),
            },
        };

        // 🚦 Hand off and return. Whether the line reaches the disk is the
        // writer thread's problem; whether the request finishes is not.
        self.writer.submit(line);
    }

    /// 🚿 Blocks until queued lines have been written. Shutdown and tests only.
    pub fn flush(&self) {
        self.writer.flush();
    }

    /// 🧮 Lines dropped because the queue was full.
    pub fn dropped(&self) -> u64 {
        self.writer.dropped()
    }

    // The last field's macro expansion writes `first` without reading it
    // again — inherent to a comma-separating flag, not a bug.
    #[allow(unused_assignments)]
    fn format_json(&self, entry: &AccessEntry<'_>) -> String {
        // 📦 A normal structured record with both header maps is about 650 bytes.
        // Reserving 320 forced every request through a second allocation.
        let mut out = self.writer.take_buffer(768);
        out.push('{');
        let mut first = true;

        macro_rules! raw_field {
            ($name:literal, $value:expr) => {
                if self.included($name) {
                    if !first {
                        out.push(',');
                    }
                    first = false;
                    out.push('"');
                    out.push_str($name);
                    out.push_str("\":");
                    let _ = write!(out, "{}", $value);
                }
            };
        }
        macro_rules! str_field {
            ($name:literal, $value:expr) => {
                if self.included($name) {
                    if !first {
                        out.push(',');
                    }
                    first = false;
                    out.push('"');
                    out.push_str($name);
                    out.push_str("\":\"");
                    escape_json_into(&mut out, $value);
                    out.push('"');
                }
            };
        }
        macro_rules! display_str_field {
            ($name:literal, $value:expr) => {
                if self.included($name) {
                    if !first {
                        out.push(',');
                    }
                    first = false;
                    out.push('"');
                    out.push_str($name);
                    out.push_str("\":\"");
                    write_json_display(&mut out, $value);
                    out.push('"');
                }
            };
        }

        // 🕰️ First, matching the place a timestamp holds in Caddy's own record.
        // Caddy's value is a float and so is this one: whole seconds would say a
        // fast request happened in the same second as a thousand others, and a
        // `jq` pipeline comparing the two servers' output should not have to
        // contend with two numeric shapes.
        raw_field!("ts", entry.started_unix);
        str_field!("request_id", entry.request_id);
        str_field!("method", entry.method);
        str_field!("host", entry.host);
        str_field!("path", entry.path);
        raw_field!("status", entry.status);
        raw_field!("bytes", entry.bytes);
        raw_field!("duration_ms", Millis(entry.duration_ms));
        if let Some(ttfb) = entry.ttfb_ms {
            raw_field!("ttfb_ms", Millis(ttfb));
        }
        display_str_field!("client_ip", entry.client_ip);
        if let Some(route) = entry.route {
            str_field!("route", route);
        }
        if let Some(upstream) = entry.upstream {
            display_str_field!("upstream", upstream);
        }
        str_field!("protocol", entry.protocol);
        if !self.is_request_header_excluded("user-agent") {
            str_field!("user_agent", entry.user_agent);
        }
        if !self.is_request_header_excluded("referer") {
            str_field!("referer", entry.referer);
        }
        if let Some(error) = entry.error {
            str_field!("error", error);
        }
        for (name, value) in entry.extra {
            if !self.is_extra_excluded(name) {
                if !first {
                    out.push(',');
                }
                first = false;
                out.push('"');
                escape_json_into(&mut out, name);
                out.push_str("\":\"");
                escape_json_into(&mut out, value);
                out.push('"');
            }
        }
        // 🔐 TLS details go in as ordinary fields; they are already strings
        // from the handshake and carry nothing client-controlled.
        if self.include_tls
            && let Some(version) = entry.tls_version
        {
            str_field!("tls_version", version);
        }
        if self.include_tls
            && let Some(cipher) = entry.tls_cipher
        {
            str_field!("tls_cipher", cipher);
        }

        // 🏷️ Headers are nested under one object per direction rather than
        // flattened, so a header called `status` cannot collide with the
        // status field and quietly overwrite it.
        if self.included("request_headers")
            && let Some(headers) = entry.request_headers
        {
            write_headers_json(
                &mut out,
                "request_headers",
                headers,
                &self.request_headers,
                &self.exclude_request_headers,
                &mut first,
            );
        }
        if self.included("response_headers")
            && let Some(headers) = entry.response_headers
        {
            write_headers_json(
                &mut out,
                "response_headers",
                headers,
                &self.response_headers,
                &self.exclude_response_headers,
                &mut first,
            );
        }

        out.push('}');
        out
    }

    fn format_text(&self, entry: &AccessEntry<'_>) -> String {
        let mut out = self.writer.take_buffer(220);

        if self.included("client_ip") {
            let _ = write!(out, "{} ", entry.client_ip);
        }
        if self.included("method") {
            out.push_str(entry.method);
            out.push(' ');
        }
        if self.included("host") {
            out.push_str(entry.host);
        }
        if self.included("path") {
            out.push_str(entry.path);
        }
        if self.included("protocol") {
            out.push(' ');
            out.push_str(entry.protocol);
        }
        if self.included("status") {
            let _ = write!(out, " {}", entry.status);
        }
        if self.included("bytes") {
            let _ = write!(out, " {}", entry.bytes);
        }
        if self.included("duration_ms") {
            let _ = write!(out, " {}ms", Millis(entry.duration_ms));
        }
        if let Some(ttfb) = entry.ttfb_ms
            && self.included("ttfb_ms")
        {
            let _ = write!(out, " ttfb={}ms", Millis(ttfb));
        }
        if let Some(route) = entry.route
            && self.included("route")
        {
            let _ = write!(out, " route={route}");
        }
        if let Some(upstream) = entry.upstream
            && self.included("upstream")
        {
            let _ = write!(out, " upstream={upstream}");
        }
        if self.included("request_id") {
            let _ = write!(out, " id={}", entry.request_id);
        }
        if self.included("user_agent") && !self.is_request_header_excluded("user-agent") {
            let _ = write!(out, " ua=\"{}\"", entry.user_agent);
        }
        if self.included("referer")
            && !self.is_request_header_excluded("referer")
            && entry.referer != "-"
        {
            let _ = write!(out, " referer=\"{}\"", entry.referer);
        }
        if let Some(error) = entry.error
            && self.included("error")
        {
            let _ = write!(out, " error=\"{error}\"");
        }
        for (name, value) in entry.extra {
            if !self.is_extra_excluded(name) {
                let _ = write!(out, " {name}=\"{value}\"");
            }
        }

        out
    }
}

/// 🙈 A formatting adapter that JSON-escapes every displayed fragment without
/// materializing the complete value in a temporary string first.
struct JsonEscapeWriter<'a>(&'a mut String);

impl fmt::Write for JsonEscapeWriter<'_> {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        escape_json_into(self.0, value);
        Ok(())
    }
}

fn write_json_display(out: &mut String, value: impl fmt::Display) {
    let mut writer = JsonEscapeWriter(out);
    let _ = write!(writer, "{value}");
}

/// ⚡ Precomputes canonical field, extra, and header exclusions once at logger load time.
type CompiledLogExclusions = (Vec<String>, Vec<String>, Vec<String>, Vec<String>);

fn compile_log_exclusions(raw: &[String]) -> Result<CompiledLogExclusions, String> {
    let mut fields = Vec::new();
    let mut extras = Vec::new();
    let mut request_headers = Vec::new();
    let mut response_headers = Vec::new();

    for item in raw {
        match pingclair_core::config::parse_log_filter_field(item)? {
            pingclair_core::config::LogFilterTarget::Field(name) => {
                if !fields.iter().any(|existing| existing == name) {
                    fields.push(name.to_string());
                }
            }
            pingclair_core::config::LogFilterTarget::Extra(key) => {
                if !extras.contains(&key) {
                    extras.push(key);
                }
            }
            pingclair_core::config::LogFilterTarget::RequestHeader(name) => {
                if !request_headers.contains(&name) {
                    request_headers.push(name);
                }
            }
            pingclair_core::config::LogFilterTarget::ResponseHeader(name) => {
                if !response_headers.contains(&name) {
                    response_headers.push(name);
                }
            }
        }
    }

    Ok((fields, extras, request_headers, response_headers))
}

/// 🏷️ Serializes a borrowed header map directly into the final JSON buffer.
///
/// An empty configured list means every header. Named lists narrow that set.
/// Excluded lowercased names are skipped before any key or value is appended.
/// Sensitive values are replaced before any byte is appended.
fn write_headers_json(
    out: &mut String,
    label: &str,
    headers: LogHeaders<'_>,
    wanted: &[String],
    excluded: &[String],
    first_field: &mut bool,
) {
    let mut wrote_header = false;
    {
        let mut write_header = |name: &str, value: &http::HeaderValue| {
            if !wrote_header {
                if !*first_field {
                    out.push(',');
                }
                *first_field = false;
                out.push('"');
                out.push_str(label);
                out.push_str("\":{");
                wrote_header = true;
            } else {
                out.push(',');
            }

            write_header_pair_json(out, name, value);
        };

        if wanted.is_empty() {
            // 📌 `HeaderMap` already lowercases names. Recording that canonical
            // spelling avoids allocating a second name per field.
            for (name, value) in headers.0 {
                if excluded.iter().any(|item| item == name.as_str()) {
                    continue;
                }
                write_header(name.as_str(), value);
            }
        } else {
            for name in wanted {
                if excluded.iter().any(|item| item == name.as_str()) {
                    continue;
                }
                if let Some(value) = headers.0.get(name.as_str()) {
                    write_header(name, value);
                }
            }
        }
    }

    if wrote_header {
        out.push('}');
    }
}

/// 🙈 Appends one `"name":"value"` JSON pair with default secret redaction.
fn write_header_pair_json(out: &mut String, name: &str, value: &http::HeaderValue) {
    out.push('"');
    escape_json_into(out, name);
    out.push_str("\":\"");
    if crate::redaction::is_sensitive_header(name) {
        escape_json_into(out, crate::redaction::REDACTED);
    } else if name.eq_ignore_ascii_case("referer") {
        match value.to_str() {
            Ok(raw) => {
                let redacted = crate::redaction::redact_referer(raw);
                escape_json_into(out, redacted.as_ref());
            }
            Err(_) => escape_json_into(out, "<binary>"),
        }
    } else {
        escape_json_into(out, value.to_str().unwrap_or("<binary>"));
    }
    out.push('"');
}

/// Escape a string into a JSON string body (without the surrounding quotes).
///
/// A request path or User-Agent is attacker-controlled, so an unescaped
/// quote or control byte would let a client forge extra JSON fields in the
/// log — a log-injection bug, not just a formatting one.
fn escape_json_into(out: &mut String, value: &str) {
    let bytes = value.as_bytes();
    let mut unescaped_start = 0;
    for (index, byte) in bytes.iter().copied().enumerate() {
        let escaped = match byte {
            b'"' => Some("\\\""),
            b'\\' => Some("\\\\"),
            b'\n' => Some("\\n"),
            b'\r' => Some("\\r"),
            b'\t' => Some("\\t"),
            0x00..=0x1f => Some(""),
            _ => None,
        };
        let Some(escaped) = escaped else { continue };

        // ⚡ Special JSON bytes are ASCII, so their indices are always UTF-8
        // boundaries and the safe run can be copied in one operation.
        out.push_str(&value[unescaped_start..index]);
        if escaped.is_empty() {
            let _ = write!(out, "\\u{byte:04x}");
        } else {
            out.push_str(escaped);
        }
        unescaped_start = index + 1;
    }
    out.push_str(&value[unescaped_start..]);
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn entry<'a>() -> AccessEntry<'a> {
        AccessEntry {
            // 🕰️ Fixed, so two records rendered from this fixture are
            // byte-for-byte identical. That a live request gets a real clock
            // reading is covered separately by
            // `unix_started_at_places_a_record_when_its_request_started`.
            started_unix: 1_758_600_000.125,
            request_id: "abc-1",
            method: "GET",
            host: "example.com",
            path: "/api/users",
            status: 200,
            bytes: 1234,
            duration_ms: 42.0,
            ttfb_ms: Some(7.0),
            client_ip: "203.0.113.9".parse().unwrap(),
            route: Some("/api/*"),
            upstream: Some(LogUpstream::Text("10.0.0.2:8080")),
            user_agent: "curl/8",
            referer: "-",
            protocol: "HTTP/1.1",
            error: None,
            extra: &[],
            request_headers: None,
            response_headers: None,
            tls_version: None,
            tls_cipher: None,
        }
    }

    pub(super) fn logger(format: LogFormat, exclude: Vec<String>) -> AccessLogger {
        let compiled_transform = match &format {
            LogFormat::Transform(template_cfg) => Some(
                pingclair_core::config::CompiledLogTemplate::compile(template_cfg)
                    .expect("valid transform template in test fixture"),
            ),
            LogFormat::Text | LogFormat::Json => None,
        };
        AccessLogger {
            format,
            compiled_transform,
            exclude_fields: exclude,
            exclude_extras: Vec::new(),
            exclude_request_headers: Vec::new(),
            exclude_response_headers: Vec::new(),
            writer: LogWriter::spawn(LogSink::Stdout, 1024),
            request_headers: Vec::new(),
            response_headers: Vec::new(),
            include_tls: false,
            namespaces: NamespaceFilter::default(),
            sampling: None,
            level: LEVEL_INFO,
        }
    }

    // MARK: - Sampling

    fn window(interval_secs: u64, first: usize, thereafter: usize) -> SamplingWindow {
        SamplingWindow::new(pingclair_core::config::LogSampling {
            interval_secs,
            first,
            thereafter,
        })
    }

    /// 🎲 The first `first` entries are kept, then one in every `thereafter`.
    #[test]
    fn the_first_entries_are_kept_then_one_in_every_thereafter() {
        let sampling = window(3600, 3, 4);
        // 🥇 The opening burst goes through untouched.
        assert!(sampling.admits());
        assert!(sampling.admits());
        assert!(sampling.admits());
        // 📉 Then entries 4, 5, 6 are dropped and 7 — the fourth after the
        // first three — is kept.
        assert!(!sampling.admits());
        assert!(!sampling.admits());
        assert!(!sampling.admits());
        assert!(sampling.admits());
        assert!(!sampling.admits());
    }

    /// 🚫 `thereafter 0` keeps only the opening entries, and is not a divide by zero.
    #[test]
    fn thereafter_zero_keeps_nothing_after_the_first() {
        let sampling = window(3600, 2, 0);
        assert!(sampling.admits());
        assert!(sampling.admits());
        for _ in 0..10 {
            assert!(!sampling.admits());
        }
    }

    /// 🪟 A new window restores the full allowance.
    #[test]
    fn the_allowance_returns_when_the_window_rolls() {
        // ⏱️ A window shorter than the test's own runtime, so the second call
        // is guaranteed to land in a fresh one.
        let sampling = window(0, 1, 0);
        assert!(sampling.admits(), "the first entry of the first window");
        assert!(!sampling.admits(), "the allowance is spent");

        std::thread::sleep(std::time::Duration::from_millis(1_100));
        assert!(
            sampling.admits(),
            "a fresh window must restore the allowance, not stay exhausted"
        );
    }

    /// 🧭 Zero means "unset", and takes upstream's defaults rather than
    /// being read literally.
    ///
    /// Read literally, `first: 0` would drop everything and `interval: 0`
    /// would expire the window on every entry — a tuning knob turned into an
    /// outage of the log.
    #[test]
    fn unset_sampling_fields_take_the_upstream_defaults() {
        let sampling = window(0, 0, 0);
        assert_eq!(sampling.first, 100);
        assert_eq!(sampling.interval_nanos, 1_000_000_000);
    }

    /// 🈳 A logger without a sampling policy keeps every line.
    #[test]
    fn no_policy_means_no_sampling() {
        let logger = logger(LogFormat::Json, Vec::new());
        assert!(logger.sampling.is_none());
    }

    // MARK: - Namespace selection

    /// 🈳 No lists at all is the common case and admits everything.
    #[test]
    fn an_empty_filter_admits_every_source() {
        let filter = NamespaceFilter::default();
        assert!(filter.admits("http.log.access.audit"));
        assert!(filter.admits("tls"));
    }

    /// 🔌 An `include` list is a requirement, and matches whole labels only.
    #[test]
    fn include_admits_the_namespace_and_everything_under_it() {
        let filter = NamespaceFilter::new(vec!["http.log.access".to_string()], Vec::new());
        assert!(filter.admits("http.log.access"), "the namespace itself");
        assert!(filter.admits("http.log.access.audit"), "and below it");
        assert!(
            !filter.admits("http.log.error"),
            "a sibling is not included"
        );
        assert!(!filter.admits("tls"), "an unrelated source is not included");
    }

    /// 📌 The trailing dot is what stops a shared prefix from matching.
    ///
    /// Without it `foo.b` would match a namespace of `foo.bar`, which is the
    /// bug the appended dot exists to prevent upstream.
    #[test]
    fn a_partial_label_is_not_a_match() {
        let filter = NamespaceFilter::new(vec!["foo.bar".to_string()], Vec::new());
        assert!(filter.admits("foo.bar.baz"));
        assert!(!filter.admits("foo.b"));
        assert!(!filter.admits("foo.barn"));
    }

    /// 🥇 When both lists match, the longer namespace wins.
    #[test]
    fn the_longest_matching_namespace_decides() {
        // 🎯 Include the whole access tree but carve one logger out of it.
        let filter = NamespaceFilter::new(
            vec!["http.log.access".to_string()],
            vec!["http.log.access.noisy".to_string()],
        );
        assert!(filter.admits("http.log.access.audit"));
        assert!(!filter.admits("http.log.access.noisy"));
        assert!(!filter.admits("http.log.access.noisy.deeper"));
    }

    /// ⭐ `*` excludes every module logger; `.` excludes the core's own.
    #[test]
    fn the_two_special_exclusions_are_not_ordinary_namespaces() {
        let everything = NamespaceFilter::new(Vec::new(), vec!["*".to_string()]);
        assert!(!everything.admits("http.log.access.audit"));
        assert!(everything.admits("."), "`*` does not cover the core");

        let core = NamespaceFilter::new(Vec::new(), vec![".".to_string()]);
        assert!(!core.admits("."));
        assert!(core.admits("http.log.access.audit"));
    }

    /// 🚫 Excluding without including admits everything else.
    #[test]
    fn exclude_alone_removes_only_what_it_names() {
        let filter = NamespaceFilter::new(Vec::new(), vec!["http.log.error".to_string()]);
        assert!(filter.admits("http.log.access.audit"));
        assert!(!filter.admits("http.log.error"));
        assert!(!filter.admits("http.log.error.detail"));
    }

    // MARK: - Host selection

    /// 🧪 Builds targets from `(hostnames, tag)` pairs, where the tag is
    /// recoverable afterwards through the logger's `exclude` set.
    fn targets(entries: &[(&[&str], &str)]) -> LogTargets {
        LogTargets::new(
            entries
                .iter()
                .map(|(hostnames, tag)| {
                    (
                        hostnames.iter().map(|host| host.to_string()).collect(),
                        Arc::new(logger(LogFormat::Json, vec![tag.to_string()])),
                    )
                })
                .collect(),
        )
    }

    /// 🔖 The tags of the destinations a host reaches, in selection order.
    fn selected(targets: &LogTargets, host: &str) -> Vec<String> {
        targets
            .select(host)
            .map(|logger| logger.exclude_fields.first().cloned().unwrap_or_default())
            .collect()
    }

    /// 🏠 A logger without `hostnames` takes everything; one with them does not.
    #[test]
    fn hostnames_restrict_a_logger_to_its_own_hosts() {
        let targets = targets(&[
            (&[][..], "everything"),
            (&["a.example.com"][..], "only-a"),
            (&["b.example.com"][..], "only-b"),
        ]);

        assert_eq!(
            selected(&targets, "a.example.com"),
            ["everything", "only-a"]
        );
        assert_eq!(
            selected(&targets, "b.example.com"),
            ["everything", "only-b"]
        );
        // 🎯 The whole point: before this, every destination saw every request,
        // so `only-a` received b.example.com's lines too.
        assert_eq!(selected(&targets, "c.example.com"), ["everything"]);
    }

    /// 🔌 A port on the request host must not defeat the match.
    #[test]
    fn the_port_is_stripped_before_matching() {
        let targets = targets(&[(&["a.example.com"][..], "only-a")]);
        assert_eq!(selected(&targets, "a.example.com:8443"), ["only-a"]);
    }

    /// ⭐ Wildcards match a leading run of labels, and only that.
    ///
    /// Upstream rewrites the host's labels to `*` one at a time without
    /// restoring the previous one, so `a.b.c` is looked up as `*.b.c`,
    /// `*.*.c`, `*.*.*`. A pattern with a star after a real label is therefore
    /// unreachable, and we reproduce that rather than being more generous.
    #[test]
    fn wildcards_match_only_a_leading_run_of_labels() {
        let targets = targets(&[
            (&["*.example.com"][..], "sub"),
            (&["*.*.com"][..], "two-deep"),
            (&["a.*.com"][..], "unreachable"),
        ]);

        assert_eq!(selected(&targets, "www.example.com"), ["sub", "two-deep"]);
        assert_eq!(selected(&targets, "a.other.com"), ["two-deep"]);
        // 🚫 Same label count, and the literal label agrees — still no match,
        // because upstream never generates this pattern.
        assert!(!selected(&targets, "a.other.com").contains(&"unreachable".to_string()));
        // 🔢 The label count has to agree; `*.example.com` is not a suffix rule.
        assert_eq!(
            selected(&targets, "deep.www.example.com"),
            Vec::<String>::new()
        );
        assert_eq!(selected(&targets, "example.com"), Vec::<String>::new());
    }

    /// 📶 An exact hostname is offered before a wildcard, and a narrower
    /// wildcard before a broader one.
    #[test]
    fn exact_hosts_are_selected_before_wildcards() {
        let targets = targets(&[
            (&["*.*.com"][..], "broad"),
            (&["*.example.com"][..], "narrow"),
            (&["www.example.com"][..], "exact"),
        ]);
        assert_eq!(
            selected(&targets, "www.example.com"),
            ["exact", "narrow", "broad"]
        );
    }

    /// 🈳 No configured destination means the caller keeps tracing output.
    #[test]
    fn no_destinations_is_reported_as_empty() {
        assert!(LogTargets::default().is_empty());
        assert!(!targets(&[(&[][..], "one")]).is_empty());
    }

    #[test]
    fn json_contains_every_required_field() {
        let out = logger(LogFormat::Json, vec![]).format_json(&entry());
        for expected in [
            "\"request_id\":\"abc-1\"",
            "\"method\":\"GET\"",
            "\"status\":200",
            "\"bytes\":1234",
            "\"duration_ms\":42",
            "\"ttfb_ms\":7",
            "\"client_ip\":\"203.0.113.9\"",
            "\"route\":\"/api/*\"",
            "\"upstream\":\"10.0.0.2:8080\"",
        ] {
            assert!(out.contains(expected), "missing {expected} in {out}");
        }
        assert!(out.starts_with('{') && out.ends_with('}'));
    }

    #[test]
    fn json_is_parseable() {
        let out = logger(LogFormat::Json, vec![]).format_json(&entry());
        let parsed: serde_json::Value = serde_json::from_str(&out)
            .unwrap_or_else(|e| panic!("emitted invalid JSON: {e}\n{out}"));
        assert_eq!(parsed["status"], 200);
        assert_eq!(parsed["route"], "/api/*");
    }

    /// ⏱️ A sub-millisecond request keeps its duration.
    ///
    /// Whole milliseconds rendered every fast request as `0`, so an average or
    /// a percentile computed from the file could not tell "fast" from
    /// "instant" — and could not be compared with the reference
    /// implementation's seconds-as-float (#160). Whole milliseconds keep the
    /// exact bytes they always had.
    #[test]
    fn a_sub_millisecond_duration_survives_into_json_and_text() {
        let mut e = entry();
        e.duration_ms = 0.045;
        e.ttfb_ms = Some(0.045);
        let json = logger(LogFormat::Json, vec![]).format_json(&e);
        assert!(json.contains("\"duration_ms\":0.045"), "{json}");
        assert!(json.contains("\"ttfb_ms\":0.045"), "{json}");
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["duration_ms"], 0.045);

        let text = logger(LogFormat::Text, vec![]).format_text(&e);
        assert!(text.contains(" 0.045ms"), "{text}");

        // 📌 A whole millisecond is unchanged, so a pipeline that already
        // parsed `"duration_ms":42` still does.
        e.duration_ms = 42.0;
        let json = logger(LogFormat::Json, vec![]).format_json(&e);
        assert!(json.contains("\"duration_ms\":42,"), "{json}");
    }

    /// 🔢 The millisecond spelling, at the edges.
    #[test]
    fn millisecond_spelling_trims_only_trailing_zeros() {
        let rendered = |value: f64| Millis(value).to_string();
        assert_eq!(rendered(0.0), "0");
        assert_eq!(rendered(0.045), "0.045");
        assert_eq!(rendered(1.5), "1.5");
        assert_eq!(rendered(42.0), "42");
        assert_eq!(rendered(42.25), "42.25");
        assert_eq!(rendered(1000.0), "1000");
        // 🧮 Rounded to microseconds, which is the resolution the field
        // promises; the fourth decimal cannot survive it.
        assert_eq!(rendered(0.000_4), "0");
        assert_eq!(rendered(0.000_6), "0.001");
        // 🚫 A negative duration is not a thing a clock can produce, and the
        // formatter refuses to print one.
        assert_eq!(rendered(-1.0), "0");
    }

    /// 🕰️ A record says when its request started.
    ///
    /// 🤡 It used to say nothing about time at all. A collector reading arrival
    /// time instead of the record is wrong after any restart, rotation or
    /// buffering, and a timestamp is the one field a log line cannot recover
    /// later — which is why its absence was worse than the rest of the schema
    /// differences put together.
    #[test]
    fn json_carries_the_record_timestamp() {
        let e = entry();
        let out = logger(LogFormat::Json, vec![]).format_json(&e);
        let parsed: serde_json::Value = serde_json::from_str(&out)
            .unwrap_or_else(|error| panic!("emitted invalid JSON: {error}\n{out}"));
        let ts = parsed["ts"]
            .as_f64()
            .unwrap_or_else(|| panic!("`ts` must be a number, got {}", parsed["ts"]));
        assert_eq!(ts, e.started_unix, "`ts` must be the entry's start time");
        // 📌 Seconds since the epoch with a fractional part is the shape Caddy
        // writes. Whole seconds would mean the fraction had been dropped, which
        // is the difference between this field and the one a Caddy dashboard
        // already parses.
        assert!(
            out.contains("\"ts\":1758600000.125"),
            "a fractional Unix timestamp must survive formatting: {out}"
        );
    }

    /// 📌 `ts` is an addition, not a schema change: a pipeline reading the old
    /// keys must see the identical record. The exact key set is what proves no
    /// key was renamed, dropped or duplicated along the way — a schema drifts
    /// one key at a time, which is why this asserts the whole object.
    #[test]
    fn the_timestamp_is_the_only_new_json_field() {
        let out = logger(LogFormat::Json, vec![]).format_json(&entry());
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        let mut keys: Vec<&str> = parsed
            .as_object()
            .expect("a record is a JSON object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "bytes",
                "client_ip",
                "duration_ms",
                "host",
                "method",
                "path",
                "protocol",
                "referer",
                "request_id",
                "route",
                "status",
                "ts",
                "ttfb_ms",
                "upstream",
                "user_agent",
            ],
        );
    }

    /// 🕰️ The timestamp places a record where its request *started*, not where
    /// its request finished. A slow request logged at its end would otherwise
    /// appear in a shipper's timeline beside requests that arrived after it,
    /// which is the ordering bug a timestamp exists to make impossible.
    #[test]
    fn unix_started_at_places_a_record_when_its_request_started() {
        let started = std::time::Instant::now() - std::time::Duration::from_secs(5);
        let ts = unix_started_at(started);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("the test clock is after the epoch")
            .as_secs_f64();
        assert!(
            (now - ts - 5.0).abs() < 0.5,
            "a request started five seconds ago must be dated five seconds ago, \
             got {ts} against {now}"
        );
    }

    /// A client-controlled field must not be able to forge extra JSON keys.
    #[test]
    fn json_escapes_client_controlled_fields() {
        let mut e = entry();
        e.path = "/x\",\"status\":999,\"injected\":\"";
        e.user_agent = "bad\nagent\twith\"quotes";
        let out = logger(LogFormat::Json, vec![]).format_json(&e);

        let parsed: serde_json::Value = serde_json::from_str(&out)
            .unwrap_or_else(|err| panic!("injection broke JSON: {err}\n{out}"));
        // status must still be the real one, not the injected 999.
        assert_eq!(parsed["status"], 200);
        assert!(parsed.get("injected").is_none(), "log injection succeeded");
        assert_eq!(parsed["user_agent"], "bad\nagent\twith\"quotes");
    }

    #[test]
    fn excluded_fields_are_dropped_in_both_formats() {
        let excl = vec!["user_agent".to_string(), "referer".to_string()];
        let json = logger(LogFormat::Json, excl.clone()).format_json(&entry());
        assert!(!json.contains("user_agent"), "{json}");

        let text = logger(LogFormat::Text, excl).format_text(&entry());
        assert!(!text.contains("ua="), "{text}");
    }

    #[test]
    fn text_format_is_single_line_and_has_key_fields() {
        let out = logger(LogFormat::Text, vec![]).format_text(&entry());
        assert!(!out.contains('\n'), "text line must not wrap: {out}");
        assert!(out.contains("203.0.113.9"));
        assert!(out.contains("GET"));
        assert!(out.contains(" 200 "));
        assert!(out.contains("ttfb=7ms"));
        assert!(out.contains("route=/api/*"));
    }

    #[test]
    fn missing_optional_fields_are_simply_absent() {
        let mut e = entry();
        e.ttfb_ms = None;
        e.route = None;
        e.upstream = None;
        let out = logger(LogFormat::Json, vec![]).format_json(&e);
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(parsed.get("ttfb_ms").is_none());
        assert!(parsed.get("route").is_none());
        assert!(parsed.get("upstream").is_none());
        // and the JSON is still well-formed with no dangling comma
        assert_eq!(parsed["status"], 200);
    }

    #[test]
    fn no_log_config_yields_no_logger() {
        assert!(AccessLogger::from_config(None).unwrap().is_none());
    }

    /// 🚦 An access record is informational: a logger set above `info` keeps
    /// nothing, and one set at or below it keeps everything.
    #[test]
    fn a_level_above_info_silences_the_access_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let mut cfg = LogConfig {
            output: LogOutput::File(path.to_str().unwrap().to_string()),
            format: LogFormat::Text,
            level: Some("error".to_string()),
            exclude_fields: vec![],
            rotation: Default::default(),
            request_headers: vec![],
            response_headers: vec![],
            include_tls: false,
            hostnames: vec![],
            include: vec![],
            exclude: vec![],
            sampling: None,
        };
        let logger = AccessLogger::from_config(Some(&cfg)).unwrap().unwrap();
        logger.log(&entry());
        logger.flush();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");

        cfg.level = Some("info".to_string());
        let logger = AccessLogger::from_config(Some(&cfg)).unwrap().unwrap();
        logger.log(&entry());
        logger.flush();
        assert!(std::fs::read_to_string(&path).unwrap().contains("GET"));
    }

    /// 🚫 A level that silently becomes the default would hide the mistake
    /// until someone wonders why the log they meant to silence still grows.
    #[test]
    fn an_unknown_level_is_refused_at_startup() {
        let cfg = LogConfig {
            output: LogOutput::Stdout,
            format: LogFormat::Text,
            level: Some("verbose".to_string()),
            exclude_fields: vec![],
            rotation: Default::default(),
            request_headers: vec![],
            response_headers: vec![],
            include_tls: false,
            hostnames: vec![],
            include: vec![],
            exclude: vec![],
            sampling: None,
        };
        let error = AccessLogger::from_config(Some(&cfg))
            .err()
            .expect("an unknown level must not load");
        assert!(error.to_string().contains("unknown log level"), "{error}");
    }

    #[test]
    fn same_file_path_shares_one_handle() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let path_str = path.to_str().unwrap().to_string();

        let cfg = LogConfig {
            output: LogOutput::File(path_str),
            format: LogFormat::Json,
            level: None,
            exclude_fields: vec![],
            rotation: Default::default(),
            request_headers: vec![],
            response_headers: vec![],
            include_tls: false,
            hostnames: vec![],
            include: vec![],
            exclude: vec![],
            sampling: None,
        };

        // 🗂️ Two servers configured with the same path must share one handle,
        // otherwise their writes can interleave mid-line. The registry is the
        // mechanism, so the assertion goes there directly — since the writer
        // thread took ownership of the sink, reaching through a built logger
        // would only re-test the plumbing that hands it over.
        let LogOutput::File(path) = &cfg.output else {
            panic!("expected a file output");
        };
        let first = open_shared_file(path, &LogRotation::default()).expect("open");
        let second = open_shared_file(path, &LogRotation::default()).expect("open again");
        assert!(
            Arc::ptr_eq(&first, &second),
            "same path must share one handle"
        );

        let a = AccessLogger::from_config(Some(&cfg)).unwrap().unwrap();
        let b = AccessLogger::from_config(Some(&cfg)).unwrap().unwrap();

        a.log(&entry());
        b.log(&entry());
        // 🚿 Writes are queued to a background thread since Day 23, so a test
        // that reads the file back has to wait for the sink to catch up.
        a.flush();
        b.flush();
        let contents = std::fs::read_to_string(path).unwrap();
        assert_eq!(contents.lines().count(), 2, "both lines should land");
        for line in contents.lines() {
            serde_json::from_str::<serde_json::Value>(line)
                .unwrap_or_else(|e| panic!("interleaved/corrupt line: {e}\n{line}"));
        }
    }

    #[test]
    fn file_sink_appends_rather_than_truncates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("append.log");
        std::fs::write(&path, "pre-existing\n").unwrap();

        let cfg = LogConfig {
            output: LogOutput::File(path.to_str().unwrap().to_string()),
            format: LogFormat::Json,
            level: None,
            exclude_fields: vec![],
            rotation: Default::default(),
            request_headers: vec![],
            response_headers: vec![],
            include_tls: false,
            hostnames: vec![],
            include: vec![],
            exclude: vec![],
            sampling: None,
        };
        let logger = AccessLogger::from_config(Some(&cfg)).unwrap().unwrap();
        logger.log(&entry());
        // 🚿 Same reason as above: the line is queued, not yet written.
        logger.flush();

        let contents = std::fs::read_to_string(&path).unwrap();
        assert!(
            contents.starts_with("pre-existing\n"),
            "must not truncate an existing log: {contents}"
        );
        assert_eq!(contents.lines().count(), 2);
    }
}

#[cfg(test)]
mod writer_backpressure_tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// 🧱 A sink that stops accepting writes, standing in for a full disk or a
    /// stalled network mount.
    ///
    /// A pipe whose read end is never drained: once the kernel buffer fills,
    /// `write` blocks. That is a real stall rather than a simulated one, and it
    /// needs no sleeps — the reader is simply held open and ignored.
    fn wedged_sink() -> (LogSink, std::io::PipeReader) {
        use std::os::fd::OwnedFd;
        let (reader, writer) = std::io::pipe().expect("pipe");
        let file = File::from(OwnedFd::from(writer));
        (LogSink::File(Arc::new(Mutex::new(file))), reader)
    }

    /// 🚦 **Day 23's completion criterion.**
    ///
    /// A writer that cannot keep up must not slow the caller down. The bound is
    /// deliberately generous — the assertion is not "logging is fast", it is
    /// "logging cannot hold a request hostage". Before the queue existed, this
    /// loop would have blocked on the first line and never returned.
    #[test]
    fn a_wedged_sink_does_not_block_the_caller() {
        // 🧊 `_reader` stays alive and unread for the whole test; dropping it
        // would turn the stall into EPIPE and quietly test nothing.
        let (sink, _reader) = wedged_sink();
        let writer = LogWriter::spawn(sink, 8);

        let started = Instant::now();
        for i in 0..10_000 {
            writer.submit(format!("line {i}"));
        }
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_secs(2),
            "10,000 submissions against a wedged sink took {elapsed:?}; the request \
             path is waiting on the log writer"
        );
    }

    /// 🧮 The lines that could not be queued must be counted, not silently
    /// discarded. A gap in the log that nobody can detect is worse than a gap
    /// an operator can see and act on.
    #[test]
    fn dropped_lines_are_counted() {
        let (sink, _reader) = wedged_sink();
        let writer = LogWriter::spawn(sink, 8);
        for i in 0..5_000 {
            writer.submit(format!("line {i}"));
        }
        assert!(
            writer.dropped() > 0,
            "a queue of 8 accepted 5,000 lines against a wedged sink without \
             dropping any — the bound is not being enforced"
        );
    }

    /// 🎯 The mirror case: a healthy sink must lose nothing. Without this, a
    /// writer that dropped every line would pass both tests above.
    #[test]
    fn a_healthy_sink_loses_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("access.log");
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .expect("open");
        let writer = LogWriter::spawn(LogSink::File(Arc::new(Mutex::new(file))), 1024);

        for i in 0..500 {
            writer.submit(format!("line {i}"));
        }
        writer.flush();

        assert_eq!(writer.dropped(), 0, "a healthy sink must drop nothing");
        let written = std::fs::read_to_string(&path).expect("read back");
        assert_eq!(
            written.lines().count(),
            500,
            "every submitted line must reach the file"
        );
    }
}

#[cfg(test)]
mod rotation_tests {
    use super::*;

    /// ⏲️ A fixed interval is a trigger in its own right.
    ///
    /// It used to be neither read nor armed: `is_enabled` only counted size and
    /// age, so `roll_interval 12h` alone left rotation switched off entirely.
    #[test]
    fn an_interval_alone_arms_and_fires_rotation() {
        let rotation = LogRotation {
            roll_interval_secs: Some(60),
            ..Default::default()
        };
        assert!(rotation.is_enabled(), "an interval must arm rotation");

        let opened = std::time::SystemTime::now() - std::time::Duration::from_secs(61);
        assert!(should_rotate(&rotation, 0, opened));
        assert!(
            !should_rotate(&rotation, 0, std::time::SystemTime::now()),
            "a file opened just now has not reached its interval"
        );
    }

    /// 🕐 `roll_minutes` is a calendar boundary, not a duration.
    ///
    /// A file opened at 10:29 must roll at 10:30 — one minute later — rather
    /// than thirty minutes after it happened to open.
    #[test]
    fn a_minute_boundary_fires_when_it_is_crossed() {
        let rotation = LogRotation {
            // 🎯 Every minute, so the boundary is guaranteed to have been
            // crossed by a file opened two minutes ago whatever the wall clock
            // says when this runs.
            roll_minutes: Some((0..60).map(|m| m.to_string()).collect::<Vec<_>>().join(" ")),
            ..Default::default()
        };
        assert!(rotation.is_enabled());
        let opened = std::time::SystemTime::now() - std::time::Duration::from_secs(120);
        assert!(should_rotate(&rotation, 0, opened));
        assert!(!should_rotate(&rotation, 0, std::time::SystemTime::now()));
    }

    /// 🚫 An out-of-range entry is skipped rather than treated as a boundary.
    #[test]
    fn unreadable_schedule_entries_are_dropped() {
        assert_eq!(parse_minute_list("0 30 61 abc"), vec![0, 30]);
        assert_eq!(
            parse_time_list("00:00 24:00 12:30 nonsense"),
            vec![(0, 0), (12, 30)]
        );
    }

    /// 🕰️ The rotated name is sortable and carries no colons.
    ///
    /// Colons are legal on Unix and not on Windows, and a rotated log that
    /// cannot be copied to another machine is a poor archive.
    #[test]
    fn the_rotation_stamp_is_sortable_and_portable() {
        let stamp = rotation_stamp(false);
        assert!(!stamp.contains(':'), "{stamp}");
        assert!(stamp.starts_with("20"), "{stamp}");
        assert_eq!(stamp.matches('-').count(), 4, "{stamp}");
    }

    /// 🗜️ The named algorithm wins over the older boolean.
    #[test]
    fn roll_compression_decides_over_the_legacy_flag() {
        let with = |compress: bool, algorithm: Option<&str>| {
            rotation_compression(&LogRotation {
                compress,
                roll_compression: algorithm.map(str::to_string),
                ..Default::default()
            })
        };

        assert_eq!(with(true, Some("none")), RotationCompression::None);
        assert_eq!(with(false, Some("gzip")), RotationCompression::Gzip);
        assert_eq!(with(false, Some("zstd")), RotationCompression::Zstd);
        // 👍 With no algorithm named, the older spelling still decides.
        assert_eq!(with(true, None), RotationCompression::Gzip);
        assert_eq!(with(false, None), RotationCompression::None);
    }

    /// 🗜️ A zstd-rotated file is really zstd, and the plain one is gone.
    #[test]
    fn zstd_rotation_leaves_only_a_decodable_archive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        std::fs::write(&path, b"one line\n").unwrap();
        let rotation = LogRotation {
            max_size_bytes: Some(1),
            roll_compression: Some("zstd".to_string()),
            ..Default::default()
        };
        let handle = open_shared_file(path.to_str().unwrap(), &rotation).unwrap();
        rotate(&handle, &path, &rotation).expect("rotation succeeds");

        let archive = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|entry| entry.extension().is_some_and(|ext| ext == "zst"))
            .expect("a .zst archive is left behind");
        let raw = zstd::stream::decode_all(std::fs::read(&archive).unwrap().as_slice())
            .expect("the archive really is zstd");
        assert_eq!(raw, b"one line\n");
    }

    /// 📁 `from_file` derives the directory mode, adding traverse where read is.
    ///
    /// A directory at `0600` cannot be listed by its own owner's tools, so the
    /// read bits have to imply execute — `0600` becomes `0700`, `0644` becomes
    /// `0755`.
    #[cfg(unix)]
    #[test]
    fn from_file_derives_the_directory_mode_and_adds_traverse() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("access.log");
        let rotation = LogRotation {
            mode: Some("0640".to_string()),
            dir_mode: Some("from_file".to_string()),
            ..Default::default()
        };

        open_shared_file(path.to_str().unwrap(), &rotation).unwrap();
        let parent = path.parent().unwrap();
        assert_eq!(
            std::fs::metadata(parent).unwrap().permissions().mode() & 0o7777,
            0o750,
            "0640 must become 0750, not stay unreadable as a directory"
        );
    }

    /// 📁 `inherit` copies the nearest existing ancestor rather than guessing.
    #[cfg(unix)]
    #[test]
    fn inherit_copies_the_nearest_existing_ancestor() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o705)).unwrap();
        let path = dir.path().join("nested").join("access.log");
        let rotation = LogRotation {
            dir_mode: Some("inherit".to_string()),
            ..Default::default()
        };

        open_shared_file(path.to_str().unwrap(), &rotation).unwrap();
        assert_eq!(
            std::fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o705,
            "the ancestor's mode already implies traverse where it reads"
        );
    }

    /// 🔐 The configured mode reaches the file, and survives a rotation.
    ///
    /// A log holds request paths, client addresses and any headers the operator
    /// asked to record. A rotation that quietly restored the default mode would
    /// widen that exposure at the exact moment nobody is watching.
    #[cfg(unix)]
    #[test]
    fn the_file_mode_is_applied_and_reapplied_after_rotation() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("access.log");
        let rotation = LogRotation {
            max_size_bytes: Some(1),
            mode: Some("0600".to_string()),
            dir_mode: Some("0700".to_string()),
            ..Default::default()
        };

        let handle = open_shared_file(path.to_str().unwrap(), &rotation).unwrap();
        let mode_of = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode_of(&path), 0o600, "the log file starts restricted");
        assert_eq!(
            mode_of(path.parent().unwrap()),
            0o700,
            "the directory this process created is restricted too"
        );

        rotate(&handle, &path, &rotation).expect("rotation succeeds");
        assert_eq!(
            mode_of(&path),
            0o600,
            "the fresh file must not fall back to the platform default"
        );
    }

    fn rotating_logger(dir: &Path, rotation: LogRotation) -> AccessLogger {
        let path = dir.join("access.log");
        let cfg = LogConfig {
            output: LogOutput::File(path.to_str().unwrap().to_string()),
            format: LogFormat::Json,
            level: None,
            exclude_fields: vec![],
            rotation,
            request_headers: vec![],
            response_headers: vec![],
            include_tls: false,
            hostnames: vec![],
            include: vec![],
            exclude: vec![],
            sampling: None,
        };
        AccessLogger::from_config(Some(&cfg)).unwrap().unwrap()
    }

    fn siblings(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != "access.log")
            .collect();
        names.sort();
        names
    }

    /// 🔄 A file that reaches the size trigger must be rolled aside, and the
    /// active file must start again from empty.
    ///
    /// Without this, "rotation is configured" and "rotation happens" are the
    /// same untested distinction that let the cache ceiling look enforced while
    /// 20 MiB streamed straight past it.
    #[test]
    fn reaching_the_size_limit_rolls_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let logger = rotating_logger(
            dir.path(),
            LogRotation {
                max_size_bytes: Some(512),
                ..Default::default()
            },
        );

        for _ in 0..200 {
            logger.log(&super::tests::entry());
        }
        logger.flush();

        assert!(
            !siblings(dir.path()).is_empty(),
            "200 JSON lines against a 512-byte limit produced no rotated file"
        );
        let active = std::fs::metadata(dir.path().join("access.log"))
            .unwrap()
            .len();
        assert!(
            active < 200 * 100,
            "the active file still holds everything ({active} bytes) — it was never rolled"
        );
    }

    /// 🗃️ Retention is the half that actually stops the disk filling. Rotation
    /// alone only slows it down.
    #[test]
    fn retention_deletes_the_oldest_rotated_files() {
        let dir = tempfile::tempdir().unwrap();
        let logger = rotating_logger(
            dir.path(),
            LogRotation {
                max_size_bytes: Some(256),
                keep: Some(2),
                ..Default::default()
            },
        );

        for _ in 0..400 {
            logger.log(&super::tests::entry());
        }
        logger.flush();

        let kept = siblings(dir.path());
        assert!(
            kept.len() <= 2,
            "keep=2 left {} rotated files behind: {kept:?}",
            kept.len()
        );
        assert!(
            !kept.is_empty(),
            "retention deleted everything, including what it should keep"
        );
    }

    /// 🗜️ Compressed rotation must produce `.gz` and remove the plain file,
    /// or the disk saving is imaginary.
    #[test]
    fn compressed_rotation_leaves_only_gzip() {
        let dir = tempfile::tempdir().unwrap();
        let logger = rotating_logger(
            dir.path(),
            LogRotation {
                max_size_bytes: Some(256),
                compress: true,
                ..Default::default()
            },
        );

        for _ in 0..300 {
            logger.log(&super::tests::entry());
        }
        logger.flush();

        let kept = siblings(dir.path());
        assert!(!kept.is_empty(), "nothing was rotated");
        assert!(
            kept.iter().all(|n| n.ends_with(".gz")),
            "compression left uncompressed files behind: {kept:?}"
        );
    }

    /// 🚫 A logger with no rotation configured must never touch the directory.
    /// This is the control: without it, a bug that rotated unconditionally
    /// would still satisfy every test above.
    #[test]
    fn without_a_trigger_nothing_is_rotated() {
        let dir = tempfile::tempdir().unwrap();
        let logger = rotating_logger(dir.path(), LogRotation::default());
        for _ in 0..500 {
            logger.log(&super::tests::entry());
        }
        logger.flush();
        assert!(
            siblings(dir.path()).is_empty(),
            "rotation happened without a trigger: {:?}",
            siblings(dir.path())
        );
    }
}

#[cfg(test)]
mod header_logging_tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> http::HeaderMap {
        let mut map = http::HeaderMap::new();
        for (name, value) in pairs {
            map.insert(
                http::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                http::HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    /// 🙈 **The property that makes header logging safe to offer at all.**
    ///
    /// An operator naming `authorization` wants to know the request was
    /// authenticated, not to copy the credential into a file that gets shipped
    /// to a log aggregator. The field appears; the secret does not.
    #[test]
    fn sensitive_headers_are_recorded_as_present_but_masked() {
        let logger = super::tests::logger(LogFormat::Json, vec![]);
        let headers = headers(&[
            ("authorization", "Bearer super-secret-token"),
            ("cookie", "session=abc123"),
        ]);
        let mut entry = super::tests::entry();
        entry.request_headers = Some(LogHeaders::new(&headers));

        let rendered = logger.format_json(&entry);
        let parsed: serde_json::Value = serde_json::from_str(&rendered).expect("valid JSON");
        assert_eq!(parsed["request_headers"]["authorization"], "REDACTED");
        assert_eq!(parsed["request_headers"]["cookie"], "REDACTED");
        assert!(
            !rendered.contains("super-secret-token") && !rendered.contains("abc123"),
            "a secret survived masking: {rendered}"
        );
    }

    /// 🎯 The mirror case. A formatter that masked everything would pass the
    /// test above and make the feature useless.
    #[test]
    fn ordinary_headers_keep_their_values() {
        let logger = super::tests::logger(LogFormat::Json, vec![]);
        let headers = headers(&[("x-request-id", "abc-123")]);
        let mut entry = super::tests::entry();
        entry.request_headers = Some(LogHeaders::new(&headers));

        let rendered = logger.format_json(&entry);
        let parsed: serde_json::Value = serde_json::from_str(&rendered).expect("valid JSON");
        assert_eq!(parsed["request_headers"]["x-request-id"], "abc-123");
    }

    /// 🚫 A header the server did not ask for must never be recorded, however
    /// harmless it looks — the allow list is the privacy boundary.
    #[test]
    fn unrequested_headers_are_not_recorded() {
        let mut logger = super::tests::logger(LogFormat::Json, vec![]);
        logger.request_headers = vec!["x-request-id".to_string()];
        let headers = headers(&[("x-request-id", "abc"), ("x-secret-internal", "leak")]);
        let mut entry = super::tests::entry();
        entry.request_headers = Some(LogHeaders::new(&headers));

        let rendered = logger.format_json(&entry);
        let parsed: serde_json::Value = serde_json::from_str(&rendered).expect("valid JSON");
        assert_eq!(parsed["request_headers"]["x-request-id"], "abc");
        assert!(parsed["request_headers"].get("x-secret-internal").is_none());
        assert!(!rendered.contains("leak"));
    }

    /// 📭 Naming a header the request did not carry produces no field, rather
    /// than an empty one that reads as "the client sent nothing".
    #[test]
    fn absent_headers_produce_no_field() {
        let mut logger = super::tests::logger(LogFormat::Json, vec![]);
        logger.request_headers = vec!["x-missing".to_string()];
        let headers = headers(&[]);
        let mut entry = super::tests::entry();
        entry.request_headers = Some(LogHeaders::new(&headers));

        let rendered = logger.format_json(&entry);
        let parsed: serde_json::Value = serde_json::from_str(&rendered).expect("valid JSON");
        assert!(parsed.get("request_headers").is_none());
    }

    /// 🪵 Each destination applies its own header plan to the same borrowed
    /// entry; the first logger must not decide what every later logger sees.
    #[test]
    fn destinations_select_headers_independently() {
        let mut first = super::tests::logger(LogFormat::Json, vec![]);
        first.request_headers = vec!["x-first".to_string()];
        let mut second = super::tests::logger(LogFormat::Json, vec![]);
        second.request_headers = vec!["x-second".to_string()];
        let headers = headers(&[("x-first", "one"), ("x-second", "two")]);
        let mut entry = super::tests::entry();
        entry.request_headers = Some(LogHeaders::new(&headers));

        let first: serde_json::Value =
            serde_json::from_str(&first.format_json(&entry)).expect("valid JSON");
        let second: serde_json::Value =
            serde_json::from_str(&second.format_json(&entry)).expect("valid JSON");

        assert_eq!(first["request_headers"]["x-first"], "one");
        assert!(first["request_headers"].get("x-second").is_none());
        assert_eq!(second["request_headers"]["x-second"], "two");
        assert!(second["request_headers"].get("x-first").is_none());
    }

    /// 🏷️ Headers are nested, so a header named after a log field cannot
    /// overwrite it.
    #[test]
    fn a_header_cannot_collide_with_a_log_field() {
        let logger = super::tests::logger(LogFormat::Json, vec![]);
        let request_headers = headers(&[("status", "not-a-status")]);
        let mut entry = super::tests::entry();
        entry.request_headers = Some(LogHeaders::new(&request_headers));

        let line = logger.format_json(&entry);
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("valid JSON");
        assert_eq!(
            parsed["status"], 200,
            "a header called `status` overwrote the real status field: {line}"
        );
        assert_eq!(parsed["request_headers"]["status"], "not-a-status");
    }

    /// 🙈 `request_headers.referer` carries the previous page's query string,
    /// so secret query parameters must be redacted in JSON output too.
    #[test]
    fn request_headers_referer_redacts_query_secrets() {
        let request_headers = headers(&[(
            "referer",
            "https://app.example.com/callback?code=oauth-secret&token=tok-secret&state=ok",
        )]);
        let mut entry = super::tests::entry();
        entry.request_headers = Some(LogHeaders::new(&request_headers));

        for wanted in [vec![], vec!["Referer".to_string()]] {
            let mut logger = super::tests::logger(LogFormat::Json, vec![]);
            logger.request_headers = wanted;
            let line = logger.format_json(&entry);
            let parsed: serde_json::Value = serde_json::from_str(&line).expect("valid JSON");
            let logged = parsed["request_headers"]
                .get("referer")
                .or_else(|| parsed["request_headers"].get("Referer"))
                .and_then(|value| value.as_str())
                .expect("referer header should be logged");
            assert_eq!(
                logged,
                "https://app.example.com/callback?code=REDACTED&token=REDACTED&state=ok"
            );
            assert!(
                !line.contains("oauth-secret") && !line.contains("tok-secret"),
                "referer secret leaked: {line}"
            );
        }
    }
}

#[cfg(test)]
mod channel_sharing_tests {
    use super::*;

    fn channel_config(path: &Path) -> LogConfig {
        LogConfig {
            output: LogOutput::File(path.to_str().unwrap().to_string()),
            format: LogFormat::Json,
            level: None,
            exclude_fields: vec![],
            rotation: Default::default(),
            request_headers: vec![],
            response_headers: vec![],
            include_tls: false,
            hostnames: vec![],
            include: vec![],
            exclude: vec![],
            sampling: None,
        }
    }

    /// 🪵 **The reason named channels exist.**
    ///
    /// Two servers referencing one channel must share one writer — one queue,
    /// one thread. Give them a writer each and the file mutex still keeps
    /// individual lines intact, but the two queues drain independently, so a
    /// stall on one server can hold up lines the other already handed over.
    /// "The same channel" has to mean the same queue.
    #[test]
    fn one_channel_name_yields_one_shared_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shared.log");
        let mut channels = std::collections::BTreeMap::new();
        channels.insert("shared".to_string(), channel_config(&path));

        register_channels(&channels);
        let first = channel_logger("shared").expect("registered");
        let second = channel_logger("shared").expect("still registered");

        assert!(
            Arc::ptr_eq(&first, &second),
            "two lookups of one channel produced two writers"
        );
    }

    /// ♻️ Re-registering the same name — which is what a reload does — must
    /// keep the existing writer rather than spawning a second thread onto the
    /// same file and leaking the first.
    #[test]
    fn re_registering_keeps_the_existing_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reload.log");
        let mut channels = std::collections::BTreeMap::new();
        channels.insert("reload".to_string(), channel_config(&path));

        register_channels(&channels);
        let before = channel_logger("reload").expect("registered");
        register_channels(&channels);
        let after = channel_logger("reload").expect("still registered");

        assert!(
            Arc::ptr_eq(&before, &after),
            "a reload replaced the writer, leaking the previous thread"
        );
    }

    /// 📭 An unregistered name resolves to nothing rather than to a default
    /// sink — a reference that silently logged somewhere else would be worse
    /// than one that logs nowhere, and `validate_config` already refuses it.
    #[test]
    fn an_unknown_channel_resolves_to_nothing() {
        assert!(channel_logger("never-declared-anywhere").is_none());
    }

    /// ✍️ Lines written through a channel actually reach its file.
    #[test]
    fn a_channel_writes_to_its_own_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("written.log");
        let mut channels = std::collections::BTreeMap::new();
        channels.insert("written".to_string(), channel_config(&path));

        register_channels(&channels);
        let logger = channel_logger("written").expect("registered");
        logger.log(&super::tests::entry());
        logger.flush();

        let contents = std::fs::read_to_string(&path).expect("channel file exists");
        assert_eq!(contents.lines().count(), 1);
        serde_json::from_str::<serde_json::Value>(contents.lines().next().unwrap())
            .expect("the channel wrote valid JSON");
    }

    #[test]
    fn debug_on_log_headers_masks_sensitive_headers_and_referer_query() {
        let mut headers = http::HeaderMap::new();
        headers.insert("authorization", "Bearer top-secret".parse().unwrap());
        headers.insert("cookie", "session=cookie-secret".parse().unwrap());
        headers.insert("set-cookie", "session=resp-secret".parse().unwrap());
        headers.insert("proxy-authorization", "Basic c2VjcmV0".parse().unwrap());
        headers.insert("x-api-key", "api-key-secret".parse().unwrap());
        headers.insert("x-custom-secret", "opaque-val-77".parse().unwrap());
        headers.insert(
            "referer",
            "https://example.com/cb?code=oauth-secret&page=1"
                .parse()
                .unwrap(),
        );
        headers.insert("x-request-id", "req-99".parse().unwrap());

        let rendered = format!("{:?}", LogHeaders::new(&headers));
        for secret in [
            "top-secret",
            "cookie-secret",
            "resp-secret",
            "c2VjcmV0",
            "api-key-secret",
            "opaque-val-77",
            "oauth-secret",
        ] {
            assert!(!rendered.contains(secret), "leaked `{secret}`: {rendered}");
        }
        assert!(rendered.contains("REDACTED"), "{rendered}");
        assert!(rendered.contains("req-99"), "{rendered}");
        assert!(rendered.contains("page=1"), "{rendered}");

        let json_str = LogHeaders::new(&headers).to_json_string();
        let parsed: serde_json::Value =
            serde_json::from_str(&json_str).expect("LogHeaders JSON must parse cleanly");
        assert_eq!(parsed["authorization"], "REDACTED");
        assert_eq!(parsed["cookie"], "REDACTED");
        assert_eq!(parsed["set-cookie"], "REDACTED");
        assert_eq!(parsed["proxy-authorization"], "REDACTED");
        assert_eq!(parsed["x-api-key"], "REDACTED");
        assert_eq!(parsed["x-custom-secret"], "REDACTED");
        assert_eq!(
            parsed["referer"],
            "https://example.com/cb?code=REDACTED&page=1"
        );
        assert_eq!(parsed["x-request-id"], "req-99");
    }

    #[test]
    fn json_format_filter_deletes_individual_headers_case_insensitively() {
        let mut req = http::HeaderMap::new();
        req.insert("cf-access-jwt-assertion", "dummy-jwt".parse().unwrap());
        req.insert(
            "cf-access-authenticated-user-email",
            "test@example.com".parse().unwrap(),
        );
        req.insert("x-keep", "visible".parse().unwrap());

        let mut resp = http::HeaderMap::new();
        resp.insert("set-cookie", "session=resp-secret".parse().unwrap());

        let mut e = super::tests::entry();
        e.request_headers = Some(LogHeaders::new(&req));
        e.response_headers = Some(LogHeaders::new(&resp));

        let (exclude_fields, exclude_extras, exclude_request_headers, exclude_response_headers) =
            compile_log_exclusions(&[
                "request>headers>Cf-Access-Jwt-Assertion".to_string(),
                "request_headers>CF-ACCESS-AUTHENTICATED-USER-EMAIL".to_string(),
                "request>headers>Referer".to_string(),
                "request>headers>User-Agent".to_string(),
                "response_headers>Set-Cookie".to_string(),
                "extra.status".to_string(),
                "route".to_string(),
            ])
            .expect("valid exclusions");

        let mut logger = super::tests::logger(LogFormat::Json, exclude_fields);
        logger.exclude_extras = exclude_extras;
        logger.exclude_request_headers = exclude_request_headers;
        logger.exclude_response_headers = exclude_response_headers;

        let extras = vec![
            ("status".to_string(), "extra-secret".to_string()),
            ("route".to_string(), "kept-extra-route".to_string()),
        ];
        e.extra = &extras;

        let line = logger.format_json(&e);
        let value: serde_json::Value = serde_json::from_str(&line).expect("valid json");
        let req_headers = value["request_headers"].as_object().expect("req headers");
        assert!(!req_headers.contains_key("cf-access-jwt-assertion"));
        assert!(!req_headers.contains_key("cf-access-authenticated-user-email"));
        assert!(
            value.get("referer").is_none(),
            "referer header delete must suppress top-level referer: {value}"
        );
        assert!(
            value.get("user_agent").is_none(),
            "user-agent header delete must suppress top-level user_agent: {value}"
        );
        assert_eq!(
            value.get("status").and_then(|v| v.as_u64()),
            Some(200),
            "extra.status must not delete top-level status"
        );
        assert_eq!(
            value.get("route").and_then(|v| v.as_str()),
            Some("kept-extra-route"),
            "top-level route delete must not drop extra route"
        );
        assert_eq!(
            req_headers.get("x-keep").and_then(|v| v.as_str()),
            Some("visible")
        );
        assert!(
            value.get("response_headers").is_none(),
            "all response headers deleted must omit the object: {value}"
        );
        assert!(!line.contains("dummy-jwt"));
        assert!(!line.contains("test@example.com"));
        assert!(!line.contains("resp-secret"));
        assert!(!line.contains("extra-secret"));

        // 🎯 Explicit `wanted` allowlist must also honor exclusions case-insensitively.
        logger.request_headers = vec![
            "cf-access-authenticated-user-email".to_string(),
            "x-keep".to_string(),
        ];
        let line_wanted = logger.format_json(&e);
        let value_wanted: serde_json::Value =
            serde_json::from_str(&line_wanted).expect("valid json");
        let req_wanted = value_wanted["request_headers"]
            .as_object()
            .expect("req headers");
        assert!(!req_wanted.contains_key("cf-access-authenticated-user-email"));
        assert_eq!(
            req_wanted.get("x-keep").and_then(|v| v.as_str()),
            Some("visible")
        );

        // 🎯 Text format must honor `error delete`.
        let mut text_logger = super::tests::logger(LogFormat::Text, vec!["error".to_string()]);
        text_logger.exclude_request_headers = vec!["referer".to_string()];
        e.error = Some("secret-error");
        let text_line = text_logger.format_text(&e);
        assert!(!text_line.contains("error="), "{text_line}");
        assert!(!text_line.contains("referer="), "{text_line}");
    }

    #[test]
    fn from_config_lowercases_allowlists_so_exclusions_cannot_be_bypassed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("access.log");
        let cfg = pingclair_core::config::LogConfig {
            output: pingclair_core::config::LogOutput::File(path.to_string_lossy().to_string()),
            format: LogFormat::Json,
            level: None,
            exclude_fields: vec!["request>headers>Cf-Access-Jwt-Assertion".to_string()],
            rotation: Default::default(),
            request_headers: vec!["Cf-Access-Jwt-Assertion".to_string(), "X-Keep".to_string()],
            response_headers: Vec::new(),
            include_tls: false,
            hostnames: Vec::new(),
            include: Vec::new(),
            exclude: Vec::new(),
            sampling: None,
        };
        let logger = AccessLogger::from_config(Some(&cfg))
            .expect("valid logger")
            .expect("logger enabled");
        let mut req = http::HeaderMap::new();
        req.insert("cf-access-jwt-assertion", "dummy-jwt".parse().unwrap());
        req.insert("x-keep", "ok".parse().unwrap());
        let mut e = super::tests::entry();
        e.request_headers = Some(LogHeaders::new(&req));
        let line = logger.format_json(&e);
        assert!(!line.contains("dummy-jwt"), "{line}");
        assert!(line.contains("\"x-keep\":\"ok\""), "{line}");
    }
}
