// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🗂️ Read-only filesystem backend abstraction shared by `file_server`.
//!
//! Every file operation inside `pingclair-static` runs through [`Filesystem`]
//! so local disk and future remote/virtual backends execute the exact same
//! resolution, hide, index, precondition, range, precompressed, negotiation,
//! and streaming pipeline.
//!
//! Synchronous backends (such as [`LocalFilesystem`]) return
//! [`FsFuture::Ready`] with zero heap allocation. Asynchronous backends (such
//! as object storage in a follow-up stage) return [`FsFuture::Pending`].
//!
//! ## Feature Parity and Capability Degradation
//!
//! - `Range` / `If-Range`: active when [`FsMetadata::supports_ranges`] is `true`;
//!   degrades to a full `200` response without `Accept-Ranges` when `false`.
//! - `If-None-Match` / `ETag` / `If-Match`: uses [`FsMetadata::etag`] when
//!   `Some`; otherwise derives a validator from `(modified, len)` when
//!   [`FsMetadata::modified`] is `Some`; omits `ETag` (evaluating wildcard
//!   `If-None-Match: *` only, never synthesizing a `"0-<len>"` epoch tag) when
//!   neither exists.
//! - `If-Modified-Since` / `If-Unmodified-Since` / `Last-Modified`: active when
//!   [`FsMetadata::modified`] is `Some`; omitted when `None`.
//! - `precompressed`: probes `<path>.<ext>` sidecars via [`Filesystem::stat`]
//!   and reads or streams them via [`Filesystem::open`].
//! - `browse`: lists entries via [`Filesystem::read_dir`] and renders size and
//!   modification time from [`FsMetadata`] (omitting the timestamp when
//!   `modified` is `None`).
//! - `hide`: evaluates hidden patterns against relative virtual paths before
//!   calling [`Filesystem`], never exposing host paths.
//! - `index` and canonical redirects (`dir` to `dir/`, `/index.html` to `/`):
//!   resolved via [`Filesystem::stat`] ([`FsEntryKind::Directory`] vs
//!   [`FsEntryKind::File`]), reusing the winning index [`FsMetadata`].
//! - `try_files` and the `file` matcher: execute synchronously in
//!   `pingclair-core`'s route matcher against local `root` (unavailable against
//!   non-local [`Filesystem`] backends that have no local disk path).
//!
//! `FileServer`'s `root` always resolves *inside* the selected [`Filesystem`].
//! When a site sets a host-path `root * /var/www/html` for local disk, routes
//! switching to a rooted backend (such as `filesystem assets local /srv/assets`
//! or object storage) should scope `root * /`, `file_server { root /; fs assets }`,
//! or a relative prefix inside that backend such as `root * /public`.

use bytes::Bytes;
use pingclair_core::config::FilesystemBackendConfig;
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::future::Future;
use std::io::{Error, ErrorKind, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::SystemTime;

/// 📦 Built-in filesystem backend module names compiled into this build.
pub const BUILTIN_MODULES: &[&str] = &["local"];

/// ⚡ Future returned by [`Filesystem`] and [`AsyncFileReader`] methods.
///
/// [`FsFuture::Ready`] avoids boxing and allocation on the synchronous
/// [`LocalFilesystem`] hot path while [`FsFuture::Pending`] supports async
/// remote or virtual backends without `#[async_trait]`.
pub enum FsFuture<'a, T> {
    /// Already resolved value; `None` only after `poll` returned `Poll::Ready`.
    Ready(Option<T>),
    /// Boxed async operation owned by a remote or virtual backend.
    Pending(Pin<Box<dyn Future<Output = T> + Send + 'a>>),
}

impl<'a, T> FsFuture<'a, T> {
    /// ⚡ Constructs an immediately resolved future without heap allocation.
    pub fn ready(value: T) -> Self {
        Self::Ready(Some(value))
    }

    /// 🌊 Wraps an async future for remote or virtual backends.
    pub fn pending(future: impl Future<Output = T> + Send + 'a) -> Self {
        Self::Pending(Box::pin(future))
    }
}

impl<T> Unpin for FsFuture<'_, T> {}

impl<T> Future for FsFuture<'_, T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.get_mut() {
            Self::Ready(value) => Poll::Ready(value.take().expect("FsFuture polled after ready")),
            Self::Pending(future) => future.as_mut().poll(cx),
        }
    }
}

/// 🏷️ Coarse entry classification exposed by [`Filesystem::stat`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsEntryKind {
    File,
    Directory,
    Other,
}

/// 🧾 Capability-aware metadata describing one filesystem entry.
#[derive(Debug, Clone)]
pub struct FsMetadata {
    /// Entry classification.
    pub kind: FsEntryKind,
    /// Byte length for regular files; `0` for directories when unknown.
    pub len: u64,
    /// Last modification time when supplied by the backend.
    pub modified: Option<SystemTime>,
    /// Optional backend-provided entity tag (quoted or unquoted RFC 9110 tag).
    pub etag: Option<String>,
    /// Whether this backend can honour byte-range reads (`offset` / `length`).
    pub supports_ranges: bool,
}

impl FsMetadata {
    /// 📄 Builds metadata from a local [`std::fs::Metadata`].
    pub fn from_std(meta: &std::fs::Metadata) -> Self {
        let kind = if meta.is_file() {
            FsEntryKind::File
        } else if meta.is_dir() {
            FsEntryKind::Directory
        } else {
            FsEntryKind::Other
        };
        Self {
            kind,
            len: meta.len(),
            modified: meta.modified().ok(),
            etag: None,
            supports_ranges: true,
        }
    }

    pub fn is_file(&self) -> bool {
        self.kind == FsEntryKind::File
    }

    pub fn is_dir(&self) -> bool {
        self.kind == FsEntryKind::Directory
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn modified(&self) -> Option<SystemTime> {
        self.modified
    }

    pub fn etag(&self) -> Option<&str> {
        self.etag.as_deref()
    }

    pub fn supports_ranges(&self) -> bool {
        self.supports_ranges
    }
}

/// 📁 One entry returned by [`Filesystem::read_dir`].
#[derive(Debug, Clone)]
pub struct FsDirEntry {
    pub name: OsString,
    pub is_dir: bool,
}

/// 📂 Directory iterator preserving lazy `readdir` on local disk while
/// accepting materialized entry lists from remote/virtual backends.
pub enum FsReadDir {
    Local(std::fs::ReadDir),
    Entries(std::vec::IntoIter<std::io::Result<FsDirEntry>>),
}

impl Iterator for FsReadDir {
    type Item = std::io::Result<FsDirEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Local(read_dir) => read_dir.next().map(|result| {
                result.and_then(|entry| {
                    let is_dir = entry.file_type()?.is_dir();
                    Ok(FsDirEntry {
                        name: entry.file_name(),
                        is_dir,
                    })
                })
            }),
            Self::Entries(iter) => iter.next(),
        }
    }
}

/// 🌊 Sequential async byte reader returned by non-local [`Filesystem::open`]
/// implementations.
///
/// `Send + Sync` is required because [`crate::StreamingFile`] can sit inside
/// Pingora's `ProxyHttp::CTX`. Taking `&mut self` on [`Self::read_chunk`]
/// still enforces single-owner sequential polling; callers never poll one
/// reader concurrently. Dropping the reader cancels or releases any underlying
/// remote body stream.
pub trait AsyncFileReader: Send + Sync + std::fmt::Debug {
    /// Reads at most `max_bytes` bytes, returning `Ok(None)` (or an empty chunk)
    /// at EOF. Returning more than `max_bytes` bytes is rejected as
    /// [`ErrorKind::InvalidData`].
    fn read_chunk(&mut self, max_bytes: usize) -> FsFuture<'_, std::io::Result<Option<Bytes>>>;
}

/// 📄 Opened file representation handed back by [`Filesystem::open`].
pub enum OpenedFile {
    /// Local OS file already seeked to the requested `offset`.
    Local(std::fs::File),
    /// In-memory or pre-sliced bytes (zero-copy clone on read).
    Bytes(Bytes),
    /// Streaming async reader for remote or virtual backends.
    Reader(Box<dyn AsyncFileReader>),
}

impl OpenedFile {
    /// 📏 Reads exactly `length` bytes into a [`Bytes`] buffer.
    pub async fn read_exact_bytes(self, length: usize) -> std::io::Result<Bytes> {
        match self {
            Self::Local(mut file) => {
                let mut content = vec![0u8; length];
                file.read_exact(&mut content)?;
                Ok(Bytes::from(content))
            }
            Self::Bytes(bytes) => {
                if bytes.len() < length {
                    return Err(Error::new(
                        ErrorKind::UnexpectedEof,
                        "opened file ended before expected length",
                    ));
                }
                Ok(bytes.slice(..length))
            }
            Self::Reader(mut reader) => {
                let mut out = Vec::with_capacity(length);
                while out.len() < length {
                    let remaining = length - out.len();
                    match reader.read_chunk(remaining).await? {
                        Some(chunk) => {
                            if chunk.len() > remaining {
                                return Err(Error::new(
                                    ErrorKind::InvalidData,
                                    "AsyncFileReader returned more than max_bytes",
                                ));
                            }
                            if chunk.is_empty() {
                                return Err(Error::new(
                                    ErrorKind::UnexpectedEof,
                                    "opened file ended before expected length",
                                ));
                            }
                            out.extend_from_slice(&chunk);
                        }
                        None => {
                            return Err(Error::new(
                                ErrorKind::UnexpectedEof,
                                "opened file ended before expected length",
                            ));
                        }
                    }
                }
                Ok(Bytes::from(out))
            }
        }
    }

    /// 🛡️ Reads at most `max_bytes` bytes until EOF or ceiling.
    pub async fn read_bounded(self, max_bytes: usize) -> std::io::Result<Bytes> {
        match self {
            Self::Local(file) => {
                let mut buf = Vec::new();
                file.take(max_bytes as u64).read_to_end(&mut buf)?;
                Ok(Bytes::from(buf))
            }
            Self::Bytes(bytes) => Ok(if bytes.len() > max_bytes {
                bytes.slice(..max_bytes)
            } else {
                bytes
            }),
            Self::Reader(mut reader) => {
                let mut buf = Vec::new();
                while buf.len() < max_bytes {
                    let remaining = max_bytes - buf.len();
                    match reader.read_chunk(remaining).await? {
                        Some(chunk) => {
                            if chunk.len() > remaining {
                                return Err(Error::new(
                                    ErrorKind::InvalidData,
                                    "AsyncFileReader returned more than max_bytes",
                                ));
                            }
                            if chunk.is_empty() {
                                break;
                            }
                            buf.extend_from_slice(&chunk);
                        }
                        None => break,
                    }
                }
                Ok(Bytes::from(buf))
            }
        }
    }
}

/// 🗂️ Read-only filesystem interface consumed by `file_server`.
///
/// Implementations are shared immutably via `Arc<dyn Filesystem>` across all
/// worker threads and concurrent requests for the lifetime of a published
/// configuration generation. Backends must be safe to call concurrently from
/// multiple Tokio tasks without holding a lock across `.await`.
///
/// Every method accepts paths resolved by `FileServer::resolve_path`. Backends
/// rooted at a base directory (such as `LocalFilesystem::with_base`) confine
/// paths lexically against that base and return `ErrorKind::NotFound` on any
/// escape attempt.
pub trait Filesystem: Send + Sync + std::fmt::Debug {
    /// Inspects metadata and capabilities for `path`.
    fn stat<'a>(&'a self, path: &'a Path) -> FsFuture<'a, std::io::Result<FsMetadata>>;

    /// Opens `path` positioned at `offset`, bounded to `length` bytes when set.
    fn open<'a>(
        &'a self,
        path: &'a Path,
        offset: u64,
        length: Option<u64>,
    ) -> FsFuture<'a, std::io::Result<OpenedFile>>;

    /// Enumerates immediate children of directory `path`.
    fn read_dir<'a>(&'a self, path: &'a Path) -> FsFuture<'a, std::io::Result<FsReadDir>>;
}

/// 💾 Local OS filesystem backend.
///
/// When `base` is `None`, paths are passed directly to `std::fs` (after
/// `FileServer::resolve_path` has already confined them under the site's
/// `root`). When `base` is `Some(dir)`, every path is lexically confined under
/// `dir`, treating `RootDir` as relative to `dir` and rejecting `..` escapes.
#[derive(Debug, Clone, Default)]
pub struct LocalFilesystem {
    base: Option<PathBuf>,
}

impl LocalFilesystem {
    /// Creates an unconfined local backend for ordinary `file_server` routes.
    pub fn new() -> Self {
        Self { base: None }
    }

    /// Creates a local backend rooted at `base` for named `filesystem <name> local <root>`.
    pub fn with_base(base: impl Into<PathBuf>) -> Self {
        Self {
            base: Some(base.into()),
        }
    }

    /// Optional base directory configured for this backend.
    pub fn base(&self) -> Option<&Path> {
        self.base.as_deref()
    }

    fn resolve(&self, path: &Path) -> std::io::Result<PathBuf> {
        let Some(base) = &self.base else {
            return Ok(path.to_path_buf());
        };
        let mut out = base.clone();
        let mut depth: usize = 0;
        for component in path.components() {
            match component {
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir => {
                    if depth == 0 {
                        return Err(Error::new(
                            ErrorKind::NotFound,
                            "path escapes filesystem backend root",
                        ));
                    }
                    out.pop();
                    depth -= 1;
                }
                Component::Prefix(_) => {
                    return Err(Error::new(
                        ErrorKind::NotFound,
                        "prefix path is not permitted under filesystem backend root",
                    ));
                }
                Component::Normal(segment) => {
                    out.push(segment);
                    depth += 1;
                }
            }
        }
        Ok(out)
    }
}

impl Filesystem for LocalFilesystem {
    fn stat<'a>(&'a self, path: &'a Path) -> FsFuture<'a, std::io::Result<FsMetadata>> {
        let result = self.resolve(path).and_then(|resolved| {
            std::fs::metadata(resolved).map(|meta| FsMetadata::from_std(&meta))
        });
        FsFuture::ready(result)
    }

    fn open<'a>(
        &'a self,
        path: &'a Path,
        offset: u64,
        _length: Option<u64>,
    ) -> FsFuture<'a, std::io::Result<OpenedFile>> {
        let result = self.resolve(path).and_then(|resolved| {
            let mut file = std::fs::File::open(resolved)?;
            if offset > 0 {
                file.seek(SeekFrom::Start(offset))?;
            }
            Ok(OpenedFile::Local(file))
        });
        FsFuture::ready(result)
    }

    fn read_dir<'a>(&'a self, path: &'a Path) -> FsFuture<'a, std::io::Result<FsReadDir>> {
        let result = self
            .resolve(path)
            .and_then(|resolved| std::fs::read_dir(resolved).map(FsReadDir::Local));
        FsFuture::ready(result)
    }
}

/// 🗃️ Load-time registry mapping declared filesystem names to compiled backends.
#[derive(Debug, Clone)]
pub struct FilesystemRegistry {
    local: Arc<dyn Filesystem>,
    named: HashMap<String, Arc<dyn Filesystem>>,
}

impl Default for FilesystemRegistry {
    fn default() -> Self {
        Self {
            local: Arc::new(LocalFilesystem::new()),
            named: HashMap::new(),
        }
    }
}

impl FilesystemRegistry {
    /// 🛡️ Validates one backend configuration and returns its optional local base path.
    pub fn validate_backend_config(
        name: &str,
        config: &FilesystemBackendConfig,
    ) -> Result<Option<PathBuf>, String> {
        if name.is_empty()
            || name.contains(char::is_whitespace)
            || name.contains('{')
            || name.contains('}')
        {
            return Err(format!(
                "filesystem name `{name}` must be non-empty and contain no whitespace or braces"
            ));
        }
        match config.module.as_str() {
            "local" => {
                if config.arguments.len() > 1 {
                    return Err(format!(
                        "filesystem `{name}` (module `local`) accepts at most 1 positional root argument, got {}",
                        config.arguments.len()
                    ));
                }
                let mut root_option: Option<String> = None;
                for (key, values) in &config.options {
                    match key.as_str() {
                        "root" => {
                            let [value] = values.as_slice() else {
                                return Err(format!(
                                    "filesystem `{name}` option `root` requires exactly 1 argument, got {}",
                                    values.len()
                                ));
                            };
                            root_option = Some(value.clone());
                        }
                        other => {
                            return Err(format!(
                                "filesystem `{name}` (module `local`) does not recognize option `{other}`; valid options: `root`"
                            ));
                        }
                    }
                }
                if !config.arguments.is_empty() && root_option.is_some() {
                    return Err(format!(
                        "filesystem `{name}` (module `local`) sets `root` both positionally and inside the block; specify it once"
                    ));
                }
                let raw_root = config.arguments.first().cloned().or(root_option);
                match raw_root {
                    Some(root) if root.trim().is_empty() => Err(format!(
                        "filesystem `{name}` (module `local`) root path must not be empty"
                    )),
                    Some(root) => Ok(Some(PathBuf::from(root))),
                    None => Ok(None),
                }
            }
            other => Err(format!(
                "filesystem `{name}` uses unknown module `{other}`; built-in modules in this build: {}",
                BUILTIN_MODULES.join(", ")
            )),
        }
    }

    /// 🏗️ Builds a validated registry from `global.filesystems`.
    pub fn from_config(
        configs: &BTreeMap<String, FilesystemBackendConfig>,
    ) -> Result<Self, String> {
        let mut named: HashMap<String, Arc<dyn Filesystem>> = HashMap::with_capacity(configs.len());
        for (name, cfg) in configs {
            let base = Self::validate_backend_config(name, cfg)?;
            let backend: Arc<dyn Filesystem> = match base {
                Some(path) => Arc::new(LocalFilesystem::with_base(path)),
                None => Arc::new(LocalFilesystem::new()),
            };
            named.insert(name.clone(), backend);
        }
        Ok(Self {
            local: Arc::new(LocalFilesystem::new()),
            named,
        })
    }

    /// 💾 Default local disk backend used when no named filesystem is selected.
    pub fn local(&self) -> Arc<dyn Filesystem> {
        Arc::clone(&self.local)
    }

    /// 🔎 Looks up a named backend declared in `global.filesystems`.
    pub fn get(&self, name: &str) -> Option<Arc<dyn Filesystem>> {
        self.named.get(name).map(Arc::clone)
    }

    /// 📇 Returns every registered backend name.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.named.keys().map(String::as_str)
    }

    /// 🔁 Iterates over all `(name, backend)` pairs in this registry.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Arc<dyn Filesystem>)> {
        self.named.iter().map(|(k, v)| (k.as_str(), v))
    }
}
