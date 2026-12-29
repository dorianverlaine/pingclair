// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! ☁️ Read-only S3-compatible [`Filesystem`] backend reusing `pingclair-s3`.
//!
//! Serves static objects through the exact same `file_server` pipeline as
//! local disk — supporting `Range` / `If-Range`, `ETag`, `Last-Modified`,
//! precompressed sidecars, `.etag` sidecars, `hide`, `index`, canonical
//! redirects, and `browse` over delimited `ListObjectsV2` virtual directories.
//!
//! 🔐 Security invariants:
//! - Virtual paths are confined lexically under the configured `prefix` and
//!   cannot escape with `..`, backslashes, NUL bytes, or Windows prefixes.
//! - Object body streams enforce the configured frame timeout, respect
//!   `max_bytes` on every `read_chunk` call, and fail with `UnexpectedEof` if
//!   the upstream body terminates before the declared length.
//! - `Debug` output masks credentials via `pingclair-s3`'s `MaskedSecret`.

use crate::filesystem::{
    AsyncFileReader, Filesystem, FsDirEntry, FsEntryKind, FsFuture, FsMetadata, FsReadDir,
    OpenedFile,
};
use bytes::Bytes;
use pingclair_core::config::ValidatedS3FilesystemConfig;
use pingclair_s3::{GetObjectStreamOutput, S3Client, S3ClientConfig, S3Credentials, S3Error};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::io::{Error, ErrorKind};
use std::path::{Component, Path};
use std::sync::Arc;
use std::time::Duration;

/// 📄 Hard ceiling on directory entries accumulated by [`S3Filesystem::read_dir`].
const MAX_READ_DIR_ENTRIES: usize = 10_000;

/// 📄 Hard ceiling on `ListObjectsV2` pages fetched per [`S3Filesystem::read_dir`] call.
const MAX_LIST_PAGES: usize = 1_024;

/// 📄 Page size requested per `ListObjectsV2` call during directory listing.
const LIST_PAGE_SIZE: u16 = 256;

/// ☁️ Read-only S3-compatible [`Filesystem`] implementation.
#[derive(Clone)]
pub struct S3Filesystem {
    client: Arc<S3Client>,
    prefix: String,
    timeout: Duration,
}

impl fmt::Debug for S3Filesystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Filesystem")
            .field("client", &self.client)
            .field("prefix", &self.prefix)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl S3Filesystem {
    /// 🏗️ Builds a validated [`S3Filesystem`] from `global.filesystems`.
    pub fn from_validated(name: &str, cfg: ValidatedS3FilesystemConfig) -> Result<Self, String> {
        let credentials = S3Credentials::resolve(
            cfg.access_key.as_ref().map(|s| s.expose()),
            cfg.secret_key.as_ref().map(|s| s.expose()),
            cfg.session_token.as_ref().map(|s| s.expose()),
        )
        .map_err(|err| format!("filesystem `{name}` (module `s3`): {err}"))?;

        let region = cfg
            .region
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                std::env::var("AWS_REGION")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            })
            .or_else(|| {
                std::env::var("AWS_DEFAULT_REGION")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            })
            .unwrap_or_else(|| "us-east-1".to_string());

        let ca_root_pem = match cfg.ca_root.as_deref() {
            Some(path) => Some(std::fs::read(path).map_err(|err| {
                format!("filesystem `{name}` (module `s3`) failed to read ca_root {path:?}: {err}")
            })?),
            None => None,
        };

        let timeout = Duration::from_secs(cfg.timeout_secs.unwrap_or(30));
        let client = S3Client::new(S3ClientConfig {
            bucket: cfg.bucket,
            region,
            endpoint: cfg.endpoint,
            use_path_style: cfg.use_path_style,
            insecure: cfg.insecure,
            ca_root_pem,
            timeout,
            credentials,
        })
        .map_err(|err| format!("filesystem `{name}` (module `s3`): {err}"))?;

        let prefix = cfg
            .prefix
            .as_deref()
            .unwrap_or("")
            .trim()
            .trim_matches('/')
            .to_string();

        Ok(Self {
            timeout: client.timeout(),
            client: Arc::new(client),
            prefix,
        })
    }

    /// Wraps an already configured [`S3Client`] and optional logical key prefix.
    pub fn with_client(client: S3Client, prefix: impl Into<String>) -> Self {
        let timeout = client.timeout();
        Self {
            client: Arc::new(client),
            prefix: prefix.into().trim().trim_matches('/').to_string(),
            timeout,
        }
    }

    /// Resolves a virtual request path into `(is_virtual_root, object_key, dir_prefix)`.
    fn resolve_path(&self, path: &Path) -> std::io::Result<(bool, String, String)> {
        let mut segments: Vec<String> = Vec::new();
        for component in path.components() {
            match component {
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir => {
                    if segments.pop().is_none() {
                        return Err(Error::new(
                            ErrorKind::NotFound,
                            "path escapes S3 filesystem backend root",
                        ));
                    }
                }
                Component::Prefix(_) => {
                    return Err(Error::new(
                        ErrorKind::NotFound,
                        "prefix path is not permitted under S3 filesystem backend root",
                    ));
                }
                Component::Normal(segment) => {
                    let s = segment.to_str().ok_or_else(|| {
                        Error::new(ErrorKind::NotFound, "non-UTF-8 path in S3 filesystem")
                    })?;
                    if s.is_empty() || s.contains('/') || s.contains('\\') || s.contains('\0') {
                        return Err(Error::new(
                            ErrorKind::NotFound,
                            "invalid path segment in S3 filesystem",
                        ));
                    }
                    segments.push(s.to_string());
                }
            }
        }

        let is_virtual_root = segments.is_empty();
        let mut full_segments = Vec::with_capacity(segments.len() + 1);
        if !self.prefix.is_empty() {
            full_segments.push(self.prefix.clone());
        }
        full_segments.extend(segments);

        if full_segments.is_empty() {
            Ok((is_virtual_root, String::new(), String::new()))
        } else {
            let object_key = full_segments.join("/");
            let dir_prefix = format!("{object_key}/");
            Ok((is_virtual_root, object_key, dir_prefix))
        }
    }

    /// Helper for converting [`S3Error`] into an appropriate [`std::io::Error`].
    fn map_s3_error(err: S3Error) -> Error {
        match err {
            S3Error::NotFound => Error::new(ErrorKind::NotFound, "S3 object not found"),
            S3Error::Timeout { target } => Error::new(
                ErrorKind::TimedOut,
                format!("S3 request timed out: {target}"),
            ),
            S3Error::RangeNotSatisfiable => {
                Error::new(ErrorKind::InvalidInput, "S3 byte range not satisfiable")
            }
            S3Error::IncompleteBody { target } => Error::new(
                ErrorKind::UnexpectedEof,
                format!("S3 body stream truncated: {target}"),
            ),
            other => Error::other(other.to_string()),
        }
    }
}

/// 🌊 Streaming chunk reader over a Hyper `Incoming` S3 response body.
struct S3BodyReader {
    stream: Option<GetObjectStreamOutput>,
    carry: Bytes,
    remaining: Option<u64>,
    timeout: Duration,
}

impl fmt::Debug for S3BodyReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3BodyReader")
            .field("has_body", &self.stream.is_some())
            .field("carry_len", &self.carry.len())
            .field("remaining", &self.remaining)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl AsyncFileReader for S3BodyReader {
    fn read_chunk(&mut self, max_bytes: usize) -> FsFuture<'_, std::io::Result<Option<Bytes>>> {
        FsFuture::pending(async move {
            if max_bytes == 0 {
                return Ok(Some(Bytes::new()));
            }
            if !self.carry.is_empty() {
                let take = max_bytes.min(self.carry.len());
                let slice = self.carry.split_to(take);
                if let Some(rem) = self.remaining.as_mut() {
                    *rem = rem.saturating_sub(slice.len() as u64);
                }
                return Ok(Some(slice));
            }
            if self.remaining == Some(0) {
                return Ok(None);
            }
            let Some(stream) = self.stream.as_mut() else {
                return Ok(None);
            };

            let next = tokio::time::timeout(self.timeout, stream.next_data_chunk())
                .await
                .map_err(|_| Error::new(ErrorKind::TimedOut, "S3 body stream timed out"))?;
            match next {
                Ok(Some(data)) => {
                    if let Some(rem) = self.remaining
                        && (data.len() as u64) > rem
                    {
                        return Err(Error::new(
                            ErrorKind::InvalidData,
                            "S3 body stream exceeded declared Content-Length",
                        ));
                    }
                    let take = max_bytes.min(data.len());
                    let out = if take < data.len() {
                        self.carry = data.slice(take..);
                        data.slice(..take)
                    } else {
                        data
                    };
                    if let Some(rem) = self.remaining.as_mut() {
                        *rem = rem.saturating_sub(out.len() as u64);
                    }
                    Ok(Some(out))
                }
                Err(err) => Err(S3Filesystem::map_s3_error(err)),
                Ok(None) => {
                    self.stream = None;
                    if self.remaining.is_some_and(|r| r > 0) {
                        return Err(Error::new(
                            ErrorKind::UnexpectedEof,
                            "S3 body stream truncated before declared length",
                        ));
                    }
                    Ok(None)
                }
            }
        })
    }
}

impl Filesystem for S3Filesystem {
    fn stat<'a>(&'a self, path: &'a Path) -> FsFuture<'a, std::io::Result<FsMetadata>> {
        let resolved = self.resolve_path(path);
        let client = Arc::clone(&self.client);
        FsFuture::pending(async move {
            let (is_virtual_root, object_key, dir_prefix) = resolved?;
            if is_virtual_root {
                return Ok(FsMetadata {
                    kind: FsEntryKind::Directory,
                    len: 0,
                    modified: None,
                    etag: None,
                    supports_ranges: true,
                });
            }

            match client.head_object(&object_key).await {
                Ok(Some(head)) => {
                    let len = head.content_length.ok_or_else(|| {
                        Error::new(
                            ErrorKind::InvalidData,
                            "S3 HEAD response omitted Content-Length",
                        )
                    })?;
                    let modified = head
                        .last_modified
                        .as_deref()
                        .and_then(|raw| httpdate::parse_http_date(raw).ok());
                    Ok(FsMetadata {
                        kind: FsEntryKind::File,
                        len,
                        modified,
                        etag: head.etag,
                        supports_ranges: true,
                    })
                }
                Ok(None) => {
                    let page = client
                        .list_objects_v2_delimited(&dir_prefix, Some("/"), 1, None)
                        .await
                        .map_err(Self::map_s3_error)?;
                    if !page.keys.is_empty() || !page.common_prefixes.is_empty() {
                        Ok(FsMetadata {
                            kind: FsEntryKind::Directory,
                            len: 0,
                            modified: None,
                            etag: None,
                            supports_ranges: true,
                        })
                    } else {
                        Err(Error::new(
                            ErrorKind::NotFound,
                            "S3 object or virtual directory not found",
                        ))
                    }
                }
                Err(err) => Err(Self::map_s3_error(err)),
            }
        })
    }

    fn open<'a>(
        &'a self,
        path: &'a Path,
        offset: u64,
        length: Option<u64>,
    ) -> FsFuture<'a, std::io::Result<OpenedFile>> {
        let resolved = self.resolve_path(path);
        let client = Arc::clone(&self.client);
        let timeout = self.timeout;
        FsFuture::pending(async move {
            let (is_virtual_root, object_key, _dir_prefix) = resolved?;
            if is_virtual_root {
                return Err(Error::new(
                    ErrorKind::IsADirectory,
                    "cannot open S3 virtual root directory as a file",
                ));
            }
            if length == Some(0) {
                return Ok(OpenedFile::Bytes(Bytes::new()));
            }
            let range = if offset == 0 && length.is_none() {
                None
            } else {
                Some((offset, length))
            };
            let output = client
                .get_object_stream_range(&object_key, range)
                .await
                .map_err(Self::map_s3_error)?
                .ok_or_else(|| Error::new(ErrorKind::NotFound, "S3 object not found"))?;
            let actual_len = output.content_length.ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidData,
                    "S3 GET response omitted Content-Length",
                )
            })?;
            if let Some(expected_len) = length
                && actual_len > expected_len
            {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "S3 GET response Content-Length exceeded requested slice length",
                ));
            }
            Ok(OpenedFile::Reader(Box::new(S3BodyReader {
                stream: Some(output),
                carry: Bytes::new(),
                remaining: Some(actual_len),
                timeout,
            })))
        })
    }

    fn read_dir<'a>(&'a self, path: &'a Path) -> FsFuture<'a, std::io::Result<FsReadDir>> {
        let resolved = self.resolve_path(path);
        let client = Arc::clone(&self.client);
        FsFuture::pending(async move {
            let (is_virtual_root, _object_key, dir_prefix) = resolved?;
            let mut entries: BTreeMap<String, bool> = BTreeMap::new();
            let mut seen_cursors: HashSet<String> = HashSet::new();
            let mut cursor: Option<String> = None;
            let mut pages: usize = 0;

            loop {
                pages += 1;
                if pages > MAX_LIST_PAGES {
                    return Err(Error::other(format!(
                        "S3 directory listing exceeded {MAX_LIST_PAGES} pages"
                    )));
                }
                let page = client
                    .list_objects_v2_delimited(
                        &dir_prefix,
                        Some("/"),
                        LIST_PAGE_SIZE,
                        cursor.as_deref(),
                    )
                    .await
                    .map_err(Self::map_s3_error)?;

                for common in page.common_prefixes {
                    let Some(rel) = common.strip_prefix(&dir_prefix) else {
                        continue;
                    };
                    let name = rel.strip_suffix('/').unwrap_or(rel);
                    if is_safe_child_name(name) {
                        if !entries.contains_key(name) && entries.len() >= MAX_READ_DIR_ENTRIES {
                            return Err(Error::other(format!(
                                "S3 directory listing exceeded {MAX_READ_DIR_ENTRIES} entries"
                            )));
                        }
                        // Directory wins when both a directory prefix and a zero-byte marker share a name.
                        entries.insert(name.to_string(), true);
                    }
                }
                for key in page.keys {
                    let Some(rel) = key.strip_prefix(&dir_prefix) else {
                        continue;
                    };
                    if rel.is_empty() {
                        // Skip the S3 directory marker object (`dir/`).
                        continue;
                    }
                    if is_safe_child_name(rel) {
                        if !entries.contains_key(rel) && entries.len() >= MAX_READ_DIR_ENTRIES {
                            return Err(Error::other(format!(
                                "S3 directory listing exceeded {MAX_READ_DIR_ENTRIES} entries"
                            )));
                        }
                        entries.entry(rel.to_string()).or_insert(false);
                    }
                }

                match page.next_continuation_token {
                    Some(next) if !next.is_empty() => {
                        if !seen_cursors.insert(next.clone()) {
                            return Err(Error::other(
                                "S3 ListObjectsV2 pagination cursor did not advance",
                            ));
                        }
                        cursor = Some(next);
                    }
                    _ => break,
                }
            }

            if entries.is_empty() && !is_virtual_root {
                return Err(Error::new(
                    ErrorKind::NotFound,
                    "S3 virtual directory not found",
                ));
            }

            let materialized: Vec<std::io::Result<FsDirEntry>> = entries
                .into_iter()
                .map(|(name, is_dir)| {
                    Ok(FsDirEntry {
                        name: name.into(),
                        is_dir,
                    })
                })
                .collect();
            Ok(FsReadDir::Entries(materialized.into_iter()))
        })
    }
}

fn is_safe_child_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}
