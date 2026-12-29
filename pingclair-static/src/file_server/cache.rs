// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🗂️ The caches the file server keeps, and the keys that identify them.
//!
//! All of them answer the same question — "have we already done this work for
//! this exact file?" — and all key on a file *identity* rather than a path, so
//! an edit invalidates the entry instead of being served stale. They differ in
//! what they protect: [`ContentCache`] protects the read syscalls (opening and
//! reading a hot file once instead of per request), [`BodyCache`] protects
//! CPU (compressing a hot file once instead of per request), and the metadata
//! cache protects allocation (formatting one file's headers once instead of
//! per request).
//!
//! 📌 Why a content cache exists at all: the response path has no zero-copy
//! file-descriptor handoff. It reads a sub-threshold file once into shared
//! [`Bytes`], then cache hits clone only that shared handle.

use pingclair_core::error::Result;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

use bytes::Bytes;
use http::HeaderValue;

use super::FileServer;
#[cfg(test)]
use super::FileServerConfig;
use super::budget::{Budget, Reservation};
use super::validators::{EntityTags, SidecarTag};

// MARK: - Keys

/// Key for a cached file body: a file identity (path + mtime).
///
/// mtime is part of the key so editing a file naturally invalidates its stale
/// cached entry instead of serving old bytes. Named for the file rather than
/// for one cache because two caches now key on it — the compressed bodies in
/// [`BodyCache`] and the raw bodies in [`ContentCache`].
#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct FileKey {
    pub(super) path: PathBuf,
    pub(super) mtime_ns: u128,
    /// 🏷️ Backend-supplied entity tag (e.g. object storage) so same-second,
    /// same-size overwrites do not collide in cache. `None` for local disk.
    pub(super) etag: Option<String>,
    /// 🗜️ Which cache this key addresses. The compression cache holds one
    /// entry per encoding for the same file; the content cache uses the empty
    /// string, which no negotiated encoding can collide with.
    pub(super) encoding: &'static str,
    /// 🪟 How many bytes this cached body holds.
    ///
    /// Without it a `Range` that happens to start at offset 0 shares a key
    /// with the whole file — it has the same path, mtime and (absent
    /// compression) encoding — and would be answered with every byte of the
    /// file instead of its window. A regression test caught exactly that:
    /// `bytes=0-9` on a 1 KiB file came back as 1 KiB.
    pub(super) body_len: u64,
}

/// Prebuilt response metadata for one file identity: path, mtime, and size.
///
/// Every static response repeats the same header values (Content-Type,
/// Last-Modified, ETag, Content-Length) for the same file. Building them as
/// `HeaderValue`s once per file identity lets hot paths clone them for one
/// atomic reference-count increment instead of reformatting and copying
/// strings on every request — the dominant per-request header allocation on
/// the small-file benchmark path.
pub(super) struct FileMeta {
    /// 🧮 Snapshots and active readers keep their slot until the last owner drops.
    reservation: Option<Reservation>,
    pub(super) content_type: HeaderValue,
    pub(super) last_modified: Option<HeaderValue>,
    /// 🏷️ One strong tag per content coding, when the backend supplies mtime
    /// or an entity tag; see [`EntityTags`].
    pub(super) etags: Option<EntityTags>,
    pub(super) content_length: HeaderValue,
    /// 🕰️ The full-precision mtime behind `last_modified`, which `If-Range`
    /// needs to judge whether a one-second date is a strong validator.
    pub(super) modified: Option<std::time::SystemTime>,
    /// 🪟 Whether the backend accepts byte-range reads.
    pub(super) accept_ranges: bool,
}

/// Identity of one file's metadata, derived from a single `stat` per request.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct MetaKey {
    path: PathBuf,
    mtime_ns: u128,
    size: u64,
    etag: Option<String>,
    supports_ranges: bool,
}

// MARK: - Body caches

/// A small, byte-bounded LRU cache of file bodies, raw or compressed.
///
/// Two callers use it, and the reason is the same in both: the work it stores
/// was being redone on *every* request for the same file.
///
/// - **Compressed bodies.** On-the-fly compression under sustained concurrent
///   load against a large compressible file turned a 20s benchmark into a
///   16-minute one (see benchmarks/README.md).
/// - **Raw bodies.** A file at or below the streaming threshold is read once
///   into shared bytes, because this server has no `sendfile` path. Cache hits
///   avoid both `open` + `read` + `close` and a fresh whole-body allocation.
///
/// Both key on (path, mtime, encoding), so editing a file invalidates its
/// entries instead of serving old bytes. Bounded by total bytes so the cache
/// cannot grow without limit; least-recently-used entries are evicted first.
pub(super) struct BodyCache {
    pub(super) entries: HashMap<FileKey, CachedBody>,
    /// Recency order, front = least recently used.
    lru: VecDeque<FileKey>,
    bytes: usize,
    budget: Arc<Budget>,
    entry_budget: Arc<Budget>,
}

/// 🧮 Eviction releases the retained-byte charge; response clones are in-flight memory.
pub(super) struct CachedBody {
    value: Bytes,
    _reservation: Reservation,
    _entry_reservation: Reservation,
}

impl BodyCache {
    pub(super) fn new(budget: Arc<Budget>) -> Self {
        // 🧮 Keys and LRU slots consume memory even when a body holds no bytes.
        static ENTRIES: std::sync::OnceLock<Arc<Budget>> = std::sync::OnceLock::new();
        Self {
            entries: HashMap::new(),
            lru: VecDeque::new(),
            bytes: 0,
            budget,
            entry_budget: Arc::clone(ENTRIES.get_or_init(|| Budget::new(16_384))),
        }
    }

    fn touch(&mut self, key: &FileKey) {
        if let Some(pos) = self.lru.iter().position(|k| k == key) {
            self.lru.remove(pos);
        }
        self.lru.push_back(key.clone());
    }

    pub(super) fn get(&mut self, key: &FileKey) -> Option<Bytes> {
        if let Some(v) = self.entries.get(key).map(|entry| entry.value.clone()) {
            self.touch(key);
            Some(v)
        } else {
            None
        }
    }

    pub(super) fn insert(&mut self, key: FileKey, value: Bytes) {
        let size = value.len();
        // 🧮 Oversized entries must not flush useful cached bodies.
        if size > self.budget.limit() {
            return;
        }
        if let Some(old) = self.entries.remove(&key) {
            self.bytes -= old.value.len();
            if let Some(pos) = self.lru.iter().position(|k| k == &key) {
                self.lru.remove(pos);
            }
        }
        // 🧮 Evict only this route's LRU entries. If other routes hold the budget,
        // serve uncached rather than introducing a cross-route request lock.
        let (reservation, entry_reservation) = loop {
            if let Some(reservation) = self.budget.reserve(size)
                && let Some(entry_reservation) = self.entry_budget.reserve(1)
            {
                break (reservation, entry_reservation);
            }
            let Some(evicted) = self.lru.pop_front() else {
                return;
            };
            if let Some(old) = self.entries.remove(&evicted) {
                self.bytes -= old.value.len();
            }
        };
        self.entries.insert(
            key.clone(),
            CachedBody {
                value,
                _reservation: reservation,
                _entry_reservation: entry_reservation,
            },
        );
        self.bytes += size;
        self.lru.push_back(key);
    }
}

// MARK: - Response metadata cache

impl FileServer {
    /// Return the prebuilt response metadata for `file_path`, building and
    /// caching it on the first request and on every mtime/size change.
    pub(super) async fn file_meta(
        &self,
        file_path: &Path,
        metadata: &crate::filesystem::FsMetadata,
    ) -> Result<Arc<FileMeta>> {
        let size = metadata.len();
        let mtime_ns = metadata
            .modified()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos());

        // Files without a usable mtime are rebuilt per request: caching by
        // size alone could serve stale headers after a same-size overwrite.
        let Some(mtime_ns) = mtime_ns else {
            return Ok(Arc::new(
                Self::build_meta(
                    self.config.backend.as_ref(),
                    file_path,
                    metadata,
                    size,
                    &self.config.etag_file_extensions,
                    self.config.encode.gzip_level,
                )
                .await?,
            ));
        };

        let key = MetaKey {
            path: file_path.to_path_buf(),
            mtime_ns,
            size,
            etag: metadata.etag().map(str::to_string),
            supports_ranges: metadata.supports_ranges(),
        };
        if let Some(meta) = self
            .meta_cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
        {
            return Ok(Arc::clone(meta));
        }

        let mut meta = Self::build_meta(
            self.config.backend.as_ref(),
            file_path,
            metadata,
            size,
            &self.config.etag_file_extensions,
            self.config.encode.gzip_level,
        )
        .await?;
        let _guard = self.meta_write.lock().unwrap_or_else(|e| e.into_inner());
        // Whoever published first wins; the double-check avoids rebuilding
        // the map after a concurrent miss already inserted the entry.
        if let Some(meta) = self
            .meta_cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
        {
            return Ok(Arc::clone(meta));
        }
        let mut reservation = self.meta_budget.reserve(1);
        if reservation.is_none() {
            // 🧮 Drop this route's old snapshot before retrying. Active readers
            // retain their slots, so a full budget may deliberately skip admission.
            self.meta_cache
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            reservation = self.meta_budget.reserve(1);
        }
        let Some(reservation) = reservation else {
            return Ok(Arc::new(meta));
        };
        meta.reservation = Some(reservation);
        let meta = Arc::new(meta);
        self.meta_cache
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, Arc::clone(&meta));
        Ok(meta)
    }

    /// Format one file's response metadata into reusable header values.
    async fn build_meta(
        backend: &dyn crate::filesystem::Filesystem,
        file_path: &Path,
        metadata: &crate::filesystem::FsMetadata,
        size: u64,
        etag_file_extensions: &[String],
        gzip_level: u32,
    ) -> Result<FileMeta> {
        // 🧭 One place decides what a file's type is. This used to inline
        // exactly what `guess_mime_type` does, and the duplication is why
        // `mime.rs` carried a blanket `allow(dead_code)` — which then hid
        // dead-code warnings on everything else in that file.
        let mime_type = crate::mime::guess_mime_type(&file_path.to_string_lossy());
        let modified = metadata.modified();
        let last_modified = modified.map(httpdate::fmt_http_date);
        let mtime_ns = modified
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        // 🏷️ A sidecar ETag wins when one exists, followed by a backend-supplied
        // entity tag (such as object storage), then a tag derived from size and
        // mtime. Backends that supply neither mtime nor an ETag emit no tag
        // rather than inventing `"0-<size>"`.
        let supplied_etag = read_sidecar_etag(backend, file_path, etag_file_extensions)
            .await?
            .or_else(|| metadata.etag().and_then(parse_supplied_etag));
        let etags = if supplied_etag.is_some() || modified.is_some() {
            Some(EntityTags::derive(
                size,
                mtime_ns,
                supplied_etag,
                gzip_level,
            ))
        } else {
            None
        };

        // 🛡️ Both values are the server's own ASCII, never file contents: the
        // media type comes from `mime_guess`'s static table (plus a fixed
        // charset suffix) and the date from `httpdate`'s fixed format.
        Ok(FileMeta {
            reservation: None,
            content_type: HeaderValue::try_from(mime_type)
                .expect("a mime_guess media type is a valid header value"),
            last_modified: last_modified
                .map(|v| HeaderValue::try_from(v).expect("an HTTP date is a valid header value")),
            etags,
            content_length: HeaderValue::from(size),
            modified,
            accept_ranges: metadata.supports_ranges(),
        })
    }

    // MARK: - Sidecar ETags
}

/// 🏷️ Upper bound on a sidecar `.etag` file read into memory.
const MAX_ETAG_SIDECAR_BYTES: u64 = 4 * 1024;

/// 🏷️ Normalizes and validates an entity tag supplied by a sidecar or backend.
fn parse_supplied_etag(raw: &str) -> Option<SidecarTag> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let tag = if trimmed.starts_with('"') || trimmed.starts_with("W/") {
        trimmed.to_string()
    } else {
        format!("\"{trimmed}\"")
    };
    SidecarTag::parse(tag)
}

/// 🏷️ Reads a precomputed ETag from a sidecar file, if the site names any.
///
/// The value is used as written after trimming, and quoted when it is not
/// already: an unquoted ETag is invalid per RFC 9110 and would be dropped by
/// caches without a word, which is the silent failure this avoids.
async fn read_sidecar_etag(
    backend: &dyn crate::filesystem::Filesystem,
    file_path: &Path,
    extensions: &[String],
) -> Result<Option<SidecarTag>> {
    // 🕳️ The overwhelmingly common case: nothing configured, no syscall.
    if extensions.is_empty() {
        return Ok(None);
    }
    for extension in extensions {
        let mut sidecar = file_path.as_os_str().to_owned();
        // 📄 Upstream takes the extension as written, dot included or not.
        if !extension.starts_with('.') {
            sidecar.push(".");
        }
        sidecar.push(extension);
        let sidecar_path = PathBuf::from(sidecar);
        let meta = match backend.stat(&sidecar_path).await {
            Ok(meta) => meta,
            Err(err) if super::serve::is_backend_failure(err.kind()) => {
                return Err(pingclair_core::Error::Io(err));
            }
            Err(_) => continue,
        };
        if !meta.is_file() {
            tracing::warn!(
                sidecar = %sidecar_path.display(),
                "🚫 Ignoring a sidecar ETag that is not a regular file"
            );
            continue;
        }
        if meta.len() > MAX_ETAG_SIDECAR_BYTES {
            tracing::warn!(
                sidecar = %sidecar_path.display(),
                size = meta.len(),
                max_bytes = MAX_ETAG_SIDECAR_BYTES,
                "🚫 Ignoring an oversized sidecar ETag file"
            );
            continue;
        }
        let opened = match backend
            .open(&sidecar_path, 0, Some(MAX_ETAG_SIDECAR_BYTES + 1))
            .await
        {
            Ok(opened) => opened,
            Err(err) if super::serve::is_backend_failure(err.kind()) => {
                return Err(pingclair_core::Error::Io(err));
            }
            Err(_) => continue,
        };
        // 🛡️ Cap the read independently of `meta.len()` so a file growing
        // between `stat()` and reading cannot bypass the limit.
        let buf = match opened
            .read_bounded((MAX_ETAG_SIDECAR_BYTES + 1) as usize)
            .await
        {
            Ok(buf) => buf,
            Err(err) if super::serve::is_backend_failure(err.kind()) => {
                return Err(pingclair_core::Error::Io(err));
            }
            Err(_) => continue,
        };
        if buf.len() as u64 > MAX_ETAG_SIDECAR_BYTES {
            tracing::warn!(
                sidecar = %sidecar_path.display(),
                max_bytes = MAX_ETAG_SIDECAR_BYTES,
                "🚫 Ignoring an oversized sidecar ETag file"
            );
            continue;
        }
        let Ok(contents) = std::str::from_utf8(&buf) else {
            continue;
        };
        let trimmed = contents.trim();
        // 🚫 An empty sidecar is not an ETag; fall through to the derived one
        // rather than emitting `""`, which every cache treats as a mismatch.
        if trimmed.is_empty() {
            continue;
        }
        // 🚫 A sidecar that is not an entity tag (an embedded line break, a
        // stray quote, a control character) is skipped with a warning and the
        // derived tag is used. Failing the request instead would let one bad
        // build artifact take the file offline; emitting it would put an
        // invalid header on the wire.
        match parse_supplied_etag(trimmed) {
            Some(tag) => return Ok(Some(tag)),
            None => tracing::warn!(
                sidecar = %sidecar_path.display(),
                "🚫 Ignoring a sidecar ETag that is not a valid entity tag"
            ),
        }
    }
    Ok(None)
}

impl FileServer {
    // MARK: - In-flight coalescing

    /// Remove the in-flight entry for `key`, but only if it is still the
    /// `lock` this request took — a newer request for the same key may have
    /// already replaced the entry, and we must never remove somebody else's.
    pub(super) fn release_inflight(
        map: &Mutex<HashMap<FileKey, Arc<tokio::sync::Mutex<()>>>>,
        key: &FileKey,
        lock: &Arc<tokio::sync::Mutex<()>>,
    ) {
        let mut map = map.lock().unwrap_or_else(|e| e.into_inner());
        if map.get(key).is_some_and(|l| Arc::ptr_eq(l, lock)) {
            map.remove(key);
        }
    }
}

#[cfg(test)]
mod compress_cache_tests {
    use super::*;

    fn key(path: &str, mtime: u128, enc: &'static str) -> FileKey {
        FileKey {
            path: PathBuf::from(path),
            mtime_ns: mtime,
            etag: None,
            encoding: enc,
            body_len: 10,
        }
    }

    #[test]
    fn hit_and_miss() {
        let mut c = BodyCache::new(Budget::new(1024));
        let k = key("/a", 1, "gzip");
        assert!(c.get(&k).is_none(), "empty cache must miss");
        c.insert(k.clone(), Bytes::from(vec![0u8; 10]));
        assert_eq!(
            c.get(&k).map(|v| v.len()),
            Some(10),
            "must hit after insert"
        );
    }

    #[test]
    fn distinct_encodings_and_mtimes_are_distinct_entries() {
        let mut c = BodyCache::new(Budget::new(1024));
        c.insert(key("/a", 1, "gzip"), Bytes::from(vec![1u8; 4]));
        c.insert(key("/a", 1, "br"), Bytes::from(vec![2u8; 6]));
        // A newer mtime is a different key — the old compression is stale and
        // must not be served for the new one.
        assert!(
            c.get(&key("/a", 2, "gzip")).is_none(),
            "changed mtime must miss"
        );
        assert_eq!(c.get(&key("/a", 1, "gzip")).map(|v| v[0]), Some(1));
        assert_eq!(c.get(&key("/a", 1, "br")).map(|v| v[0]), Some(2));
    }

    #[test]
    fn evicts_least_recently_used_when_over_budget() {
        let mut c = BodyCache::new(Budget::new(30)); // 🧮 Three bodies fill this budget.
        c.insert(key("/a", 1, "gzip"), Bytes::from(vec![0u8; 10]));
        c.insert(key("/b", 1, "gzip"), Bytes::from(vec![0u8; 10]));
        c.insert(key("/c", 1, "gzip"), Bytes::from(vec![0u8; 10]));
        // Touch /a so /b becomes the least-recently-used.
        assert!(c.get(&key("/a", 1, "gzip")).is_some());
        // Insert a 4th entry, forcing one eviction.
        c.insert(key("/d", 1, "gzip"), Bytes::from(vec![0u8; 10]));
        assert!(
            c.get(&key("/b", 1, "gzip")).is_none(),
            "LRU entry /b should be evicted"
        );
        assert!(
            c.get(&key("/a", 1, "gzip")).is_some(),
            "recently-touched /a should survive"
        );
        assert!(c.get(&key("/c", 1, "gzip")).is_some());
        assert!(c.get(&key("/d", 1, "gzip")).is_some());
    }

    #[test]
    fn total_bytes_never_exceed_budget() {
        let mut c = BodyCache::new(Budget::new(100));
        for i in 0..50 {
            c.insert(key("/f", i, "gzip"), Bytes::from(vec![0u8; 25]));
            assert!(
                c.bytes <= 100,
                "budget exceeded at iteration {i}: {} bytes",
                c.bytes
            );
        }
    }

    #[test]
    fn reinsert_same_key_does_not_double_count_bytes() {
        let mut c = BodyCache::new(Budget::new(1000));
        let k = key("/a", 1, "gzip");
        c.insert(k.clone(), Bytes::from(vec![0u8; 10]));
        c.insert(k.clone(), Bytes::from(vec![0u8; 40]));
        assert_eq!(c.bytes, 40, "re-insert must replace, not accumulate");
        assert_eq!(c.get(&k).map(|v| v.len()), Some(40));
    }

    #[test]
    fn entry_larger_than_budget_is_not_cached() {
        let mut c = BodyCache::new(Budget::new(100));
        c.insert(key("/big", 1, "gzip"), Bytes::from(vec![0u8; 200]));
        assert!(c.get(&key("/big", 1, "gzip")).is_none());
        assert_eq!(c.bytes, 0);
    }
}

// MARK: - Response metadata cache

/// 🗂️ The per-file response metadata cache: what it must reuse, and what it
/// must never reuse. Every entry keys on path + mtime + size, so the
/// interesting cases are the ones where one of those changes underneath a
/// warm entry.
#[cfg(test)]
mod meta_cache_tests {
    use super::*;

    fn server(root: &std::path::Path) -> FileServer {
        FileServer::new(FileServerConfig {
            root: root.to_path_buf(),
            ..Default::default()
        })
    }

    async fn meta_for(fs: &FileServer, path: &std::path::Path) -> Arc<FileMeta> {
        let metadata = crate::filesystem::FsMetadata::from_std(&std::fs::metadata(path).unwrap());
        fs.file_meta(path, &metadata).await.unwrap()
    }

    fn header_text(value: &HeaderValue) -> String {
        value.to_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn a_repeat_request_reuses_the_same_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.txt");
        std::fs::write(&path, b"hello").unwrap();

        let fs = server(dir.path());
        let first = meta_for(&fs, &path).await;
        let second = meta_for(&fs, &path).await;

        // 🎯 The point of the cache: the second request must not rebuild the
        // values, so both handles are the same allocation.
        assert!(
            Arc::ptr_eq(&first, &second),
            "an unchanged file must be served from one cached FileMeta"
        );
    }

    #[tokio::test]
    async fn editing_a_file_invalidates_its_cached_etag_and_last_modified() {
        // 🚨 The correctness property. If the key missed a change, the server
        // would keep answering with the old ETag, and a client holding it
        // would be told 304 Not Modified for content that did change.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.txt");
        std::fs::write(&path, b"first").unwrap();

        let fs = server(dir.path());
        let before = meta_for(&fs, &path).await;
        let before_etag = header_text(before.etags.as_ref().unwrap().for_coding(None));

        // 🕰️ Filesystem timestamps are coarse enough that an immediate
        // rewrite can land on the same mtime; a longer body changes the size
        // too, so the key moves either way.
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&path, b"second body, definitely longer").unwrap();

        let after = meta_for(&fs, &path).await;
        assert_ne!(
            before_etag,
            header_text(after.etags.as_ref().unwrap().for_coding(None)),
            "an edited file must not keep its old ETag"
        );
        assert_eq!(
            header_text(&after.content_length),
            "30",
            "Content-Length must describe the new body"
        );
    }

    #[tokio::test]
    async fn two_files_do_not_share_one_entry() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.txt");
        let b = dir.path().join("b.html");
        std::fs::write(&a, b"aaaa").unwrap();
        std::fs::write(&b, b"bb").unwrap();

        let fs = server(dir.path());
        let meta_a = meta_for(&fs, &a).await;
        let meta_b = meta_for(&fs, &b).await;

        assert_ne!(
            header_text(meta_a.etags.as_ref().unwrap().for_coding(None)),
            header_text(meta_b.etags.as_ref().unwrap().for_coding(None))
        );
        assert_eq!(header_text(&meta_a.content_length), "4");
        assert_eq!(header_text(&meta_b.content_length), "2");
        // 📄 Content-Type is derived per path, so the extension must survive.
        assert!(
            header_text(&meta_b.content_type).starts_with("text/html"),
            "expected text/html for .html, got {}",
            header_text(&meta_b.content_type)
        );
    }

    #[tokio::test]
    async fn the_cache_stays_bounded_and_still_answers_correctly_after_eviction() {
        // 🧹 Eviction here is a whole-map `clear()`, not an LRU: once the cap
        // is reached every entry goes. That is a deliberate simplicity
        // trade-off, but it must never turn into a wrong answer — a request
        // arriving right after a wipe has to rebuild, not serve nothing.
        let dir = tempfile::tempdir().unwrap();
        let fs = server(dir.path());

        let cap = crate::file_server::budget::cache_budgets().metadata_entries;
        let mut paths = Vec::new();
        for index in 0..(cap + 8) {
            let path = dir.path().join(format!("f{index}.txt"));
            std::fs::write(&path, format!("body-{index}")).unwrap();
            let _ = meta_for(&fs, &path).await;
            paths.push(path);
        }

        assert!(
            fs.meta_cache.read().unwrap().len() <= cap,
            "the cache grew past its cap: {}",
            fs.meta_cache.read().unwrap().len()
        );

        // 🔁 Every file must still resolve to metadata that matches the file
        // on disk, whether or not its entry survived the wipe.
        for (index, path) in paths.iter().enumerate() {
            let expected = format!("body-{index}").len().to_string();
            assert_eq!(
                header_text(&meta_for(&fs, path).await.content_length),
                expected,
                "{path:?} reported the wrong length after eviction"
            );
        }
    }

    #[tokio::test]
    async fn a_rebuilt_entry_matches_what_the_cache_would_have_returned() {
        // 🧭 The uncached path (a file whose mtime cannot be read) must not be
        // a different answer, only a slower one. `build_meta` is what that
        // path calls, so it has to agree with a cache hit.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.json");
        std::fs::write(&path, b"{}").unwrap();

        let fs = server(dir.path());
        let metadata = crate::filesystem::FsMetadata::from_std(&std::fs::metadata(&path).unwrap());
        let cached = meta_for(&fs, &path).await;
        let rebuilt = FileServer::build_meta(
            fs.config.backend.as_ref(),
            &path,
            &metadata,
            metadata.len(),
            &[],
            5,
        )
        .await
        .unwrap();

        assert_eq!(
            header_text(cached.etags.as_ref().unwrap().for_coding(None)),
            header_text(rebuilt.etags.as_ref().unwrap().for_coding(None))
        );
        assert_eq!(
            header_text(&cached.content_type),
            header_text(&rebuilt.content_type)
        );
        assert_eq!(
            header_text(&cached.content_length),
            header_text(&rebuilt.content_length)
        );
        assert_eq!(
            cached.last_modified.as_ref().map(header_text),
            rebuilt.last_modified.as_ref().map(header_text)
        );
    }

    #[tokio::test]
    async fn sidecar_etag_reads_normal_file_and_ignores_oversized_or_non_regular_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.js");
        let sidecar = dir.path().join("app.js.etag");
        std::fs::write(&path, b"console.log(1);").unwrap();
        let metadata = crate::filesystem::FsMetadata::from_std(&std::fs::metadata(&path).unwrap());
        let local = crate::filesystem::LocalFilesystem::new();
        let exts = vec!["etag".to_string()];
        let derived = FileServer::build_meta(&local, &path, &metadata, metadata.len(), &[], 5)
            .await
            .unwrap();

        // Normal quoted sidecar with surrounding whitespace.
        std::fs::write(&sidecar, b"  \"build-123\"  \n").unwrap();
        let quoted = FileServer::build_meta(&local, &path, &metadata, metadata.len(), &exts, 5)
            .await
            .unwrap();
        assert_eq!(
            header_text(quoted.etags.as_ref().unwrap().for_coding(None)),
            "\"build-123\""
        );

        // Normal unquoted sidecar is quoted automatically.
        std::fs::write(&sidecar, b"build-456\n").unwrap();
        let unquoted = FileServer::build_meta(&local, &path, &metadata, metadata.len(), &exts, 5)
            .await
            .unwrap();
        assert_eq!(
            header_text(unquoted.etags.as_ref().unwrap().for_coding(None)),
            "\"build-456\""
        );

        // Oversized sidecar (> 4 KiB) is ignored and falls back to derived ETag.
        let oversized = format!("\"{}\"", "a".repeat(MAX_ETAG_SIDECAR_BYTES as usize));
        std::fs::write(&sidecar, oversized.as_bytes()).unwrap();
        let fallback = FileServer::build_meta(&local, &path, &metadata, metadata.len(), &exts, 5)
            .await
            .unwrap();
        assert_eq!(
            header_text(fallback.etags.as_ref().unwrap().for_coding(None)),
            header_text(derived.etags.as_ref().unwrap().for_coding(None))
        );

        // Non-regular sidecar (directory) is ignored and falls back to derived ETag.
        std::fs::remove_file(&sidecar).unwrap();
        std::fs::create_dir(&sidecar).unwrap();
        let dir_fallback =
            FileServer::build_meta(&local, &path, &metadata, metadata.len(), &exts, 5)
                .await
                .unwrap();
        assert_eq!(
            header_text(dir_fallback.etags.as_ref().unwrap().for_coding(None)),
            header_text(derived.etags.as_ref().unwrap().for_coding(None))
        );
    }
}
