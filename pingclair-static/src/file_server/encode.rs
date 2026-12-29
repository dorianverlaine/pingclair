// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🗜️ Choosing a content coding, and producing one.
//!
//! Three things live here, and the order matters: pick a coding the client
//! actually accepts, prefer a `.br`/`.zst`/`.gz` file somebody built ahead of
//! time, and only compress on the fly when neither of those answered. The
//! on-the-fly path is also the one that populates the compressed-body cache,
//! because it is the only one that produces bytes worth keeping.

use bytes::Bytes;
use pingclair_core::error::Result;

use super::FileServer;
use super::cache::FileKey;

impl FileServer {
    /// 🎯 Preconditions and body selection see the final response header policy.
    pub(super) fn matches_file_encode(
        &self,
        status: u16,
        meta: &super::cache::FileMeta,
        request: &super::FileRequest<'_>,
    ) -> bool {
        let mut headers = http::HeaderMap::with_capacity(6);
        headers.insert("content-type", meta.content_type.clone());
        headers.insert("content-length", meta.content_length.clone());
        if meta.accept_ranges {
            headers.insert("accept-ranges", http::HeaderValue::from_static("bytes"));
        }
        if let Some(etags) = &meta.etags {
            headers.insert("etag", etags.for_coding(None).clone());
        }
        if let Some(value) = &meta.last_modified {
            headers.insert("last-modified", value.clone());
        }
        self.identity_headers_allow_encoding(
            status,
            meta.content_type.to_str().unwrap_or(""),
            headers,
            request,
        )
    }

    /// 🎯 Listings obey the same header policy as regular static files.
    pub(super) fn matches_listing_encode(
        &self,
        length: u64,
        request: &super::FileRequest<'_>,
    ) -> bool {
        let mut headers = http::HeaderMap::with_capacity(3);
        headers.insert(
            "content-type",
            http::HeaderValue::from_static("text/html; charset=utf-8"),
        );
        headers.insert("content-length", http::HeaderValue::from(length));
        self.identity_headers_allow_encoding(200, "text/html", headers, request)
    }

    /// 🧊 The matcher reads identity headers before encoding changes byte
    /// metadata, and the transport's final headers get their say first: a
    /// response that declares `Cache-Control: no-transform` binds this
    /// intermediary (RFC 9111 §5.2.2.6), so a body a signature or hash check
    /// covers must not be rewritten here either (#309).
    fn identity_headers_allow_encoding(
        &self,
        status: u16,
        content_type: &str,
        mut headers: http::HeaderMap,
        request: &super::FileRequest<'_>,
    ) -> bool {
        headers.insert("vary", http::HeaderValue::from_static("Accept-Encoding"));
        if request
            .response_policy
            .is_some_and(|policy| !policy(status, &mut headers))
        {
            return false;
        }
        if pingclair_core::encoding::forbids_transform(&headers) {
            return false;
        }
        if !self.encode_policy.has_matcher() {
            return self.encode_policy.allows_content_type(content_type);
        }
        self.encode_policy.matches(status, |name, patterns| {
            headers
                .get_all(name)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .any(|value| {
                    patterns.is_empty() || patterns.iter().any(|pattern| pattern.matches(value))
                })
        })
    }

    // MARK: - Reading and compressing

    /// Read `length` bytes of `file_path` starting at `start`, then compress
    /// the body when `encoding` was negotiated. A compressible full-file
    /// result with a usable mtime is stored in `compress_cache` under
    /// (path, mtime, encoding) so later requests skip the read+compress.
    ///
    /// A complete, uncompressed body is stored in `content_cache` under
    /// (path, mtime) instead, so a repeated request for the same small file
    /// skips the `open` + `read` + `close` as well. Only whole files are
    /// cached: a `Range` starts at a non-zero offset and is a different body,
    /// and the streaming path never reaches here at all.
    pub(super) async fn read_and_maybe_compress(
        &self,
        file_path: &std::path::Path,
        start: u64,
        length: u64,
        encoding: Option<&'static str>,
        mtime_ns: Option<u128>,
        backend_etag: Option<&str>,
    ) -> Result<(Bytes, Option<String>)> {
        // 🗂️ A file at or below the streaming threshold enters user space
        // once. The cache returns shared `Bytes` after that first read, removing
        // both repeated syscalls and whole-body copies.
        //
        // Files without a usable mtime are never cached: there would be no key
        // for an edit to change, so a same-size overwrite could serve stale
        // bytes.
        let content_key = match (encoding, mtime_ns, start) {
            (None, Some(mtime_ns), 0) => Some(FileKey {
                path: file_path.to_path_buf(),
                mtime_ns,
                etag: backend_etag.map(str::to_string),
                encoding: "",
                body_len: length,
            }),
            _ => None,
        };
        if let Some(key) = &content_key
            && let Some(cached) = self
                .content_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(key)
        {
            return Ok((cached, None));
        }

        // 🗂️ Local reads stay synchronous via `FsFuture::Ready`, while async
        // backends stream through the same interface without branching here.
        let opened = self
            .config
            .backend
            .open(file_path, start, Some(length))
            .await?;
        let content = opened.read_exact_bytes(length as usize).await?;

        match encoding {
            Some(enc) => {
                let compressed = Bytes::from(self.compress_with(&content, enc).await?);
                if let Some(mtime_ns) = mtime_ns {
                    let key = FileKey {
                        path: file_path.to_path_buf(),
                        mtime_ns,
                        etag: backend_etag.map(str::to_string),
                        encoding: enc,
                        body_len: length,
                    };
                    self.compress_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(key, compressed.clone());
                }
                Ok((compressed, Some(enc.to_string())))
            }
            None => {
                if let Some(key) = content_key {
                    self.content_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(key, content.clone());
                }
                Ok((content, None))
            }
        }
    }

    // MARK: - Pre-compressed variants

    /// 🗜️ Finds and loads a sidecar for this file, if one is allowed and the
    /// client accepts its encoding.
    ///
    /// 🥇 The client's quality values choose first and the operator's order
    /// breaks ties: `precompressed zstd gzip` means zstd when the client does
    /// not care, but `zstd;q=0.1, gzip` gets the `.gz`. This used to be
    /// `accept.contains(encoding)`, which served the `.gz` to a client that
    /// sent `gzip;q=0`. Named coding acceptance now follows the same ranking
    /// as live compression; a positive wildcard alone keeps identity, as Caddy does.
    ///
    /// 🔁 A missing sidecar falls through to the next-ranked coding rather
    /// than giving up. Empty configuration never reaches here — the caller
    /// checks first, so a site that did not ask for sidecars pays nothing.
    pub(super) async fn try_precompressed(
        &self,
        original_path: &std::path::Path,
        accept_encoding: Option<&str>,
    ) -> Result<
        Option<(
            std::path::PathBuf,
            crate::filesystem::FsMetadata,
            &'static str,
        )>,
    > {
        let Some(accept) = accept_encoding else {
            return Ok(None);
        };

        for format in
            pingclair_core::encoding::ranked(accept, &self.config.precompressed, |f| f.encoding)
        {
            // 🗜️ Built by appending to the OS string rather than through
            // `with_extension`, which would replace `.js` instead of adding to
            // it and ask for `app.br`.
            let mut sidecar = original_path.as_os_str().to_owned();
            sidecar.push(format.suffix);
            let sidecar = std::path::PathBuf::from(sidecar);

            // 🙈 A hidden sidecar stays hidden. Without this, `hide *.gz`
            // would still serve the very file it was told to conceal.
            if self.config.hide.hides(&sidecar) {
                continue;
            }

            // 📏 Stat first so the caller can decide between streaming the
            // sidecar and buffering it. Reading it outright — which this used to
            // do — made a 500 MB `.br` a 500 MB allocation, and a sidecar is
            // exactly the case where the bytes on disk are already the response
            // body and never needed to be in memory at all.
            match self.config.backend.stat(&sidecar).await {
                Ok(metadata) if metadata.is_file() => {
                    return Ok(Some((sidecar, metadata, format.encoding)));
                }
                Err(err) if super::serve::is_backend_failure(err.kind()) => {
                    return Err(pingclair_core::Error::Io(err));
                }
                Ok(_) | Err(_) => {}
            }
        }

        Ok(None)
    }

    /// 🗜️ Reads a sidecar whole, for the buffered path.
    ///
    /// Only reached for a sidecar small enough that buffering is the cheaper
    /// answer; the streaming threshold decides which.
    pub(super) async fn read_precompressed(
        backend: &dyn crate::filesystem::Filesystem,
        sidecar: &std::path::Path,
        len: u64,
    ) -> Result<Option<Bytes>> {
        let opened = match backend.open(sidecar, 0, Some(len)).await {
            Ok(opened) => opened,
            Err(err) if super::serve::is_backend_failure(err.kind()) => {
                return Err(pingclair_core::Error::Io(err));
            }
            Err(_) => return Ok(None),
        };
        match opened.read_exact_bytes(len as usize).await {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if super::serve::is_backend_failure(err.kind()) => {
                Err(pingclair_core::Error::Io(err))
            }
            Err(_) => Ok(None),
        }
    }

    // MARK: - Negotiation

    /// 🗜️ Both paths negotiate exactly the site's codings without allocating.
    pub(super) fn negotiate_encoding(&self, accept_header: Option<&str>) -> Option<&'static str> {
        pingclair_core::encoding::negotiate_by(accept_header?, &self.config.encodings, |coding| {
            coding.token()
        })
        .map(|coding| coding.token())
    }

    /// 🗜️ Both paths construct codecs with the site quality, rather than library defaults.
    pub(super) async fn compress_with(&self, input: &[u8], encoding: &str) -> Result<Vec<u8>> {
        use async_compression::tokio::write::{BrotliEncoder, GzipEncoder, ZstdEncoder};
        use tokio::io::AsyncWriteExt;

        let out = match encoding {
            "br" => {
                let mut e = BrotliEncoder::new(Vec::new());
                e.write_all(input).await?;
                e.shutdown().await?;
                e.into_inner()
            }
            "zstd" => {
                let mut e = ZstdEncoder::with_quality(
                    Vec::new(),
                    async_compression::Level::Precise(pingclair_core::encoding::DEFAULT_ZSTD_LEVEL),
                );
                e.write_all(input).await?;
                e.shutdown().await?;
                e.into_inner()
            }
            "gzip" => {
                let mut e = GzipEncoder::with_quality(
                    Vec::new(),
                    async_compression::Level::Precise(self.config.encode.gzip_level as i32),
                );
                e.write_all(input).await?;
                e.shutdown().await?;
                e.into_inner()
            }
            _ => input.to_vec(),
        };
        Ok(out)
    }

    /// Negotiate + compress in one step (used for small, uncached bodies like
    /// directory listings). Returns the body and the chosen encoding, if any.
    pub(super) async fn compress_content(
        &self,
        input: &[u8],
        accept_header: Option<&str>,
    ) -> Result<(Vec<u8>, Option<String>)> {
        match self.negotiate_encoding(accept_header) {
            Some(enc) => Ok((self.compress_with(input, enc).await?, Some(enc.to_string()))),
            None => Ok((input.to_vec(), None)),
        }
    }
}
