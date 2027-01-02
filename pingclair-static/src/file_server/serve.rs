// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 📁 The request handler, and the three things only it needs.
//!
//! `serve_auto` is the entry point every transport reaches: it resolves the
//! path, stats once, and then decides — redirect, directory listing, stream,
//! cached compression, pre-compressed variant, or a plain buffered read. The
//! order of those checks is the whole design, because each one exists to avoid
//! work the next would have done. The compression-cache hit returns before any
//! file is opened; the pre-compressed check runs before the raw read, so a
//! `.br` variant means the uncompressed body is never buffered at all.
//!
//! Path resolution, Range parsing, and directory listings live here because
//! nothing else calls them. `resolve_path` is the exception with a second
//! caller — `serve_streaming` — and it is the docroot confinement check, so it
//! is the one function in this module worth reading before any other.

use bytes::Bytes;
use pingclair_core::error::Result;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use http::HeaderValue;

#[cfg(test)]
use super::FileServerConfig;
use super::cache::FileKey;
use super::negotiate;
use super::preconditions::FileRequest;
use super::validators;
use super::{FileServer, ServedFile, ServedResponse};

impl FileServer {
    /// Try multiple file paths and return the first one that exists
    /// This is commonly used for SPA (Single Page Application) fallback
    /// Example: try_files(["{path}", "{path}/index.html", "/index.html"])
    pub async fn try_files(
        &self,
        request_path: &str,
        patterns: &[String],
        accept_encoding: Option<&str>,
    ) -> Result<Option<ServedFile>> {
        for pattern in patterns {
            // Replace {path} placeholder with actual request path
            let path = pattern.replace("{path}", request_path.trim_start_matches('/'));

            // Try to serve this path
            if let Ok(Some(file)) = self.serve(&path, None, accept_encoding).await {
                return Ok(Some(file));
            }
        }
        Ok(None)
    }

    /// Resolve a request path to an on-disk path that is verifiably inside
    /// the document root — purely lexically, with no filesystem syscalls
    /// (this runs on the per-request hot path).
    ///
    /// Dot segments are processed component by component while tracking the
    /// depth below the root: `..` at depth 0 would escape the root and is
    /// rejected (`None` → answered 404), anything else is applied to the
    /// joined path. This is the same confinement model as nginx's URI
    /// normalization and Caddy's `path.Clean` prefix check — like both of
    /// them, symlinks inside the docroot are *followed* (an attacker who
    /// can plant symlinks in the docroot already has filesystem access, so
    /// canonicalizing per request would only cost syscalls, not buy safety).
    ///
    /// # 🔤 This is where a URL becomes a filename
    ///
    /// A URL spells a name in percent-escapes and a filesystem does not, so the
    /// escapes are decoded here. Without it this server answered 404 for files
    /// that plainly existed: every client encodes a space, and every client
    /// encodes a non-ASCII name, so `文件.txt` arrived as
    /// `%E6%96%87%E4%BB%B6.txt` and was looked up under that literal name. An
    /// entire class of filename — including every non-Latin one — was
    /// unreachable.
    ///
    /// **The decode happens per segment, after the split and before the dot
    /// check.** Both halves of that order are load-bearing:
    ///
    /// - Splitting first is what stops an escape from inventing structure. A
    ///   decoded `/` stays inside the segment it came from, so `%2fetc%2fpasswd`
    ///   can never become an absolute path — and `PathBuf::push` *replaces* the
    ///   left side when the right is absolute, which is the same mechanism that
    ///   once let a configured index escape the root. Rather than push a
    ///   separator-bearing name that no file can have anyway, such a segment is
    ///   refused outright.
    /// - Decoding before the dot check is what stops `%2e%2e` from slipping past
    ///   it. The URI layer already resolves encoded dots for routing, but this
    ///   function must not depend on that having run.
    ///
    /// A malformed escape is data, not an error: `%zz` names a file called
    /// `%zz`, which is what a client sending a literal percent produces.
    pub(super) fn resolve_path(&self, path: &str) -> Option<PathBuf> {
        let mut out = self.config.root.clone();
        // Components below the root; reaching for `..` at 0 escapes it.
        let mut depth: usize = 0;
        // 🍃 One buffer for the whole path rather than one per segment, and
        // untouched entirely by a path with no escapes in it — which is the
        // common request.
        let mut decoded = Vec::new();
        for comp in path.split('/') {
            let segment: &[u8] = if comp.contains('%') {
                decoded.clear();
                if !pingclair_core::percent::decode_path_component(comp, &mut decoded) {
                    tracing::warn!("🚫 Rejected path with an escaped separator: {}", path);
                    return None;
                }
                &decoded
            } else {
                comp.as_bytes()
            };
            match segment {
                b"" | b"." => {}
                b".." => {
                    if depth == 0 {
                        tracing::warn!("🚫 Rejected path escaping docroot: {}", path);
                        return None;
                    }
                    out.pop();
                    depth -= 1;
                }
                other => {
                    out.push(segment_os_str(other)?);
                    depth += 1;
                }
            }
        }
        Some(out)
    }

    /// Serve a file request, choosing between a buffered body and a
    /// streaming handle: large, complete (non-Range), uncompressed
    /// responses come back as [`ServedResponse::Stream`] so the caller can
    /// write them out in chunks; everything else is
    /// [`ServedResponse::Buffered`]. One path resolution + one stat per
    /// request either way — no probe-then-fall-back double work.
    ///
    /// 🔁 `original_uri` contains the original path and optional query, before
    /// any rewrite. Canonical redirects retain that query verbatim.
    ///
    /// 🏷️ `request` carries the method and the header fields this handler
    /// reads: `Range` and `If-Range`, and the four preconditions, which are
    /// answered with [`ServedResponse::NotModified`] or
    /// [`ServedResponse::PreconditionFailed`] before any body is read.
    pub async fn serve_auto(
        &self,
        path: &str,
        original_uri: &str,
        request: FileRequest<'_>,
        accept_encoding: Option<&str>,
    ) -> Result<Option<ServedResponse>> {
        // 🛡️ A request that carries `Cache-Control: no-transform` gets the
        // file's own bytes. The directive binds every intermediary (RFC 9111
        // §5.2.1), and the proxy path has honored it since compression
        // existed; this path compressed anyway, so the same URL came back
        // transformed or not depending on which handler answered (#309).
        // Dropping the client's coding preferences here is the whole gate:
        // negotiation, precompressed sidecars and the compress cache all read
        // this one value.
        let accept_encoding = if pingclair_core::encoding::request_allows_encoding(request.headers)
        {
            accept_encoding
        } else {
            None
        };
        // 🔁 Keep the original query separate from filesystem and basename checks.
        let (original_path, query) = original_uri
            .split_once('?')
            .map_or((original_uri, None), |(path, query)| (path, Some(query)));
        // Lexical docroot check (rejects `..` traversal; no syscalls)
        let mut file_path = match self.resolve_path(path) {
            Some(p) => p,
            None => return Ok(None),
        };

        tracing::debug!("📁 Serving request: {} -> {:?}", path, file_path);

        // 🙈 A hidden path is answered as absent, before anything is read from
        // it. Checked here rather than after the `stat` so a hidden file and a
        // missing one are indistinguishable from outside — including in how
        // long they take, which is what stops the list from being enumerable.
        if self.config.hide.hides(&file_path) {
            return Ok(None);
        }

        // Check metadata through the configured filesystem backend.
        let mut metadata = match self.config.backend.stat(&file_path).await {
            Ok(m) => m,
            Err(err) if is_backend_failure(err.kind()) => {
                return Err(pingclair_core::Error::Io(err));
            }
            Err(_) => return Ok(None),
        };

        // 🔁 Canonicalize the URL shape before serving: Caddy redirects a
        // directory request without a trailing slash to the slashed form, and
        // a file request with a trailing slash to the bare form.
        //
        // The redirect is what makes relative links inside the served document
        // resolve against the right base, which is why upstream does it and
        // why `disable_canonical_uris` exists for the deployments that put
        // something else in front and do not want the extra round trip.
        // 🔁 …but only when the *filename* survived any rewrite, and always
        // back to the path the client actually asked for.
        //
        // 🤡 Both halves are corrections. We used to decide from the rewritten
        // path and redirect to it, so `try_files {path} {path}/ /index.html`
        // — which rewrites `/withindex` to `/withindex/` itself — made us
        // serve the index at 200 where upstream answers 308 to `/withindex/`.
        // Redirecting to a path the operator rewrote *away from* is also how
        // upstream got a redirect loop (caddyserver/caddy#4205): if they
        // wanted the canonical form they would have rewritten to it, so a
        // rewritten filename means hands off.
        if self.config.canonical_uris && path_basename(path) == path_basename(original_path) {
            let needs_directory_slash = metadata.is_dir() && !original_path.ends_with('/');
            let needs_file_slash_removal = metadata.is_file() && original_path.ends_with('/');
            if needs_directory_slash {
                return Ok(Some(ServedResponse::Redirect(super::canonical::location(
                    original_path,
                    query,
                    super::canonical::Entry::Directory,
                ))));
            }
            if needs_file_slash_removal {
                return Ok(Some(ServedResponse::Redirect(super::canonical::location(
                    original_path,
                    query,
                    super::canonical::Entry::File,
                ))));
            }
        }

        // 🧭 Representation negotiation, before any index is resolved: a page
        // request whose client prefers Markdown reads the sibling file
        // instead, and a page request that refuses the HTML, with no sibling
        // to stand in, is answered 406 rather than with a representation it
        // said no to. Assets, explicit `.md` URLs and non-retrieval methods
        // never enter this path. Every answer for a negotiated page varies by
        // `Accept`, which `vary_accept` records for the one response the tail
        // returns.
        let mut vary_accept = false;
        if self.config.negotiates_markdown() && request.is_retrieval() {
            let page_shaped =
                metadata.is_dir() || (metadata.is_file() && has_html_extension(&file_path));
            if page_shaped {
                vary_accept = true;
                let preference = negotiate::PagePreference::from_headers(request.headers);
                let twin = if preference.prefers_markdown() {
                    self.markdown_twin(&file_path, metadata.is_dir()).await?
                } else {
                    None
                };
                match twin {
                    Some((markdown_path, markdown_metadata)) => {
                        file_path = markdown_path;
                        metadata = markdown_metadata;
                    }
                    None if preference.refuses_html() => {
                        return Ok(Some(ServedResponse::NotAcceptable));
                    }
                    None => {}
                }
            }
        }

        let response = self
            .serve_resolved(path, request, accept_encoding, file_path, metadata)
            .await?;
        Ok(response.map(|response| response.with_vary_accept(vary_accept)))
    }

    /// 📄 Everything after the path is resolved and its representation
    /// chosen: index resolution, the method gate, preconditions, Range, and
    /// the body decision. Split out only so the negotiation above has one
    /// response to mark — the pipeline itself is unchanged.
    #[allow(clippy::too_many_arguments)]
    async fn serve_resolved(
        &self,
        path: &str,
        request: FileRequest<'_>,
        accept_encoding: Option<&str>,
        mut file_path: PathBuf,
        metadata: crate::filesystem::FsMetadata,
    ) -> Result<Option<ServedResponse>> {
        let range = request.range();
        // 📁 Resolve an index only for directories. A regular file keeps the
        // metadata already fetched above, avoiding a duplicate `stat` on the
        // dominant static-file path.
        let metadata = if metadata.is_dir() {
            let dir_accept_ranges = metadata.supports_ranges();
            // Try index files
            let mut found_metadata = None;
            for index in &self.config.index {
                // 🛡️ The index goes through the same confinement the request
                // path did, and for the same reason: it is a configured value
                // joined onto a directory, which makes it a path component like
                // any other. `file_path.join(index)` is not enough — `Path::join`
                // *replaces* the left side when the right is absolute, so an
                // index of `/etc/passwd` resolved to `/etc/passwd` rather than
                // to something under the root. `..` in an index escaped just as
                // plainly. Load-time validation refuses both, and this is the
                // second line that does not depend on it having run.
                let Some(index_path) = self.resolve_path(&format!("{path}/{index}")) else {
                    continue;
                };
                // 🙈 Hidden the same way anything else is. The check above this
                // block applied to the directory; without repeating it here, an
                // index could name a file the operator had explicitly hidden.
                if self.config.hide.hides(&index_path) {
                    continue;
                }
                // 📄 A regular file, not merely something that exists. Reusing
                // the stat result avoids a second `stat` call when selected.
                match self.config.backend.stat(&index_path).await {
                    Ok(index_meta) if index_meta.is_file() => {
                        file_path = index_path;
                        found_metadata = Some(index_meta);
                        break;
                    }
                    Err(err) if is_backend_failure(err.kind()) => {
                        return Err(pingclair_core::Error::Io(err));
                    }
                    Ok(_) | Err(_) => {}
                }
            }

            // If still a directory (no index found)
            let Some(index_meta) = found_metadata else {
                if self.config.browse {
                    // 🚫 A listing is a representation of the directory, and it
                    // is served to the same methods a file is: `GET` and
                    // `HEAD`. The check below runs after this branch, so a
                    // `POST` used to be answered with a listing (#242).
                    if !request.is_retrieval() {
                        return Ok(Some(ServedResponse::MethodNotAllowed));
                    }
                    let listing = self.generate_listing(&file_path, path).await?;
                    // Compress listing if enabled
                    let (content, encoding) = if self
                        .would_compress(listing.len() as u64, accept_encoding)
                        && range.is_none()
                        && self.matches_listing_encode(listing.len() as u64, &request)
                    {
                        self.compress_content(listing.as_bytes(), accept_encoding)
                            .await?
                    } else {
                        (listing.into_bytes(), None)
                    };
                    let listing_len = content.len() as u64;

                    return Ok(Some(ServedResponse::Buffered(ServedFile {
                        content: content.into(),
                        content_type: HeaderValue::from_static("text/html; charset=utf-8"),
                        content_length: HeaderValue::from(listing_len),
                        path: file_path,
                        // 🏷️ `file_server status` relabels every successful
                        // response, including a directory listing. The listing
                        // branch used to hard-code 200, so a maintenance page
                        // served files as 503 but directories as 200 with the
                        // full listing.
                        status: self.config.status.unwrap_or(200),
                        content_range: None,
                        last_modified: None,
                        etag: None,
                        content_encoding: encoding,
                        vary_accept_encoding: self.config.varies_by_accept_encoding(),
                        vary_accept: false,
                        accept_ranges: dir_accept_ranges,
                    })));
                } else {
                    return Ok(None);
                }
            };
            index_meta
        } else {
            metadata
        };
        let file_size = metadata.len();

        // 🚫 A file is served to `GET` and `HEAD` only. Anything else used to
        // get 200 and the file, so a `POST` or `DELETE` looked as if it had
        // done something. Checked once the file is known to exist, so a
        // missing path still answers 404, as Caddy's `file_server` does.
        // This also means a precondition never sees another method, so the
        // 412 that `If-None-Match` gives one is kept for completeness only.
        if !request.is_retrieval() {
            return Ok(Some(ServedResponse::MethodNotAllowed));
        }

        // Reuse prebuilt response metadata (MIME, Last-Modified, ETag,
        // Content-Length) so repeated requests for the same file clone a few
        // shared `HeaderValue`s instead of reformatting strings each time.
        let meta = self.file_meta(&file_path, &metadata).await?;

        // 🏷️ Preconditions come before `Range` (RFC 9110 §13.2.2): a client
        // whose `If-Match` fails must hear 412, not 416 or 206.
        //
        // 🔢 Skipped under a `status` override. That is the maintenance-page
        // shape, where every answer is meant to say 503; a 304 would tell a
        // cache its old copy of the real page is still good.
        if self.config.status.is_none()
            && let Some(answer) = self
                .evaluate_preconditions(&request, &file_path, file_size, &meta, accept_encoding)
                .await?
        {
            return Ok(Some(answer));
        }

        // Handle Range Request
        //
        // 🔢 `status` overrides the success code — the maintenance-page shape,
        // where a whole tree is served as 503 so caches and monitors read it
        // correctly. A range response still says 206: the override describes
        // what serving this tree *means*, not how much of a file was sent, and
        // answering 503 to a partial request would tell the client its range
        // was honoured under a status that says nothing was served.
        let mut status = self.config.status.unwrap_or(200);
        let mut content_range = None;
        let mut start = 0;
        let mut length = file_size;

        // 🗜️ A precompressed sidecar the client accepts is the representation,
        // so a range applies to *its* bytes: the coding the client negotiated
        // and the offsets it asked for have to describe the same thing, and
        // that is the representation Caddy ranges over (#254). On-the-fly
        // compression is never a range target — a compressed stream cannot
        // start at an arbitrary offset — so it stays out of this decision.
        let range_sidecar = if range.is_some() && !self.config.precompressed.is_empty() {
            self.try_precompressed(&file_path, accept_encoding).await?
        } else {
            None
        };
        // 📏 What the range is parsed against, and the validator that decides
        // whether it applies at all: the sidecar's tag when its bytes will be
        // the body, the identity tag as the client was given it otherwise.
        let (range_length, range_etag, range_last_modified, range_modified, range_supports_ranges) =
            match &range_sidecar {
                Some((sidecar, sidecar_metadata, encoding)) => {
                    let sidecar_meta = self.file_meta(sidecar, sidecar_metadata).await?;
                    (
                        sidecar_metadata.len(),
                        self.declared_etag(
                            &request,
                            &meta,
                            sidecar_meta
                                .etags
                                .as_ref()
                                .map(|tags| tags.for_sidecar(encoding).clone()),
                        ),
                        sidecar_meta.last_modified.clone(),
                        sidecar_meta.modified,
                        sidecar_meta.accept_ranges,
                    )
                }
                None => (
                    file_size,
                    self.declared_etag(
                        &request,
                        &meta,
                        meta.etags
                            .as_ref()
                            .map(|tags| tags.for_coding(None).clone()),
                    ),
                    meta.last_modified.clone(),
                    meta.modified,
                    meta.accept_ranges,
                ),
            };

        //
        // 🏷️ `If-Range` is evaluated before the range is parsed: when the
        // client's copy is a different version of the file, its range is
        // ignored and the whole current representation goes out as 200.
        // Honouring the range anyway would hand back bytes that splice onto
        // nothing the client holds. Backends without range support ignore
        // `Range` and serve the full representation with `Accept-Ranges` off.
        if range_supports_ranges
            && let Some(range) = range
            && validators::if_range_holds(
                request.if_range(),
                range_etag.as_ref(),
                range_last_modified.as_ref(),
                range_modified,
                SystemTime::now(),
            )
        {
            match self.parse_range(range, range_length) {
                RangeDecision::Satisfied { start: s, end: e } => {
                    start = s;
                    length = e - s + 1;
                    status = 206;
                    content_range = Some(format!("bytes {s}-{e}/{range_length}"));
                }
                // 🚫 A range that cannot be satisfied is answered, not ignored:
                // the `Content-Range` names the real length so a resuming
                // client can restart correctly, and the body says why. Caddy
                // answers the same status, the same field and the same 33-byte
                // body — Go's `http.ServeContent`, whose message for this case
                // is `invalid range: failed to overlap` plus a newline.
                RangeDecision::Unsatisfiable => {
                    let body = UNSATISFIABLE_RANGE_BODY;
                    return Ok(Some(ServedResponse::Buffered(ServedFile {
                        content: Bytes::from_static(body),
                        content_type: HeaderValue::from_static("text/plain; charset=utf-8"),
                        content_length: HeaderValue::from(body.len() as u64),
                        path: file_path,
                        status: 416,
                        content_range: Some(format!("bytes */{range_length}")),
                        // 📌 No validators: this response carries none of the
                        // entity, so `If-Range` and `If-None-Match` have
                        // nothing to decide about and Caddy sends neither.
                        last_modified: None,
                        etag: None,
                        content_encoding: None,
                        vary_accept_encoding: self.config.varies_by_accept_encoding(),
                        vary_accept: false,
                        accept_ranges: range_supports_ranges,
                    })));
                }
                RangeDecision::Ignored => {}
            }
        }

        // 🗜️ Prefer disk sidecars before cached live compression, matching
        // Caddy. 🌊 A large sidecar holds encoded bytes on disk and can stream
        // directly. A sidecar that a range selected is served here too, as the
        // window the range asked for rather than as the whole representation
        // (#254); one whose range was ignored or unsatisfiable is the full
        // representation, exactly as it would be without a range.
        let sidecar = match range_sidecar {
            Some(found) => Some(found),
            // A request without a range probes here, the way it always has.
            // One whose range was satisfied over identity bytes must not
            // switch representations.
            None if range.is_none() && !self.config.precompressed.is_empty() => {
                self.try_precompressed(&file_path, accept_encoding).await?
            }
            None => None,
        };
        if let Some((sidecar, sidecar_metadata, encoding)) = sidecar {
            let sidecar_len = sidecar_metadata.len();
            let sidecar_meta = self.file_meta(&sidecar, &sidecar_metadata).await?;
            let sidecar_etag = sidecar_meta
                .etags
                .as_ref()
                .map(|tags| tags.for_sidecar(encoding).clone());
            // 🪟 A satisfied range selects a byte window of the sidecar's
            // bytes; no applied range selects all of them.
            let (window_start, window_length) = if content_range.is_some() {
                (start, length)
            } else {
                (0, sidecar_len)
            };
            tracing::debug!(
                "🗜️ Using pre-compressed file: {} ({}, {} bytes, window {}+{})",
                file_path.display(),
                encoding,
                sidecar_len,
                window_start,
                window_length
            );
            // 🤐 A `HEAD` request already has the sidecar's length, validator,
            // encoding, and range headers from metadata, so returning here
            // avoids opening the object body (and triggering a remote `GET` on
            // S3).
            if request.is_head() {
                return Ok(Some(ServedResponse::Buffered(ServedFile {
                    content: Bytes::new(),
                    content_type: meta.content_type.clone(),
                    content_length: HeaderValue::from(window_length),
                    path: file_path,
                    status,
                    content_range,
                    last_modified: meta.last_modified.clone(),
                    etag: sidecar_etag,
                    content_encoding: Some(encoding.to_string()),
                    vary_accept_encoding: self.config.varies_by_accept_encoding(),
                    vary_accept: false,
                    accept_ranges: sidecar_meta.accept_ranges,
                })));
            }
            // 🌊 A sidecar's bytes on disk *are* the response body, so a large
            // one never needed to be in memory. Reading it whole — which this
            // used to do unconditionally — made a 500 MB `.br` a 500 MB
            // allocation on the path that exists to avoid exactly that.
            //
            // 📏 Decide by the sidecar's size, not the range window's: a
            // one-byte `Range: bytes=0-0` has a tiny window but still forced
            // `read_precompressed` to read the whole file before slicing it.
            if sidecar_len > Self::STREAMING_THRESHOLD {
                let window = super::stream::StreamWindow {
                    start: window_start,
                    length: Some(window_length),
                    status,
                    content_range: content_range
                        .as_deref()
                        .and_then(|value| HeaderValue::from_str(value).ok()),
                    content_encoding: HeaderValue::from_str(encoding).ok(),
                };
                let mut stream =
                    Self::open_stream_window(self, sidecar, &sidecar_metadata, window).await?;
                // 🏷️ MIME and modification time describe the resource; the tag identifies sidecar bytes.
                stream.content_type = meta.content_type.clone();
                stream.last_modified = meta.last_modified.clone();
                stream.etag = sidecar_etag;
                stream.path = file_path;
                return Ok(Some(ServedResponse::Stream(stream)));
            }
            let Some(precompressed_content) =
                Self::read_precompressed(self.config.backend.as_ref(), &sidecar, sidecar_len)
                    .await?
            else {
                return Ok(None);
            };
            let end = window_start.saturating_add(window_length) as usize;
            if end > precompressed_content.len() || window_start as usize > end {
                return Ok(None);
            }
            return Ok(Some(ServedResponse::Buffered(ServedFile {
                content: precompressed_content.slice(window_start as usize..end),
                content_type: meta.content_type.clone(),
                content_length: HeaderValue::from(window_length),
                path: file_path,
                status,
                content_range,
                last_modified: meta.last_modified.clone(),
                etag: sidecar_etag,
                content_encoding: Some(encoding.to_string()),
                vary_accept_encoding: self.config.varies_by_accept_encoding(),
                vary_accept: false,
                accept_ranges: sidecar_meta.accept_ranges,
            })));
        }

        // Cache-key ingredients. Only full-file (200, non-range) responses
        // with compression enabled are cacheable; the negotiated encoding and
        // the file mtime (so an edit invalidates the stale entry) form the key.
        // 🗜️ One predicate decides this and the streaming question, so a body can
        // never be judged compressible by one and not the other. It carries the
        // size floor and the size ceiling both.
        let cache_encoding = if content_range.is_none()
            && self.would_compress(file_size, accept_encoding)
            && self.matches_file_encode(status, &meta, &request)
        {
            self.negotiate_encoding(accept_encoding)
        } else {
            None
        };
        let mtime_ns = metadata
            .modified()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos());

        // Cache fast path: a hit returns the already-compressed body without
        // reading the file from disk or re-compressing it at all. This is the
        // whole point of the cache — a hot compressible file is compressed
        // once, then served from memory.
        if let (Some(enc), Some(mtime_ns)) = (cache_encoding, mtime_ns) {
            let key = FileKey {
                path: file_path.clone(),
                mtime_ns,
                etag: metadata.etag().map(str::to_string),
                encoding: enc,
                body_len: length,
            };
            if let Some(cached) = self
                .compress_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&key)
            {
                let content_length = HeaderValue::from(cached.len() as u64);
                tracing::debug!(
                    "🗜️ Serving cached {} compression: {}",
                    enc,
                    file_path.display()
                );
                return Ok(Some(ServedResponse::Buffered(ServedFile {
                    content: if request.is_head() {
                        Bytes::new()
                    } else {
                        cached
                    },
                    content_type: meta.content_type.clone(),
                    content_length,
                    path: file_path,
                    status,
                    content_range,
                    last_modified: meta.last_modified.clone(),
                    etag: meta
                        .etags
                        .as_ref()
                        .map(|tags| tags.for_coding(Some(enc)).clone()),
                    content_encoding: Some(enc.to_string()),
                    vary_accept_encoding: self.config.varies_by_accept_encoding(),
                    vary_accept: false,
                    accept_ranges: meta.accept_ranges,
                })));
            }
        }

        // 🤐 A `HEAD` request needs only metadata, validators, and lengths.
        // Returning here skips both `open_stream_window` and
        // `read_and_maybe_compress` so remote backends such as S3 never issue a
        // `GET` whose body would be discarded. On a cold compression cache this
        // answers with the identity representation so every header stays
        // self-consistent without reading or compressing the object (RFC 9110
        // §9.3.2); a conditional `If-None-Match` with the compressed tag is
        // already evaluated against `selected_etag` above, while a plain
        // cold-cache `HEAD` deliberately trades matching the future compressed
        // `ETag` for zero `GET` object reads.
        if request.is_head() {
            return Ok(Some(ServedResponse::Buffered(ServedFile {
                content: Bytes::new(),
                content_type: meta.content_type.clone(),
                content_length: HeaderValue::from(length),
                path: file_path,
                status,
                content_range,
                last_modified: meta.last_modified.clone(),
                etag: meta
                    .etags
                    .as_ref()
                    .map(|tags| tags.for_coding(None).clone()),
                content_encoding: None,
                vary_accept_encoding: self.config.varies_by_accept_encoding(),
                vary_accept: false,
                accept_ranges: meta.accept_ranges,
            })));
        }

        // 🌊 Streaming branch: any large response that is not being compressed
        // on the fly, complete or partial. The body is never held in memory.
        //
        // 📌 After the sidecar check on purpose. A `.br`/`.gz` sidecar is
        // strictly better than streaming the identity file — a smaller body
        // and no compression cost — and it streams too, so preferring it
        // costs nothing. Checking streaming first meant a site that had built
        // sidecars got the large uncompressed file instead of the small
        // compressed one it had prepared.
        //
        // 🪟 `length` rather than `file_size`, because the memory cost is the
        // size of the body being sent. A `Range` used to disable streaming
        // outright, which made `Range: bytes=0-` on a large file the single most
        // expensive request this server could be asked for — the one shape
        // guaranteed to allocate the whole file.
        if cache_encoding.is_none() && length > Self::STREAMING_THRESHOLD {
            let window = super::stream::StreamWindow {
                start,
                length: Some(length),
                status,
                content_range: content_range
                    .as_deref()
                    .and_then(|value| HeaderValue::from_str(value).ok()),
                content_encoding: None,
            };
            return Ok(Some(ServedResponse::Stream(
                Self::open_stream_window(self, file_path, &metadata, window).await?,
            )));
        }

        // In-flight request coalescing: when this request will produce a
        // cacheable compressed response, take the per-key async lock before
        // reading the file. The first request through does the read +
        // compression; concurrent requests for the same (path, mtime,
        // encoding) wait on the lock and then hit the freshly-populated
        // cache, instead of each buffering and compressing the file on its
        // own (the cold-cache stampede behind the benchmark's cold-start
        // memory spike — see benchmarks/README.md).
        let inflight = if let (Some(enc), Some(mtime_ns)) = (cache_encoding, mtime_ns) {
            let key = FileKey {
                path: file_path.clone(),
                mtime_ns,
                etag: metadata.etag().map(str::to_string),
                encoding: enc,
                body_len: length,
            };
            let lock = {
                let mut map = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
                Arc::clone(
                    map.entry(key.clone())
                        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
                )
            };
            let guard = Arc::clone(&lock).lock_owned().await;

            // Whoever held the lock before us may have populated the cache
            // while we waited — re-check before doing the work ourselves.
            if let Some(cached) = self
                .compress_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&key)
            {
                let content_length = HeaderValue::from(cached.len() as u64);
                drop(guard);
                Self::release_inflight(&self.in_flight, &key, &lock);
                tracing::debug!(
                    "🗜️ Serving coalesced {} compression: {}",
                    enc,
                    file_path.display()
                );
                return Ok(Some(ServedResponse::Buffered(ServedFile {
                    content: cached,
                    content_type: meta.content_type.clone(),
                    content_length,
                    path: file_path,
                    status,
                    content_range,
                    last_modified: meta.last_modified.clone(),
                    etag: meta
                        .etags
                        .as_ref()
                        .map(|tags| tags.for_coding(Some(enc)).clone()),
                    content_encoding: Some(enc.to_string()),
                    vary_accept_encoding: self.config.varies_by_accept_encoding(),
                    vary_accept: false,
                    accept_ranges: meta.accept_ranges,
                })));
            }
            Some((key, lock, guard))
        } else {
            None
        };

        // Read the file and, when negotiated, compress it on the fly. On a
        // cacheable compression the result is stored so subsequent requests
        // hit the fast path above and skip the read+compress entirely. We
        // still compress even if the file has no usable mtime — we just
        // can't safely cache that result.
        let result = self
            .read_and_maybe_compress(
                &file_path,
                start,
                length,
                cache_encoding,
                mtime_ns,
                metadata.etag(),
            )
            .await;

        // Publish before releasing: the cache insert already happened inside
        // the call above, so a follower that grabs the lock next is
        // guaranteed to see the entry.
        if let Some((key, lock, guard)) = inflight {
            drop(guard);
            Self::release_inflight(&self.in_flight, &key, &lock);
        }

        let (content, content_encoding) = result?;
        let content_length = content.len() as u64;

        Ok(Some(ServedResponse::Buffered(ServedFile {
            content,
            content_type: meta.content_type.clone(),
            content_length: HeaderValue::from(content_length),
            path: file_path,
            status,
            content_range,
            last_modified: meta.last_modified.clone(),
            etag: meta
                .etags
                .as_ref()
                .map(|tags| tags.for_coding(content_encoding.as_deref()).clone()),
            content_encoding,
            vary_accept_encoding: self.config.varies_by_accept_encoding(),
            vary_accept: false,
            accept_ranges: meta.accept_ranges,
        })))
    }

    /// 📝 The Markdown sibling of a page, when one exists: `X.md` or
    /// `X/index.md` for a directory, `X.md` for an `X.html` file.
    ///
    /// 🙈 Hidden paths are hidden here too, so a `.md` the operator removed
    /// from view cannot come back through negotiation, and the candidate has
    /// to be a regular file — a directory named `index.md` is not a page.
    async fn markdown_twin(
        &self,
        file_path: &std::path::Path,
        is_dir: bool,
    ) -> Result<Option<(PathBuf, crate::filesystem::FsMetadata)>> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if is_dir {
            candidates.push(file_path.join("index.md"));
            // 📌 Appended, not `with_extension`: a directory named `v1.2`
            // must look for `v1.2.md`, not `v1.md`.
            let mut sibling = file_path.as_os_str().to_owned();
            sibling.push(".md");
            candidates.push(PathBuf::from(sibling));
        } else if has_html_extension(file_path) {
            candidates.push(file_path.with_extension("md"));
        }
        for candidate in candidates {
            if self.config.hide.hides(&candidate) {
                continue;
            }
            match self.config.backend.stat(&candidate).await {
                Ok(metadata) if metadata.is_file() => {
                    return Ok(Some((candidate, metadata)));
                }
                Err(err) if is_backend_failure(err.kind()) => {
                    return Err(pingclair_core::Error::Io(err));
                }
                Ok(_) | Err(_) => {}
            }
        }
        Ok(None)
    }

    /// Serve a file request, always buffered.
    ///
    /// Compatibility wrapper around [`Self::serve_auto`] for callers that
    /// cannot write a chunked body (QUIC path, `try_files`): a streaming
    /// result is read into memory here, so this shares the old
    /// whole-body-in-memory behavior for large files. The main HTTP path
    /// uses `serve_auto` directly.
    pub async fn serve(
        &self,
        path: &str,
        range_header: Option<&str>,
        accept_encoding: Option<&str>,
    ) -> Result<Option<ServedFile>> {
        // 📌 Off the main request path (`try_files` and tests), so building a
        // one-field map here is fine; the transports hand over theirs.
        let mut headers = http::HeaderMap::new();
        if let Some(range) = range_header.and_then(|range| HeaderValue::from_str(range).ok()) {
            headers.insert(http::header::RANGE, range);
        }
        let request = FileRequest::new(&http::Method::GET, &headers);
        match self
            .serve_auto(path, path, request, accept_encoding)
            .await?
        {
            Some(ServedResponse::Buffered(file)) => Ok(Some(file)),
            // 🕳️ A plain `GET` with no conditions reaches none of these.
            Some(
                ServedResponse::Redirect(_)
                | ServedResponse::NotModified(_)
                | ServedResponse::PreconditionFailed
                | ServedResponse::MethodNotAllowed
                | ServedResponse::NotAcceptable,
            ) => Ok(None),
            Some(ServedResponse::Stream(mut stream)) => {
                let mut content = Vec::with_capacity(stream.body_len as usize);
                while let Some(chunk) = stream.read_chunk().await? {
                    content.extend_from_slice(&chunk);
                }
                Ok(Some(ServedFile {
                    content: content.into(),
                    content_type: stream.content_type,
                    content_length: stream.content_length,
                    path: stream.path,
                    status: 200,
                    content_range: None,
                    last_modified: stream.last_modified,
                    etag: stream.etag,
                    content_encoding: None,
                    vary_accept_encoding: self.config.varies_by_accept_encoding(),
                    vary_accept: false,
                    accept_ranges: stream.accept_ranges,
                }))
            }
            None => Ok(None),
        }
    }

    /// Parse Range header (bytes=start-end)
    /// 📏 Reads a single-range `Range` header.
    ///
    /// 🧭 The three answers are the three cases RFC 9110 §14.2 keeps apart, and
    /// collapsing them is what made this server send 20,000 bytes to a client
    /// that asked for a resumption point it could not have:
    ///
    /// - **Satisfied** — the header was understood and can be served.
    /// - **Unsatisfiable** — the header was understood and cannot be served,
    ///   which is a `416` with `Content-Range: bytes */<size>`, not a `200`.
    ///   A resuming client reads those two fields to learn the real length and
    ///   restart correctly; a whole file under a `200` is the one answer it is
    ///   least prepared for.
    /// - **Ignored** — the header could not be understood, and a recipient
    ///   that cannot understand a range request `MUST ignore` it. That is the
    ///   `200`-with-everything path, and it is right for `bytes=abc-99`.
    ///
    /// 🤡 Three defects lived in the previous version of this function, all
    /// found by executing it rather than reading it:
    ///
    /// 1. **A zero-byte file panicked a debug build.** `unwrap_or(file_size -
    ///    1)` evaluates its argument eagerly, so `0 - 1` underflowed before
    ///    the `start >= file_size` guard could run — for a well-formed
    ///    `bytes=0-5`, not only a malformed one. Release wrapped to
    ///    `u64::MAX` and the guard caught it, which is the only reason this
    ///    was not shipping. The guard is now the first thing that happens.
    /// 2. **A malformed range was silently repaired.** `parse().ok().
    ///    unwrap_or(0)` turned `bytes=abc-99` into a 206 for bytes 0-99 — a
    ///    partial body answering a request the server could not read. Every
    ///    parse is now fallible and a failure means "ignore the header".
    /// 3. **A suffix range was read backwards.** `bytes=-5` means *the last
    ///    five bytes*; splitting on `-` produced an empty start that fell
    ///    through to 0, so the first six were served instead. Nothing in the
    ///    TRIAGE rows named this one; it surfaced while rewriting the rest.
    ///
    /// 📌 And a fourth, which the doc comment here used to argue *for*: the
    /// old text named Caddy as answering `200` to an unsatisfiable range,
    /// which Caddy does not do. `start > last` and `bytes=abc-99` both
    /// returned `None`, so "I understood this and it cannot be satisfied" was
    /// indistinguishable from "I did not understand this" — and only the
    /// second one means `200`.
    pub(super) fn parse_range(&self, header: &str, file_size: u64) -> RangeDecision {
        let Some(spec) = header.strip_prefix("bytes=").map(str::trim) else {
            return RangeDecision::Ignored;
        };

        // 🕳️ Nothing can be satisfied in an empty file, and answering this
        // first is what keeps every subtraction below in range.
        if file_size == 0 {
            return RangeDecision::Ignored;
        }
        let last = file_size - 1;

        // 🚫 A multi-range request is served whole rather than as the first
        // range, which would be a body the client did not ask for. Falls out
        // of the parse below too — `1,5-6` is not a number — but saying so
        // here is cheaper than leaving the reader to derive it.
        if spec.contains(',') {
            return RangeDecision::Ignored;
        }

        let Some((start_spec, end_spec)) = spec.split_once('-') else {
            return RangeDecision::Ignored;
        };
        let start_spec = start_spec.trim();
        let end_spec = end_spec.trim();

        // 📐 `bytes=-N`: the last N bytes. An N past the file's length is not
        // an error — it means "as much as there is", per RFC 9110 §14.1.2.
        if start_spec.is_empty() {
            let Ok(wanted) = end_spec.parse::<u64>() else {
                return RangeDecision::Ignored;
            };
            if wanted == 0 {
                return RangeDecision::Ignored;
            }
            return RangeDecision::Satisfied {
                start: file_size.saturating_sub(wanted),
                end: last,
            };
        }

        let Ok(start) = start_spec.parse::<u64>() else {
            return RangeDecision::Ignored;
        };
        let end: u64 = if end_spec.is_empty() {
            last
        } else {
            let Ok(end) = end_spec.parse::<u64>() else {
                return RangeDecision::Ignored;
            };
            end
        };

        // 🔢 A start past the end is a well-formed request that cannot be
        // satisfied. It is *not* the unreadable case: the server understood
        // exactly what was asked for and has nothing to give.
        if start > last {
            return RangeDecision::Unsatisfiable;
        }
        // 🚫 `bytes=5-1` is an invalid range-set rather than an unsatisfiable
        // one — the two need different answers, and this one is "ignore it".
        if start > end {
            return RangeDecision::Ignored;
        }
        RangeDecision::Satisfied {
            start,
            end: end.min(last),
        }
    }
}

/// 🚫 The body of a `416`, which is Go's `http.ServeContent` message for an
/// unsatisfiable range followed by the newline `http.Error` appends.
///
/// 📌 It is reproduced rather than reworded because Caddy's answer is the
/// reference this server is measured against, and the byte count is part of
/// the comparison: 33 bytes, exactly what Caddy sends.
const UNSATISFIABLE_RANGE_BODY: &[u8] = b"invalid range: failed to overlap\n";

/// 📏 What one `Range` header asked for, in the three cases that need
/// different answers.
///
/// 🧭 Collapsing the last two into a single "no slice" answer is what made a
/// resuming download receive the whole file under a `200`; see
/// [`FileServer::parse_range`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RangeDecision {
    /// Serve this slice with `206`.
    Satisfied { start: u64, end: u64 },
    /// Answer `416` with `Content-Range: bytes */<size>`.
    Unsatisfiable,
    /// Serve the whole file with `200`, as if no `Range` had been sent.
    Ignored,
}

/// 🔌 Distinguishes genuine absence from backend failures that must fail
/// closed instead of appearing as `404` or falling through `pass_thru`.
pub(super) fn is_backend_failure(kind: std::io::ErrorKind) -> bool {
    !matches!(
        kind,
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

#[cfg(test)]
mod traversal_tests {
    use super::*;

    /// Layout for each test: `base/` is a temp dir, `base/root/` is the
    /// docroot, and `base/secret.txt` lives *outside* the docroot.
    struct Fixture {
        base: tempfile::TempDir,
        root: PathBuf,
    }

    async fn fixture() -> Fixture {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("root");
        tokio::fs::create_dir_all(root.join("sub")).await.unwrap();
        tokio::fs::write(root.join("index.html"), b"hello")
            .await
            .unwrap();
        tokio::fs::write(root.join("sub/page.txt"), b"nested")
            .await
            .unwrap();
        tokio::fs::write(base.path().join("secret.txt"), b"top secret")
            .await
            .unwrap();
        Fixture { base, root }
    }

    fn server(root: &std::path::Path) -> FileServer {
        FileServer::new(FileServerConfig {
            root: root.to_path_buf(),
            index: vec!["index.html".to_string()],
            browse: false,
            browse_limit: None,
            compress: false,
            ..FileServerConfig::default()
        })
    }

    #[tokio::test]
    async fn dot_dot_traversal_is_rejected() {
        let f = fixture().await;
        let fs = server(&f.root);
        assert!(
            fs.serve("/../secret.txt", None, None)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            fs.serve("/sub/../../secret.txt", None, None)
                .await
                .unwrap()
                .is_none()
        );
        assert!(fs.serve("..", None, None).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn dot_dot_traversal_is_rejected_for_streaming() {
        let f = fixture().await;
        let fs = server(&f.root);
        assert!(
            fs.serve_streaming("/../secret.txt")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn percent_encoded_traversal_does_not_resolve() {
        // The router passes the raw (still percent-encoded) URI path through,
        // so "%2e%2e"/"%2f" arrive literally; no file by that name exists
        // and the request must come back as not-found, never as the secret.
        let f = fixture().await;
        let fs = server(&f.root);
        assert!(
            fs.serve("/..%2fsecret.txt", None, None)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            fs.serve("/%2e%2e/secret.txt", None, None)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn symlink_escaping_root_is_followed_like_nginx_and_caddy() {
        // Docroot confinement is lexical (see resolve_path): like nginx and
        // Caddy by default, symlinks are followed — docroot is not a
        // security boundary against someone who can plant symlinks in it.
        let f = fixture().await;
        std::os::unix::fs::symlink(f.base.path().join("secret.txt"), f.root.join("link.txt"))
            .unwrap();
        let fs = server(&f.root);
        let served = fs.serve("/link.txt", None, None).await.unwrap().unwrap();
        assert_eq!(served.content, &b"top secret"[..]);
    }

    #[tokio::test]
    async fn symlink_staying_inside_root_is_served() {
        let f = fixture().await;
        std::os::unix::fs::symlink(f.root.join("sub/page.txt"), f.root.join("inner-link.txt"))
            .unwrap();
        let fs = server(&f.root);
        let served = fs
            .serve("/inner-link.txt", None, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(served.content, &b"nested"[..]);
    }

    #[tokio::test]
    async fn normal_nested_paths_still_work() {
        let f = fixture().await;
        let fs = server(&f.root);
        let index = fs.serve("/", None, None).await.unwrap().unwrap();
        assert_eq!(index.content, &b"hello"[..]);
        let nested = fs
            .serve("/sub/page.txt", None, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(nested.content, &b"nested"[..]);
        let streamed = fs.serve_streaming("/sub/page.txt").await.unwrap().unwrap();
        assert_eq!(streamed.body_len, 6);
    }

    // MARK: - The index is a path component too

    /// 🛡️ A configured index cannot reach outside the document root.
    ///
    /// The request path had always been treated as untrusted; the index had not,
    /// because it comes from the configuration. But it is joined onto a directory
    /// *after* the request path has been confined, which makes it the last
    /// unchecked component in the resolved path.
    ///
    /// `Path::join` is what turns carelessness into an escape rather than an
    /// error: joining an absolute path **discards the left side**, so an index of
    /// `/…/secret.txt` did not resolve under the root, it replaced the root. The
    /// `..` form needs no such quirk — it simply walked out.
    ///
    /// 📌 These configurations are refused at load now, so reaching them means
    /// building the config in code. That is deliberate: this is the second line,
    /// and a second line that only works when the first one ran is not one.
    #[tokio::test]
    async fn a_configured_index_cannot_escape_the_document_root() {
        let f = fixture().await;
        let outside = f.base.path().join("secret.txt");
        assert!(outside.is_file(), "the fixture's sentinel must exist");

        for index in [
            // 💀 Absolute: `join` throws the root away.
            outside.to_string_lossy().into_owned(),
            // 💀 Parent-relative.
            "../secret.txt".to_string(),
            // 💀 Nested, so the `..` is not the first segment.
            "sub/../../secret.txt".to_string(),
        ] {
            let fs = FileServer::new(FileServerConfig {
                root: f.root.clone(),
                index: vec![index.clone()],
                browse: false,
                browse_limit: None,
                compress: false,
                ..FileServerConfig::default()
            });

            let served = fs.serve("/sub/", None, None).await.unwrap();
            let body = served.map(|file| file.content);
            assert_ne!(
                body.as_deref(),
                Some(b"top secret".as_slice()),
                "index `{index}` served a file from outside the document root"
            );
        }
    }

    /// 🙈 An index is hidden on the same terms as anything else.
    ///
    /// The `hide` check runs on the resolved request path, before the index is
    /// chosen. Without repeating it, an index could name exactly the file the
    /// operator wrote `hide` to keep unreachable.
    #[tokio::test]
    async fn a_hidden_file_is_not_served_because_an_index_named_it() {
        let f = fixture().await;
        tokio::fs::write(f.root.join("sub/.env"), b"SECRET=1")
            .await
            .unwrap();

        let fs = FileServer::new(FileServerConfig {
            root: f.root.clone(),
            index: vec![".env".to_string()],
            hide: super::super::HidePolicy::new(&[".env".to_string()], &f.root),
            browse: false,
            browse_limit: None,
            compress: false,
            ..FileServerConfig::default()
        });

        let served = fs.serve("/sub/", None, None).await.unwrap();
        assert_ne!(
            served.map(|file| file.content).as_deref(),
            Some(b"SECRET=1".as_slice()),
            "a hidden file was served because an index named it"
        );
    }

    /// 📄 An index has to be a regular file, not merely something that exists.
    ///
    /// `exists()` is true for a directory, so a directory named as an index was
    /// accepted and then read as a file — and the failure surfaced somewhere far
    /// from the decision that caused it.
    #[tokio::test]
    async fn a_directory_named_as_an_index_is_not_accepted() {
        let f = fixture().await;
        tokio::fs::create_dir_all(f.root.join("sub/index.html"))
            .await
            .unwrap();

        let fs = FileServer::new(FileServerConfig {
            root: f.root.clone(),
            index: vec!["index.html".to_string()],
            browse: false,
            browse_limit: None,
            compress: false,
            ..FileServerConfig::default()
        });

        // 🧭 No index found and browsing is off, so the directory is simply not
        // served — the same answer as a directory with no index at all.
        assert!(fs.serve("/sub/", None, None).await.unwrap().is_none());
    }

    /// 🧭 An ordinary index still works, in a subdirectory and with a path.
    ///
    /// The control for every assertion above: a filter that refused every index
    /// would satisfy all of them and break every static site.
    #[tokio::test]
    async fn an_ordinary_index_still_resolves() {
        let f = fixture().await;
        tokio::fs::write(f.root.join("sub/index.html"), b"sub index")
            .await
            .unwrap();
        tokio::fs::create_dir_all(f.root.join("sub/deep"))
            .await
            .unwrap();
        tokio::fs::write(f.root.join("sub/deep/default.html"), b"deep default")
            .await
            .unwrap();

        let fs = FileServer::new(FileServerConfig {
            root: f.root.clone(),
            index: vec!["index.html".to_string(), "deep/default.html".to_string()],
            browse: false,
            browse_limit: None,
            compress: false,
            ..FileServerConfig::default()
        });

        let served = fs.serve("/sub/", None, None).await.unwrap().unwrap();
        assert_eq!(served.content, &b"sub index"[..]);

        // 📁 A nested index path is legitimate and must keep working; only `..`
        // and absolute forms are refused.
        tokio::fs::remove_file(f.root.join("sub/index.html"))
            .await
            .unwrap();
        let served = fs.serve("/sub/", None, None).await.unwrap().unwrap();
        assert_eq!(served.content, &b"deep default"[..]);
    }
}

#[cfg(test)]
mod serve_cache_tests {
    use super::*;
    use std::io::Write as _;

    async fn write_file(dir: &std::path::Path, name: &str, bytes: &[u8]) -> PathBuf {
        let p = dir.join(name);
        tokio::fs::write(&p, bytes).await.unwrap();
        p
    }

    #[tokio::test]
    async fn second_request_is_served_from_cache_and_is_valid_gzip() {
        let dir = tempfile::tempdir().unwrap();
        // Highly compressible ~256KB body (well over the 256B min gzip size).
        let body = vec![b'a'; 256 * 1024];
        write_file(dir.path(), "big.txt", &body).await;

        let fs = FileServer::new(FileServerConfig {
            root: dir.path().to_path_buf(),
            index: vec![],
            browse: false,
            browse_limit: None,
            compress: true,
            // 🗜️ Empty: force the on-the-fly compression path this tests.
            ..FileServerConfig::default()
        });

        // First request: cache miss, compresses and stores.
        let first = fs
            .serve("/big.txt", None, Some("gzip"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.content_encoding.as_deref(), Some("gzip"));
        assert!(first.content.len() < body.len(), "should be compressed");
        assert_eq!(
            fs.compress_cache.lock().unwrap().entries.len(),
            1,
            "first request should populate the cache"
        );

        // Second request: must hit the cache and return byte-identical output.
        let second = fs
            .serve("/big.txt", None, Some("gzip"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            second.content, first.content,
            "cached body must match freshly compressed body"
        );

        // And the cached bytes must be valid gzip that round-trips.
        let mut d = flate2::read::GzDecoder::new(&second.content[..]);
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut d, &mut out).unwrap();
        assert_eq!(
            out, body,
            "cached gzip must decompress to the original file"
        );
    }

    #[tokio::test]
    async fn repeated_uncompressed_requests_are_served_from_the_content_cache() {
        let dir = tempfile::tempdir().unwrap();
        let body = vec![b'x'; 1024];
        write_file(dir.path(), "small.bin", &body).await;

        let fs = FileServer::new(FileServerConfig {
            root: dir.path().to_path_buf(),
            index: vec![],
            browse: false,
            browse_limit: None,
            compress: false,
            ..FileServerConfig::default()
        });

        // 🗂️ Miss: reads the file and stores the body.
        let first = fs.serve("/small.bin", None, None).await.unwrap().unwrap();
        assert_eq!(first.content, body, "first read must return the file");
        assert_eq!(
            fs.content_cache.lock().unwrap().entries.len(),
            1,
            "an uncompressed whole-file read should populate the content cache"
        );

        // 🎯 Hit: same bytes, served from memory.
        let second = fs.serve("/small.bin", None, None).await.unwrap().unwrap();
        assert_eq!(second.content, body, "cached body must match the file");
        assert_eq!(
            first.content.as_ptr(),
            second.content.as_ptr(),
            "a hot body must share its cached storage instead of copying 1 KiB"
        );
        assert_eq!(
            fs.content_cache.lock().unwrap().entries.len(),
            1,
            "a hit must not add a second entry"
        );

        // 🪟 A Range is a different body and must never be answered from the
        // whole-file entry.
        let ranged = fs
            .serve("/small.bin", Some("bytes=0-9"), None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            ranged.content.len(),
            10,
            "Range must return only its window"
        );
        assert_eq!(
            ranged.content,
            vec![b'x'; 10],
            "Range must return the requested bytes, not the cached whole file"
        );
    }

    #[tokio::test]
    async fn editing_the_file_invalidates_the_cached_content() {
        let dir = tempfile::tempdir().unwrap();
        write_file(dir.path(), "edit.bin", &vec![b'a'; 512]).await;

        let fs = FileServer::new(FileServerConfig {
            root: dir.path().to_path_buf(),
            index: vec![],
            browse: false,
            browse_limit: None,
            compress: false,
            ..FileServerConfig::default()
        });

        let first = fs.serve("/edit.bin", None, None).await.unwrap().unwrap();
        assert_eq!(first.content, vec![b'a'; 512]);

        // 📌 The mtime is part of the key, so an edit must be visible even
        // though the cache holds the previous bytes. The mtime is moved
        // explicitly rather than by re-writing: a fast filesystem can stamp
        // both writes with the same mtime, which would make this test pass for
        // the wrong reason (nothing invalidated) instead of proving the key
        // changed.
        write_file(dir.path(), "edit.bin", &vec![b'b'; 512]).await;
        let bumped = std::fs::metadata(dir.path().join("edit.bin"))
            .unwrap()
            .modified()
            .unwrap()
            + std::time::Duration::from_secs(2);
        let file = std::fs::File::options()
            .write(true)
            .open(dir.path().join("edit.bin"))
            .unwrap();
        file.set_modified(bumped).unwrap();
        drop(file);

        let second = fs.serve("/edit.bin", None, None).await.unwrap().unwrap();
        assert_eq!(
            second.content,
            vec![b'b'; 512],
            "an edited file must not be served from the stale cache entry"
        );
    }

    #[tokio::test]
    async fn editing_the_file_invalidates_the_cached_compression() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_file(dir.path(), "f.txt", &vec![b'a'; 4096]).await;

        let fs = FileServer::new(FileServerConfig {
            root: dir.path().to_path_buf(),
            index: vec![],
            browse: false,
            browse_limit: None,
            compress: true,
            ..FileServerConfig::default()
        });

        let first = fs
            .serve("/f.txt", None, Some("gzip"))
            .await
            .unwrap()
            .unwrap();
        let mut d1 = flate2::read::GzDecoder::new(&first.content[..]);
        let mut out1 = Vec::new();
        std::io::Read::read_to_end(&mut d1, &mut out1).unwrap();
        assert_eq!(out1, vec![b'a'; 4096]);

        // Rewrite with different, longer content and bump mtime forward so the
        // filesystem definitely reports a newer modified time.
        {
            let mut f = std::fs::File::create(&path).unwrap();
            f.write_all(&vec![b'z'; 8192]).unwrap();
        }
        let future = std::time::SystemTime::now() + std::time::Duration::from_secs(5);
        filetime_set(&path, future);

        let second = fs
            .serve("/f.txt", None, Some("gzip"))
            .await
            .unwrap()
            .unwrap();
        let mut d2 = flate2::read::GzDecoder::new(&second.content[..]);
        let mut out2 = Vec::new();
        std::io::Read::read_to_end(&mut d2, &mut out2).unwrap();
        assert_eq!(
            out2,
            vec![b'z'; 8192],
            "must serve the NEW content, not the stale cached compression"
        );
    }

    // Minimal mtime setter without pulling in the `filetime` crate: reopen and
    // set times via std where available, else touch by rewriting. We use a
    // libc-free approach: set the file's mtime by writing then relying on the
    // OS clock advancing is unreliable, so use utimes through std is not
    // available — instead we sleep-free bump by using `set_modified` (Rust
    // 1.75+) on the File handle.
    fn filetime_set(path: &std::path::Path, t: std::time::SystemTime) {
        let f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        f.set_modified(t).unwrap();
    }

    /// Cold-cache requests for the same file must coalesce: a request that
    /// arrives while another compression for the same (path, mtime,
    /// encoding) is in flight waits for it and then serves the shared
    /// cached result, instead of reading + compressing on its own.
    #[tokio::test]
    async fn concurrent_cold_cache_requests_are_coalesced() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_file(dir.path(), "big.txt", &vec![b'a'; 4096]).await;

        let fs = Arc::new(FileServer::new(FileServerConfig {
            root: dir.path().to_path_buf(),
            index: vec![],
            browse: false,
            browse_limit: None,
            compress: true,
            ..FileServerConfig::default()
        }));

        // The key serve() will compute for this file: the lexically
        // resolved docroot-joined path (see resolve_path).
        let resolved_path = dir.path().join("big.txt");
        let mtime_ns = std::fs::metadata(&path)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let key = FileKey {
            path: resolved_path,
            mtime_ns,
            etag: None,
            encoding: "gzip",
            body_len: std::fs::metadata(&path).unwrap().len(),
        };

        // Simulate an in-flight compression: hold the per-key lock the way
        // the first requester would.
        let leader_lock = Arc::new(tokio::sync::Mutex::new(()));
        fs.in_flight
            .lock()
            .unwrap()
            .insert(key.clone(), Arc::clone(&leader_lock));
        let leader_guard = Arc::clone(&leader_lock).lock_owned().await;

        // A concurrent request must now block on the in-flight lock...
        let fs2 = Arc::clone(&fs);
        let mut follower = tokio::spawn(async move {
            fs2.serve("/big.txt", None, Some("gzip"))
                .await
                .unwrap()
                .unwrap()
        });
        tokio::select! {
            _ = &mut follower => panic!("follower completed while compression was still in flight"),
            _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
        }

        // ...until the leader publishes its result to the cache and
        // releases the lock.
        let compressed = FileServer::serve_dir(".")
            .compress_with(&vec![b'a'; 4096], "gzip")
            .await
            .unwrap();
        fs.compress_cache
            .lock()
            .unwrap()
            .insert(key.clone(), bytes::Bytes::from(compressed.clone()));
        drop(leader_guard);

        let served = tokio::time::timeout(std::time::Duration::from_secs(5), &mut follower)
            .await
            .expect("follower never unblocked after the leader finished")
            .unwrap();
        assert_eq!(
            served.content, compressed,
            "follower must serve the leader's shared result"
        );
        assert_eq!(served.content_encoding.as_deref(), Some("gzip"));

        // The in-flight bookkeeping must not leak: both the leader's slot
        // (removed by the follower on its coalesced hit) is gone.
        assert!(
            fs.in_flight.lock().unwrap().is_empty(),
            "in-flight entry must be removed after use"
        );
    }
}

#[cfg(test)]
mod compression_floor_tests {
    use super::*;

    async fn serve_bytes(size: usize) -> ServedResponse {
        let dir = tempfile::tempdir().unwrap();
        // 🗜️ Highly compressible, so a body that comes back *larger* can only be
        // the framing overhead of compressing something too small to win.
        std::fs::write(dir.path().join("small.json"), "a".repeat(size)).unwrap();
        let fs = FileServer::new(FileServerConfig {
            root: dir.path().to_path_buf(),
            compress: true,
            ..Default::default()
        });
        fs.serve_auto(
            "/small.json",
            "/small.json",
            crate::FileRequest::plain(),
            Some("gzip"),
        )
        .await
        .unwrap()
        .expect("the file must be served")
    }

    fn encoding_of(served: &ServedResponse) -> Option<String> {
        match served {
            ServedResponse::Buffered(file) => file.content_encoding.clone(),
            ServedResponse::Stream(stream) => stream
                .content_encoding
                .as_ref()
                .map(|value| value.to_str().unwrap_or_default().to_string()),
            _ => panic!("expected a served body"),
        }
    }

    fn body_len(served: &ServedResponse) -> usize {
        match served {
            ServedResponse::Buffered(file) => file.content.len(),
            ServedResponse::Stream(stream) => stream.body_len as usize,
            _ => panic!("expected a served body"),
        }
    }

    /// 🏷️ `file_server status` relabels a directory listing too.
    #[tokio::test]
    async fn a_directory_listing_honors_the_status_override() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let fs = FileServer::new(FileServerConfig {
            root: dir.path().to_path_buf(),
            browse: true,
            status: Some(503),
            ..FileServerConfig::default()
        });
        let served = fs
            .serve_auto(
                "/sub/",
                "/sub/",
                crate::FileRequest::plain(),
                Some("identity"),
            )
            .await
            .unwrap()
            .expect("the directory must be listed");
        match served {
            ServedResponse::Buffered(file) => assert_eq!(file.status, 503),
            _ => panic!("a listing is buffered"),
        }
    }

    /// 🗜️ Below the floor, compression is pure loss and must not happen.
    ///
    /// 🤡 Measured against the real binary on 2026-08-11: an 80-byte JSON served
    /// by a default `file_server` came back with `Content-Encoding: gzip` and
    /// `Content-Length: 97` — **21% larger than the file**, having spent CPU to
    /// get there. Every browser sends `Accept-Encoding`, so this was the ordinary
    /// case, not an edge one. Both comparison points refuse it: upstream's
    /// `encode` has a 512-byte `minimum_length`, and nginx's `gzip_min_length`
    /// defaults to 20 when gzip is on at all.
    #[tokio::test]
    async fn a_body_too_small_to_win_is_not_compressed() {
        let served = serve_bytes(80).await;
        assert_eq!(
            encoding_of(&served),
            None,
            "an 80-byte body was compressed, which can only make it bigger"
        );
        assert_eq!(body_len(&served), 80, "the body must be the file");
    }

    /// 👍 Above the floor it still compresses, or the floor would have been
    /// bought by turning the feature off.
    #[tokio::test]
    async fn a_body_large_enough_to_win_is_still_compressed() {
        let served = serve_bytes(4096).await;
        assert_eq!(encoding_of(&served).as_deref(), Some("gzip"));
        assert!(
            body_len(&served) < 4096,
            "a 4 KiB run of one byte must compress to less than itself"
        );
    }
}

#[cfg(test)]
mod precompressed_range_tests {
    use super::*;

    /// 🛡️ A one-byte range on a large sidecar must not read the whole sidecar.
    ///
    /// The streaming decision used to use the *window* length, so `bytes=0-0`
    /// looked tiny, `read_precompressed` read the entire file, and only then
    /// sliced one byte out of it. The decision now uses the sidecar's length;
    /// a `Stream` here is the observable difference between reading 300 KiB
    /// and allocating 300 KiB.
    #[tokio::test]
    async fn a_small_range_on_a_large_sidecar_streams() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("bundle.bin"), vec![b'x'; 300_000]).unwrap();
        std::fs::write(dir.path().join("bundle.bin.gz"), vec![b'g'; 300_000]).unwrap();
        // Sidecar identity requires it to be at least as new as the source.
        std::thread::sleep(std::time::Duration::from_millis(5));
        let sidecar = dir.path().join("bundle.bin.gz");
        let file = std::fs::File::options().write(true).open(&sidecar).unwrap();
        file.set_modified(std::time::SystemTime::now()).unwrap();
        drop(file);

        let fs = FileServer::new(FileServerConfig {
            root: dir.path().to_path_buf(),
            precompressed: vec![super::super::PrecompressedFormat {
                encoding: "gzip",
                suffix: ".gz",
            }],
            ..Default::default()
        });
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::RANGE, "bytes=0-0".parse().unwrap());
        headers.insert(http::header::ACCEPT_ENCODING, "gzip".parse().unwrap());
        let request = crate::FileRequest::new(&http::Method::GET, &headers);
        let served = fs
            .serve_auto("/bundle.bin", "/bundle.bin", request, Some("gzip"))
            .await
            .unwrap()
            .expect("the sidecar must be served");

        match served {
            ServedResponse::Stream(stream) => {
                assert_eq!(stream.body_len, 1);
            }
            _ => panic!("a 300 KiB sidecar with a one-byte range must stream"),
        }
    }
}

#[cfg(test)]
mod vary_tests {
    use super::*;

    /// 🗜️ `Vary: Accept-Encoding` has to follow whatever *can* vary the body.
    ///
    /// It was tied to `compress` alone. A site serving `.gz` sidecars with
    /// dynamic compression off therefore returned two different bodies for the
    /// same URL — one gzip, one not, chosen by `Accept-Encoding` — and told
    /// caches nothing. A shared cache stores whichever it saw first and hands it
    /// to everyone, so a client that never asked for gzip gets a gzip body it
    /// cannot read.
    #[tokio::test]
    async fn a_sidecar_site_still_says_it_varies() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("app.js"), "plain").unwrap();
        std::fs::write(dir.path().join("app.js.gz"), "gzipped").unwrap();

        let fs = FileServer::new(FileServerConfig {
            root: dir.path().to_path_buf(),
            // 🎯 Dynamic compression off: the sidecar is the only thing that can
            // change the body, which is exactly the case that was missed.
            compress: false,
            precompressed: vec![super::super::PrecompressedFormat {
                encoding: "gzip",
                suffix: ".gz",
            }],
            ..Default::default()
        });

        let served = fs
            .serve_auto(
                "/app.js",
                "/app.js",
                crate::FileRequest::plain(),
                Some("gzip"),
            )
            .await
            .unwrap()
            .expect("the sidecar must be served");
        let (encoding, varies) = match served {
            ServedResponse::Buffered(file) => (file.content_encoding, file.vary_accept_encoding),
            ServedResponse::Stream(stream) => (
                stream
                    .content_encoding
                    .as_ref()
                    .map(|value| value.to_str().unwrap_or_default().to_string()),
                stream.vary_accept_encoding,
            ),
            _ => panic!("expected a served body"),
        };

        assert_eq!(
            encoding.as_deref(),
            Some("gzip"),
            "the sidecar must actually have been chosen, or this proves nothing"
        );
        assert!(
            varies,
            "the body varies by Accept-Encoding and the response did not say so"
        );
    }

    /// 🧊 Caddy reserves the encoding cache key even on an identity-only site.
    #[tokio::test]
    async fn a_plain_site_always_varies_by_encoding() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("app.js"), "plain").unwrap();

        let fs = FileServer::new(FileServerConfig {
            root: dir.path().to_path_buf(),
            compress: false,
            ..Default::default()
        });
        let served = fs
            .serve_auto(
                "/app.js",
                "/app.js",
                crate::FileRequest::plain(),
                Some("gzip"),
            )
            .await
            .unwrap()
            .expect("the file must be served");
        match served {
            ServedResponse::Buffered(file) => assert!(file.vary_accept_encoding),
            ServedResponse::Stream(stream) => assert!(stream.vary_accept_encoding),
            _ => panic!("expected a served body"),
        }
    }
}

#[cfg(test)]
mod percent_decoding_tests {
    use super::*;

    fn server(root: &std::path::Path) -> FileServer {
        FileServer::new(FileServerConfig {
            root: root.to_path_buf(),
            ..Default::default()
        })
    }

    /// 🔤 A URL spells a filename in escapes, and the filesystem does not.
    ///
    /// Every client encodes a space, and every client encodes a non-ASCII name.
    /// Without decoding here, the resolver looks for a file literally called
    /// `hello%20world.txt` and answers 404 for one that plainly exists — so an
    /// entire class of filename, including every non-Latin one, was unreachable.
    #[tokio::test]
    async fn an_escaped_name_resolves_to_the_file_it_spells() {
        let dir = tempfile::tempdir().unwrap();
        let fs = server(dir.path());
        for (target, expected) in [
            ("/hello%20world.txt", "hello world.txt"),
            ("/%E6%96%87%E4%BB%B6.txt", "文件.txt"),
            ("/a%23b.txt", "a#b.txt"),
            ("/a%3Fb.txt", "a?b.txt"),
            ("/%25.txt", "%.txt"),
            ("/plain.txt", "plain.txt"),
        ] {
            let resolved = fs.resolve_path(target).expect("must resolve");
            assert_eq!(
                resolved,
                dir.path().join(expected),
                "{target} resolved to {resolved:?}"
            );
        }
    }

    /// 🚫 An escaped separator is refused, never turned into one.
    ///
    /// This is the whole reason decoding happens per segment. Decoding first and
    /// splitting afterwards would let `%2fetc%2fpasswd` become an absolute path,
    /// and `PathBuf::push` *replaces* the left side when the right is absolute —
    /// the same mechanism that made a configured index able to escape the root.
    /// No filename can contain a separator, so refusing costs nothing.
    #[tokio::test]
    async fn an_escaped_separator_is_refused_rather_than_decoded() {
        let dir = tempfile::tempdir().unwrap();
        let fs = server(dir.path());
        for target in [
            "/a%2fb",
            "/a%2Fb",
            "/%2fetc%2fpasswd",
            "/a%5Cb",
            "/a%00b",
            "/%00",
        ] {
            assert_eq!(
                fs.resolve_path(target),
                None,
                "{target} must be refused, not resolved"
            );
        }
    }

    /// 🛡️ An escaped traversal is a traversal, because the decode happens before
    /// the `..` check and not after it.
    #[tokio::test]
    async fn an_escaped_traversal_is_still_a_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        let fs = server(&root);
        for target in [
            "/%2e%2e/secret.txt",
            "/%2E%2E/secret.txt",
            "/sub/%2e%2e/%2e%2e/secret.txt",
            "/.%2e/secret.txt",
            "/%2e./secret.txt",
        ] {
            assert_eq!(
                fs.resolve_path(target),
                None,
                "{target} escaped the document root"
            );
        }
    }

    /// 👍 A malformed escape is data, not an error.
    ///
    /// `%zz` is not an escape, so it names a file called `%zz` — which is
    /// exactly what a client that meant to send a literal percent would produce.
    /// Refusing the request would be stricter than the filesystem is.
    #[tokio::test]
    async fn a_malformed_escape_is_taken_literally() {
        let dir = tempfile::tempdir().unwrap();
        let fs = server(dir.path());
        for (target, expected) in [
            ("/%zz.txt", "%zz.txt"),
            ("/%.txt", "%.txt"),
            ("/100%.txt", "100%.txt"),
            ("/a%2.txt", "a%2.txt"),
        ] {
            assert_eq!(
                fs.resolve_path(target).expect("must resolve"),
                dir.path().join(expected),
                "{target} was not taken literally"
            );
        }
    }

    /// 🙈 The `hide` policy sees the decoded name, or hiding `*.env` would miss
    /// `/api%2Eenv` — an escape away from the rule it was told to enforce.
    ///
    /// 🎯 The unhidden half is what makes this test mean anything. Without it,
    /// "the escaped spelling was refused" is satisfied by not decoding at all —
    /// which is the defect, not the fix.
    #[tokio::test]
    async fn hide_matches_the_decoded_name() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("api.env"), "TOKEN=secret").unwrap();

        let visible = FileServer::new(FileServerConfig {
            root: dir.path().to_path_buf(),
            ..Default::default()
        });
        assert!(
            visible
                .serve_auto(
                    "/api%2Eenv",
                    "/api%2Eenv",
                    crate::FileRequest::plain(),
                    None
                )
                .await
                .unwrap()
                .is_some(),
            "the escaped spelling must reach the file when nothing hides it"
        );

        let hidden = FileServer::new(FileServerConfig {
            root: dir.path().to_path_buf(),
            hide: super::super::HidePolicy::new(&["*.env".to_string()], dir.path()),
            ..Default::default()
        });
        assert!(
            hidden
                .serve_auto(
                    "/api%2Eenv",
                    "/api%2Eenv",
                    crate::FileRequest::plain(),
                    None
                )
                .await
                .unwrap()
                .is_none(),
            "an escaped spelling reached a hidden file"
        );
    }
}

#[cfg(test)]
mod browse_disclosure_tests {
    use super::*;

    fn browsing(root: &std::path::Path, hide: &[&str]) -> FileServer {
        let hide: Vec<String> = hide.iter().map(|pattern| (*pattern).to_string()).collect();
        FileServer::new(FileServerConfig {
            root: root.to_path_buf(),
            browse: true,
            hide: super::super::HidePolicy::new(&hide, root),
            ..Default::default()
        })
    }

    /// 🙈 `hide` means the same thing to a listing as to a direct request.
    ///
    /// Answering `/secret.txt` with a 404 while naming it in the index of `/`
    /// is not concealment — it is a directory of what to go and ask for.
    #[tokio::test]
    async fn a_hidden_entry_is_absent_from_the_listing() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("visible.txt"), "x").unwrap();
        std::fs::write(dir.path().join("secret.env"), "x").unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();

        let fs = browsing(dir.path(), &["*.env", ".git"]);
        let listing = fs.generate_listing(dir.path(), "/").await.unwrap();

        assert!(
            listing.contains("visible.txt"),
            "the fix must not hide everything: {listing}"
        );
        assert!(
            !listing.contains("secret.env"),
            "a hidden file was named in the listing: {listing}"
        );
        assert!(
            !listing.contains(".git"),
            "a hidden directory was named in the listing: {listing}"
        );
    }

    /// 🛡️ A filename is data, and a listing is HTML — so the name is escaped.
    ///
    /// This needs somebody able to create a filename (an upload directory, a
    /// shared host), which is why it is not the severe half of this finding.
    /// It is still the half that executes script in a visitor's browser.
    #[tokio::test]
    async fn an_html_shaped_filename_cannot_open_a_tag() {
        let dir = tempfile::tempdir().unwrap();
        // 🧾 No slash anywhere: a closing tag would need one, and no filename
        // can hold one. `onerror` needs no closing tag to run.
        std::fs::write(dir.path().join("a<img src=x onerror=alert(1)>b"), "x").unwrap();

        let fs = browsing(dir.path(), &[]);
        let listing = fs.generate_listing(dir.path(), "/").await.unwrap();

        assert!(
            !listing.contains("<img"),
            "a filename opened a tag: {listing}"
        );
        assert!(
            listing.contains("&lt;img"),
            "the name must still be readable, as text: {listing}"
        );
    }

    /// 🛡️ The request path is reflected into the page, so it is escaped too.
    ///
    /// This is the half that needs no filesystem access at all: `resolve_path`
    /// applies `..` by popping, so `/dir/<script>/..` resolves to `/dir` — an
    /// existing directory — while the path reflected into the title still
    /// carries the tag.
    #[tokio::test]
    async fn the_reflected_request_path_cannot_open_a_tag() {
        let dir = tempfile::tempdir().unwrap();
        let fs = browsing(dir.path(), &[]);
        let listing = fs
            .generate_listing(dir.path(), "/d/<script>alert(1)</script>/..")
            .await
            .unwrap();

        assert!(
            !listing.contains("<script>"),
            "the request path opened a tag: {listing}"
        );
    }

    /// 🚫 A relative link cannot become a `javascript:` URL.
    ///
    /// A first segment containing a colon is read as a scheme, so a file named
    /// `javascript:alert(1)` would have produced a link that runs script on
    /// click rather than fetching anything.
    #[tokio::test]
    async fn a_colon_in_a_name_cannot_become_a_scheme() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("javascript:alert(1)"), "x").unwrap();

        let fs = browsing(dir.path(), &[]);
        let listing = fs.generate_listing(dir.path(), "/").await.unwrap();

        assert!(
            !listing.contains("\"javascript:"),
            "a name became an executable URL: {listing}"
        );
    }
}

#[cfg(test)]
mod browse_limit_tests {
    use super::*;

    #[tokio::test]
    async fn browse_listing_honors_the_entry_limit() {
        let dir = tempfile::tempdir().unwrap();
        for index in 0..5 {
            std::fs::write(dir.path().join(format!("f{index}.txt")), "x").unwrap();
        }
        let fs = FileServer::new(FileServerConfig {
            root: dir.path().to_path_buf(),
            browse: true,
            browse_limit: Some(2),
            ..Default::default()
        });
        let listing = fs.generate_listing(dir.path(), "/").await.unwrap();
        assert_eq!(
            listing.matches("<a href=").count(),
            2,
            "listing must be capped at the configured limit: {listing}"
        );
    }
}

// MARK: - Percent-decoding one path segment

/// 📁 Views decoded bytes as a path component.
///
/// On Unix a filename *is* bytes, so a name that is not valid UTF-8 is a real
/// name and resolving it is the point — the same reason the browse listing
/// builds its links from bytes rather than from lossy text.
#[cfg(unix)]
fn segment_os_str(segment: &[u8]) -> Option<&std::ffi::OsStr> {
    use std::os::unix::ffi::OsStrExt as _;
    Some(std::ffi::OsStr::from_bytes(segment))
}

/// 🪟 Elsewhere a path is text, so bytes that are not valid UTF-8 cannot name
/// anything and the request is refused rather than lossily repaired.
#[cfg(not(unix))]
fn segment_os_str(segment: &[u8]) -> Option<&std::ffi::OsStr> {
    std::str::from_utf8(segment).ok().map(std::ffi::OsStr::new)
}

/// 📄 Whether a path names an HTML page — the second shape negotiation speaks
/// for, beside a directory URL.
fn has_html_extension(path: &std::path::Path) -> bool {
    path.extension().and_then(std::ffi::OsStr::to_str) == Some("html")
}

/// 🔁 The last path element, the way `path.Base` means it.
///
/// A trailing slash is ignored, so `/docs` and `/docs/` share a basename —
/// which is the point: adding the slash is the redirect, not a rewrite.
fn path_basename(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(index) => &trimmed[index + 1..],
        None => trimmed,
    }
}

#[cfg(test)]
mod range_tests {
    use super::*;

    fn server(root: &std::path::Path) -> FileServer {
        FileServer::new(FileServerConfig {
            root: root.to_path_buf(),
            ..FileServerConfig::default()
        })
    }

    /// 🕳️ A zero-byte file can satisfy no range, and asking must not underflow.
    ///
    /// This is the shape that panicked a debug build: `unwrap_or(file_size -
    /// 1)` evaluated `0 - 1` eagerly, before any guard could run, for a
    /// perfectly well-formed request.
    #[test]
    fn a_zero_byte_file_answers_no_range_instead_of_underflowing() {
        let dir = tempfile::tempdir().unwrap();
        let fs = server(dir.path());
        for header in ["bytes=0-5", "bytes=0-", "bytes=-5", "bytes=0-0"] {
            assert_eq!(
                fs.parse_range(header, 0),
                RangeDecision::Ignored,
                "{header} against an empty file must be ignored, not computed"
            );
        }
    }

    /// 🚫 A range the server cannot read is ignored, not repaired.
    ///
    /// `bytes=abc-99` used to become a 206 for bytes 0-99 — a partial body
    /// answering a request nobody made. RFC 9110 §14.2 says to ignore it, and
    /// both nginx and Caddy answer 200.
    #[test]
    fn an_unreadable_range_is_ignored_rather_than_guessed() {
        let dir = tempfile::tempdir().unwrap();
        let fs = server(dir.path());
        for header in [
            "bytes=abc-99",
            "bytes=0-xyz",
            "bytes=",
            "bytes=5",
            "items=0-5",
            "bytes=0-1,5-6",
        ] {
            assert_eq!(
                fs.parse_range(header, 100),
                RangeDecision::Ignored,
                "{header} was repaired"
            );
        }
    }

    /// 📐 A suffix range is the *last* N bytes.
    ///
    /// Splitting on `-` left an empty start that fell through to zero, so
    /// `bytes=-5` served the first six bytes instead of the last five.
    #[test]
    fn a_suffix_range_counts_back_from_the_end() {
        let dir = tempfile::tempdir().unwrap();
        let fs = server(dir.path());
        assert_eq!(
            fs.parse_range("bytes=-5", 100),
            RangeDecision::Satisfied { start: 95, end: 99 }
        );
        // 📏 More than the file holds is "as much as there is", not an error.
        assert_eq!(
            fs.parse_range("bytes=-500", 100),
            RangeDecision::Satisfied { start: 0, end: 99 }
        );
        // 🚫 Zero bytes is not a range anyone can serve.
        assert_eq!(fs.parse_range("bytes=-0", 100), RangeDecision::Ignored);
    }

    /// 👍 The ordinary forms still work, or the fixes above would have been
    /// bought by breaking the feature.
    #[test]
    fn ordinary_ranges_are_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let fs = server(dir.path());
        assert_eq!(
            fs.parse_range("bytes=0-5", 100),
            RangeDecision::Satisfied { start: 0, end: 5 }
        );
        assert_eq!(
            fs.parse_range("bytes=10-", 100),
            RangeDecision::Satisfied { start: 10, end: 99 }
        );
        // 📏 An end past the file is clamped, which is what makes
        // `bytes=0-99999` a valid request for the whole thing.
        assert_eq!(
            fs.parse_range("bytes=0-99999", 100),
            RangeDecision::Satisfied { start: 0, end: 99 }
        );
        // 🚫 A start past the end is *unsatisfiable*, which is a different
        // answer from an unreadable header: the server understood the request
        // and has nothing to give, so it answers 416 rather than the whole
        // file.
        assert_eq!(
            fs.parse_range("bytes=100-200", 100),
            RangeDecision::Unsatisfiable
        );
        assert_eq!(
            fs.parse_range("bytes=999999-", 100),
            RangeDecision::Unsatisfiable
        );
        // 🚫 `bytes=5-1` is an invalid range-set rather than an unsatisfiable
        // one, and RFC 9110 §14.2 says to ignore it.
        assert_eq!(fs.parse_range("bytes=5-1", 100), RangeDecision::Ignored);
    }
}
