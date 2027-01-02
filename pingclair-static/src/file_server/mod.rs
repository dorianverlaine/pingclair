// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! File server implementation
//!
//! # 🗺️ Why this is a directory and not one file
//!
//! It was one file, and by 2026-08-06 that file was 1,883 lines — 795 of them
//! a single `impl FileServer`. The cost was not the length. It was that the
//! block had no seam: the compressed-body cache, the response-metadata cache,
//! the streaming decision, codec negotiation, and the request handler were all
//! peers inside one `impl`, so a change to any of them landed in the same
//! place with nothing to check it against.
//!
//! The split follows the structure the type already has — its fields. Two of
//! them are caches, one is a distinct response shape, and what remains is the
//! handler:
//!
//! | Module | Owns |
//! | --- | --- |
//! | [`cache`] | Both caches and their keys: compressed bodies, and per-file response metadata. |
//! | [`encode`] | Which coding to use, and producing it. |
//! | [`listing`] | The browse page: what it may name, and how those names are encoded. |
//! | [`stream`] | The chunked response: its type, its threshold, and the decision to take it. |
//! | [`serve`] | The request handler, path resolution, and Range parsing. |
//! | [`preconditions`] | Conditional requests: `If-Match`, `If-None-Match`, and their date forms. |
//!
//! This module keeps only what all of them need: the configuration, the server
//! itself, and the response types.
//!
//! 🗺️ [`listing`] was the fifth to arrive, on 2026-08-17, and for the same
//! reason as the original split rather than for length: a browse page is the
//! only output this server builds out of bytes somebody else chose — filenames,
//! and the request path — so its encoding rules are security rules, and they
//! were sitting inside the request handler where nothing distinguished them
//! from formatting.

mod budget;
pub use budget::{CacheBudgets, configure_cache_budgets};
#[cfg(test)]
mod budget_tests;
mod cache;
mod canonical;
#[cfg(test)]
mod canonical_tests;
mod encode;
mod listing;
mod negotiate;
#[cfg(test)]
mod negotiate_tests;
mod preconditions;
mod serve;
mod stream;
mod validators;

use bytes::Bytes;
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use http::HeaderValue;
use pingclair_core::server::ComponentGlob;

use budget::Budget;
use cache::{BodyCache, FileKey, FileMeta, MetaKey};
pub use preconditions::FileRequest;
pub use stream::StreamingFile;

/// Configuration for the file server
#[derive(Debug, Clone)]
pub struct FileServerConfig {
    /// Root directory to serve
    pub root: PathBuf,
    /// Index files to look for
    pub index: Vec<String>,
    /// Enable directory browsing
    pub browse: bool,
    /// Cap on directory entries read for a browse listing (Caddy
    /// `--file-limit` semantics).
    pub browse_limit: Option<usize>,
    /// Enable compression
    pub compress: bool,
    /// 🗜️ The site encode settings are retained once for every file response.
    pub encode: pingclair_core::encoding::EncodeOptions,
    /// 🗜️ Only these codings may be produced, in the site preference order.
    pub encodings: Vec<pingclair_core::config::Encoding>,
    /// 🎯 The site MIME policy is shared with the proxy path.
    pub gzip_types: Vec<String>,
    /// 🗜️ Encodings whose sidecar files may be served (`app.js.br`), in
    /// preference order. Empty means never look — a stale sidecar is a wrong
    /// answer, so hunting for one is opt-in, matching upstream.
    pub precompressed: Vec<PrecompressedFormat>,
    /// 🙈 What this server pretends does not exist, compiled once.
    pub hide: HidePolicy,
    /// 🔢 Overrides the status of a successful response.
    pub status: Option<u16>,
    /// 🔁 Redirect to the canonical trailing-slash form.
    pub canonical_uris: bool,
    /// 🏷️ Extensions of sidecar files holding a precomputed ETag.
    pub etag_file_extensions: Vec<String>,
    /// 🧭 Representations this server may negotiate for a page from the file
    /// tree itself, in preference order. Empty means never negotiate.
    pub negotiate: Vec<pingclair_core::config::Negotiation>,
    /// 🗂️ Read-only filesystem backend serving files for this handler.
    pub backend: Arc<dyn crate::filesystem::Filesystem>,
}

/// 🗜️ One sidecar encoding, with the suffix and token resolved at load time so
/// a request never formats either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrecompressedFormat {
    /// The `Content-Encoding` token, for example `br`.
    pub encoding: &'static str,
    /// The file suffix, for example `.br`.
    pub suffix: &'static str,
}

impl PrecompressedFormat {
    /// 🗜️ Resolves a configured name, or `None` if this build cannot read it.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "br" => Some(Self {
                encoding: "br",
                suffix: ".br",
            }),
            "zstd" => Some(Self {
                encoding: "zstd",
                suffix: ".zst",
            }),
            "gzip" => Some(Self {
                encoding: "gzip",
                suffix: ".gz",
            }),
            _ => None,
        }
    }
}

/// 🙈 The `hide` list, split once into the two ways it matches.
///
/// 🏎️ Upstream re-splits the filename and re-parses every pattern on every
/// request. Both halves of that are load-time work: the patterns compile here,
/// and the split into "component" and "prefix" rules happens here, so a
/// request walks two small slices and allocates nothing. The common case —
/// nothing hidden — is a single `is_empty` check.
#[derive(Debug, Default, Clone)]
pub struct HidePolicy {
    /// Patterns with no separator, matched against each path component by
    /// its bytes, so a name that is not UTF-8 is hidden like any other. The
    /// patterns are compiled ASCII-lowercased and the name is folded at
    /// match time: a case-insensitive filesystem resolves `.GIT` to `.git`,
    /// so hiding only one spelling would leave the other served.
    components: Vec<ComponentGlob>,
    /// Patterns containing a separator, matched as a path prefix.
    prefixes: Vec<PathBuf>,
}

impl HidePolicy {
    /// 🙈 Compiles the configured patterns.
    ///
    /// 🛡️ `validate_config` refuses a pattern that will not compile, so a
    /// configuration that loaded never reaches the warning below. It stays as
    /// a last line for a policy built some other way, and it keeps the server
    /// up rather than panicking there.
    pub fn new(patterns: &[String], root: &Path) -> Self {
        let mut policy = Self::default();
        for pattern in patterns {
            if pattern.contains(std::path::MAIN_SEPARATOR) || pattern.contains('/') {
                // 📁 A relative prefix is resolved against the document root,
                // so `hide .git` and `hide /srv/.git` mean the same thing for
                // a site rooted at `/srv`.
                let path = Path::new(pattern);
                let resolved = if path.is_absolute() {
                    normalize_lexical(path)
                } else {
                    normalize_lexical(&root.join(path))
                };
                policy.prefixes.push(resolved);
                continue;
            }
            match ComponentGlob::new(&pattern.to_ascii_lowercase()) {
                Some(compiled) => policy.components.push(compiled),
                None => {
                    tracing::warn!(
                        "🙈 file_server hide pattern {:?} has a [ set that never closes and will not hide anything",
                        pattern
                    );
                }
            }
        }
        policy
    }

    /// 🙈 Reports whether this path must be treated as absent.
    pub fn hides(&self, path: &Path) -> bool {
        if self.components.is_empty() && self.prefixes.is_empty() {
            return false;
        }
        if self
            .prefixes
            .iter()
            .any(|prefix| prefix_matches_case_insensitive(prefix, path))
        {
            return true;
        }
        path.components().any(|component| {
            let name = component.as_os_str();
            self.components
                .iter()
                .any(|pattern| pattern.matches_ascii_case_insensitive(name))
        })
    }

    /// 🕳️ Whether anything is hidden at all.
    pub fn is_empty(&self) -> bool {
        self.components.is_empty() && self.prefixes.is_empty()
    }
}

/// 🙈 Lexically normalizes a path without touching the filesystem.
///
/// Hidden targets may not exist yet, so `fs::canonicalize` cannot be used.
/// Folding `.`, redundant separators, trailing separators, and `a/..` keeps
/// `hide secret/`, `hide ./secret`, `hide secret//`, and `hide a/../b`
/// aligned with the lexically resolved paths served from the document root.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    let mut saw_curdir = false;
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => saw_curdir = true,
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                // `..` above `/` stays at `/`.
                Some(Component::RootDir) => {}
                Some(Component::Prefix(_) | Component::ParentDir | Component::CurDir) | None => {
                    out.push(component.as_os_str());
                }
            },
            Component::Normal(name) => out.push(name),
        }
    }
    if out.as_os_str().is_empty() && saw_curdir {
        out.push(Component::CurDir.as_os_str());
    }
    out
}

/// 🙈 Compares two path components with ASCII case folded.
///
/// Uses `as_encoded_bytes` so non-UTF-8 filenames compare by exact raw bytes
/// without allocation or lossy replacement collisions.
fn component_matches_case_insensitive(prefix: Component<'_>, path: Component<'_>) -> bool {
    match (prefix, path) {
        (Component::RootDir, Component::RootDir)
        | (Component::ParentDir, Component::ParentDir)
        | (Component::CurDir, Component::CurDir) => true,
        (Component::Prefix(a), Component::Prefix(b)) => a
            .as_os_str()
            .as_encoded_bytes()
            .eq_ignore_ascii_case(b.as_os_str().as_encoded_bytes()),
        (Component::Normal(a), Component::Normal(b)) => a
            .as_encoded_bytes()
            .eq_ignore_ascii_case(b.as_encoded_bytes()),
        _ => false,
    }
}

/// 🙈 Compares a path prefix component-by-component with ASCII case folded.
///
/// `Path::starts_with` is byte-exact, which on a case-insensitive filesystem
/// lets a differently-cased request reach a prefix that `hide` meant to
/// remove. Comparing components instead of raw strings ensures trailing or
/// redundant separators cannot bypass a rule and prevents sibling prefixes
/// (such as `secret2`) from matching `secret`.
fn prefix_matches_case_insensitive(prefix: &Path, path: &Path) -> bool {
    let mut prefix_components = prefix
        .components()
        .filter(|component| !matches!(component, Component::CurDir));
    let mut path_components = path
        .components()
        .filter(|component| !matches!(component, Component::CurDir));

    let Some(first) = prefix_components.next() else {
        // A prefix consisting solely of `.` matches relative paths inside `.`;
        // an empty prefix matches nothing.
        return prefix.components().next() == Some(Component::CurDir)
            && matches!(
                path.components().next(),
                Some(Component::CurDir | Component::Normal(_))
            );
    };

    if !path_components
        .next()
        .is_some_and(|candidate| component_matches_case_insensitive(first, candidate))
    {
        return false;
    }

    prefix_components.all(|expected| {
        path_components
            .next()
            .is_some_and(|candidate| component_matches_case_insensitive(expected, candidate))
    })
}

impl FileServerConfig {
    /// 🗜️ Resolves site compression settings before the server is published.
    pub fn with_site_encode(mut self, site: &pingclair_core::config::ServerConfig) -> Self {
        self.encode = site.encode.clone();
        self.encodings = site.encodings.clone();
        self.gzip_types = site.gzip_types.clone();
        self
    }

    /// 🗂️ Replaces the filesystem backend for this configuration.
    pub fn with_filesystem(mut self, backend: Arc<dyn crate::filesystem::Filesystem>) -> Self {
        self.backend = backend;
        self
    }

    /// 🧊 Static responses reserve an encoding cache key even before variants exist.
    pub fn varies_by_accept_encoding(&self) -> bool {
        true
    }

    /// 🧾 Builds the runtime configuration from what a `file_server` handler
    /// declared, resolving everything that a request would otherwise redo.
    ///
    /// One constructor rather than one per call site: this is built in five
    /// places across the H1/H2 and H3 paths, and a field added to only some of
    /// them is precisely how the two transports come to serve different bytes
    /// from the same configuration.
    #[allow(clippy::too_many_arguments)]
    pub fn from_handler(
        root: impl Into<PathBuf>,
        index: &[String],
        browse: bool,
        browse_limit: Option<usize>,
        compress: bool,
        precompressed: &[String],
        hide: &[String],
        status: Option<u16>,
        canonical_uris: bool,
        etag_file_extensions: &[String],
        negotiate: &[pingclair_core::config::Negotiation],
    ) -> Self {
        let root = root.into();
        Self {
            // 🙈 Compiled against this server's own root, so `hide .git` on a
            // site rooted at `/srv` means `/srv/.git` without a path join per
            // request.
            hide: HidePolicy::new(hide, &root),
            root,
            index: if index.is_empty() {
                vec!["index.html".to_string()]
            } else {
                index.to_vec()
            },
            browse,
            browse_limit,
            compress,
            encode: Default::default(),
            encodings: pingclair_core::config::default_encodings(),
            gzip_types: pingclair_core::config::default_gzip_types(),
            // 🗜️ Resolved to suffixes here, and a name this build cannot read
            // is dropped now rather than tested on every request. The adapter
            // already refuses unknown names, so this only filters what the
            // Admin API could post.
            precompressed: precompressed
                .iter()
                .filter_map(|name| PrecompressedFormat::from_name(name))
                .collect(),
            status,
            canonical_uris,
            etag_file_extensions: etag_file_extensions.to_vec(),
            negotiate: negotiate.to_vec(),
            backend: Arc::new(crate::filesystem::LocalFilesystem::new()),
        }
    }

    /// 📝 Whether the Markdown representation may be negotiated for a page.
    pub(crate) fn negotiates_markdown(&self) -> bool {
        self.negotiate
            .contains(&pingclair_core::config::Negotiation::Markdown)
    }
}

impl Default for FileServerConfig {
    fn default() -> Self {
        Self {
            root: PathBuf::from("."),
            index: vec!["index.html".to_string(), "index.htm".to_string()],
            browse: false,
            browse_limit: None,
            // 🗜️ Permission, not an instruction. A file server compresses only
            // when the site it belongs to has codings — the `encode` directive
            // in a Pingclairfile, or `encodings` in a JSON document — and the
            // compiler lowers this flag to false when it does not. So `true` here
            // means "may compress", and a site that says nothing about
            // compression serves identity bytes even with this default.
            compress: true,
            encode: Default::default(),
            encodings: pingclair_core::config::default_encodings(),
            gzip_types: pingclair_core::config::default_gzip_types(),
            // 🗜️ Off by default, like upstream. This server used to look for
            // sidecars unconditionally, so a stale `app.js.gz` was served in
            // place of a fresh `app.js` — the same configuration answering
            // with different bytes than upstream would.
            precompressed: Vec::new(),
            hide: HidePolicy::default(),
            status: None,
            canonical_uris: true,
            etag_file_extensions: Vec::new(),
            negotiate: Vec::new(),
            backend: Arc::new(crate::filesystem::LocalFilesystem::new()),
        }
    }
}

/// Static file server
pub struct FileServer {
    /// 🎯 Configured patterns are classified once per file server.
    encode_policy: pingclair_core::encoding::EncodePolicy,
    config: FileServerConfig,
    /// Prebuilt response metadata per file identity (path, mtime, size).
    /// The values themselves are immutable `Arc`s, so a hit clones one
    /// pointer and a few `HeaderValue`s instead of reformatting dates,
    /// ETags, and content lengths on every request. Bounded by a hard entry
    /// cap.
    ///
    /// 🔒 A `RwLock` rather than `ArcSwap`: the map is mutated on a miss, and
    /// the old copy-on-write publication cloned every entry on **every** miss
    /// once the cache held thousands of files. Reads take the lock only for a
    /// hash lookup and a pointer clone; the lock is never held across an
    /// `.await`.
    meta_cache: std::sync::RwLock<HashMap<MetaKey, Arc<FileMeta>>>,
    meta_write: Mutex<()>,
    /// 🧮 All routes compete for the same metadata slots, including during reload.
    meta_budget: Arc<Budget>,
    /// Cache of already-compressed file bodies (see [`BodyCache`]).
    /// Behind a `Mutex` because `FileServer` is shared (`Arc`) across all
    /// worker threads; the lock is only ever held for a tiny map operation,
    /// never across an `.await`.
    compress_cache: Mutex<BodyCache>,
    /// Cache of raw file bodies at or below the streaming threshold, keyed on
    /// (path, mtime) (see [`BodyCache`]). Same locking rule as
    /// `compress_cache`: a map lookup, never held across an `.await`.
    ///
    /// Only files small enough to buffer are eligible, so the budget bounds
    /// what is retained, not what a request may cost. A file above the
    /// threshold streams and never consults this.
    content_cache: Mutex<BodyCache>,
    /// Per-key async locks for compressions currently in flight, keyed the
    /// same way as `compress_cache`. On a cold cache, concurrent requests
    /// for the same file would otherwise each read and compress it
    /// independently (a cache stampede — the cold-start memory spike in
    /// benchmarks/README.md). The first request takes the lock and does the
    /// work; the rest wait on it and then serve the shared cached result.
    /// The std `Mutex` around the map itself is never held across an await.
    in_flight: Mutex<HashMap<FileKey, Arc<tokio::sync::Mutex<()>>>>,
}

/// Response from file server
pub struct ServedFile {
    /// 🧊 Shared body bytes. Cache hits clone one reference instead of copying
    /// the complete file into a fresh allocation for every request.
    pub content: Bytes,
    /// Prebuilt Content-Type header value (clone is a shared-bytes bump).
    pub content_type: HeaderValue,
    /// Prebuilt Content-Length header value for the full response body (for
    /// `HEAD` responses, `content` is intentionally empty while this keeps the
    /// representation or range window byte count).
    pub content_length: HeaderValue,
    pub path: PathBuf,
    pub status: u16,
    pub content_range: Option<String>,
    pub last_modified: Option<HeaderValue>,
    pub etag: Option<HeaderValue>,
    pub content_encoding: Option<String>,
    /// 🧊 Whether this resource varies by `Accept-Encoding`.
    ///
    /// True whenever compression is enabled for this file server, **not only
    /// when this particular response was compressed**. A shared cache that
    /// stores the identity copy without being told this will hand it to a
    /// client that would have received gzip, and vice versa. The header belongs
    /// on both variants for exactly this reason; Day 26 measured that we set it
    /// on neither of the uncompressed ones.
    pub vary_accept_encoding: bool,
    /// 🧭 Whether this resource varies by `Accept`: true on every answer for
    /// a page the server negotiates — the HTML, the Markdown, and the 406 —
    /// because the answer for one path depends on the header, and which
    /// representations exist can change on deploy.
    pub vary_accept: bool,
    /// 🪟 Whether the backend accepts byte-range requests (`Accept-Ranges: bytes`).
    pub accept_ranges: bool,
}

/// Result of [`FileServer::serve_auto`]: either a fully buffered body
/// (small, ranged, or compressed responses) or an open streaming handle
/// (large, complete, uncompressed responses). Splitting the decision at
/// this level means one path resolution + one stat per request — the
/// caller never has to probe-then-fall-back.
pub enum ServedResponse {
    Buffered(ServedFile),
    Stream(StreamingFile),
    /// 🔁 A canonical-URL redirect: directories get a trailing slash and
    /// files lose one, matching Caddy's file_server behavior.
    Redirect(String),
    /// 🧊 `304 Not Modified`: the client's cached copy is current, so no
    /// content goes out, only the validators it should keep using.
    NotModified(NotModified),
    /// 🚫 `412 Precondition Failed`: `If-Match` or `If-Unmodified-Since`
    /// named a version that is no longer current, or `If-None-Match`
    /// matched on a method other than `GET` or `HEAD`.
    PreconditionFailed,
    /// 🚫 `405 Method Not Allowed`: the file exists, and the method is
    /// neither `GET` nor `HEAD`. The caller sends `Allow: GET, HEAD`.
    MethodNotAllowed,
    /// 🚫 `406 Not Acceptable`: the path is a page, the client refused the
    /// HTML, and no negotiated representation exists to stand in. The caller
    /// answers with [`NOT_ACCEPTABLE_BODY`] and `Vary: Accept`.
    NotAcceptable,
}

impl ServedResponse {
    /// 🧭 Marks the answer as varying by `Accept`. Called once, on the single
    /// response a negotiated page produces — which is why the flag can be set
    /// here rather than threaded into every constructor inside the server.
    pub(crate) fn with_vary_accept(self, vary: bool) -> Self {
        if !vary {
            return self;
        }
        match self {
            Self::Buffered(mut file) => {
                file.vary_accept = true;
                Self::Buffered(file)
            }
            Self::Stream(mut stream) => {
                stream.vary_accept = true;
                Self::Stream(stream)
            }
            Self::NotModified(mut not_modified) => {
                not_modified.vary_accept = true;
                Self::NotModified(not_modified)
            }
            other => other,
        }
    }
}

/// 🚫 The body a `406` carries: the page exists, and no representation of it
/// matches the request's `Accept`.
pub const NOT_ACCEPTABLE_BODY: &str = "not acceptable: no representation matches Accept\n";

/// 🧊 The header fields a `304` carries (RFC 9110 §15.4.5): the ones a `200`
/// would have sent that let a cache refresh the copy it holds. No
/// `Content-Length`, `Content-Type`, or `Content-Encoding`: there is no
/// content, and a stale length on a bodiless response is how HTTP/1.1
/// connections get desynchronised.
pub struct NotModified {
    /// 🏷️ The tag of the representation the client would have received.
    pub etag: Option<HeaderValue>,
    pub last_modified: Option<HeaderValue>,
    /// 🧊 Same meaning as [`ServedFile::vary_accept_encoding`]; a cache keys
    /// the refreshed entry on it.
    pub vary_accept_encoding: bool,
    /// 🧭 Same meaning as [`ServedFile::vary_accept`].
    pub vary_accept: bool,
}

impl FileServer {
    /// 🧮 Creates route-local caches backed by the process-wide admission
    /// budgets, whose sizes come from [`CacheBudgets`] (#33).
    pub fn new(config: FileServerConfig) -> Self {
        static COMPRESSED: std::sync::LazyLock<Arc<Budget>> =
            std::sync::LazyLock::new(|| Budget::new(budget::cache_budgets().compressed_bytes));
        static CONTENT: std::sync::LazyLock<Arc<Budget>> =
            std::sync::LazyLock::new(|| Budget::new(budget::cache_budgets().content_bytes));
        static METADATA: std::sync::LazyLock<Arc<Budget>> =
            std::sync::LazyLock::new(|| Budget::new(budget::cache_budgets().metadata_entries));
        Self {
            encode_policy: pingclair_core::encoding::EncodePolicy::compile(
                &config.encode,
                &config.gzip_types,
            ),
            config,
            meta_budget: METADATA.clone(),
            meta_cache: std::sync::RwLock::new(HashMap::new()),
            meta_write: Mutex::new(()),
            compress_cache: Mutex::new(BodyCache::new(COMPRESSED.clone())),
            content_cache: Mutex::new(BodyCache::new(CONTENT.clone())),
            in_flight: Mutex::new(HashMap::new()),
        }
    }

    /// Create a file server for a directory
    pub fn serve_dir(root: impl Into<PathBuf>) -> Self {
        Self::new(FileServerConfig {
            root: root.into(),
            ..Default::default()
        })
    }

    /// Enable directory browsing
    pub fn with_browse(mut self, enable: bool) -> Self {
        self.config.browse = enable;
        self
    }
}

#[cfg(test)]
mod subdirective_tests {
    use super::*;

    /// 🙈 The two ways `hide` matches, which upstream distinguishes by whether
    /// the pattern contains a separator.
    #[test]
    fn hide_matches_components_by_name_and_paths_by_prefix() {
        let root = Path::new("/srv");
        let policy = HidePolicy::new(&[".git".to_string(), "/srv/secret".to_string()], root);

        // 🏷️ No separator: any component of that name, at any depth.
        assert!(policy.hides(Path::new("/srv/.git")));
        assert!(policy.hides(Path::new("/srv/a/.git/config")));
        // 🚫 …but not a name that merely starts with it, which is the trap
        // upstream's own comment calls out with "barstool".
        assert!(!policy.hides(Path::new("/srv/.gitignore")));

        // 📁 With a separator: a path prefix.
        assert!(policy.hides(Path::new("/srv/secret/keys.pem")));
        assert!(!policy.hides(Path::new("/srv/public/index.html")));
    }

    /// 🛡️ A case-insensitive filesystem resolves `.GIT` to `.git`; hiding
    /// only the spelling the operator wrote would leave the other served.
    #[test]
    fn hide_matches_case_variants() {
        let policy = HidePolicy::new(
            &[".git".to_string(), "*.env".to_string()],
            Path::new("/srv"),
        );
        assert!(policy.hides(Path::new("/srv/.GIT/HEAD")));
        assert!(policy.hides(Path::new("/srv/.Env")));
        assert!(policy.hides(Path::new("/srv/.git/HEAD")));
        assert!(!policy.hides(Path::new("/srv/INDEX.html")));
        assert!(!policy.hides(Path::new("/srv/app.js")));
    }

    /// 🛡️ The prefix form follows the same rule.
    #[test]
    fn a_prefix_hide_matches_case_variants() {
        let policy = HidePolicy::new(&["/srv/secret".to_string()], Path::new("/srv"));
        assert!(policy.hides(Path::new("/srv/SECRET/keys.pem")));
        assert!(!policy.hides(Path::new("/srv/public/index.html")));
    }

    /// 🛡️ Trailing slashes, `./`, and redundant separators must not bypass a
    /// prefix rule, and sibling names sharing the same string prefix must stay
    /// visible (H-08).
    #[test]
    fn prefix_hide_normalizes_trailing_curdir_and_redundant_separators() {
        let root = Path::new("/srv");
        for pattern in ["secret/", "./secret", "secret//", "a/../secret"] {
            let policy = HidePolicy::new(&[pattern.to_string()], root);
            assert!(policy.hides(Path::new("/srv/secret")), "{pattern}");
            assert!(
                policy.hides(Path::new("/srv/secret/token.txt")),
                "{pattern}"
            );
            assert!(
                policy.hides(Path::new("/srv/SECRET/token.txt")),
                "{pattern}"
            );
            assert!(
                !policy.hides(Path::new("/srv/secret2/token.txt")),
                "{pattern}"
            );
            assert!(
                !policy.hides(Path::new("/srv/secrets/token.txt")),
                "{pattern}"
            );
        }

        let abs_policy = HidePolicy::new(&["/abs/secret/".to_string()], root);
        assert!(abs_policy.hides(Path::new("/abs/secret")));
        assert!(abs_policy.hides(Path::new("/abs/secret/token.txt")));
        assert!(abs_policy.hides(Path::new("/abs/SECRET/token.txt")));
        assert!(!abs_policy.hides(Path::new("/abs/secret2/token.txt")));
        assert!(!abs_policy.hides(Path::new("/abs/secrets/token.txt")));
        assert!(!abs_policy.hides(Path::new("/srv/abs/secret/token.txt")));

        let dot_root = Path::new(".");
        for pattern in ["secret/", "./secret", "secret//"] {
            let policy = HidePolicy::new(&[pattern.to_string()], dot_root);
            assert!(policy.hides(Path::new("secret")), "{pattern}");
            assert!(policy.hides(Path::new("./secret/token.txt")), "{pattern}");
            assert!(policy.hides(Path::new("SECRET/token.txt")), "{pattern}");
            assert!(!policy.hides(Path::new("secret2/token.txt")), "{pattern}");
            assert!(!policy.hides(Path::new("secrets/token.txt")), "{pattern}");
        }

        let all_policy = HidePolicy::new(&["./".to_string()], dot_root);
        assert!(all_policy.hides(Path::new("./token.txt")));
        assert!(all_policy.hides(Path::new("token.txt")));
        assert!(!all_policy.hides(Path::new("../outside.txt")));
        assert!(!all_policy.hides(Path::new("/srv/token.txt")));

        let parent_policy = HidePolicy::new(&["../secret".to_string()], dot_root);
        assert!(parent_policy.hides(Path::new("../secret/token.txt")));
        assert!(!parent_policy.hides(Path::new("../secret2/token.txt")));
    }

    /// 📁 A relative pattern with a separator is resolved against the document
    /// root, so `hide app/private` on a site rooted at `/srv` cannot
    /// accidentally hide `/app/private` on the host.
    #[test]
    fn a_relative_hide_prefix_is_rooted_at_the_document_root() {
        let policy = HidePolicy::new(&["app/private".to_string()], Path::new("/srv"));
        assert!(policy.hides(Path::new("/srv/app/private/notes.txt")));
        assert!(!policy.hides(Path::new("/app/private/notes.txt")));
    }

    /// ⭐ Glob patterns work on components, matching upstream's
    /// `filepath.Match`.
    #[test]
    fn hide_understands_globs() {
        let policy = HidePolicy::new(&["*.env".to_string()], Path::new("/srv"));
        assert!(policy.hides(Path::new("/srv/.production.env")));
        assert!(!policy.hides(Path::new("/srv/env.js")));
    }

    /// 🔤 A filename that is not valid UTF-8 is hidden like any other. The
    /// file server serves such a name byte for byte, so a pattern that could
    /// not see it left `secret\xE9.env` downloadable under `hide *.env`.
    #[cfg(unix)]
    #[test]
    fn hide_matches_names_that_are_not_utf8() {
        use std::os::unix::ffi::OsStrExt as _;

        let policy = HidePolicy::new(&["*.env".to_string()], Path::new("/srv"));
        let latin1 = Path::new(std::ffi::OsStr::from_bytes(b"/srv/secret\xe9.env"));
        let nested = Path::new(std::ffi::OsStr::from_bytes(b"/srv/caf\xe9/a.env"));
        let visible = Path::new(std::ffi::OsStr::from_bytes(b"/srv/caf\xe9.txt"));
        assert_eq!(
            [latin1, nested, visible].map(|path| policy.hides(path)),
            [true, true, false]
        );
    }

    /// 🕳️ Nothing configured must cost nothing and hide nothing — this is the
    /// state almost every request is served in.
    #[test]
    fn an_empty_hide_policy_hides_nothing() {
        let policy = HidePolicy::new(&[], Path::new("/srv"));
        assert!(policy.is_empty());
        assert!(!policy.hides(Path::new("/srv/.git/config")));
    }

    /// 🧨 A pattern that will not compile must not take the server down, and
    /// must not silently look like it is hiding something.
    #[test]
    fn an_unparseable_pattern_is_dropped_rather_than_fatal() {
        let policy = HidePolicy::new(&["[".to_string()], Path::new("/srv"));
        assert!(policy.is_empty(), "a broken pattern was kept as a rule");
    }

    /// 🗜️ Sidecar suffixes are resolved once, and a name this build cannot
    /// read is not silently treated as some other encoding.
    #[test]
    fn precompressed_formats_resolve_to_their_suffixes() {
        assert_eq!(
            PrecompressedFormat::from_name("br").map(|f| f.suffix),
            Some(".br")
        );
        assert_eq!(
            PrecompressedFormat::from_name("zstd").map(|f| f.suffix),
            Some(".zst")
        );
        assert_eq!(
            PrecompressedFormat::from_name("gzip").map(|f| f.suffix),
            Some(".gz")
        );
        assert!(PrecompressedFormat::from_name("lz4").is_none());
    }

    /// 🗜️ Sidecar lookup is off unless asked for.
    ///
    /// This is a deliberate behaviour change: it used to be on, so a stale
    /// `app.js.gz` beside a fresh `app.js` was served in its place — the same
    /// configuration answering with different bytes than upstream would.
    #[test]
    fn sidecar_lookup_is_off_by_default() {
        assert!(FileServerConfig::default().precompressed.is_empty());
        assert!(FileServerConfig::default().canonical_uris);
    }

    /// 🧾 The one constructor both transports use, so a field cannot reach
    /// HTTP/1.1 and miss HTTP/3.
    #[test]
    fn from_handler_resolves_every_option() {
        let config = FileServerConfig::from_handler(
            "/srv",
            &[],
            false,
            None,
            true,
            &["gzip".to_string(), "lz4".to_string()],
            &[".git".to_string()],
            Some(503),
            false,
            &["etag".to_string()],
            &[],
        );

        // 📄 An empty index list falls back to the default document.
        assert_eq!(config.index, vec!["index.html".to_string()]);
        // 🗜️ The unknown name is dropped, the known one kept, order preserved.
        assert_eq!(config.precompressed.len(), 1);
        assert_eq!(config.precompressed[0].suffix, ".gz");
        assert!(config.hide.hides(Path::new("/srv/.git/config")));
        assert_eq!(config.status, Some(503));
        assert!(!config.canonical_uris);
        assert_eq!(config.etag_file_extensions, vec!["etag".to_string()]);
    }
}

#[cfg(test)]
#[path = "range_streaming_tests.rs"]
mod range_streaming_tests;

#[cfg(test)]
#[path = "empty_cache_tests.rs"]
mod empty_cache_tests;
