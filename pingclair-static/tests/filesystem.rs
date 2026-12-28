// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧪 Verifies `FileServer` capability degradation over an async in-memory
//! [`Filesystem`] backend (`FsFuture::Pending`).

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method};
use pingclair_core::config::{FilesystemBackendConfig, Negotiation};
use pingclair_static::{
    AsyncFileReader, FileRequest, FileServer, FileServerConfig, Filesystem, FilesystemRegistry,
    FsDirEntry, FsEntryKind, FsFuture, FsMetadata, FsReadDir, HidePolicy, LocalFilesystem,
    OpenedFile, PrecompressedFormat, ServedResponse,
};
use std::collections::{BTreeMap, HashMap};
use std::io::{Error, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

#[derive(Debug, Clone)]
struct MemEntry {
    kind: FsEntryKind,
    data: Bytes,
    modified: Option<SystemTime>,
    etag: Option<String>,
    supports_ranges: bool,
}

#[derive(Debug)]
struct ChunkedReader {
    data: Bytes,
    offset: usize,
    chunk_cap: usize,
}

impl AsyncFileReader for ChunkedReader {
    fn read_chunk(&mut self, max_bytes: usize) -> FsFuture<'_, std::io::Result<Option<Bytes>>> {
        let offset = self.offset;
        let step = max_bytes.min(self.chunk_cap);
        if offset >= self.data.len() {
            return FsFuture::pending(async { Ok(None) });
        }
        let end = offset.saturating_add(step).min(self.data.len());
        let slice = self.data.slice(offset..end);
        self.offset = end;
        FsFuture::pending(async move { Ok(Some(slice)) })
    }
}

#[derive(Debug)]
struct MemoryFs {
    entries: HashMap<PathBuf, MemEntry>,
    stream_reader: bool,
}

impl MemoryFs {
    fn new(stream_reader: bool) -> Self {
        Self {
            entries: HashMap::new(),
            stream_reader,
        }
    }

    fn insert_dir(&mut self, path: &str) {
        self.entries.insert(
            PathBuf::from(path),
            MemEntry {
                kind: FsEntryKind::Directory,
                data: Bytes::new(),
                modified: None,
                etag: None,
                supports_ranges: false,
            },
        );
    }

    fn insert_file(
        &mut self,
        path: &str,
        data: impl Into<Bytes>,
        modified: Option<SystemTime>,
        etag: Option<&str>,
        supports_ranges: bool,
    ) {
        self.entries.insert(
            PathBuf::from(path),
            MemEntry {
                kind: FsEntryKind::File,
                data: data.into(),
                modified,
                etag: etag.map(str::to_string),
                supports_ranges,
            },
        );
    }
}

impl Filesystem for MemoryFs {
    fn stat<'a>(&'a self, path: &'a Path) -> FsFuture<'a, std::io::Result<FsMetadata>> {
        let entry = self.entries.get(path).cloned();
        FsFuture::pending(async move {
            let Some(entry) = entry else {
                return Err(Error::new(ErrorKind::NotFound, "missing"));
            };
            Ok(FsMetadata {
                kind: entry.kind,
                len: entry.data.len() as u64,
                modified: entry.modified,
                etag: entry.etag,
                supports_ranges: entry.supports_ranges,
            })
        })
    }

    fn open<'a>(
        &'a self,
        path: &'a Path,
        offset: u64,
        length: Option<u64>,
    ) -> FsFuture<'a, std::io::Result<OpenedFile>> {
        let entry = self.entries.get(path).cloned();
        let stream_reader = self.stream_reader;
        FsFuture::pending(async move {
            let Some(entry) = entry else {
                return Err(Error::new(ErrorKind::NotFound, "missing"));
            };
            if entry.kind != FsEntryKind::File {
                return Err(Error::new(ErrorKind::IsADirectory, "is a directory"));
            }
            let start = offset as usize;
            if start > entry.data.len() {
                return Err(Error::new(ErrorKind::UnexpectedEof, "offset past EOF"));
            }
            let end = length
                .map(|len| start.saturating_add(len as usize).min(entry.data.len()))
                .unwrap_or(entry.data.len());
            let slice = entry.data.slice(start..end);
            if stream_reader {
                Ok(OpenedFile::Reader(Box::new(ChunkedReader {
                    data: slice,
                    offset: 0,
                    chunk_cap: 16 * 1024,
                })))
            } else {
                Ok(OpenedFile::Bytes(slice))
            }
        })
    }

    fn read_dir<'a>(&'a self, path: &'a Path) -> FsFuture<'a, std::io::Result<FsReadDir>> {
        let target = path.to_path_buf();
        let mut children: Vec<std::io::Result<FsDirEntry>> = self
            .entries
            .iter()
            .filter_map(|(entry_path, entry)| {
                let parent = entry_path.parent()?;
                if parent != target {
                    return None;
                }
                let name = entry_path.file_name()?.to_os_string();
                Some(Ok(FsDirEntry {
                    name,
                    is_dir: entry.kind == FsEntryKind::Directory,
                }))
            })
            .collect();
        children.sort_by(|a, b| a.as_ref().unwrap().name.cmp(&b.as_ref().unwrap().name));
        FsFuture::pending(async move { Ok(FsReadDir::Entries(children.into_iter())) })
    }
}

#[tokio::test]
async fn async_backend_without_ranges_or_validators_degrades_gracefully() {
    let mut mem = MemoryFs::new(false);
    mem.insert_dir("/site");
    mem.insert_file("/site/plain.txt", "0123456789", None, None, false);

    let fs = FileServer::new(FileServerConfig {
        root: PathBuf::from("/site"),
        compress: false,
        backend: Arc::new(mem),
        ..FileServerConfig::default()
    });

    // Range request is ignored (200 full body) and Accept-Ranges is disabled.
    let mut range_headers = HeaderMap::new();
    range_headers.insert("range", HeaderValue::from_static("bytes=0-3"));
    let ServedResponse::Buffered(file) = fs
        .serve_auto(
            "/plain.txt",
            "/plain.txt",
            FileRequest::new(&Method::GET, &range_headers),
            None,
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected buffered response");
    };
    assert_eq!(file.status, 200);
    assert_eq!(file.content, Bytes::from_static(b"0123456789"));
    assert!(
        file.etag.is_none(),
        "no bogus 0-size ETag when mtime absent"
    );
    assert!(file.last_modified.is_none());
    assert!(!file.accept_ranges);

    // Specific If-Match fails closed (412) without an ETag; wildcard `*` proceeds.
    let mut if_match_specific = HeaderMap::new();
    if_match_specific.insert("if-match", HeaderValue::from_static("\"v1\""));
    assert!(matches!(
        fs.serve_auto(
            "/plain.txt",
            "/plain.txt",
            FileRequest::new(&Method::GET, &if_match_specific),
            None,
        )
        .await
        .unwrap(),
        Some(ServedResponse::PreconditionFailed)
    ));

    let mut if_match_star = HeaderMap::new();
    if_match_star.insert("if-match", HeaderValue::from_static("*"));
    assert!(matches!(
        fs.serve_auto(
            "/plain.txt",
            "/plain.txt",
            FileRequest::new(&Method::GET, &if_match_star),
            None,
        )
        .await
        .unwrap(),
        Some(ServedResponse::Buffered(_))
    ));

    // If-None-Match: * yields 304 without inventing an ETag; specific tag serves 200.
    let mut inm_star = HeaderMap::new();
    inm_star.insert("if-none-match", HeaderValue::from_static("*"));
    match fs
        .serve_auto(
            "/plain.txt",
            "/plain.txt",
            FileRequest::new(&Method::GET, &inm_star),
            None,
        )
        .await
        .unwrap()
    {
        Some(ServedResponse::NotModified(nm)) => assert!(nm.etag.is_none()),
        _ => panic!("expected 304 NotModified for If-None-Match: *"),
    }

    let mut inm_specific = HeaderMap::new();
    inm_specific.insert("if-none-match", HeaderValue::from_static("\"v1\""));
    assert!(matches!(
        fs.serve_auto(
            "/plain.txt",
            "/plain.txt",
            FileRequest::new(&Method::GET, &inm_specific),
            None,
        )
        .await
        .unwrap(),
        Some(ServedResponse::Buffered(_))
    ));
}

#[tokio::test]
async fn async_backend_supports_etag_ranges_index_hide_browse_precompressed_negotiate_and_stream() {
    let mut mem = MemoryFs::new(true);
    let large_body: Vec<u8> = (0..(300 * 1024u32)).map(|i| (i % 251) as u8).collect();
    mem.insert_dir("/site");
    mem.insert_dir("/site/docs");
    mem.insert_dir("/site/list");
    mem.insert_file(
        "/site/docs/index.html",
        "<h1>docs</h1>",
        None,
        Some("doc-1"),
        true,
    );
    mem.insert_file("/site/docs/index.md", "# docs", None, Some("md-1"), true);
    mem.insert_file("/site/list/visible.txt", "ok", None, None, false);
    mem.insert_file("/site/list/.secret", "hidden", None, None, false);
    mem.insert_file("/site/app.js", "console.log(1)", None, Some("js-1"), true);
    mem.insert_file(
        "/site/app.js.gz",
        b"gz-bytes".as_slice(),
        None,
        Some("gz-1"),
        true,
    );
    mem.insert_file(
        "/site/big.bin",
        large_body.clone(),
        None,
        Some("big-1"),
        true,
    );

    let fs = FileServer::new(FileServerConfig {
        root: PathBuf::from("/site"),
        index: vec!["index.html".to_string()],
        browse: true,
        compress: false,
        precompressed: vec![PrecompressedFormat::from_name("gzip").unwrap()],
        hide: HidePolicy::new(&[".secret".to_string()], Path::new("/site")),
        negotiate: vec![Negotiation::Markdown],
        backend: Arc::new(mem),
        ..FileServerConfig::default()
    });

    // Backend ETag answers If-None-Match with 304.
    let mut inm = HeaderMap::new();
    inm.insert("if-none-match", HeaderValue::from_static("\"doc-1\""));
    match fs
        .serve_auto(
            "/docs/",
            "/docs/",
            FileRequest::new(&Method::GET, &inm),
            None,
        )
        .await
        .unwrap()
    {
        Some(ServedResponse::NotModified(nm)) => {
            assert_eq!(nm.etag.as_ref().unwrap().to_str().unwrap(), "\"doc-1\"");
        }
        _ => panic!("expected 304 for matching backend ETag"),
    }

    // Negotiate markdown twin.
    let mut accept_md = HeaderMap::new();
    accept_md.insert("accept", HeaderValue::from_static("text/markdown"));
    let ServedResponse::Buffered(md) = fs
        .serve_auto(
            "/docs/",
            "/docs/",
            FileRequest::new(&Method::GET, &accept_md),
            None,
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected negotiated markdown");
    };
    assert_eq!(md.content, Bytes::from_static(b"# docs"));
    assert!(md.vary_accept);

    // Precompressed sidecar.
    let empty_headers = HeaderMap::new();
    let ServedResponse::Buffered(gz) = fs
        .serve_auto(
            "/app.js",
            "/app.js",
            FileRequest::new(&Method::GET, &empty_headers),
            Some("gzip"),
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected precompressed gzip");
    };
    assert_eq!(gz.content_encoding.as_deref(), Some("gzip"));
    assert_eq!(gz.content, Bytes::from_static(b"gz-bytes"));
    assert_eq!(
        gz.etag.as_ref().unwrap().to_str().unwrap(),
        "\"gz-1-sidecar-gzip\""
    );

    // Directory browse respects hide rules and backend range capability.
    let ServedResponse::Buffered(listing) = fs
        .serve_auto(
            "/list/",
            "/list/",
            FileRequest::new(&Method::GET, &empty_headers),
            None,
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected browse listing");
    };
    let html = String::from_utf8(listing.content.to_vec()).unwrap();
    assert!(html.contains("visible.txt"), "{html}");
    assert!(!html.contains(".secret"), "{html}");
    assert!(!listing.accept_ranges);

    // Large file streams through AsyncFileReader with Range + If-Range.
    let mut range = HeaderMap::new();
    range.insert("range", HeaderValue::from_static("bytes=100-299999"));
    range.insert("if-range", HeaderValue::from_static("\"big-1\""));
    let ServedResponse::Stream(mut stream) = fs
        .serve_auto(
            "/big.bin",
            "/big.bin",
            FileRequest::new(&Method::GET, &range),
            None,
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected streaming range response");
    };
    assert_eq!(stream.status, 206);
    assert!(stream.accept_ranges);
    let mut got = Vec::new();
    while let Some(chunk) = stream.read_chunk().await.unwrap() {
        got.extend_from_slice(&chunk);
    }
    assert_eq!(got, &large_body[100..300_000]);
}

#[tokio::test]
async fn local_filesystem_with_base_confines_paths_and_registry_validates_config() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path().join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(base.path().join("secret.txt"), b"secret").unwrap();
    std::fs::write(root.join("ok.txt"), b"ok").unwrap();

    let backend = LocalFilesystem::with_base(&root);
    assert!(backend.stat(Path::new("/ok.txt")).await.unwrap().is_file());
    assert!(backend.stat(Path::new("/../secret.txt")).await.is_err());

    let mut configs = BTreeMap::new();
    configs.insert(
        "assets".to_string(),
        FilesystemBackendConfig {
            module: "local".to_string(),
            arguments: vec![root.to_string_lossy().into_owned()],
            options: BTreeMap::new(),
        },
    );
    let registry = FilesystemRegistry::from_config(&configs).expect("valid local config");
    assert!(registry.get("assets").is_some());

    let mut bad = BTreeMap::new();
    bad.insert(
        "remote".to_string(),
        FilesystemBackendConfig {
            module: "unknown_mod".to_string(),
            arguments: Vec::new(),
            options: BTreeMap::new(),
        },
    );
    let err = FilesystemRegistry::from_config(&bad).unwrap_err();
    assert!(
        err.contains("unknown_mod") && err.contains("local"),
        "{err}"
    );
}

#[tokio::test]
async fn same_second_same_size_etag_change_invalidates_cache() {
    let mtime = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    let mut mem = MemoryFs::new(false);
    mem.insert_dir("/site");
    mem.insert_file("/site/data.txt", "aaaa", Some(mtime), Some("v1"), true);

    let fs_v1 = FileServer::new(FileServerConfig {
        root: PathBuf::from("/site"),
        compress: false,
        backend: Arc::new(mem),
        ..FileServerConfig::default()
    });
    let empty = HeaderMap::new();
    let ServedResponse::Buffered(first) = fs_v1
        .serve_auto(
            "/data.txt",
            "/data.txt",
            FileRequest::new(&Method::GET, &empty),
            None,
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected buffered v1");
    };
    assert_eq!(first.content, Bytes::from_static(b"aaaa"));
    assert_eq!(first.etag.as_ref().unwrap().to_str().unwrap(), "\"v1\"");

    // Simulate a same-second, same-size overwrite on a mutable backend by
    // wrapping an interior-mutable MemoryFs.
    #[derive(Debug)]
    struct MutableFs(std::sync::Mutex<MemoryFs>);
    impl Filesystem for MutableFs {
        fn stat<'a>(&'a self, path: &'a Path) -> FsFuture<'a, std::io::Result<FsMetadata>> {
            let entry = self.0.lock().unwrap().entries.get(path).cloned();
            FsFuture::pending(async move {
                let entry = entry.ok_or_else(|| Error::new(ErrorKind::NotFound, "missing"))?;
                Ok(FsMetadata {
                    kind: entry.kind,
                    len: entry.data.len() as u64,
                    modified: entry.modified,
                    etag: entry.etag,
                    supports_ranges: entry.supports_ranges,
                })
            })
        }
        fn open<'a>(
            &'a self,
            path: &'a Path,
            offset: u64,
            length: Option<u64>,
        ) -> FsFuture<'a, std::io::Result<OpenedFile>> {
            let entry = self.0.lock().unwrap().entries.get(path).cloned();
            FsFuture::pending(async move {
                let entry = entry.ok_or_else(|| Error::new(ErrorKind::NotFound, "missing"))?;
                let start = offset as usize;
                let end = length
                    .map(|len| start.saturating_add(len as usize).min(entry.data.len()))
                    .unwrap_or(entry.data.len());
                Ok(OpenedFile::Bytes(entry.data.slice(start..end)))
            })
        }
        fn read_dir<'a>(&'a self, _path: &'a Path) -> FsFuture<'a, std::io::Result<FsReadDir>> {
            FsFuture::pending(async { Ok(FsReadDir::Entries(Vec::new().into_iter())) })
        }
    }

    let mut inner = MemoryFs::new(false);
    inner.insert_dir("/site");
    inner.insert_file("/site/data.txt", "aaaa", Some(mtime), Some("v1"), true);
    let shared = Arc::new(MutableFs(std::sync::Mutex::new(inner)));
    let fs = FileServer::new(FileServerConfig {
        root: PathBuf::from("/site"),
        compress: false,
        backend: Arc::clone(&shared) as Arc<dyn Filesystem>,
        ..FileServerConfig::default()
    });
    let ServedResponse::Buffered(r1) = fs
        .serve_auto(
            "/data.txt",
            "/data.txt",
            FileRequest::new(&Method::GET, &empty),
            None,
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected buffered r1");
    };
    assert_eq!(r1.content, Bytes::from_static(b"aaaa"));

    // Overwrite with identical size and mtime, distinct ETag.
    shared
        .0
        .lock()
        .unwrap()
        .insert_file("/site/data.txt", "bbbb", Some(mtime), Some("v2"), true);
    let ServedResponse::Buffered(r2) = fs
        .serve_auto(
            "/data.txt",
            "/data.txt",
            FileRequest::new(&Method::GET, &empty),
            None,
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected buffered r2");
    };
    assert_eq!(r2.content, Bytes::from_static(b"bbbb"));
    assert_eq!(r2.etag.as_ref().unwrap().to_str().unwrap(), "\"v2\"");
}

#[tokio::test]
async fn oversized_async_reader_chunk_fails_with_invalid_data() {
    #[derive(Debug)]
    struct OversizedReader;
    impl AsyncFileReader for OversizedReader {
        fn read_chunk(&mut self, max_bytes: usize) -> FsFuture<'_, std::io::Result<Option<Bytes>>> {
            FsFuture::ready(Ok(Some(Bytes::from(vec![b'x'; max_bytes + 1]))))
        }
    }

    let err = OpenedFile::Reader(Box::new(OversizedReader))
        .read_exact_bytes(8)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
}
