// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! ☁️ Integration tests for [`S3Filesystem`] over a mock HTTP/1.1 S3 server.

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::{HeaderMap, HeaderValue, Method};
use pingclair_core::config::FilesystemBackendConfig;
use pingclair_s3::{S3Client, S3ClientConfig, S3Credentials};
use pingclair_static::{
    FileRequest, FileServer, FileServerConfig, Filesystem, FsEntryKind, HidePolicy,
    PrecompressedFormat, S3Filesystem, ServedResponse,
};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone)]
struct MockObject {
    body: Vec<u8>,
    etag: Option<String>,
    last_modified: Option<String>,
    content_type: Option<String>,
    truncate_after: Option<usize>,
    ignore_range: bool,
    omit_content_length_on_head: bool,
}

impl MockObject {
    fn plain(body: impl Into<Vec<u8>>) -> Self {
        Self {
            body: body.into(),
            etag: Some("\"etag-default\"".to_string()),
            last_modified: Some("Wed, 21 Oct 2015 07:28:00 GMT".to_string()),
            content_type: None,
            truncate_after: None,
            ignore_range: false,
            omit_content_length_on_head: false,
        }
    }
}

#[derive(Clone, Default)]
struct RecordedRequest {
    method: String,
    target: String,
    authorization: Option<String>,
    range: Option<String>,
}

struct MockS3 {
    endpoint: String,
    objects: Arc<Mutex<BTreeMap<String, MockObject>>>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    fail_503: Arc<AtomicBool>,
    page_size: Arc<AtomicUsize>,
}

impl MockS3 {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let objects: Arc<Mutex<BTreeMap<String, MockObject>>> = Default::default();
        let requests: Arc<Mutex<Vec<RecordedRequest>>> = Default::default();
        let fail_503 = Arc::new(AtomicBool::new(false));
        let page_size = Arc::new(AtomicUsize::new(256));

        let objs = Arc::clone(&objects);
        let reqs = Arc::clone(&requests);
        let f503 = Arc::clone(&fail_503);
        let psize = Arc::clone(&page_size);

        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let objs = Arc::clone(&objs);
                let reqs = Arc::clone(&reqs);
                let f503 = Arc::clone(&f503);
                let psize = Arc::clone(&psize);
                tokio::spawn(async move {
                    let _ = handle_conn(stream, objs, reqs, f503, psize).await;
                });
            }
        });

        Self {
            endpoint: format!("http://{addr}"),
            objects,
            requests,
            fail_503,
            page_size,
        }
    }

    fn insert(&self, key: &str, obj: MockObject) {
        self.objects.lock().unwrap().insert(key.to_string(), obj);
    }

    fn filesystem(&self, prefix: &str, timeout: Duration) -> S3Filesystem {
        let client = S3Client::new(S3ClientConfig {
            bucket: "test-bucket".to_string(),
            region: "us-east-1".to_string(),
            endpoint: Some(self.endpoint.clone()),
            use_path_style: Some(true),
            insecure: true,
            ca_root_pem: None,
            timeout,
            credentials: S3Credentials::resolve(Some("AKIAEXAMPLE"), Some("SECRETEXAMPLE"), None)
                .unwrap(),
        })
        .unwrap();
        S3Filesystem::with_client(client, prefix)
    }

    fn file_server(&self, prefix: &str, browse: bool, hide: Vec<String>) -> FileServer {
        let root = PathBuf::from("/");
        FileServer::new(FileServerConfig {
            hide: HidePolicy::new(&hide, &root),
            root,
            backend: Arc::new(self.filesystem(prefix, Duration::from_secs(5))),
            browse,
            precompressed: vec![PrecompressedFormat::from_name("gzip").unwrap()],
            etag_file_extensions: vec!["etag".to_string()],
            ..FileServerConfig::default()
        })
    }
}

async fn handle_conn(
    mut stream: TcpStream,
    objects: Arc<Mutex<BTreeMap<String, MockObject>>>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    fail_503: Arc<AtomicBool>,
    page_size: Arc<AtomicUsize>,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return Ok(());
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();

    let mut authorization = None;
    let mut range = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "authorization" => authorization = Some(v.trim().to_string()),
                "range" => range = Some(v.trim().to_string()),
                _ => {}
            }
        }
    }

    requests.lock().unwrap().push(RecordedRequest {
        method: method.clone(),
        target: target.clone(),
        authorization,
        range: range.clone(),
    });

    if fail_503.load(Ordering::SeqCst) {
        let body = "<Error><Code>SlowDown</Code><Message>busy</Message></Error>";
        let resp = format!(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(resp.as_bytes()).await?;
        return Ok(());
    }

    let (raw_path, raw_query) = target.split_once('?').unwrap_or((&target, ""));
    if method == "GET" && raw_query.contains("list-type=2") {
        return handle_list(
            &mut stream,
            &objects,
            raw_query,
            page_size.load(Ordering::SeqCst),
        )
        .await;
    }

    let key = raw_path
        .strip_prefix("/test-bucket/")
        .unwrap_or("")
        .to_string();
    let maybe_obj = objects.lock().unwrap().get(&key).cloned();
    let Some(obj) = maybe_obj else {
        let body = "<Error><Code>NoSuchKey</Code><Message>missing</Message></Error>";
        let resp = format!(
            "HTTP/1.1 404 Not Found\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(resp.as_bytes()).await?;
        return Ok(());
    };

    let mut headers = String::new();
    if let Some(etag) = &obj.etag {
        headers.push_str(&format!("ETag: {etag}\r\n"));
    }
    if let Some(lm) = &obj.last_modified {
        headers.push_str(&format!("Last-Modified: {lm}\r\n"));
    }
    if let Some(ct) = &obj.content_type {
        headers.push_str(&format!("Content-Type: {ct}\r\n"));
    }

    if method == "HEAD" {
        if !obj.omit_content_length_on_head {
            headers.push_str(&format!("Content-Length: {}\r\n", obj.body.len()));
        }
        let resp = format!("HTTP/1.1 200 OK\r\n{headers}Connection: close\r\n\r\n");
        stream.write_all(resp.as_bytes()).await?;
        return Ok(());
    }

    if let Some(raw_range) = range
        && !obj.ignore_range
    {
        match parse_simple_range(&raw_range, obj.body.len()) {
            Some((start, end)) => {
                let slice = &obj.body[start..=end];
                headers.push_str(&format!(
                    "Content-Range: bytes {start}-{end}/{}\r\n",
                    obj.body.len()
                ));
                headers.push_str(&format!("Content-Length: {}\r\n", slice.len()));
                let resp =
                    format!("HTTP/1.1 206 Partial Content\r\n{headers}Connection: close\r\n\r\n");
                stream.write_all(resp.as_bytes()).await?;
                stream.write_all(slice).await?;
                return Ok(());
            }
            None => {
                let resp = format!(
                    "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    obj.body.len()
                );
                stream.write_all(resp.as_bytes()).await?;
                return Ok(());
            }
        }
    }

    headers.push_str(&format!("Content-Length: {}\r\n", obj.body.len()));
    let resp = format!("HTTP/1.1 200 OK\r\n{headers}Connection: close\r\n\r\n");
    stream.write_all(resp.as_bytes()).await?;
    if let Some(limit) = obj.truncate_after {
        stream
            .write_all(&obj.body[..limit.min(obj.body.len())])
            .await?;
    } else {
        stream.write_all(&obj.body).await?;
    }
    Ok(())
}

async fn handle_list(
    stream: &mut TcpStream,
    objects: &Arc<Mutex<BTreeMap<String, MockObject>>>,
    raw_query: &str,
    default_page_size: usize,
) -> std::io::Result<()> {
    let mut prefix = String::new();
    let mut delimiter = None;
    let mut max_keys = default_page_size;
    let mut start_idx = 0usize;

    for pair in raw_query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let decoded = percent_decode(v);
        match k {
            "prefix" => prefix = decoded,
            "delimiter" => delimiter = Some(decoded),
            "max-keys" => {
                if let Ok(n) = decoded.parse::<usize>() {
                    max_keys = max_keys.min(n.max(1));
                }
            }
            "continuation-token" => {
                if let Ok(n) = decoded.parse::<usize>() {
                    start_idx = n;
                }
            }
            _ => {}
        }
    }

    let mut entries: BTreeMap<String, bool> = BTreeMap::new();
    for key in objects.lock().unwrap().keys() {
        let Some(rel) = key.strip_prefix(&prefix) else {
            continue;
        };
        if let Some(delim) = delimiter.as_deref()
            && let Some(pos) = rel.find(delim)
        {
            let common = format!("{prefix}{}{delim}", &rel[..pos]);
            entries.insert(common, true);
        } else {
            entries.insert(key.clone(), false);
        }
    }

    let all: Vec<(String, bool)> = entries.into_iter().collect();
    let end_idx = (start_idx + max_keys).min(all.len());
    let slice = &all[start_idx.min(all.len())..end_idx];

    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
    );
    for (name, is_dir) in slice {
        if *is_dir {
            xml.push_str(&format!(
                "<CommonPrefixes><Prefix>{name}</Prefix></CommonPrefixes>"
            ));
        } else {
            xml.push_str(&format!("<Contents><Key>{name}</Key></Contents>"));
        }
    }
    if end_idx < all.len() {
        xml.push_str("<IsTruncated>true</IsTruncated>");
        xml.push_str(&format!(
            "<NextContinuationToken>{end_idx}</NextContinuationToken>"
        ));
    } else {
        xml.push_str("<IsTruncated>false</IsTruncated>");
    }
    xml.push_str("</ListBucketResult>");

    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
        xml.len()
    );
    stream.write_all(resp.as_bytes()).await
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_simple_range(raw: &str, len: usize) -> Option<(usize, usize)> {
    let spec = raw.strip_prefix("bytes=")?;
    let (start_s, end_s) = spec.split_once('-')?;
    if len == 0 {
        return None;
    }
    let start: usize = start_s.parse().ok()?;
    if start >= len {
        return None;
    }
    let end = if end_s.is_empty() {
        len - 1
    } else {
        end_s.parse::<usize>().ok()?.min(len - 1)
    };
    if start > end {
        return None;
    }
    Some((start, end))
}

async fn read_all_response_bytes(resp: ServedResponse) -> (u16, Vec<u8>) {
    match resp {
        ServedResponse::Buffered(file) => (file.status, file.content.to_vec()),
        ServedResponse::Stream(mut stream) => {
            let mut out = Vec::new();
            while let Some(chunk) = stream.read_chunk().await.unwrap() {
                out.extend_from_slice(&chunk);
            }
            (stream.status, out)
        }
        ServedResponse::Redirect(loc) => panic!("unexpected redirect to {loc}"),
        ServedResponse::NotModified(_) => panic!("unexpected 304 Not Modified"),
        ServedResponse::PreconditionFailed => panic!("unexpected 412 Precondition Failed"),
        ServedResponse::MethodNotAllowed => panic!("unexpected 405 Method Not Allowed"),
        ServedResponse::NotAcceptable => panic!("unexpected 406 Not Acceptable"),
    }
}

#[tokio::test]
async fn s3_filesystem_serves_buffered_streamed_range_empty_and_sidecars() {
    let s3 = MockS3::start().await;
    s3.insert("site/hello.txt", MockObject::plain(b"hello-s3".to_vec()));
    s3.insert("site/empty.txt", MockObject::plain(Vec::<u8>::new()));
    let large_body: Vec<u8> = (0..(300 * 1024)).map(|i| (i % 251) as u8).collect();
    s3.insert("site/large.bin", MockObject::plain(large_body.clone()));

    let mut gz_encoder = GzEncoder::new(Vec::new(), Compression::default());
    gz_encoder.write_all(b"compressed-source-text").unwrap();
    let gz_bytes = gz_encoder.finish().unwrap();
    s3.insert(
        "site/asset.txt",
        MockObject {
            body: b"compressed-source-text".to_vec(),
            etag: Some("\"asset-etag\"".to_string()),
            last_modified: Some("Wed, 21 Oct 2015 07:28:00 GMT".to_string()),
            content_type: Some("text/plain".to_string()),
            truncate_after: None,
            ignore_range: false,
            omit_content_length_on_head: false,
        },
    );
    s3.insert(
        "site/asset.txt.gz",
        MockObject {
            body: gz_bytes.clone(),
            etag: Some("\"asset-gz-etag\"".to_string()),
            last_modified: Some("Wed, 21 Oct 2015 07:28:00 GMT".to_string()),
            content_type: Some("text/plain".to_string()),
            truncate_after: None,
            ignore_range: false,
            omit_content_length_on_head: false,
        },
    );
    s3.insert(
        "site/sidecar.txt",
        MockObject {
            body: b"with-etag-sidecar".to_vec(),
            etag: None,
            last_modified: Some("Wed, 21 Oct 2015 07:28:00 GMT".to_string()),
            content_type: Some("text/plain".to_string()),
            truncate_after: None,
            ignore_range: false,
            omit_content_length_on_head: false,
        },
    );
    s3.insert(
        "site/sidecar.txt.etag",
        MockObject::plain(b"\"custom-sidecar-tag\"\n".to_vec()),
    );

    let server = s3.file_server("site", true, vec!["*.secret".to_string()]);
    let empty_headers = HeaderMap::new();

    // Small buffered object
    let resp = server
        .serve_auto(
            "/hello.txt",
            "/hello.txt",
            FileRequest::new(&Method::GET, &empty_headers),
            None,
        )
        .await
        .unwrap()
        .unwrap();
    let ServedResponse::Buffered(file) = resp else {
        panic!("expected buffered response for small object");
    };
    assert_eq!(file.status, 200);
    assert_eq!(file.content, Bytes::from_static(b"hello-s3"));
    assert_eq!(
        file.etag.as_ref().and_then(|v| v.to_str().ok()),
        Some("\"etag-default\"")
    );
    assert!(file.last_modified.is_some());

    // Streamed >300 KiB object
    let resp = server
        .serve_auto(
            "/large.bin",
            "/large.bin",
            FileRequest::new(&Method::GET, &empty_headers),
            None,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(resp, ServedResponse::Stream(_)));
    let (status, streamed) = read_all_response_bytes(resp).await;
    assert_eq!(status, 200);
    assert_eq!(streamed, large_body);

    // Byte range with matching If-Range
    let mut range_headers = HeaderMap::new();
    range_headers.insert("range", HeaderValue::from_static("bytes=10-19"));
    range_headers.insert("if-range", HeaderValue::from_static("\"etag-default\""));
    let resp = server
        .serve_auto(
            "/large.bin",
            "/large.bin",
            FileRequest::new(&Method::GET, &range_headers),
            None,
        )
        .await
        .unwrap()
        .unwrap();
    let (status, slice) = read_all_response_bytes(resp).await;
    assert_eq!(status, 206);
    assert_eq!(slice, &large_body[10..=19]);

    // Verify SigV4 Authorization header signed the Range header
    let recorded = s3.requests.lock().unwrap().clone();
    assert!(recorded.iter().any(|r| {
        r.range.as_deref() == Some("bytes=10-19")
            && r.authorization
                .as_deref()
                .is_some_and(|a| a.starts_with("AWS4-HMAC-SHA256") && a.contains("range"))
    }));

    // Empty 0-byte object
    let resp = server
        .serve_auto(
            "/empty.txt",
            "/empty.txt",
            FileRequest::new(&Method::GET, &empty_headers),
            None,
        )
        .await
        .unwrap()
        .unwrap();
    let (status, empty) = read_all_response_bytes(resp).await;
    assert_eq!(status, 200);
    assert!(empty.is_empty());

    // Precompressed `.gz` sidecar
    let resp = server
        .serve_auto(
            "/asset.txt",
            "/asset.txt",
            FileRequest::new(&Method::GET, &empty_headers),
            Some("gzip"),
        )
        .await
        .unwrap()
        .unwrap();
    let ServedResponse::Buffered(gz_file) = resp else {
        panic!("expected buffered gzip sidecar");
    };
    assert_eq!(gz_file.content_encoding.as_deref(), Some("gzip"));
    assert_eq!(gz_file.content.as_ref(), gz_bytes.as_slice());

    // `.etag` sidecar
    let resp = server
        .serve_auto(
            "/sidecar.txt",
            "/sidecar.txt",
            FileRequest::new(&Method::GET, &empty_headers),
            None,
        )
        .await
        .unwrap()
        .unwrap();
    let ServedResponse::Buffered(sidecar_file) = resp else {
        panic!("expected buffered sidecar file");
    };
    assert_eq!(
        sidecar_file.etag.as_ref().and_then(|v| v.to_str().ok()),
        Some("\"custom-sidecar-tag\"")
    );
}

#[tokio::test]
async fn s3_filesystem_virtual_dirs_browse_pagination_hide_and_confinement() {
    let s3 = MockS3::start().await;
    s3.page_size.store(1, Ordering::SeqCst);
    s3.insert(
        "site/docs/index.html",
        MockObject::plain(b"<h1>docs</h1>".to_vec()),
    );
    s3.insert("site/list/a.txt", MockObject::plain(b"a".to_vec()));
    s3.insert("site/list/b.txt", MockObject::plain(b"b".to_vec()));
    s3.insert("site/list/sub/c.txt", MockObject::plain(b"c".to_vec()));
    s3.insert(
        "site/list/hidden.secret",
        MockObject::plain(b"shh".to_vec()),
    );

    let server = s3.file_server("site", true, vec!["*.secret".to_string()]);
    let empty_headers = HeaderMap::new();

    // Canonical 308 redirect for virtual directory without trailing slash
    let resp = server
        .serve_auto(
            "/docs",
            "/docs",
            FileRequest::new(&Method::GET, &empty_headers),
            None,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(resp, ServedResponse::Redirect(loc) if loc == "/docs/"));

    // Index file under virtual directory
    let resp = server
        .serve_auto(
            "/docs/",
            "/docs/",
            FileRequest::new(&Method::GET, &empty_headers),
            None,
        )
        .await
        .unwrap()
        .unwrap();
    let (status, body) = read_all_response_bytes(resp).await;
    assert_eq!(status, 200);
    assert_eq!(body, b"<h1>docs</h1>");

    // Browse listing across paginated CommonPrefixes + keys with hide applied
    let resp = server
        .serve_auto(
            "/list/",
            "/list/",
            FileRequest::new(&Method::GET, &empty_headers),
            None,
        )
        .await
        .unwrap()
        .unwrap();
    let (status, html_bytes) = read_all_response_bytes(resp).await;
    let html = String::from_utf8_lossy(&html_bytes);
    assert_eq!(status, 200);
    assert!(html.contains("a.txt"), "missing a.txt in {html}");
    assert!(html.contains("b.txt"), "missing b.txt in {html}");
    assert!(html.contains("sub/"), "missing sub/ in {html}");
    assert!(
        !html.contains("hidden.secret"),
        "leaked hidden file in {html}"
    );

    // Hidden object and traversal attempts return None
    assert!(
        server
            .serve_auto(
                "/list/hidden.secret",
                "/list/hidden.secret",
                FileRequest::new(&Method::GET, &empty_headers),
                None,
            )
            .await
            .unwrap()
            .is_none()
    );
    let fs = s3.filesystem("site", Duration::from_secs(5));
    for bad in ["/../other.txt", "/foo\\bar", "/foo\0bar"] {
        let err = fs.stat(Path::new(bad)).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound, "path {bad:?}");
    }
    let meta = fs.stat(Path::new("/list")).await.unwrap();
    assert_eq!(meta.kind, FsEntryKind::Directory);
}

#[tokio::test]
async fn s3_filesystem_fails_closed_on_503_truncation_ignored_range_and_missing_cl() {
    let s3 = MockS3::start().await;
    s3.insert(
        "site/truncated.bin",
        MockObject {
            body: vec![7u8; 300 * 1024],
            truncate_after: Some(64 * 1024),
            ..MockObject::plain(Vec::new())
        },
    );
    s3.insert(
        "site/ignore_range.bin",
        MockObject {
            body: vec![9u8; 1024],
            ignore_range: true,
            ..MockObject::plain(Vec::new())
        },
    );
    s3.insert(
        "site/no_cl.bin",
        MockObject {
            body: b"abc".to_vec(),
            omit_content_length_on_head: true,
            ..MockObject::plain(Vec::new())
        },
    );

    let fs = s3.filesystem("site", Duration::from_secs(5));

    // Truncated stream must error with UnexpectedEof
    let opened = fs.open(Path::new("/truncated.bin"), 0, None).await.unwrap();
    let pingclair_static::OpenedFile::Reader(mut reader) = opened else {
        panic!("expected reader");
    };
    let mut read_err = None;
    loop {
        match reader.read_chunk(32 * 1024).await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(err) => {
                read_err = Some(err);
                break;
            }
        }
    }
    assert_eq!(
        read_err.expect("expected truncation error").kind(),
        std::io::ErrorKind::UnexpectedEof
    );

    // Endpoint returning 200 OK for a byte range request must fail closed
    assert!(
        fs.open(Path::new("/ignore_range.bin"), 10, Some(20))
            .await
            .is_err()
    );

    // HEAD omitting Content-Length must fail closed
    assert!(fs.stat(Path::new("/no_cl.bin")).await.is_err());

    // Remote 503 must propagate as Err from serve_auto, never Ok(None)
    s3.fail_503.store(true, Ordering::SeqCst);
    let server = s3.file_server("site", false, vec![]);
    let err = server
        .serve_auto(
            "/hello.txt",
            "/hello.txt",
            FileRequest::new(&Method::GET, &HeaderMap::new()),
            None,
        )
        .await;
    assert!(err.is_err(), "expected 503 to propagate as Err");
}

#[test]
fn s3_filesystem_and_config_debug_redact_credentials() {
    let mut options = BTreeMap::new();
    options.insert("bucket".to_string(), vec!["my-bucket".to_string()]);
    options.insert(
        "access_id".to_string(),
        vec!["SUPER_SECRET_ACCESS_ID".to_string()],
    );
    options.insert(
        "secret_key".to_string(),
        vec!["SUPER_SECRET_KEY_VALUE".to_string()],
    );
    let cfg = FilesystemBackendConfig {
        module: "s3".to_string(),
        arguments: vec![],
        options,
    };
    let cfg_dbg = format!("{cfg:?}");
    assert!(!cfg_dbg.contains("SUPER_SECRET_ACCESS_ID"), "{cfg_dbg}");
    assert!(!cfg_dbg.contains("SUPER_SECRET_KEY_VALUE"), "{cfg_dbg}");
    assert!(cfg_dbg.contains("my-bucket"), "{cfg_dbg}");

    let client = S3Client::new(S3ClientConfig {
        bucket: "my-bucket".to_string(),
        region: "us-east-1".to_string(),
        endpoint: Some("http://127.0.0.1:9000".to_string()),
        use_path_style: Some(true),
        insecure: true,
        ca_root_pem: None,
        timeout: Duration::from_secs(5),
        credentials: S3Credentials::resolve(
            Some("SUPER_SECRET_ACCESS_ID"),
            Some("SUPER_SECRET_KEY_VALUE"),
            Some("SUPER_SECRET_SESSION"),
        )
        .unwrap(),
    })
    .unwrap();
    let fs = S3Filesystem::with_client(client, "prefix");
    let fs_dbg = format!("{fs:?}");
    assert!(!fs_dbg.contains("SUPER_SECRET_ACCESS_ID"), "{fs_dbg}");
    assert!(!fs_dbg.contains("SUPER_SECRET_KEY_VALUE"), "{fs_dbg}");
    assert!(!fs_dbg.contains("SUPER_SECRET_SESSION"), "{fs_dbg}");
}

/// 🤐 Counts non-listing S3 `GET` object requests recorded since the last clear.
fn count_object_gets(s3: &MockS3) -> usize {
    s3.requests
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.method == "GET" && !r.target.contains("list-type=2"))
        .count()
}

/// 🤐 Verifies that client `HEAD` requests resolve headers from S3 metadata
/// without ever issuing an object `GET`, while `GET` still returns full bodies
/// and matching headers.
#[tokio::test]
async fn s3_filesystem_head_never_issues_get_object_requests() {
    let s3 = MockS3::start().await;
    let last_modified = "Wed, 21 Oct 2015 07:28:00 GMT";
    let small_body = b"hello-s3-head-test".to_vec();
    let large_body: Vec<u8> = (0..(300 * 1024)).map(|i| (i % 251) as u8).collect();
    let compressible_body = vec![b'a'; 4096];

    let mut small_gz_encoder = GzEncoder::new(Vec::new(), Compression::default());
    small_gz_encoder.write_all(b"sidecar-small-body").unwrap();
    let small_gz_bytes = small_gz_encoder.finish().unwrap();

    let mut large_gz_encoder = GzEncoder::new(Vec::new(), Compression::default());
    large_gz_encoder.write_all(&large_body).unwrap();
    // Pad the sidecar past the 256 KiB streaming threshold so HEAD covers streaming sidecars too.
    let mut big_gz_bytes = large_gz_encoder.finish().unwrap();
    big_gz_bytes.resize(300 * 1024, 0);

    s3.insert(
        "site/hello.txt",
        MockObject {
            body: small_body.clone(),
            etag: Some("\"hello-etag\"".to_string()),
            last_modified: Some(last_modified.to_string()),
            ..MockObject::plain(Vec::new())
        },
    );
    s3.insert(
        "site/large.bin",
        MockObject {
            body: large_body.clone(),
            etag: Some("\"large-etag\"".to_string()),
            last_modified: Some(last_modified.to_string()),
            ..MockObject::plain(Vec::new())
        },
    );
    s3.insert(
        "site/asset.txt",
        MockObject {
            body: b"sidecar-small-body".to_vec(),
            etag: Some("\"asset-etag\"".to_string()),
            last_modified: Some(last_modified.to_string()),
            ..MockObject::plain(Vec::new())
        },
    );
    s3.insert(
        "site/asset.txt.gz",
        MockObject {
            body: small_gz_bytes.clone(),
            etag: Some("\"asset-gz-etag\"".to_string()),
            last_modified: Some(last_modified.to_string()),
            ..MockObject::plain(Vec::new())
        },
    );
    s3.insert(
        "site/big-asset.bin",
        MockObject {
            body: b"placeholder".to_vec(),
            etag: Some("\"big-asset-etag\"".to_string()),
            last_modified: Some(last_modified.to_string()),
            ..MockObject::plain(Vec::new())
        },
    );
    s3.insert(
        "site/big-asset.bin.gz",
        MockObject {
            body: big_gz_bytes.clone(),
            etag: Some("\"big-asset-gz-etag\"".to_string()),
            last_modified: Some(last_modified.to_string()),
            ..MockObject::plain(Vec::new())
        },
    );
    s3.insert(
        "site/compress.txt",
        MockObject {
            body: compressible_body.clone(),
            etag: Some("\"compress-etag\"".to_string()),
            last_modified: Some(last_modified.to_string()),
            ..MockObject::plain(Vec::new())
        },
    );

    let root = PathBuf::from("/");
    let server = FileServer::new(FileServerConfig {
        hide: HidePolicy::new(&["*.secret".to_string()], &root),
        root,
        backend: Arc::new(s3.filesystem("site", Duration::from_secs(5))),
        compress: true,
        precompressed: vec![PrecompressedFormat::from_name("gzip").unwrap()],
        etag_file_extensions: Vec::new(),
        ..FileServerConfig::default()
    });
    s3.insert(
        "site/hidden.secret",
        MockObject::plain(b"top-secret".to_vec()),
    );
    let empty_headers = HeaderMap::new();

    // Small buffered object: HEAD must emit complete headers with zero object GETs.
    s3.requests.lock().unwrap().clear();
    let ServedResponse::Buffered(head_small) = server
        .serve_auto(
            "/hello.txt",
            "/hello.txt",
            FileRequest::new(&Method::HEAD, &empty_headers),
            None,
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected buffered HEAD response for small object");
    };
    assert_eq!(count_object_gets(&s3), 0);
    assert_eq!(head_small.status, 200);
    assert!(head_small.content.is_empty());
    assert_eq!(
        head_small.content_length,
        HeaderValue::from(small_body.len() as u64)
    );
    assert_eq!(
        head_small.content_type,
        HeaderValue::from_static("text/plain; charset=utf-8")
    );
    assert_eq!(
        head_small.etag,
        Some(HeaderValue::from_static("\"hello-etag\""))
    );
    assert_eq!(
        head_small.last_modified,
        Some(HeaderValue::from_static(last_modified))
    );
    assert!(head_small.accept_ranges);

    // Control GET on small object still returns the full body and matching headers.
    let ServedResponse::Buffered(get_small) = server
        .serve_auto(
            "/hello.txt",
            "/hello.txt",
            FileRequest::new(&Method::GET, &empty_headers),
            None,
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected buffered GET response for small object");
    };
    assert_eq!(get_small.status, head_small.status);
    assert_eq!(get_small.content.as_ref(), small_body.as_slice());
    assert_eq!(get_small.content_length, head_small.content_length);
    assert_eq!(get_small.content_type, head_small.content_type);
    assert_eq!(get_small.etag, head_small.etag);
    assert_eq!(get_small.last_modified, head_small.last_modified);

    // Large streaming-sized object: HEAD must not call open_stream_window / GET.
    s3.requests.lock().unwrap().clear();
    let ServedResponse::Buffered(head_large) = server
        .serve_auto(
            "/large.bin",
            "/large.bin",
            FileRequest::new(&Method::HEAD, &empty_headers),
            None,
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected buffered header-only HEAD response for large object");
    };
    assert_eq!(count_object_gets(&s3), 0);
    assert_eq!(head_large.status, 200);
    assert!(head_large.content.is_empty());
    assert_eq!(
        head_large.content_length,
        HeaderValue::from(large_body.len() as u64)
    );
    assert_eq!(
        head_large.etag,
        Some(HeaderValue::from_static("\"large-etag\""))
    );

    // Range HEAD (206) must return Content-Range and window Content-Length with zero object GETs.
    let mut range_headers = HeaderMap::new();
    range_headers.insert("range", HeaderValue::from_static("bytes=10-19"));
    range_headers.insert("if-range", HeaderValue::from_static("\"large-etag\""));
    s3.requests.lock().unwrap().clear();
    let ServedResponse::Buffered(head_range) = server
        .serve_auto(
            "/large.bin",
            "/large.bin",
            FileRequest::new(&Method::HEAD, &range_headers),
            None,
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected buffered HEAD response for Range request");
    };
    assert_eq!(count_object_gets(&s3), 0);
    assert_eq!(head_range.status, 206);
    assert!(head_range.content.is_empty());
    assert_eq!(head_range.content_length, HeaderValue::from(10u64));
    assert_eq!(
        head_range.content_range.as_deref(),
        Some("bytes 10-19/307200")
    );
    assert_eq!(
        head_range.etag,
        Some(HeaderValue::from_static("\"large-etag\""))
    );

    // Control Range GET still returns the requested bytes.
    let resp = server
        .serve_auto(
            "/large.bin",
            "/large.bin",
            FileRequest::new(&Method::GET, &range_headers),
            None,
        )
        .await
        .unwrap()
        .unwrap();
    let (status, range_bytes) = read_all_response_bytes(resp).await;
    assert_eq!(status, 206);
    assert_eq!(range_bytes, &large_body[10..=19]);

    // Unsatisfiable Range HEAD (416) must not issue any object GET.
    let mut bad_range_headers = HeaderMap::new();
    bad_range_headers.insert("range", HeaderValue::from_static("bytes=9999-"));
    s3.requests.lock().unwrap().clear();
    let ServedResponse::Buffered(head_416) = server
        .serve_auto(
            "/hello.txt",
            "/hello.txt",
            FileRequest::new(&Method::HEAD, &bad_range_headers),
            None,
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected 416 response");
    };
    assert_eq!(count_object_gets(&s3), 0);
    assert_eq!(head_416.status, 416);
    assert_eq!(head_416.content_range.as_deref(), Some("bytes */18"));

    // Conditional HEAD with If-None-Match -> 304 Not Modified, zero object GETs.
    let mut inm_headers = HeaderMap::new();
    inm_headers.insert("if-none-match", HeaderValue::from_static("\"hello-etag\""));
    s3.requests.lock().unwrap().clear();
    let ServedResponse::NotModified(nm_etag) = server
        .serve_auto(
            "/hello.txt",
            "/hello.txt",
            FileRequest::new(&Method::HEAD, &inm_headers),
            None,
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected 304 Not Modified for If-None-Match");
    };
    assert_eq!(count_object_gets(&s3), 0);
    assert_eq!(
        nm_etag.etag,
        Some(HeaderValue::from_static("\"hello-etag\""))
    );
    assert_eq!(
        nm_etag.last_modified,
        Some(HeaderValue::from_static(last_modified))
    );

    // Conditional HEAD with If-Modified-Since -> 304 Not Modified, zero object GETs.
    let mut ims_headers = HeaderMap::new();
    ims_headers.insert("if-modified-since", HeaderValue::from_static(last_modified));
    s3.requests.lock().unwrap().clear();
    assert!(matches!(
        server
            .serve_auto(
                "/hello.txt",
                "/hello.txt",
                FileRequest::new(&Method::HEAD, &ims_headers),
                None,
            )
            .await
            .unwrap()
            .unwrap(),
        ServedResponse::NotModified(_)
    ));
    assert_eq!(count_object_gets(&s3), 0);

    // Conditional HEAD with mismatched If-Match -> 412 Precondition Failed, zero object GETs.
    let mut im_headers = HeaderMap::new();
    im_headers.insert("if-match", HeaderValue::from_static("\"stale-etag\""));
    s3.requests.lock().unwrap().clear();
    assert!(matches!(
        server
            .serve_auto(
                "/hello.txt",
                "/hello.txt",
                FileRequest::new(&Method::HEAD, &im_headers),
                None,
            )
            .await
            .unwrap()
            .unwrap(),
        ServedResponse::PreconditionFailed
    ));
    assert_eq!(count_object_gets(&s3), 0);

    // Hidden object HEAD -> None (404) without touching S3 at all.
    s3.requests.lock().unwrap().clear();
    assert!(
        server
            .serve_auto(
                "/hidden.secret",
                "/hidden.secret",
                FileRequest::new(&Method::HEAD, &empty_headers),
                None,
            )
            .await
            .unwrap()
            .is_none()
    );
    assert!(s3.requests.lock().unwrap().is_empty());

    // Precompressed small sidecar HEAD and matching GET.
    s3.requests.lock().unwrap().clear();
    let ServedResponse::Buffered(head_gz) = server
        .serve_auto(
            "/asset.txt",
            "/asset.txt",
            FileRequest::new(&Method::HEAD, &empty_headers),
            Some("gzip"),
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected buffered HEAD response for small precompressed sidecar");
    };
    assert_eq!(count_object_gets(&s3), 0);
    assert_eq!(head_gz.status, 200);
    assert!(head_gz.content.is_empty());
    assert_eq!(head_gz.content_encoding.as_deref(), Some("gzip"));
    assert_eq!(
        head_gz.content_length,
        HeaderValue::from(small_gz_bytes.len() as u64)
    );
    assert_eq!(
        head_gz.content_type,
        HeaderValue::from_static("text/plain; charset=utf-8")
    );
    assert_eq!(
        head_gz.etag,
        Some(HeaderValue::from_static("\"asset-gz-etag-sidecar-gzip\""))
    );

    let ServedResponse::Buffered(get_gz) = server
        .serve_auto(
            "/asset.txt",
            "/asset.txt",
            FileRequest::new(&Method::GET, &empty_headers),
            Some("gzip"),
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected buffered GET response for small precompressed sidecar");
    };
    assert_eq!(get_gz.content.as_ref(), small_gz_bytes.as_slice());
    assert_eq!(get_gz.content_length, head_gz.content_length);
    assert_eq!(get_gz.etag, head_gz.etag);
    assert_eq!(get_gz.content_encoding, head_gz.content_encoding);

    // Precompressed large streaming sidecar HEAD with Range (206) -> zero object GETs.
    let mut sidecar_range = HeaderMap::new();
    sidecar_range.insert("range", HeaderValue::from_static("bytes=0-9"));
    s3.requests.lock().unwrap().clear();
    let ServedResponse::Buffered(head_big_gz) = server
        .serve_auto(
            "/big-asset.bin",
            "/big-asset.bin",
            FileRequest::new(&Method::HEAD, &sidecar_range),
            Some("gzip"),
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected buffered HEAD response for streaming precompressed sidecar");
    };
    assert_eq!(count_object_gets(&s3), 0);
    assert_eq!(head_big_gz.status, 206);
    assert!(head_big_gz.content.is_empty());
    assert_eq!(head_big_gz.content_encoding.as_deref(), Some("gzip"));
    assert_eq!(head_big_gz.content_length, HeaderValue::from(10u64));
    assert_eq!(
        head_big_gz.content_range.as_deref(),
        Some("bytes 0-9/307200")
    );
    assert_eq!(
        head_big_gz.etag,
        Some(HeaderValue::from_static(
            "\"big-asset-gz-etag-sidecar-gzip\""
        ))
    );

    // Control ranged GET on the large sidecar returns the matching bytes and headers.
    let resp = server
        .serve_auto(
            "/big-asset.bin",
            "/big-asset.bin",
            FileRequest::new(&Method::GET, &sidecar_range),
            Some("gzip"),
        )
        .await
        .unwrap()
        .unwrap();
    let ServedResponse::Stream(mut big_gz_stream) = resp else {
        panic!("expected streaming GET response for large precompressed sidecar");
    };
    assert_eq!(big_gz_stream.status, 206);
    assert_eq!(big_gz_stream.content_length, head_big_gz.content_length);
    assert_eq!(
        big_gz_stream
            .content_range
            .as_ref()
            .and_then(|v| v.to_str().ok()),
        head_big_gz.content_range.as_deref()
    );
    assert_eq!(
        big_gz_stream
            .content_encoding
            .as_ref()
            .and_then(|v| v.to_str().ok()),
        head_big_gz.content_encoding.as_deref()
    );
    assert_eq!(big_gz_stream.etag, head_big_gz.etag);
    let mut big_gz_slice = Vec::new();
    while let Some(chunk) = big_gz_stream.read_chunk().await.unwrap() {
        big_gz_slice.extend_from_slice(&chunk);
    }
    assert_eq!(big_gz_slice, &big_gz_bytes[..10]);

    // Dynamic compression HEAD on cold cache falls back to identity without GET.
    s3.requests.lock().unwrap().clear();
    let ServedResponse::Buffered(head_cold) = server
        .serve_auto(
            "/compress.txt",
            "/compress.txt",
            FileRequest::new(&Method::HEAD, &empty_headers),
            Some("gzip"),
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected buffered HEAD response on cold compression cache");
    };
    assert_eq!(count_object_gets(&s3), 0);
    assert_eq!(head_cold.status, 200);
    assert!(head_cold.content.is_empty());
    assert_eq!(head_cold.content_encoding, None);
    assert_eq!(
        head_cold.content_length,
        HeaderValue::from(compressible_body.len() as u64)
    );
    assert_eq!(
        head_cold.etag,
        Some(HeaderValue::from_static("\"compress-etag\""))
    );

    // Warm the compression cache via GET, then confirm HEAD reuses compressed metadata with zero GETs.
    let ServedResponse::Buffered(get_warm) = server
        .serve_auto(
            "/compress.txt",
            "/compress.txt",
            FileRequest::new(&Method::GET, &empty_headers),
            Some("gzip"),
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected buffered compressed GET response");
    };
    assert_eq!(get_warm.content_encoding.as_deref(), Some("gzip"));
    assert!(get_warm.content.len() < compressible_body.len());

    s3.requests.lock().unwrap().clear();
    let ServedResponse::Buffered(head_warm) = server
        .serve_auto(
            "/compress.txt",
            "/compress.txt",
            FileRequest::new(&Method::HEAD, &empty_headers),
            Some("gzip"),
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected buffered HEAD response on warm compression cache");
    };
    assert_eq!(count_object_gets(&s3), 0);
    assert_eq!(head_warm.status, 200);
    assert!(head_warm.content.is_empty());
    assert_eq!(head_warm.content_encoding, get_warm.content_encoding);
    assert_eq!(head_warm.content_length, get_warm.content_length);
    assert_eq!(head_warm.etag, get_warm.etag);

    // Missing object HEAD -> None (404) with zero object GETs (only list-type=2 dir probe).
    s3.requests.lock().unwrap().clear();
    assert!(
        server
            .serve_auto(
                "/missing.txt",
                "/missing.txt",
                FileRequest::new(&Method::HEAD, &empty_headers),
                None,
            )
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(count_object_gets(&s3), 0);
    assert!(
        s3.requests
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.method == "GET" && r.target.contains("list-type=2")),
        "missing path must still probe virtual directory prefix"
    );
}
