// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🗄️ Integration tests for `FilesystemStorage`, `S3Storage`, and `RedisStorage`.

use pingclair_s3::{MaskedSecret, S3Client, S3ClientConfig, S3Credentials};
use pingclair_tls::manager::TlsManager;
use pingclair_tls::storage::{
    FilesystemStorage, ListPage, MAX_LIST_PAGE_SIZE, RedisBackendOptions, RedisStorage,
    S3BackendOptions, S3Storage, StorageBackend, StorageError, StorageFuture, StorageLock,
    list_all_bounded,
};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone)]
struct S3Obj {
    body: Vec<u8>,
    etag: String,
}

struct MockS3 {
    addr: SocketAddr,
    saw_sigv4: Arc<Mutex<bool>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockS3 {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockS3 {
    async fn spawn(emit_etags: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let objects = Arc::new(Mutex::new(BTreeMap::<String, S3Obj>::new()));
        let saw_sigv4 = Arc::new(Mutex::new(false));
        let obj_clone = Arc::clone(&objects);
        let sig_clone = Arc::clone(&saw_sigv4);
        let task = tokio::spawn(async move {
            let mut next_etag = 1u64;
            while let Ok((stream, _)) = listener.accept().await {
                let objs = Arc::clone(&obj_clone);
                let sig = Arc::clone(&sig_clone);
                let etag_seq = next_etag;
                next_etag += 1000;
                tokio::spawn(async move {
                    let _ = handle_s3_conn(stream, objs, sig, emit_etags, etag_seq).await;
                });
            }
        });
        Self {
            addr,
            saw_sigv4,
            task,
        }
    }

    fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn client(&self, bucket: &str, prefix: &str) -> S3Storage {
        let client = S3Client::new(S3ClientConfig {
            bucket: bucket.into(),
            region: "us-east-1".into(),
            endpoint: Some(self.endpoint()),
            use_path_style: Some(true),
            insecure: true,
            ca_root_pem: None,
            timeout: Duration::from_secs(5),
            credentials: S3Credentials {
                access_key_id: MaskedSecret::new("AKIA-TEST-KEY"),
                secret_access_key: MaskedSecret::new("SECRET-TEST-KEY"),
                session_token: None,
            },
        })
        .expect("s3 client");
        S3Storage::with_client(client, prefix)
    }
}

async fn handle_s3_conn(
    stream: TcpStream,
    objects: Arc<Mutex<BTreeMap<String, S3Obj>>>,
    saw_sigv4: Arc<Mutex<bool>>,
    emit_etags: bool,
    mut etag_counter: u64,
) -> std::io::Result<()> {
    let _ = emit_etags;
    let mut reader = BufReader::new(stream);
    loop {
        let mut req_line = String::new();
        if reader.read_line(&mut req_line).await? == 0 {
            return Ok(());
        }
        let mut parts = req_line.split_whitespace();
        let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
            return Ok(());
        };
        let mut headers = HashMap::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).await? == 0 {
                return Ok(());
            }
            let trimmed = line.trim_end();
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        if headers
            .get("authorization")
            .is_some_and(|a| a.starts_with("AWS4-HMAC-SHA256 "))
        {
            *saw_sigv4.lock().unwrap() = true;
        }
        let content_len = headers
            .get("content-length")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut body).await?;
        }

        let (path_enc, query_str) = target.split_once('?').unwrap_or((target, ""));
        let path = percent_decode(path_enc);
        let trimmed_path = path.trim_start_matches('/');
        let query: HashMap<String, String> = query_str
            .split('&')
            .filter(|p| !p.is_empty())
            .filter_map(|pair| {
                let (k, v) = pair.split_once('=')?;
                Some((percent_decode(k), percent_decode(v)))
            })
            .collect();

        let (status, extra_headers, resp_body) = match method {
            "GET" if query.get("list-type").map(String::as_str) == Some("2") => {
                let bucket_prefix = format!("{}/", trimmed_path.trim_end_matches('/'));
                let req_prefix = query.get("prefix").cloned().unwrap_or_default();
                let max_keys = query
                    .get("max-keys")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(1000);
                let start = query
                    .get("continuation-token")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
                let map = objects.lock().unwrap();
                let matching: Vec<String> = map
                    .keys()
                    .filter(|k| {
                        k.strip_prefix(&bucket_prefix)
                            .is_some_and(|rel| rel.starts_with(&req_prefix))
                    })
                    .cloned()
                    .collect();
                let total = matching.len();
                let slice: Vec<String> = matching.into_iter().skip(start).take(max_keys).collect();
                let end = start + slice.len();
                let truncated = end < total;
                let mut xml =
                    String::from(r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult>"#);
                xml.push_str(&format!(
                    "<IsTruncated>{}</IsTruncated>",
                    if truncated { "true" } else { "false" }
                ));
                if truncated {
                    xml.push_str(&format!(
                        "<NextContinuationToken>{end}</NextContinuationToken>"
                    ));
                }
                for full in slice {
                    let rel = full.strip_prefix(&bucket_prefix).unwrap_or(&full);
                    xml.push_str(&format!(
                        "<Contents><Key>{}</Key></Contents>",
                        escape_xml(rel)
                    ));
                }
                xml.push_str("</ListBucketResult>");
                (
                    "200 OK",
                    vec![("Content-Type", "application/xml".into())],
                    xml.into_bytes(),
                )
            }
            "GET" => {
                let map = objects.lock().unwrap();
                if let Some(obj) = map.get(trimmed_path) {
                    let mut h = Vec::new();
                    if emit_etags {
                        h.push(("ETag", obj.etag.clone()));
                    }
                    ("200 OK", h, obj.body.clone())
                } else {
                    ("404 Not Found", vec![], Vec::new())
                }
            }
            "HEAD" => {
                let map = objects.lock().unwrap();
                if let Some(obj) = map.get(trimmed_path) {
                    let mut h = vec![("Content-Length", obj.body.len().to_string())];
                    if emit_etags {
                        h.push(("ETag", obj.etag.clone()));
                    }
                    ("200 OK", h, Vec::new())
                } else {
                    ("404 Not Found", vec![], Vec::new())
                }
            }
            "PUT" => {
                let mut map = objects.lock().unwrap();
                let if_none_match = headers.get("if-none-match").map(String::as_str);
                let if_match = headers.get("if-match").map(String::as_str);
                if if_none_match == Some("*") && map.contains_key(trimmed_path) {
                    ("412 Precondition Failed", vec![], Vec::new())
                } else if let Some(expected) = if_match
                    && map.get(trimmed_path).map(|o| o.etag.as_str()) != Some(expected)
                {
                    ("412 Precondition Failed", vec![], Vec::new())
                } else {
                    etag_counter += 1;
                    let etag = format!("\"etag-{etag_counter}\"");
                    map.insert(
                        trimmed_path.to_string(),
                        S3Obj {
                            body,
                            etag: etag.clone(),
                        },
                    );
                    let h = if emit_etags {
                        vec![("ETag", etag)]
                    } else {
                        vec![]
                    };
                    ("200 OK", h, Vec::new())
                }
            }
            "DELETE" => {
                let mut map = objects.lock().unwrap();
                if let Some(expected) = headers.get("if-match").map(String::as_str)
                    && map.get(trimmed_path).map(|o| o.etag.as_str()) != Some(expected)
                {
                    ("412 Precondition Failed", vec![], Vec::new())
                } else {
                    map.remove(trimmed_path);
                    ("204 No Content", vec![], Vec::new())
                }
            }
            _ => ("405 Method Not Allowed", vec![], Vec::new()),
        };

        let mut resp = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\n",
            resp_body.len()
        );
        for (k, v) in extra_headers {
            resp.push_str(&format!("{k}: {v}\r\n"));
        }
        resp.push_str("\r\n");
        let w = reader.get_mut();
        w.write_all(resp.as_bytes()).await?;
        if method != "HEAD" && !resp_body.is_empty() {
            w.write_all(&resp_body).await?;
        }
        w.flush().await?;
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(val) = u8::from_str_radix(&input[i + 1..i + 3], 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn escape_xml(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

type RedisValue = (Vec<u8>, Option<Instant>);
type RedisDb = BTreeMap<String, RedisValue>;

struct MockRedisState {
    dbs: HashMap<u32, RedisDb>,
}

struct MockRedis {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockRedis {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockRedis {
    async fn spawn(expected_password: Option<String>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockRedisState {
            dbs: HashMap::new(),
        }));
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&state);
                let pw = expected_password.clone();
                tokio::spawn(async move {
                    let _ = handle_redis_conn(stream, st, pw).await;
                });
            }
        });
        Self { addr, task }
    }

    fn client(&self, password: Option<&str>, db: u32, prefix: &str) -> RedisStorage {
        RedisStorage::from_options(&RedisBackendOptions {
            address: Some(self.addr.to_string()),
            host: None,
            port: None,
            username: None,
            password: password.map(MaskedSecret::new),
            db,
            prefix: Some(prefix.to_string()),
            tls_enabled: false,
            tls_ca_root: None,
            timeout_secs: Some(5),
        })
        .expect("redis client")
    }
}

async fn read_resp_command(
    reader: &mut BufReader<TcpStream>,
) -> std::io::Result<Option<Vec<Vec<u8>>>> {
    let mut line = String::new();
    if reader.read_line(&mut line).await? == 0 {
        return Ok(None);
    }
    let count: usize = line
        .trim_end()
        .strip_prefix('*')
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad array"))?;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        let mut hdr = String::new();
        reader.read_line(&mut hdr).await?;
        let len: usize = hdr
            .trim_end()
            .strip_prefix('$')
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad bulk"))?;
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await?;
        args.push(buf);
    }
    Ok(Some(args))
}

fn redis_glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    fn inner(p: &[char], t: &[char]) -> bool {
        match (p.first(), t.first()) {
            (None, None) => true,
            (Some('\\'), _) if p.len() >= 2 => t.first() == Some(&p[1]) && inner(&p[2..], &t[1..]),
            (Some('*'), _) => inner(&p[1..], t) || (!t.is_empty() && inner(p, &t[1..])),
            (Some('?'), Some(_)) => inner(&p[1..], &t[1..]),
            (Some(pc), Some(tc)) if pc == tc => inner(&p[1..], &t[1..]),
            _ => false,
        }
    }
    inner(&p, &t)
}

async fn handle_redis_conn(
    stream: TcpStream,
    state: Arc<Mutex<MockRedisState>>,
    expected_password: Option<String>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut authed = expected_password.is_none();
    let mut current_db = 0u32;

    while let Some(args) = read_resp_command(&mut reader).await? {
        let cmd = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
        let reply = match cmd.as_str() {
            "AUTH" => {
                let supplied = args.last().map(|b| String::from_utf8_lossy(b).into_owned());
                if expected_password.as_deref() == supplied.as_deref() {
                    authed = true;
                    b"+OK\r\n".to_vec()
                } else {
                    b"-WRONGPASS invalid password\r\n".to_vec()
                }
            }
            _ if !authed => b"-NOAUTH Authentication required\r\n".to_vec(),
            "SELECT" => {
                current_db = String::from_utf8_lossy(&args[1]).parse().unwrap_or(0);
                b"+OK\r\n".to_vec()
            }
            "GET" => {
                let key = String::from_utf8_lossy(&args[1]).into_owned();
                let mut st = state.lock().unwrap();
                let map = st.dbs.entry(current_db).or_default();
                if let Some((_, Some(exp))) = map.get(&key)
                    && Instant::now() >= *exp
                {
                    map.remove(&key);
                }
                match map.get(&key) {
                    Some((val, _)) => {
                        let mut out = format!("${}\r\n", val.len()).into_bytes();
                        out.extend_from_slice(val);
                        out.extend_from_slice(b"\r\n");
                        out
                    }
                    None => b"$-1\r\n".to_vec(),
                }
            }
            "SET" => {
                let key = String::from_utf8_lossy(&args[1]).into_owned();
                let val = args[2].clone();
                let mut nx = false;
                let mut px: Option<u64> = None;
                let mut i = 3;
                while i < args.len() {
                    let opt = String::from_utf8_lossy(&args[i]).to_ascii_uppercase();
                    if opt == "NX" {
                        nx = true;
                    } else if opt == "PX" && i + 1 < args.len() {
                        px = String::from_utf8_lossy(&args[i + 1]).parse().ok();
                        i += 1;
                    }
                    i += 1;
                }
                let mut st = state.lock().unwrap();
                let map = st.dbs.entry(current_db).or_default();
                if let Some((_, Some(exp))) = map.get(&key)
                    && Instant::now() >= *exp
                {
                    map.remove(&key);
                }
                if nx && map.contains_key(&key) {
                    b"$-1\r\n".to_vec()
                } else {
                    let exp = px.map(|ms| Instant::now() + Duration::from_millis(ms));
                    map.insert(key, (val, exp));
                    b"+OK\r\n".to_vec()
                }
            }
            "DEL" => {
                let key = String::from_utf8_lossy(&args[1]).into_owned();
                let removed = state
                    .lock()
                    .unwrap()
                    .dbs
                    .entry(current_db)
                    .or_default()
                    .remove(&key)
                    .is_some();
                format!(":{}\r\n", usize::from(removed)).into_bytes()
            }
            "SCAN" => {
                let cursor: usize = String::from_utf8_lossy(&args[1]).parse().unwrap_or(0);
                let mut pattern = "*".to_string();
                let mut count = 10usize;
                let mut i = 2;
                while i + 1 < args.len() {
                    let opt = String::from_utf8_lossy(&args[i]).to_ascii_uppercase();
                    if opt == "MATCH" {
                        pattern = String::from_utf8_lossy(&args[i + 1]).into_owned();
                    } else if opt == "COUNT" {
                        count = String::from_utf8_lossy(&args[i + 1]).parse().unwrap_or(10);
                    }
                    i += 2;
                }
                let st = state.lock().unwrap();
                let all_keys: Vec<String> = st
                    .dbs
                    .get(&current_db)
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default();
                let slice: Vec<String> = all_keys
                    .iter()
                    .skip(cursor)
                    .take(count)
                    .filter(|k| redis_glob_match(&pattern, k))
                    .cloned()
                    .collect();
                let next = if cursor + count >= all_keys.len() {
                    0
                } else {
                    cursor + count
                };
                let next_s = next.to_string();
                let mut out = format!(
                    "*2\r\n${}\r\n{next_s}\r\n*{}\r\n",
                    next_s.len(),
                    slice.len()
                )
                .into_bytes();
                for k in slice {
                    out.extend_from_slice(format!("${}\r\n{k}\r\n", k.len()).as_bytes());
                }
                out
            }
            "EVAL" => {
                let script = String::from_utf8_lossy(&args[1]);
                let key = String::from_utf8_lossy(&args[3]).into_owned();
                let expected = &args[4];
                let mut st = state.lock().unwrap();
                let map = st.dbs.entry(current_db).or_default();
                if let Some((_, Some(exp))) = map.get(&key)
                    && Instant::now() >= *exp
                {
                    map.remove(&key);
                }
                if script.contains("PEXPIRE") {
                    let ttl_ms: u64 = args
                        .get(5)
                        .and_then(|b| String::from_utf8_lossy(b).parse().ok())
                        .unwrap_or(1_000);
                    let updated = if let Some((val, exp)) = map.get_mut(&key)
                        && val == expected
                    {
                        *exp = Some(Instant::now() + Duration::from_millis(ttl_ms));
                        1
                    } else {
                        0
                    };
                    format!(":{updated}\r\n").into_bytes()
                } else if script.contains("EXISTS") {
                    let ttl_ms: u64 = args
                        .get(5)
                        .and_then(|b| String::from_utf8_lossy(b).parse().ok())
                        .unwrap_or(1_000);
                    let acquired = match map.get(&key) {
                        None => true,
                        Some((val, _)) if val == expected => true,
                        Some(_) => false,
                    };
                    if acquired {
                        map.insert(
                            key,
                            (
                                expected.clone(),
                                Some(Instant::now() + Duration::from_millis(ttl_ms)),
                            ),
                        );
                        b":1\r\n".to_vec()
                    } else {
                        b":0\r\n".to_vec()
                    }
                } else {
                    // Atomic owner-checked unlock script.
                    let deleted = if map.get(&key).map(|(v, _)| v) == Some(expected) {
                        map.remove(&key);
                        1
                    } else {
                        0
                    };
                    format!(":{deleted}\r\n").into_bytes()
                }
            }
            _ => b"-ERR unknown command\r\n".to_vec(),
        };
        let w = reader.get_mut();
        w.write_all(&reply).await?;
        w.flush().await?;
    }
    Ok(())
}

async fn exercise_backend(backend: &dyn StorageBackend) {
    // CRUD round-trip
    assert_eq!(backend.get("certs/a.pem").await.unwrap(), None);
    backend.put("certs/a.pem", b"hello".to_vec()).await.unwrap();
    assert_eq!(
        backend.get("certs/a.pem").await.unwrap().as_deref(),
        Some(&b"hello"[..])
    );
    backend.delete("certs/a.pem").await.unwrap();
    assert_eq!(backend.get("certs/a.pem").await.unwrap(), None);

    // Sibling prefix isolation + >600 keys pagination
    backend
        .put("certificates_backup/skip.pem", b"backup".to_vec())
        .await
        .unwrap();
    let total = MAX_LIST_PAGE_SIZE * 2 + 120;
    for i in 0..total {
        backend
            .put(&format!("certificates/item-{i:04}.json"), b"{}".to_vec())
            .await
            .unwrap();
    }
    let listed = list_all_bounded(backend, "certificates").await.unwrap();
    assert_eq!(
        listed.len(),
        total,
        "unexpected key count for {}",
        backend.backend_name()
    );
    assert!(listed.iter().all(|k| k.starts_with("certificates/")));

    // Concurrent TTL lock + stale expiry takeover + non-clobbering unlock
    let lock1 = backend
        .lock("renew/example.com", Duration::from_millis(120))
        .await
        .unwrap();
    // Wait until lock1 expires so lock2 takes it over.
    tokio::time::sleep(Duration::from_millis(180)).await;
    let lock2 = backend
        .lock("renew/example.com", Duration::from_secs(5))
        .await
        .unwrap();
    // Releasing expired lock1 must NOT remove lock2!
    lock1.unlock().await.unwrap();
    // Acquiring lock3 should time out? Wait, test shorter by verifying lock2 stays held
    // until explicitly unlocked, then lock3 succeeds immediately.
    let release_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        lock2.unlock().await.unwrap();
    });
    let started = Instant::now();
    let lock3 = backend
        .lock("renew/example.com", Duration::from_secs(5))
        .await
        .unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(60),
        "lock3 should wait for lock2 on {}",
        backend.backend_name()
    );
    lock3.unlock().await.unwrap();
    release_task.await.unwrap();
}

#[tokio::test]
async fn filesystem_s3_and_redis_backends_pass_shared_contract() {
    let tmp = tempfile::tempdir().unwrap();
    let fs = FilesystemStorage::new(tmp.path().join("fs-store"));
    exercise_backend(&fs).await;

    let s3_with_etag = MockS3::spawn(true).await;
    let s3 = s3_with_etag.client("acme", "pingclair");
    exercise_backend(&s3).await;
    assert!(
        *s3_with_etag.saw_sigv4.lock().unwrap(),
        "SigV4 header expected"
    );

    let s3_no_etag = MockS3::spawn(false).await;
    let s3_fallback = s3_no_etag.client("acme", "noetag");
    let l1 = s3_fallback
        .lock("exp-test", Duration::from_millis(80))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(130)).await;
    let l2 = s3_fallback
        .lock("exp-test", Duration::from_secs(5))
        .await
        .unwrap();
    l1.unlock().await.unwrap();
    l2.unlock().await.unwrap();

    let redis_srv = MockRedis::spawn(Some("redis-pass".into())).await;
    let redis = redis_srv.client(Some("redis-pass"), 2, "pingclair");
    exercise_backend(&redis).await;

    // Cross-node HTTP-01 challenge resolution via StorageChallengeHandler.
    use pingclair_tls::acme::{ChallengeHandler, ChallengeResponse, ChallengeType};
    use pingclair_tls::persistent_challenge_handler::StorageChallengeHandler;
    let node1_ch = StorageChallengeHandler::new(Arc::new(s3));
    let node2_ch = StorageChallengeHandler::new(Arc::new(redis_srv.client(
        Some("redis-pass"),
        2,
        "pingclair",
    )));
    let node1_redis_ch = StorageChallengeHandler::new(Arc::new(redis));
    let challenge = ChallengeResponse {
        domain: "peer.sandbox.test".into(),
        challenge_type: ChallengeType::Http01,
        token: "cross-node-token-123".into(),
        key_authorization: "cross-node-token-123.thumbprint".into(),
    };
    node1_redis_ch.deploy(&challenge).await.unwrap();
    assert_eq!(
        node2_ch.get_token(&challenge.token),
        None,
        "node 2 cache starts empty"
    );
    assert_eq!(
        node2_ch.resolve_token(&challenge.token).await.as_deref(),
        Some("cross-node-token-123.thumbprint"),
        "node 2 resolves token deployed by node 1 from Redis"
    );
    node1_redis_ch.cleanup(&challenge).await.unwrap();

    let s3_node2_ch =
        StorageChallengeHandler::new(Arc::new(s3_with_etag.client("acme", "pingclair")));
    node1_ch.deploy(&challenge).await.unwrap();
    assert_eq!(
        s3_node2_ch.resolve_token(&challenge.token).await.as_deref(),
        Some("cross-node-token-123.thumbprint"),
        "node 2 resolves token deployed by node 1 from S3"
    );
    node1_ch.cleanup(&challenge).await.unwrap();
}

#[tokio::test]
async fn debug_redacts_secrets_and_unreachable_stores_fail_closed() {
    let s3_opts = S3BackendOptions {
        bucket: "bucket".into(),
        region: Some("us-east-1".into()),
        endpoint: Some("http://127.0.0.1:1".into()),
        prefix: Some("p".into()),
        access_key: Some(MaskedSecret::new("AKIA-SECRET-1")),
        secret_key: Some(MaskedSecret::new("SK-SECRET-2")),
        session_token: Some(MaskedSecret::new("TOK-SECRET-3")),
        use_path_style: Some(true),
        insecure: true,
        ca_root: None,
        timeout_secs: Some(1),
    };
    let s3_dbg = format!("{s3_opts:?}");
    assert!(
        !s3_dbg.contains("AKIA-SECRET-1")
            && !s3_dbg.contains("SK-SECRET-2")
            && !s3_dbg.contains("TOK-SECRET-3")
    );
    let s3 = S3Storage::from_options(&s3_opts).unwrap();
    assert!(!format!("{s3:?}").contains("SECRET"));

    let redis_opts = RedisBackendOptions {
        address: Some("127.0.0.1:1".into()),
        host: None,
        port: None,
        username: Some("u".into()),
        password: Some(MaskedSecret::new("REDIS-SECRET-4")),
        db: 0,
        prefix: Some("caddy".into()),
        tls_enabled: false,
        tls_ca_root: None,
        timeout_secs: Some(1),
    };
    assert!(!format!("{redis_opts:?}").contains("REDIS-SECRET-4"));
    let redis = RedisStorage::from_options(&redis_opts).unwrap();
    assert!(!format!("{redis:?}").contains("REDIS-SECRET-4"));

    let tmp = tempfile::tempdir().unwrap();
    let unused_store = tmp.path().join("must-not-exist");
    assert!(
        TlsManager::new_with_storage(None, &unused_store, Arc::new(s3))
            .await
            .is_err()
    );
    assert!(
        TlsManager::new_with_storage(None, &unused_store, Arc::new(redis))
            .await
            .is_err()
    );
    assert!(
        !unused_store.exists(),
        "remote failure must not create local store dir"
    );
}

#[derive(Debug)]
struct StuckCursorBackend;

impl StorageBackend for StuckCursorBackend {
    fn is_remote(&self) -> bool {
        true
    }
    fn backend_name(&self) -> &'static str {
        "stuck"
    }
    fn get<'a>(
        &'a self,
        _key: &'a str,
    ) -> StorageFuture<'a, Result<Option<Vec<u8>>, StorageError>> {
        Box::pin(async { Ok(None) })
    }
    fn put<'a>(
        &'a self,
        _key: &'a str,
        _val: Vec<u8>,
    ) -> StorageFuture<'a, Result<(), StorageError>> {
        Box::pin(async { Ok(()) })
    }
    fn delete<'a>(&'a self, _key: &'a str) -> StorageFuture<'a, Result<(), StorageError>> {
        Box::pin(async { Ok(()) })
    }
    fn list<'a>(
        &'a self,
        _prefix: &'a str,
        _page_size: usize,
        _cursor: Option<&'a str>,
    ) -> StorageFuture<'a, Result<ListPage, StorageError>> {
        Box::pin(async {
            Ok(ListPage {
                keys: vec!["certificates/a.json".into()],
                next_cursor: Some("same-cursor".into()),
            })
        })
    }
    fn lock<'a>(
        &'a self,
        _name: &'a str,
        _ttl: Duration,
    ) -> StorageFuture<'a, Result<StorageLock, StorageError>> {
        Box::pin(async {
            Err(StorageError::Backend {
                backend: "stuck",
                message: "unused".into(),
            })
        })
    }
}

#[tokio::test]
async fn list_all_bounded_rejects_stuck_cursor() {
    let err = list_all_bounded(&StuckCursorBackend, "certificates")
        .await
        .expect_err("stuck cursor must error");
    assert!(matches!(err, StorageError::PaginationStuck));
}

#[tokio::test]
async fn lock_heartbeat_keeps_short_ttl_alive_until_unlock() {
    let redis_srv = MockRedis::spawn(None).await;
    let redis = Arc::new(redis_srv.client(None, 0, "hb"));
    let ttl = Duration::from_millis(200);
    let mut lock1 = redis.lock("lease/heartbeat", ttl).await.unwrap();
    lock1.enable_heartbeat(ttl);

    // Hold lock1 longer than 2x TTL while heartbeat renews it.
    let holder = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(450)).await;
        lock1.unlock().await.unwrap();
    });

    tokio::time::sleep(Duration::from_millis(60)).await;
    let started = Instant::now();
    let lock2 = redis
        .lock("lease/heartbeat", Duration::from_secs(2))
        .await
        .unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(300),
        "peer must wait while heartbeat keeps lease alive (elapsed {:?})",
        started.elapsed()
    );
    lock2.unlock().await.unwrap();
    holder.await.unwrap();
}

#[derive(Debug)]
struct CountingBackend {
    gets: std::sync::atomic::AtomicUsize,
}

impl StorageBackend for CountingBackend {
    fn is_remote(&self) -> bool {
        true
    }
    fn backend_name(&self) -> &'static str {
        "counting"
    }
    fn get<'a>(
        &'a self,
        _key: &'a str,
    ) -> StorageFuture<'a, Result<Option<Vec<u8>>, StorageError>> {
        self.gets.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Ok(None) })
    }
    fn put<'a>(
        &'a self,
        _key: &'a str,
        _val: Vec<u8>,
    ) -> StorageFuture<'a, Result<(), StorageError>> {
        Box::pin(async { Ok(()) })
    }
    fn delete<'a>(&'a self, _key: &'a str) -> StorageFuture<'a, Result<(), StorageError>> {
        Box::pin(async { Ok(()) })
    }
    fn list<'a>(
        &'a self,
        _prefix: &'a str,
        _page_size: usize,
        _cursor: Option<&'a str>,
    ) -> StorageFuture<'a, Result<ListPage, StorageError>> {
        Box::pin(async {
            Ok(ListPage {
                keys: Vec::new(),
                next_cursor: None,
            })
        })
    }
    fn lock<'a>(
        &'a self,
        _name: &'a str,
        _ttl: Duration,
    ) -> StorageFuture<'a, Result<StorageLock, StorageError>> {
        Box::pin(async {
            Err(StorageError::Backend {
                backend: "counting",
                message: "unused".into(),
            })
        })
    }
}

#[tokio::test]
async fn storage_challenge_handler_rejects_malformed_tokens_without_backend_reads() {
    use pingclair_tls::acme::ChallengeHandler;
    use pingclair_tls::persistent_challenge_handler::StorageChallengeHandler;

    let counting = Arc::new(CountingBackend {
        gets: std::sync::atomic::AtomicUsize::new(0),
    });
    let handler = StorageChallengeHandler::new(Arc::clone(&counting) as Arc<dyn StorageBackend>);
    let long = "a".repeat(257);
    for bad in [
        "",
        "../evil",
        "a/b",
        "bad token",
        "bad?query",
        long.as_str(),
    ] {
        assert_eq!(handler.get_token(bad), None);
        assert_eq!(handler.resolve_token(bad).await, None);
    }
    assert_eq!(
        counting.gets.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "malformed tokens must never hit remote storage"
    );
}
