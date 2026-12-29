// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🗄️ Real-binary integration tests for shared S3 and Redis TLS storage.
//!
//! Proves:
//! - Two independent `pingclair` nodes sharing S3 or Redis reuse one ACME
//!   account and one issued certificate (exact same serial) with zero extra
//!   ACME orders or registrations.
//! - Admin `GET /config` masks Redis `password` while leaving `prefix` readable.
//! - Remote backends never create `$PINGCLAIR_TLS_STORE` or `autosave.json`.
//! - Unreachable S3 or Redis backends fail startup cleanly without falling back
//!   to local disk.

use super::custom_acme_ca::{TestAcmeServer, start_server_with_acme, wait_for_chain};
use super::*;
use boring::ssl::{SslConnector, SslMethod, SslVerifyMode};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::Ordering;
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
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockS3 {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockS3 {
    async fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let objects = Arc::new(Mutex::new(BTreeMap::<String, S3Obj>::new()));
        let task = tokio::spawn(async move {
            let mut seq = 1u64;
            while let Ok((stream, _)) = listener.accept().await {
                let objs = Arc::clone(&objects);
                let base = seq;
                seq += 10_000;
                tokio::spawn(async move {
                    let _ = handle_s3_conn(stream, objs, base).await;
                });
            }
        });
        Self { addr, task }
    }
}

async fn handle_s3_conn(
    stream: TcpStream,
    objects: Arc<Mutex<BTreeMap<String, S3Obj>>>,
    mut etag_seq: u64,
) -> std::io::Result<()> {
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
        let key = path.trim_start_matches('/');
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
                let bucket_prefix = format!("{}/", key.trim_end_matches('/'));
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
                        rel.replace('&', "&amp;")
                            .replace('<', "&lt;")
                            .replace('>', "&gt;")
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
                match map.get(key) {
                    Some(obj) => ("200 OK", vec![("ETag", obj.etag.clone())], obj.body.clone()),
                    None => ("404 Not Found", vec![], Vec::new()),
                }
            }
            "PUT" => {
                let mut map = objects.lock().unwrap();
                let if_none_match = headers.get("if-none-match").map(String::as_str);
                let if_match = headers.get("if-match").map(String::as_str);
                if if_none_match == Some("*") && map.contains_key(key) {
                    ("412 Precondition Failed", vec![], Vec::new())
                } else if let Some(expected) = if_match
                    && map.get(key).map(|o| o.etag.as_str()) != Some(expected)
                {
                    ("412 Precondition Failed", vec![], Vec::new())
                } else {
                    etag_seq += 1;
                    let etag = format!("\"etag-{etag_seq}\"");
                    map.insert(
                        key.to_string(),
                        S3Obj {
                            body,
                            etag: etag.clone(),
                        },
                    );
                    ("200 OK", vec![("ETag", etag)], Vec::new())
                }
            }
            "DELETE" => {
                let mut map = objects.lock().unwrap();
                if let Some(expected) = headers.get("if-match").map(String::as_str)
                    && map.get(key).map(|o| o.etag.as_str()) != Some(expected)
                {
                    ("412 Precondition Failed", vec![], Vec::new())
                } else {
                    map.remove(key);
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
        if !resp_body.is_empty() {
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
    async fn spawn(expected_password: String) -> Self {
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
    expected_password: String,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut authed = false;
    let mut current_db = 0u32;

    while let Some(args) = read_resp_command(&mut reader).await? {
        let cmd = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
        let reply = match cmd.as_str() {
            "AUTH" => {
                let supplied = args.last().map(|b| String::from_utf8_lossy(b).into_owned());
                if supplied.as_deref() == Some(expected_password.as_str()) {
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

fn leaf_serial_hex(addr: SocketAddr, sni: &str) -> String {
    let tcp = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("tcp");
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut b = SslConnector::builder(SslMethod::tls()).unwrap();
    b.set_verify(SslVerifyMode::NONE);
    let conn = b.build();
    let mut ssl = conn.configure().unwrap();
    ssl.set_verify_hostname(false);
    let stream = ssl.connect(sni, tcp).expect("tls handshake");
    let leaf = stream.ssl().peer_certificate().expect("leaf cert");
    leaf.serial_number()
        .to_bn()
        .unwrap()
        .to_hex_str()
        .unwrap()
        .to_string()
}

fn spawn_with_absent_store(config_path: &Path, absent_store: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_pingclair"))
        .arg("run")
        .arg(config_path)
        .env("PINGCLAIR_TLS_STORE", absent_store)
        .env("RUST_LOG", "info")
        .output()
        .expect("run pingclair")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s3_two_node_cluster_shares_acme_account_and_certificate() {
    let workspace = tempfile::tempdir().unwrap();
    let root_path = workspace.path().join("root.pem");
    let acme = TestAcmeServer::spawn("SharedS3", "SharedS3 Default", "SharedS3 Alt").await;
    let s3 = MockS3::spawn().await;
    std::fs::write(&root_path, &acme.root_pem).unwrap();

    let cfg = format!(
        r#"
        {{
            admin off
            email ops@sandbox.test
            storage s3 acme-shared {{
                endpoint http://{s3_addr}
                region us-east-1
                prefix cluster
                access_key AKIA-SHARED
                secret_key SECRET-SHARED
                use_path_style true
                insecure true
            }}
            acme_ca {ca}
            acme_ca_root {root}
            http_port __PINGCLAIR_TEST_HTTP_PORT__
            https_port __PINGCLAIR_TEST_HTTPS_PORT__
        }}

        https://shared-s3.sandbox.test:__PINGCLAIR_TEST_PORT__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "s3-ok"
        }}
        "#,
        s3_addr = s3.addr,
        ca = acme.directory_url(),
        root = root_path.display(),
    );

    let mut node1 = start_server_with_acme(&cfg, &[&acme]).await;
    let cns1 = wait_for_chain(
        &mut node1,
        "shared-s3.sandbox.test",
        Duration::from_secs(15),
    )
    .await;
    assert!(!cns1.is_empty());
    let serial1 = leaf_serial_hex(node1.address(0), "shared-s3.sandbox.test");
    assert_eq!(acme.new_account_calls.load(Ordering::SeqCst), 1);
    assert_eq!(acme.new_order_calls.load(Ordering::SeqCst), 1);
    node1.stop();

    let mut node2 = start_server_with_acme(&cfg, &[&acme]).await;
    let cns2 = wait_for_chain(
        &mut node2,
        "shared-s3.sandbox.test",
        Duration::from_secs(15),
    )
    .await;
    assert!(!cns2.is_empty());
    let serial2 = leaf_serial_hex(node2.address(0), "shared-s3.sandbox.test");
    assert_eq!(
        serial1, serial2,
        "node 2 must serve the certificate stored by node 1 in S3"
    );
    assert_eq!(acme.new_account_calls.load(Ordering::SeqCst), 1);
    assert_eq!(acme.new_order_calls.load(Ordering::SeqCst), 1);
    node2.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redis_two_node_cluster_shares_cert_masks_admin_and_skips_autosave() {
    let workspace = tempfile::tempdir().unwrap();
    let root_path = workspace.path().join("root.pem");
    let acme = TestAcmeServer::spawn("SharedRedis", "SharedRedis Default", "SharedRedis Alt").await;
    let redis = MockRedis::spawn("super-secret-redis-pw".into()).await;
    std::fs::write(&root_path, &acme.root_pem).unwrap();

    let cfg = format!(
        r#"
        {{
            admin __PINGCLAIR_TEST_ADMIN_LISTEN__
            email ops@sandbox.test
            storage redis {redis_addr} {{
                db 2
                key_prefix tls-cluster
                password super-secret-redis-pw
                timeout 5s
            }}
            acme_ca {ca}
            acme_ca_root {root}
            http_port __PINGCLAIR_TEST_HTTP_PORT__
            https_port __PINGCLAIR_TEST_HTTPS_PORT__
        }}

        https://shared-redis.sandbox.test:__PINGCLAIR_TEST_PORT__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "redis-ok"
        }}
        "#,
        redis_addr = redis.addr,
        ca = acme.directory_url(),
        root = root_path.display(),
    );

    let mut node1 = start_server_with_acme(&cfg, &[&acme]).await;
    let _ = wait_for_chain(
        &mut node1,
        "shared-redis.sandbox.test",
        Duration::from_secs(15),
    )
    .await;
    let serial1 = leaf_serial_hex(node1.address(0), "shared-redis.sandbox.test");
    assert_eq!(acme.new_account_calls.load(Ordering::SeqCst), 1);
    assert_eq!(acme.new_order_calls.load(Ordering::SeqCst), 1);

    // Admin `/config` masks `password` and keeps non-secret `prefix` readable.
    let admin_addr = node1.admin_address.expect("admin enabled");
    let mut stream = TcpStream::connect(admin_addr).await.unwrap();
    stream
        .write_all(
            format!("GET /config/ HTTP/1.1\r\nHost: {admin_addr}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut raw_resp = String::new();
    stream.read_to_string(&mut raw_resp).await.unwrap();
    assert!(
        !raw_resp.contains("super-secret-redis-pw"),
        "password leaked in /config: {raw_resp}"
    );
    assert!(
        raw_resp.contains("\"prefix\":\"tls-cluster\"")
            || raw_resp.contains("\"prefix\": \"tls-cluster\""),
        "prefix missing/masked in /config: {raw_resp}"
    );

    let node1_tls_dir = node1._temp_dir.path().join("tls");
    assert!(
        !node1_tls_dir.join("autosave.json").exists(),
        "remote storage must disable autosave.json"
    );
    assert!(
        !node1_tls_dir.join("certificates").exists(),
        "remote storage must not write local certs"
    );
    node1.stop();

    let mut node2 = start_server_with_acme(&cfg, &[&acme]).await;
    let _ = wait_for_chain(
        &mut node2,
        "shared-redis.sandbox.test",
        Duration::from_secs(15),
    )
    .await;
    let serial2 = leaf_serial_hex(node2.address(0), "shared-redis.sandbox.test");
    assert_eq!(
        serial1, serial2,
        "node 2 must serve the certificate stored by node 1 in Redis"
    );
    assert_eq!(acme.new_account_calls.load(Ordering::SeqCst), 1);
    assert_eq!(acme.new_order_calls.load(Ordering::SeqCst), 1);
    node2.stop();
}

#[test]
fn unreachable_remote_storage_fails_startup_without_creating_local_store() {
    let dir = tempfile::tempdir().unwrap();
    let absent_store = dir.path().join("must-never-exist");
    let closed_port = {
        let l = TcpListener::bind("127.0.0.1:0");
        drop(l);
        1u16
    };

    let s3_cfg = dir.path().join("s3.Pingclairfile");
    std::fs::write(
        &s3_cfg,
        format!(
            "{{
                admin off
                storage s3 broken {{
                    endpoint http://127.0.0.1:{closed_port}
                    access_key ak
                    secret_key sk
                    insecure true
                    timeout 1s
                }}
                auto_https off
            }}
            https://example.test:18443 {{
                tls internal
                respond \"ok\"
            }}\n"
        ),
    )
    .unwrap();
    let out = spawn_with_absent_store(&s3_cfg, &absent_store);
    assert!(!out.status.success(), "unreachable S3 must fail startup");
    assert!(
        !absent_store.exists(),
        "unreachable S3 must not create local store"
    );

    let redis_cfg = dir.path().join("redis.Pingclairfile");
    std::fs::write(
        &redis_cfg,
        format!(
            "{{
                admin off
                storage redis 127.0.0.1:{closed_port} {{
                    timeout 1s
                }}
                auto_https off
            }}
            https://example.test:18444 {{
                tls internal
                respond \"ok\"
            }}\n"
        ),
    )
    .unwrap();
    let out = spawn_with_absent_store(&redis_cfg, &absent_store);
    assert!(!out.status.success(), "unreachable Redis must fail startup");
    assert!(
        !absent_store.exists(),
        "unreachable Redis must not create local store"
    );
}
