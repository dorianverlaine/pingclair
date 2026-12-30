// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧠 Standalone Redis RESP2 implementation of [`StorageBackend`].
//!
//! Built directly on `tokio::net::TcpStream` and `tokio-rustls` (explicit
//! `ring` `CryptoProvider`) so no extra Redis client crate is added to the
//! workspace dependency graph.

use super::{
    DEFAULT_LOCK_ACQUIRE_TIMEOUT, ListPage, LockReleaser, MAX_LIST_PAGE_SIZE, MAX_VALUE_BYTES,
    StorageBackend, StorageError, StorageFuture, StorageLock, lock_retry_delay, random_token_hex,
    sha256_hex, validate_key, validate_lock_name, validate_prefix,
};
use pingclair_s3::MaskedSecret;
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use rustls_pemfile::certs;
use std::fmt;
use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;

const DEFAULT_PREFIX: &str = "caddy";
const MAX_SCAN_EMPTY_STEPS: usize = 1_024;
const MAX_RESP_LINE_BYTES: usize = 64 * 1024;
const LOCK_LUA: &str = r#"if redis.call("EXISTS", KEYS[1]) == 0 or redis.call("GET", KEYS[1]) == ARGV[1] then redis.call("SET", KEYS[1], ARGV[1], "PX", ARGV[2]); return 1 else return 0 end"#;
const REFRESH_LOCK_LUA: &str = r#"if redis.call("GET", KEYS[1]) == ARGV[1] then return redis.call("PEXPIRE", KEYS[1], ARGV[2]) else return 0 end"#;
const UNLOCK_LUA: &str = r#"if redis.call("GET", KEYS[1]) == ARGV[1] then return redis.call("DEL", KEYS[1]) else return 0 end"#;

trait RedisStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> RedisStream for T {}

struct RedisConn {
    reader: BufReader<Box<dyn RedisStream>>,
}

/// 🧾 Options used to build a [`RedisStorage`] backend without depending on `pingclair-core`.
#[derive(Debug, Clone)]
pub struct RedisBackendOptions {
    pub address: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub password: Option<MaskedSecret>,
    pub db: u32,
    pub prefix: Option<String>,
    pub tls_enabled: bool,
    pub tls_ca_root: Option<String>,
    pub timeout_secs: Option<u64>,
}

/// 🧠 Standalone Redis shared TLS storage backend.
pub struct RedisStorage {
    address: String,
    host: String,
    username: Option<String>,
    password: Option<MaskedSecret>,
    db: u32,
    prefix: String,
    tls_connector: Option<TlsConnector>,
    timeout: Duration,
    conn: Arc<Mutex<Option<RedisConn>>>,
}

impl fmt::Debug for RedisStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisStorage")
            .field("address", &self.address)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[redacted]"))
            .field("db", &self.db)
            .field("prefix", &self.prefix)
            .field("tls_enabled", &self.tls_connector.is_some())
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl RedisStorage {
    /// Builds a Redis storage backend from options.
    pub fn from_options(opts: &RedisBackendOptions) -> Result<Self, StorageError> {
        let (address, host) = resolve_redis_address(opts)?;
        let prefix = opts
            .prefix
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or(DEFAULT_PREFIX)
            .trim_matches('/')
            .to_string();
        if !prefix.is_empty() {
            validate_prefix(&prefix)?;
        }

        let username = opts.username.clone().filter(|u| !u.is_empty());
        if username.is_some() && opts.password.as_ref().is_none_or(|p| p.expose().is_empty()) {
            return Err(StorageError::Config(
                "Redis `username` requires a non-empty `password`".into(),
            ));
        }

        let tls_connector = if opts.tls_enabled {
            let pem = match opts.tls_ca_root.as_deref() {
                Some(path) => Some(std::fs::read(path).map_err(|err| {
                    StorageError::Config(format!(
                        "failed to read Redis tls_ca_root {path:?}: {err}"
                    ))
                })?),
                None => None,
            };
            Some(build_tls_connector(pem.as_deref())?)
        } else {
            None
        };

        let timeout = Duration::from_secs(opts.timeout_secs.unwrap_or(15));
        if timeout.is_zero() {
            return Err(StorageError::Config(
                "Redis timeout must be greater than zero".into(),
            ));
        }

        Ok(Self {
            address,
            host,
            username,
            password: opts.password.clone(),
            db: opts.db,
            prefix,
            tls_connector,
            timeout,
            conn: Arc::new(Mutex::new(None)),
        })
    }

    fn full_key(&self, key: &str) -> String {
        if self.prefix.is_empty() {
            key.to_string()
        } else {
            format!("{}/{key}", self.prefix)
        }
    }

    fn lock_key(&self, name: &str) -> String {
        let hashed = format!("locks/{}.lock", sha256_hex(name.as_bytes()));
        self.full_key(&hashed)
    }

    fn strip_prefix(&self, raw: &str) -> Option<String> {
        let stripped = if self.prefix.is_empty() {
            raw
        } else {
            raw.strip_prefix(&format!("{}/", self.prefix))?
        };
        if stripped.is_empty() || stripped == "locks" || stripped.starts_with("locks/") {
            return None;
        }
        Some(stripped.to_string())
    }

    async fn connect(&self) -> Result<RedisConn, StorageError> {
        let tcp = tokio::time::timeout(self.timeout, TcpStream::connect(&self.address))
            .await
            .map_err(|_| StorageError::Backend {
                backend: "redis",
                message: format!("connect to {} timed out", self.address),
            })?
            .map_err(|err| StorageError::Backend {
                backend: "redis",
                message: format!("connect to {} failed: {err}", self.address),
            })?;
        let _ = tcp.set_nodelay(true);

        let stream: Box<dyn RedisStream> = if let Some(connector) = &self.tls_connector {
            let server_name = ServerName::try_from(self.host.clone()).map_err(|err| {
                StorageError::Config(format!("invalid TLS server name {:?}: {err}", self.host))
            })?;
            let tls = tokio::time::timeout(self.timeout, connector.connect(server_name, tcp))
                .await
                .map_err(|_| StorageError::Backend {
                    backend: "redis",
                    message: format!("TLS handshake with {} timed out", self.address),
                })?
                .map_err(|err| StorageError::Backend {
                    backend: "redis",
                    message: format!("TLS handshake with {} failed: {err}", self.address),
                })?;
            Box::new(tls)
        } else {
            Box::new(tcp)
        };

        let mut conn = RedisConn {
            reader: BufReader::new(stream),
        };

        if let Some(password) = &self.password {
            let args: Vec<&[u8]> = if let Some(user) = &self.username {
                vec![b"AUTH", user.as_bytes(), password.expose().as_bytes()]
            } else {
                vec![b"AUTH", password.expose().as_bytes()]
            };
            match send_command(&mut conn, &args, self.timeout)
                .await
                .map_err(ConnError::into_storage)?
            {
                RespValue::SimpleString => {}
                RespValue::Error(msg) => {
                    return Err(StorageError::Backend {
                        backend: "redis",
                        message: format!("AUTH failed: {msg}"),
                    });
                }
                other => {
                    return Err(StorageError::Backend {
                        backend: "redis",
                        message: format!("unexpected AUTH reply: {other:?}"),
                    });
                }
            }
        }

        if self.db != 0 {
            let db_str = self.db.to_string();
            let args: Vec<&[u8]> = vec![b"SELECT", db_str.as_bytes()];
            match send_command(&mut conn, &args, self.timeout)
                .await
                .map_err(ConnError::into_storage)?
            {
                RespValue::SimpleString => {}
                RespValue::Error(msg) => {
                    return Err(StorageError::Backend {
                        backend: "redis",
                        message: format!("SELECT failed: {msg}"),
                    });
                }
                other => {
                    return Err(StorageError::Backend {
                        backend: "redis",
                        message: format!("unexpected SELECT reply: {other:?}"),
                    });
                }
            }
        }

        Ok(conn)
    }

    async fn exec(&self, args: &[&[u8]]) -> Result<RespValue, StorageError> {
        let mut guard = self.conn.lock().await;
        for attempt in 0..2 {
            // Take ownership before awaiting I/O so future cancellation drops
            // a potentially desynchronized stream instead of returning it.
            let mut conn = match guard.take() {
                Some(existing) => existing,
                None => self.connect().await?,
            };
            match send_command(&mut conn, args, self.timeout).await {
                Ok(reply) => {
                    *guard = Some(conn);
                    return Ok(reply);
                }
                Err(ConnError::EofOrReset(msg)) if attempt == 0 => {
                    tracing::debug!(error = %msg, "🔁 Reconnecting Redis connection after idle reset");
                    drop(conn);
                }
                Err(ConnError::EofOrReset(msg)) => {
                    return Err(StorageError::Backend {
                        backend: "redis",
                        message: msg,
                    });
                }
                Err(ConnError::Fatal(err)) => {
                    return Err(err);
                }
            }
        }
        Err(StorageError::Backend {
            backend: "redis",
            message: "Redis command retry exhausted".into(),
        })
    }
}

impl LockReleaser for RedisStorage {
    fn release<'a>(
        &'a self,
        name: &'a str,
        token: &'a str,
    ) -> StorageFuture<'a, Result<(), StorageError>> {
        let key = self.lock_key(name);
        let token = token.to_string();
        Box::pin(async move {
            let reply = self
                .exec(&[
                    b"EVAL",
                    UNLOCK_LUA.as_bytes(),
                    b"1",
                    key.as_bytes(),
                    token.as_bytes(),
                ])
                .await?;
            match reply {
                RespValue::Integer(_) => Ok(()),
                RespValue::Error(msg) => Err(StorageError::Backend {
                    backend: "redis",
                    message: format!("unlock failed: {msg}"),
                }),
                other => Err(StorageError::Backend {
                    backend: "redis",
                    message: format!("unexpected unlock reply: {other:?}"),
                }),
            }
        })
    }

    fn refresh<'a>(
        &'a self,
        name: &'a str,
        token: &'a str,
        ttl: Duration,
    ) -> StorageFuture<'a, Result<bool, StorageError>> {
        let key = self.lock_key(name);
        let token = token.to_string();
        let ttl_ms = (ttl.as_millis() as u64).max(1).to_string();
        Box::pin(async move {
            let reply = self
                .exec(&[
                    b"EVAL",
                    REFRESH_LOCK_LUA.as_bytes(),
                    b"1",
                    key.as_bytes(),
                    token.as_bytes(),
                    ttl_ms.as_bytes(),
                ])
                .await?;
            match reply {
                RespValue::Integer(n) => Ok(n == 1),
                RespValue::Error(msg) => Err(StorageError::Backend {
                    backend: "redis",
                    message: format!("lock refresh failed: {msg}"),
                }),
                other => Err(StorageError::Backend {
                    backend: "redis",
                    message: format!("unexpected lock refresh reply: {other:?}"),
                }),
            }
        })
    }
}

#[derive(Clone)]
struct RedisLockHandle {
    storage: Arc<RedisStorageView>,
}

struct RedisStorageView {
    address: String,
    host: String,
    username: Option<String>,
    password: Option<MaskedSecret>,
    db: u32,
    prefix: String,
    tls_connector: Option<TlsConnector>,
    timeout: Duration,
    conn: Arc<Mutex<Option<RedisConn>>>,
}

impl RedisStorage {
    fn releaser(&self) -> Arc<dyn LockReleaser> {
        let view = RedisStorageView {
            address: self.address.clone(),
            host: self.host.clone(),
            username: self.username.clone(),
            password: self.password.clone(),
            db: self.db,
            prefix: self.prefix.clone(),
            tls_connector: self.tls_connector.clone(),
            timeout: self.timeout,
            conn: Arc::clone(&self.conn),
        };
        Arc::new(RedisLockHandle {
            storage: Arc::new(view),
        })
    }
}

impl LockReleaser for RedisLockHandle {
    fn release<'a>(
        &'a self,
        name: &'a str,
        token: &'a str,
    ) -> StorageFuture<'a, Result<(), StorageError>> {
        let v = &self.storage;
        let storage = RedisStorage {
            address: v.address.clone(),
            host: v.host.clone(),
            username: v.username.clone(),
            password: v.password.clone(),
            db: v.db,
            prefix: v.prefix.clone(),
            tls_connector: v.tls_connector.clone(),
            timeout: v.timeout,
            conn: Arc::clone(&v.conn),
        };
        let name = name.to_string();
        let token = token.to_string();
        Box::pin(async move { LockReleaser::release(&storage, &name, &token).await })
    }

    fn refresh<'a>(
        &'a self,
        name: &'a str,
        token: &'a str,
        ttl: Duration,
    ) -> StorageFuture<'a, Result<bool, StorageError>> {
        let v = &self.storage;
        let storage = RedisStorage {
            address: v.address.clone(),
            host: v.host.clone(),
            username: v.username.clone(),
            password: v.password.clone(),
            db: v.db,
            prefix: v.prefix.clone(),
            tls_connector: v.tls_connector.clone(),
            timeout: v.timeout,
            conn: Arc::clone(&v.conn),
        };
        let name = name.to_string();
        let token = token.to_string();
        Box::pin(async move { LockReleaser::refresh(&storage, &name, &token, ttl).await })
    }
}

impl StorageBackend for RedisStorage {
    fn is_remote(&self) -> bool {
        true
    }

    fn backend_name(&self) -> &'static str {
        "redis"
    }

    fn get<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Result<Option<Vec<u8>>, StorageError>> {
        let key = key.to_string();
        Box::pin(async move {
            validate_key(&key)?;
            let full = self.full_key(&key);
            match self.exec(&[b"GET", full.as_bytes()]).await? {
                RespValue::Bulk(bytes) => Ok(bytes),
                RespValue::Error(msg) => Err(StorageError::Backend {
                    backend: "redis",
                    message: format!("GET failed: {msg}"),
                }),
                other => Err(StorageError::Backend {
                    backend: "redis",
                    message: format!("unexpected GET reply: {other:?}"),
                }),
            }
        })
    }

    fn put<'a>(
        &'a self,
        key: &'a str,
        value: Vec<u8>,
    ) -> StorageFuture<'a, Result<(), StorageError>> {
        let key = key.to_string();
        Box::pin(async move {
            validate_key(&key)?;
            if value.len() > MAX_VALUE_BYTES {
                return Err(StorageError::TooLarge {
                    max_bytes: MAX_VALUE_BYTES,
                });
            }
            let full = self.full_key(&key);
            match self.exec(&[b"SET", full.as_bytes(), &value]).await? {
                RespValue::SimpleString => Ok(()),
                RespValue::Error(msg) => Err(StorageError::Backend {
                    backend: "redis",
                    message: format!("SET failed: {msg}"),
                }),
                other => Err(StorageError::Backend {
                    backend: "redis",
                    message: format!("unexpected SET reply: {other:?}"),
                }),
            }
        })
    }

    fn delete<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Result<(), StorageError>> {
        let key = key.to_string();
        Box::pin(async move {
            validate_key(&key)?;
            let full = self.full_key(&key);
            match self.exec(&[b"DEL", full.as_bytes()]).await? {
                RespValue::Integer(_) => Ok(()),
                RespValue::Error(msg) => Err(StorageError::Backend {
                    backend: "redis",
                    message: format!("DEL failed: {msg}"),
                }),
                other => Err(StorageError::Backend {
                    backend: "redis",
                    message: format!("unexpected DEL reply: {other:?}"),
                }),
            }
        })
    }

    fn list<'a>(
        &'a self,
        prefix: &'a str,
        page_size: usize,
        cursor: Option<&'a str>,
    ) -> StorageFuture<'a, Result<ListPage, StorageError>> {
        let prefix = prefix.to_string();
        let initial_cursor = cursor.unwrap_or("0").to_string();
        Box::pin(async move {
            validate_prefix(&prefix)?;
            let limit = page_size.clamp(1, MAX_LIST_PAGE_SIZE);
            let count_str = limit.to_string();
            let trimmed = prefix.trim_end_matches('/');
            let raw_prefix = if trimmed.is_empty() {
                if self.prefix.is_empty() {
                    String::new()
                } else {
                    format!("{}/", self.prefix)
                }
            } else {
                format!("{}/", this_full_key(&self.prefix, trimmed))
            };
            let dir_prefix = if trimmed.is_empty() {
                None
            } else {
                Some(format!("{trimmed}/"))
            };
            let pattern = format!("{}*", escape_redis_glob(&raw_prefix));
            let mut cur = initial_cursor;
            let mut keys = Vec::new();
            let mut empty_steps = 0usize;

            loop {
                let reply = self
                    .exec(&[
                        b"SCAN",
                        cur.as_bytes(),
                        b"MATCH",
                        pattern.as_bytes(),
                        b"COUNT",
                        count_str.as_bytes(),
                    ])
                    .await?;
                let (next_cursor, batch) = match reply {
                    RespValue::Array(mut items) if items.len() == 2 => {
                        let second = items.pop().expect("two items");
                        let first = items.pop().expect("two items");
                        let next = match first {
                            RespValue::Bulk(Some(b)) => {
                                String::from_utf8(b).map_err(|_| StorageError::Backend {
                                    backend: "redis",
                                    message: "non-UTF-8 SCAN cursor".into(),
                                })?
                            }
                            _ => {
                                return Err(StorageError::Backend {
                                    backend: "redis",
                                    message: "unexpected SCAN cursor type".into(),
                                });
                            }
                        };
                        let raw_keys = match second {
                            RespValue::Array(arr) => arr,
                            _ => {
                                return Err(StorageError::Backend {
                                    backend: "redis",
                                    message: "unexpected SCAN keys array".into(),
                                });
                            }
                        };
                        (next, raw_keys)
                    }
                    RespValue::Error(msg) => {
                        return Err(StorageError::Backend {
                            backend: "redis",
                            message: format!("SCAN failed: {msg}"),
                        });
                    }
                    other => {
                        return Err(StorageError::Backend {
                            backend: "redis",
                            message: format!("unexpected SCAN reply: {other:?}"),
                        });
                    }
                };

                for item in batch {
                    if let RespValue::Bulk(Some(bytes)) = item
                        && let Ok(key) = String::from_utf8(bytes)
                        && key.starts_with(&raw_prefix)
                        && let Some(stripped) = self.strip_prefix(&key)
                        && match dir_prefix.as_deref() {
                            None => true,
                            Some(dir) => stripped == trimmed || stripped.starts_with(dir),
                        }
                    {
                        keys.push(stripped);
                    }
                }

                if next_cursor == "0" {
                    return Ok(ListPage {
                        keys,
                        next_cursor: None,
                    });
                }
                if !keys.is_empty() {
                    return Ok(ListPage {
                        keys,
                        next_cursor: Some(next_cursor),
                    });
                }
                empty_steps += 1;
                if empty_steps >= MAX_SCAN_EMPTY_STEPS {
                    return Ok(ListPage {
                        keys,
                        next_cursor: Some(next_cursor),
                    });
                }
                cur = next_cursor;
            }
        })
    }

    fn lock<'a>(
        &'a self,
        name: &'a str,
        ttl: Duration,
    ) -> StorageFuture<'a, Result<StorageLock, StorageError>> {
        let name = name.to_string();
        Box::pin(async move {
            validate_lock_name(&name)?;
            let key = self.lock_key(&name);
            let token = random_token_hex();
            let ttl_ms = (ttl.as_millis() as u64).max(1).to_string();
            let deadline = tokio::time::Instant::now() + DEFAULT_LOCK_ACQUIRE_TIMEOUT;
            let mut attempt = 0u32;

            loop {
                // Idempotent Lua acquire: safe to retry with the same owner
                // token after a socket reset without self-locking until TTL.
                match self
                    .exec(&[
                        b"EVAL",
                        LOCK_LUA.as_bytes(),
                        b"1",
                        key.as_bytes(),
                        token.as_bytes(),
                        ttl_ms.as_bytes(),
                    ])
                    .await?
                {
                    RespValue::Integer(1) => {
                        return Ok(StorageLock::new(self.releaser(), name, token, ttl));
                    }
                    RespValue::Integer(0) => {}
                    RespValue::Error(msg) => {
                        return Err(StorageError::Backend {
                            backend: "redis",
                            message: format!("lock EVAL failed: {msg}"),
                        });
                    }
                    other => {
                        return Err(StorageError::Backend {
                            backend: "redis",
                            message: format!("unexpected lock reply: {other:?}"),
                        });
                    }
                }
                if tokio::time::Instant::now() >= deadline {
                    return Err(StorageError::LockTimeout { name });
                }
                tokio::time::sleep(lock_retry_delay(attempt)).await;
                attempt = attempt.saturating_add(1);
            }
        })
    }
}

fn escape_redis_glob(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(ch, '*' | '?' | '[' | ']' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn this_full_key(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        key.to_string()
    } else {
        format!("{prefix}/{key}")
    }
}

fn resolve_redis_address(opts: &RedisBackendOptions) -> Result<(String, String), StorageError> {
    let address = if let Some(raw) = opts.address.as_deref() {
        raw.trim().to_string()
    } else {
        let host = opts.host.as_deref().unwrap_or("127.0.0.1").trim();
        let port = opts.port.unwrap_or(6379);
        if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        }
    };
    let (host, port_str) = if let Some(after) = address.strip_prefix('[') {
        let (v6, port_s) = after
            .split_once("]:")
            .ok_or_else(|| StorageError::Config(format!("invalid Redis address {address:?}")))?;
        (v6.to_string(), port_s)
    } else {
        let (h, port_s) = address
            .rsplit_once(':')
            .ok_or_else(|| StorageError::Config(format!("invalid Redis address {address:?}")))?;
        (h.to_string(), port_s)
    };
    if host.is_empty()
        || port_str.parse::<u16>().is_ok_and(|p| p == 0)
        || port_str.parse::<u16>().is_err()
    {
        return Err(StorageError::Config(format!(
            "invalid Redis address {address:?}"
        )));
    }
    Ok((address, host))
}

fn build_tls_connector(ca_root_pem: Option<&[u8]>) -> Result<TlsConnector, StorageError> {
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));

    let mut root_store = RootCertStore::empty();
    if let Some(pem) = ca_root_pem {
        let mut reader = Cursor::new(pem);
        let parsed: Vec<_> = certs(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| {
                StorageError::Config(format!("failed to parse Redis tls_ca_root PEM: {err}"))
            })?;
        let (added, _) = root_store.add_parsable_certificates(parsed);
        if added == 0 {
            return Err(StorageError::Config(
                "Redis tls_ca_root PEM contained no valid trust anchors".into(),
            ));
        }
    } else {
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| StorageError::Config(format!("Redis TLS setup failed: {err}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

#[derive(Debug)]
enum RespValue {
    SimpleString,
    Error(String),
    Integer(i64),
    Bulk(Option<Vec<u8>>),
    Array(Vec<RespValue>),
}

enum ConnError {
    EofOrReset(String),
    Fatal(StorageError),
}

impl ConnError {
    fn into_storage(self) -> StorageError {
        match self {
            Self::EofOrReset(message) => StorageError::Backend {
                backend: "redis",
                message,
            },
            Self::Fatal(err) => err,
        }
    }
}

async fn send_command(
    conn: &mut RedisConn,
    args: &[&[u8]],
    timeout: Duration,
) -> Result<RespValue, ConnError> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
    for arg in args {
        buf.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        buf.extend_from_slice(arg);
        buf.extend_from_slice(b"\r\n");
    }

    tokio::time::timeout(timeout, async {
        conn.reader.get_mut().write_all(&buf).await?;
        conn.reader.get_mut().flush().await
    })
    .await
    .map_err(|_| {
        ConnError::Fatal(StorageError::Backend {
            backend: "redis",
            message: "write timed out".into(),
        })
    })?
    .map_err(map_io_err)?;

    tokio::time::timeout(timeout, async {
        let mut remaining_bytes = MAX_VALUE_BYTES.saturating_mul(2);
        read_resp(&mut conn.reader, 0, &mut remaining_bytes).await
    })
    .await
    .map_err(|_| {
        ConnError::Fatal(StorageError::Backend {
            backend: "redis",
            message: "read timed out".into(),
        })
    })?
}

async fn read_bounded_line(
    reader: &mut BufReader<Box<dyn RedisStream>>,
    max_len: usize,
) -> Result<String, ConnError> {
    let mut out = Vec::with_capacity(64);
    loop {
        let buf = reader.fill_buf().await.map_err(map_io_err)?;
        if buf.is_empty() {
            return Err(ConnError::EofOrReset("Redis connection closed".into()));
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len().saturating_add(take) > max_len {
                return Err(ConnError::Fatal(StorageError::Backend {
                    backend: "redis",
                    message: format!("RESP line exceeded {max_len} bytes"),
                }));
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            return String::from_utf8(out).map_err(|_| {
                ConnError::Fatal(StorageError::Backend {
                    backend: "redis",
                    message: "RESP line is not valid UTF-8".into(),
                })
            });
        }
        let len = buf.len();
        if out.len().saturating_add(len) > max_len {
            return Err(ConnError::Fatal(StorageError::Backend {
                backend: "redis",
                message: format!("RESP line exceeded {max_len} bytes"),
            }));
        }
        out.extend_from_slice(buf);
        reader.consume(len);
    }
}

fn read_resp<'a>(
    reader: &'a mut BufReader<Box<dyn RedisStream>>,
    depth: usize,
    remaining_bytes: &'a mut usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<RespValue, ConnError>> + Send + 'a>>
{
    Box::pin(async move {
        if depth > 8 {
            return Err(ConnError::Fatal(StorageError::Backend {
                backend: "redis",
                message: "RESP nesting depth exceeded 8".into(),
            }));
        }
        let line = read_bounded_line(reader, MAX_RESP_LINE_BYTES).await?;
        *remaining_bytes = remaining_bytes
            .checked_sub(line.len())
            .ok_or(ConnError::Fatal(StorageError::TooLarge {
                max_bytes: MAX_VALUE_BYTES.saturating_mul(2),
            }))?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let (prefix, rest) = if let Some(first) = trimmed.chars().next() {
            (first, &trimmed[first.len_utf8()..])
        } else {
            return Err(ConnError::Fatal(StorageError::Backend {
                backend: "redis",
                message: "empty RESP line".into(),
            }));
        };
        match prefix {
            '+' => Ok(RespValue::SimpleString),
            '-' => Ok(RespValue::Error(rest.to_string())),
            ':' => {
                let val = rest.parse::<i64>().map_err(|_| {
                    ConnError::Fatal(StorageError::Backend {
                        backend: "redis",
                        message: format!("invalid RESP integer {rest:?}"),
                    })
                })?;
                Ok(RespValue::Integer(val))
            }
            '$' => {
                let len = rest.parse::<isize>().map_err(|_| {
                    ConnError::Fatal(StorageError::Backend {
                        backend: "redis",
                        message: format!("invalid RESP bulk length {rest:?}"),
                    })
                })?;
                if len < 0 {
                    return Ok(RespValue::Bulk(None));
                }
                let size = len as usize;
                if size > MAX_VALUE_BYTES {
                    return Err(ConnError::Fatal(StorageError::TooLarge {
                        max_bytes: MAX_VALUE_BYTES,
                    }));
                }
                *remaining_bytes = remaining_bytes.checked_sub(size).ok_or(ConnError::Fatal(
                    StorageError::TooLarge {
                        max_bytes: MAX_VALUE_BYTES.saturating_mul(2),
                    },
                ))?;
                let mut data = vec![0u8; size];
                reader.read_exact(&mut data).await.map_err(map_io_err)?;
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf).await.map_err(map_io_err)?;
                if &crlf != b"\r\n" {
                    return Err(ConnError::Fatal(StorageError::Backend {
                        backend: "redis",
                        message: "missing CRLF after RESP bulk string".into(),
                    }));
                }
                Ok(RespValue::Bulk(Some(data)))
            }
            '*' => {
                let count = rest.parse::<isize>().map_err(|_| {
                    ConnError::Fatal(StorageError::Backend {
                        backend: "redis",
                        message: format!("invalid RESP array length {rest:?}"),
                    })
                })?;
                if count < 0 {
                    return Ok(RespValue::Array(Vec::new()));
                }
                let len = count as usize;
                if len > 4096 {
                    return Err(ConnError::Fatal(StorageError::Backend {
                        backend: "redis",
                        message: format!("RESP array too large: {len}"),
                    }));
                }
                let mut items = Vec::with_capacity(len);
                for _ in 0..len {
                    items.push(read_resp(reader, depth + 1, remaining_bytes).await?);
                }
                Ok(RespValue::Array(items))
            }
            other => Err(ConnError::Fatal(StorageError::Backend {
                backend: "redis",
                message: format!("unsupported RESP prefix {other:?}"),
            })),
        }
    })
}

fn map_io_err(err: std::io::Error) -> ConnError {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::UnexpectedEof
        | ErrorKind::BrokenPipe
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted => ConnError::EofOrReset(err.to_string()),
        _ => ConnError::Fatal(StorageError::Backend {
            backend: "redis",
            message: err.to_string(),
        }),
    }
}
