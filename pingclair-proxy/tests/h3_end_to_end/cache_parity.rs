// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧊 HTTP/3 shares the response cache with HTTP/1.1 and HTTP/2.

use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use flate2::read::GzDecoder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

fn gunzip(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    GzDecoder::new(bytes).read_to_end(&mut out).unwrap();
    out
}

fn header_value<'a>(response: &'a H3Response, name: &str) -> Option<&'a str> {
    response
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn header_values<'a>(response: &'a H3Response, name: &str) -> Vec<&'a str> {
    response
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .collect()
}

async fn spawn_dynamic_upstream(
    handler: impl Fn(usize, &str) -> Vec<u8> + Send + Sync + 'static,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let counter = Arc::clone(&counter);
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while head.len() < 16 * 1024 && !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => head.extend_from_slice(&buf[..read]),
                    }
                }
                let text = String::from_utf8_lossy(&head);
                let hit = counter.fetch_add(1, Ordering::SeqCst) + 1;
                let response = handler(hit, &text);
                let _ = stream.write_all(&response).await;
            });
        }
    });

    (address, hits)
}

fn h3_request_method<'a>(
    server: SocketAddr,
    method: &'a str,
    path: &'a str,
    extra_headers: &'a [(&'a str, &'a str)],
) -> H3Attempt<'a> {
    H3Attempt {
        method,
        extra_headers,
        ..H3Attempt::to(server, path)
    }
}

/// 🧊 Two H3 requests to a `cache` route reach the origin once, and the hit carries `Age`.
#[tokio::test]
async fn h3_requests_hit_the_shared_response_cache() {
    let (origin, _heads, hits) = spawn_scripted_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
          Cache-Control: public, max-age=60\r\nContent-Length: 2\r\n\r\nok",
    )
    .await;
    let source = format!(
        ":443 {{\n reverse_proxy http://{origin} {{\n  cache {{\n   ttl 60s\n  }}\n }}\n}}"
    );
    let config = pingclair_config::compile(&source).unwrap();
    pingclair_proxy::server::configure_response_cache(&config.servers);
    let server = spawn_h3_server_with(|addr| {
        let mut s = config.servers[0].clone();
        s.listen = vec![addr.to_string()];
        s
    })
    .await;

    let miss = h3_get(server, "/cached-basic").await.unwrap();
    assert_eq!(miss.status, 200);
    assert_eq!(miss.body, b"ok");

    let hit = h3_get(server, "/cached-basic").await.unwrap();
    assert_eq!(hit.status, 200);
    assert_eq!(hit.body, b"ok");
    assert!(
        header_value(&hit, "age").is_some(),
        "RFC 9111 requires an Age header on a cache hit"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "two H3 requests to a cache route must reach the origin once"
    );
}

/// 🗜️ The H3 cache stores origin bytes and compresses per client on the way out,
/// keeping `HEAD` headers aligned with the encoded `GET` representation (#264).
#[tokio::test]
async fn h3_cached_entry_is_encoded_per_client_and_head_matches_get() {
    let body = "cacheable compressible h3 body ".repeat(64);
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
         Cache-Control: public, max-age=60\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes();
    let (origin, hits) = spawn_dynamic_upstream(move |_, _| response.clone()).await;
    let source = format!(
        ":443 {{\n encode gzip\n reverse_proxy http://{origin} {{\n  cache {{\n   ttl 60s\n  }}\n }}\n}}"
    );
    let config = pingclair_config::compile(&source).unwrap();
    pingclair_proxy::server::configure_response_cache(&config.servers);
    let server = spawn_h3_server_with(|addr| {
        let mut s = config.servers[0].clone();
        s.listen = vec![addr.to_string()];
        s
    })
    .await;

    let miss = h3_get_with_headers(server, "/cached-encode", &[("accept-encoding", "gzip")])
        .await
        .unwrap();
    assert_eq!(miss.status, 200);
    assert_eq!(header_value(&miss, "content-encoding"), Some("gzip"));
    assert_eq!(gunzip(&miss.body), body.as_bytes());

    let identity_hit =
        h3_get_with_headers(server, "/cached-encode", &[("accept-encoding", "identity")])
            .await
            .unwrap();
    assert_eq!(identity_hit.status, 200);
    assert_eq!(header_value(&identity_hit, "content-encoding"), None);
    assert_eq!(identity_hit.body, body.as_bytes());

    let gzip_hit = h3_get_with_headers(server, "/cached-encode", &[("accept-encoding", "gzip")])
        .await
        .unwrap();
    assert_eq!(gzip_hit.status, 200);
    assert_eq!(header_value(&gzip_hit, "content-encoding"), Some("gzip"));
    assert_eq!(gunzip(&gzip_hit.body), body.as_bytes());

    let head_hit = h3_attempt(
        h3_request_method(
            server,
            "HEAD",
            "/cached-encode",
            &[("accept-encoding", "gzip")],
        ),
        None,
    )
    .await
    .unwrap();
    assert_eq!(head_hit.status, 200);
    assert_eq!(header_value(&head_hit, "content-encoding"), Some("gzip"));
    assert!(head_hit.body.is_empty());
    assert_eq!(
        header_value(&head_hit, "content-length"),
        header_value(&gzip_hit, "content-length")
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

/// 🛡️ `header_down` applies on both misses and hits, and `private="..."` fields stay stripped.
#[tokio::test]
async fn h3_cache_applies_header_down_and_strips_private_fields() {
    let body = "shared h3 page";
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
         Cache-Control: private=\"X-User-Token\"\r\n\
         X-User-Token: first-visitor-secret\r\n\
         X-Secret: origin-only\r\n\
         X-Kept: from-origin\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes();
    let (origin, hits) = spawn_dynamic_upstream(move |_, _| response.clone()).await;
    let source = format!(
        ":443 {{\n reverse_proxy http://{origin} {{\n  header_down -X-Secret\n  header_down +X-Added added-by-proxy\n  cache {{\n   ttl 60s\n  }}\n }}\n}}"
    );
    let config = pingclair_config::compile(&source).unwrap();
    pingclair_proxy::server::configure_response_cache(&config.servers);
    let server = spawn_h3_server_with(|addr| {
        let mut s = config.servers[0].clone();
        s.listen = vec![addr.to_string()];
        s
    })
    .await;

    for attempt in 0..2 {
        let resp = h3_get(server, "/cached-private").await.unwrap();
        assert_eq!(resp.status, 200, "attempt {attempt}");
        assert_eq!(resp.body, body.as_bytes(), "attempt {attempt}");
        assert!(
            header_values(&resp, "x-secret").is_empty(),
            "x-secret must be stripped on attempt {attempt}"
        );
        assert_eq!(
            header_values(&resp, "x-added"),
            vec!["added-by-proxy"],
            "x-added must be applied on attempt {attempt}"
        );
        assert_eq!(
            header_values(&resp, "x-kept"),
            vec!["from-origin"],
            "x-kept must remain on attempt {attempt}"
        );
        assert!(
            header_value(&resp, "x-user-token").is_none(),
            "private field must not leak on attempt {attempt}"
        );
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

/// 🔀 Multiple `Vary` headers isolate variants, and `Vary: *` is never stored.
#[tokio::test]
async fn h3_cache_respects_vary_variants_and_refuses_wildcard_vary() {
    let (origin, hits) = spawn_dynamic_upstream(|hit, req_text| {
        if req_text.contains("GET /vary-star") {
            let body = format!("star-{hit}");
            return format!(
                "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nVary: *\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes();
        }
        let lang = req_text
            .lines()
            .filter_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("accept-language")
                    .then(|| v.trim())
            })
            .collect::<Vec<_>>()
            .join("+");
        let body = format!("{lang}-{hit}");
        format!(
            "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nVary: Accept-Encoding\r\nVary: Accept-Language\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    })
    .await;
    let source = format!(
        ":443 {{\n reverse_proxy http://{origin} {{\n  cache {{\n   ttl 60s\n  }}\n }}\n}}"
    );
    let config = pingclair_config::compile(&source).unwrap();
    pingclair_proxy::server::configure_response_cache(&config.servers);
    let server = spawn_h3_server_with(|addr| {
        let mut s = config.servers[0].clone();
        s.listen = vec![addr.to_string()];
        s
    })
    .await;

    let en = h3_get_with_headers(server, "/vary-multi", &[("accept-language", "en")])
        .await
        .unwrap();
    let fr = h3_get_with_headers(server, "/vary-multi", &[("accept-language", "fr")])
        .await
        .unwrap();
    assert_ne!(en.body, fr.body);
    let en_hit = h3_get_with_headers(server, "/vary-multi", &[("accept-language", "en")])
        .await
        .unwrap();
    let fr_hit = h3_get_with_headers(server, "/vary-multi", &[("accept-language", "fr")])
        .await
        .unwrap();
    assert_eq!(en_hit.body, en.body);
    assert_eq!(fr_hit.body, fr.body);
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    let s1 = h3_get(server, "/vary-star").await.unwrap();
    let s2 = h3_get(server, "/vary-star").await.unwrap();
    assert_ne!(s1.body, s2.body);
    assert_eq!(hits.load(Ordering::SeqCst), 4);
}

/// 🔁 Downstream `If-None-Match` (`304`), upstream expired `304` revalidation,
/// byte ranges (`206` / `416`), and `HEAD` cold-miss cache fill.
#[tokio::test]
async fn h3_cache_handles_revalidation_ranges_and_head_fill() {
    let payload = "0123456789";
    let (origin, hits) = spawn_dynamic_upstream(move |hit, req_text| {
        if req_text.contains("GET /stale-reval") {
            let has_inm = req_text
                .lines()
                .any(|l| l.to_ascii_lowercase().starts_with("if-none-match:"));
            if has_inm {
                return format!(
                    "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nCache-Control: max-age=60\r\nAge: 5\r\nDate: {}\r\n\r\n",
                    httpdate::fmt_http_date(std::time::SystemTime::now())
                )
                .into_bytes();
            }
            let body = format!("reval-{hit}");
            return format!(
                "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nExpires: Thu, 01 Jan 2099 00:00:00 GMT\r\n\
                 Expires: Fri, 02 Jan 2099 00:00:00 GMT\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes();
        }
        format!(
            "HTTP/1.1 200 OK\r\nETag: \"p1\"\r\nCache-Control: public, max-age=60\r\n\
             Content-Type: text/plain\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        )
        .into_bytes()
    })
    .await;
    let source = format!(
        ":443 {{\n reverse_proxy http://{origin} {{\n  cache {{\n   ttl 60s\n  }}\n }}\n}}"
    );
    let config = pingclair_config::compile(&source).unwrap();
    pingclair_proxy::server::configure_response_cache(&config.servers);
    let server = spawn_h3_server_with(|addr| {
        let mut s = config.servers[0].clone();
        s.listen = vec![addr.to_string()];
        s
    })
    .await;

    // HEAD miss populates cache with GET body for subsequent GET hit.
    let head = h3_attempt(h3_request_method(server, "HEAD", "/head-fill", &[]), None)
        .await
        .unwrap();
    assert_eq!(head.status, 200);
    assert!(head.body.is_empty());
    let get = h3_get(server, "/head-fill").await.unwrap();
    assert_eq!(get.status, 200);
    assert_eq!(get.body, payload.as_bytes());
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Downstream conditional 304 on hit.
    let not_mod = h3_get_with_headers(server, "/head-fill", &[("if-none-match", "\"p1\"")])
        .await
        .unwrap();
    assert_eq!(not_mod.status, 304);
    assert!(not_mod.body.is_empty());

    // Single range 206 and invalid range 416 on hit.
    let partial = h3_get_with_headers(server, "/head-fill", &[("range", "bytes=2-5")])
        .await
        .unwrap();
    assert_eq!(partial.status, 206);
    assert_eq!(partial.body, b"2345");
    assert_eq!(
        header_value(&partial, "content-range"),
        Some("bytes 2-5/10")
    );
    let invalid = h3_get_with_headers(server, "/head-fill", &[("range", "bytes=20-30")])
        .await
        .unwrap();
    assert_eq!(invalid.status, 416);
    assert!(invalid.body.is_empty());
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Conflicting Expires stored stale -> second request sends If-None-Match and refreshes Age.
    let first = h3_get(server, "/stale-reval").await.unwrap();
    assert_eq!(first.status, 200);
    assert_eq!(first.body, b"reval-2");
    let second = h3_get(server, "/stale-reval").await.unwrap();
    assert_eq!(second.status, 200);
    assert_eq!(second.body, b"reval-2");
    let age: u64 = header_value(&second, "age")
        .expect("revalidated hit must carry Age")
        .parse()
        .unwrap();
    assert!(
        age >= 5,
        "revalidated Age must reflect 304 Age header, got {age}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

/// 🚫 Credentials, client `no-cache`/`no-store`, `flush_interval -1`, and SSE bypass cache.
#[tokio::test]
async fn h3_cache_bypasses_credentials_no_cache_and_streaming() {
    let (origin, hits) = spawn_dynamic_upstream(|hit, req_text| {
        if req_text.contains("GET /sse") {
            return b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: max-age=60\r\nContent-Length: 9\r\n\r\ndata: ok\n".to_vec();
        }
        let body = format!("miss-{hit}");
        format!(
            "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    })
    .await;
    let source = format!(
        ":443 {{\n reverse_proxy http://{origin} {{\n  cache {{\n   ttl 60s\n  }}\n }}\n}}"
    );
    let config = pingclair_config::compile(&source).unwrap();
    pingclair_proxy::server::configure_response_cache(&config.servers);
    let server = spawn_h3_server_with(|addr| {
        let mut s = config.servers[0].clone();
        s.listen = vec![addr.to_string()];
        s
    })
    .await;

    for (path, headers) in [
        ("/bypass-auth", &[("authorization", "Bearer secret")][..]),
        ("/bypass-cookie", &[("cookie", "sid=1")][..]),
        ("/bypass-nc", &[("cache-control", "no-cache")][..]),
        ("/bypass-ns", &[("cache-control", "no-store")][..]),
        ("/sse", &[][..]),
    ] {
        let before = hits.load(Ordering::SeqCst);
        let r1 = h3_get_with_headers(server, path, headers).await.unwrap();
        let r2 = h3_get_with_headers(server, path, headers).await.unwrap();
        assert_eq!(r1.status, 200, "path {path}");
        assert_eq!(r2.status, 200, "path {path}");
        assert_eq!(
            hits.load(Ordering::SeqCst) - before,
            2,
            "path {path} must bypass cache"
        );
    }

    // flush_interval -1 route bypasses cache.
    let flush_source = format!(
        ":443 {{\n reverse_proxy http://{origin} {{\n  flush_interval -1\n  cache {{\n   ttl 60s\n  }}\n }}\n}}"
    );
    let flush_config = pingclair_config::compile(&flush_source).unwrap();
    pingclair_proxy::server::configure_response_cache(&flush_config.servers);
    let flush_server = spawn_h3_server_with(|addr| {
        let mut s = flush_config.servers[0].clone();
        s.listen = vec![addr.to_string()];
        s
    })
    .await;
    let before = hits.load(Ordering::SeqCst);
    h3_get(flush_server, "/flush").await.unwrap();
    h3_get(flush_server, "/flush").await.unwrap();
    assert_eq!(hits.load(Ordering::SeqCst) - before, 2);

    // Downstream download limit bypasses cache.
    let limit_source = format!(
        ":443 {{\n limits {{\n  download_bytes_per_sec 1000000\n }}\n reverse_proxy http://{origin} {{\n  cache {{\n   ttl 60s\n  }}\n }}\n}}"
    );
    let limit_config = pingclair_config::compile(&limit_source).unwrap();
    pingclair_proxy::server::configure_response_cache(&limit_config.servers);
    let limit_server = spawn_h3_server_with(|addr| {
        let mut s = limit_config.servers[0].clone();
        s.listen = vec![addr.to_string()];
        s
    })
    .await;
    let before = hits.load(Ordering::SeqCst);
    h3_get(limit_server, "/paced").await.unwrap();
    h3_get(limit_server, "/paced").await.unwrap();
    assert_eq!(hits.load(Ordering::SeqCst) - before, 2);
}

/// 📐 Multipart byte ranges (`206 multipart/byteranges`) and `stale-if-error`
/// fallback on `503` both work over HTTP/3.
#[tokio::test]
async fn h3_cache_serves_multipart_ranges_and_stale_if_error() {
    let stale_hits = Arc::new(AtomicUsize::new(0));
    let stale_counter = Arc::clone(&stale_hits);
    let (origin, hits) = spawn_dynamic_upstream(move |_hit, req_text| {
        if req_text.contains("GET /stale-503") {
            let n = stale_counter.fetch_add(1, Ordering::SeqCst) + 1;
            if n > 1 {
                return b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\ndown"
                    .to_vec();
            }
            return b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                     Cache-Control: public, max-age=0, stale-if-error=60\r\n\
                     Content-Length: 5\r\n\r\nstale"
                .to_vec();
        }
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
          Cache-Control: public, max-age=60\r\nContent-Length: 10\r\n\r\n0123456789"
            .to_vec()
    })
    .await;
    let source = format!(
        ":443 {{\n reverse_proxy http://{origin} {{\n  cache {{\n   ttl 60s\n  }}\n }}\n}}"
    );
    let config = pingclair_config::compile(&source).unwrap();
    pingclair_proxy::server::configure_response_cache(&config.servers);
    let server = spawn_h3_server_with(|addr| {
        let mut s = config.servers[0].clone();
        s.listen = vec![addr.to_string()];
        s
    })
    .await;

    // Warm multipart target, then request two disjoint ranges.
    let warm = h3_get(server, "/multi").await.unwrap();
    assert_eq!(warm.status, 200);
    let multi = h3_get_with_headers(server, "/multi", &[("range", "bytes=0-2, 5-7")])
        .await
        .unwrap();
    assert_eq!(multi.status, 206);
    let content_type = header_value(&multi, "content-type").unwrap_or("");
    assert!(
        content_type.starts_with("multipart/byteranges; boundary="),
        "unexpected content-type: {content_type}"
    );
    let boundary = content_type
        .split_once("boundary=")
        .map(|(_, b)| b)
        .unwrap();
    let body = std::str::from_utf8(&multi.body).unwrap();
    assert!(body.contains("Content-Range: bytes 0-2/10\r\n\r\n012"));
    assert!(body.contains("Content-Range: bytes 5-7/10\r\n\r\n567"));
    assert!(body.ends_with(&format!("\r\n--{boundary}--\r\n")));
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Populate stale-if-error entry, then serve stale copy when origin answers 503.
    let first = h3_get(server, "/stale-503").await.unwrap();
    assert_eq!(first.status, 200);
    assert_eq!(first.body, b"stale");
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let fallback = h3_get(server, "/stale-503").await.unwrap();
    assert_eq!(fallback.status, 200);
    assert_eq!(fallback.body, b"stale");
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}
