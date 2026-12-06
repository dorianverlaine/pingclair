// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🪵 End-to-end real-binary verification for `format transform` access logs
//! and the route-scoped `trace` inspector (#363).

use super::{Duration, TestServer, no_proxy_client};
use serde_json::Value;
use std::path::Path;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn wait_for_file_contains(path: &Path, needle: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let contents = std::fs::read_to_string(path).unwrap_or_default();
        if contents.contains(needle) {
            return contents;
        }
        assert!(
            Instant::now() < deadline,
            "{} never received {needle:?}; current contents:\n{contents}",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn spawn_streaming_upstream(body: Vec<u8>) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind streaming upstream");
    let address = listener.local_addr().expect("upstream addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let payload = body.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    head.extend_from_slice(&buf[..n]);
                    if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                        let header_str = String::from_utf8_lossy(&head[..pos]);
                        let content_len = header_str
                            .lines()
                            .find_map(|line| {
                                let (name, val) = line.split_once(':')?;
                                name.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| val.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        let already_read = head.len() - (pos + 4);
                        let mut remaining = content_len.saturating_sub(already_read);
                        while remaining > 0 {
                            let Ok(m) = stream.read(&mut buf).await else {
                                return;
                            };
                            if m == 0 {
                                break;
                            }
                            remaining = remaining.saturating_sub(m);
                        }
                        break;
                    }
                }
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                if stream.write_all(header.as_bytes()).await.is_err() {
                    return;
                }
                for chunk in payload.chunks(4096) {
                    if stream.write_all(chunk).await.is_err() {
                        return;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    address
}

#[tokio::test]
async fn transform_access_logs_format_clf_and_redact_custom_templates() {
    let log_dir = tempfile::tempdir().expect("tempdir for access logs");
    let clf_path = log_dir.path().join("clf.log");
    let custom_path = log_dir.path().join("custom.log");
    let filter_path = log_dir.path().join("filter.log");

    let config = format!(
        r#"
        {{
            admin off
            log clf {{
                output file {clf_path}
                format transform "{{common_log}}"
            }}
            log custom {{
                output file {custom_path}
                format transform "{{request>method}}\t{{request>uri}}\t{{status}}\t{{request>headers>Authorization>[0]}}\t{{request>headers>Cookie>[0]}}\t{{request>headers>X-Tag>[0]}}\t{{resp_headers>Set-Cookie>[0]}}" {{
                    time_format iso8601
                }}
            }}
            log wrapped {{
                output file {filter_path}
                format filter {{
                    fields {{
                        user_agent delete
                    }}
                    wrap transform "{{request>method}} {{request>uri}} {{user_agent}} {{status}}"
                }}
            }}
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            log clf
            log custom
            log wrapped
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            route /items/* {{
                header Set-Cookie "session=respsecret; HttpOnly"
                respond "hello" 201
            }}
        }}
        "#,
        clf_path = clf_path.display(),
        custom_path = custom_path.display(),
        filter_path = filter_path.display(),
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = no_proxy_client();
    let url = format!(
        "http://{}/items/42?api_key=topsecret&ok=1",
        server.address(0)
    );
    let response = client
        .get(&url)
        .header("Authorization", "Bearer supersecret")
        .header("Cookie", "sid=cookie123")
        .header("User-Agent", "pingclair-test-ua/1.0")
        .header("X-Tag", "alpha")
        .send()
        .await
        .expect("send request to /items/42");
    assert_eq!(response.status(), 201);
    assert_eq!(response.text().await.expect("response body"), "hello");

    let clf_contents = wait_for_file_contains(&clf_path, "\"GET /items/42?").await;
    let clf_line = clf_contents
        .lines()
        .find(|line| line.contains("/items/42"))
        .expect("CLF request line");
    assert!(
        clf_line.contains("\"GET /items/42?api_key=REDACTED&ok=1 HTTP/1.1\" 201 5"),
        "unexpected CLF line: {clf_line}"
    );
    assert!(
        !clf_contents.contains("topsecret")
            && !clf_contents.contains("supersecret")
            && !clf_contents.contains("cookie123")
            && !clf_contents.contains("respsecret"),
        "CLF log leaked a secret:\n{clf_contents}"
    );

    let custom_contents = wait_for_file_contains(&custom_path, "/items/42").await;
    let custom_line = custom_contents
        .lines()
        .find(|line| line.contains("/items/42"))
        .expect("custom template request line");
    assert_eq!(
        custom_line,
        "GET\t/items/42?api_key=REDACTED&ok=1\t201\tREDACTED\tREDACTED\talpha\tREDACTED"
    );

    let wrapped_contents = wait_for_file_contains(&filter_path, "/items/42").await;
    let wrapped_line = wrapped_contents
        .lines()
        .find(|line| line.contains("/items/42"))
        .expect("wrapped transform line");
    assert_eq!(wrapped_line, "GET /items/42?api_key=REDACTED&ok=1 - 201");
}

#[tokio::test]
async fn trace_handler_scopes_debug_masking_and_streaming_body_prefix() {
    let mut upstream_body = b"HEAD-32-BYTES-MARKER-0123456789!".to_vec();
    assert_eq!(upstream_body.len(), 32);
    upstream_body.extend(std::iter::repeat_n(b'Z', 100_000 - 32 - 24));
    upstream_body.extend_from_slice(b"TAIL-NEVER-LOGGED-MARKER");
    assert_eq!(upstream_body.len(), 100_000);
    let upstream_addr = spawn_streaming_upstream(upstream_body.clone()).await;

    let log_dir = tempfile::tempdir().expect("tempdir for process log");
    let proc_log_path = log_dir.path().join("process.log");

    // 🪵 Deliberately omit global `level debug`; `trace` opens `http.handlers.trace`
    // only for matched routes while keeping untraced traffic silent.
    let config = format!(
        r#"
        {{
            admin off
            log {{
                output file {proc_log}
                format json
            }}
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond /quiet "quiet-ok" 200
            route /inspect/* {{
                trace {{
                    tag origin-debug
                    level debug
                    body 32
                }}
                header Set-Cookie "s=secretcookie; HttpOnly"
                reverse_proxy http://{upstream}
            }}
            route /local-trace/* {{
                trace {{
                    tag local-debug
                    level debug
                    body 20
                }}
                header Set-Cookie "l=localsecret; HttpOnly"
                respond "LOCAL-RESP-0123456789-TAIL" 201
            }}
        }}
        "#,
        proc_log = proc_log_path.display(),
        upstream = upstream_addr,
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = no_proxy_client();
    let quiet_resp = client
        .get(format!("http://{}/quiet", server.address(0)))
        .send()
        .await
        .expect("GET /quiet");
    assert_eq!(quiet_resp.status(), 200);
    assert_eq!(quiet_resp.text().await.expect("quiet text"), "quiet-ok");

    let req_body = b"REQ-PREFIX-0123456789-ABCDEFGHIJ-PADDING-REQ-TAIL-OMITTED";
    let traced_resp = client
        .post(format!(
            "http://{}/inspect/upload?token=mysecret99&view=1",
            server.address(0)
        ))
        .header("Authorization", "Bearer secretjwt")
        .header("Cookie", "c=1")
        .header("X-Inspect-Header", "visible")
        .body(&req_body[..])
        .send()
        .await
        .expect("POST /inspect/upload");
    assert_eq!(traced_resp.status(), 200);
    let received_body = traced_resp.bytes().await.expect("streaming body");
    assert_eq!(received_body.len(), 100_000);
    assert_eq!(received_body.as_ref(), upstream_body.as_slice());

    let contents =
        wait_for_file_contains(&proc_log_path, "\"target\":\"http.handlers.trace\"").await;

    let mut trace_records = Vec::new();
    for line in contents.lines().filter(|line| !line.is_empty()) {
        if let Ok(parsed) = serde_json::from_str::<Value>(line)
            && parsed.get("target").and_then(Value::as_str) == Some("http.handlers.trace")
        {
            trace_records.push(parsed);
        }
    }
    assert_eq!(
        trace_records.len(),
        1,
        "only the traced route must emit `http.handlers.trace`:\n{contents}"
    );

    let record = &trace_records[0];
    assert_eq!(record["level"], "DEBUG");
    let fields = &record["fields"];
    assert_eq!(fields["tag"], "origin-debug");
    assert_eq!(fields["method"], "POST");
    assert_eq!(fields["status"], 200);
    assert_eq!(fields["response_bytes"], 100_000);

    let uri = fields["uri"].as_str().expect("uri field");
    assert!(uri.contains("token=REDACTED"), "uri={uri}");
    assert!(uri.contains("view=1"), "uri={uri}");

    let req_headers = fields["request_headers"]
        .as_str()
        .expect("request_headers field");
    assert!(
        req_headers.contains("\"authorization\": \"REDACTED\""),
        "{req_headers}"
    );
    assert!(
        req_headers.contains("\"cookie\": \"REDACTED\""),
        "{req_headers}"
    );
    assert!(
        req_headers.contains("\"x-inspect-header\": \"visible\""),
        "{req_headers}"
    );

    let resp_headers = fields["response_headers"]
        .as_str()
        .expect("response_headers field");
    assert!(
        resp_headers.contains("\"set-cookie\": \"REDACTED\""),
        "{resp_headers}"
    );

    let req_body_field = fields["request_body"].as_str().expect("request_body field");
    assert!(
        req_body_field.contains("REQ-PREFIX-0123456789-ABCDEFGHIJ")
            && req_body_field.contains("captured_bytes: 32")
            && req_body_field.contains("truncated: true"),
        "unexpected request_body view: {req_body_field}"
    );

    let resp_body_field = fields["response_body"]
        .as_str()
        .expect("response_body field");
    assert!(
        resp_body_field.contains("HEAD-32-BYTES-MARKER-0123456789!")
            && resp_body_field.contains("captured_bytes: 32")
            && resp_body_field.contains("total_bytes: 100000")
            && resp_body_field.contains("truncated: true"),
        "unexpected response_body view: {resp_body_field}"
    );

    // 🛡️ Confirm zero unmasked secrets, zero `/quiet` trace events, and zero tail bytes in the process log.
    assert!(
        !contents.contains("mysecret99")
            && !contents.contains("secretjwt")
            && !contents.contains("secretcookie")
            && !contents.contains("TAIL-NEVER-LOGGED-MARKER")
            && !contents.contains("REQ-TAIL-OMITTED")
            && !contents.contains("/quiet"),
        "sensitive or untraced material leaked into process log:\n{contents}"
    );

    // 🎯 Verify a local `respond` route also captures `request_body` and `response_body` (#363).
    let local_resp = client
        .post(format!(
            "http://{}/local-trace/echo?api_key=localkey",
            server.address(0)
        ))
        .header("Authorization", "Bearer localjwt")
        .body("LOCAL-REQ-0123456789-TAIL")
        .send()
        .await
        .expect("POST /local-trace/echo");
    assert_eq!(local_resp.status(), 201);
    assert_eq!(
        local_resp.text().await.expect("local body"),
        "LOCAL-RESP-0123456789-TAIL"
    );

    let local_contents = wait_for_file_contains(&proc_log_path, "\"tag\":\"local-debug\"").await;
    let local_record = local_contents
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|parsed| parsed["fields"]["tag"] == "local-debug")
        .expect("local-debug trace record");
    let local_fields = &local_record["fields"];
    let local_req_body = local_fields["request_body"]
        .as_str()
        .expect("local req body");
    assert!(
        local_req_body.contains("LOCAL-REQ-0123456789")
            && local_req_body.contains("captured_bytes: 20")
            && local_req_body.contains("truncated: true"),
        "unexpected local request_body: {local_req_body}"
    );
    let local_resp_body = local_fields["response_body"]
        .as_str()
        .expect("local resp body");
    assert!(
        local_resp_body.contains("LOCAL-RESP-012345678")
            && local_resp_body.contains("captured_bytes: 20")
            && local_resp_body.contains("truncated: true"),
        "unexpected local response_body: {local_resp_body}"
    );
    assert!(
        !local_contents.contains("localkey")
            && !local_contents.contains("localjwt")
            && !local_contents.contains("localsecret"),
        "local trace leaked secrets:\n{local_contents}"
    );
}
