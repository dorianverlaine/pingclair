// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔇 Extra access-log fields and named-logger selection.

use std::time::Duration;

use super::{TestServer, no_proxy_client, wait_for_captured_line};

#[tokio::test]
async fn log_append_adds_fields_and_log_name_selects_one_destination() {
    let dir = tempfile::tempdir().expect("test directory");
    let audit = dir.path().join("audit.log");
    let other = dir.path().join("other.log");
    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            log audit {{
                output file {}
                format json
            }}
            log other {{
                output file {}
                format json
            }}
            log_append trace {{path}}
            log_append mapped mapped
            log_name audit

            map {{path}} {{mapped}} {{
                /logged hello
                default unused
            }}
            respond "ok"
        }}
        "#,
        audit.display(),
        other.display()
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/logged"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);

    let recorded =
        wait_for_captured_line(&audit, "\"path\":\"/logged\"", Duration::from_secs(10)).await;
    assert!(
        recorded.contains("\"trace\":\"/logged\""),
        "log_append must resolve a placeholder: {recorded}"
    );
    assert!(
        recorded.contains("\"mapped\":\"hello\""),
        "log_append must read a request variable by its bare name: {recorded}"
    );
    assert!(
        std::fs::read_to_string(&other)
            .unwrap_or_default()
            .is_empty(),
        "log_name must select the named logger instead of every destination"
    );
}

#[tokio::test]
async fn format_filter_deletes_individual_headers_in_json_access_log() {
    let dir = tempfile::tempdir().expect("test directory");
    let access = dir.path().join("access.log");
    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            log {{
                output file {}
                format filter {{
                    wrap json
                    fields {{
                        request>headers>Cf-Access-Jwt-Assertion delete
                        request_headers>cf-access-authenticated-user-email delete
                        response_headers>set-cookie delete
                    }}
                }}
            }}

            header Set-Cookie "session=resp-secret"
            respond "ok"
        }}
        "#,
        access.display()
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/healthz"))
        .header("Cf-Access-Jwt-Assertion", "dummy-jwt")
        .header("Cf-Access-Authenticated-User-Email", "test@example.com")
        .header("X-Keep", "visible")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);

    let recorded =
        wait_for_captured_line(&access, "\"path\":\"/healthz\"", Duration::from_secs(10)).await;
    let line = recorded
        .lines()
        .find(|line| line.contains("\"path\":\"/healthz\""))
        .expect("healthz access log line present");
    let value: serde_json::Value =
        serde_json::from_str(line).expect("access log line is valid JSON");
    let req_headers = value["request_headers"]
        .as_object()
        .expect("request_headers object present");
    assert!(
        !req_headers.contains_key("cf-access-jwt-assertion"),
        "cf-access-jwt-assertion must be deleted: {value}"
    );
    assert!(
        !req_headers.contains_key("cf-access-authenticated-user-email"),
        "cf-access-authenticated-user-email must be deleted: {value}"
    );
    assert_eq!(
        req_headers.get("x-keep").and_then(|v| v.as_str()),
        Some("visible")
    );
    let resp_headers = value["response_headers"]
        .as_object()
        .expect("response_headers object present");
    assert!(
        !resp_headers.contains_key("set-cookie"),
        "set-cookie must be deleted from response_headers: {value}"
    );
    assert!(
        resp_headers.contains_key("content-type"),
        "unrelated response header must remain: {value}"
    );
    assert!(!line.contains("dummy-jwt"));
    assert!(!line.contains("test@example.com"));
    assert!(!line.contains("resp-secret"));
}

#[tokio::test]
async fn transform_json_template_emits_valid_json_and_supports_indexed_header() {
    let dir = tempfile::tempdir().expect("test directory");
    let access = dir.path().join("transform.log");
    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            log {{
                output file {}
                format transform `{{"ts":"{{ts}}","nested":{{"status":{{status}},"path":"{{path}}","referer":"{{request>headers>Referer>0}}"}}}}` {{
                    time_format rfc3339_nano
                }}
            }}

            respond "ok"
        }}
        "#,
        access.display()
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/json-log"))
        .header("Referer", "https://ref.example.com/?token=secret")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);

    let recorded =
        wait_for_captured_line(&access, "\"path\":\"/json-log\"", Duration::from_secs(10)).await;
    let line = recorded
        .lines()
        .find(|line| line.contains("\"path\":\"/json-log\""))
        .expect("transform JSON access log line present");
    let value: serde_json::Value =
        serde_json::from_str(line).expect("transform JSON line is valid JSON");
    assert_eq!(value["nested"]["status"], 200);
    assert_eq!(value["nested"]["path"], "/json-log");
    assert_eq!(
        value["nested"]["referer"],
        "https://ref.example.com/?token=REDACTED"
    );
    assert!(!line.contains("secret"));
}
