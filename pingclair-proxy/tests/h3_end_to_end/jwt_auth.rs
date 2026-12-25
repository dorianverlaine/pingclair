// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔐 In-process `jwt` verification, `401` non-fallthrough, and `{http.auth.claims.*}`
//! placeholder resolution over HTTP/3.

use super::*;

fn header_value<'a>(response: &'a H3Response, name: &str) -> Option<&'a str> {
    response
        .headers
        .iter()
        .find(|(field, _)| field.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

#[tokio::test]
async fn h3_jwt_enforces_401_without_fallthrough_and_resolves_claims() {
    // 🔐 Deterministic HS256 secret: "0123456789abcdef0123456789abcdef" in base64.
    let secret_b64 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    let server = spawn_h3_from_pingclairfile(&format!(
        r#":443 {{
            route /api/* {{
                header X-Tenant {{http.auth.claims.tenant}}
                jwt {{
                    secret HS256 {secret_b64}
                    allow_any_issuer
                    allow_any_audience
                }}
                @admin vars {{http.auth.claims.role}} admin
                respond @admin "h3-admin:{{http.auth.claims.sub}}" 200
                respond "h3-forbidden" 403
            }}
        }}"#
    ))
    .await;

    // 🚫 A missing `Authorization` header fails closed with `401` and never falls through to `respond`.
    let missing = h3_get(server, "/api/check").await.unwrap();
    assert_eq!(missing.status, 401);
    assert_eq!(header_value(&missing, "www-authenticate"), Some("Bearer"));
    assert_eq!(header_value(&missing, "x-tenant"), Some(""));
    assert_eq!(String::from_utf8_lossy(&missing.body), "Unauthorized");

    // 🛡️ A token signed with `alg: none` is refused with `invalid_token` before any later handler runs.
    let none_tok = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhbGljZSIsInJvbGUiOiJhZG1pbiIsInRlbmFudCI6ImFjbWUiLCJleHAiOjQxMDI0NDQ4MDB9.c2ln";
    let none_header = format!("Bearer {none_tok}");
    let rejected = h3_attempt(
        H3Attempt {
            extra_headers: &[("authorization", none_header.as_str())],
            ..H3Attempt::to(server, "/api/check")
        },
        None,
    )
    .await
    .unwrap();
    assert_eq!(rejected.status, 401);
    assert_eq!(
        header_value(&rejected, "www-authenticate"),
        Some("Bearer error=\"invalid_token\"")
    );
    assert_eq!(header_value(&rejected, "x-tenant"), Some(""));

    // 🔐 A valid viewer token passes `jwt`, refreshes `X-Tenant`, declines `@admin`, and receives `403`.
    let viewer_tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJib2IiLCJyb2xlIjoidmlld2VyIiwidGVuYW50IjoiYmV0YSIsImV4cCI6NDEwMjQ0NDgwMH0.Fa2lu0ncdyoeBBRmHQANHi6Ri8iSFAHmempg40_xOrU";
    let viewer_header = format!("Bearer {viewer_tok}");
    let forbidden = h3_attempt(
        H3Attempt {
            extra_headers: &[("authorization", viewer_header.as_str())],
            ..H3Attempt::to(server, "/api/check")
        },
        None,
    )
    .await
    .unwrap();
    assert_eq!(forbidden.status, 403);
    assert_eq!(String::from_utf8_lossy(&forbidden.body), "h3-forbidden");
    assert_eq!(header_value(&forbidden, "x-tenant"), Some("beta"));

    // 🎯 A valid admin token refreshes `X-Tenant`, matches `@admin`, and expands `{http.auth.claims.sub}` in the body.
    let valid_tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsInJvbGUiOiJhZG1pbiIsInRlbmFudCI6ImFjbWUiLCJleHAiOjQxMDI0NDQ4MDB9.AOqCxe4qDjD1ueXlXQS9usb6LO2kROLrI2QTu71xkPc";
    let valid_header = format!("Bearer {valid_tok}");
    let ok = h3_attempt(
        H3Attempt {
            extra_headers: &[("authorization", valid_header.as_str())],
            ..H3Attempt::to(server, "/api/check")
        },
        None,
    )
    .await
    .unwrap();
    assert_eq!(ok.status, 200);
    assert_eq!(String::from_utf8_lossy(&ok.body), "h3-admin:alice");
    assert_eq!(header_value(&ok, "x-tenant"), Some("acme"));
}
