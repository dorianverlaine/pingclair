// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🗜️ Content-type eligibility tests for response compression.

use super::*;

#[test]
fn default_types_cover_text_json_xml_javascript_and_svg() {
    assert!(is_compressible_content_type(
        "text/html; charset=utf-8",
        &[]
    ));
    assert!(is_compressible_content_type("application/json", &[]));
    assert!(is_compressible_content_type(
        "application/problem+json",
        &[]
    ));
    assert!(is_compressible_content_type("application/rss+xml", &[]));
    assert!(is_compressible_content_type("application/javascript", &[]));
    assert!(is_compressible_content_type("image/svg+xml", &[]));
    assert!(!is_compressible_content_type("image/png", &[]));
}

#[test]
fn configured_types_replace_defaults_and_ignore_case() {
    let configured = vec!["application/wasm".to_string(), "FONT/*".to_string()];
    assert!(is_compressible_content_type(
        "application/wasm",
        &configured
    ));
    assert!(is_compressible_content_type(
        "font/ttf; charset=binary",
        &configured
    ));
    assert!(!is_compressible_content_type("text/plain", &configured));
}

#[test]
fn all_types_wildcard_matches_any_nonempty_mime() {
    let configured = vec!["*/*".to_string()];
    assert!(is_compressible_content_type(
        "application/octet-stream",
        &configured
    ));
    assert!(!is_compressible_content_type("", &configured));
}
