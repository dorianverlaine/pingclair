// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧪 Template rendering tests for the H1/H2 server.

use super::{go_layout_to_chrono, normalize_filter_calls, render_template};

#[test]
fn go_layout_to_chrono_converts_caddy_layouts() {
    assert_eq!(
        go_layout_to_chrono("Mon Jan 2 15:04:05 MST 2006"),
        "%a %b %-d %H:%M:%S %Z %Y"
    );
    assert_eq!(go_layout_to_chrono("2006-01-02"), "%Y-01-%d");
    assert_eq!(
        normalize_filter_calls("{{now | date \"Mon Jan 2\"}}"),
        "{{now | date(\"Mon Jan 2\")}}"
    );
}

#[test]
fn templates_render_now_date_and_include() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("part.html"), "included").unwrap();
    let source = "{{now | date \"2006-01-02\"}} {{include \"/part.html\"}}";
    let rendered = render_template(source, dir.path().to_str().unwrap()).unwrap();
    assert!(
        !rendered.contains("{{"),
        "template must be evaluated: {rendered}"
    );
    assert!(rendered.contains("included"));
    let year = rendered.split('-').next().unwrap();
    assert_eq!(
        year.len(),
        4,
        "date must render a four-digit year: {rendered}"
    );
}

#[test]
fn plain_files_are_not_treated_as_templates() {
    assert!(
        !render_template("no braces here", ".")
            .unwrap()
            .contains("{{")
    );
}
