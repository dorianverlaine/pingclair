// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧩 CLI integration tests for third-party Caddy module diagnostics (#356).

use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn cli_list_modules_packages_reads_registry_packages() {
    let bin = env!("CARGO_BIN_EXE_pingclair");

    let packages = Command::new(bin)
        .args(["list-modules", "--packages"])
        .output()
        .expect("run list-modules --packages");
    assert!(
        packages.status.success(),
        "{}",
        String::from_utf8_lossy(&packages.stderr)
    );
    let text = String::from_utf8_lossy(&packages.stdout);
    assert!(
        text.contains("pingclair.handlers.jwt pingclair caddy_module=github.com/ggicci/caddy-jwt"),
        "expected jwt package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains(
            "pingclair.handlers.trace pingclair caddy_module=github.com/greenpau/caddy-trace"
        ),
        "expected trace package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains(
            "pingclair.logging.encoders.transform pingclair caddy_module=github.com/caddyserver/transform-encoder"
        ),
        "expected transform encoder package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains(
            "pingclair.handlers.rate_limit pingclair caddy_module=github.com/mholt/caddy-ratelimit"
        ),
        "expected rate_limit package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains("pingclair.layer4 pingclair caddy_module=github.com/mholt/caddy-l4"),
        "expected layer4 package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains("dns.providers.alidns pingclair caddy_module=github.com/caddy-dns/alidns"),
        "expected alidns DNS package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains(
            "dns.providers.cloudflare pingclair caddy_module=github.com/caddy-dns/cloudflare"
        ),
        "expected cloudflare DNS package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains("dns.providers.desec pingclair caddy_module=github.com/caddy-dns/desec"),
        "expected desec DNS package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains(
            "dns.providers.digitalocean pingclair caddy_module=github.com/caddy-dns/digitalocean"
        ),
        "expected digitalocean DNS package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains("dns.providers.dnspod pingclair caddy_module=github.com/caddy-dns/dnspod"),
        "expected dnspod DNS package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains("dns.providers.duckdns pingclair caddy_module=github.com/caddy-dns/duckdns"),
        "expected duckdns DNS package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains("dns.providers.hetzner pingclair caddy_module=github.com/caddy-dns/hetzner"),
        "expected hetzner DNS package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains("dns.providers.rfc2136 pingclair caddy_module=github.com/caddy-dns/rfc2136"),
        "expected rfc2136 DNS package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains("dns.providers.route53 pingclair caddy_module=github.com/caddy-dns/route53"),
        "expected route53 DNS package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains(
            "pingclair.ip_sources.cloudflare pingclair caddy_module=github.com/WeidiDeng/caddy-cloudflare-ip"
        ),
        "expected cloudflare ip_source package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains(
            "pingclair.filesystems.s3 pingclair caddy_module=github.com/sagikazarmark/caddy-fs-s3"
        ),
        "expected s3 filesystem package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains("pingclair.filesystems.local pingclair\n"),
        "expected local filesystem package in --packages output: {text}"
    );
    assert!(
        text.contains(
            "pingclair.matchers.maxmind_geolocation pingclair caddy_module=github.com/porech/caddy-maxmind-geolocation"
        ),
        "expected maxmind_geolocation matcher package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains(
            "pingclair.storage.redis pingclair caddy_module=github.com/pberkel/caddy-storage-redis"
        ),
        "expected redis storage package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains("pingclair.storage.s3 pingclair caddy_module=github.com/ss098/certmagic-s3"),
        "expected s3 storage package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains(
            "pingclair.geoip2 pingclair caddy_module=github.com/zhangjiayin/caddy-geoip2"
        ),
        "expected geoip2 package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains(
            "pingclair.handlers.geoip2_vars pingclair caddy_module=github.com/zhangjiayin/caddy-geoip2"
        ),
        "expected geoip2_vars package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains(
            "pingclair.handlers.replace pingclair caddy_module=github.com/caddyserver/replace-response"
        ),
        "expected replace package_url and caddy_module in --packages output: {text}"
    );
    assert!(
        text.contains("pingclair.handlers.replace_status pingclair\n"),
        "expected replace_status package in --packages output: {text}"
    );
    assert!(
        text.contains("http.handlers.reverse_proxy pingclair\n"),
        "expected built-in module package in --packages output: {text}"
    );

    let json = Command::new(bin)
        .args(["list-modules", "--json"])
        .output()
        .expect("run list-modules --json");
    assert!(json.status.success());
    let records: serde_json::Value = serde_json::from_slice(&json.stdout).expect("parse JSON");
    let array = records.as_array().expect("JSON array");
    let find_row = |name: &str| -> &serde_json::Value {
        array
            .iter()
            .find(|row| row["module_name"] == name)
            .unwrap_or_else(|| panic!("missing `{name}` in list-modules --json"))
    };
    assert_eq!(
        find_row("http.handlers.reverse_proxy")["package_url"],
        "pingclair"
    );
    assert!(
        find_row("http.handlers.reverse_proxy")
            .get("caddy_module")
            .is_none()
    );
    for (name, caddy_pkg) in [
        ("pingclair.handlers.jwt", "github.com/ggicci/caddy-jwt"),
        (
            "pingclair.handlers.trace",
            "github.com/greenpau/caddy-trace",
        ),
        (
            "pingclair.handlers.replace",
            "github.com/caddyserver/replace-response",
        ),
        (
            "pingclair.logging.encoders.transform",
            "github.com/caddyserver/transform-encoder",
        ),
        (
            "pingclair.handlers.rate_limit",
            "github.com/mholt/caddy-ratelimit",
        ),
        ("pingclair.layer4", "github.com/mholt/caddy-l4"),
        ("dns.providers.alidns", "github.com/caddy-dns/alidns"),
        (
            "dns.providers.cloudflare",
            "github.com/caddy-dns/cloudflare",
        ),
        ("dns.providers.desec", "github.com/caddy-dns/desec"),
        (
            "dns.providers.digitalocean",
            "github.com/caddy-dns/digitalocean",
        ),
        ("dns.providers.dnspod", "github.com/caddy-dns/dnspod"),
        ("dns.providers.duckdns", "github.com/caddy-dns/duckdns"),
        ("dns.providers.hetzner", "github.com/caddy-dns/hetzner"),
        ("dns.providers.rfc2136", "github.com/caddy-dns/rfc2136"),
        ("dns.providers.route53", "github.com/caddy-dns/route53"),
        (
            "pingclair.ip_sources.cloudflare",
            "github.com/WeidiDeng/caddy-cloudflare-ip",
        ),
        (
            "pingclair.filesystems.s3",
            "github.com/sagikazarmark/caddy-fs-s3",
        ),
        (
            "pingclair.matchers.maxmind_geolocation",
            "github.com/porech/caddy-maxmind-geolocation",
        ),
        (
            "pingclair.storage.redis",
            "github.com/pberkel/caddy-storage-redis",
        ),
        ("pingclair.storage.s3", "github.com/ss098/certmagic-s3"),
        ("pingclair.geoip2", "github.com/zhangjiayin/caddy-geoip2"),
        (
            "pingclair.handlers.geoip2_vars",
            "github.com/zhangjiayin/caddy-geoip2",
        ),
    ] {
        let row = find_row(name);
        assert_eq!(row["package_url"], "pingclair", "{row}");
        assert_eq!(row["caddy_module"], caddy_pkg, "{row}");
    }
}

#[test]
fn cli_adapt_report_diagnoses_all_module_directives_and_exits_by_readiness() {
    let bin = env!("CARGO_BIN_EXE_pingclair");
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. Mixed file with native + out-of-process + refused directives.
    let mixed_path = dir.path().join("mixed.Caddyfile");
    std::fs::write(
        &mixed_path,
        "{\n\tlayer4 {\n\t\t:9443 {\n\t\t\troute {\n\t\t\t\tproxy 127.0.0.1:5432\n\t\t\t}\n\t\t}\n\t}\n}\n\
         :8080 {\n\trate_limit 10 1m\n\tsecurity {\n\t}\n\tcoraza_waf {\n\t}\n}\n",
    )
    .expect("write mixed Caddyfile");

    let mixed_report = Command::new(bin)
        .args(["adapt", "-c"])
        .arg(&mixed_path)
        .arg("--report")
        .output()
        .expect("run adapt --report on mixed file");
    assert!(
        !mixed_report.status.success(),
        "adapt --report must exit non-zero when blockers exist"
    );
    let out = String::from_utf8_lossy(&mixed_report.stdout);
    assert!(
        out.contains("4 third-party module directive(s) found (2 native, 0 tracked, 1 out-of-process, 1 refused)"),
        "unexpected report header: {out}"
    );
    assert!(out.contains("github.com/mholt/caddy-l4"), "{out}");
    assert!(out.contains("github.com/mholt/caddy-ratelimit"), "{out}");
    assert!(out.contains("github.com/greenpau/caddy-security"), "{out}");
    assert!(
        out.contains("github.com/corazawaf/coraza-caddy/v2"),
        "{out}"
    );

    // 2. Native-only file via stdin (`-c - --report`) succeeds with exit 0.
    let mut child = Command::new(bin)
        .args(["adapt", "-c", "-", "--report"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn adapt -c - --report");
    child
        .stdin
        .take()
        .expect("stdin pipe")
        .write_all(
            b"{\n\tservers {\n\t\ttrusted_proxies cloudflare\n\t}\n}\n:8080 {\n\trate_limit 10 1m\n\trespond \"ok\"\n}\n",
        )
        .expect("write stdin");
    let native_report = child.wait_with_output().expect("wait for adapt --report");
    assert!(
        native_report.status.success(),
        "native-only report must exit 0. stderr: {}",
        String::from_utf8_lossy(&native_report.stderr)
    );
    let native_out = String::from_utf8_lossy(&native_report.stdout);
    assert!(
        native_out.contains("2 third-party module directive(s) found (2 native"),
        "{native_out}"
    );
    assert!(
        native_out.contains("Result: ready to adapt."),
        "{native_out}"
    );

    // 3. Normal `validate` on a module directive never reports it as a typo.
    let security_path = dir.path().join("security.Caddyfile");
    std::fs::write(&security_path, ":8080 {\n\tsecurity {\n\t}\n}\n")
        .expect("write security Caddyfile");
    let validate_err = Command::new(bin)
        .arg("validate")
        .arg(&security_path)
        .output()
        .expect("run validate");
    assert!(!validate_err.status.success());
    let stderr = String::from_utf8_lossy(&validate_err.stderr);
    assert!(!stderr.contains("Unknown directive"), "{stderr}");
    assert!(
        stderr.contains("github.com/greenpau/caddy-security"),
        "{stderr}"
    );
    assert!(stderr.contains("forward_auth"), "{stderr}");
}
