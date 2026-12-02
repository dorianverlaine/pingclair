// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌍 Real-binary end-to-end verification for the `maxmind_geolocation`
//! matcher (#358): country, numeric ASN, IPinfo Lite MMDB schema, IPv6, `UNK`,
//! `not { maxmind_geolocation … }`, CLI `validate` fail-closed errors, Admin
//! `/load` protection, and disk rotation across reload.

use super::*;
use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../pingclair-core/tests/fixtures")
        .join(name)
}

#[tokio::test]
async fn geoip_country_asn_and_ipinfo_matchers_filter_requests_end_to_end() {
    let country_db = fixture("country_primary.mmdb");
    let asn_db = fixture("asn_primary.mmdb");
    let ipinfo_db = fixture("ipinfo_lite_primary.mmdb");

    let config = format!(
        r#"
{{
    admin off
    servers {{
        trusted_proxies static 127.0.0.1/32
    }}
}}

http://__PINGCLAIR_TEST_LISTEN__ {{
    @process_readiness path __PINGCLAIR_TEST_READINESS_PATH__
    respond @process_readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

    @country_denied {{
        not {{
            maxmind_geolocation {{
                db_path "{country}"
                deny_countries KP RU
            }}
        }}
    }}
    @country_allowed {{
        maxmind_geolocation {{
            db_path "{country}"
            allow_countries US TW UNK
            deny_countries TW
        }}
    }}
    @allowed_asn {{
        maxmind_geolocation {{
            db_path "{asn}"
            allow_asn 64496 AS15169
        }}
    }}
    @allowed_ipinfo {{
        maxmind_geolocation {{
            db_path "{ipinfo}"
            allow_countries US TW
            allow_asn AS13335 3462
        }}
    }}

    handle /country/* {{
        respond @country_denied "blocked-country" 403
        respond @country_allowed "allowed-country" 200
        respond "denied-country" 403
    }}

    handle /asn/* {{
        respond @allowed_asn "allowed-asn" 200
        respond "denied-asn" 403
    }}

    handle /ipinfo/* {{
        respond @allowed_ipinfo "allowed-ipinfo" 200
        respond "denied-ipinfo" 403
    }}
}}
"#,
        country = country_db.display(),
        asn = asn_db.display(),
        ipinfo = ipinfo_db.display(),
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let send_with_ip = |path: &str, client_ip: &str| {
        client
            .get(server.url(0, path))
            .header("X-Forwarded-For", client_ip)
            .send()
    };

    // Country rules: US & UNK permitted; TW overridden by deny_countries; RU/KP rejected by `not { ... }`
    let r = send_with_ip("/country/check", "203.0.113.10")
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "allowed-country");

    let r = send_with_ip("/country/check", "10.0.0.5").await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "allowed-country");

    let r = send_with_ip("/country/check", "198.51.100.10")
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(r.text().await.unwrap(), "denied-country");

    let r = send_with_ip("/country/check", "192.0.2.10").await.unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(r.text().await.unwrap(), "blocked-country");

    let r = send_with_ip("/country/check", "2001:db8:2::7")
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(r.text().await.unwrap(), "blocked-country");

    // ASN rules: bare `64496` and `AS15169`, IPv4 + IPv6
    for (ip, expected_status, expected_body) in [
        ("203.0.113.10", 200u16, "allowed-asn"),
        ("192.0.2.10", 200, "allowed-asn"),
        ("2001:db8:1::9", 200, "allowed-asn"),
        ("198.51.100.10", 403, "denied-asn"),
        ("2001:db8:2::5", 403, "denied-asn"),
    ] {
        let r = send_with_ip("/asn/check", ip).await.unwrap();
        assert_eq!(r.status(), expected_status, "asn check failed for {ip}");
        assert_eq!(r.text().await.unwrap(), expected_body);
    }

    // IPinfo Lite MMDB (`country_code`, full `country` name, `"AS..."` `asn`)
    for (ip, expected_status, expected_body) in [
        ("203.0.113.10", 200u16, "allowed-ipinfo"),
        ("2001:db8:1::9", 200, "allowed-ipinfo"),
        ("198.51.100.10", 403, "denied-ipinfo"),
        ("2001:db8:5::1", 403, "denied-ipinfo"),
    ] {
        let r = send_with_ip("/ipinfo/check", ip).await.unwrap();
        assert_eq!(r.status(), expected_status, "ipinfo check failed for {ip}");
        assert_eq!(r.text().await.unwrap(), expected_body);
    }
}

#[tokio::test]
async fn geoip_validate_admin_load_and_reload_handle_failures_and_swapped_db() {
    let bin = env!("CARGO_BIN_EXE_pingclair");
    let dir = tempfile::tempdir().expect("tempdir");

    let missing = dir.path().join("absent.mmdb");
    let corrupt = dir.path().join("corrupt.mmdb");
    std::fs::write(&corrupt, b"corrupt maxmind bytes").unwrap();

    // 1. CLI `validate` fails closed and names `db_path` / schema mismatch
    let cli_cases = vec![
        (
            "missing",
            missing.to_string_lossy().into_owned(),
            "allow_countries US",
            missing.to_string_lossy().into_owned(),
        ),
        (
            "corrupt",
            corrupt.to_string_lossy().into_owned(),
            "allow_countries US",
            corrupt.to_string_lossy().into_owned(),
        ),
        (
            "empty",
            fixture("empty_primary.mmdb").to_string_lossy().into_owned(),
            "allow_countries US",
            "no non-empty records".to_string(),
        ),
        (
            "asn_on_country_db",
            fixture("country_primary.mmdb")
                .to_string_lossy()
                .into_owned(),
            "deny_asn 64496",
            "autonomous_system_number".to_string(),
        ),
        (
            "country_on_asn_db",
            fixture("asn_primary.mmdb").to_string_lossy().into_owned(),
            "deny_countries RU",
            "country.iso_code".to_string(),
        ),
    ];

    for (label, db, rule, expected_needle) in cli_cases {
        let cfg_path = dir.path().join(format!("{label}.Caddyfile"));
        std::fs::write(
            &cfg_path,
            format!(
                ":8080 {{\n\t@g {{\n\t\tmaxmind_geolocation {{\n\t\t\tdb_path \"{db}\"\n\t\t\t{rule}\n\t\t}}\n\t}}\n\trespond @g \"ok\"\n}}\n"
            ),
        )
        .unwrap();
        let output = Command::new(bin)
            .args(["validate"])
            .arg(&cfg_path)
            .output()
            .expect("run validate");
        assert!(!output.status.success(), "{label} unexpectedly succeeded");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&expected_needle),
            "{label}: expected `{expected_needle}` in stderr: {stderr}"
        );
    }

    // 2. Running server + Admin API: rejects bad /load configs while serving,
    // keeps existing in-memory DB until reload when file changes on disk, and
    // swaps to the new DB cleanly upon reload.
    let live_db = dir.path().join("live.mmdb");
    std::fs::copy(fixture("country_primary.mmdb"), &live_db).unwrap();

    let live_config = format!(
        r#"
{{
    admin __PINGCLAIR_TEST_ADMIN_LISTEN__
    servers {{
        trusted_proxies static 127.0.0.1/32
    }}
}}

http://__PINGCLAIR_TEST_LISTEN__ {{
    @process_readiness path __PINGCLAIR_TEST_READINESS_PATH__
    respond @process_readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

    @matched {{
        maxmind_geolocation {{
            db_path "{}"
            allow_countries US
        }}
    }}
    respond @matched "matched" 200
    respond "missed" 403
}}
"#,
        live_db.display()
    );

    let mut server = TestServer::new_pingclairfile(&live_config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let resp = client
        .get(server.url(0, "/check"))
        .header("X-Forwarded-For", "203.0.113.10")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "matched");

    // Fetch current live JSON config from Admin API
    let mut doc: serde_json::Value = client
        .get(server.admin_url("/config/"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Admin `/load` refuses schema-mismatched GeoIP config and leaves live route intact
    let set_geo_matcher = |root: &mut serde_json::Value, geo: serde_json::Value| {
        let routes = root["servers"][0]["routes"]
            .as_array_mut()
            .expect("routes array");
        let geo_route = routes
            .iter_mut()
            .find(|r| {
                r.get("matcher")
                    .and_then(|m| m.get("maxmind_geolocation"))
                    .is_some()
            })
            .expect("maxmind_geolocation route must exist in Admin /config/");
        geo_route["matcher"] = serde_json::json!({ "maxmind_geolocation": geo });
    };

    let mut mismatched_doc = doc.clone();
    set_geo_matcher(
        &mut mismatched_doc,
        serde_json::json!({
            "db_path": live_db.to_string_lossy(),
            "deny_asn": [64496]
        }),
    );
    let bad_resp = client
        .post(server.admin_url("/load"))
        .json(&mismatched_doc)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), 400);
    let bad_body = bad_resp.text().await.unwrap();
    assert!(bad_body.contains("autonomous_system_number"), "{bad_body}");

    let still_ok = client
        .get(server.url(0, "/check"))
        .header("X-Forwarded-For", "203.0.113.10")
        .send()
        .await
        .unwrap();
    assert_eq!(still_ok.status(), 200);

    // Replace DB on disk (203.0.113.0/24 flips from US to JP). Without reload,
    // the preloaded in-memory DB stays active (`no live watcher` contract).
    let staged = dir.path().join("staged.mmdb");
    std::fs::copy(fixture("country_rotated.mmdb"), &staged).unwrap();
    std::fs::rename(&staged, &live_db).unwrap();

    let before_reload = client
        .get(server.url(0, "/check"))
        .header("X-Forwarded-For", "203.0.113.10")
        .send()
        .await
        .unwrap();
    assert_eq!(before_reload.status(), 200);

    // Reloading via Admin `/load` picks up the swapped MMDB immediately
    set_geo_matcher(
        &mut doc,
        serde_json::json!({
            "db_path": live_db.to_string_lossy(),
            "allow_countries": ["JP"]
        }),
    );
    let reload_ok = client
        .post(server.admin_url("/load"))
        .json(&doc)
        .send()
        .await
        .unwrap();
    assert_eq!(reload_ok.status(), 200);

    let after_reload = client
        .get(server.url(0, "/check"))
        .header("X-Forwarded-For", "203.0.113.10")
        .send()
        .await
        .unwrap();
    assert_eq!(after_reload.status(), 200);
    assert_eq!(after_reload.text().await.unwrap(), "matched");
}

#[tokio::test]
async fn geoip2_vars_populates_city_asn_and_strict_mode_end_to_end() {
    use tokio::io::AsyncWriteExt;

    let dir = tempfile::TempDir::new().unwrap();
    std::fs::copy(
        fixture("city_primary.mmdb"),
        dir.path().join("GeoLite2-City.mmdb"),
    )
    .unwrap();
    std::fs::copy(
        fixture("asn_primary.mmdb"),
        dir.path().join("GeoLite2-ASN.mmdb"),
    )
    .unwrap();

    // Capture incoming proxy headers at a real local TCP upstream
    let upstream_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream_listener.accept().await.unwrap();
        let raw = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(3)).await;
        let text = String::from_utf8_lossy(&raw).into_owned();
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            text.len(),
            text
        );
        stream.write_all(reply.as_bytes()).await.unwrap();
    });

    let trusted_config = format!(
        r#"
{{
    admin off
    order geoip2_vars first
    servers {{
        trusted_proxies static 127.0.0.1/32
    }}
    geoip2 {{
        databaseDirectory "{db_dir}"
        editionID GeoLite2-City,GeoLite2-ASN
    }}
}}

http://__PINGCLAIR_TEST_LISTEN__ {{
    @process_readiness path __PINGCLAIR_TEST_READINESS_PATH__
    respond @process_readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

    geoip2_vars
    log_append geo_country "{{geoip2.country_code}}"
    header X-Country "{{geoip2.country_code}}"
    header X-City "{{geoip2.city_name}}"
    header X-Subdivision "{{geoip2.subdivisions_1_iso_code}}"
    header X-ASN "{{geoip2.autonomous_system_number}}"
    header X-Lat "{{geoip2.location_latitude}}"
    header X-Timezone "{{geoip2.location_time_zone}}"
    header X-EU "{{geoip2.country_is_eu}}"

    @proxy_path path /upstream/*
    handle @proxy_path {{
        reverse_proxy http://{upstream_addr} {{
            header_up X-Geo-City "{{geoip2.city_name}}"
            header_up X-Geo-Country "{{geoip2.country_code}}"
        }}
    }}

    @sf vars {{geoip2.city_name}} "San Francisco"
    respond @sf "sf:{{geoip2.country_code}}:{{geoip2.autonomous_system_number}}" 200
    respond "other:{{geoip2.country_code}}" 200
}}
"#,
        db_dir = dir.path().display(),
    );

    let mut server = TestServer::new_pingclairfile(&trusted_config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let sf_resp = client
        .get(server.url(0, "/check"))
        .header("X-Forwarded-For", "203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(sf_resp.status(), 200);
    assert_eq!(sf_resp.headers().get("x-country").unwrap(), "US");
    assert_eq!(sf_resp.headers().get("x-city").unwrap(), "San Francisco");
    assert_eq!(sf_resp.headers().get("x-subdivision").unwrap(), "CA");
    assert_eq!(sf_resp.headers().get("x-asn").unwrap(), "64496");
    assert_eq!(sf_resp.headers().get("x-lat").unwrap(), "37.7749");
    assert_eq!(
        sf_resp.headers().get("x-timezone").unwrap(),
        "America/Los_Angeles"
    );
    assert_eq!(sf_resp.headers().get("x-eu").unwrap(), "false");
    assert_eq!(sf_resp.text().await.unwrap(), "sf:US:64496");

    let unmapped = client
        .get(server.url(0, "/check"))
        .header("X-Forwarded-For", "10.1.2.3")
        .send()
        .await
        .unwrap();
    assert_eq!(unmapped.status(), 200);
    assert_eq!(unmapped.headers().get("x-country").unwrap(), "");
    assert_eq!(unmapped.headers().get("x-city").unwrap(), "");
    assert_eq!(unmapped.text().await.unwrap(), "other:");

    let proxied = client
        .get(server.url(0, "/upstream/hello"))
        .header("X-Forwarded-For", "203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(proxied.status(), 200);
    let upstream_req = proxied.text().await.unwrap().to_ascii_lowercase();
    assert!(
        upstream_req.contains("x-geo-city: san francisco"),
        "{upstream_req}"
    );
    assert!(upstream_req.contains("x-geo-country: us"), "{upstream_req}");
    upstream_task.await.unwrap();

    // `strict` mode ignores `X-Forwarded-For` even when `trusted_proxies` trusts `127.0.0.1/32`
    let strict_config = format!(
        r#"
{{
    admin off
    servers {{
        trusted_proxies static 127.0.0.1/32
    }}
    geoip2 {{
        db_path "{}"
    }}
}}

http://__PINGCLAIR_TEST_LISTEN__ {{
    @process_readiness path __PINGCLAIR_TEST_READINESS_PATH__
    respond @process_readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

    geoip2_vars strict
    respond "country={{geoip2.country_code}}" 200
}}
"#,
        dir.path().join("GeoLite2-City.mmdb").display()
    );
    let mut strict_server = TestServer::new_pingclairfile(&strict_config);
    assert!(
        strict_server.wait_until_ready().await,
        "strict server failed to start"
    );
    let strict_resp = client
        .get(strict_server.url(0, "/check"))
        .header("X-Forwarded-For", "203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(strict_resp.status(), 200);
    assert_eq!(strict_resp.text().await.unwrap(), "country=");
}

#[tokio::test]
async fn geoip2_vars_admin_load_reloads_database_and_cli_refuses_wild_mode() {
    let dir = tempfile::TempDir::new().unwrap();
    let city_db = dir.path().join("GeoLite2-City.mmdb");
    std::fs::copy(fixture("city_primary.mmdb"), &city_db).unwrap();

    // CLI refuses `geoip2_vars wild` and auto-download options cleanly
    let bin = env!("CARGO_BIN_EXE_pingclair");
    let bad_path = dir.path().join("wild.Caddyfile");
    std::fs::write(
        &bad_path,
        format!(
            "{{\n\tgeoip2 {{\n\t\tdb_path \"{}\"\n\t}}\n}}\nhttp://127.0.0.1:0 {{\n\tgeoip2_vars wild\n\trespond \"ok\"\n}}\n",
            city_db.display()
        ),
    )
    .unwrap();
    let bad_out = Command::new(bin)
        .args(["validate", "--config"])
        .arg(&bad_path)
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
    let stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(stderr.contains("wild"), "{stderr}");

    // Admin `/load` hot-reloads `servers[0].geoip2_vars.db_paths` cleanly
    let config = format!(
        r#"
{{
    admin __PINGCLAIR_TEST_ADMIN_LISTEN__
    servers {{
        trusted_proxies static 127.0.0.1/32
    }}
    geoip2 {{
        db_path "{}"
    }}
}}

http://__PINGCLAIR_TEST_LISTEN__ {{
    @process_readiness path __PINGCLAIR_TEST_READINESS_PATH__
    respond @process_readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

    geoip2_vars
    respond "country={{geoip2.country_code}}" 200
}}
"#,
        city_db.display()
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let first = client
        .get(server.url(0, "/"))
        .header("X-Forwarded-For", "203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(first.text().await.unwrap(), "country=US");

    let mut doc: serde_json::Value = client
        .get(server.admin_url("/config/"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    doc["servers"][0]["geoip2_vars"]["db_paths"] =
        serde_json::json!([fixture("country_rotated.mmdb").to_string_lossy()]);

    let reload = client
        .post(server.admin_url("/load"))
        .json(&doc)
        .send()
        .await
        .unwrap();
    assert_eq!(reload.status(), 200);

    let after = client
        .get(server.url(0, "/"))
        .header("X-Forwarded-For", "203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(after.text().await.unwrap(), "country=JP");
}
