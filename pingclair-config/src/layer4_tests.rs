// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

use super::*;
use pingclair_core::config::{
    Layer4Matcher, Layer4Network, Layer4ProxyProtocol, Layer4Route, Layer4Server, Layer4TlsMatcher,
    PRIVATE_RANGES, ProxyProtocolVersion,
};

const SOURCE: &str = r#"{
    layer4 {
        :9443 {
            max_connections 17
            preread_timeout 1m2s3ms
            preread_buffer_size 16k
            proxy_connect_timeout 2
            proxy_timeout 10m
            proxy_half_close on
            proxy_buffer_size 32K
            route @secure {
                proxy backend.example:443
            }
            @secure {
                tls {
                    sni EXAMPLE.test
                    alpn h2 http/1.1
                }
                remote_ip 192.0.2.0/24 ::1
            }
            route {
                proxy 127.0.0.1:8443
            }
        }
    }
}"#;

#[test]
fn layer4_adapts_complete_structure_and_round_trips_json() {
    let config = crate::adapt(SOURCE).unwrap();
    let expected = Layer4Server {
        listen: ":9443".into(),
        network: Layer4Network::Tcp,
        proxy_protocol: None,
        log: None,
        max_connections: 17,
        preread_timeout_ms: 62_003,
        preread_buffer_size: 16_384,
        proxy_connect_timeout_ms: 2_000,
        proxy_timeout_ms: 600_000,
        proxy_half_close: true,
        proxy_buffer_size: 32_768,
        proxy_upload_rate: None,
        proxy_download_rate: None,
        max_connections_per_ip: None,
        routes: vec![
            Layer4Route {
                dynamic: None,
                matches: vec![Layer4Matcher {
                    tls: Some(Layer4TlsMatcher {
                        sni: vec!["example.test".into()],
                        alpn: vec!["h2".into(), "http/1.1".into()],
                    }),
                    remote_ip: vec!["192.0.2.0/24".into(), "::1".into()],
                }],
                upstream: "backend.example:443".into(),
                upstreams: vec![],
                lb_policy: pingclair_core::config::Layer4LbPolicy::RoundRobin,
                health_check: None,
                proxy_protocol: None,
                transparent: false,
            },
            Layer4Route {
                dynamic: None,
                matches: vec![],
                upstream: "127.0.0.1:8443".into(),
                upstreams: vec![],
                lb_policy: pingclair_core::config::Layer4LbPolicy::RoundRobin,
                health_check: None,
                proxy_protocol: None,
                transparent: false,
            },
        ],
    };
    assert_eq!(config.layer4, vec![expected]);
    validate_declarations(&config).unwrap();
    let decoded: PingclairConfig =
        serde_json::from_value(serde_json::to_value(&config).unwrap()).unwrap();
    assert_eq!(decoded.layer4, config.layer4);
    for config in [config, decoded] {
        validate(&config).unwrap();
    }
    crate::compile(SOURCE).unwrap();
}

#[test]
fn layer4_rejects_unsupported_syntax_and_ambiguous_options() {
    for (before, after, expected) in [
        (
            "preread_timeout 1m2s3ms",
            "matching_timeout 1s",
            "preread_timeout",
        ),
        ("proxy_timeout 10m", "idle_timeout 1s", "proxy_timeout"),
        (
            "proxy_timeout 10m",
            "proxy_timeout 1s2m",
            "units must decrease",
        ),
        (
            "proxy_timeout 10m",
            "proxy_timeout 18446744073709551615w",
            "overflow",
        ),
        (
            "preread_buffer_size 16k",
            "preread_buffer_size 0",
            "positive byte size",
        ),
        (
            "preread_buffer_size 16k",
            "preread_buffer_size 1.5k",
            "positive byte size",
        ),
        ("proxy_half_close on", "proxy_half_close yes", "on or off"),
        (
            "proxy_half_close on",
            "proxy_half_close on\nproxy_half_close off",
            "duplicate option",
        ),
        ("route @secure", "route @missing", "undefined matcher"),
        (
            "proxy backend.example:443",
            "proxy a:443 b:443",
            "expects 1 argument",
        ),
        ("proxy backend.example:443", "tls", "not supported"),
        ("alpn h2 http/1.1", "alpn h2\nalpn h3", "duplicate TLS"),
    ] {
        let error = crate::adapt(&SOURCE.replace(before, after))
            .unwrap_err()
            .to_string();
        assert!(error.contains(expected), "{after}: {error}");
    }
}

#[test]
fn layer4_json_cannot_bypass_policy_validation() {
    let value = serde_json::to_value(crate::adapt(SOURCE).unwrap()).unwrap();
    for (pointer, replacement, expected) in [
        (
            "/layer4/0/preread_buffer_size",
            serde_json::json!(0),
            "nonzero",
        ),
        (
            "/layer4/0/proxy_buffer_size",
            serde_json::json!(0),
            "nonzero",
        ),
        (
            "/layer4/0/proxy_timeout_ms",
            serde_json::json!(u64::MAX),
            "timer range",
        ),
        (
            "/layer4/0/routes/0/matches/0/remote_ip/0",
            serde_json::json!("10.0.0.0/99"),
            "CIDR",
        ),
        (
            "/layer4/0/routes/0/matches/0/tls/sni/0",
            serde_json::json!("*.test"),
            "exact ASCII",
        ),
        (
            "/layer4/0/routes/0/upstream",
            serde_json::json!("http://example:443"),
            "host:port",
        ),
        (
            "/layer4/0/routes/0/matches",
            serde_json::json!([]),
            "must be last",
        ),
        (
            "/layer4/0/listen",
            serde_json::json!("udp/:9443"),
            "IP address",
        ),
    ] {
        let mut changed = value.clone();
        *changed.pointer_mut(pointer).unwrap() = replacement;
        let config: PingclairConfig = serde_json::from_value(changed).unwrap();
        let error = crate::compiler::validate_config(&config)
            .unwrap_err()
            .to_string();
        assert!(error.contains(expected), "{pointer}: {error}");
    }
    for pointer in [
        "/layer4/0",
        "/layer4/0/routes/0",
        "/layer4/0/routes/0/matches/0",
        "/layer4/0/routes/0/matches/0/tls",
    ] {
        let mut changed = value.clone();
        changed
            .pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("typo".into(), true.into());
        assert!(
            serde_json::from_value::<PingclairConfig>(changed).is_err(),
            "{pointer}"
        );
    }
}

#[test]
fn layer4_detects_overlapping_http_and_tcp_listeners() {
    for (l4, http, overlaps) in [
        (":9443", "127.0.0.1:9443", true),
        ("127.0.0.1:9443", ":9443", true),
        ("0.0.0.0:9443", "127.0.0.1:9443", true),
        ("127.0.0.1:9443", "127.0.0.1:9443", true),
        ("127.0.0.1:9443", "127.0.0.2:9443", false),
        ("0.0.0.0:9443", "[::1]:9443", false),
        (":9443", ":8443", false),
    ] {
        let mut config = crate::adapt(&SOURCE.replace(":9443", l4)).unwrap();
        config.servers = crate::adapt(&format!("http://{http} {{\nrespond ok\n}} "))
            .unwrap()
            .servers;
        assert_eq!(
            validate_declarations(&config).is_err(),
            overlaps,
            "{l4} / {http}"
        );
        config.servers.clear();
        let mut second = config.layer4[0].clone();
        second.listen = http.into();
        config.layer4.push(second);
        assert_eq!(
            validate_declarations(&config).is_err(),
            overlaps,
            "{l4} / {http}"
        );
    }
}

#[test]
fn layer4_shorthand_and_alternative_matchers_keep_their_meaning() {
    let source = SOURCE.replace(
        "route @secure",
        "@bare tls\n@named tls sni example.test\nroute @bare @named",
    );
    let config = crate::adapt(&source).unwrap();
    assert_eq!(
        config.layer4[0].routes[0].matches,
        vec![
            Layer4Matcher {
                tls: Some(Layer4TlsMatcher::default()),
                remote_ip: vec![]
            },
            Layer4Matcher {
                tls: Some(Layer4TlsMatcher {
                    sni: vec!["example.test".into()],
                    alpn: vec![]
                }),
                remote_ip: vec![]
            },
        ]
    );
}

#[test]
fn layer4_directory_merge_preserves_every_listener() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("a.json"),
        serde_json::to_vec(&crate::adapt(SOURCE).unwrap()).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("b.caddyfile"),
        SOURCE.replace(":9443", ":9444"),
    )
    .unwrap();
    let config = crate::adapt_directory(dir.path()).unwrap();
    assert_eq!(
        config
            .layer4
            .iter()
            .map(|s| s.listen.as_str())
            .collect::<Vec<_>>(),
        vec![":9443", ":9444"]
    );
    crate::compile_directory(dir.path()).unwrap();
}

#[test]
fn layer4_overlap_checks_use_effective_bind_and_admin_addresses() {
    let mut config = crate::adapt(&SOURCE.replace(":9443", "127.0.0.1:9443")).unwrap();
    config.servers = crate::adapt("http://:9443 {\n respond ok\n}")
        .unwrap()
        .servers;
    config.servers[0].bind = Some("127.0.0.2".into());
    validate(&config).unwrap();
    config.servers[0].bind = Some("127.0.0.1".into());
    assert!(
        validate(&config)
            .unwrap_err()
            .to_string()
            .contains("overlaps")
    );
    config.servers[0].bind = None;
    config.global.default_bind = vec!["127.0.0.2".into()];
    validate(&config).unwrap();
    config.servers.clear();
    config.admin = crate::adapt("{\n admin 127.0.0.1:2019\n}").unwrap().admin;
    let admin = config.admin.as_mut().unwrap();
    admin.enabled = true;
    admin.listen = "127.0.0.1:9443".into();
    assert!(
        validate(&config)
            .unwrap_err()
            .to_string()
            .contains("overlaps")
    );
}

#[test]
fn layer4_logging_uses_the_existing_dialect_and_common_validation() {
    let source = SOURCE.replace(
        "proxy_timeout 10m",
        "log {\n output file /tmp/l4-test.log\n format json\n}\nproxy_timeout 10m",
    );
    let config = crate::compile(&source).unwrap();
    let log = config.layer4[0].log.as_ref().unwrap();
    assert!(matches!(
        log.format,
        pingclair_core::config::LogFormat::Json
    ));
    assert!(
        matches!(&log.output, pingclair_core::config::LogOutput::File(path) if path == "/tmp/l4-test.log")
    );
    for field in [
        "request_headers",
        "response_headers",
        "hostnames",
        "include_tls",
        "level",
        "sampling",
    ] {
        let mut document = serde_json::to_value(&config).unwrap();
        document["layer4"][0]["log"][field] = match field {
            "include_tls" => serde_json::json!(true),
            "level" => serde_json::json!("debug"),
            "sampling" => serde_json::json!({"interval_secs": 0, "first": 1, "thereafter": 1}),
            _ => serde_json::json!(["example"]),
        };
        let decoded = serde_json::from_value(document).unwrap();
        assert!(
            crate::compiler::validate_config(&decoded).is_err(),
            "accepted {field}"
        );
    }
    assert!(crate::compile(&SOURCE.replace("proxy_timeout 10m", "log audit")).is_err());
    assert!(crate::compile(&SOURCE.replace("proxy_timeout 10m", "log\nlog")).is_err());
    assert!(crate::compile(&SOURCE.replace("proxy_timeout 10m", "log")).is_ok());
}

#[test]
fn layer4_rejects_invalid_admission_limits_in_dsl_and_json() {
    for value in [0, 4097] {
        let source = SOURCE.replace("max_connections 17", &format!("max_connections {value}"));
        let config = crate::adapt(&source).unwrap();
        assert!(validate_declarations(&config).is_err());
        let decoded: PingclairConfig =
            serde_json::from_value(serde_json::to_value(&config).unwrap()).unwrap();
        assert!(validate_declarations(&decoded).is_err());
    }
}

#[test]
fn layer4_normalizes_unicode_sni_and_upstream_to_a_labels_and_rejects_wildcards() {
    let source = r#"{
        layer4 {
            :9443 {
                @idn tls {
                    sni 例子.测试 例え.テスト.
                }
                route @idn {
                    proxy 后端.例子.测试:443
                }
                route {
                    proxy 127.0.0.1:8443
                }
            }
        }
    }"#;
    let config = crate::compile(source).expect("Unicode L4 config compiles");
    let route = &config.layer4[0].routes[0];
    assert_eq!(
        route.matches[0].tls.as_ref().unwrap().sni,
        vec![
            "xn--fsqu00a.xn--0zwm56d".to_string(),
            "xn--r8jz45g.xn--zckzah".to_string(),
        ]
    );
    assert_eq!(route.upstream, "xn--fqrs81g.xn--fsqu00a.xn--0zwm56d:443");

    // JSON L4 inputs also normalize and still reject wildcards / malformed IDNs.
    let mut doc = serde_json::to_value(&config).unwrap();
    doc["layer4"][0]["routes"][0]["matches"][0]["tls"]["sni"][0] = serde_json::json!("실례.테스트");
    let mut json_cfg: PingclairConfig = serde_json::from_value(doc).unwrap();
    crate::compiler::normalize_global_options(&mut json_cfg);
    crate::compiler::validate_config(&json_cfg).unwrap();
    assert_eq!(
        json_cfg.layer4[0].routes[0].matches[0]
            .tls
            .as_ref()
            .unwrap()
            .sni[0],
        "xn--9n2bp8q.xn--9t4b11yi5a"
    );

    for bad_sni in ["*.例子.测试", "例子..测试", "xn--!", "127.0.0.1"] {
        assert!(
            crate::compile(&source.replace("例子.测试 例え.テスト.", bad_sni)).is_err(),
            "L4 SNI must reject `{bad_sni}`"
        );
    }
}

#[test]
fn layer4_proxy_block_accepts_upstream_and_proxy_protocol_and_fails_closed() {
    let stalwart = r#"{
        layer4 {
            0.0.0.0:25 {
                route {
                    proxy {
                        proxy_protocol v2
                        upstream 127.0.0.1:10025
                    }
                }
            }
            0.0.0.0:465 {
                route {
                    proxy 127.0.0.1:10465 {
                        proxy_protocol v1
                    }
                }
            }
            0.0.0.0:993 {
                route {
                    proxy {
                        proxy_protocol v2
                        dynamic a {
                            name mail.example.test
                            port 10993
                        }
                    }
                }
            }
        }
    }"#;
    let config = crate::compile(stalwart).expect("Stalwart proxy_protocol config compiles");
    assert_eq!(config.layer4.len(), 3);
    assert_eq!(config.layer4[0].routes[0].upstream, "127.0.0.1:10025");
    assert_eq!(
        config.layer4[0].routes[0].proxy_protocol,
        Some(ProxyProtocolVersion::V2)
    );
    assert_eq!(
        config.layer4[1].routes[0].proxy_protocol,
        Some(ProxyProtocolVersion::V1)
    );
    assert_eq!(
        config.layer4[2].routes[0].proxy_protocol,
        Some(ProxyProtocolVersion::V2)
    );

    let json = serde_json::to_value(&config).unwrap();
    assert_eq!(json["layer4"][0]["routes"][0]["proxy_protocol"], "v2");
    assert_eq!(json["layer4"][1]["routes"][0]["proxy_protocol"], "v1");
    let round_trip: PingclairConfig = serde_json::from_value(json.clone()).unwrap();
    crate::compiler::validate_config(&round_trip).unwrap();
    assert_eq!(round_trip.layer4, config.layer4);

    // 🚫 JSON rejects unknown `proxy_protocol` strings.
    let mut bad_json = json;
    bad_json["layer4"][0]["routes"][0]["proxy_protocol"] = serde_json::json!("v3");
    assert!(serde_json::from_value::<PingclairConfig>(bad_json).is_err());

    // 🛡️ DSL rejects invalid versions, missing sources, duplicates, and double upstreams.
    for bad in [
        "{ layer4 { :25 { route { proxy { proxy_protocol v3\n upstream 127.0.0.1:10025 } } } } }",
        "{ layer4 { :25 { route { proxy { proxy_protocol } } } } }",
        "{ layer4 { :25 { route { proxy { proxy_protocol v2 } } } } }",
        "{ layer4 { :25 { route { proxy 127.0.0.1:25 { upstream 127.0.0.1:10025 } } } } }",
        "{ layer4 { :25 { route { proxy { proxy_protocol v1\n proxy_protocol v2\n upstream 127.0.0.1:10025 } } } } }",
    ] {
        assert!(crate::compile(bad).is_err(), "accepted invalid L4: {bad}");
    }
}

#[test]
fn layer4_inbound_proxy_protocol_compiles_round_trips_and_fails_closed() {
    let source = r#"{
        layer4 {
            :9443 proxy_protocol {
                trusted_proxies 127.0.0.1/32 private_ranges
                route {
                    proxy 127.0.0.1:8443
                }
            }
            :9444 {
                proxy_protocol
                trusted_proxies static 10.0.0.0/8
                route {
                    proxy 127.0.0.1:8444
                }
            }
            :9445 {
                proxy_protocol {
                    allow 10.0.0.0/8 private_ranges
                    timeout 3s
                    fallback_policy require
                }
                route {
                    proxy 127.0.0.1:8445
                }
            }
        }
    }"#;
    let config = crate::compile(source).expect("inbound proxy_protocol config compiles");
    assert_eq!(config.layer4.len(), 3);

    let mut expected_9443 = vec!["127.0.0.1/32".to_string()];
    expected_9443.extend(PRIVATE_RANGES.iter().map(|s| (*s).to_string()));
    assert_eq!(
        config.layer4[0].proxy_protocol,
        Some(Layer4ProxyProtocol {
            trusted_proxies: expected_9443,
            trusted_proxy_sources: vec![],
            timeout_ms: Layer4ProxyProtocol::DEFAULT_TIMEOUT_MS,
        })
    );
    assert_eq!(
        config.layer4[1].proxy_protocol,
        Some(Layer4ProxyProtocol {
            trusted_proxies: vec!["10.0.0.0/8".into()],
            trusted_proxy_sources: vec![],
            timeout_ms: Layer4ProxyProtocol::DEFAULT_TIMEOUT_MS,
        })
    );
    let mut expected_9445 = vec!["10.0.0.0/8".to_string()];
    expected_9445.extend(PRIVATE_RANGES.iter().map(|s| (*s).to_string()));
    assert_eq!(
        config.layer4[2].proxy_protocol,
        Some(Layer4ProxyProtocol {
            trusted_proxies: expected_9445,
            trusted_proxy_sources: vec![],
            timeout_ms: 3_000,
        })
    );

    let json = serde_json::to_value(&config).unwrap();
    let round_trip: PingclairConfig = serde_json::from_value(json.clone()).unwrap();
    crate::compiler::validate_config(&round_trip).unwrap();
    assert_eq!(round_trip.layer4, config.layer4);

    // 🚫 JSON cannot bypass empty trust list, bad CIDR, zero/overflow timeout, or unknown fields.
    for (pointer, value, expected) in [
        (
            "/layer4/0/proxy_protocol/trusted_proxies",
            serde_json::json!([]),
            "at least one trusted_proxies",
        ),
        (
            "/layer4/0/proxy_protocol/trusted_proxies/0",
            serde_json::json!("10.0.0.0/99"),
            "invalid IP or CIDR",
        ),
        (
            "/layer4/0/proxy_protocol/timeout_ms",
            serde_json::json!(0),
            "timeout must be positive",
        ),
        (
            "/layer4/0/proxy_protocol/timeout_ms",
            serde_json::json!(u64::MAX),
            "timeout must be positive",
        ),
    ] {
        let mut bad = json.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        let parsed: PingclairConfig = serde_json::from_value(bad).unwrap();
        let err = crate::compiler::validate_config(&parsed)
            .unwrap_err()
            .to_string();
        assert!(err.contains(expected), "{pointer}: {err}");
    }

    // 🚫 DSL rejects missing trusted peers, HTTP-only trust inheritance, conflicts, misplaced handlers, and permissive policies.
    for (bad, expected) in [
        (
            "{\n trusted_proxies static 127.0.0.1/32\n layer4 {\n :9443 proxy_protocol {\n route {\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "at least one trusted_proxies",
        ),
        (
            "{\n layer4 {\n :9443 {\n trusted_proxies 127.0.0.1/32\n route {\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "requires proxy_protocol",
        ),
        (
            "{\n layer4 {\n :9443 {\n proxy_protocol {\n allow 127.0.0.1/32\n }\n trusted_proxies 10.0.0.0/8\n route {\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "not both",
        ),
        (
            "{\n layer4 {\n :9443 proxy_protocol {\n proxy_protocol {\n allow 127.0.0.1/32\n }\n route {\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "duplicate option",
        ),
        (
            "{\n layer4 {\n :9443 {\n proxy_protocol v2\n trusted_proxies 127.0.0.1/32\n route {\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "accepts v1 and v2 automatically",
        ),
        (
            "{\n layer4 {\n :9443 {\n route {\n proxy_protocol {\n allow 127.0.0.1/32\n }\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "belongs on the layer4 listener",
        ),
        (
            "{\n layer4 {\n :9443 {\n proxy_protocol {\n allow 127.0.0.1/32\n fallback_policy ignore\n }\n route {\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "fallback_policy",
        ),
        (
            "{\n layer4 {\n :9443 {\n proxy_protocol {\n allow 127.0.0.1/32\n fallback_policy skip\n }\n route {\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "fallback_policy",
        ),
        (
            "{\n layer4 {\n :9443 {\n proxy_protocol {\n allow 127.0.0.1/32\n fallback_policy use\n }\n route {\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "fallback_policy",
        ),
        (
            "{\n layer4 {\n :9443 {\n proxy_protocol {\n allow 127.0.0.1/32\n fallback_policy reject\n }\n route {\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "fallback_policy",
        ),
        (
            "{\n layer4 {\n :9443 {\n proxy_protocol {\n allow 127.0.0.1/32\n deny 10.0.0.1\n }\n route {\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "deny",
        ),
        (
            "{\n layer4 {\n :9443 {\n proxy_protocol {\n allow 127.0.0.1/32\n timeout 0s\n }\n route {\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "timeout must be positive",
        ),
        (
            "{\n layer4 {\n :9443 proxy_protocol {\n trusted_proxies aws\n route {\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "cloudflare",
        ),
        (
            "{\n trusted_proxies cloudflare\n layer4 {\n :9443 proxy_protocol {\n route {\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "at least one trusted_proxies",
        ),
        (
            "{\n layer4 {\n :9443 {\n trusted_proxies cloudflare\n route {\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "requires proxy_protocol",
        ),
        (
            "{\n layer4 {\n :9443 {\n proxy_protocol {\n allow 127.0.0.1/32\n }\n trusted_proxies cloudflare\n route {\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "not both",
        ),
        (
            "{\n layer4 {\n :9443 proxy_protocol {\n trusted_proxies cloudflare extra\n route {\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "unexpected argument",
        ),
        (
            "{\n layer4 {\n :9443 proxy_protocol {\n trusted_proxies static 127.0.0.1/32 {\n interval 30m\n }\n route {\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "only `trusted_proxies cloudflare` accepts a configuration block",
        ),
        (
            "{\n layer4 {\n :9443 proxy_protocol {\n trusted_proxies cloudflare {\n interval 0s\n }\n route {\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "interval",
        ),
        (
            "{\n layer4 {\n :9443 proxy_protocol {\n trusted_proxies cloudflare\n trusted_proxies 127.0.0.1/32\n route {\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "duplicate option",
        ),
        (
            "{\n servers {\n trusted_proxies cloudflare {\n interval 30m\n timeout 5s\n }\n }\n layer4 {\n :9443 proxy_protocol {\n trusted_proxies cloudflare {\n interval 10m\n timeout 5s\n }\n route {\n proxy 127.0.0.1:8443\n }\n }\n }\n}",
            "conflicting trusted_proxies cloudflare schedules",
        ),
        (
            "{\n layer4 {\n :9443 proxy_protocol {\n trusted_proxies cloudflare {\n interval 30m\n timeout 5s\n }\n route {\n proxy 127.0.0.1:8443\n }\n }\n :9444 proxy_protocol {\n trusted_proxies cloudflare {\n interval 10m\n timeout 5s\n }\n route {\n proxy 127.0.0.1:8444\n }\n }\n }\n}",
            "conflicting trusted_proxies cloudflare schedules",
        ),
    ] {
        let err = crate::compile(bad)
            .expect_err(&format!("accepted invalid inbound proxy_protocol: {bad}"))
            .to_string();
        assert!(err.contains(expected), "{bad}: {err}");
    }
}

#[test]
fn layer4_cloudflare_trusted_proxies_compiles_and_preserves_json_compat() {
    use pingclair_core::config::{
        TrustedProxySource, default_cloudflare_ip_interval_ms, default_cloudflare_ip_timeout_ms,
    };

    let source = r#"{
        layer4 {
            :9443 proxy_protocol {
                trusted_proxies cloudflare
                route {
                    proxy 127.0.0.1:8443
                }
            }
            :9444 {
                proxy_protocol {
                    timeout 3s
                    fallback_policy require
                }
                trusted_proxies cloudflare {
                    interval 30m
                    timeout 5s
                }
                route {
                    proxy 127.0.0.1:8444
                }
            }
        }
    }"#;
    // Matching schedule across two L4 listeners compiles (single shared feed).
    let shared_source = r#"{
        servers {
            trusted_proxies cloudflare {
                interval 30m
                timeout 5s
            }
        }
        layer4 {
            :9443 proxy_protocol {
                trusted_proxies cloudflare {
                    interval 30m
                    timeout 5s
                }
                route {
                    proxy 127.0.0.1:8443
                }
            }
            :9444 proxy_protocol {
                trusted_proxies cloudflare {
                    interval 30m
                    timeout 5s
                }
                route {
                    proxy 127.0.0.1:8444
                }
            }
        }
    }"#;
    assert!(crate::compile(shared_source).is_ok());

    let adapted = crate::adapt(source).expect("cloudflare L4 adapts");
    assert_eq!(
        adapted.layer4[0].proxy_protocol,
        Some(Layer4ProxyProtocol {
            trusted_proxies: vec![],
            trusted_proxy_sources: vec![TrustedProxySource::Cloudflare {
                interval_ms: default_cloudflare_ip_interval_ms(),
                timeout_ms: default_cloudflare_ip_timeout_ms(),
            }],
            timeout_ms: Layer4ProxyProtocol::DEFAULT_TIMEOUT_MS,
        })
    );
    assert_eq!(
        adapted.layer4[1].proxy_protocol,
        Some(Layer4ProxyProtocol {
            trusted_proxies: vec![],
            trusted_proxy_sources: vec![TrustedProxySource::Cloudflare {
                interval_ms: 1_800_000,
                timeout_ms: 5_000,
            }],
            timeout_ms: 3_000,
        })
    );

    // JSON round-trip preserves dynamic source and tagged schema.
    let json = serde_json::to_value(&adapted).unwrap();
    assert_eq!(
        json["layer4"][0]["proxy_protocol"]["trusted_proxy_sources"][0]["provider"],
        "cloudflare"
    );
    let round_trip: PingclairConfig = serde_json::from_value(json).unwrap();
    assert_eq!(round_trip.layer4, adapted.layer4);

    // Backward compatibility: legacy JSON with only `trusted_proxies` still loads
    // and serializes without emitting `trusted_proxy_sources`.
    let legacy_json = serde_json::json!({
        "layer4": [{
            "listen": ":9445",
            "proxy_protocol": {
                "trusted_proxies": ["127.0.0.1/32"],
                "timeout_ms": 5000
            },
            "routes": [{ "upstream": "127.0.0.1:8445" }]
        }]
    });
    let legacy: PingclairConfig = serde_json::from_value(legacy_json).unwrap();
    crate::compiler::validate_config(&legacy).unwrap();
    let legacy_out = serde_json::to_value(&legacy).unwrap();
    assert!(
        legacy_out["layer4"][0]["proxy_protocol"]
            .get("trusted_proxy_sources")
            .is_none()
    );

    // Cloudflare-only JSON omitting `trusted_proxies` validates and loads.
    let cf_only_json = serde_json::json!({
        "layer4": [{
            "listen": ":9446",
            "proxy_protocol": {
                "trusted_proxy_sources": [{ "provider": "cloudflare" }]
            },
            "routes": [{ "upstream": "127.0.0.1:8446" }]
        }]
    });
    let cf_only: PingclairConfig = serde_json::from_value(cf_only_json).unwrap();
    crate::compiler::validate_config(&cf_only).unwrap();

    // Combined static + dynamic JSON validates.
    let combined_json = serde_json::json!({
        "layer4": [{
            "listen": ":9447",
            "proxy_protocol": {
                "trusted_proxies": ["10.0.0.0/8"],
                "trusted_proxy_sources": [{ "provider": "cloudflare", "interval_ms": 60000, "timeout_ms": 5000 }]
            },
            "routes": [{ "upstream": "127.0.0.1:8447" }]
        }]
    });
    let combined: PingclairConfig = serde_json::from_value(combined_json).unwrap();
    crate::compiler::validate_config(&combined).unwrap();

    // Unknown provider and invalid schedule bounds fail closed in JSON.
    let bad_provider = serde_json::json!({
        "layer4": [{
            "listen": ":9448",
            "proxy_protocol": {
                "trusted_proxy_sources": [{ "provider": "unknown" }]
            },
            "routes": [{ "upstream": "127.0.0.1:8448" }]
        }]
    });
    assert!(serde_json::from_value::<PingclairConfig>(bad_provider).is_err());

    for (field, value) in [("interval_ms", 0u64), ("timeout_ms", 0u64)] {
        let bad_schedule = serde_json::json!({
            "layer4": [{
                "listen": ":9448",
                "proxy_protocol": {
                    "trusted_proxy_sources": [{ "provider": "cloudflare", field: value }]
                },
                "routes": [{ "upstream": "127.0.0.1:8448" }]
            }]
        });
        let parsed: PingclairConfig = serde_json::from_value(bad_schedule).unwrap();
        assert!(crate::compiler::validate_config(&parsed).is_err());
    }

    let both_empty = serde_json::json!({
        "layer4": [{
            "listen": ":9448",
            "proxy_protocol": {
                "trusted_proxies": [],
                "trusted_proxy_sources": []
            },
            "routes": [{ "upstream": "127.0.0.1:8448" }]
        }]
    });
    let parsed: PingclairConfig = serde_json::from_value(both_empty).unwrap();
    assert!(
        crate::compiler::validate_config(&parsed)
            .unwrap_err()
            .to_string()
            .contains("at least one trusted_proxies")
    );
}

fn adapt_error(source: &str) -> String {
    crate::adapt(source).unwrap_err().to_string()
}

#[test]
fn udp_listener_adapts_caddy_l4_prefixes() {
    let config = crate::adapt(
        r#"{
    layer4 {
        udp/:5353 {
            max_connections 64
            proxy_timeout 30s
            proxy_buffer_size 2k
            @lan remote_ip 10.0.0.0/8
            route @lan {
                proxy udp/10.0.0.53:53
            }
            route {
                proxy udp/dns.example:53
            }
        }
        tcp/:9443 {
            route {
                proxy tcp/127.0.0.1:8443
            }
        }
    }
}"#,
    )
    .unwrap();
    let udp = &config.layer4[0];
    assert_eq!(udp.network, Layer4Network::Udp);
    assert_eq!(udp.listen, ":5353");
    assert_eq!(udp.routes[0].upstream, "10.0.0.53:53");
    assert_eq!(udp.routes[1].upstream, "dns.example:53");
    assert_eq!((udp.max_connections, udp.proxy_timeout_ms), (64, 30_000));
    let tcp = &config.layer4[1];
    assert_eq!(tcp.network, Layer4Network::Tcp);
    assert_eq!(
        (tcp.listen.as_str(), tcp.routes[0].upstream.as_str()),
        (":9443", "127.0.0.1:8443")
    );
    // 📨 The default transport stays out of serialized JSON; UDP round-trips.
    let json = serde_json::to_value(&config).unwrap();
    assert!(json["layer4"][1].get("network").is_none());
    assert_eq!(json["layer4"][0]["network"], "udp");
    let decoded: PingclairConfig = serde_json::from_value(json).unwrap();
    assert_eq!(decoded.layer4, config.layer4);
}

#[test]
fn udp_listener_refuses_tcp_only_options_by_name_in_the_dsl() {
    for (option, name) in [
        ("preread_timeout 5s", "preread_timeout"),
        ("preread_buffer_size 4k", "preread_buffer_size"),
        ("proxy_connect_timeout 5s", "proxy_connect_timeout"),
        ("proxy_half_close on", "proxy_half_close"),
        ("proxy_protocol", "proxy_protocol"),
        ("trusted_proxies 10.0.0.0/8", "trusted_proxies"),
    ] {
        let source = format!(
            "{{\n layer4 {{\n udp/:5353 {{\n {option}\n route {{\n proxy udp/127.0.0.1:53\n }}\n }}\n }}\n}}"
        );
        let error = adapt_error(&source);
        assert!(
            error.contains(name) && error.contains("TCP-only"),
            "{option}: {error}"
        );
    }
    let tls = "{\n layer4 {\n udp/:5353 {\n @t tls sni example.test\n route @t {\n proxy udp/127.0.0.1:53\n }\n }\n }\n}";
    assert!(adapt_error(tls).contains("tls matcher"));
    let unused_tls = "{\n layer4 {\n udp/:5353 {\n @unused tls sni example.test\n route {\n proxy udp/127.0.0.1:53\n }\n }\n }\n}";
    assert!(adapt_error(unused_tls).contains("tls matcher"));
    let outbound = "{\n layer4 {\n udp/:5353 {\n route {\n proxy udp/127.0.0.1:53 {\n proxy_protocol v2\n }\n }\n }\n }\n}";
    let outbound_err = adapt_error(outbound);
    assert_eq!(
        outbound_err,
        "Parse/analyze error: Adapt error: Invalid argument for 'proxy': outbound `proxy_protocol` is TCP-only and is refused on a `udp/` listener"
    );

    let health_err = adapt_error(
        "{\n layer4 {\n udp/:5353 {\n route {\n proxy {\n upstream udp/127.0.0.1:53\n health_check {\n interval 1s\n }\n }\n }\n }\n }\n}",
    );
    assert_eq!(
        health_err,
        "Parse/analyze error: Adapt error: Invalid argument for 'proxy': `health_check` is TCP-only and is refused on a `udp/` listener"
    );

    let combined_err = adapt_error(
        "{\n layer4 {\n udp/:5353 {\n route {\n proxy {\n lb_policy random\n upstream udp/127.0.0.1:53\n upstream udp/127.0.0.1:54\n }\n }\n }\n }\n}",
    );
    assert_eq!(
        combined_err,
        "Parse/analyze error: Adapt error: Invalid argument for 'proxy': upstream pool and `lb_policy` are TCP-only and are refused on a `udp/` listener"
    );
}

#[test]
fn upstream_scheme_must_match_the_listener_transport() {
    let bare = "{\n layer4 {\n udp/:5353 {\n route {\n proxy 127.0.0.1:53\n }\n }\n }\n}";
    assert!(adapt_error(bare).contains("udp/host:port"));
    let crossed = "{\n layer4 {\n :9443 {\n route {\n proxy udp/127.0.0.1:53\n }\n }\n }\n}";
    assert!(adapt_error(crossed).contains("requires a udp/ listener"));
}

#[test]
fn udp_listener_json_is_validated_fail_closed() {
    let base = serde_json::json!({
        "layer4": [{
            "listen": ":5353",
            "network": "udp",
            "routes": [{ "upstream": "127.0.0.1:53" }]
        }]
    });
    let parsed: PingclairConfig = serde_json::from_value(base.clone()).unwrap();
    crate::compiler::validate_config(&parsed).unwrap();
    for (field, value, name) in [
        (
            "proxy_half_close",
            serde_json::json!(true),
            "proxy_half_close",
        ),
        (
            "preread_timeout_ms",
            serde_json::json!(1),
            "preread_timeout",
        ),
        (
            "preread_buffer_size",
            serde_json::json!(1),
            "preread_buffer_size",
        ),
        (
            "proxy_connect_timeout_ms",
            serde_json::json!(1),
            "proxy_connect_timeout",
        ),
        ("proxy_timeout_ms", serde_json::json!(0), "idle timeout"),
        (
            "proxy_buffer_size",
            serde_json::json!(70_000),
            "datagram size limit",
        ),
        (
            "proxy_protocol",
            serde_json::json!({ "trusted_proxies": ["10.0.0.0/8"] }),
            "proxy_protocol",
        ),
    ] {
        let mut changed = base.clone();
        changed["layer4"][0][field] = value;
        let parsed: PingclairConfig = serde_json::from_value(changed).unwrap();
        let error = crate::compiler::validate_config(&parsed)
            .unwrap_err()
            .to_string();
        assert!(error.contains(name), "{field}: {error}");
    }
    let mut tls = base.clone();
    tls["layer4"][0]["routes"][0]["matches"] =
        serde_json::json!([{ "tls": { "sni": ["a.test"] } }]);
    let parsed: PingclairConfig = serde_json::from_value(tls).unwrap();
    assert!(
        crate::compiler::validate_config(&parsed)
            .unwrap_err()
            .to_string()
            .contains("TCP-only")
    );

    // 📡 UDP and TCP may share a port; two UDP listeners may not.
    let mut shared = base.clone();
    shared["layer4"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "listen": ":5353", "routes": [{ "upstream": "127.0.0.1:9" }]
        }));
    let parsed: PingclairConfig = serde_json::from_value(shared).unwrap();
    crate::compiler::validate_config(&parsed).unwrap();
    let mut twice = base;
    let duplicate = twice["layer4"][0].clone();
    twice["layer4"].as_array_mut().unwrap().push(duplicate);
    let parsed: PingclairConfig = serde_json::from_value(twice).unwrap();
    assert!(
        crate::compiler::validate_config(&parsed)
            .unwrap_err()
            .to_string()
            .contains("overlaps UDP")
    );
}

#[test]
fn json_udp_listener_defaults_its_idle_timeout_and_keeps_explicit_values() {
    let parse = |extra: serde_json::Value| -> Layer4Server {
        let mut listener = serde_json::json!({
            "listen": ":5353", "network": "udp", "routes": [{ "upstream": "127.0.0.1:53" }]
        });
        listener
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        serde_json::from_value(listener).unwrap()
    };
    assert_eq!(parse(serde_json::json!({})).proxy_timeout_ms, 30_000);
    assert_eq!(
        parse(serde_json::json!({ "proxy_timeout_ms": 600_000 })).proxy_timeout_ms,
        600_000
    );
    let tcp: Layer4Server =
        serde_json::from_value(serde_json::json!({ "listen": ":1", "routes": [] })).unwrap();
    assert_eq!(tcp.proxy_timeout_ms, 600_000);
    // 🧾 A serialized UDP listener always carries its timeout, so it round-trips unchanged.
    let udp = parse(serde_json::json!({}));
    let again: Layer4Server = serde_json::from_value(serde_json::to_value(&udp).unwrap()).unwrap();
    assert_eq!(again, udp);
}

#[test]
fn udp_loops_between_listeners_and_http3_sockets_are_refused() {
    let listener = |listen: &str, upstream: &str| serde_json::json!({ "listen": listen, "network": "udp", "routes": [{ "upstream": upstream }] });
    let check = |layer4: serde_json::Value| {
        let parsed: PingclairConfig =
            serde_json::from_value(serde_json::json!({ "layer4": layer4 })).unwrap();
        crate::compiler::validate_config(&parsed).map_err(|e| e.to_string())
    };
    check(serde_json::json!([listener(
        "127.0.0.1:5001",
        "127.0.0.1:5002"
    )]))
    .unwrap();
    let error = check(serde_json::json!([
        listener("127.0.0.1:5001", "127.0.0.1:5002"),
        listener("127.0.0.1:5002", "127.0.0.1:5001"),
    ]))
    .unwrap_err();
    assert!(error.contains("relay loop"), "{error}");

    let h3 = |http3: serde_json::Value| {
        let parsed: PingclairConfig = serde_json::from_value(serde_json::json!({
            "global": { "http3": http3, "https_port": 8443 },
            "servers": [{ "name": "example.test", "listen": ["127.0.0.1:8443"], "routes": [] }],
            "layer4": [listener("127.0.0.1:8443", "127.0.0.1:9")],
        }))
        .unwrap();
        crate::compiler::validate_config(&parsed).map_err(|e| e.to_string())
    };
    // 🚀 With HTTP/3 on, the QUIC socket owns UDP 8443; with it off the port is free.
    let error = h3(serde_json::json!(true)).unwrap_err();
    assert!(error.contains("overlaps"), "{error}");
    h3(serde_json::json!(false)).unwrap();

    // 🚀 Wildcard HTTP/3 covers specific UDP addresses, unless disabled per listener or by PROXY protocol.
    let wildcard: PingclairConfig = serde_json::from_value(serde_json::json!({
        "global": { "http3": true, "https_port": 8443 },
        "servers": [{ "name": "example.test", "tls": {}, "routes": [] }],
        "layer4": [listener("127.0.0.1:8443", "127.0.0.1:9")],
    }))
    .unwrap();
    assert!(
        crate::compiler::validate_config(&wildcard)
            .unwrap_err()
            .to_string()
            .contains("overlaps")
    );
    let mut per_listener_off = wildcard.clone();
    per_listener_off.global.listener_options.insert(
        ":8443".into(),
        pingclair_core::config::ListenerOptions {
            http3: Some(false),
            ..Default::default()
        },
    );
    crate::compiler::validate_config(&per_listener_off).unwrap();
    let mut pp_disables_h3 = wildcard;
    pp_disables_h3.global.listener_options.insert(
        ":8443".into(),
        pingclair_core::config::ListenerOptions {
            proxy_protocol: Some(true),
            http3: Some(true),
            ..Default::default()
        },
    );
    crate::compiler::validate_config(&pp_disables_h3).unwrap();

    // 🧭 default_bind applies before proxy_protocol_listen matching, matching run.rs.
    let bound_pp: PingclairConfig = serde_json::from_value(serde_json::json!({
        "global": {
            "http3": true,
            "https_port": 8443,
            "default_bind": ["127.0.0.1"],
            "trusted_proxies": ["127.0.0.1/32"]
        },
        "servers": [{
            "name": "example.test",
            "listen": [":8443"],
            "proxy_protocol_listen": [":8443"],
            "tls": {},
            "routes": []
        }],
        "layer4": [listener("127.0.0.1:8443", "127.0.0.1:9")],
    }))
    .unwrap();
    crate::compiler::validate_config(&bound_pp).unwrap();

    // 🔀 SharedPortFold rewrites 127.0.0.1:8443 into [::]:8443 before listener_options lookup.
    let folded_off: PingclairConfig = serde_json::from_value(serde_json::json!({
        "global": {
            "http3": true,
            "https_port": 8443,
            "listener_options": { "[::]:8443": { "http3": false } }
        },
        "servers": [
            { "name": "a.test", "listen": ["127.0.0.1:8443"], "tls": {}, "routes": [] },
            { "name": "b.test", "listen": ["[::]:8443"], "tls": {}, "routes": [] }
        ],
        "layer4": [listener("127.0.0.1:8443", "127.0.0.1:9")],
    }))
    .unwrap();
    crate::compiler::validate_config(&folded_off).unwrap();

    // 🌐 IPv4-mapped IPv6 overlaps its canonical IPv4 listener.
    let mapped_overlap = check(serde_json::json!([
        listener("127.0.0.1:5353", "127.0.0.1:9"),
        listener("[::ffff:127.0.0.1]:5353", "127.0.0.1:10"),
    ]))
    .unwrap_err();
    assert!(mapped_overlap.contains("overlaps"), "{mapped_overlap}");

    // 🧭 Dual-stack [::] owns IPv4 targets; IPv4-only 0.0.0.0 does not own [::1].
    assert!(pingclair_core::config::udp_address_owns(
        "[::]:5001".parse().unwrap(),
        "127.0.0.1:5001".parse().unwrap(),
    ));
    assert!(!pingclair_core::config::udp_address_owns(
        "0.0.0.0:5001".parse().unwrap(),
        "[::1]:5001".parse().unwrap(),
    ));
    check(serde_json::json!([listener("0.0.0.0:5001", "[::1]:5001")])).unwrap();
}

#[test]
fn layer4_transparent_bind_parses_round_trips_and_fails_closed() {
    let source = r#"{
        layer4 {
            :9443 {
                route {
                    proxy 127.0.0.1:8443 {
                        proxy_bind transparent
                    }
                }
            }
            :9444 {
                route {
                    proxy {
                        proxy_bind transparent
                        dynamic a {
                            name backend.example.test
                            port 8443
                            versions ipv4
                        }
                    }
                }
            }
        }
    }"#;
    let adapted = crate::adapt(source).expect("proxy_bind transparent adapts");
    assert!(adapted.layer4[0].routes[0].transparent);
    assert!(adapted.layer4[1].routes[0].transparent);

    let json = serde_json::to_value(&adapted).unwrap();
    assert_eq!(json["layer4"][0]["routes"][0]["transparent"], true);
    let round_trip: PingclairConfig = serde_json::from_value(json).unwrap();
    assert_eq!(round_trip.layer4, adapted.layer4);

    // 🧹 False stays omitted in serialized JSON for backward compatibility.
    let default_cfg = crate::adapt(SOURCE).unwrap();
    let default_json = serde_json::to_value(&default_cfg).unwrap();
    assert!(
        default_json["layer4"][0]["routes"][0]
            .get("transparent")
            .is_none()
    );

    // 🚫 Invalid syntax, unexpected args, duplicates, blocks, and UDP listeners fail closed.
    for (bad, expected) in [
        (
            "{\n layer4 {\n :9443 {\n route {\n proxy 127.0.0.1:8443 {\n proxy_bind 127.0.0.1\n }\n }\n }\n }\n}",
            "only `transparent`",
        ),
        (
            "{\n layer4 {\n :9443 {\n route {\n proxy 127.0.0.1:8443 {\n proxy_bind transparent extra\n }\n }\n }\n }\n}",
            "expects 1 argument",
        ),
        (
            "{\n layer4 {\n :9443 {\n route {\n proxy 127.0.0.1:8443 {\n proxy_bind transparent\n proxy_bind transparent\n }\n }\n }\n }\n}",
            "duplicate proxy_bind",
        ),
        (
            "{\n layer4 {\n :9443 {\n route {\n proxy 127.0.0.1:8443 {\n proxy_bind transparent {\n }\n }\n }\n }\n }\n}",
            "does not accept a block",
        ),
        (
            "{\n layer4 {\n udp/:5353 {\n route {\n proxy udp/127.0.0.1:8053 {\n proxy_bind transparent\n }\n }\n }\n }\n}",
            "TCP-only",
        ),
    ] {
        let err = crate::adapt(bad)
            .expect_err(&format!("accepted invalid proxy_bind: {bad}"))
            .to_string();
        assert!(err.contains(expected), "{bad}: {err}");
    }

    // 🛡️ JSON cannot bypass UDP refusal in common validation.
    let udp_json: PingclairConfig = serde_json::from_value(serde_json::json!({
        "layer4": [{
            "listen": ":5353",
            "network": "udp",
            "routes": [{ "upstream": "127.0.0.1:8053", "transparent": true }]
        }]
    }))
    .unwrap();
    let udp_err = crate::compiler::validate_config(&udp_json)
        .unwrap_err()
        .to_string();
    assert!(udp_err.contains("TCP-only"), "{udp_err}");

    // 🛡️ Non-Linux builds fail closed in `validate_config` for both DSL and JSON.
    #[cfg(not(target_os = "linux"))]
    {
        let dsl_err = crate::compile(source).unwrap_err().to_string();
        assert!(dsl_err.contains("Linux"), "{dsl_err}");
        assert!(dsl_err.contains("CAP_NET_ADMIN"), "{dsl_err}");

        let json_err = crate::compiler::validate_config(&round_trip)
            .unwrap_err()
            .to_string();
        assert!(json_err.contains("Linux"), "{json_err}");
        assert!(json_err.contains("CAP_NET_ADMIN"), "{json_err}");
    }

    #[cfg(target_os = "linux")]
    {
        crate::compiler::validate_config(&round_trip).unwrap();
    }
}

#[test]
fn layer4_upstream_pools_adapt_normalize_and_round_trip_json() {
    use pingclair_core::config::{Layer4LbPolicy, Layer4UpstreamTarget};

    let source = r#"{
        layer4 {
            :9443 {
                route {
                    proxy {
                        lb_policy least_conn
                        upstream 127.0.0.1:8001 weight 3 max_connections 10
                        upstream 后端.例子.测试:8002 {
                            weight 2
                            max_connections 20
                        }
                    }
                }
            }
            :9444 {
                route {
                    proxy {
                        upstream 127.0.0.1:8003 max_connections 5
                    }
                }
            }
        }
    }"#;
    let config = crate::compile(source).expect("L4 pool config compiles");
    let route0 = &config.layer4[0].routes[0];
    assert!(route0.upstream.is_empty());
    assert_eq!(route0.lb_policy, Layer4LbPolicy::LeastConn);
    assert_eq!(
        route0.upstreams,
        vec![
            Layer4UpstreamTarget {
                address: "127.0.0.1:8001".into(),
                weight: 3,
                max_connections: Some(10),
            },
            Layer4UpstreamTarget {
                address: "xn--fqrs81g.xn--fsqu00a.xn--0zwm56d:8002".into(),
                weight: 2,
                max_connections: Some(20),
            },
        ]
    );
    let route1 = &config.layer4[1].routes[0];
    assert!(route1.upstream.is_empty());
    assert_eq!(route1.lb_policy, Layer4LbPolicy::RoundRobin);
    assert_eq!(
        route1.upstreams,
        vec![Layer4UpstreamTarget {
            address: "127.0.0.1:8003".into(),
            weight: 1,
            max_connections: Some(5),
        }]
    );

    // 🔁 Round-trip through JSON and verify default fields stay omitted.
    let json = serde_json::to_value(&config).unwrap();
    assert!(json["layer4"][0]["routes"][0].get("upstream").is_none());
    assert_eq!(json["layer4"][0]["routes"][0]["lb_policy"], "least_conn");
    assert!(json["layer4"][1]["routes"][0].get("lb_policy").is_none());
    let decoded: PingclairConfig = serde_json::from_value(json).unwrap();
    crate::compiler::validate_config(&decoded).unwrap();
    assert_eq!(decoded.layer4, config.layer4);

    // ⚖️ Every documented selection policy compiles in the DSL.
    for policy in ["round_robin", "least_conn", "ip_hash", "random"] {
        let cfg = format!(
            "{{\n layer4 {{\n :9445 {{\n route {{\n proxy {{\n lb_policy {policy}\n upstream 127.0.0.1:1\n upstream 127.0.0.1:2\n }}\n }}\n }}\n }}\n}}"
        );
        crate::compile(&cfg).unwrap_or_else(|e| panic!("{policy} failed: {e}"));
    }
}

#[test]
fn layer4_upstream_pools_fail_closed_in_dsl_and_json() {
    // 🚫 DSL rejections for invalid policy, bounds, duplicates, conflicts, and UDP.
    for (bad, expected) in [
        (
            "{\n layer4 {\n :9443 {\n route {\n proxy {\n lb_policy bogus\n upstream 127.0.0.1:1\n }\n }\n }\n }\n}",
            "lb_policy requires",
        ),
        (
            "{\n layer4 {\n :9443 {\n route {\n proxy {\n upstream 127.0.0.1:1 weight 0\n }\n }\n }\n }\n}",
            "weight",
        ),
        (
            "{\n layer4 {\n :9443 {\n route {\n proxy {\n upstream 127.0.0.1:1 weight 10001\n }\n }\n }\n }\n}",
            "weight",
        ),
        (
            "{\n layer4 {\n :9443 {\n route {\n proxy {\n upstream 127.0.0.1:1 max_connections 0\n }\n }\n }\n }\n}",
            "max_connections",
        ),
        (
            "{\n layer4 {\n :9443 {\n route {\n proxy {\n upstream 127.0.0.1:1 max_connections 4097\n }\n }\n }\n }\n}",
            "max_connections",
        ),
        (
            "{\n layer4 {\n :9443 {\n route {\n proxy {\n upstream 127.0.0.1:1 weight 2 {\n weight 3\n }\n }\n }\n }\n }\n}",
            "not both",
        ),
        (
            "{\n layer4 {\n :9443 {\n route {\n proxy {\n upstream 127.0.0.1:1 weight 1 weight 2\n }\n }\n }\n }\n}",
            "duplicate upstream weight",
        ),
        (
            "{\n layer4 {\n :9443 {\n route {\n proxy {\n lb_policy least_conn\n dynamic a {\n name b.test\n port 443\n }\n }\n }\n }\n }\n}",
            "dynamic",
        ),
        (
            "{\n layer4 {\n :9443 {\n route {\n proxy {\n upstream 127.0.0.1:1\n dynamic a {\n name b.test\n port 443\n }\n }\n }\n }\n }\n}",
            "exactly one",
        ),
        (
            "{\n layer4 {\n udp/:5353 {\n route {\n proxy {\n upstream udp/127.0.0.1:53\n upstream udp/127.0.0.1:54\n }\n }\n }\n }\n}",
            "TCP-only",
        ),
        (
            "{\n layer4 {\n udp/:5353 {\n route {\n proxy {\n lb_policy random\n upstream udp/127.0.0.1:53\n }\n }\n }\n }\n}",
            "TCP-only",
        ),
    ] {
        let err = crate::compile(bad)
            .expect_err(&format!("accepted invalid pool: {bad}"))
            .to_string();
        assert!(err.contains(expected), "{bad}: {err}");
    }

    // 🚫 JSON rejections prevent Admin API `/load` from bypassing adapter checks.
    for (route, expected) in [
        (
            serde_json::json!({
                "upstream": "127.0.0.1:8001",
                "upstreams": [{ "address": "127.0.0.1:8002" }]
            }),
            "exactly one",
        ),
        (
            serde_json::json!({
                "dynamic": { "type": "a", "name": "backend.test", "port": 443 },
                "upstreams": [{ "address": "127.0.0.1:8002" }]
            }),
            "exactly one",
        ),
        (
            serde_json::json!({
                "upstream": "127.0.0.1:8001",
                "lb_policy": "least_conn"
            }),
            "lb_policy requires",
        ),
        (
            serde_json::json!({
                "upstreams": [{ "address": "127.0.0.1:8001", "weight": 0 }]
            }),
            "weight",
        ),
        (
            serde_json::json!({
                "upstreams": [{ "address": "127.0.0.1:8001", "weight": 10001 }]
            }),
            "weight",
        ),
        (
            serde_json::json!({
                "upstreams": [{ "address": "127.0.0.1:8001", "max_connections": 0 }]
            }),
            "max_connections",
        ),
        (
            serde_json::json!({
                "upstreams": [{ "address": "127.0.0.1:8001", "max_connections": 4097 }]
            }),
            "max_connections",
        ),
        (
            serde_json::json!({
                "upstreams": [{ "address": "http://bad:8001" }]
            }),
            "host:port",
        ),
    ] {
        let cfg: PingclairConfig = serde_json::from_value(serde_json::json!({
            "layer4": [{ "listen": ":9443", "routes": [route] }]
        }))
        .unwrap();
        let err = crate::compiler::validate_config(&cfg)
            .unwrap_err()
            .to_string();
        assert!(err.contains(expected), "{route}: {err}");
    }

    // 🚫 Unknown fields inside `upstreams[]` are refused during deserialization.
    let unknown = serde_json::json!({
        "layer4": [{
            "listen": ":9443",
            "routes": [{
                "upstreams": [{ "address": "127.0.0.1:8001", "typo": true }]
            }]
        }]
    });
    assert!(serde_json::from_value::<PingclairConfig>(unknown).is_err());

    // 🚫 UDP JSON listeners refuse `upstreams` and non-default `lb_policy`.
    for route in [
        serde_json::json!({ "upstreams": [{ "address": "127.0.0.1:53" }] }),
        serde_json::json!({ "upstream": "127.0.0.1:53", "lb_policy": "ip_hash" }),
    ] {
        let cfg: PingclairConfig = serde_json::from_value(serde_json::json!({
            "layer4": [{ "listen": ":5353", "network": "udp", "routes": [route] }]
        }))
        .unwrap();
        let err = crate::compiler::validate_config(&cfg)
            .unwrap_err()
            .to_string();
        assert!(err.contains("TCP-only"), "{err}");
    }
}

#[test]
fn layer4_health_check_adapts_round_trips_and_fails_closed() {
    let source = r#"{
        layer4 {
            :9443 {
                route {
                    proxy {
                        lb_policy round_robin
                        upstream 127.0.0.1:8001
                        upstream 127.0.0.1:8002
                        health_check {
                            interval 2s
                            timeout 500ms
                            rise 2
                            fall 3
                            http_path /healthz
                            http_host backend.internal
                            http_status 204
                            http_body ok
                            terminate_on_unhealthy
                        }
                    }
                }
            }
            :9444 {
                route {
                    proxy {
                        upstream 127.0.0.1:8003
                        health_check {
                            interval 1s
                        }
                    }
                }
            }
        }
    }"#;
    let config = crate::compile(source).expect("health_check config compiles");
    let hc = config.layer4[0].routes[0]
        .health_check
        .as_ref()
        .expect("health_check populated");
    assert_eq!(hc.interval_ms, 2_000);
    assert_eq!(hc.timeout_ms, 500);
    assert_eq!(hc.rise, 2);
    assert_eq!(hc.fall, 3);
    assert!(hc.terminate_on_unhealthy);
    let http = hc.http.as_ref().expect("http probe populated");
    assert_eq!(http.path, "/healthz");
    assert_eq!(http.host.as_deref(), Some("backend.internal"));
    assert_eq!(http.expected_status, Some(204));
    assert_eq!(http.expect_body.as_deref(), Some("ok"));

    // Single `upstream <addr>` with `health_check` promotes into `upstreams` of length 1.
    assert!(config.layer4[1].routes[0].upstream.is_empty());
    assert_eq!(config.layer4[1].routes[0].upstreams.len(), 1);
    assert_eq!(
        config.layer4[1].routes[0]
            .health_check
            .as_ref()
            .unwrap()
            .interval_ms,
        1_000
    );
    assert_eq!(
        config.layer4[1].routes[0]
            .health_check
            .as_ref()
            .unwrap()
            .timeout_ms,
        1_000
    );

    // JSON round-trip preserves exact fields.
    let json = serde_json::to_value(&config).unwrap();
    let round_trip: PingclairConfig = serde_json::from_value(json).unwrap();
    crate::compiler::validate_config(&round_trip).unwrap();
    assert_eq!(round_trip.layer4, config.layer4);

    // 🚫 Caddyfile rejects bad syntax, duplicates, UDP, dynamic, positional, and orphan http_*.
    for bad in [
        "{ layer4 { :9443 { route { proxy 127.0.0.1:8001 { health_check { interval 1s } } } } } }",
        "{ layer4 { :9443 { route { proxy { dynamic a { name backend.test\n port 443 }\n health_check { interval 1s } } } } } }",
        "{ layer4 { udp/:5353 { route { proxy { upstream udp/127.0.0.1:53\n health_check { interval 1s } } } } } }",
        "{ layer4 { :9443 { route { proxy { upstream 127.0.0.1:8001\n health_check { http_status 200 } } } } } }",
        "{ layer4 { :9443 { route { proxy { upstream 127.0.0.1:8001\n health_check { interval 1s\n interval 2s } } } } } }",
        "{ layer4 { :9443 { route { proxy { upstream 127.0.0.1:8001\n health_check { terminate_on_unhealthy yes } } } } } }",
        "{ layer4 { :9443 { route { proxy { upstream 127.0.0.1:8001\n health_check { unknown 1 } } } } } }",
        "{ layer4 { :9443 { route { proxy { upstream 127.0.0.1:8001\n health_check extra { interval 1s } } } } } }",
        "{ layer4 { :9443 { route { proxy { upstream 127.0.0.1:8001\n health_check { interval 1s }\n health_check { interval 2s } } } } } }",
    ] {
        assert!(crate::compile(bad).is_err(), "accepted invalid DSL: {bad}");
    }

    // 🚫 Shared JSON validation rejects invalid intervals, timeouts, thresholds, CRLF, and UDP.
    let oversized_body = "x".repeat(4_097);
    let oversized_path = format!("/{}", "a".repeat(2_048));
    for (route, expected) in [
        (
            serde_json::json!({ "upstream": "127.0.0.1:8001", "health_check": { "interval_ms": 1000 } }),
            "upstream pool",
        ),
        (
            serde_json::json!({ "upstreams": [{ "address": "127.0.0.1:8001" }], "health_check": { "interval_ms": 499 } }),
            "interval (interval_ms) must be between 500ms and 1h",
        ),
        (
            serde_json::json!({ "upstreams": [{ "address": "127.0.0.1:8001" }], "health_check": { "interval_ms": 3_600_001 } }),
            "interval (interval_ms) must be between 500ms and 1h",
        ),
        (
            serde_json::json!({ "upstreams": [{ "address": "127.0.0.1:8001" }], "health_check": { "interval_ms": 1000, "timeout_ms": 99 } }),
            "timeout (timeout_ms) must be between 100ms and interval",
        ),
        (
            serde_json::json!({ "upstreams": [{ "address": "127.0.0.1:8001" }], "health_check": { "interval_ms": 1000, "timeout_ms": 1001 } }),
            "timeout (timeout_ms) must be between 100ms and interval",
        ),
        (
            serde_json::json!({ "upstreams": [{ "address": "127.0.0.1:8001" }], "health_check": { "rise": 0 } }),
            "rise",
        ),
        (
            serde_json::json!({ "upstreams": [{ "address": "127.0.0.1:8001" }], "health_check": { "rise": 101 } }),
            "rise",
        ),
        (
            serde_json::json!({ "upstreams": [{ "address": "127.0.0.1:8001" }], "health_check": { "fall": 0 } }),
            "fall",
        ),
        (
            serde_json::json!({ "upstreams": [{ "address": "127.0.0.1:8001" }], "health_check": { "fall": 101 } }),
            "fall",
        ),
        (
            serde_json::json!({ "upstreams": [{ "address": "127.0.0.1:8001" }], "health_check": { "http": { "path": "health" } } }),
            "start with '/'",
        ),
        (
            serde_json::json!({ "upstreams": [{ "address": "127.0.0.1:8001" }], "health_check": { "http": { "path": "/a\r\nHost: evil" } } }),
            "control characters",
        ),
        (
            serde_json::json!({ "upstreams": [{ "address": "127.0.0.1:8001" }], "health_check": { "http": { "path": "/a b" } } }),
            "whitespace",
        ),
        (
            serde_json::json!({ "upstreams": [{ "address": "127.0.0.1:8001" }], "health_check": { "http": { "path": oversized_path } } }),
            "must not exceed",
        ),
        (
            serde_json::json!({ "upstreams": [{ "address": "127.0.0.1:8001" }], "health_check": { "http": { "path": "/ok", "host": "a\nb" } } }),
            "control characters",
        ),
        (
            serde_json::json!({ "upstreams": [{ "address": "127.0.0.1:8001" }], "health_check": { "http": { "path": "/ok", "expected_status": 600 } } }),
            "100 and 599",
        ),
        (
            serde_json::json!({ "upstreams": [{ "address": "127.0.0.1:8001" }], "health_check": { "http": { "path": "/ok", "expect_body": "" } } }),
            "expect_body",
        ),
        (
            serde_json::json!({ "upstreams": [{ "address": "127.0.0.1:8001" }], "health_check": { "http": { "path": "/ok", "expect_body": oversized_body } } }),
            "expect_body",
        ),
    ] {
        let cfg: PingclairConfig = serde_json::from_value(serde_json::json!({
            "layer4": [{ "listen": ":9443", "routes": [route] }]
        }))
        .unwrap();
        let err = crate::compiler::validate_config(&cfg)
            .unwrap_err()
            .to_string();
        assert!(err.contains(expected), "{route}: {err}");
    }

    // 🚫 Unknown fields inside `health_check` and `http` fail serde deserialization.
    for hc in [
        serde_json::json!({ "typo": true }),
        serde_json::json!({ "http": { "path": "/ok", "typo": true } }),
    ] {
        let bad = serde_json::json!({
            "layer4": [{
                "listen": ":9443",
                "routes": [{
                    "upstreams": [{ "address": "127.0.0.1:8001" }],
                    "health_check": hc
                }]
            }]
        });
        assert!(serde_json::from_value::<PingclairConfig>(bad).is_err());
    }

    // 🚫 UDP JSON listener rejects `health_check`.
    let udp_cfg: PingclairConfig = serde_json::from_value(serde_json::json!({
        "layer4": [{
            "listen": ":5353",
            "network": "udp",
            "routes": [{
                "upstream": "127.0.0.1:53",
                "health_check": { "interval_ms": 1000 }
            }]
        }]
    }))
    .unwrap();
    assert!(
        crate::compiler::validate_config(&udp_cfg)
            .unwrap_err()
            .to_string()
            .contains("TCP-only")
    );
}

#[test]
fn layer4_rate_limits_and_per_ip_caps_parse_round_trip_and_fail_closed() {
    let dsl = r#"{
        layer4 {
            :9443 {
                max_connections 10
                max_connections_per_ip 3
                proxy_upload_rate 100k
                proxy_download_rate 2M
                route {
                    proxy 127.0.0.1:8443
                }
            }
            :9444 {
                proxy_upload_rate 512
                proxy_download_rate 1g
                route {
                    proxy 127.0.0.1:8444
                }
            }
        }
    }"#;
    let config = crate::compile(dsl).expect("valid rate limits compile");
    assert_eq!(config.layer4[0].max_connections_per_ip, Some(3));
    assert_eq!(config.layer4[0].proxy_upload_rate, Some(100 * 1024));
    assert_eq!(config.layer4[0].proxy_download_rate, Some(2 * 1024 * 1024));
    assert_eq!(config.layer4[1].proxy_upload_rate, Some(512));
    assert_eq!(
        config.layer4[1].proxy_download_rate,
        Some(1024 * 1024 * 1024)
    );
    assert_eq!(config.layer4[1].max_connections_per_ip, None);

    let json = serde_json::to_value(&config).unwrap();
    assert!(json["layer4"][1].get("max_connections_per_ip").is_none());
    let round_trip: PingclairConfig = serde_json::from_value(json.clone()).unwrap();
    crate::compiler::validate_config(&round_trip).unwrap();
    assert_eq!(round_trip.layer4, config.layer4);

    // 🚫 Legacy JSON without new fields stays backward-compatible and omits them on serialize.
    let legacy: PingclairConfig = serde_json::from_value(serde_json::json!({
        "layer4": [{
            "listen": ":9445",
            "routes": [{ "upstream": "127.0.0.1:8445" }]
        }]
    }))
    .unwrap();
    crate::compiler::validate_config(&legacy).unwrap();
    let legacy_out = serde_json::to_value(&legacy).unwrap();
    for field in [
        "proxy_upload_rate",
        "proxy_download_rate",
        "max_connections_per_ip",
    ] {
        assert!(legacy_out["layer4"][0].get(field).is_none(), "{field}");
    }

    // 🚫 DSL rejects zero, invalid units, floats, negative, overflow, and per-IP > max_connections.
    for (target, line, expected) in [
        (
            "proxy_upload_rate 100k",
            "proxy_upload_rate 0",
            "positive byte rate",
        ),
        (
            "proxy_download_rate 2M",
            "proxy_download_rate 0k",
            "positive byte rate",
        ),
        (
            "proxy_upload_rate 100k",
            "proxy_upload_rate 1.5k",
            "positive byte rate",
        ),
        (
            "proxy_upload_rate 100k",
            "proxy_upload_rate 10kb",
            "positive byte rate",
        ),
        (
            "proxy_upload_rate 100k",
            "proxy_upload_rate 10t",
            "positive byte rate",
        ),
        (
            "proxy_upload_rate 100k",
            "proxy_upload_rate -10",
            "positive byte rate",
        ),
        (
            "proxy_upload_rate 100k",
            "proxy_upload_rate 99999999999g",
            "positive byte rate",
        ),
        (
            "proxy_upload_rate 100k",
            "proxy_upload_rate 10k\nproxy_upload_rate 20k",
            "duplicate option",
        ),
        (
            "max_connections_per_ip 3",
            "max_connections_per_ip 0",
            "positive per-IP",
        ),
        (
            "max_connections_per_ip 3",
            "max_connections_per_ip +2",
            "positive per-IP",
        ),
        (
            "max_connections_per_ip 3",
            "max_connections_per_ip 11",
            "cannot exceed max_connections",
        ),
        (
            "max_connections_per_ip 3",
            "max_connections_per_ip 4097",
            "between 1 and 4096",
        ),
    ] {
        let bad = dsl.replace(target, line);
        let err = crate::compile(&bad)
            .expect_err(&format!("expected failure for `{line}`"))
            .to_string();
        assert!(err.contains(expected), "{line}: {err}");
    }

    // 🚫 JSON Admin API validation refuses zero/out-of-range limits.
    for (pointer, value, expected) in [
        (
            "/layer4/0/proxy_upload_rate",
            serde_json::json!(0),
            "must be positive",
        ),
        (
            "/layer4/0/proxy_download_rate",
            serde_json::json!(0),
            "must be positive",
        ),
        (
            "/layer4/0/max_connections_per_ip",
            serde_json::json!(0),
            "between 1 and 4096",
        ),
        (
            "/layer4/0/max_connections_per_ip",
            serde_json::json!(4097),
            "between 1 and 4096",
        ),
        (
            "/layer4/0/max_connections_per_ip",
            serde_json::json!(11),
            "cannot exceed max_connections",
        ),
    ] {
        let mut bad = json.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        let parsed: PingclairConfig = serde_json::from_value(bad).unwrap();
        let err = crate::compiler::validate_config(&parsed)
            .unwrap_err()
            .to_string();
        assert!(err.contains(expected), "{pointer}: {err}");
    }

    // 🚫 UDP listeners refuse all three TCP-only knobs in both DSL and JSON.
    for (field, dsl_line, value) in [
        (
            "proxy_upload_rate",
            "proxy_upload_rate 10k",
            serde_json::json!(1024),
        ),
        (
            "proxy_download_rate",
            "proxy_download_rate 10k",
            serde_json::json!(1024),
        ),
        (
            "max_connections_per_ip",
            "max_connections_per_ip 2",
            serde_json::json!(2),
        ),
    ] {
        let udp_dsl = format!(
            "{{\n layer4 {{\n udp/:5353 {{\n {dsl_line}\n route {{\n proxy udp/127.0.0.1:53\n }}\n }}\n }}\n}}"
        );
        let err = crate::compile(&udp_dsl).unwrap_err().to_string();
        assert!(err.contains("TCP-only"), "{field}: {err}");

        let mut udp_json = serde_json::json!({
            "layer4": [{
                "listen": ":5353",
                "network": "udp",
                "routes": [{ "upstream": "127.0.0.1:53" }]
            }]
        });
        udp_json["layer4"][0][field] = value;
        let parsed: PingclairConfig = serde_json::from_value(udp_json).unwrap();
        let err = crate::compiler::validate_config(&parsed)
            .unwrap_err()
            .to_string();
        assert!(err.contains("TCP-only"), "{field}: {err}");
    }
}
