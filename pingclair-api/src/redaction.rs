// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🙈 Masks configured secrets in what the admin API's reads return.
//!
//! The stored document keeps every secret, because `/load`, the traversal
//! writes and the autosave all need the real values. Only the copy a read
//! hands out is masked. The document is untyped JSON, so secrets are found by
//! shape, in two families:
//!
//! - Every field the typed configuration holds as a `SecretString`: the admin
//!   `api_key` and each DNS provider's `arguments`, `settings`, and `env` maps.
//!   A test below builds a typed configuration with all of them set, and another
//!   counts the `SecretString` fields so a new one cannot be added without being
//!   listed.
//! - Credentials an operator writes as ordinary strings: a header such as
//!   `header_up Authorization …` or `X-API-Key`, a FastCGI `env` entry named
//!   like a password, a basic-auth hash. These are recognised by the name
//!   they are stored under ([`is_credential_name`]), wherever it appears.
//!
//! A masked value is replaced by [`SecretString::REDACTED`]. A masked export
//! posted back is the supported read-modify-write cycle: every placeholder is
//! restored from the running document at the same secret position
//! ([`restore_placeholders`]), so an edit beside a secret does not have to
//! re-type it. A placeholder the running document cannot satisfy — a newly
//! added provider, a field that never held a secret — is still refused by
//! [`carries_placeholder`].
//!
//! 📌 Off the request path: this runs once per admin read or write and clones
//! the document, which is the clear shape rather than the fast one.

use pingclair_core::config::SecretString;
use serde_json::Value;

/// 🏷️ The keys whose object value is a DNS provider (`{name, arguments}`):
/// the global `dns` and `acme_dns` options, and a site's
/// `dns_challenge.provider`.
const DNS_PROVIDER_KEYS: [&str; 3] = ["dns", "acme_dns", "provider"];

/// 🔐 Names that carry a credential whatever object they appear in.
const CREDENTIAL_NAMES: [&str; 5] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "access_id",
];

/// 🔐 Fragments that mark a name as a credential: `X-API-Key`, `api_key`,
/// `X-Auth-Token`, `CLIENT_SECRET`, `DB_PASSWORD`, a basic-auth `password`.
const CREDENTIAL_FRAGMENTS: [&str; 10] = [
    "api-key",
    "api_key",
    "apikey",
    "token",
    "secret",
    "password",
    // 🛡️ Vendor and forwarding spellings that carry a credential under a name
    // the first six do not cover: `X-Auth`, `X-Forwarded-Authorization`,
    // `X-Session-Key`, `AWS_ACCESS_KEY_ID`, `client_credential`.
    "auth",
    "credential",
    "session",
    "key",
];

/// 🔎 Reports whether a field or header name holds a credential.
///
/// A header map key may carry an operation prefix (`+Name`, `-Name`, `?Name`,
/// `>Name`), which is ignored. Over-matching costs one masked value in an admin
/// read; under-matching hands a credential to every reader, so the list leans
/// towards masking.
fn is_credential_name(name: &str) -> bool {
    let name = name
        .trim_start_matches(['+', '-', '?', '>'])
        .to_ascii_lowercase();
    CREDENTIAL_NAMES.contains(&name.as_str())
        || CREDENTIAL_FRAGMENTS
            .iter()
            .any(|fragment| name.contains(fragment))
}

/// 🙈 Returns a copy of `document` with every configured secret masked.
pub(crate) fn redacted(document: &Value) -> Value {
    let mut copy = document.clone();
    each_secret(&mut copy, &mut |secret| {
        *secret = Value::from(SecretString::REDACTED);
    });
    mask_jwks_url_queries(&mut copy);
    copy
}

/// 🚫 Reports whether `document` holds the mask placeholder where a secret
/// belongs, which means it came from a masked read and lost the real value.
pub(crate) fn carries_placeholder(document: &Value) -> bool {
    let mut found = false;
    each_secret(&mut document.clone(), &mut |secret| {
        found |= secret.as_str() == Some(SecretString::REDACTED);
    });
    found || has_redacted_jwks_url_query(document)
}

/// ♻️ Puts back the secrets a masked read removed, at the positions they were
/// removed from.
///
/// `incoming` is the document about to be loaded and `running` the one serving
/// now. Every secret position whose incoming value is the placeholder takes the
/// running document's value at the same position, so the read-modify-write
/// cycle `GET /config` → edit → `POST /load` works without the client ever
/// holding the secret. Restoration never invents a value: a placeholder with no
/// running secret behind it stays a placeholder, and [`carries_placeholder`]
/// then refuses the document.
pub(crate) fn restore_placeholders(incoming: &Value, running: &Value) -> Value {
    let mut restored = incoming.clone();
    restore_each_secret(&mut restored, running);
    restored
}

/// 🏷️ Map fields on a DNS provider object whose values can carry credentials.
const DNS_PROVIDER_MAP_KEYS: [&str; 2] = ["settings", "env"];

/// 🧭 Mirrors [`each_secret`], walking both documents together so every
/// placeholder can be answered by the running value at the same position.
fn restore_each_secret(node: &mut Value, running: &Value) {
    match node {
        Value::Object(map) => {
            for (key, value) in map.iter_mut() {
                if key == "credentials" {
                    // 🔐 Only restore a basic-auth credential's placeholder from
                    // the same slot when `(username, algorithm)` still identify
                    // that entry, so reordered or renamed entries never inherit
                    // another user's hash.
                    if let Value::Array(incoming_items) = value {
                        let running_items = running.get(key).and_then(Value::as_array);
                        for (index, item) in incoming_items.iter_mut().enumerate() {
                            let Some(running_item) =
                                running_items.and_then(|array| array.get(index))
                            else {
                                continue;
                            };
                            if item.is_object()
                                && item.get("username") == running_item.get("username")
                                && item.get("algorithm") == running_item.get("algorithm")
                            {
                                restore_each_secret(item, running_item);
                            } else if let Value::String(text) = item
                                && text == SecretString::REDACTED
                                && let Some(real) = real_secret(Some(running_item))
                            {
                                *text = real.to_owned();
                            }
                        }
                    } else if matches!(value, Value::Object(_)) {
                        restore_each_secret(value, running.get(key).unwrap_or(&Value::Null));
                    } else {
                        restore_strings(value, running.get(key));
                    }
                    continue;
                }
                if is_credential_name(key) {
                    let running_value = running.get(key);
                    restore_strings(value, running_value);
                    if !matches!(value, Value::String(_)) {
                        restore_each_secret(value, running_value.unwrap_or(&Value::Null));
                    }
                    continue;
                }
                if DNS_PROVIDER_KEYS.contains(&key.as_str()) {
                    let running_provider = running.get(key);
                    let same_provider = value.get("name").is_some()
                        && value.get("name") == running_provider.and_then(|p| p.get("name"));
                    // 🔐 Only restore placeholders when keeping the same DNS
                    // provider; switching `name` must not transplant secrets
                    // across providers.
                    if same_provider {
                        if let Some(arguments) = value.get_mut("arguments") {
                            restore_strings(
                                arguments,
                                running_provider.and_then(|provider| provider.get("arguments")),
                            );
                        }
                        // 🔐 Restore placeholders in DNS provider `settings` and
                        // `env` maps even when a key name omits `secret`/`token`.
                        for map_key in DNS_PROVIDER_MAP_KEYS {
                            if let Some(entry_map) = value.get_mut(map_key) {
                                restore_map_strings(
                                    entry_map,
                                    running_provider.and_then(|provider| provider.get(map_key)),
                                );
                            }
                        }
                    }
                    continue;
                }
                if key == "jwks_url" {
                    if let (Some(incoming_url), Some(running_url)) = (
                        value.as_str(),
                        running.get("jwks_url").and_then(Value::as_str),
                    ) && let Some((incoming_base, incoming_query)) = incoming_url.split_once('?')
                        && incoming_query == SecretString::REDACTED
                        && let Some((running_base, _)) = running_url.split_once('?')
                        && incoming_base == running_base
                    {
                        *value = Value::from(running_url.to_owned());
                    }
                    continue;
                }
                if key == "filesystems" {
                    let running_map = running.get(key).and_then(Value::as_object);
                    if let Value::Object(incoming_map) = value {
                        for (fs_name, fs_val) in incoming_map.iter_mut() {
                            let Some(running_fs) = running_map.and_then(|m| m.get(fs_name)) else {
                                continue;
                            };
                            let same_module = fs_val.get("module").is_some()
                                && fs_val.get("module") == running_fs.get("module");
                            let same_args = fs_val.get("arguments") == running_fs.get("arguments");
                            let incoming_opts = fs_val.get("options").and_then(Value::as_object);
                            let running_opts = running_fs.get("options").and_then(Value::as_object);
                            // 🔐 Only restore filesystem secrets when backend
                            // target coordinates and TLS settings are unchanged.
                            let same_target = [
                                "bucket",
                                "endpoint",
                                "host",
                                "region",
                                "insecure",
                                "ca_root",
                                "use_path_style",
                                "force_path_style",
                            ]
                            .iter()
                            .all(|opt| {
                                incoming_opts.and_then(|m| m.get(*opt))
                                    == running_opts.and_then(|m| m.get(*opt))
                            });
                            if same_module && same_args && same_target {
                                restore_each_secret(fs_val, running_fs);
                            }
                        }
                    }
                    continue;
                }
                if key == "storage" {
                    let running_storage = running.get(key);
                    let same_module = value.get("module").is_some()
                        && value.get("module") == running_storage.and_then(|s| s.get("module"));
                    // 🔐 Only restore storage credentials when keeping the same
                    // backend module and target coordinates, so retargeting
                    // `storage` never transplants secrets to another store.
                    let same_target = match value.get("module").and_then(Value::as_str) {
                        Some("s3") => {
                            value.get("bucket") == running_storage.and_then(|s| s.get("bucket"))
                                && value.get("endpoint")
                                    == running_storage.and_then(|s| s.get("endpoint"))
                                && value.get("region")
                                    == running_storage.and_then(|s| s.get("region"))
                                && value.get("insecure")
                                    == running_storage.and_then(|s| s.get("insecure"))
                                && value.get("ca_root")
                                    == running_storage.and_then(|s| s.get("ca_root"))
                        }
                        Some("redis") => {
                            value.get("address") == running_storage.and_then(|s| s.get("address"))
                                && value.get("host") == running_storage.and_then(|s| s.get("host"))
                                && value.get("port") == running_storage.and_then(|s| s.get("port"))
                                && value.get("tls_enabled")
                                    == running_storage.and_then(|s| s.get("tls_enabled"))
                                && value.get("tls_ca_root")
                                    == running_storage.and_then(|s| s.get("tls_ca_root"))
                                && value.get("username")
                                    == running_storage.and_then(|s| s.get("username"))
                        }
                        _ => false,
                    };
                    if same_module && same_target {
                        restore_each_secret(value, running_storage.unwrap_or(&Value::Null));
                    }
                    continue;
                }
                if key == "acme_eab" || key == "eab" {
                    let running_eab = running.get(key);
                    let same_key_id = value.get("key_id").is_some()
                        && value.get("key_id") == running_eab.and_then(|e| e.get("key_id"));
                    let redacted_key_id =
                        value.get("key_id").and_then(Value::as_str) == Some(SecretString::REDACTED);
                    // 🔐 Only restore EAB secrets when keeping the same `key_id`
                    // or round-tripping an unmodified masked read; explicitly
                    // switching `key_id` must never transplant the old `mac_key`.
                    if redacted_key_id || same_key_id {
                        restore_each_secret(value, running_eab.unwrap_or(&Value::Null));
                    }
                    continue;
                }
                if key == "signers" {
                    // 🔐 Only restore a signer's secret placeholder from the
                    // same slot when `(alg, kid)` still identify that signer,
                    // so reordered or re-keyed signers never inherit another
                    // signer's HMAC secret.
                    if let (Some(incoming_items), Some(running_items)) = (
                        value.as_array_mut(),
                        running.get("signers").and_then(Value::as_array),
                    ) {
                        for (index, item) in incoming_items.iter_mut().enumerate() {
                            let Some(running_item) = running_items.get(index) else {
                                continue;
                            };
                            if item.get("alg") == running_item.get("alg")
                                && item.get("kid") == running_item.get("kid")
                            {
                                restore_each_secret(item, running_item);
                            }
                        }
                    }
                    continue;
                }
                restore_each_secret(value, running.get(key).unwrap_or(&Value::Null));
            }
        }
        Value::Array(items) => {
            let running_items = running.as_array();
            for (index, item) in items.iter_mut().enumerate() {
                restore_each_secret(
                    item,
                    running_items
                        .and_then(|array| array.get(index))
                        .unwrap_or(&Value::Null),
                );
            }
        }
        _ => {}
    }
}

/// 🔎 Replaces placeholders inside a JSON string map using `running`.
fn restore_map_strings(value: &mut Value, running: Option<&Value>) {
    let Some(map) = value.as_object_mut() else {
        return;
    };
    let running_map = running.and_then(Value::as_object);
    for (entry_key, entry_val) in map.iter_mut() {
        restore_strings(
            entry_val,
            running_map.and_then(|existing| existing.get(entry_key)),
        );
    }
}

/// 🔎 Replaces a placeholder with the running value, for one string or each
/// string of an array, mirroring [`each_string`].
fn restore_strings(value: &mut Value, running: Option<&Value>) {
    match value {
        Value::String(text) if text == SecretString::REDACTED => {
            if let Some(real) = real_secret(running) {
                *text = real.to_owned();
            }
        }
        Value::Array(items) => {
            let running_items = running.and_then(Value::as_array);
            for (index, item) in items.iter_mut().enumerate() {
                if let Value::String(text) = item
                    && text == SecretString::REDACTED
                    && let Some(real) =
                        real_secret(running_items.and_then(|array| array.get(index)))
                {
                    *text = real.to_owned();
                }
            }
        }
        _ => {}
    }
}

/// 🔐 The running document's value at a secret position, when it is a real
/// secret rather than a missing, empty, or already-masked one.
fn real_secret(running: Option<&Value>) -> Option<&str> {
    running
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty() && *text != SecretString::REDACTED)
}

/// 🙈 Masks any `?query` component on `jwks_url` values so API keys or SAS
/// tokens embedded in a remote JWKS query string are never returned verbatim.
fn mask_jwks_url_queries(node: &mut Value) {
    match node {
        Value::Object(map) => {
            for (key, value) in map.iter_mut() {
                if key == "jwks_url"
                    && let Some(raw) = value.as_str()
                    && let Some((base, query)) = raw.split_once('?')
                    && !query.is_empty()
                {
                    *value = Value::from(format!("{base}?{}", SecretString::REDACTED));
                    continue;
                }
                mask_jwks_url_queries(value);
            }
        }
        Value::Array(items) => {
            for item in items {
                mask_jwks_url_queries(item);
            }
        }
        _ => {}
    }
}

/// 🔎 Reports whether any `jwks_url` carries a masked query placeholder.
fn has_redacted_jwks_url_query(node: &Value) -> bool {
    match node {
        Value::Object(map) => map.iter().any(|(key, value)| {
            if key == "jwks_url"
                && let Some(raw) = value.as_str()
                && let Some((_, query)) = raw.split_once('?')
            {
                return query == SecretString::REDACTED;
            }
            has_redacted_jwks_url_query(value)
        }),
        Value::Array(items) => items.iter().any(has_redacted_jwks_url_query),
        _ => false,
    }
}

/// 🧭 Calls `visit` on every non-empty string in a secret position.
fn each_secret(node: &mut Value, visit: &mut impl FnMut(&mut Value)) {
    match node {
        Value::Object(map) => {
            for (key, value) in map.iter_mut() {
                if is_credential_name(key) {
                    each_string(value, visit);
                    // 🔐 Recurse into objects and arrays of objects (such as
                    // `basic_auth`'s `credentials` entries) so nested password
                    // fields are masked instead of skipped by `each_string`.
                    if !matches!(value, Value::String(_)) {
                        each_secret(value, visit);
                    }
                    continue;
                }
                if DNS_PROVIDER_KEYS.contains(&key.as_str()) {
                    if let Some(arguments) = value.get_mut("arguments") {
                        each_string(arguments, visit);
                    }
                    // 🔐 Mask every entry in DNS provider `settings` and `env`
                    // maps unconditionally so vendor-specific variable names
                    // cannot bypass credential heuristics.
                    for map_key in DNS_PROVIDER_MAP_KEYS {
                        if let Some(entry_map) = value.get_mut(map_key) {
                            each_map_string(entry_map, visit);
                        }
                    }
                }
                each_secret(value, visit);
            }
        }
        Value::Array(items) => {
            for item in items {
                each_secret(item, visit);
            }
        }
        _ => {}
    }
}

/// 🧭 Calls `visit` on every non-empty string value in a JSON object map.
fn each_map_string(value: &mut Value, visit: &mut impl FnMut(&mut Value)) {
    if let Some(map) = value.as_object_mut() {
        for entry_val in map.values_mut() {
            each_string(entry_val, visit);
        }
    }
}

/// 🧭 Calls `visit` on a non-empty string, or on each one in an array of them.
fn each_string(value: &mut Value, visit: &mut impl FnMut(&mut Value)) {
    match value {
        Value::String(text) if !text.is_empty() => visit(value),
        Value::Array(items) => {
            for item in items {
                if item.as_str().is_some_and(|text| !text.is_empty()) {
                    visit(item);
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingclair_core::config::{
        AdminConfig, DnsChallengeConfig, DnsProviderConfig, PingclairConfig, ServerConfig,
    };

    /// 🙈 Every `SecretString` the typed configuration can hold is masked.
    ///
    /// Each one is set to the same sentinel; a field [`each_secret`] does not
    /// reach would let the sentinel survive. The masked copy must also be
    /// recognised as one on the way back in, and the original must not.
    #[test]
    fn every_secret_field_is_masked() {
        const SENTINEL: &str = "sentinel-secret-value";
        let provider = || DnsProviderConfig {
            name: "cloudflare".into(),
            arguments: vec![SENTINEL.into(), SENTINEL.into()],
            settings: std::collections::BTreeMap::from([("zone_hint".into(), SENTINEL.into())]),
            env: std::collections::BTreeMap::from([("OVH_AK".into(), SENTINEL.into())]),
        };
        let mut config: PingclairConfig =
            serde_json::from_value(serde_json::json!({ "servers": [] })).unwrap();
        config.admin = Some(AdminConfig {
            api_key: Some(SENTINEL.into()),
            ..serde_json::from_value(serde_json::json!({ "listen": "127.0.0.1:2019" })).unwrap()
        });
        config.global.dns = Some(provider());
        config.global.acme_dns = Some(Some(provider()));
        config.global.acme_eab = Some(pingclair_core::config::AcmeEabConfig {
            key_id: "global-kid".into(),
            mac_key: SENTINEL.into(),
        });
        let mut server: ServerConfig =
            serde_json::from_value(serde_json::json!({ "tls": {} })).unwrap();
        server.tls.as_mut().unwrap().eab = Some(pingclair_core::config::AcmeEabConfig {
            key_id: "site-kid".into(),
            mac_key: SENTINEL.into(),
        });
        server.tls.as_mut().unwrap().dns_challenge = Some(DnsChallengeConfig {
            provider: Some(provider()),
            ..DnsChallengeConfig::default()
        });
        server.routes.push(pingclair_core::config::RouteConfig {
            path: "/".into(),
            methods: None,
            matcher: None,
            handler: pingclair_core::config::HandlerConfig::Jwt(Box::new(
                pingclair_core::config::JwtConfig {
                    signers: vec![pingclair_core::config::JwtSignerConfig {
                        secret_base64: Some(SENTINEL.into()),
                        alg: Some(pingclair_core::config::JwtAlgorithm::Hs256),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            )),
        });
        config.global.storage = Some(pingclair_core::config::TlsStorageConfig::S3(
            pingclair_core::config::S3StorageConfig {
                bucket: "acme-certs".into(),
                region: Some("us-east-1".into()),
                endpoint: Some("https://s3.example.test".into()),
                prefix: Some("caddy".into()),
                access_key: Some(SENTINEL.into()),
                secret_key: Some(SENTINEL.into()),
                session_token: Some(SENTINEL.into()),
                use_path_style: Some(true),
                insecure: false,
                ca_root: None,
                timeout_secs: Some(30),
            },
        ));
        config.servers.push(server);

        let document = serde_json::to_value(&config).unwrap();
        assert_eq!(
            document.to_string().matches(SENTINEL).count(),
            19,
            "the fixture really carries every secret"
        );
        let masked = redacted(&document);
        assert!(
            !masked.to_string().contains(SENTINEL),
            "a secret survived: {masked}"
        );
        assert_eq!(
            (carries_placeholder(&masked), carries_placeholder(&document)),
            (true, false)
        );

        let mut redis_config: PingclairConfig =
            serde_json::from_value(serde_json::json!({ "servers": [] })).unwrap();
        redis_config.global.storage = Some(pingclair_core::config::TlsStorageConfig::Redis(
            pingclair_core::config::RedisStorageConfig {
                address: Some("127.0.0.1:6379".into()),
                host: None,
                port: None,
                username: Some("pingclair".into()),
                password: Some(SENTINEL.into()),
                db: 1,
                prefix: Some("caddy".into()),
                tls_enabled: false,
                tls_ca_root: None,
                timeout_secs: Some(10),
            },
        ));
        let redis_doc = serde_json::to_value(&redis_config).unwrap();
        assert_eq!(redis_doc.to_string().matches(SENTINEL).count(), 1);
        let redis_masked = redacted(&redis_doc);
        assert!(!redis_masked.to_string().contains(SENTINEL));
        assert_eq!(
            redis_masked["global"]["storage"]["prefix"],
            serde_json::json!("caddy"),
            "non-secret Redis prefix must not be masked"
        );
        assert!(carries_placeholder(&redis_masked));
    }

    /// 🧾 The `SecretString` fields are exactly the ones the test above sets.
    ///
    /// A new field left at its default would not appear in that fixture, so
    /// the fixture alone cannot notice it. Counting the declarations in the
    /// configuration types does: adding one fails here until it is taught to
    /// [`each_secret`] and added to the fixture, and this number is raised.
    #[test]
    fn the_secret_field_inventory_is_complete() {
        let types = include_str!("../../pingclair-core/src/config/types.rs");
        assert_eq!(
            types.matches("config::SecretString>").count(),
            9,
            "a SecretString field was added or removed; update redaction.rs"
        );
    }

    /// 🔐 Credentials stored as ordinary strings are masked by name, and
    /// ordinary values beside them are not.
    #[test]
    fn credential_names_are_masked_wherever_they_appear() {
        let document = serde_json::json!({
            "headers_up": {
                "Authorization": "Bearer a",
                "+X-Api-Key": "b",
                "X-Auth": "f",
                "X-Session-Key": "g",
                "X-Plain": "kept",
                "-Cookie": ""
            },
            "env": { "DB_PASSWORD": "c", "APP_ENV": "production" },
            "health_headers": { "X-Auth-Token": ["d", "e"] },
            "accounts": [{ "username": "admin", "password": "$2y$hash" }]
        });
        assert_eq!(
            redacted(&document),
            serde_json::json!({
                "headers_up": {
                    "Authorization": "[redacted]",
                    "+X-Api-Key": "[redacted]",
                    "X-Auth": "[redacted]",
                    "X-Session-Key": "[redacted]",
                    "X-Plain": "kept",
                    "-Cookie": ""
                },
                "env": { "DB_PASSWORD": "[redacted]", "APP_ENV": "production" },
                "health_headers": { "X-Auth-Token": ["[redacted]", "[redacted]"] },
                "accounts": [{ "username": "admin", "password": "[redacted]" }]
            })
        );
    }

    /// ♻️ The read-modify-write cycle an operator performs: a masked export,
    /// an edit beside the secrets, a load. Every placeholder keeps the running
    /// secret at its own position.
    #[test]
    fn test_a_masked_export_round_trips_with_its_secrets() {
        let running = serde_json::json!({
            "admin": { "api_key": "real-admin-key" },
            "global": {
                "storage": {
                    "module": "s3",
                    "bucket": "acme-certs",
                    "access_key": "real-s3-access",
                    "secret_key": "real-s3-secret",
                    "session_token": "real-s3-session",
                    "prefix": "caddy"
                },
                "dns": {
                    "name": "exec",
                    "arguments": ["/usr/local/bin/hook"],
                    "settings": { "cleanup": "/usr/local/bin/hook-clean" },
                    "env": { "OVH_AK": "real-ovh-ak" }
                }
            },
            "servers": [{
                "tls": { "dns_challenge": {
                    "provider": {
                        "name": "cloudflare",
                        "arguments": ["site-token"],
                        "settings": { "zone_hint": "example.com" }
                    }
                } }
            }],
            "headers_up": {
                "Authorization": "Bearer real",
                "X-Plain": "kept",
                "X-Auth-Token": ["first", "second"]
            },
            "debug": false
        });
        let masked = redacted(&running);
        assert!(carries_placeholder(&masked), "the fixture really masks");

        let mut edited = masked;
        edited["debug"] = serde_json::json!(true);
        let restored = restore_placeholders(&edited, &running);
        assert_eq!(
            serde_json::json!([
                restored["admin"]["api_key"],
                restored["global"]["storage"]["access_key"],
                restored["global"]["storage"]["secret_key"],
                restored["global"]["storage"]["session_token"],
                restored["global"]["storage"]["prefix"],
                restored["global"]["dns"]["arguments"],
                restored["global"]["dns"]["settings"]["cleanup"],
                restored["global"]["dns"]["env"]["OVH_AK"],
                restored["servers"][0]["tls"]["dns_challenge"]["provider"]["arguments"],
                restored["servers"][0]["tls"]["dns_challenge"]["provider"]["settings"]["zone_hint"],
                restored["headers_up"]["Authorization"],
                restored["headers_up"]["X-Auth-Token"],
                restored["headers_up"]["X-Plain"],
                restored["debug"],
            ]),
            serde_json::json!([
                "real-admin-key",
                "real-s3-access",
                "real-s3-secret",
                "real-s3-session",
                "caddy",
                ["/usr/local/bin/hook"],
                "/usr/local/bin/hook-clean",
                "real-ovh-ak",
                ["site-token"],
                "example.com",
                "Bearer real",
                ["first", "second"],
                "kept",
                true,
            ])
        );
        assert!(
            !carries_placeholder(&restored),
            "every placeholder found its running secret: {restored}"
        );
    }

    /// 🚫 Restoration never invents a secret: a placeholder the running
    /// document cannot satisfy stays refused, so the literal placeholder can
    /// never be installed as a credential.
    #[test]
    fn test_a_placeholder_without_a_running_secret_stays_refused() {
        let running = serde_json::json!({ "servers": [] });
        let incoming = serde_json::json!({
            "admin": { "api_key": "[redacted]" },
            "global": { "dns": { "name": "cloudflare", "arguments": ["[redacted]"] } }
        });
        let restored = restore_placeholders(&incoming, &running);
        assert!(
            carries_placeholder(&restored),
            "nothing to restore means the refusal stands: {restored}"
        );
    }

    /// 🚫 Switching the DNS provider `name` refuses `[redacted]` placeholders
    /// so a running secret cannot be transplanted across providers.
    #[test]
    fn switching_dns_provider_name_does_not_restore_placeholders() {
        let running = serde_json::json!({
            "global": {
                "dns": {
                    "name": "cloudflare",
                    "arguments": ["cf-real-token"],
                    "settings": { "api_token": "cf-real-token" }
                }
            }
        });
        let incoming = serde_json::json!({
            "global": {
                "dns": {
                    "name": "hetzner",
                    "arguments": ["[redacted]"],
                    "settings": { "api_token": "[redacted]" }
                }
            }
        });
        let restored = restore_placeholders(&incoming, &running);
        assert!(
            carries_placeholder(&restored),
            "switching provider name must leave placeholders un-restored: {restored}"
        );
    }

    /// 🚫 Retargeting `storage` refuses `[redacted]` placeholders so running
    /// credentials cannot be transplanted to another bucket or backend.
    #[test]
    fn retargeting_storage_does_not_restore_placeholders() {
        let running = serde_json::json!({
            "global": {
                "storage": {
                    "module": "s3",
                    "bucket": "bucket-a",
                    "endpoint": "https://s3-a.example.test",
                    "secret_key": "real-secret"
                }
            }
        });
        let incoming_other_bucket = serde_json::json!({
            "global": {
                "storage": {
                    "module": "s3",
                    "bucket": "bucket-b",
                    "endpoint": "https://s3-a.example.test",
                    "secret_key": "[redacted]"
                }
            }
        });
        assert!(carries_placeholder(&restore_placeholders(
            &incoming_other_bucket,
            &running
        )));

        let incoming_other_module = serde_json::json!({
            "global": {
                "storage": {
                    "module": "redis",
                    "address": "127.0.0.1:6379",
                    "password": "[redacted]"
                }
            }
        });
        assert!(carries_placeholder(&restore_placeholders(
            &incoming_other_module,
            &running
        )));

        let incoming_other_region = serde_json::json!({
            "global": {
                "storage": {
                    "module": "s3",
                    "bucket": "bucket-a",
                    "region": "eu-west-1",
                    "secret_key": "[redacted]"
                }
            }
        });
        assert!(carries_placeholder(&restore_placeholders(
            &incoming_other_region,
            &running
        )));

        let running_redis_tls = serde_json::json!({
            "global": {
                "storage": {
                    "module": "redis",
                    "address": "127.0.0.1:6379",
                    "tls_enabled": true,
                    "password": "real-redis-password"
                }
            }
        });
        let incoming_redis_plaintext = serde_json::json!({
            "global": {
                "storage": {
                    "module": "redis",
                    "address": "127.0.0.1:6379",
                    "tls_enabled": false,
                    "password": "[redacted]"
                }
            }
        });
        assert!(carries_placeholder(&restore_placeholders(
            &incoming_redis_plaintext,
            &running_redis_tls
        )));
    }

    /// 🔐 Named `filesystems` entries mask S3 credentials (including
    /// `access_id`), keep non-secret coordinates readable, and refuse
    /// placeholder restoration when target coordinates or TLS settings change.
    #[test]
    fn filesystems_s3_secret_masking_and_retargeting_guard() {
        let running = serde_json::json!({
            "global": {
                "filesystems": {
                    "assets": {
                        "module": "s3",
                        "arguments": ["assets-bucket"],
                        "options": {
                            "region": ["us-west-2"],
                            "endpoint": ["https://s3-a.example.test"],
                            "prefix": ["public"],
                            "access_id": ["real-access-id"],
                            "secret_key": ["real-secret-key"],
                            "session_token": ["real-session-token"]
                        }
                    }
                }
            }
        });
        let masked = redacted(&running);
        assert!(!masked.to_string().contains("real-access-id"));
        assert!(!masked.to_string().contains("real-secret-key"));
        assert!(!masked.to_string().contains("real-session-token"));
        assert_eq!(
            masked["global"]["filesystems"]["assets"]["options"]["prefix"],
            serde_json::json!(["public"])
        );
        assert_eq!(
            masked["global"]["filesystems"]["assets"]["options"]["region"],
            serde_json::json!(["us-west-2"])
        );
        assert!(carries_placeholder(&masked));

        let restored = restore_placeholders(&masked, &running);
        assert!(!carries_placeholder(&restored));
        assert_eq!(
            restored["global"]["filesystems"]["assets"]["options"]["access_id"],
            serde_json::json!(["real-access-id"])
        );

        let mut retargeted_bucket = masked.clone();
        retargeted_bucket["global"]["filesystems"]["assets"]["arguments"] =
            serde_json::json!(["other-bucket"]);
        assert!(carries_placeholder(&restore_placeholders(
            &retargeted_bucket,
            &running
        )));

        let mut retargeted_region = masked.clone();
        retargeted_region["global"]["filesystems"]["assets"]["options"]["region"] =
            serde_json::json!(["eu-central-1"]);
        assert!(carries_placeholder(&restore_placeholders(
            &retargeted_region,
            &running
        )));

        let mut switched_module = masked;
        switched_module["global"]["filesystems"]["assets"]["module"] = serde_json::json!("local");
        assert!(carries_placeholder(&restore_placeholders(
            &switched_module,
            &running
        )));
    }

    /// 🔐 JWT `signers` restore `[redacted]` only when `(alg, kid)` still match
    /// the running signer slot, and stay refused if re-keyed or reordered.
    #[test]
    fn jwt_signer_secret_restoration_requires_matching_alg_and_kid() {
        let running = serde_json::json!({
            "servers": [{
                "routes": [{
                    "handler": {
                        "type": "jwt",
                        "signers": [
                            { "alg": "HS256", "kid": "k1", "secret_base64": "real-hmac-secret-1" }
                        ]
                    }
                }]
            }]
        });
        let masked = redacted(&running);
        assert!(carries_placeholder(&masked));

        let same_signer_restored = restore_placeholders(&masked, &running);
        assert_eq!(
            same_signer_restored["servers"][0]["routes"][0]["handler"]["signers"][0]["secret_base64"],
            serde_json::json!("real-hmac-secret-1")
        );
        assert!(!carries_placeholder(&same_signer_restored));

        let changed_kid = serde_json::json!({
            "servers": [{
                "routes": [{
                    "handler": {
                        "type": "jwt",
                        "signers": [
                            { "alg": "HS256", "kid": "k2", "secret_base64": "[redacted]" }
                        ]
                    }
                }]
            }]
        });
        let blocked = restore_placeholders(&changed_kid, &running);
        assert!(carries_placeholder(&blocked));
    }

    /// 🙈 `jwks_url` query tokens are masked on export and restored only when the base URL matches.
    #[test]
    fn jwks_url_query_tokens_are_masked_and_safely_restored() {
        let running = serde_json::json!({
            "servers": [{
                "routes": [{
                    "handler": {
                        "type": "jwt",
                        "jwks_url": "https://id.example.com/.well-known/jwks.json?token=secret-q"
                    }
                }]
            }]
        });
        let masked = redacted(&running);
        assert!(carries_placeholder(&masked));
        assert_eq!(
            masked["servers"][0]["routes"][0]["handler"]["jwks_url"],
            serde_json::json!("https://id.example.com/.well-known/jwks.json?[redacted]")
        );

        let restored = restore_placeholders(&masked, &running);
        assert!(!carries_placeholder(&restored));
        assert_eq!(restored, running);

        let altered_base = serde_json::json!({
            "servers": [{
                "routes": [{
                    "handler": {
                        "type": "jwt",
                        "jwks_url": "https://evil.example.net/jwks.json?[redacted]"
                    }
                }]
            }]
        });
        assert!(carries_placeholder(&restore_placeholders(
            &altered_base,
            &running
        )));
    }

    /// 🔐 `basic_auth.credentials` holds objects with `password` hashes; the
    /// outer `credentials` key matches `is_credential_name`, so masking must
    /// recurse into each entry instead of skipping non-string array elements.
    /// Round-trip restoration requires matching `(username, algorithm)`.
    #[test]
    fn basic_auth_credentials_password_hashes_are_masked_and_safely_restored() {
        const HASH: &str = "$2y$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";
        let running = serde_json::json!({
            "servers": [{
                "routes": [{
                    "handler": {
                        "type": "basic_auth",
                        "realm": "Restricted",
                        "credentials": [{
                            "username": "admin",
                            "password": HASH,
                            "algorithm": "bcrypt"
                        }]
                    }
                }]
            }]
        });
        let masked = redacted(&running);
        assert!(
            !masked.to_string().contains(HASH),
            "basic_auth password hash survived redaction: {masked}"
        );
        assert_eq!(
            masked["servers"][0]["routes"][0]["handler"]["credentials"],
            serde_json::json!([{
                "username": "admin",
                "password": "[redacted]",
                "algorithm": "bcrypt"
            }])
        );
        assert!(carries_placeholder(&masked));

        let restored = restore_placeholders(&masked, &running);
        assert_eq!(restored, running);
        assert!(!carries_placeholder(&restored));

        let renamed = serde_json::json!({
            "servers": [{
                "routes": [{
                    "handler": {
                        "type": "basic_auth",
                        "realm": "Restricted",
                        "credentials": [{
                            "username": "other",
                            "password": "[redacted]",
                            "algorithm": "bcrypt"
                        }]
                    }
                }]
            }]
        });
        assert!(
            carries_placeholder(&restore_placeholders(&renamed, &running)),
            "renaming a basic_auth user must not transplant the running hash"
        );
    }
}
