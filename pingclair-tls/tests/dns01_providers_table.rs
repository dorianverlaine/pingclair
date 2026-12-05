// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌐 Loopback tests for the built-in REST HTTP DNS-01 providers:
//! DigitalOcean, Hetzner Cloud, deSEC, and DuckDNS.
//!
//! 📌 Exercises zone discovery, delegated child zone preference, apex (`@` / `""`)
//! normalization, concurrent apex + wildcard + foreign TXT coexistence,
//! provider TTL floors (`30s`, `60s`, `minimum_ttl`), DuckDNS single-TXT slot
//! conflict refusal + `&clear=true` + redacted error output, and fail-closed API
//! error handling through [`Dns01Handler`].

use pingclair_tls::acme::{ChallengeHandler, ChallengeResponse, ChallengeType};
use pingclair_tls::dns01::desec::{DesecOptions, DesecProvider};
use pingclair_tls::dns01::digitalocean::{DigitalOceanOptions, DigitalOceanProvider};
use pingclair_tls::dns01::duckdns::{DuckDnsOptions, DuckDnsProvider};
use pingclair_tls::dns01::hetzner::{HetznerOptions, HetznerProvider};
use pingclair_tls::dns01::{Dns01Handler, DnsError, DnsProvider, PropagationPolicy};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

#[derive(Clone, PartialEq, Eq)]
struct RecordedHttpRequest {
    method: String,
    target: String,
    auth: Option<String>,
    body: String,
}

type HandlerFn =
    Arc<dyn Fn(&RecordedHttpRequest) -> (&'static str, &'static str, String) + Send + Sync>;

struct MockHttpServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<RecordedHttpRequest>>>,
    task: JoinHandle<()>,
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockHttpServer {
    async fn start(handler: HandlerFn) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback HTTP mock");
        let addr = listener.local_addr().expect("mock addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let reqs_ref = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let h = Arc::clone(&handler);
                let r = Arc::clone(&reqs_ref);
                tokio::spawn(async move {
                    serve_http(stream, h, r).await;
                });
            }
        });
        Self {
            addr,
            requests,
            task,
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn requests(&self) -> Vec<RecordedHttpRequest> {
        self.requests.lock().unwrap().clone()
    }
}

async fn serve_http(
    stream: TcpStream,
    handler: HandlerFn,
    requests: Arc<Mutex<Vec<RecordedHttpRequest>>>,
) {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);

    loop {
        let mut req_line = String::new();
        let Ok(n) = reader.read_line(&mut req_line).await else {
            return;
        };
        if n == 0 {
            return;
        }
        let parts: Vec<&str> = req_line.split_whitespace().collect();
        if parts.len() < 2 {
            return;
        }
        let method = parts[0].to_string();
        let target = parts[1].to_string();

        let mut auth = None;
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            let Ok(read) = reader.read_line(&mut line).await else {
                return;
            };
            if read == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let lower = k.trim().to_ascii_lowercase();
                let val = v.trim().to_string();
                if lower == "authorization" {
                    auth = Some(val);
                } else if lower == "content-length" {
                    content_len = val.parse().unwrap_or(0);
                }
            }
        }
        let mut body_bytes = vec![0u8; content_len];
        if content_len > 0 && reader.read_exact(&mut body_bytes).await.is_err() {
            return;
        }
        let recorded = RecordedHttpRequest {
            method,
            target,
            auth,
            body: String::from_utf8_lossy(&body_bytes).into_owned(),
        };
        requests.lock().unwrap().push(recorded.clone());

        let (status, content_type, body) = handler(&recorded);
        let reply = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        if writer.write_all(reply.as_bytes()).await.is_err() {
            return;
        }
    }
}

#[tokio::test]
async fn digitalocean_discovers_delegated_zone_enforces_min_ttl_and_cleans_up() {
    #[derive(Clone)]
    struct DoRecord {
        id: u64,
        name: String,
        data: String,
        ttl: u64,
    }
    struct DoState {
        next_id: u64,
        records: HashMap<String, Vec<DoRecord>>,
        fail_delete: bool,
    }

    let state = Arc::new(Mutex::new(DoState {
        next_id: 10,
        records: HashMap::from([(
            "example.com".into(),
            vec![DoRecord {
                id: 1,
                name: "_acme-challenge".into(),
                data: "foreign-value".into(),
                ttl: 600,
            }],
        )]),
        fail_delete: false,
    }));

    let st = Arc::clone(&state);
    let server = MockHttpServer::start(Arc::new(move |req| {
        if req.auth.as_deref() != Some("Bearer do-secret-token") {
            return (
                "401 Unauthorized",
                "application/json",
                r#"{"message":"Unable to authenticate you"}"#.into(),
            );
        }
        let path = req.target.split('?').next().unwrap_or(&req.target);
        if req.method == "GET" && path == "/v2/domains" {
            return (
                "200 OK",
                "application/json",
                serde_json::json!({
                    "domains": [
                        { "name": "example.com" },
                        { "name": "sub.example.com" }
                    ],
                    "links": {}
                })
                .to_string(),
            );
        }
        if let Some(rest) = path.strip_prefix("/v2/domains/") {
            if let Some(zone) = rest.strip_suffix("/records") {
                let mut guard = st.lock().unwrap();
                if req.method == "GET" {
                    let list = guard.records.get(zone).cloned().unwrap_or_default();
                    let items: Vec<serde_json::Value> = list
                        .into_iter()
                        .map(|r| {
                            serde_json::json!({
                                "id": r.id,
                                "type": "TXT",
                                "name": r.name,
                                "data": r.data,
                                "ttl": r.ttl
                            })
                        })
                        .collect();
                    return (
                        "200 OK",
                        "application/json",
                        serde_json::json!({ "domain_records": items, "links": {} }).to_string(),
                    );
                }
                if req.method == "POST" {
                    let body: serde_json::Value = serde_json::from_str(&req.body).unwrap();
                    let id = guard.next_id;
                    guard.next_id += 1;
                    let rec = DoRecord {
                        id,
                        name: body["name"].as_str().unwrap().to_string(),
                        data: body["data"].as_str().unwrap().to_string(),
                        ttl: body["ttl"].as_u64().unwrap(),
                    };
                    guard
                        .records
                        .entry(zone.to_string())
                        .or_default()
                        .push(rec.clone());
                    return (
                        "201 Created",
                        "application/json",
                        serde_json::json!({ "domain_record": { "id": id } }).to_string(),
                    );
                }
            }
            if let Some((zone, id_str)) = rest.split_once("/records/")
                && req.method == "DELETE"
            {
                let mut guard = st.lock().unwrap();
                if guard.fail_delete {
                    return (
                        "500 Internal Server Error",
                        "application/json",
                        r#"{"message":"transient upstream error"}"#.into(),
                    );
                }
                let id: u64 = id_str.parse().unwrap();
                guard
                    .records
                    .entry(zone.to_string())
                    .or_default()
                    .retain(|r| r.id != id);
                return ("204 No Content", "text/plain", String::new());
            }
        }
        (
            "404 Not Found",
            "application/json",
            r#"{"message":"not found"}"#.into(),
        )
    }))
    .await;

    let options = DigitalOceanOptions {
        api_base: format!("{}/v2", server.base_url()),
        ..DigitalOceanOptions::default()
    };
    let provider =
        Arc::new(DigitalOceanProvider::with_options("do-secret-token".into(), options).unwrap());
    let handler = Dns01Handler::new(
        provider.clone(),
        PropagationPolicy {
            delay: Duration::ZERO,
            timeout: Duration::from_secs(2),
            resolvers: Vec::new(),
            ttl_secs: 5,
        },
    );

    let apex = ChallengeResponse {
        challenge_type: ChallengeType::Dns01,
        domain: "example.com".into(),
        token: String::new(),
        key_authorization: "apex-do".into(),
    };
    let wildcard = ChallengeResponse {
        challenge_type: ChallengeType::Dns01,
        domain: "*.example.com".into(),
        token: String::new(),
        key_authorization: "wild-do".into(),
    };
    tokio::try_join!(handler.deploy(&apex), handler.deploy(&wildcard)).unwrap();

    // 🏢 Delegated child zone receives `_acme-challenge` while short TTL clamps to 30s.
    let sub_handle = provider
        .upsert_txt("_acme-challenge.sub.example.com", "sub-do", 5)
        .await
        .unwrap();
    {
        let guard = state.lock().unwrap();
        let ex = &guard.records["example.com"];
        assert_eq!(ex.len(), 3);
        assert!(ex.iter().any(|r| r.data == "foreign-value"));
        let sub = &guard.records["sub.example.com"];
        assert_eq!(sub.len(), 1);
        assert_eq!(sub[0].name, "_acme-challenge");
        assert_eq!(sub[0].ttl, 30);
    }

    // 🔁 Failing DELETE keeps handle intact until upstream recovers.
    state.lock().unwrap().fail_delete = true;
    let err = handler.cleanup(&apex).await.unwrap_err();
    assert!(
        err.to_string().contains("transient upstream error"),
        "{err}"
    );
    state.lock().unwrap().fail_delete = false;
    handler.cleanup(&apex).await.unwrap();
    handler.cleanup(&wildcard).await.unwrap();
    provider.delete_txt(&sub_handle).await.unwrap();

    let guard = state.lock().unwrap();
    assert_eq!(guard.records["example.com"].len(), 1);
    assert_eq!(guard.records["example.com"][0].data, "foreign-value");
    assert!(guard.records["sub.example.com"].is_empty());
}

#[tokio::test]
async fn hetzner_preserves_rrset_siblings_and_deletes_last_record_cleanly() {
    #[derive(Clone)]
    struct HzRrset {
        ttl: u64,
        values: Vec<String>,
    }
    struct HzState {
        rrsets: HashMap<(String, String), HzRrset>,
    }

    let state = Arc::new(Mutex::new(HzState {
        rrsets: HashMap::from([(
            ("z1".into(), "_acme-challenge".into()),
            HzRrset {
                ttl: 120,
                values: vec!["\"foreign-hz\"".into()],
            },
        )]),
    }));

    let st = Arc::clone(&state);
    let server = MockHttpServer::start(Arc::new(move |req| {
        if req.auth.as_deref() != Some("Bearer hcloud-tok") {
            return (
                "401 Unauthorized",
                "application/json",
                r#"{"error":{"message":"invalid token"}}"#.into(),
            );
        }
        let path = req.target.split('?').next().unwrap_or(&req.target);
        if req.method == "GET" && path == "/v1/zones" {
            return (
                "200 OK",
                "application/json",
                serde_json::json!({
                    "zones": [{ "id": 1, "name": "example.org" }],
                    "meta": { "pagination": { "next_page": null } }
                })
                .to_string(),
            );
        }
        if let Some(rest) = path.strip_prefix("/v1/zones/1/rrsets/") {
            let mut guard = st.lock().unwrap();
            if let Some(rr_name) = rest.strip_suffix("/TXT") {
                if req.method == "GET" {
                    let Some(rrset) = guard.rrsets.get(&("z1".into(), rr_name.into())) else {
                        return (
                            "404 Not Found",
                            "application/json",
                            r#"{"error":{"code":"not_found"}}"#.into(),
                        );
                    };
                    let recs: Vec<serde_json::Value> = rrset
                        .values
                        .iter()
                        .map(|v| serde_json::json!({ "value": v }))
                        .collect();
                    return (
                        "200 OK",
                        "application/json",
                        serde_json::json!({ "rrset": { "ttl": rrset.ttl, "records": recs } })
                            .to_string(),
                    );
                }
                if req.method == "DELETE" {
                    guard.rrsets.remove(&("z1".into(), rr_name.into()));
                    return (
                        "200 OK",
                        "application/json",
                        serde_json::json!({ "action": { "status": "success", "error": null } })
                            .to_string(),
                    );
                }
            }
            if let Some(rr_name) = rest.strip_suffix("/TXT/actions/add_records")
                && req.method == "POST"
            {
                let body: serde_json::Value = serde_json::from_str(&req.body).unwrap();
                let ttl = body.get("ttl").and_then(|v| v.as_u64()).unwrap_or(60);
                let val = body["records"][0]["value"].as_str().unwrap().to_string();
                let entry = guard
                    .rrsets
                    .entry(("z1".into(), rr_name.into()))
                    .or_insert_with(|| HzRrset {
                        ttl,
                        values: Vec::new(),
                    });
                if !entry.values.contains(&val) {
                    entry.values.push(val);
                }
                return (
                    "201 Created",
                    "application/json",
                    serde_json::json!({ "action": { "status": "success", "error": null } })
                        .to_string(),
                );
            }
            if let Some(rr_name) = rest.strip_suffix("/TXT/actions/remove_records")
                && req.method == "POST"
            {
                let body: serde_json::Value = serde_json::from_str(&req.body).unwrap();
                let val = body["records"][0]["value"].as_str().unwrap();
                if let Some(entry) = guard.rrsets.get_mut(&("z1".into(), rr_name.into())) {
                    entry.values.retain(|v| v != val);
                }
                return (
                    "200 OK",
                    "application/json",
                    serde_json::json!({ "action": { "status": "success", "error": null } })
                        .to_string(),
                );
            }
        }
        (
            "404 Not Found",
            "application/json",
            r#"{"error":{"message":"not found"}}"#.into(),
        )
    }))
    .await;

    let options = HetznerOptions {
        api_base: format!("{}/v1", server.base_url()),
        ..HetznerOptions::default()
    };
    let provider = Arc::new(HetznerProvider::with_options("hcloud-tok".into(), options).unwrap());

    let h_apex = provider
        .upsert_txt("_acme-challenge.example.org", "hz-proof-1", 10)
        .await
        .unwrap();
    let h_wild = provider
        .upsert_txt("_acme-challenge.example.org", "hz-proof-2", 10)
        .await
        .unwrap();
    let h_root_override = provider
        .upsert_txt("example.org", "hz-root-at", 10)
        .await
        .unwrap();
    let h_clean = provider
        .upsert_txt("_acme-challenge.clean.example.org", "hz-solo", 10)
        .await
        .unwrap();

    {
        let guard = state.lock().unwrap();
        assert_eq!(
            guard.rrsets[&("z1".into(), "_acme-challenge".into())].values,
            vec!["\"foreign-hz\"", "\"hz-proof-1\"", "\"hz-proof-2\""]
        );
        assert_eq!(
            guard.rrsets[&("z1".into(), "@".into())].values,
            vec!["\"hz-root-at\""]
        );
        // ⏱️ Hetzner enforces a 60s TTL floor when creating new RRsets.
        assert_eq!(
            guard.rrsets[&("z1".into(), "_acme-challenge.clean".into())].ttl,
            60
        );
    }

    provider.delete_txt(&h_apex).await.unwrap();
    provider.delete_txt(&h_wild).await.unwrap();
    provider.delete_txt(&h_root_override).await.unwrap();
    provider.delete_txt(&h_clean).await.unwrap();

    let guard = state.lock().unwrap();
    assert_eq!(
        guard.rrsets[&("z1".into(), "_acme-challenge".into())].values,
        vec!["\"foreign-hz\""]
    );
    assert!(!guard.rrsets.contains_key(&("z1".into(), "@".into())));
    assert!(
        !guard
            .rrsets
            .contains_key(&("z1".into(), "_acme-challenge.clean".into()))
    );
}

#[tokio::test]
async fn desec_respects_minimum_ttl_token_auth_and_rrset_cleanup() {
    #[derive(Clone)]
    struct DesecRrset {
        ttl: u64,
        records: Vec<String>,
    }
    let state: Arc<Mutex<HashMap<String, DesecRrset>>> = Arc::new(Mutex::new(HashMap::new()));
    let st = Arc::clone(&state);

    let server = MockHttpServer::start(Arc::new(move |req| {
        if req.auth.as_deref() != Some("Token desec-secret") {
            return (
                "401 Unauthorized",
                "application/json",
                r#"{"detail":"Invalid token"}"#.into(),
            );
        }
        let path = req.target.split('?').next().unwrap_or(&req.target);
        if req.method == "GET" && path == "/api/v1/domains/" {
            return (
                "200 OK",
                "application/json",
                serde_json::json!([{ "name": "example.de", "minimum_ttl": 3600 }]).to_string(),
            );
        }
        if path == "/api/v1/domains/example.de/rrsets/" && req.method == "POST" {
            let body: serde_json::Value = serde_json::from_str(&req.body).unwrap();
            let subname = body["subname"].as_str().unwrap().to_string();
            let ttl = body["ttl"].as_u64().unwrap();
            assert!(ttl >= 3600, "deSEC TTL must obey minimum_ttl=3600: {ttl}");
            let records: Vec<String> = body["records"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();
            let key = if subname.is_empty() {
                "@".into()
            } else {
                subname
            };
            st.lock().unwrap().insert(key, DesecRrset { ttl, records });
            return ("201 Created", "application/json", r#"{}"#.into());
        }
        if let Some(sub) = path
            .strip_prefix("/api/v1/domains/example.de/rrsets/")
            .and_then(|s| s.strip_suffix("/TXT/"))
        {
            let mut guard = st.lock().unwrap();
            if req.method == "GET" {
                let Some(entry) = guard.get(sub) else {
                    return (
                        "404 Not Found",
                        "application/json",
                        r#"{"detail":"Not found."}"#.into(),
                    );
                };
                return (
                    "200 OK",
                    "application/json",
                    serde_json::json!({ "ttl": entry.ttl, "records": entry.records }).to_string(),
                );
            }
            if req.method == "PUT" {
                let body: serde_json::Value = serde_json::from_str(&req.body).unwrap();
                let ttl = body["ttl"].as_u64().unwrap();
                let records: Vec<String> = body["records"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
                guard.insert(sub.to_string(), DesecRrset { ttl, records });
                return ("200 OK", "application/json", r#"{}"#.into());
            }
            if req.method == "DELETE" {
                guard.remove(sub);
                return ("204 No Content", "text/plain", String::new());
            }
        }
        (
            "404 Not Found",
            "application/json",
            r#"{"detail":"unknown"}"#.into(),
        )
    }))
    .await;

    let options = DesecOptions {
        api_base: format!("{}/api/v1", server.base_url()),
        ..DesecOptions::default()
    };
    let provider = DesecProvider::with_options("desec-secret".into(), options).unwrap();

    // 🏠 Test apex (`@` URL / `""` POST subname) and wildcard/sibling coexistence.
    let h_apex_override = provider
        .upsert_txt("example.de", "apex-token", 60)
        .await
        .unwrap();
    let h1 = provider
        .upsert_txt("_acme-challenge.example.de", "first-proof", 60)
        .await
        .unwrap();
    let h2 = provider
        .upsert_txt("_acme-challenge.example.de", "second-proof", 60)
        .await
        .unwrap();

    {
        let guard = state.lock().unwrap();
        assert_eq!(guard["@"].records, vec!["\"apex-token\""]);
        assert_eq!(
            guard["_acme-challenge"].records,
            vec!["\"first-proof\"", "\"second-proof\""]
        );
    }

    provider.delete_txt(&h_apex_override).await.unwrap();
    provider.delete_txt(&h1).await.unwrap();
    assert_eq!(
        state.lock().unwrap()["_acme-challenge"].records,
        vec!["\"second-proof\""]
    );
    provider.delete_txt(&h2).await.unwrap();
    assert!(state.lock().unwrap().is_empty());
}

#[tokio::test]
async fn duckdns_handles_update_clear_slot_conflict_and_token_redaction() {
    let txt_by_sub: Arc<Mutex<HashMap<String, Option<String>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let fail_next: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));
    let txt_ref = Arc::clone(&txt_by_sub);
    let fail_ref = Arc::clone(&fail_next);

    let server = MockHttpServer::start(Arc::new(move |req| {
        if *fail_ref.lock().unwrap() {
            return ("200 OK", "text/plain", "KO".into());
        }
        let query = req.target.split_once('?').map(|(_, q)| q).unwrap_or("");
        let mut domain = String::new();
        let mut token = String::new();
        let mut txt = None;
        let mut clear = false;
        for pair in query.split('&') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            match k {
                "domains" => domain = v.to_string(),
                "token" => token = v.to_string(),
                "txt" => txt = Some(v.to_string()),
                "clear" => clear = v == "true",
                _ => {}
            }
        }
        if token != "duck-secret-999" || domain.is_empty() {
            return ("200 OK", "text/plain", "KO".into());
        }
        let mut guard = txt_ref.lock().unwrap();
        if clear {
            guard.insert(domain, None);
        } else if let Some(val) = txt {
            guard.insert(domain, Some(val));
        }
        ("200 OK", "text/plain", "OK".into())
    }))
    .await;

    let options = DuckDnsOptions {
        api_base: format!("{}/update", server.base_url()),
        ..DuckDnsOptions::default()
    };
    let provider = DuckDnsProvider::with_options("duck-secret-999".into(), options).unwrap();

    // 🚫 Non-duckdns or invalid `dns_zone` names fail cleanly.
    assert!(matches!(
        provider
            .upsert_txt("_acme-challenge.example.com", "abc", 60)
            .await,
        Err(DnsError::ZoneNotFound(_))
    ));
    let bad_zone = DuckDnsOptions {
        api_base: format!("{}/update", server.base_url()),
        zone: Some("example.com".into()),
        ..DuckDnsOptions::default()
    };
    assert!(matches!(
        DuckDnsProvider::with_options("duck-secret-999".into(), bad_zone),
        Err(DnsError::Config(_))
    ));

    let h1 = provider
        .upsert_txt("_acme-challenge.myhome.duckdns.org", "proof-a", 60)
        .await
        .unwrap();
    // 🔁 Same proof is idempotent; a conflicting simultaneous value fails closed.
    let h_dup = provider
        .upsert_txt("_acme-challenge.myhome.duckdns.org", "proof-a", 60)
        .await
        .unwrap();
    assert_eq!(h1, h_dup);
    let conflict = provider
        .upsert_txt("_acme-challenge.sub.myhome.duckdns.org", "proof-b", 60)
        .await
        .unwrap_err();
    assert!(
        conflict.to_string().contains("one TXT challenge value"),
        "{conflict}"
    );
    assert_eq!(
        txt_by_sub
            .lock()
            .unwrap()
            .get("myhome")
            .cloned()
            .flatten()
            .as_deref(),
        Some("proof-a")
    );

    // 🙈 Upstream "KO" errors must redact the token query string.
    *fail_next.lock().unwrap() = true;
    let err = provider.delete_txt(&h1).await.unwrap_err();
    assert!(
        !err.to_string().contains("duck-secret-999"),
        "token leaked: {err}"
    );
    assert!(err.to_string().contains("?<redacted>"), "{err}");

    *fail_next.lock().unwrap() = false;
    provider.delete_txt(&h1).await.unwrap();
    assert_eq!(
        txt_by_sub.lock().unwrap().get("myhome").cloned().flatten(),
        None
    );

    // 🔎 Confirm HTTP transport actually carried `&clear=true`.
    assert!(
        server
            .requests()
            .iter()
            .any(|r| r.target.contains("clear=true") && r.target.contains("domains=myhome"))
    );

    // 🛡️ Control characters in tokens and mismatched `dns_zone` settings fail closed
    // before issuing any HTTP requests.
    assert!(matches!(
        DigitalOceanProvider::new("tok\n".into()),
        Err(DnsError::Config(_))
    ));
    assert!(matches!(
        HetznerProvider::new("tok\r".into()),
        Err(DnsError::Config(_))
    ));
    let mismatch = DigitalOceanProvider::with_options(
        "do-secret-token".into(),
        DigitalOceanOptions {
            api_base: format!("{}/v2", server.base_url()),
            zone: Some("example.com".into()),
            ..DigitalOceanOptions::default()
        },
    )
    .unwrap();
    let mismatch_err = mismatch
        .upsert_txt("_acme-challenge.other.test", "val", 60)
        .await
        .unwrap_err();
    assert!(
        matches!(mismatch_err, DnsError::Config(_)),
        "{mismatch_err:?}"
    );
}
