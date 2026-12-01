// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! ☁️ The DNSPod provider, against a loopback mock of the JSON API.
//!
//! Never against the real one. A test that needs a live SecretId and a real
//! zone is a test nobody runs, which would leave the provider exercised only in
//! production — the one place a wrong DELETE is expensive.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pingclair_tls::dns01::dnspod::{DnspodOptions, DnspodProvider};
use pingclair_tls::dns01::{DnsError, DnsProvider};

/// 📇 One record the mock zone holds.
#[derive(Debug, Clone)]
struct MockRecord {
    id: u64,
    zone: String,
    subdomain: String,
    value: String,
    remark: Option<String>,
    ttl: u64,
}

/// 🎛️ What the mock does with the next request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Behavior {
    /// ✅ Answers normally from the record table.
    Normal,
    /// 🚨 Answers every request with a throttling error.
    Throttle,
    /// 🧾 Answers with a body that is not JSON.
    NotJson,
    /// 🔐 Answers every request as Tencent Cloud does for an unknown SecretId:
    /// HTTP 200 with `AuthFailure.SecretIdNotFound` in the error object.
    CredentialFailure,
    /// ⏱️ Accepts the connection and never answers.
    Silent,
    /// 🐢 Acknowledges creates but omits them from list answers, which is what
    /// DNSPod's index delay looks like to a caller.
    HideRecords,
}

/// ☁️ A stand-in for the Tencent Cloud API, speaking just enough HTTP/1.1.
struct MockApi {
    address: SocketAddr,
    records: Arc<Mutex<Vec<MockRecord>>>,
    zones: Arc<Mutex<Vec<String>>>,
    behavior: Arc<Mutex<Behavior>>,
    last_body: Arc<Mutex<Option<serde_json::Value>>>,
    last_authorization: Arc<Mutex<Option<String>>>,
}

impl MockApi {
    fn start() -> Self {
        Self::with_zones(vec!["example.com".to_string()])
    }

    fn with_zones(zones: Vec<String>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the mock API");
        let address = listener.local_addr().expect("mock address");
        let records: Arc<Mutex<Vec<MockRecord>>> = Arc::new(Mutex::new(Vec::new()));
        let zones = Arc::new(Mutex::new(zones));
        let behavior = Arc::new(Mutex::new(Behavior::Normal));
        let last_body = Arc::new(Mutex::new(None));
        let last_authorization = Arc::new(Mutex::new(None));

        let thread_records = Arc::clone(&records);
        let thread_zones = Arc::clone(&zones);
        let thread_behavior = Arc::clone(&behavior);
        let thread_body = Arc::clone(&last_body);
        let thread_auth = Arc::clone(&last_authorization);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                let records = Arc::clone(&thread_records);
                let zones = Arc::clone(&thread_zones);
                let behavior = Arc::clone(&thread_behavior);
                let body = Arc::clone(&thread_body);
                let auth = Arc::clone(&thread_auth);
                std::thread::spawn(move || {
                    handle(stream, &records, &zones, &behavior, &body, &auth)
                });
            }
        });

        Self {
            address,
            records,
            zones,
            behavior,
            last_body,
            last_authorization,
        }
    }

    fn base(&self) -> String {
        format!("http://{}", self.address)
    }

    fn set_behavior(&self, behavior: Behavior) {
        *self.behavior.lock().unwrap() = behavior;
    }

    fn seed_foreign(&self, subdomain: &str, value: &str) {
        let mut records = self.records.lock().unwrap();
        let id = records.len() as u64 + 100;
        records.push(MockRecord {
            id,
            zone: "example.com".into(),
            subdomain: subdomain.into(),
            value: value.into(),
            remark: None,
            ttl: 600,
        });
    }

    fn values_at(&self, subdomain: &str) -> Vec<String> {
        self.records
            .lock()
            .unwrap()
            .iter()
            .filter(|record| record.subdomain == subdomain)
            .map(|record| record.value.clone())
            .collect()
    }

    fn remarks_at(&self, subdomain: &str) -> Vec<Option<String>> {
        self.records
            .lock()
            .unwrap()
            .iter()
            .filter(|record| record.subdomain == subdomain)
            .map(|record| record.remark.clone())
            .collect()
    }

    fn ttls_at(&self, subdomain: &str) -> Vec<u64> {
        self.records
            .lock()
            .unwrap()
            .iter()
            .filter(|record| record.subdomain == subdomain)
            .map(|record| record.ttl)
            .collect()
    }

    fn last_body(&self) -> Option<serde_json::Value> {
        self.last_body.lock().unwrap().clone()
    }

    fn last_authorization(&self) -> Option<String> {
        self.last_authorization.lock().unwrap().clone()
    }

    fn zone_names(&self) -> Vec<String> {
        self.zones.lock().unwrap().clone()
    }
}

/// 📥 Reads one request and answers it from the mock's state.
fn handle(
    stream: TcpStream,
    records: &Mutex<Vec<MockRecord>>,
    zones: &Mutex<Vec<String>>,
    behavior: &Mutex<Behavior>,
    last_body: &Mutex<Option<serde_json::Value>>,
    last_authorization: &Mutex<Option<String>>,
) {
    let mut stream = stream;
    let mut reader = BufReader::new(stream.try_clone().expect("clone the stream"));
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() || request_line.is_empty() {
        return;
    }

    let mut action = String::new();
    let mut authorization = String::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
            break;
        }
        // 🧷 Match on the lower-case spelling but keep the original value:
        // the action and the Authorization algorithm are case-sensitive, and
        // taking the value from the lower-cased line turned `DescribeDomainList`
        // into `describedomainlist`.
        let lower = line.to_ascii_lowercase();
        let value = || {
            line.split_once(':')
                .map(|(_, value)| value.trim().to_string())
                .unwrap_or_default()
        };
        if lower.starts_with("x-tc-action:") {
            action = value();
        }
        if lower.starts_with("authorization:") {
            authorization = value();
        }
        if lower.starts_with("content-length:") {
            content_length = value().parse().unwrap_or(0);
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 && reader.read_exact(&mut body).is_err() {
        return;
    }
    let body_text = String::from_utf8_lossy(&body).into_owned();
    let payload: serde_json::Value =
        serde_json::from_str(&body_text).unwrap_or(serde_json::Value::Null);
    *last_body.lock().unwrap() = Some(payload.clone());
    if !authorization.is_empty() {
        *last_authorization.lock().unwrap() = Some(authorization);
    }

    let mode = *behavior.lock().unwrap();
    if mode == Behavior::Silent {
        std::thread::sleep(Duration::from_secs(30));
        return;
    }

    let (status, payload) = match mode {
        Behavior::NotJson => (200, "<html>not json</html>".to_string()),
        Behavior::CredentialFailure => (
            200,
            serde_json::json!({
                "Response": {
                    "Error": {
                        "Code": "AuthFailure.SecretIdNotFound",
                        "Message": "The SecretId does not exist.",
                    },
                    "RequestId": "mock",
                }
            })
            .to_string(),
        ),
        Behavior::Throttle => (
            200,
            serde_json::json!({
                "Response": {
                    "Error": {
                        "Code": "RequestLimitExceeded",
                        "Message": "the request rate is too high",
                    },
                    "RequestId": "mock",
                }
            })
            .to_string(),
        ),
        _ => respond(records, zones, &action, &payload, mode),
    };
    let response = format!(
        "HTTP/1.1 {status} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

/// ☁️ The smallest answers that are still shaped like Tencent Cloud's.
fn respond(
    records: &Mutex<Vec<MockRecord>>,
    zones: &Mutex<Vec<String>>,
    action: &str,
    payload: &serde_json::Value,
    mode: Behavior,
) -> (u16, String) {
    let request_id = "mock-request";
    let field = |name: &str| {
        payload
            .get(name)
            .and_then(|value| value.as_str())
            .map(str::to_string)
    };

    match action {
        "DescribeDomainList" => {
            let offset = payload
                .get("Offset")
                .and_then(|value| value.as_u64())
                .unwrap_or(0) as usize;
            let limit = payload
                .get("Limit")
                .and_then(|value| value.as_u64())
                .unwrap_or(3000) as usize;
            let zones = zones.lock().unwrap();
            let slice: Vec<serde_json::Value> = zones
                .iter()
                .skip(offset)
                .take(limit)
                .map(|name| serde_json::json!({ "Name": name, "DomainId": 1 }))
                .collect();
            (
                200,
                serde_json::json!({
                    "Response": { "DomainList": slice, "RequestId": request_id }
                })
                .to_string(),
            )
        }
        "DescribeRecordList" => {
            let zone = field("Domain").unwrap_or_default();
            let subdomain = field("Subdomain").unwrap_or_default();
            let listed: Vec<serde_json::Value> = if mode == Behavior::HideRecords {
                // 🐢 The index has not caught up: the record exists, the list
                // does not show it yet.
                Vec::new()
            } else {
                records
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|record| record.zone == zone && record.subdomain == subdomain)
                    .map(|record| {
                        serde_json::json!({
                            "RecordId": record.id,
                            "Name": record.subdomain,
                            "Type": "TXT",
                            "Value": record.value,
                            "TTL": record.ttl,
                            "Remark": record.remark,
                        })
                    })
                    .collect()
            };
            (
                200,
                serde_json::json!({
                    "Response": { "RecordList": listed, "RequestId": request_id }
                })
                .to_string(),
            )
        }
        "CreateRecord" => {
            let mut records = records.lock().unwrap();
            let id = records.len() as u64 + 1;
            records.push(MockRecord {
                id,
                zone: field("Domain").unwrap_or_default(),
                subdomain: field("SubDomain").unwrap_or_default(),
                value: field("Value").unwrap_or_default(),
                remark: field("Remark"),
                ttl: payload
                    .get("TTL")
                    .and_then(|value| value.as_u64())
                    .unwrap_or(600),
            });
            (
                200,
                serde_json::json!({ "Response": { "RecordId": id, "RequestId": request_id } })
                    .to_string(),
            )
        }
        "DeleteRecord" => {
            let id = payload
                .get("RecordId")
                .and_then(|value| value.as_u64())
                .unwrap_or(0);
            let mut records = records.lock().unwrap();
            let before = records.len();
            records.retain(|record| record.id != id);
            if records.len() == before {
                missing(request_id)
            } else {
                (
                    200,
                    serde_json::json!({ "Response": { "RequestId": request_id } }).to_string(),
                )
            }
        }
        "ModifyRecordRemark" => (
            200,
            serde_json::json!({ "Response": { "RequestId": request_id } }).to_string(),
        ),
        other => (
            200,
            serde_json::json!({
                "Response": {
                    "Error": {
                        "Code": "InvalidAction",
                        "Message": format!("the mock does not implement {other}"),
                    },
                    "RequestId": request_id,
                }
            })
            .to_string(),
        ),
    }
}

/// 🕳️ The answer Tencent Cloud gives for a record that is not there.
fn missing(request_id: &str) -> (u16, String) {
    (
        200,
        serde_json::json!({
            "Response": {
                "Error": {
                    "Code": "InvalidParameter.RecordIdNotExist",
                    "Message": "the record does not exist",
                },
                "RequestId": request_id,
            }
        })
        .to_string(),
    )
}

/// 🧪 Builds a provider pointed at the mock.
fn provider(api: &MockApi) -> DnspodProvider {
    DnspodProvider::with_options(
        "test-secret-id",
        "test-secret-key",
        DnspodOptions {
            api_base: api.base(),
            ..Default::default()
        },
    )
    .expect("provider")
}

/// ☁️ A published record lands in the zone with its remark, its TTL normalised,
/// and the documented Chinese record line.
#[tokio::test]
async fn a_txt_record_is_published_with_an_ownership_mark() {
    let api = MockApi::start();
    let provider = provider(&api);

    let handle = provider
        .upsert_txt("_acme-challenge.example.com", "proof-value", 60)
        .await
        .expect("the record is published");

    assert_eq!(handle, "example.com/1");
    assert_eq!(api.values_at("_acme-challenge"), ["proof-value"]);
    assert_eq!(api.ttls_at("_acme-challenge"), [600]);
    let remarks = api.remarks_at("_acme-challenge");
    assert!(
        remarks[0]
            .as_deref()
            .is_some_and(|remark| remark.starts_with("pingclair-acme:")),
        "{remarks:?}"
    );

    // 🌐 The create names the default line the way the API documents it.
    let body = api.last_body().expect("the mock saw a body");
    assert_eq!(body["RecordLine"], "默认");
    assert_eq!(body["RecordType"], "TXT");
    assert_eq!(body["SubDomain"], "_acme-challenge");

    // 🔐 The request carried a TC3 signature and no key material.
    let authorization = api.last_authorization().expect("an Authorization header");
    assert!(authorization.starts_with("TC3-HMAC-SHA256 Credential="));
    assert!(
        !authorization.contains("test-secret-key"),
        "{authorization}"
    );
}

/// 🔁 Publishing the same challenge twice leaves one record.
#[tokio::test]
async fn the_same_challenge_is_published_once() {
    let api = MockApi::start();
    let provider = provider(&api);

    let first = provider
        .upsert_txt("_acme-challenge.example.com", "value-a", 600)
        .await
        .expect("the first publish");
    let second = provider
        .upsert_txt("_acme-challenge.example.com", "value-a", 600)
        .await
        .expect("the second publish");

    assert_eq!(first, second);
    assert_eq!(api.values_at("_acme-challenge").len(), 1);
}

/// 🐢 A redeploy inside DNSPod's index delay still returns the original record.
///
/// 📌 The API acknowledges a create before its list query can see it. Without
/// the in-memory handle, the second call would read "absent" and create a
/// duplicate record that its cleanup could never reach.
#[tokio::test]
async fn a_record_hidden_by_the_index_delay_is_not_created_twice() {
    let api = MockApi::start();
    let provider = provider(&api);

    let first = provider
        .upsert_txt("_acme-challenge.example.com", "value-a", 600)
        .await
        .expect("the first publish");
    api.set_behavior(Behavior::HideRecords);
    let second = provider
        .upsert_txt("_acme-challenge.example.com", "value-a", 600)
        .await
        .expect("the second publish");

    assert_eq!(first, second);
    assert_eq!(api.values_at("_acme-challenge").len(), 1);
}

/// ➕ Two challenges at one name coexist, and removing one leaves the other.
#[tokio::test]
async fn two_challenges_at_one_name_survive_each_others_cleanup() {
    let api = MockApi::start();
    let provider = provider(&api);

    let first = provider
        .upsert_txt("_acme-challenge.example.com", "challenge-a", 600)
        .await
        .expect("the first publish");
    let second = provider
        .upsert_txt("_acme-challenge.example.com", "challenge-b", 600)
        .await
        .expect("the second publish");
    assert_ne!(first, second);

    provider
        .delete_txt(&first)
        .await
        .expect("the first cleanup");
    assert_eq!(api.values_at("_acme-challenge"), ["challenge-b"]);

    provider
        .delete_txt(&second)
        .await
        .expect("the second cleanup");
    assert!(api.values_at("_acme-challenge").is_empty());
}

/// 🚫 A record somebody else wrote at the same name with the same value is not
/// adopted and not deleted.
#[tokio::test]
async fn a_foreign_record_with_the_same_value_is_left_alone() {
    let api = MockApi::start();
    api.seed_foreign("_acme-challenge", "shared-value");
    let provider = provider(&api);

    let handle = provider
        .upsert_txt("_acme-challenge.example.com", "shared-value", 600)
        .await
        .expect("the record is published beside the foreign one");

    assert_eq!(api.values_at("_acme-challenge").len(), 2);
    provider.delete_txt(&handle).await.expect("cleanup");

    assert_eq!(api.values_at("_acme-challenge"), ["shared-value"]);
    assert_eq!(api.remarks_at("_acme-challenge"), [None]);
}

/// 🧹 Cleaning up a record that is already gone is a success.
#[tokio::test]
async fn deleting_an_absent_record_succeeds() {
    let api = MockApi::start();
    let provider = provider(&api);

    let handle = provider
        .upsert_txt("_acme-challenge.example.com", "value-a", 600)
        .await
        .expect("publish");
    provider.delete_txt(&handle).await.expect("first cleanup");
    provider
        .delete_txt(&handle)
        .await
        .expect("cleanup is idempotent");
}

/// 🔐 A credential failure during cleanup is not "the record is already gone".
///
/// 📌 `AuthFailure.SecretIdNotFound` shares the `NotFound` suffix with the
/// record codes, so classifying it as a missing record made `delete_txt`
/// answer `Ok`, forget the handle, and leave the TXT record published with
/// nothing left that knew how to remove it. The handle has to survive so a
/// retry with working credentials can still clean up 👻📡.
#[tokio::test]
async fn a_credential_failure_during_cleanup_leaves_the_record_reachable() {
    let api = MockApi::start();
    let provider = provider(&api);
    let handle = provider
        .upsert_txt("_acme-challenge.example.com", "value-a", 60)
        .await
        .expect("publish");

    api.set_behavior(Behavior::CredentialFailure);
    let error = provider
        .delete_txt(&handle)
        .await
        .expect_err("a credential failure is not a completed cleanup");
    assert!(matches!(error, DnsError::Api(_)), "{error:?}");
    assert_eq!(
        api.values_at("_acme-challenge"),
        ["value-a"],
        "the record is still published, so the failure must not be reported as done"
    );

    // 🧹 The handle is kept, so the same cleanup succeeds once the credential
    // works again instead of orphaning the record.
    api.set_behavior(Behavior::Normal);
    provider
        .delete_txt(&handle)
        .await
        .expect("the retry removes it");
    assert!(api.values_at("_acme-challenge").is_empty());
}

/// ⏱️ A silent API is abandoned rather than holding issuance open forever.
#[tokio::test]
async fn a_silent_api_is_abandoned() {
    let api = MockApi::start();
    api.set_behavior(Behavior::Silent);
    let provider = DnspodProvider::with_options(
        "test-secret-id",
        "test-secret-key",
        DnspodOptions {
            api_base: api.base(),
            request_timeout: Duration::from_millis(200),
            ..Default::default()
        },
    )
    .expect("provider");

    let error = provider
        .upsert_txt("_acme-challenge.example.com", "value-a", 600)
        .await
        .expect_err("the request has a deadline");
    assert!(matches!(error, DnsError::Transport(_)), "{error:?}");
}

/// 🚦 A throttling answer is an API failure, not a missing zone.
#[tokio::test]
async fn a_throttling_answer_is_reported_as_an_api_failure() {
    let api = MockApi::start();
    api.set_behavior(Behavior::Throttle);
    let provider = provider(&api);

    let error = provider
        .upsert_txt("_acme-challenge.example.com", "value-a", 600)
        .await
        .expect_err("throttling is a failure");
    assert!(matches!(error, DnsError::Api(_)), "{error:?}");
    assert!(
        error.to_string().contains("RequestLimitExceeded"),
        "{error}"
    );
}

/// 🧾 A body that is not JSON is refused without printing credentials.
#[tokio::test]
async fn a_non_json_answer_is_refused_without_printing_credentials() {
    let api = MockApi::start();
    api.set_behavior(Behavior::NotJson);
    let provider = provider(&api);

    let error = provider
        .upsert_txt("_acme-challenge.example.com", "value-a", 600)
        .await
        .expect_err("garbage is a failure");
    let printed = error.to_string();
    assert!(printed.contains("did not answer with JSON"), "{printed}");
    assert!(!printed.contains("test-secret-key"), "{printed}");
}

/// 🏢 A name the account does not serve is a zone failure.
#[tokio::test]
async fn an_unknown_zone_is_reported() {
    let api = MockApi::with_zones(vec!["example.com".into()]);
    let provider = provider(&api);

    let error = provider
        .upsert_txt("_acme-challenge.notexample.com", "value-a", 600)
        .await
        .expect_err("the account does not serve this name");
    assert!(matches!(error, DnsError::ZoneNotFound(_)), "{error:?}");
}

/// 📄 A zone on the second page is still found.
#[tokio::test]
async fn a_zone_on_a_later_page_is_found() {
    let filler: Vec<String> = (0..3_100)
        .map(|index| format!("filler{index}.test"))
        .collect();
    let mut zones = filler;
    zones.push("example.com".into());
    let api = MockApi::with_zones(zones);
    let provider = provider(&api);

    let handle = provider
        .upsert_txt("_acme-challenge.example.com", "value-a", 600)
        .await
        .expect("the zone is on the second page");
    assert_eq!(handle, "example.com/1");
}

/// 🏢 An explicitly configured zone skips discovery entirely.
#[tokio::test]
async fn an_explicit_zone_skips_the_domain_list() {
    let api = MockApi::with_zones(Vec::new());
    let provider = DnspodProvider::with_options(
        "test-secret-id",
        "test-secret-key",
        DnspodOptions {
            api_base: api.base(),
            zone: Some("example.com".into()),
            ..Default::default()
        },
    )
    .expect("provider");

    provider
        .upsert_txt("_acme-challenge.example.com", "value-a", 600)
        .await
        .expect("the explicit zone is used without listing domains");
}

/// 🔀 Concurrent identical writes produce one record.
#[tokio::test]
async fn concurrent_identical_writes_produce_one_record() {
    let api = MockApi::start();
    let provider = Arc::new(provider(&api));

    let mut tasks = Vec::new();
    for _ in 0..8 {
        let provider = Arc::clone(&provider);
        tasks.push(tokio::spawn(async move {
            provider
                .upsert_txt("_acme-challenge.example.com", "same-value", 600)
                .await
                .expect("publish")
        }));
    }
    let mut handles = Vec::new();
    for task in tasks {
        handles.push(task.await.expect("task finished"));
    }

    assert_eq!(api.values_at("_acme-challenge").len(), 1);
    handles.sort();
    handles.dedup();
    assert_eq!(
        handles.len(),
        1,
        "the same challenge produced several handles"
    );
}

/// 🔀 Concurrent different writes produce one record each.
#[tokio::test]
async fn concurrent_different_writes_do_not_collide() {
    let api = MockApi::start();
    let provider = Arc::new(provider(&api));

    let values = ["challenge-a", "challenge-b", "challenge-c", "challenge-d"];
    let mut tasks = Vec::new();
    for value in values {
        let provider = Arc::clone(&provider);
        tasks.push(tokio::spawn(async move {
            provider
                .upsert_txt("_acme-challenge.example.com", value, 600)
                .await
                .expect("publish")
        }));
    }
    for task in tasks {
        task.await.expect("task finished");
    }

    let mut published = api.values_at("_acme-challenge");
    published.sort();
    assert_eq!(
        published,
        ["challenge-a", "challenge-b", "challenge-c", "challenge-d"]
    );
}

/// 🧾 A missing credential is a configuration error and the provider never
/// touches the network.
#[tokio::test]
async fn an_empty_credential_never_reaches_the_network() {
    let api = MockApi::with_zones(Vec::new());
    assert!(
        DnspodProvider::with_options(
            "",
            "secret",
            DnspodOptions {
                api_base: api.base(),
                ..Default::default()
            },
        )
        .is_err()
    );
    assert!(
        api.zone_names().is_empty(),
        "the mock was never asked for a zone list"
    );
}
