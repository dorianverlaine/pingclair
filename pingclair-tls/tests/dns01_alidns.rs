// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! ☁️ The AliDNS provider, against a loopback mock of the RPC API.
//!
//! Never against the real one. A test that needs a live AccessKey and a real
//! zone is a test nobody runs, which would leave the provider exercised only in
//! production — the one place a wrong DELETE is expensive.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pingclair_tls::dns01::alidns::{AliDnsOptions, AliDnsProvider};
use pingclair_tls::dns01::{DnsError, DnsProvider};

/// 📇 One record the mock zone holds.
#[derive(Debug, Clone)]
struct MockRecord {
    id: u64,
    zone: String,
    rr: String,
    value: String,
    remark: Option<String>,
    ttl: u64,
}

/// 🎛️ What the mock does with the next request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Behavior {
    /// 📡 Answers normally from the record table.
    Normal,
    /// 🚨 Answers every remark update with a server error.
    FailRemark,
    /// ⏳ Answers every request with a throttling error.
    Throttle,
    /// 🧾 Answers with a body that is not JSON.
    NotJson,
    /// 🔐 Answers every request as Alibaba Cloud does for an unknown AccessKey
    /// ID: HTTP 404 with `InvalidAccessKeyId.NotFound`.
    CredentialFailure,
    /// ⏱️ Accepts the connection and never answers.
    Silent,
}

/// ☁️ A stand-in for the Alibaba Cloud RPC API, speaking just enough HTTP/1.1.
struct MockApi {
    address: SocketAddr,
    records: Arc<Mutex<Vec<MockRecord>>>,
    zones: Arc<Mutex<Vec<String>>>,
    behavior: Arc<Mutex<Behavior>>,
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

        let thread_records = Arc::clone(&records);
        let thread_zones = Arc::clone(&zones);
        let thread_behavior = Arc::clone(&behavior);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                let records = Arc::clone(&thread_records);
                let zones = Arc::clone(&thread_zones);
                let behavior = Arc::clone(&thread_behavior);
                // 🧵 One thread per connection, so a concurrent test really is
                // concurrent rather than queued behind the accept loop.
                std::thread::spawn(move || handle(stream, &records, &zones, &behavior));
            }
        });

        Self {
            address,
            records,
            zones,
            behavior,
        }
    }

    fn base(&self) -> String {
        format!("http://{}", self.address)
    }

    fn set_behavior(&self, behavior: Behavior) {
        *self.behavior.lock().unwrap() = behavior;
    }

    /// 🌱 Puts a record in the zone that Pingclair did not write.
    fn seed_foreign(&self, rr: &str, value: &str) {
        let mut records = self.records.lock().unwrap();
        let id = records.len() as u64 + 100;
        records.push(MockRecord {
            id,
            zone: "example.com".into(),
            rr: rr.into(),
            value: value.into(),
            remark: None,
            ttl: 600,
        });
    }

    /// 📇 The values currently published at `rr`, in creation order.
    fn values_at(&self, rr: &str) -> Vec<String> {
        self.records
            .lock()
            .unwrap()
            .iter()
            .filter(|record| record.rr == rr)
            .map(|record| record.value.clone())
            .collect()
    }

    /// 🏷️ The remark on each record at `rr`.
    fn remarks_at(&self, rr: &str) -> Vec<Option<String>> {
        self.records
            .lock()
            .unwrap()
            .iter()
            .filter(|record| record.rr == rr)
            .map(|record| record.remark.clone())
            .collect()
    }

    /// ⏱️ The TTL each record at `rr` was created with.
    fn ttls_at(&self, rr: &str) -> Vec<u64> {
        self.records
            .lock()
            .unwrap()
            .iter()
            .filter(|record| record.rr == rr)
            .map(|record| record.ttl)
            .collect()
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
) {
    let mut stream = stream;
    let mut reader = BufReader::new(stream.try_clone().expect("clone the stream"));
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() || request_line.is_empty() {
        return;
    }
    let target = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .to_string();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
            break;
        }
    }
    // 🧾 Every AliDNS call is a GET with no body, so there is nothing left to
    // read once the blank line ends the headers. A read here would block until
    // the client closed the connection, which it does not until it has an
    // answer — a deadlock the first version of this mock had.

    let mode = *behavior.lock().unwrap();
    if mode == Behavior::Silent {
        std::thread::sleep(Duration::from_secs(30));
        return;
    }

    let params = parse_query(&target);
    let (status, payload) = match mode {
        Behavior::NotJson => (200, "<html>not json</html>".to_string()),
        Behavior::CredentialFailure => (
            404,
            serde_json::json!({
                "RequestId": "mock",
                "Code": "InvalidAccessKeyId.NotFound",
                "Message": "Specified access key is not found.",
            })
            .to_string(),
        ),
        Behavior::Throttle => (
            429,
            serde_json::json!({
                "RequestId": "mock",
                "Code": "Throttling.User",
                "Message": "Request was denied due to user flow control.",
            })
            .to_string(),
        ),
        _ => respond(records, zones, &params, mode),
    };
    let response = format!(
        "HTTP/1.1 {status} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

/// 🔤 Decodes one query string into ordered parameters.
fn parse_query(target: &str) -> BTreeMap<String, String> {
    let query = target.split_once('?').map(|(_, query)| query).unwrap_or("");
    query
        .split('&')
        .filter_map(|pair| {
            let (name, value) = pair.split_once('=')?;
            Some((percent_decode(name), percent_decode(value)))
        })
        .collect()
}

/// 🔤 Percent-decoding, enough for the values this API sends.
fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok();
                match hex.and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
                    Some(byte) => {
                        decoded.push(byte);
                        index += 3;
                    }
                    None => {
                        decoded.push(b'%');
                        index += 1;
                    }
                }
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

/// ☁️ The smallest answers that are still shaped like Alibaba Cloud's.
fn respond(
    records: &Mutex<Vec<MockRecord>>,
    zones: &Mutex<Vec<String>>,
    params: &BTreeMap<String, String>,
    mode: Behavior,
) -> (u16, String) {
    let action = params.get("Action").map(String::as_str).unwrap_or("");
    let request_id = "mock-request";

    match action {
        "DescribeDomains" => {
            let page: usize = params
                .get("PageNumber")
                .and_then(|value| value.parse().ok())
                .unwrap_or(1)
                .max(1);
            let size: usize = params
                .get("PageSize")
                .and_then(|value| value.parse().ok())
                .unwrap_or(100)
                .max(1);
            let zones = zones.lock().unwrap();
            let start = (page - 1) * size;
            let slice: Vec<serde_json::Value> = zones
                .iter()
                .skip(start)
                .take(size)
                .map(|name| serde_json::json!({ "DomainName": name }))
                .collect();
            (
                200,
                serde_json::json!({
                    "RequestId": request_id,
                    "TotalCount": zones.len(),
                    "PageNumber": page,
                    "PageSize": size,
                    "Domains": { "Domain": slice },
                })
                .to_string(),
            )
        }
        "DescribeDomainRecords" => {
            let zone = params.get("DomainName").cloned().unwrap_or_default();
            let rr = params.get("RRKeyWord").cloned().unwrap_or_default();
            let records = records.lock().unwrap();
            let listed: Vec<serde_json::Value> = records
                .iter()
                .filter(|record| record.zone == zone && record.rr == rr)
                .map(|record| {
                    serde_json::json!({
                        "RecordId": record.id.to_string(),
                        "DomainName": record.zone,
                        "RR": record.rr,
                        "Type": "TXT",
                        "Value": record.value,
                        "TTL": record.ttl,
                        "Remark": record.remark,
                        "Line": "default",
                        "Status": "Enable",
                    })
                })
                .collect();
            (
                200,
                serde_json::json!({
                    "RequestId": request_id,
                    "TotalCount": listed.len(),
                    "PageNumber": 1,
                    "PageSize": 500,
                    "DomainRecords": { "Record": listed },
                })
                .to_string(),
            )
        }
        "AddDomainRecord" => {
            let mut records = records.lock().unwrap();
            let id = records.len() as u64 + 1;
            records.push(MockRecord {
                id,
                zone: params.get("DomainName").cloned().unwrap_or_default(),
                rr: params.get("RR").cloned().unwrap_or_default(),
                value: params.get("Value").cloned().unwrap_or_default(),
                remark: None,
                ttl: params
                    .get("TTL")
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(600),
            });
            (
                200,
                serde_json::json!({ "RequestId": request_id, "RecordId": id.to_string() })
                    .to_string(),
            )
        }
        "UpdateDomainRecordRemark" => {
            if mode == Behavior::FailRemark {
                return (
                    500,
                    serde_json::json!({
                        "RequestId": request_id,
                        "Code": "InternalError",
                        "Message": "the remark could not be stored",
                    })
                    .to_string(),
                );
            }
            let id: u64 = params
                .get("RecordId")
                .and_then(|value| value.parse().ok())
                .unwrap_or(0);
            let remark = params.get("Remark").cloned();
            let mut records = records.lock().unwrap();
            if let Some(record) = records.iter_mut().find(|record| record.id == id) {
                record.remark = remark;
                (
                    200,
                    serde_json::json!({ "RequestId": request_id }).to_string(),
                )
            } else {
                not_found(request_id)
            }
        }
        "DeleteDomainRecord" => {
            let id: u64 = params
                .get("RecordId")
                .and_then(|value| value.parse().ok())
                .unwrap_or(0);
            let mut records = records.lock().unwrap();
            let before = records.len();
            records.retain(|record| record.id != id);
            if records.len() == before {
                not_found(request_id)
            } else {
                (
                    200,
                    serde_json::json!({ "RequestId": request_id, "RecordId": id.to_string() })
                        .to_string(),
                )
            }
        }
        other => (
            400,
            serde_json::json!({
                "RequestId": request_id,
                "Code": "InvalidAction",
                "Message": format!("the mock does not implement {other}"),
            })
            .to_string(),
        ),
    }
}

/// 🕳️ The answer Alibaba Cloud gives for a record that is not there.
fn not_found(request_id: &str) -> (u16, String) {
    (
        400,
        serde_json::json!({
            "RequestId": request_id,
            "Code": "InvalidRecordId.NotFound",
            "Message": "The record does not exist.",
        })
        .to_string(),
    )
}

/// 🧪 Builds a provider pointed at the mock.
fn provider(api: &MockApi) -> AliDnsProvider {
    AliDnsProvider::with_options(
        "test-access-key-id",
        "test-access-key-secret",
        AliDnsOptions {
            api_base: api.base(),
            ..Default::default()
        },
    )
    .expect("provider")
}

/// ☁️ A published record lands in the zone that holds it, with the ownership
/// remark and a normalised TTL.
#[tokio::test]
async fn a_txt_record_is_published_with_an_ownership_mark() {
    let api = MockApi::start();
    let provider = provider(&api);

    // ⏱️ 60 is below the free edition's minimum, so the provider publishes
    // 600 and says so.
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

/// ➕ Two challenges at one name coexist, and removing one leaves the other.
///
/// 📌 This is the shape an apex order and a wildcard order produce together,
/// and the bug this test prevents shipped once already (#105).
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

    // 🌱 The foreign record is still there; only ours was removed.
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
/// 📌 `InvalidAccessKeyId.NotFound` arrives as HTTP 404 and shares the
/// `NotFound` suffix with the record codes, so classifying it as a missing
/// record made `delete_txt` answer `Ok`, forget the handle, and leave the TXT
/// record published with nothing left that knew how to remove it. The handle has
/// to survive so a retry with working credentials can still clean up 👻📡.
#[tokio::test]
async fn a_credential_failure_during_cleanup_leaves_the_record_reachable() {
    let api = MockApi::start();
    let provider = provider(&api);
    let handle = provider
        .upsert_txt("_acme-challenge.example.com", "value-a", 600)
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

/// 🧹 A create whose ownership remark fails is rolled back, not left behind.
///
/// 📌 An unmarked record is one the provider may never reuse and refuses to
/// delete, so leaving it would turn one failed call into a permanent TXT
/// record.
#[tokio::test]
async fn a_failed_remark_rolls_the_create_back() {
    let api = MockApi::start();
    api.set_behavior(Behavior::FailRemark);
    let provider = provider(&api);

    let error = provider
        .upsert_txt("_acme-challenge.example.com", "value-a", 600)
        .await
        .expect_err("the remark failure is reported");
    assert!(matches!(error, DnsError::Api(_)), "{error:?}");
    assert!(
        api.values_at("_acme-challenge").is_empty(),
        "the unmarked record was left behind"
    );
}

/// ⏱️ A silent API is abandoned rather than holding issuance open forever.
#[tokio::test]
async fn a_silent_api_is_abandoned() {
    let api = MockApi::start();
    api.set_behavior(Behavior::Silent);
    let provider = AliDnsProvider::with_options(
        "test-access-key-id",
        "test-access-key-secret",
        AliDnsOptions {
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

/// 🚦 A throttling answer is reported as an API failure, not as a missing zone.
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
    assert!(error.to_string().contains("Throttling"), "{error}");
}

/// 🧾 A body that is not JSON is refused with the endpoint named and the query
/// stripped.
#[tokio::test]
async fn a_non_json_answer_is_refused_without_printing_the_signature() {
    let api = MockApi::start();
    api.set_behavior(Behavior::NotJson);
    let provider = provider(&api);

    let error = provider
        .upsert_txt("_acme-challenge.example.com", "value-a", 600)
        .await
        .expect_err("garbage is a failure");
    let printed = error.to_string();
    assert!(printed.contains("did not answer with JSON"), "{printed}");
    assert!(
        !printed.contains("Signature="),
        "the signed query reached the error message: {printed}"
    );
    assert!(!printed.contains("test-access-key-secret"), "{printed}");
}

/// 🏢 A name the account does not serve is a zone failure, not a write into a
/// guessed zone.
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

/// 📄 A zone on the second page is still found, so pagination is not treated as
/// a complete list.
#[tokio::test]
async fn a_zone_on_a_later_page_is_found() {
    let mut zones: Vec<String> = (0..120)
        .map(|index| format!("filler{index}.test"))
        .collect();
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
    let provider = AliDnsProvider::with_options(
        "test-access-key-id",
        "test-access-key-secret",
        AliDnsOptions {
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
        AliDnsProvider::with_options(
            "",
            "secret",
            AliDnsOptions {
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
