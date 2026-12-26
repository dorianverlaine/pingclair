// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! ☁️ Loopback tests for the Amazon Route 53 DNS-01 provider.
//!
//! 📌 Exercises SigV4 request signing, STS token header emission and redaction,
//! paginated `ListHostedZones` (skipping private zones and picking delegated
//! child zones), `hosted_zone_id` bypass, concurrent apex + wildcard RRset
//! isolation alongside foreign TXT values, XML error propagation, and per-call
//! request timeouts against a local HTTP/1.1 mock.

use pingclair_tls::acme::{ChallengeHandler, ChallengeResponse, ChallengeType};
use pingclair_tls::dns01::route53::{Route53Options, Route53Provider};
use pingclair_tls::dns01::{Dns01Handler, DnsError, DnsProvider, PropagationPolicy};
use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FaultMode {
    Normal,
    FailChanges,
    Silent,
}

#[derive(Clone)]
struct MockZone {
    id: String,
    name: String,
    private: bool,
}

#[derive(Clone)]
struct MockRrset {
    ttl: u64,
    values: Vec<String>,
}

#[derive(Clone)]
struct RecordedRequest {
    target: String,
    headers: HashMap<String, String>,
}

struct MockState {
    zones: Vec<MockZone>,
    rrsets: HashMap<(String, String), MockRrset>,
    requests: Vec<RecordedRequest>,
    mode: FaultMode,
}

struct MockRoute53Server {
    addr: SocketAddr,
    state: Arc<Mutex<MockState>>,
    task: JoinHandle<()>,
}

impl Drop for MockRoute53Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockRoute53Server {
    async fn start(zones: Vec<MockZone>) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback Route 53 mock");
        let addr = listener.local_addr().expect("mock local addr");
        let state = Arc::new(Mutex::new(MockState {
            zones,
            rrsets: HashMap::new(),
            requests: Vec::new(),
            mode: FaultMode::Normal,
        }));
        let accept_state = Arc::clone(&state);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    handle_connection(stream, conn_state).await;
                });
            }
        });
        Self { addr, state, task }
    }

    fn api_base(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn seed_txt(&self, zone_id: &str, fqdn: &str, ttl: u64, values: Vec<String>) {
        self.state.lock().unwrap().rrsets.insert(
            (zone_id.to_string(), fqdn.to_string()),
            MockRrset { ttl, values },
        );
    }

    fn set_mode(&self, mode: FaultMode) {
        self.state.lock().unwrap().mode = mode;
    }

    fn txt_values(&self, zone_id: &str, fqdn: &str) -> Vec<String> {
        self.state
            .lock()
            .unwrap()
            .rrsets
            .get(&(zone_id.to_string(), fqdn.to_string()))
            .map(|r| r.values.clone())
            .unwrap_or_default()
    }

    fn recorded(&self) -> Vec<RecordedRequest> {
        self.state.lock().unwrap().requests.clone()
    }
}

async fn handle_connection(stream: TcpStream, state: Arc<Mutex<MockState>>) {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);

    loop {
        let mut request_line = String::new();
        let Ok(n) = reader.read_line(&mut request_line).await else {
            return;
        };
        if n == 0 {
            return;
        }
        let parts: Vec<&str> = request_line.split_whitespace().collect();
        if parts.len() < 2 {
            return;
        }
        let method = parts[0].to_string();
        let target = parts[1].to_string();

        let mut headers = HashMap::new();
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
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().to_string();
                if key == "content-length" {
                    content_len = val.parse().unwrap_or(0);
                }
                headers.insert(key, val);
            }
        }

        let mut body = vec![0u8; content_len];
        if content_len > 0 && reader.read_exact(&mut body).await.is_err() {
            return;
        }
        let body_str = String::from_utf8_lossy(&body).into_owned();

        let mode = {
            let mut guard = state.lock().unwrap();
            guard.requests.push(RecordedRequest {
                target: target.clone(),
                headers: headers.clone(),
            });
            guard.mode
        };

        if mode == FaultMode::Silent {
            tokio::time::sleep(Duration::from_secs(5)).await;
            return;
        }

        let (status, xml) = route_request(&state, &method, &target, &body_str, mode);
        let reply = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n{xml}",
            xml.len()
        );
        if writer.write_all(reply.as_bytes()).await.is_err() {
            return;
        }
    }
}

fn route_request(
    state: &Arc<Mutex<MockState>>,
    method: &str,
    target: &str,
    body: &str,
    mode: FaultMode,
) -> (&'static str, String) {
    let (path, query_str) = target.split_once('?').unwrap_or((target, ""));
    let query: BTreeMap<String, String> = query_str
        .split('&')
        .filter(|s| !s.is_empty())
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            Some((k.to_string(), percent_decode(v)))
        })
        .collect();

    if method == "GET" && path == "/2013-04-01/hostedzone" {
        let guard = state.lock().unwrap();
        // 📖 Paginate one zone per response when multiple zones are configured so
        // `IsTruncated` + `NextMarker` pagination is exercised every run.
        let start = query
            .get("marker")
            .and_then(|m| m.parse::<usize>().ok())
            .unwrap_or(0);
        let end = (start + 1).min(guard.zones.len());
        let truncated = end < guard.zones.len();
        let mut items = String::new();
        for z in &guard.zones[start..end] {
            items.push_str(&format!(
                "<HostedZone><Id>/hostedzone/{}</Id><Name>{}</Name><Config><PrivateZone>{}</PrivateZone></Config></HostedZone>",
                z.id, z.name, z.private
            ));
        }
        let marker_xml = if truncated {
            format!("<IsTruncated>true</IsTruncated><NextMarker>{end}</NextMarker>")
        } else {
            "<IsTruncated>false</IsTruncated>".to_string()
        };
        return (
            "200 OK",
            format!(
                "<ListHostedZonesResponse><HostedZones>{items}</HostedZones>{marker_xml}</ListHostedZonesResponse>"
            ),
        );
    }

    if let Some(rest) = path.strip_prefix("/2013-04-01/hostedzone/")
        && let Some(zone_id) = rest.strip_suffix("/rrset")
    {
        let mut guard = state.lock().unwrap();
        if !guard.zones.iter().any(|z| z.id == zone_id) {
            return (
                "404 Not Found",
                "<ErrorResponse><Error><Code>NoSuchHostedZone</Code><Message>No zone found</Message></Error></ErrorResponse>".into(),
            );
        }

        if method == "GET" {
            let fqdn = query
                .get("name")
                .map(|s| s.trim_end_matches('.').to_ascii_lowercase())
                .unwrap_or_default();
            let mut rrsets_xml = String::new();
            if let Some(entry) = guard.rrsets.get(&(zone_id.to_string(), fqdn.clone())) {
                let mut records_xml = String::new();
                for v in &entry.values {
                    records_xml.push_str(&format!(
                        "<ResourceRecord><Value>{}</Value></ResourceRecord>",
                        xml_escape(v)
                    ));
                }
                rrsets_xml.push_str(&format!(
                    "<ResourceRecordSet><Name>{fqdn}.</Name><Type>TXT</Type><TTL>{}</TTL><ResourceRecords>{records_xml}</ResourceRecords></ResourceRecordSet>",
                    entry.ttl
                ));
            }
            return (
                "200 OK",
                format!(
                    "<ListResourceRecordSetsResponse><ResourceRecordSets>{rrsets_xml}</ResourceRecordSets><IsTruncated>false</IsTruncated></ListResourceRecordSetsResponse>"
                ),
            );
        }

        if method == "POST" {
            if mode == FaultMode::FailChanges {
                return (
                    "400 Bad Request",
                    "<ErrorResponse><Error><Code>InvalidChangeBatch</Code><Message>mock rejected change batch</Message></Error></ErrorResponse>".into(),
                );
            }
            let action = extract_tag(body, "Action").unwrap_or_default();
            let name = extract_tag(body, "Name")
                .unwrap_or_default()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            let ttl = extract_tag(body, "TTL")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(60);
            let mut values = Vec::new();
            let mut slice = body;
            while let Some((_, after)) = slice.split_once("<Value>") {
                let Some((inner, tail)) = after.split_once("</Value>") else {
                    break;
                };
                values.push(xml_unescape(inner.trim()));
                slice = tail;
            }
            let key = (zone_id.to_string(), name);
            match action.as_str() {
                "UPSERT" => {
                    guard.rrsets.insert(key, MockRrset { ttl, values });
                }
                "DELETE" => {
                    guard.rrsets.remove(&key);
                }
                _ => {
                    return (
                        "400 Bad Request",
                        "<ErrorResponse><Error><Code>InvalidInput</Code><Message>unknown action</Message></Error></ErrorResponse>".into(),
                    );
                }
            }
            return (
                "200 OK",
                "<ChangeResourceRecordSetsResponse><ChangeInfo><Status>INSYNC</Status></ChangeInfo></ChangeResourceRecordSetsResponse>".into(),
            );
        }
    }

    (
        "404 Not Found",
        "<ErrorResponse><Error><Code>NotFound</Code><Message>unknown path</Message></Error></ErrorResponse>".into(),
    )
}

fn extract_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let (_, after) = xml.split_once(&open)?;
    let (inner, _) = after.split_once(&close)?;
    Some(inner.trim().to_string())
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn xml_unescape(input: &str) -> String {
    input
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = u8::from_str_radix(&input[i + 1..i + 3], 16)
        {
            out.push(hex);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn sample_zones() -> Vec<MockZone> {
    vec![
        MockZone {
            id: "ZPRIVATE1".into(),
            name: "api.example.com.".into(),
            private: true,
        },
        MockZone {
            id: "ZPARENT1".into(),
            name: "example.com.".into(),
            private: false,
        },
        MockZone {
            id: "ZDELEGATED1".into(),
            name: "sub.example.com.".into(),
            private: false,
        },
    ]
}

#[tokio::test]
async fn route53_paginates_skips_private_zones_and_redacts_sts_token() {
    let server = MockRoute53Server::start(sample_zones()).await;
    let mut options = Route53Options::default();
    options.api_base = server.api_base();
    let options = options
        .with_region(Some("us-east-1".into()))
        .with_session_token(Some("super-secret-sts-token".into()))
        .expect("valid session token");

    let debug_text = format!("{options:?}");
    assert!(
        !debug_text.contains("super-secret-sts-token"),
        "session token leaked in Route53Options Debug: {debug_text}"
    );
    assert!(debug_text.contains("<redacted>"), "{debug_text}");

    let provider = Route53Provider::with_options(
        "AKIAIOSFODNN7EXAMPLE".into(),
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
        options,
    )
    .expect("construct provider");

    // 🔎 `api.example.com` has only a private zone, so it must fall back to
    // the public parent `ZPARENT1`; `sub.example.com` must select `ZDELEGATED1`.
    let h_api = provider
        .upsert_txt("_acme-challenge.api.example.com", "proof-api", 60)
        .await
        .expect("publish apex/api proof");
    let h_sub = provider
        .upsert_txt("_acme-challenge.sub.example.com", "proof-sub", 60)
        .await
        .expect("publish delegated subzone proof");

    assert_eq!(
        server.txt_values("ZPARENT1", "_acme-challenge.api.example.com"),
        vec!["\"proof-api\""]
    );
    assert_eq!(
        server.txt_values("ZDELEGATED1", "_acme-challenge.sub.example.com"),
        vec!["\"proof-sub\""]
    );

    let reqs = server.recorded();
    assert!(
        reqs.iter().any(|r| r
            .headers
            .get("authorization")
            .is_some_and(|a| a.starts_with("AWS4-HMAC-SHA256 "))),
        "missing SigV4 authorization header"
    );
    assert!(
        reqs.iter().all(
            |r| r.headers.get("x-amz-security-token").map(String::as_str)
                == Some("super-secret-sts-token")
        ),
        "missing x-amz-security-token header"
    );

    provider.delete_txt(&h_api).await.expect("cleanup api");
    provider.delete_txt(&h_sub).await.expect("cleanup sub");
    assert!(
        server
            .txt_values("ZPARENT1", "_acme-challenge.api.example.com")
            .is_empty()
    );
    assert!(
        server
            .txt_values("ZDELEGATED1", "_acme-challenge.sub.example.com")
            .is_empty()
    );
}

#[tokio::test]
async fn route53_preserves_concurrent_apex_wildcard_and_foreign_txt_records() {
    let server = MockRoute53Server::start(sample_zones()).await;
    // 🌱 Pre-existing TXT record that Pingclair did not publish must survive
    // both apex/wildcard upserts and cleanups.
    server.seed_txt(
        "ZPARENT1",
        "_acme-challenge.example.com",
        120,
        vec!["\"foreign-verification=1\"".into()],
    );

    let mut options = Route53Options::default();
    options.api_base = server.api_base();
    let provider = Arc::new(
        Route53Provider::with_options(
            "AKIAIOSFODNN7EXAMPLE".into(),
            "secret-access-key".into(),
            options,
        )
        .expect("construct provider"),
    );

    let handler = Dns01Handler::new(
        Arc::clone(&provider) as Arc<dyn DnsProvider>,
        PropagationPolicy {
            delay: Duration::ZERO,
            timeout: Duration::from_secs(5),
            resolvers: Vec::new(),
            ttl_secs: 60,
        },
    );

    let apex = ChallengeResponse {
        challenge_type: ChallengeType::Dns01,
        domain: "example.com".into(),
        token: String::new(),
        key_authorization: "apex-proof".into(),
    };
    let wildcard = ChallengeResponse {
        challenge_type: ChallengeType::Dns01,
        domain: "*.example.com".into(),
        token: String::new(),
        key_authorization: "wildcard-proof".into(),
    };

    tokio::try_join!(handler.deploy(&apex), handler.deploy(&wildcard)).expect("concurrent deploy");
    // 🔁 Redeploying the same apex proof must stay idempotent.
    let dup = provider
        .upsert_txt("_acme-challenge.example.com", "apex-proof", 60)
        .await
        .expect("idempotent upsert");

    let values = server.txt_values("ZPARENT1", "_acme-challenge.example.com");
    assert_eq!(
        values.len(),
        3,
        "expected foreign + apex + wildcard: {values:?}"
    );
    assert!(values.contains(&"\"foreign-verification=1\"".to_string()));
    assert!(values.contains(&"\"apex-proof\"".to_string()));
    assert!(values.contains(&"\"wildcard-proof\"".to_string()));

    handler.cleanup(&apex).await.expect("cleanup apex");
    let after_apex = server.txt_values("ZPARENT1", "_acme-challenge.example.com");
    assert_eq!(after_apex.len(), 2, "{after_apex:?}");
    assert!(after_apex.contains(&"\"wildcard-proof\"".to_string()));
    assert!(after_apex.contains(&"\"foreign-verification=1\"".to_string()));

    handler.cleanup(&wildcard).await.expect("cleanup wildcard");
    assert_eq!(
        server.txt_values("ZPARENT1", "_acme-challenge.example.com"),
        vec!["\"foreign-verification=1\""]
    );
    provider
        .delete_txt(&dup)
        .await
        .expect("already cleaned handle stays no-op");
}

#[tokio::test]
async fn route53_hosted_zone_id_shortcut_error_retention_and_timeout() {
    let server = MockRoute53Server::start(sample_zones()).await;
    let mut options = Route53Options::default();
    options.api_base = server.api_base();
    let options = options
        .with_request_timeout(Some(Duration::from_millis(200)))
        .with_hosted_zone_id(Some("/hostedzone/ZPARENT1".into()))
        .with_zone(Some("example.com".into()));

    let provider = Route53Provider::with_options(
        "AKIAIOSFODNN7EXAMPLE".into(),
        "secret-access-key".into(),
        options,
    )
    .expect("construct provider");

    // 🚫 Mismatched `dns_zone` fails closed without hitting AWS APIs.
    let err = provider
        .upsert_txt("_acme-challenge.other.test", "val", 60)
        .await
        .expect_err("dns_zone mismatch must fail");
    assert!(matches!(err, DnsError::Config(_)), "{err:?}");
    assert!(server.recorded().is_empty());

    let handle = provider
        .upsert_txt("_acme-challenge.example.com", "keep-on-error", 60)
        .await
        .expect("publish via explicit hosted_zone_id");
    // 📌 Explicit `hosted_zone_id` skips `ListHostedZones`.
    assert!(
        server
            .recorded()
            .iter()
            .all(|r| r.target != "/2013-04-01/hostedzone"),
        "expected no ListHostedZones request"
    );

    server.set_mode(FaultMode::FailChanges);
    let fail = provider
        .delete_txt(&handle)
        .await
        .expect_err("XML ErrorResponse must propagate");
    assert!(
        fail.to_string().contains("mock rejected change batch"),
        "{fail}"
    );
    assert!(
        !fail.to_string().contains("secret-access-key"),
        "secret leaked: {fail}"
    );

    // 🧹 Handle stays retained across failed delete so retry succeeds once healthy.
    server.set_mode(FaultMode::Normal);
    provider.delete_txt(&handle).await.expect("retry cleanup");
    assert!(
        server
            .txt_values("ZPARENT1", "_acme-challenge.example.com")
            .is_empty()
    );

    // ⏱️ Unresponsive upstream hits `request_timeout` cleanly.
    server.set_mode(FaultMode::Silent);
    let timed_out = provider
        .upsert_txt("_acme-challenge.example.com", "timeout-val", 60)
        .await
        .expect_err("silent upstream must time out");
    assert!(matches!(timed_out, DnsError::Transport(_)), "{timed_out:?}");

    // 🛡️ Invalid `hosted_zone_id`, `region`, blank `session_token`, and control
    // characters are refused even via the direct Rust API.
    for invalid in [
        "../evil",
        "/hostedzone/",
        "/hostedzone//hostedzone/Z12345",
        "   ",
    ] {
        let mut bad_zone = Route53Options::default();
        bad_zone.api_base = server.api_base();
        let bad_zone = bad_zone.with_hosted_zone_id(Some(invalid.into()));
        assert!(
            matches!(
                Route53Provider::with_options("AKIA".into(), "sec".into(), bad_zone),
                Err(DnsError::Config(_))
            ),
            "invalid hosted_zone_id `{invalid}` must fail closed"
        );
    }
    for invalid in ["us/evil", "   "] {
        let mut bad_region = Route53Options::default();
        bad_region.api_base = server.api_base();
        let bad_region = bad_region.with_region(Some(invalid.into()));
        assert!(
            matches!(
                Route53Provider::with_options("AKIA".into(), "sec".into(), bad_region),
                Err(DnsError::Config(_))
            ),
            "invalid region `{invalid}` must fail closed"
        );
    }
    assert!(matches!(
        Route53Options::default().with_session_token(Some("   ".into())),
        Err(DnsError::Config(_))
    ));
    assert!(matches!(
        Route53Options::default().with_session_token(Some("tok\nen".into())),
        Err(DnsError::Config(_))
    ));
    assert!(matches!(
        Route53Provider::new("AKIA\r\nBAD".into(), "sec".into()),
        Err(DnsError::Config(_))
    ));
}
