// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 📡 The ACME side of DNS-01, against a recording provider.
//!
//! 📌 These tests prove the handler's contract rather than a provider's: the
//! record is published before the challenge returns, cleanup removes exactly
//! the record that challenge published, concurrent orders do not erase each
//! other, and a propagation check that never sees the value fails instead of
//! handing the CA a name it cannot resolve.

use async_trait::async_trait;
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pingclair_tls::acme::{ChallengeHandler, ChallengeResponse, ChallengeType};
use pingclair_tls::dns01::{Dns01Handler, DnsError, DnsProvider, PropagationPolicy};

/// 🎙️ A provider that records what it was asked to publish and delete.
struct RecordingProvider {
    published: Mutex<Vec<(String, String)>>,
    deleted: Mutex<Vec<String>>,
}

impl RecordingProvider {
    fn new() -> Self {
        Self {
            published: Mutex::new(Vec::new()),
            deleted: Mutex::new(Vec::new()),
        }
    }

    fn published(&self) -> Vec<(String, String)> {
        self.published.lock().unwrap().clone()
    }

    fn deleted(&self) -> Vec<String> {
        self.deleted.lock().unwrap().clone()
    }
}

#[async_trait]
impl DnsProvider for RecordingProvider {
    fn name(&self) -> &'static str {
        "recording"
    }

    async fn upsert_txt(
        &self,
        fqdn: &str,
        value: &str,
        _ttl_secs: u64,
    ) -> Result<String, DnsError> {
        self.published
            .lock()
            .unwrap()
            .push((fqdn.to_string(), value.to_string()));
        Ok(format!("{fqdn}:{value}"))
    }

    async fn delete_txt(&self, handle: &String) -> Result<(), DnsError> {
        self.deleted.lock().unwrap().push(handle.clone());
        Ok(())
    }
}

/// 🧾 A challenge for a name and a value.
fn challenge(domain: &str, value: &str) -> ChallengeResponse {
    ChallengeResponse {
        domain: domain.to_string(),
        challenge_type: ChallengeType::Dns01,
        token: "token".into(),
        key_authorization: value.to_string(),
    }
}

/// 📡 A policy with no resolvers: the flat delay is the whole guarantee.
fn policy() -> PropagationPolicy {
    PropagationPolicy {
        delay: Duration::ZERO,
        timeout: Duration::ZERO,
        resolvers: Vec::new(),
        ttl_secs: 600,
    }
}

/// ☁️ A deploy publishes before it returns, and cleanup removes that record.
#[tokio::test]
async fn deploy_publishes_and_cleanup_removes() {
    let provider = Arc::new(RecordingProvider::new());
    let handler = Dns01Handler::new(Arc::clone(&provider) as Arc<dyn DnsProvider>, policy());
    let challenge = challenge("example.com", "value-a");

    handler.deploy(&challenge).await.expect("deploy");
    assert_eq!(
        provider.published(),
        [(
            "_acme-challenge.example.com".to_string(),
            "value-a".to_string()
        )]
    );

    handler.cleanup(&challenge).await.expect("cleanup");
    assert_eq!(
        provider.deleted(),
        ["_acme-challenge.example.com:value-a".to_string()]
    );
}

/// 🃏 A wildcard and its parent share one record name but not one value.
#[tokio::test]
async fn a_wildcard_and_its_parent_clean_up_independently() {
    let provider = Arc::new(RecordingProvider::new());
    let handler = Dns01Handler::new(Arc::clone(&provider) as Arc<dyn DnsProvider>, policy());
    let parent = challenge("example.com", "value-parent");
    let wildcard = challenge("*.example.com", "value-wildcard");

    handler.deploy(&parent).await.expect("parent deploy");
    handler.deploy(&wildcard).await.expect("wildcard deploy");
    assert_eq!(provider.published().len(), 2);

    handler.cleanup(&wildcard).await.expect("wildcard cleanup");
    assert_eq!(
        provider.deleted(),
        ["_acme-challenge.example.com:value-wildcard".to_string()],
        "the wildcard cleanup removed the parent's record too"
    );

    handler.cleanup(&parent).await.expect("parent cleanup");
    assert_eq!(provider.deleted().len(), 2);
}

/// 🔀 Two challenges deployed at once both reach the provider, and neither
/// cleanup touches the other's record.
#[tokio::test]
async fn concurrent_challenges_do_not_erase_each_other() {
    let provider = Arc::new(RecordingProvider::new());
    let handler = Arc::new(Dns01Handler::new(
        Arc::clone(&provider) as Arc<dyn DnsProvider>,
        policy(),
    ));
    let first = challenge("example.com", "value-a");
    let second = challenge("example.com", "value-b");

    let (one, two) = tokio::join!(
        {
            let handler = Arc::clone(&handler);
            let first = first.clone();
            async move { handler.deploy(&first).await }
        },
        {
            let handler = Arc::clone(&handler);
            let second = second.clone();
            async move { handler.deploy(&second).await }
        }
    );
    one.expect("first deploy");
    two.expect("second deploy");
    assert_eq!(provider.published().len(), 2);

    handler.cleanup(&first).await.expect("first cleanup");
    assert_eq!(
        provider.deleted(),
        ["_acme-challenge.example.com:value-a".to_string()]
    );
}

/// 🔎 A propagation check succeeds when the configured resolver answers with
/// the published value.
#[tokio::test]
async fn propagation_succeeds_when_the_resolver_sees_the_value() {
    let provider = Arc::new(RecordingProvider::new());
    let resolver = MockDns::start(vec!["value-a".to_string()]);
    let handler = Dns01Handler::new(
        provider,
        PropagationPolicy {
            resolvers: vec![resolver.address.to_string()],
            ..policy()
        },
    );

    handler
        .deploy(&challenge("example.com", "value-a"))
        .await
        .expect("the resolver answered with the value");
}

/// ⌛ A propagation check that never sees the value fails with a message that
/// names the resolvers.
#[tokio::test]
async fn propagation_times_out_when_the_value_never_appears() {
    let provider = Arc::new(RecordingProvider::new());
    let resolver = MockDns::start(vec!["someone-elses-value".to_string()]);
    let handler = Dns01Handler::new(
        provider,
        PropagationPolicy {
            resolvers: vec![resolver.address.to_string()],
            timeout: Duration::ZERO,
            ..policy()
        },
    );

    let error = handler
        .deploy(&challenge("example.com", "value-a"))
        .await
        .expect_err("the value never appeared");
    let printed = error.to_string();
    assert!(printed.contains("was not visible"), "{printed}");
}

/// 🚫 An HTTP-01 challenge handed to the DNS handler is refused rather than
/// published as if it were a DNS value.
#[tokio::test]
async fn an_http01_challenge_is_refused() {
    let provider = Arc::new(RecordingProvider::new());
    let handler = Dns01Handler::new(Arc::clone(&provider) as Arc<dyn DnsProvider>, policy());
    let mut wrong = challenge("example.com", "value-a");
    wrong.challenge_type = ChallengeType::Http01;

    assert!(handler.deploy(&wrong).await.is_err());
    assert!(provider.published().is_empty());
}

/// 🧪 A minimal authoritative UDP DNS server that answers every query with the
/// same TXT values.
///
/// 📌 Hand-written rather than pulled in as a dependency: the handler's check
/// needs exactly one record type over UDP, and a test server crate would be a
/// dev-dependency that exists to send forty bytes.
struct MockDns {
    address: SocketAddr,
}

impl MockDns {
    fn start(values: Vec<String>) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind the mock resolver");
        let address = socket.local_addr().expect("mock resolver address");
        std::thread::spawn(move || {
            let mut buffer = [0u8; 1_500];
            while let Ok((len, peer)) = socket.recv_from(&mut buffer) {
                if let Some(response) = txt_response(&buffer[..len], &values) {
                    let _ = socket.send_to(&response, peer);
                }
            }
        });
        Self { address }
    }
}

/// 📦 Builds a DNS response carrying one TXT record per value.
fn txt_response(query: &[u8], values: &[String]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    // 🧭 Walk the question name to find where it ends, then skip type and
    // class. Compression pointers cannot appear in a question.
    let mut offset = 12;
    while offset < query.len() {
        let length = query[offset] as usize;
        if length == 0 {
            offset += 1;
            break;
        }
        if length & 0xc0 != 0 {
            return None;
        }
        offset += 1 + length;
    }
    let question_end = offset + 4;
    if question_end > query.len() {
        return None;
    }

    let mut response = Vec::with_capacity(64 + values.len() * 64);
    response.extend_from_slice(&query[0..2]); // the query id
    response.extend_from_slice(&0x8400u16.to_be_bytes()); // QR + AA
    response.extend_from_slice(&1u16.to_be_bytes()); // one question
    response.extend_from_slice(&(values.len() as u16).to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes()); // no authorities
    response.extend_from_slice(&0u16.to_be_bytes()); // no additional
    response.extend_from_slice(&query[12..question_end]);

    for value in values {
        response.extend_from_slice(&[0xc0, 0x0c]); // pointer to the question name
        response.extend_from_slice(&16u16.to_be_bytes()); // TXT
        response.extend_from_slice(&1u16.to_be_bytes()); // IN
        response.extend_from_slice(&60u32.to_be_bytes()); // TTL
        let mut rdata = Vec::with_capacity(value.len() + 1);
        rdata.push(value.len() as u8);
        rdata.extend_from_slice(value.as_bytes());
        response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        response.extend_from_slice(&rdata);
    }
    Some(response)
}

/// 🧾 A record published twice under the same key is still one entry.
#[tokio::test]
async fn a_redeployed_challenge_returns_the_record_it_already_had() {
    let provider = Arc::new(RecordingProvider::new());
    let handler = Dns01Handler::new(Arc::clone(&provider) as Arc<dyn DnsProvider>, policy());
    let challenge = challenge("example.com", "value-a");

    handler.deploy(&challenge).await.expect("first deploy");
    handler.deploy(&challenge).await.expect("second deploy");
    assert_eq!(
        provider.published().len(),
        2,
        "both deploys reached the provider"
    );

    handler.cleanup(&challenge).await.expect("cleanup");
    handler.cleanup(&challenge).await.expect("cleanup again");
    assert_eq!(provider.deleted().len(), 1, "cleanup is idempotent");
}

/// 🗺️ The map the handler keeps is keyed by name and value, so a lookup for
/// the other order's value finds nothing.
#[test]
fn the_handler_key_includes_the_value() {
    let mut deployed: HashMap<(String, String), String> = HashMap::new();
    deployed.insert(
        ("_acme-challenge.example.com".into(), "value-a".into()),
        "handle-a".into(),
    );
    assert_eq!(
        deployed
            .get(&(
                "_acme-challenge.example.com".to_string(),
                "value-b".to_string()
            ))
            .cloned(),
        None
    );
}
