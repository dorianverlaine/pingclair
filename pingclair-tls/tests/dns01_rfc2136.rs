// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔁 Loopback authoritative RFC 2136 + TSIG tests.
//!
//! 📌 Stands up a real dual UDP + TCP DNS server speaking RFC 1035 SOA queries,
//! RFC 2136 `UPDATE`, and RFC 8945 TSIG HMAC verification/signing so the wire
//! codec, delegated zone discovery, concurrent TXT isolation, truncation
//! fallback, and fail-closed verification are exercised end to end.

use base64::Engine;
use hickory_proto::op::{Message, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{SOA, tsig::TsigAlgorithm};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, TSigResponseContext, TSigner};
use parking_lot::Mutex;
use pingclair_tls::acme::{ChallengeHandler, ChallengeResponse, ChallengeType};
use pingclair_tls::dns01::rfc2136::{Rfc2136Options, Rfc2136Provider, Rfc2136Transport};
use pingclair_tls::dns01::{Dns01Handler, DnsError, DnsProvider, PropagationPolicy};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

#[derive(Clone, Copy)]
enum FaultMode {
    Normal,
    TruncateUdpUpdates,
    RejectUpdateRefused,
    UnsignedResponse,
    BadKeyResponse,
    StaleTimestampResponse,
    DropUpdates,
}

struct MockDnsServer {
    addr: SocketAddr,
    state: Arc<Mutex<ServerState>>,
    tasks: Vec<JoinHandle<()>>,
}

struct ServerState {
    zones: BTreeSet<String>,
    txt_records: BTreeMap<String, Vec<String>>,
    soa_queries: Vec<String>,
    udp_updates: usize,
    tcp_updates: usize,
    signer: TSigner,
    mode: FaultMode,
}

impl Drop for MockDnsServer {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl MockDnsServer {
    async fn start(zones: &[&str], alg: TsigAlgorithm, key: &[u8], key_name: &str) -> Self {
        let (udp, tcp, addr) = {
            // 🔁 Linux's TCP and UDP ephemeral port tables are independent, so a
            // free UDP port may already be held in TCP by a concurrent test or
            // TIME_WAIT socket. Bind TCP first and retry until UDP matches,
            // mirroring `reserve_loopback_listener` in `pingclair/tests/integration.rs`.
            let mut bound = None;
            for _ in 0..64 {
                let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                    .await
                    .expect("bind loopback TCP");
                let addr = tcp.local_addr().expect("TCP local addr");
                if let Ok(udp) = UdpSocket::bind(addr).await {
                    bound = Some((udp, tcp, addr));
                    break;
                }
            }
            bound.expect("no loopback port was free on both TCP and UDP after 64 attempts")
        };

        let signer = TSigner::new(
            key.to_vec(),
            alg,
            Name::from_ascii(key_name).expect("key name"),
            300,
        )
        .expect("build test TSIG signer");

        let state = Arc::new(Mutex::new(ServerState {
            zones: zones.iter().map(|z| (*z).to_string()).collect(),
            txt_records: BTreeMap::new(),
            soa_queries: Vec::new(),
            udp_updates: 0,
            tcp_updates: 0,
            signer,
            mode: FaultMode::Normal,
        }));

        let udp_state = Arc::clone(&state);
        let udp_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((len, peer)) = udp.recv_from(&mut buf).await {
                if let Some(reply) = handle_packet(&udp_state, &buf[..len], false) {
                    let _ = udp.send_to(&reply, peer).await;
                }
            }
        });

        let tcp_state = Arc::clone(&state);
        let tcp_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                let state_ref = Arc::clone(&tcp_state);
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 2];
                    if stream.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let msg_len = u16::from_be_bytes(len_buf) as usize;
                    let mut req = vec![0u8; msg_len];
                    if stream.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    if let Some(reply) = handle_packet(&state_ref, &req, true) {
                        let out_len = (reply.len() as u16).to_be_bytes();
                        let _ = stream.write_all(&out_len).await;
                        let _ = stream.write_all(&reply).await;
                    }
                });
            }
        });

        Self {
            addr,
            state,
            tasks: vec![udp_task, tcp_task],
        }
    }
}

fn handle_packet(state: &Arc<Mutex<ServerState>>, packet: &[u8], is_tcp: bool) -> Option<Vec<u8>> {
    let request = Message::from_vec(packet).ok()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut guard = state.lock();
    if request.op_code == OpCode::Query {
        let mut resp = Message::response(request.id, OpCode::Query);
        resp.metadata.authoritative = true;
        if let Some(query) = request.queries.first() {
            resp.add_query(query.clone());
            let qname = query
                .name()
                .to_ascii()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            guard.soa_queries.push(qname.clone());
            if query.query_type() == RecordType::SOA && guard.zones.contains(&qname) {
                let owner = Name::from_ascii(format!("{qname}.")).unwrap();
                let mname = Name::from_ascii(format!("ns1.{qname}.")).unwrap();
                let rname = Name::from_ascii(format!("hostmaster.{qname}.")).unwrap();
                let soa = RData::SOA(SOA::new(mname, rname, 1, 3600, 600, 86_400, 60));
                resp.add_answer(Record::from_rdata(owner, 300, soa));
                resp.metadata.response_code = ResponseCode::NoError;
            } else {
                resp.metadata.response_code = ResponseCode::NXDomain;
            }
        }
        return resp.to_vec().ok();
    }

    if request.op_code != OpCode::Update {
        return None;
    }

    if is_tcp {
        guard.tcp_updates += 1;
    } else {
        guard.udp_updates += 1;
    }

    match guard.mode {
        FaultMode::DropUpdates => return None,
        FaultMode::TruncateUdpUpdates if !is_tcp => {
            let mut resp = Message::response(request.id, OpCode::Update);
            resp.metadata.truncation = true;
            resp.metadata.response_code = ResponseCode::NoError;
            return resp.to_vec().ok();
        }
        _ => {}
    }

    let signer = guard.signer.clone();
    let verified_mac = signer.verify_message_byte(packet, None, true);

    let mut resp = Message::response(request.id, OpCode::Update);
    let request_mac = match verified_mac {
        Ok((mac, _, _)) => mac,
        Err(_) => {
            resp.metadata.response_code = ResponseCode::NotAuth;
            if let Ok(raw) = resp.to_vec()
                && let Ok(tsig) =
                    TSigResponseContext::bad_signature(request.id, now, signer).sign(&raw)
            {
                let mut signed = resp;
                signed.set_signature(tsig);
                return signed.to_vec().ok();
            }
            return resp.to_vec().ok();
        }
    };

    if matches!(guard.mode, FaultMode::RejectUpdateRefused) {
        resp.metadata.response_code = ResponseCode::Refused;
    } else {
        let zone = request
            .queries
            .first()
            .map(|q| {
                q.name()
                    .to_ascii()
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
            })
            .unwrap_or_default();
        if !guard.zones.contains(&zone) {
            resp.metadata.response_code = ResponseCode::NotAuth;
        } else {
            for rr in &request.authorities {
                let owner = rr
                    .name
                    .to_ascii()
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if let RData::TXT(txt) = &rr.data {
                    let joined: Vec<u8> = txt
                        .txt_data
                        .iter()
                        .flat_map(|chunk| chunk.iter().copied())
                        .collect();
                    let text = String::from_utf8_lossy(&joined).into_owned();
                    match rr.dns_class {
                        DNSClass::IN => {
                            let entry = guard.txt_records.entry(owner).or_default();
                            if !entry.contains(&text) {
                                entry.push(text);
                            }
                        }
                        DNSClass::NONE => {
                            if let Some(entry) = guard.txt_records.get_mut(&owner) {
                                entry.retain(|existing| existing != &text);
                            }
                        }
                        _ => {}
                    }
                }
            }
            resp.metadata.response_code = ResponseCode::NoError;
        }
    }

    if matches!(guard.mode, FaultMode::UnsignedResponse) {
        return resp.to_vec().ok();
    }
    if matches!(guard.mode, FaultMode::BadKeyResponse) {
        resp.metadata.response_code = ResponseCode::NotAuth;
        let raw = resp.to_vec().ok()?;
        let tsig_rr = TSigResponseContext::unknown_key(
            request.id,
            now,
            Name::from_ascii("unknown-key.example.net.").ok()?,
        )
        .sign(&raw)
        .ok()?;
        resp.set_signature(tsig_rr);
        return resp.to_vec().ok();
    }

    let sign_time = if matches!(guard.mode, FaultMode::StaleTimestampResponse) {
        now.saturating_sub(600)
    } else {
        now
    };
    let raw = resp.to_vec().ok()?;
    let tsig_rr = TSigResponseContext::new(request.id, sign_time, signer, request_mac, None)
        .sign(&raw)
        .ok()?;
    resp.set_signature(tsig_rr);
    resp.to_vec().ok()
}

#[tokio::test]
async fn rfc2136_discovers_delegated_zone_and_isolates_concurrent_apex_and_wildcard() {
    let key = b"super-secret-tsig-hmac-key-012345";
    let key_b64 = base64::engine::general_purpose::STANDARD.encode(key);
    let server = MockDnsServer::start(
        &["example.co.uk", "api.example.co.uk"],
        TsigAlgorithm::HmacSha256,
        key,
        "acme-key.example.co.uk.",
    )
    .await;

    // 🌱 Seed an unrelated existing TXT record at the apex challenge name to
    // verify RFC 2136 add/delete preserves third-party records.
    server.state.lock().txt_records.insert(
        "_acme-challenge.api.example.co.uk".into(),
        vec!["foreign-txt-keep".into()],
    );

    let provider = Arc::new(
        Rfc2136Provider::new(
            &server.addr.to_string(),
            "acme-key.example.co.uk",
            "hmac-sha256",
            &key_b64,
        )
        .expect("build Rfc2136Provider"),
    );

    let handler = Dns01Handler::new(
        provider,
        PropagationPolicy {
            delay: Duration::ZERO,
            timeout: Duration::from_secs(5),
            resolvers: Vec::new(),
            ttl_secs: 60,
        },
    );

    let apex = ChallengeResponse {
        challenge_type: ChallengeType::Dns01,
        domain: "api.example.co.uk".into(),
        token: String::new(),
        key_authorization: "apex_digest_alpha".into(),
    };
    let wildcard = ChallengeResponse {
        challenge_type: ChallengeType::Dns01,
        domain: "*.api.example.co.uk".into(),
        token: String::new(),
        key_authorization: "wild_digest_beta".into(),
    };

    handler.deploy(&apex).await.expect("deploy apex");
    handler.deploy(&wildcard).await.expect("deploy wildcard");

    {
        let guard = server.state.lock();
        // 🧭 Delegated subzone `api.example.co.uk` wins over parent `example.co.uk`,
        // and the second update uses the cached zone without re-querying SOA.
        assert_eq!(
            guard.soa_queries,
            vec![
                "_acme-challenge.api.example.co.uk".to_string(),
                "api.example.co.uk".to_string()
            ]
        );
        let values = &guard.txt_records["_acme-challenge.api.example.co.uk"];
        assert!(values.contains(&"foreign-txt-keep".into()));
        assert!(values.contains(&"apex_digest_alpha".into()));
        assert!(values.contains(&"wild_digest_beta".into()));
    }

    handler.cleanup(&apex).await.expect("cleanup apex");
    {
        let guard = server.state.lock();
        let values = &guard.txt_records["_acme-challenge.api.example.co.uk"];
        assert!(!values.contains(&"apex_digest_alpha".into()));
        assert!(values.contains(&"wild_digest_beta".into()));
        assert!(values.contains(&"foreign-txt-keep".into()));
    }

    handler.cleanup(&wildcard).await.expect("cleanup wildcard");
    {
        let guard = server.state.lock();
        assert_eq!(
            guard.txt_records["_acme-challenge.api.example.co.uk"],
            vec!["foreign-txt-keep".to_string()]
        );
    }
}

#[tokio::test]
async fn rfc2136_supports_sha512_tcp_and_udp_truncation_fallback() {
    let key = b"another-tsig-hmac-sha512-secret-key-bytes";
    let key_b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(key);
    let server = MockDnsServer::start(
        &["example.org"],
        TsigAlgorithm::HmacSha512,
        key,
        "key512.example.org.",
    )
    .await;

    server.state.lock().mode = FaultMode::TruncateUdpUpdates;

    // 🔄 Default UDP mode retries automatically over TCP on `TC=1`, and
    // explicit `dns_zone` skips SOA discovery.
    let udp_provider = Rfc2136Provider::with_options(
        &server.addr.to_string(),
        "key512.example.org",
        "hmac-sha512",
        &key_b64,
        Rfc2136Options::default().with_zone(Some("Example.ORG.".into())),
    )
    .expect("build sha512 provider");

    let handle = udp_provider
        .upsert_txt("_acme-challenge.example.org", "digest_sha512", 120)
        .await
        .expect("UDP TC=1 fallback over TCP succeeds");
    // 🔁 Duplicate upsert reuses the deployed handle without sending a second update.
    let duplicate = udp_provider
        .upsert_txt("_acme-challenge.example.org", "digest_sha512", 120)
        .await
        .expect("duplicate upsert succeeds idempotently");
    assert_eq!(handle, duplicate);
    {
        let guard = server.state.lock();
        assert!(
            guard.soa_queries.is_empty(),
            "dns_zone must skip SOA queries"
        );
        assert_eq!(guard.udp_updates, 1);
        assert_eq!(guard.tcp_updates, 1);
    }

    // 🔌 Explicit TCP mode talks TCP directly without sending UDP first.
    let tcp_provider = Rfc2136Provider::with_options(
        &server.addr.to_string(),
        "key512.example.org",
        "hmac-sha512",
        &key_b64,
        Rfc2136Options::default()
            .with_zone(Some("example.org".into()))
            .with_transport(Rfc2136Transport::Tcp),
    )
    .expect("build TCP provider");
    let handle2 = tcp_provider
        .upsert_txt("_acme-challenge.example.org", "digest_tcp_only", 60)
        .await
        .expect("TCP direct upsert succeeds");
    assert_eq!(server.state.lock().udp_updates, 1);
    assert_eq!(server.state.lock().tcp_updates, 2);

    udp_provider.delete_txt(&handle).await.expect("delete 1");
    udp_provider
        .delete_txt(&handle)
        .await
        .expect("repeated delete is a no-op");
    tcp_provider.delete_txt(&handle2).await.expect("delete 2");
}

#[tokio::test]
async fn rfc2136_fails_closed_on_bad_key_unsigned_reply_refused_and_timeout() {
    let server_key = b"authoritative-server-tsig-key-material";
    let wrong_key_b64 = base64::engine::general_purpose::STANDARD.encode(b"wrong-key-material");
    let right_key_b64 = base64::engine::general_purpose::STANDARD.encode(server_key);
    let server = MockDnsServer::start(
        &["example.net"],
        TsigAlgorithm::HmacSha384,
        server_key,
        "key384.example.net.",
    )
    .await;

    // 🔐 1. Wrong TSIG secret must fail closed.
    let bad_key_provider = Rfc2136Provider::with_options(
        &server.addr.to_string(),
        "key384.example.net",
        "hmac-sha384",
        &wrong_key_b64,
        Rfc2136Options::default()
            .with_zone(Some("example.net".into()))
            .with_request_timeout(Some(Duration::from_secs(2))),
    )
    .expect("provider builds");
    let err = bad_key_provider
        .upsert_txt("_acme-challenge.example.net", "tok", 60)
        .await
        .expect_err("wrong TSIG secret must fail");
    assert!(matches!(err, DnsError::Api(_)), "{err:?}");

    // 🚫 2. Server claiming NoError without a TSIG MAC must be rejected.
    let good_provider = Rfc2136Provider::with_options(
        &server.addr.to_string(),
        "key384.example.net",
        "hmac-sha384",
        &right_key_b64,
        Rfc2136Options::default()
            .with_zone(Some("example.net".into()))
            .with_request_timeout(Some(Duration::from_millis(150))),
    )
    .expect("good provider");

    server.state.lock().mode = FaultMode::UnsignedResponse;
    let err = good_provider
        .upsert_txt("_acme-challenge.example.net", "tok", 60)
        .await
        .expect_err("unsigned NoError response must fail TSIG check");
    assert!(matches!(err, DnsError::Api(_)), "{err:?}");

    // 🚫 3. Unknown key (BadKey) and stale response timestamp fail TSIG verification.
    server.state.lock().mode = FaultMode::BadKeyResponse;
    let err = good_provider
        .upsert_txt("_acme-challenge.example.net", "tok", 60)
        .await
        .expect_err("BadKey response must fail");
    assert!(matches!(err, DnsError::Api(_)), "{err:?}");

    server.state.lock().mode = FaultMode::StaleTimestampResponse;
    let err = good_provider
        .upsert_txt("_acme-challenge.example.net", "tok", 60)
        .await
        .expect_err("stale TSIG timestamp outside fudge window must fail");
    assert!(matches!(err, DnsError::Api(_)), "{err:?}");

    // 🚫 4. Mismatched `dns_zone` fails with DnsError::Config before updating.
    let mismatch_provider = Rfc2136Provider::with_options(
        &server.addr.to_string(),
        "key384.example.net",
        "hmac-sha384",
        &right_key_b64,
        Rfc2136Options::default().with_zone(Some("other-zone.net".into())),
    )
    .expect("provider builds");
    let err = mismatch_provider
        .upsert_txt("_acme-challenge.example.net", "tok", 60)
        .await
        .expect_err("mismatched dns_zone must be refused");
    assert!(matches!(err, DnsError::Config(_)), "{err:?}");

    // 🚫 5. Signed REFUSED RCODE fails cleanly with DnsError::Api.
    server.state.lock().mode = FaultMode::RejectUpdateRefused;
    let err = good_provider
        .upsert_txt("_acme-challenge.example.net", "tok", 60)
        .await
        .expect_err("REFUSED must fail");
    assert!(matches!(err, DnsError::Api(_)), "{err:?}");
    assert!(err.to_string().contains("Refused"), "{err}");

    // ⏱️ 6. Dropped packets time out cleanly with DnsError::Transport.
    server.state.lock().mode = FaultMode::DropUpdates;
    let err = good_provider
        .upsert_txt("_acme-challenge.example.net", "tok", 60)
        .await
        .expect_err("silent server must time out");
    assert!(matches!(err, DnsError::Transport(_)), "{err:?}");
}
