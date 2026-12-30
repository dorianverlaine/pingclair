// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔁 Dynamic DNS-01 updates over RFC 2136, updated by RFC 3007 and RFC
//! 4033–4035, and authenticated with RFC 8945 TSIG.
//!
//! Self-hosted authoritative DNS servers (BIND 9, Knot DNS, PowerDNS, CoreDNS)
//! accept `UPDATE` transactions authenticated with a shared TSIG HMAC secret,
//! avoiding per-vendor HTTP integrations:
//!
//! - 🔐 **RFC 3007 / RFC 8945 (TSIG)**: secures RFC 2136 updates with a keyed
//!   HMAC (`hmac-sha256`, `hmac-sha384`, `hmac-sha512`) and verifies the
//!   server's signed response MAC and timestamp window fail-closed.
//! - 🛡️ **RFC 4033–4035 (DNSSEC)**: repurposes two reserved header bits into
//!   `AD`/`CD` (initialized to `0` on outgoing `UPDATE`s, preserved when
//!   verifying signed server replies), while the authoritative server updates
//!   `RRSIG`/`NSEC`/`NSEC3` and the zone `SOA` serial on commit; larger
//!   DNSSEC-signed SOA responses transparently fall back from UDP `TC=1` to TCP.
//!
//! ➕ Updates append via `DNSClass::IN` and clean up via `DNSClass::NONE`
//! matching the specific TXT RDATA, so concurrent apex and wildcard challenges
//! sharing `_acme-challenge.<domain>` never erase each other or existing TXT
//! records.

use super::clock::now_unix_seconds;
use super::credentials::Credential;
use super::http::REQUEST_TIMEOUT;
use super::locks::KeyLocks;
use super::record::{candidate_zones, canonical_name, relative_name};
use super::{DnsError, DnsProvider, RecordHandle};
use async_trait::async_trait;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, TSigner};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[path = "rfc2136_wire.rs"]
mod wire;

pub use wire::Rfc2136Transport;
use wire::{
    ServerEndpoint, decode_tsig_key, exchange_message, fqdn_name, next_message_id,
    parse_tsig_algorithm, txt_rdata,
};

/// 🕰️ Maximum clock skew tolerated by RFC 8945 TSIG signatures (5 minutes).
const TSIG_FUDGE_SECS: u16 = 300;

/// 🔁 Optional settings for [`Rfc2136Provider`].
#[derive(Debug, Clone)]
pub struct Rfc2136Options {
    /// 🔌 Whether to use UDP (with TCP fallback on truncation) or TCP only.
    pub transport: Rfc2136Transport,
    /// 🏢 Explicit authoritative zone when SOA discovery should be skipped.
    pub zone: Option<String>,
    /// ⏱️ Per-exchange deadline covering UDP/TCP queries and updates.
    pub request_timeout: Duration,
}

impl Default for Rfc2136Options {
    fn default() -> Self {
        Self {
            transport: Rfc2136Transport::Udp,
            zone: None,
            request_timeout: REQUEST_TIMEOUT,
        }
    }
}

impl Rfc2136Options {
    /// 🔌 Sets UDP vs TCP transport.
    pub fn with_transport(mut self, transport: Rfc2136Transport) -> Self {
        self.transport = transport;
        self
    }

    /// 🏢 Sets an explicit zone instead of discovering it via SOA queries.
    pub fn with_zone(mut self, zone: Option<String>) -> Self {
        self.zone = zone;
        self
    }

    /// ⏱️ Overrides the per-request deadline when `dns_request_timeout` is set.
    pub fn with_request_timeout(mut self, timeout: Option<Duration>) -> Self {
        if let Some(timeout) = timeout {
            self.request_timeout = timeout;
        }
        self
    }
}

/// 🧾 What an active RFC 2136 deployment needs to delete only its own TXT value.
struct DeployedTxt {
    zone: String,
    fqdn: String,
    value: String,
}

/// 🔁 A [`DnsProvider`] that publishes and removes TXT records via TSIG-signed
/// RFC 2136 `UPDATE` transactions.
pub struct Rfc2136Provider {
    endpoint: ServerEndpoint,
    transport: Rfc2136Transport,
    signer: TSigner,
    zone_override: Option<String>,
    request_timeout: Duration,
    /// 🔐 Retained solely to ensure configuration validation enforces non-empty
    /// secrets while `Debug` formatting never exposes the Base64 key material.
    _key_guard: Credential,
    zone_cache: RwLock<HashMap<String, String>>,
    locks: KeyLocks,
    deployments: RwLock<HashMap<RecordHandle, DeployedTxt>>,
    by_challenge: RwLock<HashMap<(String, String), RecordHandle>>,
    next_id: AtomicU64,
}

impl Rfc2136Provider {
    /// 🔁 Constructs an RFC 2136 provider with default options.
    pub fn new(
        server: &str,
        key_name: &str,
        key_alg: &str,
        key_b64: &str,
    ) -> Result<Self, DnsError> {
        Self::with_options(
            server,
            key_name,
            key_alg,
            key_b64,
            Rfc2136Options::default(),
        )
    }

    /// 🔁 Constructs an RFC 2136 provider from validated configuration options.
    pub fn with_options(
        server: &str,
        key_name: &str,
        key_alg: &str,
        key_b64: &str,
        options: Rfc2136Options,
    ) -> Result<Self, DnsError> {
        let endpoint = ServerEndpoint::parse(server)?;
        let key_canonical = canonical_name(key_name)?;
        let signer_name = fqdn_name(&key_canonical)?;
        let algorithm = parse_tsig_algorithm(key_alg)?;
        let key_guard = Credential::checked(
            key_b64.to_string(),
            "TSIG key",
            "dns rfc2136 { server …; key_name …; key_alg …; key … }",
        )?;
        let key_bytes = decode_tsig_key(key_guard.expose())?;
        let signer = TSigner::new(key_bytes, algorithm, signer_name, TSIG_FUDGE_SECS)
            .map_err(|error| DnsError::Config(format!("invalid TSIG configuration: {error}")))?;

        let zone_override = options.zone.as_deref().map(canonical_name).transpose()?;
        if options.request_timeout.is_zero() {
            return Err(DnsError::Config(
                "dns rfc2136 `request_timeout` cannot be zero".into(),
            ));
        }

        Ok(Self {
            endpoint,
            transport: options.transport,
            signer,
            zone_override,
            request_timeout: options.request_timeout,
            _key_guard: key_guard,
            zone_cache: RwLock::new(HashMap::new()),
            locks: KeyLocks::default(),
            deployments: RwLock::new(HashMap::new()),
            by_challenge: RwLock::new(HashMap::new()),
            next_id: AtomicU64::new(1),
        })
    }

    /// 🏢 Resolves the authoritative zone for `fqdn` from `dns_zone`, the zone
    /// cache, or longest-first SOA queries.
    async fn zone_for(&self, fqdn: &str) -> Result<String, DnsError> {
        if let Some(zone) = &self.zone_override {
            if relative_name(fqdn, zone).is_none() {
                return Err(DnsError::Config(format!(
                    "configured `dns_zone` `{zone}` does not cover `{fqdn}`"
                )));
            }
            return Ok(zone.clone());
        }
        if let Some(cached) = self.zone_cache.read().get(fqdn).cloned() {
            return Ok(cached);
        }

        let candidates = candidate_zones(fqdn);
        let mut saw_refusal = false;
        for candidate in &candidates {
            let candidate_name = fqdn_name(candidate)?;
            let id = next_message_id()?;
            let mut query = Message::new(id, MessageType::Query, OpCode::Query);
            query.metadata.recursion_desired = false;
            let mut question = Query::query(candidate_name, RecordType::SOA);
            question.set_query_class(DNSClass::IN);
            query.add_query(question);

            let bytes = query.to_vec().map_err(|error| {
                DnsError::Config(format!("failed to encode SOA query: {error}"))
            })?;
            let resp_bytes = exchange_message(
                &self.endpoint,
                self.transport,
                id,
                &bytes,
                self.request_timeout,
            )
            .await?;
            let response = Message::from_vec(&resp_bytes).map_err(|error| {
                DnsError::Api(format!("malformed SOA response for `{candidate}`: {error}"))
            })?;

            if matches!(
                response.response_code,
                ResponseCode::Refused | ResponseCode::NotAuth
            ) {
                saw_refusal = true;
                continue;
            }

            // 🎯 Prefer an exact SOA answer for `candidate` (supporting delegated
            // subzones), then accept an authoritative enclosing SOA whose owner
            // matches one of `candidate_zones(fqdn)`.
            let answer_zone = response
                .answers
                .iter()
                .find(|rr| rr.record_type() == RecordType::SOA)
                .map(|rr| normalize_rr_name(&rr.name))
                .filter(|owner| owner == candidate);
            let auth_zone = response
                .authorities
                .iter()
                .find(|rr| rr.record_type() == RecordType::SOA)
                .map(|rr| normalize_rr_name(&rr.name))
                .filter(|owner| candidates.iter().any(|cand| cand == owner));

            if let Some(zone) = answer_zone.or(auth_zone) {
                self.zone_cache
                    .write()
                    .insert(fqdn.to_string(), zone.clone());
                return Ok(zone);
            }
        }

        if saw_refusal {
            return Err(DnsError::Api(format!(
                "RFC 2136 server `{}` refused SOA zone discovery for `{fqdn}`; set `dns_zone` \
                 explicitly if unauthenticated SOA queries are blocked",
                self.endpoint.display_label()
            )));
        }
        Err(DnsError::ZoneNotFound(fqdn.to_string()))
    }

    /// ✍️ Sends a TSIG-signed RFC 2136 `UPDATE` and verifies the signed reply.
    async fn send_update(
        &self,
        zone: &str,
        record: Record,
        action_label: &str,
    ) -> Result<(), DnsError> {
        let id = next_message_id()?;
        let zone_name = fqdn_name(zone)?;
        let mut message = Message::new(id, MessageType::Query, OpCode::Update);
        let mut zone_query = Query::query(zone_name, RecordType::SOA);
        zone_query.set_query_class(DNSClass::IN);
        message.add_query(zone_query);
        message.add_authority(record);

        let now = now_unix_seconds();
        let mut verifier = message
            .finalize(&self.signer, now)
            .map_err(|error| {
                DnsError::Config(format!("failed to TSIG-sign RFC 2136 update: {error}"))
            })?
            .ok_or_else(|| {
                DnsError::Config(
                    "internal TSIG verifier was not created for RFC 2136 update".into(),
                )
            })?;
        let payload = message.to_vec().map_err(|error| {
            DnsError::Config(format!("failed to encode RFC 2136 update: {error}"))
        })?;

        let resp_bytes = exchange_message(
            &self.endpoint,
            self.transport,
            id,
            &payload,
            self.request_timeout,
        )
        .await?;

        // 🔐 Fail closed if the server response lacks a valid TSIG MAC linked to
        // our request, then surface any protocol-level RCODE/TSIG error detail.
        let verified = verifier.verify(&resp_bytes).map_err(|error| {
            let diagnostic = describe_unverified_error(&resp_bytes);
            DnsError::Api(format!(
                "RFC 2136 {action_label} on `{zone}` failed TSIG response verification \
                 ({error}){diagnostic}"
            ))
        })?;

        if let Some(tsig_err) = verified.signature().and_then(|sig| sig.data.error) {
            return Err(DnsError::Api(format!(
                "RFC 2136 {action_label} on `{zone}` reported TSIG error `{tsig_err:?}`"
            )));
        }
        if verified.response_code != ResponseCode::NoError {
            return Err(DnsError::Api(format!(
                "RFC 2136 {action_label} on `{zone}` rejected with `{}`",
                verified.response_code
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl DnsProvider for Rfc2136Provider {
    fn name(&self) -> &'static str {
        "rfc2136"
    }

    async fn upsert_txt(
        &self,
        fqdn: &str,
        value: &str,
        ttl_secs: u64,
    ) -> Result<RecordHandle, DnsError> {
        let fqdn = canonical_name(fqdn)?;
        if value.is_empty() {
            return Err(DnsError::Config(
                "DNS-01 challenge value cannot be empty".into(),
            ));
        }

        let _guard = self.locks.acquire((fqdn.clone(), String::new())).await;
        if let Some(existing) = self
            .by_challenge
            .read()
            .get(&(fqdn.clone(), value.to_string()))
            .cloned()
        {
            return Ok(existing);
        }

        let zone = self.zone_for(&fqdn).await?;
        let rr_name = fqdn_name(&fqdn)?;
        let ttl = ttl_secs.min(u32::MAX as u64) as u32;
        let mut record = Record::from_rdata(rr_name, ttl, RData::TXT(txt_rdata(value)?));
        record.dns_class = DNSClass::IN;

        self.send_update(&zone, record, &format!("upsert TXT for `{fqdn}`"))
            .await?;

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let handle = format!("rfc2136:{id}");
        self.deployments.write().insert(
            handle.clone(),
            DeployedTxt {
                zone,
                fqdn: fqdn.clone(),
                value: value.to_string(),
            },
        );
        self.by_challenge
            .write()
            .insert((fqdn, value.to_string()), handle.clone());

        Ok(handle)
    }

    async fn delete_txt(&self, handle: &RecordHandle) -> Result<(), DnsError> {
        let Some((zone, fqdn, value)) = self
            .deployments
            .read()
            .get(handle)
            .map(|entry| (entry.zone.clone(), entry.fqdn.clone(), entry.value.clone()))
        else {
            return Ok(());
        };

        let _guard = self.locks.acquire((fqdn.clone(), String::new())).await;
        if !self.deployments.read().contains_key(handle) {
            return Ok(());
        }

        let rr_name = fqdn_name(&fqdn)?;
        // 🧹 RFC 2136 §2.5.4: delete specific RRset RDATA with class NONE and TTL 0
        // so concurrent apex/wildcard TXT values and unrelated TXT records survive.
        let mut record = Record::from_rdata(rr_name, 0, RData::TXT(txt_rdata(&value)?));
        record.dns_class = DNSClass::NONE;

        self.send_update(&zone, record, &format!("delete TXT for `{fqdn}`"))
            .await?;

        self.deployments.write().remove(handle);
        self.by_challenge.write().remove(&(fqdn, value));
        Ok(())
    }
}

fn normalize_rr_name(name: &Name) -> String {
    name.to_ascii().trim_end_matches('.').to_ascii_lowercase()
}

fn describe_unverified_error(resp_bytes: &[u8]) -> String {
    let Ok(msg) = Message::from_vec(resp_bytes) else {
        return String::new();
    };
    let rcode = msg.response_code;
    let tsig_err = msg
        .signature()
        .and_then(|sig| sig.data.error)
        .map(|err| format!(", TSIG error `{err:?}`"))
        .unwrap_or_default();
    if rcode == ResponseCode::NoError && tsig_err.is_empty() {
        " (server returned an unsigned or invalidly signed response)".to_string()
    } else {
        format!(" (server RCODE `{rcode}`{tsig_err})")
    }
}
