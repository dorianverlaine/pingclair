// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! ☁️ Publishing DNS-01 records through Alibaba Cloud DNS (AliDNS).
//!
//! 🧭 Four RPC calls carry the whole flow. `DescribeDomains` lists the zones
//! the account manages, `DescribeDomainRecords` finds the TXT records already
//! at the challenge name, `AddDomainRecord` writes one, and
//! `DeleteDomainRecord` removes exactly the record it created. The awkward
//! part is the first: a challenge names a fully qualified host and nothing in
//! the name says where the zone boundary is, so the zone is the longest
//! account suffix that ends on a label boundary — never "the last two labels".
//!
//! 🏷️ Alibaba Cloud's create call has no comment field, so ownership is marked
//! afterwards with `UpdateDomainRecordRemark`. The marker is
//! `pingclair-acme:<digest>`, derived from the challenge name and value. A
//! record is reused only when the marker and the value both match; a TXT value
//! that happens to be equal but carries somebody else's remark is left alone
//! and a second record is created beside it. A failed remark update rolls the
//! create back rather than leaving an unmarked record behind.
//!
//! ⏱️ Alibaba Cloud's free and personal editions accept a minimum TTL of 600
//! seconds (verified against the official TTL page on 2026-11-30; the
//! enterprise editions go down to 1). The provider raises a smaller configured
//! TTL to the smallest value every edition accepts and logs the value it
//! actually published, because a rejected TTL would fail the order instead.

use super::credentials::Credential;
use super::http::{ApiClient, ApiResponse, REQUEST_TIMEOUT};
use super::locks::KeyLocks;
use super::record::{
    canonical_name, content_matches, longest_zone_for, owner_marker, relative_name,
};
use super::{DnsError, DnsProvider, RecordHandle};
use async_trait::async_trait;
use parking_lot::RwLock;
use serde_json::Value;

#[path = "alidns_signature.rs"]
pub(super) mod signature;

use super::clock::{iso8601, now_unix_seconds};
use signature::{canonical_query, nonce, percent_encode, sign_string, string_to_sign};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

/// ☁️ The public RPC endpoint. Overridable so tests never leave the machine.
const DEFAULT_API_BASE: &str = "https://alidns.aliyuncs.com";

/// 📅 The Alidns product version every call names.
const API_VERSION: &str = "2015-01-09";

/// ⏱️ The smallest TTL the free and personal editions accept.
const MIN_TTL_SECS: u64 = 600;

/// ⏱️ The largest TTL any edition accepts.
const MAX_TTL_SECS: u64 = 86_400;

/// 📄 The largest page Alibaba Cloud will return for records.
const RECORD_PAGE_SIZE: u64 = 500;

/// 📄 The largest page `DescribeDomains` will return.
const ZONE_PAGE_SIZE: u64 = 100;

/// 🛡️ A ceiling on pagination, so a broken `TotalCount` cannot loop forever.
const MAX_PAGES: u64 = 200;

/// 🛠️ Everything about the provider except its credentials.
#[derive(Debug, Clone)]
pub struct AliDnsOptions {
    /// 🌐 The RPC endpoint. Tests point this at a loopback mock.
    pub api_base: String,
    /// 🏢 An explicit zone, used instead of discovering the account's zones.
    pub zone: Option<String>,
    /// ⏱️ How long one RPC round trip may take before it is abandoned.
    pub request_timeout: Duration,
}

impl AliDnsOptions {
    /// 🏢 Uses an explicit zone instead of discovering it.
    pub fn with_zone(mut self, zone: Option<String>) -> Self {
        self.zone = zone;
        self
    }

    /// ⏱️ Overrides the per-request deadline when one was configured.
    pub fn with_request_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        if let Some(timeout) = timeout {
            self.request_timeout = timeout;
        }
        self
    }
}

impl Default for AliDnsOptions {
    fn default() -> Self {
        Self {
            api_base: DEFAULT_API_BASE.to_string(),
            zone: None,
            request_timeout: REQUEST_TIMEOUT,
        }
    }
}

/// ☁️ A [\`DnsProvider\`] backed by Alibaba Cloud DNS.
pub struct AliDnsProvider {
    access_key_id: Credential,
    access_key_secret: Credential,
    client: ApiClient,
    api_base: String,
    /// 🏢 An explicit zone from configuration, already canonicalised.
    zone_override: Option<String>,
    /// 🗺️ The account's zones, fetched once and replaced only when a lookup
    /// misses.
    zones: RwLock<Option<Arc<HashSet<String>>>>,
    /// 🎫 Challenge name to zone, so a repeated write does not re-list zones.
    resolved: RwLock<HashMap<String, String>>,
    /// 🧾 Handle to the record it identifies, so deletion needs no lookup.
    records: RwLock<HashMap<RecordHandle, RecordId>>,
    /// 🔒 One in-process lock per challenge, so two callers publishing the same
    /// value cannot both decide it is absent and both create it.
    locks: KeyLocks,
}

/// 🆔 The record a handle refers to.
#[derive(Debug, Clone)]
struct RecordId {
    zone: String,
    id: String,
}

impl AliDnsProvider {
    /// ☁️ Builds a provider against the public API.
    pub fn new(
        access_key_id: impl Into<String>,
        access_key_secret: impl Into<String>,
    ) -> Result<Self, DnsError> {
        Self::with_options(access_key_id, access_key_secret, AliDnsOptions::default())
    }

    /// 🧪 Builds a provider with an overridable endpoint, zone, and deadline.
    pub fn with_options(
        access_key_id: impl Into<String>,
        access_key_secret: impl Into<String>,
        options: AliDnsOptions,
    ) -> Result<Self, DnsError> {
        let access_key_id = Credential::checked(
            access_key_id.into(),
            "AliDNS AccessKey ID",
            "configure `dns alidns <access-key-id> <access-key-secret>`",
        )?;
        let access_key_secret = Credential::checked(
            access_key_secret.into(),
            "AliDNS AccessKey secret",
            "configure `dns alidns <access-key-id> <access-key-secret>`",
        )?;

        let zone_override = match options.zone {
            Some(zone) => Some(canonical_name(&zone)?),
            None => None,
        };

        Ok(Self {
            access_key_id,
            access_key_secret,
            client: ApiClient::new(options.request_timeout)?,
            api_base: options.api_base.trim_end_matches('/').to_string(),
            zone_override,
            zones: RwLock::new(None),
            resolved: RwLock::new(HashMap::new()),
            records: RwLock::new(HashMap::new()),
            locks: KeyLocks::default(),
        })
    }

    /// 📨 One signed RPC call.
    ///
    /// 🔐 The signature travels in the query string, so nothing in this method
    /// may print the URL: `http::safe_url` strips the query from every error
    /// path, and the access key secret never appears in one.
    async fn rpc(&self, action: &str, parameters: &[(&str, String)]) -> Result<Value, DnsError> {
        let mut query: BTreeMap<String, String> = BTreeMap::new();
        query.insert(
            "AccessKeyId".into(),
            self.access_key_id.expose().to_string(),
        );
        query.insert("Action".into(), action.to_string());
        query.insert("Format".into(), "JSON".into());
        query.insert("SignatureMethod".into(), "HMAC-SHA1".into());
        query.insert("SignatureNonce".into(), nonce());
        query.insert("SignatureVersion".into(), "1.0".into());
        query.insert("Timestamp".into(), iso8601(now_unix_seconds()));
        query.insert("Version".into(), API_VERSION.to_string());
        for (name, value) in parameters {
            query.insert((*name).to_string(), value.clone());
        }

        let canonical = canonical_query(&query);
        let signature = sign_string(
            self.access_key_secret.expose(),
            &string_to_sign("GET", &canonical),
        );
        let url = format!(
            "{}/?{}&Signature={}",
            self.api_base,
            canonical,
            percent_encode(&signature)
        );

        let response = self.client.get(&url, &[]).await?;
        interpret(action, response)
    }

    /// 📄 The account's zones, from the cache when it is warm.
    async fn zones_snapshot(&self) -> Result<Arc<HashSet<String>>, DnsError> {
        if let Some(zones) = self.zones.read().clone() {
            return Ok(zones);
        }
        let loaded = self.load_zones().await?;
        // 🔒 The guard is taken after the await and dropped before returning:
        // no parking_lot lock is held across a network call.
        let mut guard = self.zones.write();
        Ok(Arc::clone(guard.get_or_insert(loaded)))
    }

    /// 🔄 Replaces the cached zone list, for a zone added after the first read.
    async fn reload_zones(&self) -> Result<Arc<HashSet<String>>, DnsError> {
        let loaded = self.load_zones().await?;
        *self.zones.write() = Some(Arc::clone(&loaded));
        Ok(loaded)
    }

    /// 📄 Pages through `DescribeDomains` until every zone is collected.
    async fn load_zones(&self) -> Result<Arc<HashSet<String>>, DnsError> {
        let mut zones = HashSet::new();
        let mut page = 1u64;
        loop {
            let body = self
                .rpc(
                    "DescribeDomains",
                    &[
                        ("PageNumber", page.to_string()),
                        ("PageSize", ZONE_PAGE_SIZE.to_string()),
                    ],
                )
                .await?;

            let listed = body.pointer("/Domains/Domain").and_then(Value::as_array);
            let count = listed.map_or(0, Vec::len);
            for item in listed.into_iter().flatten() {
                // 🌍 A Chinese domain is listed under its native spelling and
                // its A-label; only the A-label can ever match an ACME
                // identifier, so the native one is skipped rather than
                // punycoded here.
                for field in ["DomainName", "PunyCode"] {
                    if let Some(name) = item.get(field).and_then(Value::as_str)
                        && let Ok(name) = canonical_name(name)
                    {
                        zones.insert(name);
                    }
                }
            }

            let total = body.get("TotalCount").and_then(Value::as_u64).unwrap_or(0);
            let fetched = page * ZONE_PAGE_SIZE;
            if count < ZONE_PAGE_SIZE as usize || total == 0 || fetched >= total {
                break;
            }
            page += 1;
            if page > MAX_PAGES {
                return Err(DnsError::Api(format!(
                    "DescribeDomains did not finish after {MAX_PAGES} pages ({total} zones reported)"
                )));
            }
        }
        Ok(Arc::new(zones))
    }

    /// 🔎 Finds the zone that holds `fqdn`.
    async fn zone_for(&self, fqdn: &str) -> Result<String, DnsError> {
        if let Some(zone) = &self.zone_override {
            return match relative_name(fqdn, zone) {
                Some(_) => Ok(zone.clone()),
                None => Err(DnsError::Config(format!(
                    "the configured DNS zone `{zone}` does not contain `{fqdn}`; \
                     remove `dns_zone` or correct it"
                ))),
            };
        }

        if let Some(zone) = self.resolved.read().get(fqdn).cloned() {
            return Ok(zone);
        }

        let zones = self.zones_snapshot().await?;
        if let Some(zone) = longest_zone_for(fqdn, zones.as_ref()) {
            self.resolved.write().insert(fqdn.to_string(), zone.clone());
            return Ok(zone);
        }

        // 🔄 A zone added to the account after the cache was filled is the
        // ordinary reason a miss happens; refresh once rather than failing a
        // certificate that would work on the next attempt.
        let refreshed = self.reload_zones().await?;
        if let Some(zone) = longest_zone_for(fqdn, refreshed.as_ref()) {
            self.resolved.write().insert(fqdn.to_string(), zone.clone());
            return Ok(zone);
        }

        Err(DnsError::ZoneNotFound(fqdn.to_string()))
    }

    /// 📄 Every TXT record at `rr` in `zone`, across pages.
    async fn list_txt(&self, zone: &str, rr: &str) -> Result<Vec<ListedRecord>, DnsError> {
        let mut records = Vec::new();
        let mut page = 1u64;
        loop {
            let body = self
                .rpc(
                    "DescribeDomainRecords",
                    &[
                        ("DomainName", zone.to_string()),
                        ("RRKeyWord", rr.to_string()),
                        ("Type", "TXT".to_string()),
                        // 🎯 `COMBINATION` makes every named filter an exact
                        // match. The default mode fuzzy-matches the host
                        // record, so `_acme-challenge` would also return
                        // `_acme-challenge-old` — records this call must not
                        // mistake for its own.
                        ("SearchMode", "COMBINATION".to_string()),
                        ("PageNumber", page.to_string()),
                        ("PageSize", RECORD_PAGE_SIZE.to_string()),
                    ],
                )
                .await?;

            let listed = body
                .pointer("/DomainRecords/Record")
                .and_then(Value::as_array);
            let count = listed.map_or(0, Vec::len);
            for item in listed.into_iter().flatten() {
                let id = item
                    .get("RecordId")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        DnsError::Api(
                            "DescribeDomainRecords returned a record without an id".into(),
                        )
                    })?;
                records.push(ListedRecord {
                    id: id.to_string(),
                    value: item
                        .get("Value")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    remark: item
                        .get("Remark")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                });
            }

            let total = body.get("TotalCount").and_then(Value::as_u64).unwrap_or(0);
            let fetched = page * RECORD_PAGE_SIZE;
            if count < RECORD_PAGE_SIZE as usize || total == 0 || fetched >= total {
                break;
            }
            page += 1;
            if page > MAX_PAGES {
                return Err(DnsError::Api(format!(
                    "DescribeDomainRecords did not finish after {MAX_PAGES} pages"
                )));
            }
        }
        Ok(records)
    }

    /// ➕ Writes one TXT record and returns its id.
    async fn add_txt(
        &self,
        zone: &str,
        rr: &str,
        value: &str,
        ttl_secs: u64,
    ) -> Result<String, DnsError> {
        let body = self
            .rpc(
                "AddDomainRecord",
                &[
                    ("DomainName", zone.to_string()),
                    ("RR", rr.to_string()),
                    ("Type", "TXT".to_string()),
                    ("Value", value.to_string()),
                    ("TTL", ttl_secs.to_string()),
                    // 🌐 The default line answers every resolver; a challenge
                    // must not be published on a carrier line only.
                    ("Line", "default".to_string()),
                ],
            )
            .await?;
        body.get("RecordId")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| DnsError::Api("AddDomainRecord returned no RecordId".into()))
    }

    /// 🏷️ Marks a record as written by Pingclair.
    async fn set_remark(&self, record_id: &str, remark: &str) -> Result<(), DnsError> {
        self.rpc(
            "UpdateDomainRecordRemark",
            &[
                ("RecordId", record_id.to_string()),
                ("Remark", remark.to_string()),
            ],
        )
        .await?;
        Ok(())
    }

    /// 🧹 Removes one record by id, treating an absent one as already gone.
    async fn remove_record(&self, record_id: &str) -> Result<(), DnsError> {
        match self
            .rpc("DeleteDomainRecord", &[("RecordId", record_id.to_string())])
            .await
        {
            Ok(_) => Ok(()),
            // 🧹 The state this call exists to reach, arriving from the other
            // side. Reporting it as a failure made a working cleanup look like
            // a second incident (see `docs/guardrails/tls.md`).
            Err(DnsError::NotFound(_)) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

/// 📄 The fields of a listed TXT record this provider cares about.
struct ListedRecord {
    id: String,
    value: String,
    remark: Option<String>,
}

#[async_trait]
impl DnsProvider for AliDnsProvider {
    fn name(&self) -> &'static str {
        "alidns"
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
                "a DNS-01 TXT record cannot be empty".into(),
            ));
        }

        // 🔒 One writer per challenge. Two orders that share a challenge name
        // but differ in value take different locks and run concurrently, which
        // is what keeps the apex and the wildcard order from blocking each
        // other; the same value twice is serialised, which is what keeps one
        // redeployed challenge from creating two identical records.
        let _guard = self.locks.acquire((fqdn.clone(), value.to_string())).await;

        let zone = self.zone_for(&fqdn).await?;
        let rr = relative_name(&fqdn, &zone)
            .ok_or_else(|| DnsError::Config(format!("`{fqdn}` is not inside the zone `{zone}`")))?;
        let owner = owner_marker(&fqdn, value);
        let ttl = effective_ttl(ttl_secs);
        if ttl != ttl_secs {
            tracing::info!(
                "⏱️ AliDNS publishes the TXT record for {} with a {ttl}s TTL instead of {ttl_secs}s: \
                 the free and personal editions accept {MIN_TTL_SECS}-{MAX_TTL_SECS}s",
                fqdn
            );
        }

        // ➕ Add, never clear. `example.com` and `*.example.com` share this
        // name and their orders can be in flight at once; RFC 8555 §8.4 has the
        // CA accept any one matching value, so each order's value simply sits
        // beside the other's. Deleting what was here erased the other order's
        // proof mid-validation (#105).
        //
        // 🔁 The one record reused is our own with this exact value, so
        // deploying the same challenge twice leaves one record, not two.
        let existing = self.list_txt(&zone, &rr).await?;
        let reused = existing.into_iter().find(|record| {
            record.remark.as_deref() == Some(owner.as_str())
                && content_matches(&record.value, value)
        });

        let record_id = match reused {
            Some(record) => record.id,
            None => {
                let id = self.add_txt(&zone, &rr, value, ttl).await?;
                if let Err(error) = self.set_remark(&id, &owner).await {
                    // 🧹 An unmarked record is one this provider may never
                    // reuse and refuses to delete, so leaving it behind would
                    // turn one failed call into a permanent TXT record. Undo
                    // the create before reporting the failure.
                    match self.remove_record(&id).await {
                        Ok(()) => tracing::warn!(
                            "🧹 Rolled back the AliDNS record {id} after its ownership remark could not be set"
                        ),
                        Err(rollback) => tracing::warn!(
                            "🚨 Could not roll back the AliDNS record {id} after its remark failed: {rollback}"
                        ),
                    }
                    return Err(error);
                }
                id
            }
        };

        let handle = format!("{zone}/{record_id}");
        self.records.write().insert(
            handle.clone(),
            RecordId {
                zone,
                id: record_id,
            },
        );
        Ok(handle)
    }

    async fn delete_txt(&self, handle: &RecordHandle) -> Result<(), DnsError> {
        // 🔒 Cloned out so the guard is dropped before the await below.
        let Some(record) = self.records.read().get(handle).cloned() else {
            // 🧹 Already gone. Cleanup runs on every path out of an order,
            // including the ones that failed before publishing anything.
            return Ok(());
        };
        self.remove_record(&record.id).await?;
        // 🧹 Forgotten only after the remote copy is actually gone, so a failed
        // delete can be retried instead of orphaning the record.
        self.records.write().remove(handle);
        tracing::debug!(
            "🧹 Removed the AliDNS TXT record {} in zone {}",
            record.id,
            record.zone
        );
        Ok(())
    }
}

/// ⏱️ The TTL this provider will actually publish.
fn effective_ttl(requested: u64) -> u64 {
    requested.clamp(MIN_TTL_SECS, MAX_TTL_SECS)
}

/// 🙈 Interprets an RPC answer, mapping failure onto [`DnsError`].
fn interpret(action: &str, response: ApiResponse) -> Result<Value, DnsError> {
    let code = response.body.get("Code").and_then(Value::as_str);
    if response.status.is_success() && code.is_none() {
        return Ok(response.body);
    }

    let message = response
        .body
        .get("Message")
        .and_then(Value::as_str)
        .unwrap_or("the response carried no message");
    let detail = format!(
        "{action} failed ({}): {} - {message}",
        response.status,
        code.unwrap_or("no Code")
    );
    if is_missing(code) {
        Err(DnsError::NotFound(detail))
    } else {
        Err(DnsError::Api(detail))
    }
}

/// 🕳️ Whether an RPC failure means "the thing is not there".
///
/// 📌 These are Alibaba Cloud's own codes for a missing record and a missing
/// zone, matched whole rather than by substring. The distinction matters to
/// `delete_txt`, whose whole job is to reach the absent state: a cleanup that
/// reports the absent state while the record is still published leaves a TXT
/// record behind for the life of the zone 👻📡.
///
/// 🚫 The `*.NotFound` family also carries credential failures.
/// `InvalidAccessKeyId.NotFound` arrives as HTTP 404 and means the AccessKey ID
/// does not exist, so neither a substring match nor the 404 status alone can
/// answer this question — a bad credential would read as "record already
/// deleted", the local handle would be forgotten, and the record would stay
/// published with nothing left that knows how to remove it.
fn is_missing(code: Option<&str>) -> bool {
    matches!(code, Some("InvalidRecordId.NotFound" | "DomainNotExists"))
}

#[cfg(test)]
#[path = "alidns_tests.rs"]
mod tests;
