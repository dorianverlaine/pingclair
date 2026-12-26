// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! ☁️ Publishing DNS-01 records through Tencent Cloud DNSPod.
//!
//! 🧭 The API is Tencent Cloud 3.0: one endpoint, one JSON body, and a
//! TC3-HMAC-SHA256 signature in the `Authorization` header. Five calls carry
//! the flow — `DescribeDomainList` to find the zone, `DescribeRecordList`
//! to find the records already at the challenge name, `CreateRecord` to
//! write one, and `DeleteRecord` to remove exactly that one.
//!
//! 🏷️ `CreateRecord` accepts a `Remark`, so ownership is written in the
//! same call that creates the record. The marker is
//! `pingclair-acme:<digest>`, derived from the challenge name and value; a
//! record is reused only when the marker, the value, and the host record all
//! match. A TXT value that happens to be equal but carries somebody else's
//! remark is left alone and a second record is created beside it.
//!
//! 🐢 DNSPod indexes a new record asynchronously: the official documentation
//! says a just-created record may not appear in a list query for up to about
//! thirty seconds. The provider therefore keeps the handle it was given in
//! memory, so a redeployed challenge returns the same record instead of
//! creating a second one while the index catches up. That cache is per
//! process: a restart inside the window can create a duplicate, which is
//! harmless for validation (RFC 8555 §8.4 accepts any matching value) and is
//! cleaned up by the handle that owns it.
//!
//! ⏱️ DNSPod accepts a TTL from 1 to 604800 seconds, with a plan-dependent
//! minimum (600 on the free plan). The provider raises anything smaller to 600
//! and logs the value it actually published.

use super::clock::{date_utc, now_unix_seconds};
use super::credentials::Credential;
use super::http::{ApiClient, ApiResponse, REQUEST_TIMEOUT};
use super::locks::KeyLocks;
use signature::{
    CONTENT_TYPE, authority, authorization, canonical_request, request_signature, signing_key,
    string_to_sign,
};
#[path = "dnspod_signature.rs"]
mod signature;

use super::record::{
    canonical_name, content_matches, longest_zone_for, owner_marker, relative_name,
};
use super::{DnsError, DnsProvider, RecordHandle};
use async_trait::async_trait;
use hyper::body::Bytes;
use parking_lot::RwLock;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

/// ☁️ The public API endpoint. Overridable so tests never leave the machine.
const DEFAULT_API_BASE: &str = "https://dnspod.tencentcloudapi.com";

/// 📅 The DNSPod API version every call names.
const API_VERSION: &str = "2021-03-23";

/// ⏱️ The smallest TTL the free plan accepts.
const MIN_TTL_SECS: u64 = 600;

/// ⏱️ The largest TTL DNSPod accepts.
const MAX_TTL_SECS: u64 = 604_800;

/// 📄 The largest page `DescribeRecordList` and `DescribeDomainList` will
/// return.
const PAGE_LIMIT: u64 = 3_000;

/// 🛡️ A ceiling on pagination, so a broken count cannot loop forever.
const MAX_PAGES: u64 = 100;

/// 🌐 The default record line, spelled the way the API documents it.
///
/// 📌 `RecordLine` is a display name, and DNSPod's default line is the
/// Chinese word for "default". An invented English identifier fails on a line
/// that does not exist, so the documented value is sent explicitly.
const DEFAULT_RECORD_LINE: &str = "默认";

/// 🛠️ Everything about the provider except its credentials.
#[derive(Debug, Clone)]
pub struct DnspodOptions {
    /// 🌐 The API endpoint. Tests point this at a loopback mock.
    pub api_base: String,
    /// 🏢 An explicit zone, used instead of discovering the account's zones.
    pub zone: Option<String>,
    /// ⏱️ How long one API round trip may take before it is abandoned.
    pub request_timeout: Duration,
}

impl DnspodOptions {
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

impl Default for DnspodOptions {
    fn default() -> Self {
        Self {
            api_base: DEFAULT_API_BASE.to_string(),
            zone: None,
            request_timeout: REQUEST_TIMEOUT,
        }
    }
}

/// ☁️ A [`DnsProvider`] backed by Tencent Cloud DNSPod.
pub struct DnspodProvider {
    secret_id: Credential,
    secret_key: Credential,
    client: ApiClient,
    api_base: String,
    /// 🌐 The value signed as `host`, which must match the request's header.
    api_host: String,
    /// 🏢 An explicit zone from configuration, already canonicalised.
    zone_override: Option<String>,
    /// 🗺️ The account's zones, fetched once and replaced only when a lookup
    /// misses.
    zones: RwLock<Option<Arc<HashSet<String>>>>,
    /// 🎫 Challenge name to zone, so a repeated write does not re-list zones.
    resolved: RwLock<HashMap<String, String>>,
    /// 🧾 Handle to the record it identifies, so deletion needs no lookup.
    records: RwLock<HashMap<RecordHandle, RecordId>>,
    /// 🐢 `(challenge name, value)` to handle, so a redeployed challenge
    /// returns the record it already created while DNSPod's index catches up.
    published: RwLock<HashMap<(String, String), RecordHandle>>,
    /// 🔒 One in-process lock per challenge.
    locks: KeyLocks,
}

/// 🆔 The record a handle refers to.
#[derive(Debug, Clone)]
struct RecordId {
    zone: String,
    id: String,
}

impl DnspodProvider {
    /// ☁️ Builds a provider against the public API.
    pub fn new(
        secret_id: impl Into<String>,
        secret_key: impl Into<String>,
    ) -> Result<Self, DnsError> {
        Self::with_options(secret_id, secret_key, DnspodOptions::default())
    }

    /// 🧪 Builds a provider with an overridable endpoint, zone, and deadline.
    pub fn with_options(
        secret_id: impl Into<String>,
        secret_key: impl Into<String>,
        options: DnspodOptions,
    ) -> Result<Self, DnsError> {
        let secret_id = Credential::checked(
            secret_id.into(),
            "DNSPod SecretId",
            "configure `dns dnspod <secret-id> <secret-key>`",
        )?;
        let secret_key = Credential::checked(
            secret_key.into(),
            "DNSPod SecretKey",
            "configure `dns dnspod <secret-id> <secret-key>`",
        )?;

        let api_base = options.api_base.trim_end_matches('/').to_string();
        let api_host = authority(&api_base).map_err(|error| {
            DnsError::Config(format!("the DNSPod endpoint is unusable: {error}"))
        })?;
        let zone_override = match options.zone {
            Some(zone) => Some(canonical_name(&zone)?),
            None => None,
        };

        Ok(Self {
            secret_id,
            secret_key,
            client: ApiClient::new(options.request_timeout)?,
            api_base,
            api_host,
            zone_override,
            zones: RwLock::new(None),
            resolved: RwLock::new(HashMap::new()),
            records: RwLock::new(HashMap::new()),
            published: RwLock::new(HashMap::new()),
            locks: KeyLocks::default(),
        })
    }

    /// 📨 One signed API call.
    ///
    /// 🔐 The signature is derived from the SecretKey and travels in the
    /// `Authorization` header; the key itself never leaves this method, and
    /// no error message includes it.
    async fn call(&self, action: &str, payload: Value) -> Result<Value, DnsError> {
        let body = serde_json::to_vec(&payload).map_err(|error| {
            DnsError::Config(format!("could not encode the {action} request: {error}"))
        })?;
        let timestamp = now_unix_seconds();
        let date = date_utc(timestamp);
        let signed = [
            ("content-type", CONTENT_TYPE),
            ("host", self.api_host.as_str()),
        ];
        let canonical = canonical_request(&signed, &body);
        let to_sign = string_to_sign(timestamp, &date, &canonical);
        let key = signing_key(self.secret_key.expose(), &date);
        let signature_hex = request_signature(&key, &to_sign);
        let header = authorization(
            self.secret_id.expose(),
            &date,
            "content-type;host",
            &signature_hex,
        );

        let timestamp_header = timestamp.to_string();
        let url = format!("{}/", self.api_base);
        let response = self
            .client
            .post(
                &url,
                &[
                    ("content-type", CONTENT_TYPE),
                    ("host", self.api_host.as_str()),
                    ("x-tc-action", action),
                    ("x-tc-version", API_VERSION),
                    ("x-tc-timestamp", timestamp_header.as_str()),
                    ("authorization", header.as_str()),
                ],
                Bytes::from(body),
            )
            .await?;
        interpret(action, response)
    }

    /// 📄 The account's zones, from the cache when it is warm.
    async fn zones_snapshot(&self) -> Result<Arc<HashSet<String>>, DnsError> {
        if let Some(zones) = self.zones.read().clone() {
            return Ok(zones);
        }
        let loaded = self.load_zones().await?;
        // 🔒 Taken after the await, released before returning.
        let mut guard = self.zones.write();
        Ok(Arc::clone(guard.get_or_insert(loaded)))
    }

    /// 🔄 Replaces the cached zone list, for a zone added after the first read.
    async fn reload_zones(&self) -> Result<Arc<HashSet<String>>, DnsError> {
        let loaded = self.load_zones().await?;
        *self.zones.write() = Some(Arc::clone(&loaded));
        Ok(loaded)
    }

    /// 📄 Pages through `DescribeDomainList` until every zone is collected.
    async fn load_zones(&self) -> Result<Arc<HashSet<String>>, DnsError> {
        let mut zones = HashSet::new();
        let mut offset = 0u64;
        for _ in 0..MAX_PAGES {
            let body = self
                .call(
                    "DescribeDomainList",
                    json!({ "Offset": offset, "Limit": PAGE_LIMIT }),
                )
                .await?;
            let listed = body
                .pointer("/Response/DomainList")
                .and_then(Value::as_array);
            let count = listed.map_or(0, Vec::len);
            for item in listed.into_iter().flatten() {
                // 🌍 A Chinese domain arrives under its native spelling and
                // its A-label; only the A-label can match an ACME identifier.
                for field in ["Name", "Punycode"] {
                    if let Some(name) = item.get(field).and_then(Value::as_str)
                        && let Ok(name) = canonical_name(name)
                    {
                        zones.insert(name);
                    }
                }
            }
            if count < PAGE_LIMIT as usize {
                return Ok(Arc::new(zones));
            }
            offset += count as u64;
        }
        Err(DnsError::Api(format!(
            "DescribeDomainList did not finish after {MAX_PAGES} pages"
        )))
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
        let mut offset = 0u64;
        for _ in 0..MAX_PAGES {
            let body = match self
                .call(
                    "DescribeRecordList",
                    json!({
                        "Domain": zone,
                        "Subdomain": rr,
                        "RecordType": "TXT",
                        "Offset": offset,
                        "Limit": PAGE_LIMIT,
                        // 🫥 An empty answer is a normal answer here: the
                        // point of the lookup is to discover that the record
                        // is absent, and the default would turn that into an
                        // error instead.
                        "ErrorOnEmpty": "no",
                    }),
                )
                .await
            {
                Ok(body) => body,
                Err(DnsError::NotFound(_)) => return Ok(records),
                Err(other) => return Err(other),
            };
            let listed = body
                .pointer("/Response/RecordList")
                .and_then(Value::as_array);
            let count = listed.map_or(0, Vec::len);
            for item in listed.into_iter().flatten() {
                let id = item
                    .get("RecordId")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| {
                        DnsError::Api("DescribeRecordList returned a record without an id".into())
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
                    name: item
                        .get("Name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                });
            }
            if count < PAGE_LIMIT as usize {
                return Ok(records);
            }
            offset += count as u64;
        }
        Err(DnsError::Api(format!(
            "DescribeRecordList did not finish after {MAX_PAGES} pages"
        )))
    }

    /// ➕ Writes one TXT record, ownership remark included, and returns its id.
    ///
    /// 📌 One call, unlike Alibaba Cloud: `CreateRecord` takes `Remark`
    /// directly, so there is no window in which a record exists without its
    /// owner marker.
    async fn add_txt(
        &self,
        zone: &str,
        rr: &str,
        value: &str,
        ttl_secs: u64,
        owner: &str,
    ) -> Result<String, DnsError> {
        let body = self
            .call(
                "CreateRecord",
                json!({
                    "Domain": zone,
                    "SubDomain": rr,
                    "RecordType": "TXT",
                    "RecordLine": DEFAULT_RECORD_LINE,
                    "Value": value,
                    "TTL": ttl_secs,
                    "Remark": owner,
                }),
            )
            .await?;
        body.pointer("/Response/RecordId")
            .and_then(Value::as_u64)
            .map(|id| id.to_string())
            .ok_or_else(|| DnsError::Api("CreateRecord returned no RecordId".into()))
    }

    /// 🧹 Removes one record by id, treating an absent one as already gone.
    async fn remove_record(&self, zone: &str, record_id: &str) -> Result<(), DnsError> {
        let id: u64 = record_id.parse().map_err(|_| {
            DnsError::Api(format!(
                "the record id `{record_id}` is not a number, so it cannot be deleted"
            ))
        })?;
        match self
            .call("DeleteRecord", json!({ "Domain": zone, "RecordId": id }))
            .await
        {
            Ok(_) => Ok(()),
            // 🧹 The state this call exists to reach, arriving from the other
            // side.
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
    name: String,
}

#[async_trait]
impl DnsProvider for DnspodProvider {
    fn name(&self) -> &'static str {
        "dnspod"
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

        // 🔒 One writer per challenge. Different values take different locks
        // and run concurrently, which is what keeps the apex and wildcard
        // orders from blocking each other; the same value is serialised, which
        // is what keeps a redeployed challenge from creating a second record.
        let key = (fqdn.clone(), value.to_string());
        let _guard = self.locks.acquire(key.clone()).await;

        // 🐢 A record this process already created is returned as-is. DNSPod
        // may not list a new record for up to about thirty seconds, so the
        // list query below cannot be the only idempotency mechanism: without
        // this fast path, a redeployed challenge inside that window reads
        // "absent" and creates a duplicate.
        if let Some(handle) = self.published.read().get(&key).cloned()
            && self.records.read().contains_key(&handle)
        {
            return Ok(handle);
        }

        let zone = self.zone_for(&fqdn).await?;
        let rr = relative_name(&fqdn, &zone)
            .ok_or_else(|| DnsError::Config(format!("`{fqdn}` is not inside the zone `{zone}`")))?;
        let owner = owner_marker(&fqdn, value);
        let ttl = effective_ttl(ttl_secs);
        if ttl != ttl_secs {
            tracing::info!(
                "⏱️ DNSPod publishes the TXT record for {} with a {ttl}s TTL instead of {ttl_secs}s: \
                 the free plan accepts {MIN_TTL_SECS}-{MAX_TTL_SECS}s",
                fqdn
            );
        }

        // ➕ Add, never clear. The apex order and the wildcard order share this
        // record name and can be in flight together; RFC 8555 §8.4 accepts any
        // one matching TXT value, so each order's value simply sits beside the
        // other's (#105). Deleting what was here would erase the other order's
        // proof mid-validation.
        let existing = self.list_txt(&zone, &rr).await?;
        let reused = existing.into_iter().find(|record| {
            // 🎯 Three conditions, and all three matter. The host record
            // confirms the name even if the API's filter were fuzzy; the
            // remark confirms the record is ours; the value confirms it is
            // this challenge's. A record someone else created with the same
            // TXT value fails the remark test and is never adopted.
            record.name.eq_ignore_ascii_case(&rr)
                && record.remark.as_deref() == Some(owner.as_str())
                && content_matches(&record.value, value)
        });

        let record_id = match reused {
            Some(record) => record.id,
            None => self.add_txt(&zone, &rr, value, ttl, &owner).await?,
        };

        let handle = format!("{zone}/{record_id}");
        self.records.write().insert(
            handle.clone(),
            RecordId {
                zone,
                id: record_id,
            },
        );
        self.published.write().insert(key, handle.clone());
        Ok(handle)
    }

    async fn delete_txt(&self, handle: &RecordHandle) -> Result<(), DnsError> {
        // 🔒 Cloned out so the guard is dropped before the await below.
        let Some(record) = self.records.read().get(handle).cloned() else {
            // 🧹 Already gone. Cleanup runs on every path out of an order,
            // including the ones that failed before publishing anything.
            return Ok(());
        };
        self.remove_record(&record.zone, &record.id).await?;
        // 🧹 Forgotten only after the remote copy is actually gone, so a failed
        // delete can be retried instead of orphaning the record.
        self.records.write().remove(handle);
        self.published.write().retain(|_, known| known != handle);
        tracing::debug!(
            "🧹 Removed the DNSPod TXT record {} in zone {}",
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

/// 🙈 Interprets an API answer, mapping failure onto [`DnsError`].
///
/// 📌 Tencent Cloud reports most business failures with HTTP 200 and an
/// `Error` object in the body, so the body is checked before the status.
/// A non-2xx answer without an `Error` object is still a failure — it just
/// has less to say.
fn interpret(action: &str, response: ApiResponse) -> Result<Value, DnsError> {
    if let Some(error) = response.body.pointer("/Response/Error") {
        let code = error
            .get("Code")
            .and_then(Value::as_str)
            .unwrap_or("no Code");
        let message = error
            .get("Message")
            .and_then(Value::as_str)
            .unwrap_or("no message");
        let detail = format!("{action} failed ({}): {code} - {message}", response.status);
        return Err(if is_missing(code) {
            DnsError::NotFound(detail)
        } else {
            DnsError::Api(detail)
        });
    }
    if !response.status.is_success() {
        return Err(DnsError::Api(format!(
            "{action} failed ({}): the response carried no Error object",
            response.status
        )));
    }
    Ok(response.body)
}

/// 🕳️ Whether an API failure means "the thing is not there".
///
/// 📌 DNSPod reports a missing record as `InvalidParameter.RecordIdNotExist`
/// or `ResourceNotFound.NoDataOfRecord` depending on the call, and those two
/// codes are matched whole. The distinction matters to `delete_txt`, whose
/// whole job is to reach the absent state, and to a lookup that is allowed to
/// find nothing.
///
/// 🚫 A substring match would also swallow the credential failures in the same
/// family: `AuthFailure.SecretIdNotFound` means the SecretId does not exist,
/// and reading it as "record already gone" forgets the local handle while the
/// TXT record stays published, so the cleanup that was supposed to remove it
/// never runs again 👻📡.
fn is_missing(code: &str) -> bool {
    matches!(
        code,
        "InvalidParameter.RecordIdNotExist" | "ResourceNotFound.NoDataOfRecord"
    )
}

#[cfg(test)]
#[path = "dnspod_tests.rs"]
mod tests;
