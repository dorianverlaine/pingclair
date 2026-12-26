// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! ☁️ Publishing DNS-01 records through Hetzner Cloud DNS (`v1` RRsets API).
//!
//! 📌 Hetzner Cloud addresses DNS entries as RRsets keyed by
//! `(zone, relative_name, type)` and wraps TXT string content in master-file
//! double quotes. Adding or cleaning a challenge proof reads the RRset state
//! under `TableDnsProvider`'s per-FQDN lock and dispatches `add_records`,
//! `remove_records`, or whole-RRset `DELETE` (when removing the last record)
//! so concurrent apex/wildcard proofs and foreign TXT records remain untouched.

use super::alidns::signature::percent_encode;
use super::credentials::Credential;
use super::http::{ApiClient, REQUEST_TIMEOUT, json_error_detail, safe_url};
use super::record::canonical_name;
use super::table::{
    TableDnsProvider, ZoneBackend, ZoneEntry, format_quoted_txt, normalize_api_base,
};
use super::{DnsError, DnsProvider, RecordHandle};
use async_trait::async_trait;
use hyper::StatusCode;
use hyper::body::Bytes;
use serde::Serialize;
use std::time::Duration;

/// 🌐 Default Hetzner Cloud DNS endpoint.
const DEFAULT_API_BASE: &str = "https://api.hetzner.cloud/v1";

/// 📄 Maximum zones requested per Hetzner Cloud page.
const PAGE_SIZE: usize = 100;

/// 🛡️ Pagination ceiling preventing infinite `next_page` loops.
const MAX_PAGES: usize = 200;

/// ⏱️ Minimum TXT TTL floor enforced for Hetzner Cloud RRsets.
const MIN_TTL_SECS: u64 = 60;

/// 🛠️ Configuration for [`HetznerProvider`].
#[derive(Debug, Clone)]
pub struct HetznerOptions {
    /// 🌐 Base API URL (overridable for loopback tests).
    pub api_base: String,
    /// 🏢 Explicit `dns_zone` narrowing zone resolution.
    pub zone: Option<String>,
    /// ⏱️ Per-request HTTP deadline.
    pub request_timeout: Duration,
}

impl Default for HetznerOptions {
    fn default() -> Self {
        Self {
            api_base: DEFAULT_API_BASE.to_string(),
            zone: None,
            request_timeout: REQUEST_TIMEOUT,
        }
    }
}

impl HetznerOptions {
    /// 🏢 Sets `dns_zone` to restrict zone selection.
    pub fn with_zone(mut self, zone: Option<String>) -> Self {
        self.zone = zone;
        self
    }

    /// ⏱️ Overrides the per-request HTTP deadline when `dns_request_timeout` is set.
    pub fn with_request_timeout(mut self, timeout: Option<Duration>) -> Self {
        if let Some(timeout) = timeout {
            self.request_timeout = timeout;
        }
        self
    }
}

#[derive(Serialize)]
struct AddRecordsBody<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl: Option<u64>,
    records: [HetznerRecordInput<'a>; 1],
}

#[derive(Serialize)]
struct RemoveRecordsBody<'a> {
    records: [HetznerRecordValueOnly<'a>; 1],
}

#[derive(Serialize)]
struct HetznerRecordInput<'a> {
    value: &'a str,
    comment: &'static str,
}

#[derive(Serialize)]
struct HetznerRecordValueOnly<'a> {
    value: &'a str,
}

struct HetznerBackend {
    token: Credential,
    client: ApiClient,
    api_base: String,
}

impl HetznerBackend {
    fn auth_header(&self) -> String {
        format!("Bearer {}", self.token.expose().trim())
    }

    fn rrset_base_url(&self, zone_id: &str, rel_name: &str) -> String {
        let rr_seg = if rel_name == "@" {
            "@".to_string()
        } else {
            percent_encode(rel_name)
        };
        format!(
            "{}/zones/{}/rrsets/{rr_seg}/TXT",
            self.api_base,
            percent_encode(zone_id),
        )
    }

    async fn fetch_rrset_values(
        &self,
        zone_id: &str,
        rel_name: &str,
    ) -> Result<Option<Vec<String>>, DnsError> {
        let auth = self.auth_header();
        let headers = [("authorization", auth.as_str())];
        let url = self.rrset_base_url(zone_id, rel_name);
        let resp = self
            .client
            .get_raw(&url, &headers, Some("application/json"))
            .await?;
        if resp.status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status.is_success() {
            return Err(DnsError::Api(format!(
                "{url} failed ({}): {}",
                resp.status,
                json_error_detail(&resp.bytes, resp.status)
            )));
        }
        let body: serde_json::Value = serde_json::from_slice(&resp.bytes).map_err(|error| {
            DnsError::Api(format!(
                "{url} returned invalid JSON ({}): {error}",
                resp.status
            ))
        })?;
        let records = body
            .pointer("/rrset/records")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                DnsError::Api(format!("{url} returned RRset without `rrset.records`"))
            })?;
        let values = records
            .iter()
            .filter_map(|item| {
                item.get("value")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            })
            .collect();
        Ok(Some(values))
    }

    fn verify_action_response(url: &str, status: StatusCode, bytes: &[u8]) -> Result<(), DnsError> {
        if !status.is_success() {
            return Err(DnsError::Api(format!(
                "{url} failed ({status}): {}",
                json_error_detail(bytes, status)
            )));
        }
        if let Ok(body) = serde_json::from_slice::<serde_json::Value>(bytes) {
            if let Some(msg) = body.pointer("/error/message").and_then(|v| v.as_str()) {
                return Err(DnsError::Api(format!("{url} failed: {msg}")));
            }
            if let Some(msg) = body
                .pointer("/action/error/message")
                .and_then(|v| v.as_str())
            {
                return Err(DnsError::Api(format!("{url} action failed: {msg}")));
            }
            if body.get("error").is_some_and(|v| !v.is_null())
                || body.pointer("/action/error").is_some_and(|v| !v.is_null())
            {
                return Err(DnsError::Api(format!("{url} returned an API action error")));
            }
        }
        Ok(())
    }
}

#[async_trait]
impl ZoneBackend for HetznerBackend {
    type ZoneMeta = ();
    type RecordMeta = String;

    fn name(&self) -> &'static str {
        "hetzner"
    }

    async fn list_zones(&self) -> Result<Vec<ZoneEntry<()>>, DnsError> {
        let auth = self.auth_header();
        let headers = [("authorization", auth.as_str())];
        let mut zones = Vec::new();

        for page in 1..=MAX_PAGES {
            let url = format!("{}/zones?per_page={PAGE_SIZE}&page={page}", self.api_base);
            let resp = self
                .client
                .get_raw(&url, &headers, Some("application/json"))
                .await?;
            if !resp.status.is_success() {
                return Err(DnsError::Api(format!(
                    "{} failed ({}): {}",
                    safe_url(&url),
                    resp.status,
                    json_error_detail(&resp.bytes, resp.status)
                )));
            }
            let body: serde_json::Value = serde_json::from_slice(&resp.bytes).map_err(|error| {
                DnsError::Api(format!(
                    "{} returned invalid JSON ({}): {error}",
                    safe_url(&url),
                    resp.status
                ))
            })?;
            let items = body
                .get("zones")
                .and_then(|v| v.as_array())
                .ok_or_else(|| {
                    DnsError::Api(format!(
                        "{} returned unexpected zones payload",
                        safe_url(&url)
                    ))
                })?;
            for zone in items {
                let Some(raw_name) = zone.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                let Some(id) = zone.get("id").and_then(|v| {
                    v.as_u64()
                        .map(|n| n.to_string())
                        .or_else(|| v.as_str().map(str::to_string))
                }) else {
                    continue;
                };
                if let Ok(canon) = canonical_name(raw_name) {
                    zones.push(ZoneEntry {
                        id,
                        name: canon,
                        meta: (),
                    });
                }
            }
            let has_next = body
                .pointer("/meta/pagination/next_page")
                .is_some_and(|v| !v.is_null());
            if !has_next {
                return Ok(zones);
            }
        }

        Err(DnsError::Api(
            "Hetzner zone listing exceeded pagination ceiling".into(),
        ))
    }

    async fn present_txt(
        &self,
        zone: &ZoneEntry<()>,
        _fqdn: &str,
        rel_name: &str,
        value: &str,
        ttl_secs: u64,
    ) -> Result<String, DnsError> {
        let quoted = format_quoted_txt(value);
        let existing = self.fetch_rrset_values(&zone.id, rel_name).await?;
        let ttl = if existing.is_none() {
            Some(ttl_secs.max(MIN_TTL_SECS))
        } else {
            None
        };
        if let Some(values) = &existing
            && values.iter().any(|item| item == &quoted)
        {
            return Ok(quoted);
        }

        let auth = self.auth_header();
        let headers = [
            ("authorization", auth.as_str()),
            ("content-type", "application/json"),
        ];
        let payload = AddRecordsBody {
            ttl,
            records: [HetznerRecordInput {
                value: &quoted,
                comment: "pingclair-acme",
            }],
        };
        let encoded =
            serde_json::to_vec(&payload).map_err(|error| DnsError::Api(error.to_string()))?;
        let url = format!(
            "{}/actions/add_records",
            self.rrset_base_url(&zone.id, rel_name)
        );
        let resp = self
            .client
            .post_raw(
                &url,
                &headers,
                Bytes::from(encoded),
                Some("application/json"),
            )
            .await?;
        Self::verify_action_response(&url, resp.status, &resp.bytes)?;
        Ok(quoted)
    }

    async fn cleanup_txt(
        &self,
        zone: &ZoneEntry<()>,
        _fqdn: &str,
        rel_name: &str,
        _value: &str,
        quoted: &String,
    ) -> Result<(), DnsError> {
        let Some(existing) = self.fetch_rrset_values(&zone.id, rel_name).await? else {
            return Ok(());
        };
        if !existing.iter().any(|item| item == quoted) {
            return Ok(());
        }

        let auth = self.auth_header();
        if existing.len() == 1 {
            let url = self.rrset_base_url(&zone.id, rel_name);
            let headers = [("authorization", auth.as_str())];
            let resp = self
                .client
                .delete_raw(&url, &headers, Some("application/json"))
                .await?;
            if resp.status == StatusCode::NOT_FOUND {
                return Ok(());
            }
            return Self::verify_action_response(&url, resp.status, &resp.bytes);
        }

        let headers = [
            ("authorization", auth.as_str()),
            ("content-type", "application/json"),
        ];
        let payload = RemoveRecordsBody {
            records: [HetznerRecordValueOnly { value: quoted }],
        };
        let encoded =
            serde_json::to_vec(&payload).map_err(|error| DnsError::Api(error.to_string()))?;
        let url = format!(
            "{}/actions/remove_records",
            self.rrset_base_url(&zone.id, rel_name)
        );
        let resp = self
            .client
            .post_raw(
                &url,
                &headers,
                Bytes::from(encoded),
                Some("application/json"),
            )
            .await?;
        Self::verify_action_response(&url, resp.status, &resp.bytes)
    }
}

/// ☁️ A [`DnsProvider`] backed by Hetzner Cloud DNS v1.
pub struct HetznerProvider {
    inner: TableDnsProvider<HetznerBackend>,
}

impl HetznerProvider {
    /// ☁️ Builds a Hetzner provider against the public Cloud API.
    pub fn new(token: String) -> Result<Self, DnsError> {
        Self::with_options(token, HetznerOptions::default())
    }

    /// ☁️ Builds a Hetzner provider with options.
    pub fn with_options(token: String, options: HetznerOptions) -> Result<Self, DnsError> {
        let token =
            Credential::checked(token, "Hetzner Cloud API token", "dns hetzner <api-token>")?;
        if options.request_timeout.is_zero() {
            return Err(DnsError::Config(
                "hetzner `request_timeout` cannot be zero".into(),
            ));
        }
        let api_base = normalize_api_base("hetzner", &options.api_base)?;
        let backend = HetznerBackend {
            token,
            client: ApiClient::new(options.request_timeout)?,
            api_base,
        };
        Ok(Self {
            inner: TableDnsProvider::new(backend, options.zone.as_deref())?,
        })
    }
}

#[async_trait]
impl DnsProvider for HetznerProvider {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    async fn upsert_txt(
        &self,
        fqdn: &str,
        value: &str,
        ttl_secs: u64,
    ) -> Result<RecordHandle, DnsError> {
        self.inner.upsert_txt(fqdn, value, ttl_secs).await
    }

    async fn delete_txt(&self, handle: &RecordHandle) -> Result<(), DnsError> {
        self.inner.delete_txt(handle).await
    }
}
