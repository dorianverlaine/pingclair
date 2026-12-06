// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔐 Publishing DNS-01 records through the deSEC DNS REST API (`/api/v1`).
//!
//! 📌 deSEC authenticates with `Authorization: Token <token>`, enforces each
//! zone's own `minimum_ttl` (typically 3600s for custom domains and 60s for
//! `*.dedyn.io`), expects quoted TXT strings inside RRset `records` arrays, and
//! represents the zone apex as `""` when creating via `POST /rrsets/` and `"@"`
//! in the `/rrsets/{subname}/TXT/` item URL.

use super::alidns::signature::percent_encode;
use super::credentials::Credential;
use super::http::{ApiClient, REQUEST_TIMEOUT, json_error_detail};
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

/// 🌐 Default deSEC API v1 base URL.
const DEFAULT_API_BASE: &str = "https://desec.io/api/v1";

/// ⏱️ Conservative default `minimum_ttl` when a domain response omits the field.
const DEFAULT_MIN_TTL_SECS: u64 = 3600;

/// 🛠️ Configuration for [`DesecProvider`].
#[derive(Debug, Clone)]
pub struct DesecOptions {
    /// 🌐 Base API URL (overridable for loopback tests).
    pub api_base: String,
    /// 🏢 Explicit `dns_zone` narrowing zone resolution.
    pub zone: Option<String>,
    /// ⏱️ Per-request HTTP deadline.
    pub request_timeout: Duration,
}

impl Default for DesecOptions {
    fn default() -> Self {
        Self {
            api_base: DEFAULT_API_BASE.to_string(),
            zone: None,
            request_timeout: REQUEST_TIMEOUT,
        }
    }
}

impl DesecOptions {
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
struct CreateRrsetBody<'a> {
    subname: &'a str,
    #[serde(rename = "type")]
    record_type: &'static str,
    ttl: u64,
    records: Vec<String>,
}

#[derive(Serialize)]
struct UpdateRrsetBody {
    ttl: u64,
    records: Vec<String>,
}

struct DesecRrset {
    ttl: u64,
    records: Vec<String>,
}

struct DesecBackend {
    token: Credential,
    client: ApiClient,
    api_base: String,
}

impl DesecBackend {
    fn auth_header(&self) -> String {
        format!("Token {}", self.token.expose().trim())
    }

    fn rrset_url(&self, zone_name: &str, rel_name: &str) -> String {
        let subname_seg = if rel_name == "@" {
            "@".to_string()
        } else {
            percent_encode(rel_name)
        };
        format!(
            "{}/domains/{}/rrsets/{subname_seg}/TXT/",
            self.api_base,
            percent_encode(zone_name)
        )
    }

    async fn fetch_rrset(
        &self,
        zone_name: &str,
        rel_name: &str,
    ) -> Result<Option<DesecRrset>, DnsError> {
        let auth = self.auth_header();
        let headers = [("authorization", auth.as_str())];
        let url = self.rrset_url(zone_name, rel_name);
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
        let ttl = body
            .get("ttl")
            .and_then(|v| v.as_u64())
            .unwrap_or(DEFAULT_MIN_TTL_SECS);
        let items = body
            .get("records")
            .and_then(|v| v.as_array())
            .ok_or_else(|| DnsError::Api(format!("{url} returned RRset without `records`")))?;
        let records = items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect();
        Ok(Some(DesecRrset { ttl, records }))
    }

    async fn put_rrset(
        &self,
        zone_name: &str,
        rel_name: &str,
        ttl: u64,
        records: Vec<String>,
    ) -> Result<(), DnsError> {
        let auth = self.auth_header();
        let headers = [
            ("authorization", auth.as_str()),
            ("content-type", "application/json"),
        ];
        let url = self.rrset_url(zone_name, rel_name);
        let payload = UpdateRrsetBody { ttl, records };
        let encoded =
            serde_json::to_vec(&payload).map_err(|error| DnsError::Api(error.to_string()))?;
        let resp = self
            .client
            .put_raw(
                &url,
                &headers,
                Bytes::from(encoded),
                Some("application/json"),
            )
            .await?;
        if !resp.status.is_success() {
            return Err(DnsError::Api(format!(
                "{url} failed ({}): {}",
                resp.status,
                json_error_detail(&resp.bytes, resp.status)
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl ZoneBackend for DesecBackend {
    type ZoneMeta = u64;
    type RecordMeta = String;

    fn name(&self) -> &'static str {
        "desec"
    }

    async fn list_zones(&self) -> Result<Vec<ZoneEntry<u64>>, DnsError> {
        let auth = self.auth_header();
        let headers = [("authorization", auth.as_str())];
        let url = format!("{}/domains/", self.api_base);
        let resp = self
            .client
            .get_raw(&url, &headers, Some("application/json"))
            .await?;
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
        let items = body.as_array().ok_or_else(|| {
            DnsError::Api(format!("{url} did not return a JSON array of domains"))
        })?;

        let mut zones = Vec::with_capacity(items.len());
        for domain in items {
            let Some(raw_name) = domain.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let min_ttl = domain
                .get("minimum_ttl")
                .and_then(|v| v.as_u64())
                .unwrap_or(DEFAULT_MIN_TTL_SECS)
                .max(1);
            if let Ok(canon) = canonical_name(raw_name) {
                zones.push(ZoneEntry {
                    id: canon.clone(),
                    name: canon,
                    meta: min_ttl,
                });
            }
        }
        Ok(zones)
    }

    async fn present_txt(
        &self,
        zone: &ZoneEntry<u64>,
        _fqdn: &str,
        rel_name: &str,
        value: &str,
        ttl_secs: u64,
    ) -> Result<String, DnsError> {
        let quoted = format_quoted_txt(value);
        let min_ttl = zone.meta.max(1);

        if let Some(mut existing) = self.fetch_rrset(&zone.name, rel_name).await? {
            if !existing.records.iter().any(|item| item == &quoted) {
                existing.records.push(quoted.clone());
                self.put_rrset(
                    &zone.name,
                    rel_name,
                    existing.ttl.max(min_ttl),
                    existing.records,
                )
                .await?;
            }
            return Ok(quoted);
        }

        let auth = self.auth_header();
        let headers = [
            ("authorization", auth.as_str()),
            ("content-type", "application/json"),
        ];
        let post_subname = if rel_name == "@" { "" } else { rel_name };
        let payload = CreateRrsetBody {
            subname: post_subname,
            record_type: "TXT",
            ttl: ttl_secs.max(min_ttl),
            records: vec![quoted.clone()],
        };
        let encoded =
            serde_json::to_vec(&payload).map_err(|error| DnsError::Api(error.to_string()))?;
        let url = format!(
            "{}/domains/{}/rrsets/",
            self.api_base,
            percent_encode(&zone.name)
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
        if !resp.status.is_success() {
            return Err(DnsError::Api(format!(
                "{url} failed ({}): {}",
                resp.status,
                json_error_detail(&resp.bytes, resp.status)
            )));
        }
        Ok(quoted)
    }

    async fn cleanup_txt(
        &self,
        zone: &ZoneEntry<u64>,
        _fqdn: &str,
        rel_name: &str,
        _value: &str,
        quoted: &String,
    ) -> Result<(), DnsError> {
        let Some(existing) = self.fetch_rrset(&zone.name, rel_name).await? else {
            return Ok(());
        };
        let original_len = existing.records.len();
        let remaining: Vec<String> = existing
            .records
            .into_iter()
            .filter(|item| item != quoted)
            .collect();
        if remaining.len() == original_len {
            return Ok(());
        }

        if remaining.is_empty() {
            let auth = self.auth_header();
            let headers = [("authorization", auth.as_str())];
            let url = self.rrset_url(&zone.name, rel_name);
            let resp = self
                .client
                .delete_raw(&url, &headers, Some("application/json"))
                .await?;
            if resp.status.is_success() || resp.status == StatusCode::NOT_FOUND {
                return Ok(());
            }
            return Err(DnsError::Api(format!(
                "{url} failed ({}): {}",
                resp.status,
                json_error_detail(&resp.bytes, resp.status)
            )));
        }

        self.put_rrset(
            &zone.name,
            rel_name,
            existing.ttl.max(zone.meta.max(1)),
            remaining,
        )
        .await
    }
}

/// 🔐 A [`DnsProvider`] backed by deSEC DNS API v1.
pub struct DesecProvider {
    inner: TableDnsProvider<DesecBackend>,
}

impl DesecProvider {
    /// 🔐 Builds a deSEC provider against the public API.
    pub fn new(token: String) -> Result<Self, DnsError> {
        Self::with_options(token, DesecOptions::default())
    }

    /// 🔐 Builds a deSEC provider with options.
    pub fn with_options(token: String, options: DesecOptions) -> Result<Self, DnsError> {
        let token = Credential::checked(token, "deSEC API token", "dns desec <token>")?;
        if options.request_timeout.is_zero() {
            return Err(DnsError::Config(
                "desec `request_timeout` cannot be zero".into(),
            ));
        }
        let api_base = normalize_api_base("desec", &options.api_base)?;
        let backend = DesecBackend {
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
impl DnsProvider for DesecProvider {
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
