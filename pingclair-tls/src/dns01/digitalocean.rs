// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌊 Publishing DNS-01 records through the DigitalOcean DNS v2 API.
//!
//! 📌 DigitalOcean stores individual TXT records under each domain name. The
//! API expects relative hostnames (`"@"` at the zone apex, or the relative
//! subdomain path without a trailing dot) and unquoted TXT string values in
//! `data`, returning a numeric record `id` used for exact deletion without
//! disturbing sibling challenge records or unrelated TXT entries.

use super::alidns::signature::percent_encode;
use super::credentials::Credential;
use super::http::{ApiClient, REQUEST_TIMEOUT, json_error_detail, safe_url};
use super::record::{canonical_name, content_matches};
use super::table::{TableDnsProvider, ZoneBackend, ZoneEntry, normalize_api_base};
use super::{DnsError, DnsProvider, RecordHandle};
use async_trait::async_trait;
use hyper::StatusCode;
use hyper::body::Bytes;
use serde::Serialize;
use std::time::Duration;

/// 🌐 Default DigitalOcean DNS v2 endpoint.
const DEFAULT_API_BASE: &str = "https://api.digitalocean.com/v2";

/// 📄 Maximum items requested per DigitalOcean page.
const PAGE_SIZE: usize = 200;

/// 🛡️ Pagination ceiling guarding against cyclic `links.pages.next`.
const MAX_PAGES: usize = 200;

/// ⏱️ Minimum TXT record TTL enforced for DigitalOcean zones.
const MIN_TTL_SECS: u64 = 30;

/// 🛠️ Configuration for [`DigitalOceanProvider`].
#[derive(Debug, Clone)]
pub struct DigitalOceanOptions {
    /// 🌐 Base API URL (overridable for loopback tests).
    pub api_base: String,
    /// 🏢 Explicit `dns_zone` narrowing zone resolution.
    pub zone: Option<String>,
    /// ⏱️ Per-request HTTP deadline.
    pub request_timeout: Duration,
}

impl Default for DigitalOceanOptions {
    fn default() -> Self {
        Self {
            api_base: DEFAULT_API_BASE.to_string(),
            zone: None,
            request_timeout: REQUEST_TIMEOUT,
        }
    }
}

impl DigitalOceanOptions {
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
struct CreateRecordBody<'a> {
    #[serde(rename = "type")]
    record_type: &'static str,
    name: &'a str,
    data: &'a str,
    ttl: u64,
}

struct DigitalOceanBackend {
    token: Credential,
    client: ApiClient,
    api_base: String,
}

impl DigitalOceanBackend {
    fn auth_header(&self) -> String {
        format!("Bearer {}", self.token.expose().trim())
    }
}

#[async_trait]
impl ZoneBackend for DigitalOceanBackend {
    type ZoneMeta = ();
    type RecordMeta = u64;

    fn name(&self) -> &'static str {
        "digitalocean"
    }

    async fn list_zones(&self) -> Result<Vec<ZoneEntry<()>>, DnsError> {
        let auth = self.auth_header();
        let headers = [("authorization", auth.as_str())];
        let mut zones = Vec::new();

        for page in 1..=MAX_PAGES {
            let url = format!("{}/domains?per_page={PAGE_SIZE}&page={page}", self.api_base);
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
                .get("domains")
                .and_then(|v| v.as_array())
                .ok_or_else(|| {
                    DnsError::Api(format!(
                        "{} returned unexpected domains payload",
                        safe_url(&url)
                    ))
                })?;
            for domain in items {
                let Some(raw_name) = domain.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                if let Ok(canon) = canonical_name(raw_name) {
                    zones.push(ZoneEntry {
                        id: canon.clone(),
                        name: canon,
                        meta: (),
                    });
                }
            }
            let has_next = body
                .pointer("/links/pages/next")
                .and_then(|v| v.as_str())
                .is_some_and(|next| !next.is_empty());
            if !has_next {
                return Ok(zones);
            }
        }

        Err(DnsError::Api(
            "DigitalOcean domain listing exceeded pagination ceiling".into(),
        ))
    }

    async fn present_txt(
        &self,
        zone: &ZoneEntry<()>,
        _fqdn: &str,
        rel_name: &str,
        value: &str,
        ttl_secs: u64,
    ) -> Result<u64, DnsError> {
        let auth = self.auth_header();
        let headers = [("authorization", auth.as_str())];
        let encoded_zone = percent_encode(&zone.name);

        // 🔎 Reuse any pre-existing record carrying our exact challenge value.
        for page in 1..=MAX_PAGES {
            let list_url = format!(
                "{}/domains/{encoded_zone}/records?type=TXT&per_page={PAGE_SIZE}&page={page}",
                self.api_base
            );
            let resp = self
                .client
                .get_raw(&list_url, &headers, Some("application/json"))
                .await?;
            if !resp.status.is_success() {
                return Err(DnsError::Api(format!(
                    "{} failed ({}): {}",
                    safe_url(&list_url),
                    resp.status,
                    json_error_detail(&resp.bytes, resp.status)
                )));
            }
            let body: serde_json::Value = serde_json::from_slice(&resp.bytes).map_err(|error| {
                DnsError::Api(format!(
                    "{} returned invalid JSON ({}): {error}",
                    safe_url(&list_url),
                    resp.status
                ))
            })?;
            if let Some(records) = body.get("domain_records").and_then(|v| v.as_array()) {
                for rec in records {
                    let rec_name = rec.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let rec_data = rec.get("data").and_then(|v| v.as_str()).unwrap_or("");
                    let rec_id = rec.get("id").and_then(|v| v.as_u64());
                    if rec_name.eq_ignore_ascii_case(rel_name)
                        && content_matches(rec_data, value)
                        && let Some(id) = rec_id
                    {
                        return Ok(id);
                    }
                }
            }
            let has_next = body
                .pointer("/links/pages/next")
                .and_then(|v| v.as_str())
                .is_some_and(|next| !next.is_empty());
            if !has_next {
                break;
            }
        }

        let payload = CreateRecordBody {
            record_type: "TXT",
            name: rel_name,
            data: value,
            ttl: ttl_secs.max(MIN_TTL_SECS),
        };
        let encoded_body =
            serde_json::to_vec(&payload).map_err(|error| DnsError::Api(error.to_string()))?;
        let create_url = format!("{}/domains/{encoded_zone}/records", self.api_base);
        let create_headers = [
            ("authorization", auth.as_str()),
            ("content-type", "application/json"),
        ];
        let resp = self
            .client
            .post_raw(
                &create_url,
                &create_headers,
                Bytes::from(encoded_body),
                Some("application/json"),
            )
            .await?;
        if !resp.status.is_success() {
            return Err(DnsError::Api(format!(
                "{create_url} failed ({}): {}",
                resp.status,
                json_error_detail(&resp.bytes, resp.status)
            )));
        }
        let parsed: serde_json::Value = serde_json::from_slice(&resp.bytes).map_err(|error| {
            DnsError::Api(format!(
                "{create_url} returned invalid JSON ({}): {error}",
                resp.status
            ))
        })?;
        parsed
            .pointer("/domain_record/id")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| {
                DnsError::Api(format!("{create_url} succeeded without `domain_record.id`"))
            })
    }

    async fn cleanup_txt(
        &self,
        zone: &ZoneEntry<()>,
        _fqdn: &str,
        _rel_name: &str,
        _value: &str,
        record_id: &u64,
    ) -> Result<(), DnsError> {
        let auth = self.auth_header();
        let headers = [("authorization", auth.as_str())];
        let encoded_zone = percent_encode(&zone.name);
        let url = format!(
            "{}/domains/{encoded_zone}/records/{record_id}",
            self.api_base
        );
        let resp = self
            .client
            .delete_raw(&url, &headers, Some("application/json"))
            .await?;
        if resp.status.is_success() || resp.status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        Err(DnsError::Api(format!(
            "{url} failed ({}): {}",
            resp.status,
            json_error_detail(&resp.bytes, resp.status)
        )))
    }
}

/// 🌊 A [`DnsProvider`] backed by DigitalOcean DNS v2.
pub struct DigitalOceanProvider {
    inner: TableDnsProvider<DigitalOceanBackend>,
}

impl DigitalOceanProvider {
    /// 🌊 Builds a DigitalOcean provider against the public API.
    pub fn new(token: String) -> Result<Self, DnsError> {
        Self::with_options(token, DigitalOceanOptions::default())
    }

    /// 🌊 Builds a DigitalOcean provider with options.
    pub fn with_options(token: String, options: DigitalOceanOptions) -> Result<Self, DnsError> {
        let token = Credential::checked(
            token,
            "DigitalOcean API token",
            "dns digitalocean <api-token>",
        )?;
        if options.request_timeout.is_zero() {
            return Err(DnsError::Config(
                "digitalocean `request_timeout` cannot be zero".into(),
            ));
        }
        let api_base = normalize_api_base("digitalocean", &options.api_base)?;
        let backend = DigitalOceanBackend {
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
impl DnsProvider for DigitalOceanProvider {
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
