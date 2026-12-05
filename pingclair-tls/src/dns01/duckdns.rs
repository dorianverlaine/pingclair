// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🦆 Publishing DNS-01 records through the DuckDNS HTTPS update API.
//!
//! 📌 DuckDNS mirrors a single TXT value per `<subname>.duckdns.org` across its
//! `_acme-challenge.<subname>.duckdns.org` hierarchy via
//! `GET /update?domains=<subname>&token=<token>&txt=<value>` (and `&clear=true`
//! to remove it). Because a DuckDNS subdomain holds only one active TXT slot at
//! a time, concurrent distinct challenge values on the same subdomain fail
//! closed rather than overwriting an in-flight proof.
//!
//! 🔐 The API token travels in the query string, so every error formats the
//! endpoint through [`safe_url`] and never prints the signed URL.

use super::alidns::signature::percent_encode;
use super::credentials::Credential;
use super::http::{ApiClient, REQUEST_TIMEOUT, safe_url};
use super::locks::KeyLocks;
use super::record::{canonical_name, relative_name};
use super::table::normalize_api_base;
use super::{DnsError, DnsProvider, RecordHandle};
use async_trait::async_trait;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::time::Duration;

/// 🌐 Default DuckDNS update endpoint.
const DEFAULT_API_BASE: &str = "https://www.duckdns.org/update";

/// 🦆 Authoritative DuckDNS parent suffix.
const DUCKDNS_ROOT: &str = ".duckdns.org";

/// 🛠️ Configuration for [`DuckDnsProvider`].
#[derive(Debug, Clone)]
pub struct DuckDnsOptions {
    /// 🌐 DuckDNS update URL (overridable for loopback tests).
    pub api_base: String,
    /// 🏢 Explicit `dns_zone` narrowing the target subdomain.
    pub zone: Option<String>,
    /// ⏱️ Per-request HTTP deadline.
    pub request_timeout: Duration,
}

impl Default for DuckDnsOptions {
    fn default() -> Self {
        Self {
            api_base: DEFAULT_API_BASE.to_string(),
            zone: None,
            request_timeout: REQUEST_TIMEOUT,
        }
    }
}

impl DuckDnsOptions {
    /// 🏢 Sets `dns_zone` to restrict zone matching.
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

struct ActiveChallenge {
    subname: String,
    value: String,
}

/// 🦆 A [`DnsProvider`] backed by the DuckDNS HTTP update API.
pub struct DuckDnsProvider {
    token: Credential,
    client: ApiClient,
    api_base: String,
    zone_override: Option<String>,
    locks: KeyLocks,
    active_by_subname: RwLock<HashMap<String, (String, RecordHandle)>>,
    records: RwLock<HashMap<RecordHandle, ActiveChallenge>>,
}

impl DuckDnsProvider {
    /// 🦆 Builds a DuckDNS provider against `https://www.duckdns.org/update`.
    pub fn new(token: String) -> Result<Self, DnsError> {
        Self::with_options(token, DuckDnsOptions::default())
    }

    /// 🦆 Builds a DuckDNS provider with options.
    pub fn with_options(token: String, options: DuckDnsOptions) -> Result<Self, DnsError> {
        let token = Credential::checked(token, "DuckDNS API token", "dns duckdns <api-token>")?;
        if options.request_timeout.is_zero() {
            return Err(DnsError::Config(
                "duckdns `request_timeout` cannot be zero".into(),
            ));
        }
        let api_base = normalize_api_base("duckdns", &options.api_base)?;
        let zone_override = options.zone.as_deref().map(canonical_name).transpose()?;
        if let Some(zone) = &zone_override {
            let _ = extract_subname(zone).ok_or_else(|| {
                DnsError::Config(format!(
                    "duckdns `dns_zone` `{zone}` must live under `*.duckdns.org`"
                ))
            })?;
        }
        Ok(Self {
            token,
            client: ApiClient::new(options.request_timeout)?,
            api_base,
            zone_override,
            locks: KeyLocks::default(),
            active_by_subname: RwLock::new(HashMap::new()),
            records: RwLock::new(HashMap::new()),
        })
    }

    fn resolve_subname(&self, fqdn: &str) -> Result<String, DnsError> {
        if let Some(zone) = &self.zone_override
            && relative_name(fqdn, zone).is_none()
        {
            return Err(DnsError::Config(format!(
                "configured `dns_zone` `{zone}` does not cover `{fqdn}`"
            )));
        }
        extract_subname(fqdn).ok_or_else(|| DnsError::ZoneNotFound(fqdn.to_string()))
    }

    async fn call_update(&self, query: String) -> Result<(), DnsError> {
        let url = format!("{}?{query}", self.api_base);
        let resp = self.client.get_raw(&url, &[], Some("text/plain")).await?;
        let text = String::from_utf8_lossy(&resp.bytes);
        let first_line = text.trim().lines().next().map(str::trim).unwrap_or("");
        if resp.status.is_success() && first_line == "OK" {
            return Ok(());
        }
        Err(DnsError::Api(format!(
            "{} rejected TXT update ({}; body `{}`)",
            safe_url(&url),
            resp.status,
            if first_line.is_empty() {
                "<empty>"
            } else {
                first_line
            }
        )))
    }
}

#[async_trait]
impl DnsProvider for DuckDnsProvider {
    fn name(&self) -> &'static str {
        "duckdns"
    }

    async fn upsert_txt(
        &self,
        fqdn: &str,
        value: &str,
        _ttl_secs: u64,
    ) -> Result<RecordHandle, DnsError> {
        let fqdn = canonical_name(fqdn)?;
        if value.is_empty() {
            return Err(DnsError::Config(
                "DNS-01 challenge value cannot be empty".into(),
            ));
        }

        let subname = self.resolve_subname(&fqdn)?;
        let _guard = self.locks.acquire((subname.clone(), String::new())).await;

        if let Some((active_value, active_handle)) =
            self.active_by_subname.read().get(&subname).cloned()
        {
            if active_value == value {
                return Ok(active_handle);
            }
            return Err(DnsError::Api(format!(
                "DuckDNS subdomain `{subname}.duckdns.org` holds one TXT challenge value at a \
                 time; complete or clean up the active challenge before deploying a second"
            )));
        }

        let query = format!(
            "domains={}&token={}&txt={}",
            percent_encode(&subname),
            percent_encode(self.token.expose().trim()),
            percent_encode(value)
        );
        self.call_update(query).await?;

        let handle = format!("duckdns:{subname}:{value}");
        self.active_by_subname
            .write()
            .insert(subname.clone(), (value.to_string(), handle.clone()));
        self.records.write().insert(
            handle.clone(),
            ActiveChallenge {
                subname,
                value: value.to_string(),
            },
        );
        Ok(handle)
    }

    async fn delete_txt(&self, handle: &RecordHandle) -> Result<(), DnsError> {
        let Some((subname, value)) = self
            .records
            .read()
            .get(handle)
            .map(|rec| (rec.subname.clone(), rec.value.clone()))
        else {
            return Ok(());
        };

        let _guard = self.locks.acquire((subname.clone(), String::new())).await;
        if !self.records.read().contains_key(handle) {
            return Ok(());
        }

        let query = format!(
            "domains={}&token={}&txt=&clear=true",
            percent_encode(&subname),
            percent_encode(self.token.expose().trim())
        );
        self.call_update(query).await?;

        self.records.write().remove(handle);
        self.active_by_subname
            .write()
            .retain(|key, (val, h)| !(key == &subname && val == &value && h == handle));
        Ok(())
    }
}

fn extract_subname(fqdn: &str) -> Option<String> {
    let prefix = fqdn.strip_suffix(DUCKDNS_ROOT)?;
    let label = prefix.rsplit('.').next()?;
    if label.is_empty() || label.starts_with('_') {
        return None;
    }
    Some(label.to_string())
}
