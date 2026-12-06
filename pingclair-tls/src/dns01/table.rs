// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🗂️ Shared zone discovery, locking, and record tracking for HTTP DNS providers.
//!
//! 📌 Providers backed by a REST API (DigitalOcean, Hetzner Cloud DNS, deSEC)
//! need the same non-API machinery: `dns_zone` normalization, cached zone
//! lookup with a single refresh on miss, longest label-boundary suffix matching,
//! per-FQDN concurrency serialization, idempotent `(fqdn, value)` upserts, and
//! clean handle retention until deletion succeeds. Centralizing that state
//! here leaves each provider file focused strictly on its HTTP requests and
//! response formats.

use super::locks::KeyLocks;
use super::record::{canonical_name, longest_zone_for, relative_name};
use super::{DnsError, RecordHandle};
use async_trait::async_trait;
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// 🏢 One authoritative DNS zone returned by a provider's account listing.
#[derive(Clone)]
pub(super) struct ZoneEntry<M = ()> {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) meta: M,
}

struct DeployedRecord<Z, R> {
    zone: ZoneEntry<Z>,
    fqdn: String,
    rel_name: String,
    value: String,
    meta: R,
}

/// 🔌 Provider-specific HTTP operations plugged into [`TableDnsProvider`].
#[async_trait]
pub(super) trait ZoneBackend: Send + Sync {
    type ZoneMeta: Clone + Send + Sync;
    type RecordMeta: Clone + Send + Sync;

    /// 🏷️ Configuration name (for handles and diagnostics).
    fn name(&self) -> &'static str;

    /// 🔎 Lists all zones the account controls in canonical lowercase A-label form.
    async fn list_zones(&self) -> Result<Vec<ZoneEntry<Self::ZoneMeta>>, DnsError>;

    /// ✍️ Ensures `value` exists as a TXT record at `(fqdn, rel_name)` in `zone`.
    async fn present_txt(
        &self,
        zone: &ZoneEntry<Self::ZoneMeta>,
        fqdn: &str,
        rel_name: &str,
        value: &str,
        ttl_secs: u64,
    ) -> Result<Self::RecordMeta, DnsError>;

    /// 🧹 Removes `value` / `meta` from `(fqdn, rel_name)` in `zone` without
    /// touching sibling TXT records.
    async fn cleanup_txt(
        &self,
        zone: &ZoneEntry<Self::ZoneMeta>,
        fqdn: &str,
        rel_name: &str,
        value: &str,
        meta: &Self::RecordMeta,
    ) -> Result<(), DnsError>;
}

type ZoneMap<M> = Arc<HashMap<String, ZoneEntry<M>>>;
type DeployedMap<Z, R> = HashMap<RecordHandle, DeployedRecord<Z, R>>;
type ZoneMatch<M> = (ZoneEntry<M>, String);

/// 🗂️ Shared driver orchestrating [`ZoneBackend`] implementations.
pub(super) struct TableDnsProvider<B: ZoneBackend> {
    backend: B,
    zone_override: Option<String>,
    zones: RwLock<Option<ZoneMap<B::ZoneMeta>>>,
    resolved: RwLock<HashMap<String, ZoneEntry<B::ZoneMeta>>>,
    locks: KeyLocks,
    records: RwLock<DeployedMap<B::ZoneMeta, B::RecordMeta>>,
    by_challenge: RwLock<HashMap<(String, String), RecordHandle>>,
}

impl<B: ZoneBackend> TableDnsProvider<B> {
    /// 🛠️ Wraps `backend` with an optional canonical `dns_zone` restriction.
    pub(super) fn new(backend: B, zone: Option<&str>) -> Result<Self, DnsError> {
        let zone_override = zone.map(canonical_name).transpose()?;
        Ok(Self {
            backend,
            zone_override,
            zones: RwLock::new(None),
            resolved: RwLock::new(HashMap::new()),
            locks: KeyLocks::default(),
            records: RwLock::new(HashMap::new()),
            by_challenge: RwLock::new(HashMap::new()),
        })
    }

    pub(super) fn name(&self) -> &'static str {
        self.backend.name()
    }

    async fn resolve_zone(&self, fqdn: &str) -> Result<ZoneMatch<B::ZoneMeta>, DnsError> {
        if let Some(explicit) = &self.zone_override
            && relative_name(fqdn, explicit).is_none()
        {
            return Err(DnsError::Config(format!(
                "configured `dns_zone` `{explicit}` does not cover `{fqdn}`"
            )));
        }

        if let Some(cached) = self.resolved.read().get(fqdn).cloned() {
            let rel = relative_name(fqdn, &cached.name)
                .ok_or_else(|| DnsError::ZoneNotFound(fqdn.to_string()))?;
            return Ok((cached, rel));
        }

        let zones = self.load_zones(false).await?;
        if let Some(pair) = self.match_zone(fqdn, &zones)? {
            return Ok(pair);
        }
        let refreshed = self.load_zones(true).await?;
        self.match_zone(fqdn, &refreshed)?
            .ok_or_else(|| DnsError::ZoneNotFound(fqdn.to_string()))
    }

    fn match_zone(
        &self,
        fqdn: &str,
        zones: &HashMap<String, ZoneEntry<B::ZoneMeta>>,
    ) -> Result<Option<ZoneMatch<B::ZoneMeta>>, DnsError> {
        if let Some(explicit) = &self.zone_override {
            let Some(rel) = relative_name(fqdn, explicit) else {
                return Err(DnsError::Config(format!(
                    "configured `dns_zone` `{explicit}` does not cover `{fqdn}`"
                )));
            };
            let Some(found) = zones.get(explicit).cloned() else {
                return Ok(None);
            };
            self.resolved
                .write()
                .insert(fqdn.to_string(), found.clone());
            return Ok(Some((found, rel)));
        }

        let names: HashSet<String> = zones.keys().cloned().collect();
        let Some(matched_name) = longest_zone_for(fqdn, &names) else {
            return Ok(None);
        };
        let found = zones[&matched_name].clone();
        let rel = relative_name(fqdn, &found.name)
            .ok_or_else(|| DnsError::ZoneNotFound(fqdn.to_string()))?;
        self.resolved
            .write()
            .insert(fqdn.to_string(), found.clone());
        Ok(Some((found, rel)))
    }

    async fn load_zones(
        &self,
        refresh: bool,
    ) -> Result<Arc<HashMap<String, ZoneEntry<B::ZoneMeta>>>, DnsError> {
        if !refresh && let Some(cached) = self.zones.read().clone() {
            return Ok(cached);
        }
        let listed = self.backend.list_zones().await?;
        let mut map = HashMap::with_capacity(listed.len());
        for entry in listed {
            map.entry(entry.name.clone()).or_insert(entry);
        }
        let arc = Arc::new(map);
        *self.zones.write() = Some(Arc::clone(&arc));
        Ok(arc)
    }

    /// ✍️ Serializes writes per `fqdn`, resolves zone, and records an idempotent handle.
    pub(super) async fn upsert_txt(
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

        let (zone, rel_name) = self.resolve_zone(&fqdn).await?;
        let meta = self
            .backend
            .present_txt(&zone, &fqdn, &rel_name, value, ttl_secs)
            .await?;

        let handle = format!("{}:{}:{fqdn}:{value}", self.backend.name(), zone.name);
        self.records.write().insert(
            handle.clone(),
            DeployedRecord {
                zone,
                fqdn: fqdn.clone(),
                rel_name,
                value: value.to_string(),
                meta,
            },
        );
        self.by_challenge
            .write()
            .insert((fqdn, value.to_string()), handle.clone());
        Ok(handle)
    }

    /// 🧹 Serializes cleanup per `fqdn` and forgets the handle only once deletion succeeds.
    pub(super) async fn delete_txt(&self, handle: &RecordHandle) -> Result<(), DnsError> {
        let Some((zone, fqdn, rel_name, value, meta)) =
            self.records.read().get(handle).map(|rec| {
                (
                    rec.zone.clone(),
                    rec.fqdn.clone(),
                    rec.rel_name.clone(),
                    rec.value.clone(),
                    rec.meta.clone(),
                )
            })
        else {
            return Ok(());
        };

        let _guard = self.locks.acquire((fqdn.clone(), String::new())).await;
        if !self.records.read().contains_key(handle) {
            return Ok(());
        }

        self.backend
            .cleanup_txt(&zone, &fqdn, &rel_name, &value, &meta)
            .await?;

        self.records.write().remove(handle);
        self.by_challenge
            .write()
            .retain(|_, stored_handle| stored_handle != handle);
        Ok(())
    }
}

/// 🌐 Validates `api_base` has an explicit authority and strips trailing `/`.
pub(super) fn normalize_api_base(label: &str, api_base: &str) -> Result<String, DnsError> {
    let trimmed = api_base.trim().trim_end_matches('/');
    let uri: hyper::Uri = trimmed.parse().map_err(|error| {
        DnsError::Config(format!("invalid {label} api_base `{trimmed}`: {error}"))
    })?;
    if uri.authority().is_none() {
        return Err(DnsError::Config(format!(
            "{label} api_base `{trimmed}` needs host"
        )));
    }
    Ok(trimmed.to_string())
}

/// 📝 Formats a TXT value as quoted ≤255-byte master-file strings (`"..." "..."`),
/// escaping `\` and `"` inside each chunk for providers/RRsets expecting quoted strings.
pub(super) fn format_quoted_txt(value: &str) -> String {
    value
        .as_bytes()
        .chunks(255)
        .map(|chunk| {
            let text = String::from_utf8_lossy(chunk);
            let mut quoted = String::with_capacity(text.len() + 2);
            quoted.push('"');
            for ch in text.chars() {
                if matches!(ch, '\\' | '"') {
                    quoted.push('\\');
                }
                quoted.push(ch);
            }
            quoted.push('"');
            quoted
        })
        .collect::<Vec<_>>()
        .join(" ")
}
