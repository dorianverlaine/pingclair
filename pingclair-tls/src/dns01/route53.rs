// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! ☁️ Publishing DNS-01 records through Amazon Route 53 (`2013-04-01` API).
//!
//! Route 53 stores TXT records as Resource Record Sets (RRsets) keyed by
//! `(name, type)` within a hosted zone, rather than individual record IDs.
//! Adding or removing one challenge proof therefore serialises per FQDN via
//! `KeyLocks`, reads the existing TXT values via `ListResourceRecordSets`, and
//! issues a transactional `ChangeResourceRecordSets` `UPSERT` or `DELETE`
//! preserving both concurrent apex/wildcard challenge values and any foreign
//! TXT entries.

use super::alidns::signature::percent_encode;
use super::clock::now_unix_seconds;
use super::credentials::Credential;
use super::http::{ApiClient, REQUEST_TIMEOUT, RawApiResponse};
use super::locks::KeyLocks;
use super::record::{canonical_name, longest_zone_for, relative_name};
use super::{DnsError, DnsProvider, RecordHandle};
use async_trait::async_trait;
use hyper::body::Bytes;
use parking_lot::RwLock;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

#[path = "route53_sigv4.rs"]
mod sigv4;

/// ☁️ Default Amazon Route 53 REST endpoint.
const DEFAULT_API_BASE: &str = "https://route53.amazonaws.com";

/// 🌎 Default AWS signing region for global Route 53 control-plane API calls.
const DEFAULT_REGION: &str = "us-east-1";

/// 📅 Pinned Route 53 API version.
const API_VERSION: &str = "2013-04-01";

/// 🧾 Route 53 XML namespace.
const XML_NS: &str = "https://route53.amazonaws.com/doc/2013-04-01/";

/// 📄 Hosted zones or RRsets requested per page.
const PAGE_SIZE: u64 = 100;

/// 🛡️ Pagination ceiling preventing infinite loops on malformed `IsTruncated`.
const MAX_PAGES: u64 = 200;

/// 🛠️ Configuration for [`Route53Provider`].
#[derive(Debug, Clone)]
pub struct Route53Options {
    /// 🌐 Route 53 API endpoint (overridable for loopback tests).
    pub api_base: String,
    /// 🌎 AWS SigV4 signing region (defaults to `us-east-1`).
    pub region: String,
    /// 🎟️ Optional STS temporary session token.
    session_token: Option<Credential>,
    /// 🪪 Optional explicit hosted zone ID bypassing `ListHostedZones`.
    pub hosted_zone_id: Option<String>,
    /// 🏢 Explicit zone name bypassing hosted zone discovery.
    pub zone: Option<String>,
    /// ⏱️ Per-request HTTP deadline.
    pub request_timeout: Duration,
}

impl Default for Route53Options {
    fn default() -> Self {
        Self {
            api_base: DEFAULT_API_BASE.to_string(),
            region: DEFAULT_REGION.to_string(),
            session_token: None,
            hosted_zone_id: None,
            zone: None,
            request_timeout: REQUEST_TIMEOUT,
        }
    }
}

impl Route53Options {
    /// 🌎 Overrides the AWS signing region (defaults to `us-east-1`).
    pub fn with_region(mut self, region: Option<String>) -> Self {
        if let Some(region) = region {
            self.region = region;
        }
        self
    }

    /// 🎟️ Attaches an AWS STS `x-amz-security-token`.
    pub fn with_session_token(mut self, token: Option<String>) -> Result<Self, DnsError> {
        self.session_token = token
            .map(|t| {
                let trimmed = t.trim().to_string();
                reject_control_chars(&trimmed, "AWS Session Token")?;
                Credential::checked(trimmed, "AWS Session Token", "session_token <token>")
            })
            .transpose()?;
        Ok(self)
    }

    /// 🪪 Pins an explicit Route 53 hosted zone ID (`/hostedzone/Z...` or `Z...`).
    pub fn with_hosted_zone_id(mut self, zone_id: Option<String>) -> Self {
        self.hosted_zone_id = zone_id;
        self
    }

    /// 🏢 Sets `dns_zone` to narrow zone selection.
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

#[derive(Clone)]
struct HostedZone {
    id: String,
}

struct TxtRrset {
    ttl: u64,
    values: Vec<String>,
}

struct DeployedRecord {
    zone_id: String,
    fqdn: String,
    formatted_value: String,
}

/// ☁️ A [`DnsProvider`] backed by Amazon Route 53.
pub struct Route53Provider {
    access_key_id: Credential,
    secret_access_key: Credential,
    session_token: Option<Credential>,
    region: String,
    client: ApiClient,
    api_base: String,
    host_header: String,
    base_path: String,
    hosted_zone_id: Option<String>,
    zone_override: Option<String>,
    zones: RwLock<Option<Arc<HashMap<String, HostedZone>>>>,
    resolved: RwLock<HashMap<String, HostedZone>>,
    locks: KeyLocks,
    records: RwLock<HashMap<RecordHandle, DeployedRecord>>,
    by_challenge: RwLock<HashMap<(String, String), RecordHandle>>,
}

impl Route53Provider {
    /// ☁️ Builds a Route 53 provider with static IAM credentials.
    pub fn new(access_key_id: String, secret_access_key: String) -> Result<Self, DnsError> {
        Self::with_options(access_key_id, secret_access_key, Route53Options::default())
    }

    /// ☁️ Builds a Route 53 provider with options.
    pub fn with_options(
        access_key_id: String,
        secret_access_key: String,
        options: Route53Options,
    ) -> Result<Self, DnsError> {
        reject_control_chars(&access_key_id, "AWS AccessKey ID")?;
        reject_control_chars(&secret_access_key, "AWS Secret Access Key")?;
        let access_key_id = Credential::checked(
            access_key_id.trim().to_string(),
            "AWS AccessKey ID",
            "dns route53 <access-key-id> <secret-access-key>",
        )?;
        let secret_access_key = Credential::checked(
            secret_access_key,
            "AWS Secret Access Key",
            "dns route53 <access-key-id> <secret-access-key>",
        )?;
        let session_token = options.session_token;
        if let Some(token) = &session_token {
            reject_control_chars(token.expose(), "AWS Session Token")?;
        }

        let region = options.region.trim().to_string();
        if region.is_empty()
            || !region
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(DnsError::Config(
                "route53 `region` must contain only ASCII letters, digits, and hyphens".into(),
            ));
        }
        let hosted_zone_id = options
            .hosted_zone_id
            .map(|raw_id| {
                let trimmed = raw_id.trim();
                let id = trimmed.strip_prefix("/hostedzone/").unwrap_or(trimmed);
                if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    return Err(DnsError::Config(
                        "route53 `hosted_zone_id` must be ASCII alphanumeric (for example `Z123456ABCDEF`)"
                            .into(),
                    ));
                }
                Ok(id.to_string())
            })
            .transpose()?;
        let zone_override = options.zone.as_deref().map(canonical_name).transpose()?;
        if options.request_timeout.is_zero() {
            return Err(DnsError::Config(
                "route53 `request_timeout` cannot be zero".into(),
            ));
        }

        let trimmed_base = options.api_base.trim().trim_end_matches('/');
        let uri: hyper::Uri = trimmed_base.parse().map_err(|error| {
            DnsError::Config(format!(
                "invalid route53 api_base `{trimmed_base}`: {error}"
            ))
        })?;
        let authority = uri
            .authority()
            .map(|auth| auth.as_str().to_string())
            .ok_or_else(|| {
                DnsError::Config(format!("route53 api_base `{trimmed_base}` needs host"))
            })?;
        let base_path = uri.path().trim_end_matches('/').to_string();

        Ok(Self {
            access_key_id,
            secret_access_key,
            session_token,
            region,
            client: ApiClient::new(options.request_timeout)?,
            api_base: trimmed_base.to_string(),
            host_header: authority,
            base_path,
            hosted_zone_id,
            zone_override,
            zones: RwLock::new(None),
            resolved: RwLock::new(HashMap::new()),
            locks: KeyLocks::default(),
            records: RwLock::new(HashMap::new()),
            by_challenge: RwLock::new(HashMap::new()),
        })
    }

    async fn signed_request(
        &self,
        method: &str,
        rel_path: &str,
        query: &BTreeMap<String, String>,
        body: &[u8],
        content_type: Option<&str>,
    ) -> Result<RawApiResponse, DnsError> {
        let sign_path = format!("{}{rel_path}", self.base_path);
        let extra = content_type
            .map(|ct| vec![("content-type", ct)])
            .unwrap_or_default();
        let signed = sigv4::sign_request(sigv4::SigV4Input {
            method,
            host: &self.host_header,
            path: &sign_path,
            query,
            payload: body,
            unix_seconds: now_unix_seconds(),
            region: &self.region,
            access_key_id: self.access_key_id.expose(),
            secret_access_key: self.secret_access_key.expose(),
            session_token: self.session_token.as_ref().map(Credential::expose),
            extra_signed_headers: &extra,
        });

        let query_str = if query.is_empty() {
            String::new()
        } else {
            let pairs = query
                .iter()
                .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
                .collect::<Vec<_>>()
                .join("&");
            format!("?{pairs}")
        };
        let url = format!("{}{rel_path}{query_str}", self.api_base);

        let mut headers: Vec<(&str, &str)> = vec![
            ("host", &signed.host),
            ("x-amz-date", &signed.amz_date),
            ("x-amz-content-sha256", &signed.content_sha256),
            ("authorization", &signed.authorization),
        ];
        if let Some(token) = &self.session_token {
            headers.push(("x-amz-security-token", token.expose()));
        }
        if let Some(ct) = content_type {
            headers.push(("content-type", ct));
        }

        let response = match method {
            "GET" => {
                self.client
                    .get_raw(&url, &headers, Some("application/xml"))
                    .await?
            }
            "POST" => {
                self.client
                    .post_raw(
                        &url,
                        &headers,
                        Bytes::copy_from_slice(body),
                        Some("application/xml"),
                    )
                    .await?
            }
            other => {
                return Err(DnsError::Config(format!(
                    "unsupported Route 53 HTTP method `{other}`"
                )));
            }
        };

        if !response.status.is_success() {
            let xml = String::from_utf8_lossy(&response.bytes);
            let msg = extract_tag(&xml, "Message")
                .or_else(|| extract_tag(&xml, "Code"))
                .unwrap_or_else(|| format!("HTTP {}", response.status));
            return Err(DnsError::Api(format!(
                "Route 53 {method} {rel_path} failed ({}): {msg}",
                response.status
            )));
        }

        Ok(response)
    }

    async fn hosted_zone_for(&self, fqdn: &str) -> Result<String, DnsError> {
        if let Some(zone_id) = &self.hosted_zone_id {
            if let Some(zone) = &self.zone_override
                && relative_name(fqdn, zone).is_none()
            {
                return Err(DnsError::Config(format!(
                    "configured `dns_zone` `{zone}` does not cover `{fqdn}`"
                )));
            }
            return Ok(zone_id.clone());
        }
        if let Some(cached) = self.resolved.read().get(fqdn).cloned() {
            return Ok(cached.id);
        }

        let zones = self.load_zones(false).await?;
        if let Some(found) = self.match_zone(fqdn, &zones)? {
            return Ok(found.id);
        }
        let refreshed = self.load_zones(true).await?;
        let found = self
            .match_zone(fqdn, &refreshed)?
            .ok_or_else(|| DnsError::ZoneNotFound(fqdn.to_string()))?;
        Ok(found.id)
    }

    fn match_zone(
        &self,
        fqdn: &str,
        zones: &HashMap<String, HostedZone>,
    ) -> Result<Option<HostedZone>, DnsError> {
        if let Some(explicit) = &self.zone_override {
            if relative_name(fqdn, explicit).is_none() {
                return Err(DnsError::Config(format!(
                    "configured `dns_zone` `{explicit}` does not cover `{fqdn}`"
                )));
            }
            let Some(found) = zones.get(explicit).cloned() else {
                return Ok(None);
            };
            self.resolved
                .write()
                .insert(fqdn.to_string(), found.clone());
            return Ok(Some(found));
        }

        let names: HashSet<String> = zones.keys().cloned().collect();
        let Some(matched_name) = longest_zone_for(fqdn, &names) else {
            return Ok(None);
        };
        let found = zones[&matched_name].clone();
        self.resolved
            .write()
            .insert(fqdn.to_string(), found.clone());
        Ok(Some(found))
    }

    async fn load_zones(
        &self,
        refresh: bool,
    ) -> Result<Arc<HashMap<String, HostedZone>>, DnsError> {
        if !refresh && let Some(cached) = self.zones.read().clone() {
            return Ok(cached);
        }

        let mut map = HashMap::new();
        let mut marker: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut query = BTreeMap::from([("maxitems".into(), PAGE_SIZE.to_string())]);
            if let Some(next) = marker.take() {
                query.insert("marker".into(), next);
            }
            let path = format!("/{API_VERSION}/hostedzone");
            let resp = self.signed_request("GET", &path, &query, b"", None).await?;
            let xml = String::from_utf8_lossy(&resp.bytes);

            for block in extract_blocks(&xml, "HostedZone") {
                if extract_tag(block, "PrivateZone").is_some_and(|v| v.eq_ignore_ascii_case("true"))
                {
                    continue;
                }
                let Some(raw_id) = extract_tag(block, "Id") else {
                    continue;
                };
                let Some(raw_name) = extract_tag(block, "Name") else {
                    continue;
                };
                if let Ok(name) = canonical_name(&xml_unescape(&raw_name)) {
                    let unescaped_id = xml_unescape(&raw_id);
                    let id = unescaped_id
                        .strip_prefix("/hostedzone/")
                        .unwrap_or(&unescaped_id)
                        .to_string();
                    map.entry(name).or_insert(HostedZone { id });
                }
            }

            let truncated =
                extract_tag(&xml, "IsTruncated").is_some_and(|v| v.eq_ignore_ascii_case("true"));
            if !truncated {
                let arc = Arc::new(map);
                *self.zones.write() = Some(Arc::clone(&arc));
                return Ok(arc);
            }
            let Some(next) = extract_tag(&xml, "NextMarker") else {
                return Err(DnsError::Api(
                    "Route 53 ListHostedZones truncated without NextMarker".into(),
                ));
            };
            marker = Some(xml_unescape(&next));
        }

        Err(DnsError::Api(
            "Route 53 ListHostedZones exceeded pagination ceiling".into(),
        ))
    }

    async fn fetch_txt_rrset(
        &self,
        zone_id: &str,
        fqdn: &str,
    ) -> Result<Option<TxtRrset>, DnsError> {
        let target_dot = format!("{fqdn}.");
        let path = format!("/{API_VERSION}/hostedzone/{zone_id}/rrset");
        let query = BTreeMap::from([
            ("maxitems".into(), "10".into()),
            ("name".into(), target_dot.clone()),
            ("type".into(), "TXT".into()),
        ]);
        let resp = self.signed_request("GET", &path, &query, b"", None).await?;
        let xml = String::from_utf8_lossy(&resp.bytes);

        for block in extract_blocks(&xml, "ResourceRecordSet") {
            let Some(name) = extract_tag(block, "Name") else {
                continue;
            };
            let Some(rtype) = extract_tag(block, "Type") else {
                continue;
            };
            if !rtype.eq_ignore_ascii_case("TXT") {
                continue;
            }
            let Ok(canon) = canonical_name(&xml_unescape(&name)) else {
                continue;
            };
            if canon != fqdn {
                continue;
            }
            let ttl = extract_tag(block, "TTL")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(60);
            let values = extract_blocks(block, "ResourceRecord")
                .into_iter()
                .filter_map(|rr| extract_tag(rr, "Value"))
                .map(|val| xml_unescape(&val))
                .collect();
            return Ok(Some(TxtRrset { ttl, values }));
        }
        Ok(None)
    }

    async fn change_txt_rrset(
        &self,
        zone_id: &str,
        action: &str,
        fqdn: &str,
        ttl: u64,
        values: &[String],
    ) -> Result<(), DnsError> {
        let mut records_xml = String::new();
        for val in values {
            records_xml.push_str("<ResourceRecord><Value>");
            records_xml.push_str(&xml_escape(val));
            records_xml.push_str("</Value></ResourceRecord>");
        }
        let xml_body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <ChangeResourceRecordSetsRequest xmlns=\"{XML_NS}\">\
               <ChangeBatch>\
                 <Changes>\
                   <Change>\
                     <Action>{action}</Action>\
                     <ResourceRecordSet>\
                       <Name>{}.</Name>\
                       <Type>TXT</Type>\
                       <TTL>{ttl}</TTL>\
                       <ResourceRecords>{records_xml}</ResourceRecords>\
                     </ResourceRecordSet>\
                   </Change>\
                 </Changes>\
               </ChangeBatch>\
             </ChangeResourceRecordSetsRequest>",
            xml_escape(fqdn)
        );
        let path = format!("/{API_VERSION}/hostedzone/{zone_id}/rrset");
        let _ = self
            .signed_request(
                "POST",
                &path,
                &BTreeMap::new(),
                xml_body.as_bytes(),
                Some("application/xml"),
            )
            .await?;
        Ok(())
    }
}

#[async_trait]
impl DnsProvider for Route53Provider {
    fn name(&self) -> &'static str {
        "route53"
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

        let zone_id = self.hosted_zone_for(&fqdn).await?;
        let formatted_value = format_route53_txt(value);
        let mut values = Vec::new();
        let mut effective_ttl = ttl_secs.max(1);
        if let Some(existing) = self.fetch_txt_rrset(&zone_id, &fqdn).await? {
            effective_ttl = existing.ttl.max(1);
            values = existing.values;
        }

        if !values.iter().any(|existing| existing == &formatted_value) {
            values.push(formatted_value.clone());
            self.change_txt_rrset(&zone_id, "UPSERT", &fqdn, effective_ttl, &values)
                .await?;
        }

        let handle = format!("route53:{zone_id}:{fqdn}:{formatted_value}");
        self.records.write().insert(
            handle.clone(),
            DeployedRecord {
                zone_id,
                fqdn: fqdn.clone(),
                formatted_value,
            },
        );
        self.by_challenge
            .write()
            .insert((fqdn, value.to_string()), handle.clone());
        Ok(handle)
    }

    async fn delete_txt(&self, handle: &RecordHandle) -> Result<(), DnsError> {
        let Some((zone_id, fqdn, formatted_value)) = self
            .records
            .read()
            .get(handle)
            .map(|r| (r.zone_id.clone(), r.fqdn.clone(), r.formatted_value.clone()))
        else {
            return Ok(());
        };

        let _guard = self.locks.acquire((fqdn.clone(), String::new())).await;
        if !self.records.read().contains_key(handle) {
            return Ok(());
        }

        if let Some(existing) = self.fetch_txt_rrset(&zone_id, &fqdn).await? {
            let existing_len = existing.values.len();
            let mut remaining: Vec<String> = existing
                .values
                .into_iter()
                .filter(|val| val != &formatted_value)
                .collect();
            if remaining.len() == existing_len {
                // 🧹 Our challenge proof is already absent from the remote RRset;
                // do not issue a redundant `UPSERT` over sibling/foreign entries.
            } else if remaining.is_empty() {
                // 🧹 Route 53 `DELETE` requires the exact existing TTL and value(s).
                remaining.push(formatted_value.clone());
                self.change_txt_rrset(&zone_id, "DELETE", &fqdn, existing.ttl, &remaining)
                    .await?;
            } else {
                // 🛡️ Rewrite the RRset with our proof removed so sibling apex/wildcard
                // proofs and unrelated TXT values stay intact.
                self.change_txt_rrset(&zone_id, "UPSERT", &fqdn, existing.ttl, &remaining)
                    .await?;
            }
        }

        self.records.write().remove(handle);
        self.by_challenge
            .write()
            .retain(|_, stored_handle| stored_handle != handle);
        Ok(())
    }
}

fn format_route53_txt(value: &str) -> String {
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

fn extract_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let (_, after_open) = xml.split_once(&open)?;
    let (inner, _) = after_open.split_once(&close)?;
    Some(inner.trim().to_string())
}

fn extract_blocks<'a>(mut xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut blocks = Vec::new();
    while let Some((_, after_open)) = xml.split_once(&open) {
        let Some((inner, rest)) = after_open.split_once(&close) else {
            break;
        };
        blocks.push(inner);
        xml = rest;
    }
    blocks
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn reject_control_chars(value: &str, label: &str) -> Result<(), DnsError> {
    if value.chars().any(char::is_control) {
        return Err(DnsError::Config(format!(
            "the {label} cannot contain control or newline characters"
        )));
    }
    Ok(())
}

fn xml_unescape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp..];
        if let Some(semi) = after.find(';') {
            let entity = &after[..=semi];
            let decoded = match entity {
                "&quot;" => Some('"'),
                "&apos;" => Some('\''),
                "&lt;" => Some('<'),
                "&gt;" => Some('>'),
                "&amp;" => Some('&'),
                _ => entity
                    .strip_prefix("&#")
                    .and_then(|num| num.strip_suffix(';'))
                    .and_then(|num| {
                        let code = if let Some(hex) =
                            num.strip_prefix('x').or_else(|| num.strip_prefix('X'))
                        {
                            u32::from_str_radix(hex, 16).ok()?
                        } else {
                            num.parse::<u32>().ok()?
                        };
                        char::from_u32(code)
                    }),
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = &rest[amp + 1..];
    }
    out.push_str(rest);
    out
}
