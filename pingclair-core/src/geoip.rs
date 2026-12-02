// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌍 Database-agnostic MaxMind DB (`.mmdb`) geolocation lookup and validation.
//!
//! Reads standard MMDB record paths (`country.iso_code` and
//! `autonomous_system_number`) without requiring GeoLite2 filenames or vendor
//! metadata. Loaded databases live behind a process-wide [`Weak`] cache keyed
//! by canonical path, size, modification time, and Unix device/inode so shared
//! listeners and unchanged reloads avoid rereading disk while swapped files
//! load cleanly on the next reload.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::SystemTime;

use maxminddb::{MaxMindDbError, Reader, WithinOptions};
use serde::Deserialize;

use crate::config::{Geoip2Config, Geoip2VarsConfig, MaxmindGeolocationMatcher};
use crate::{Error, Result};

/// 🛡️ Upper bound on `.mmdb` file size loaded into memory (512 MiB).
///
/// Refuses unbounded special files or runaway fixtures before `open_readfile`
/// buffers the database into a `Vec<u8>`.
const MAX_MMDB_FILE_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MmdbFingerprint {
    canonical_path: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

#[derive(Default)]
struct SchemaProbeState {
    has_any_non_empty_record: bool,
    has_country_iso_code: bool,
    has_asn: bool,
    has_valid_geoip2_record: bool,
    scanned_full: bool,
}

struct LoadedMmdb {
    reader: Reader<Vec<u8>>,
    probe: Mutex<SchemaProbeState>,
}

static MMDB_CACHE: LazyLock<Mutex<HashMap<MmdbFingerprint, Weak<LoadedMmdb>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// 🌍 Normalized country identifier for zero-allocation request evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CountryCode {
    Iso([u8; 2]),
    Unknown,
}

impl CountryCode {
    fn from_record(iso_code: Option<&str>) -> Self {
        let Some(code) = iso_code else {
            return Self::Unknown;
        };
        let bytes = code.as_bytes();
        if bytes.len() == 2 {
            Self::Iso([bytes[0].to_ascii_uppercase(), bytes[1].to_ascii_uppercase()])
        } else {
            Self::Unknown
        }
    }

    fn parse(raw: &str) -> std::result::Result<(String, Self), String> {
        if raw.eq_ignore_ascii_case("unk") {
            return Ok(("UNK".to_string(), Self::Unknown));
        }
        let bytes = raw.as_bytes();
        if bytes.len() == 2 && bytes.iter().all(u8::is_ascii_alphabetic) {
            let normalized = [bytes[0].to_ascii_uppercase(), bytes[1].to_ascii_uppercase()];
            let owned = std::str::from_utf8(&normalized)
                .expect("two uppercase ASCII bytes are valid UTF-8")
                .to_string();
            return Ok((owned, Self::Iso(normalized)));
        }
        Err(format!(
            "invalid country code '{raw}' in maxmind_geolocation: expected a two-letter ISO 3166-1 alpha-2 code or 'UNK'"
        ))
    }
}

/// 🗺️ Minimal borrowed MMDB record schema decoded strictly by field path.
///
/// Covers standard GeoLite2 / DB-IP / IP2Location LITE records
/// (`country.iso_code`, `autonomous_system_number`), modern IPinfo
/// Lite/Core/Plus records (`country_code`, `asn: "AS13335"` alongside full
/// `country: "United States"`), and legacy IPinfo `country_asn.mmdb` records
/// (flat two-letter `country: "US"`, `asn: "AS13335"`).
#[derive(Deserialize, Default)]
struct GeoRecord<'a> {
    #[serde(default, borrow)]
    country: CountryField<'a>,
    #[serde(default, borrow)]
    country_code: Option<&'a str>,
    #[serde(default)]
    autonomous_system_number: Option<u32>,
    #[serde(default)]
    asn: AsnField,
}

impl GeoRecord<'_> {
    fn iso_code(&self) -> Option<&str> {
        self.country_code
            .filter(|code| !code.is_empty())
            .or_else(|| self.country.iso_code())
            .filter(|code| !code.is_empty())
    }

    fn asn_number(&self) -> Option<u32> {
        self.autonomous_system_number.or(self.asn.0)
    }
}

#[derive(Deserialize, Default)]
struct CountryRecord<'a> {
    #[serde(default, borrow)]
    iso_code: Option<&'a str>,
}

#[derive(Default)]
enum CountryField<'a> {
    #[default]
    Missing,
    MapIso(Option<&'a str>),
    FlatIso(&'a str),
}

impl<'a> CountryField<'a> {
    fn iso_code(&self) -> Option<&'a str> {
        match self {
            Self::MapIso(code) => *code,
            Self::FlatIso(code) => Some(code),
            Self::Missing => None,
        }
    }
}

impl<'de: 'a, 'a> serde::Deserialize<'de> for CountryField<'a> {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = CountryField<'de>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a country map (`{ iso_code }`) or country string")
            }

            fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(CountryField::Missing)
            }

            fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(CountryField::Missing)
            }

            fn visit_borrowed_str<E>(self, v: &'de str) -> std::result::Result<Self::Value, E> {
                if v.len() == 2 && v.as_bytes().iter().all(u8::is_ascii_alphabetic) {
                    Ok(CountryField::FlatIso(v))
                } else {
                    Ok(CountryField::Missing)
                }
            }

            fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if v.is_empty() || v.len() != 2 || !v.as_bytes().iter().all(u8::is_ascii_alphabetic)
                {
                    Ok(CountryField::Missing)
                } else {
                    Err(E::custom("expected borrowed UTF-8 slice for country code"))
                }
            }

            fn visit_map<M>(self, map: M) -> std::result::Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let record =
                    CountryRecord::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                Ok(CountryField::MapIso(record.iso_code))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Default)]
struct AsnField(Option<u32>);

impl<'de> serde::Deserialize<'de> for AsnField {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = AsnField;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a numeric ASN integer or `AS<number>` string")
            }

            fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(AsnField(None))
            }

            fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(AsnField(None))
            }

            fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                u32::try_from(v)
                    .map(|n| AsnField(Some(n)))
                    .map_err(|err| E::custom(format!("ASN out of u32 range: {err}")))
            }

            fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                u32::try_from(v)
                    .map(|n| AsnField(Some(n)))
                    .map_err(|err| E::custom(format!("ASN out of u32 range: {err}")))
            }

            fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    Ok(AsnField(None))
                } else {
                    parse_asn_token(trimmed)
                        .map(|n| AsnField(Some(n)))
                        .map_err(E::custom)
                }
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Clone)]
struct CompiledGeoRules {
    allow_countries: Box<[CountryCode]>,
    deny_countries: Box<[CountryCode]>,
    allow_asn: Box<[u32]>,
    deny_asn: Box<[u32]>,
}

impl CompiledGeoRules {
    fn from_spec(spec: &MaxmindGeolocationMatcher) -> Result<Self> {
        if spec.allow_countries.is_empty()
            && spec.deny_countries.is_empty()
            && spec.allow_asn.is_empty()
            && spec.deny_asn.is_empty()
        {
            return Err(Error::Config(
                "maxmind_geolocation requires at least one allow_* or deny_* rule".to_string(),
            ));
        }

        let parse_countries = |codes: &[String]| -> Result<Box<[CountryCode]>> {
            codes
                .iter()
                .map(|raw| CountryCode::parse(raw).map(|(_, code)| code))
                .collect::<std::result::Result<Vec<_>, _>>()
                .map(Vec::into_boxed_slice)
                .map_err(Error::Config)
        };

        Ok(Self {
            allow_countries: parse_countries(&spec.allow_countries)?,
            deny_countries: parse_countries(&spec.deny_countries)?,
            allow_asn: spec.allow_asn.clone().into_boxed_slice(),
            deny_asn: spec.deny_asn.clone().into_boxed_slice(),
        })
    }

    fn needs_country(&self) -> bool {
        !self.allow_countries.is_empty() || !self.deny_countries.is_empty()
    }

    fn needs_asn(&self) -> bool {
        !self.allow_asn.is_empty() || !self.deny_asn.is_empty()
    }

    /// 🧭 Evaluates `porech/caddy-maxmind-geolocation` permit-list polarity:
    /// `deny_*` always takes precedence, and configured dimensions fail closed.
    #[inline]
    fn permits(&self, country: CountryCode, asn: u32) -> bool {
        if self.deny_countries.contains(&country) {
            return false;
        }
        if self.deny_asn.contains(&asn) {
            return false;
        }
        if !self.allow_countries.is_empty() && !self.allow_countries.contains(&country) {
            return false;
        }
        if !self.allow_asn.is_empty() && !self.allow_asn.contains(&asn) {
            return false;
        }
        true
    }
}

struct CompiledGeoMatcherInner {
    db_path: String,
    db: Arc<LoadedMmdb>,
    rules: CompiledGeoRules,
}

impl CompiledGeoMatcherInner {
    fn matches_ip(&self, ip: IpAddr) -> bool {
        let (country, asn) = match self.db.reader.lookup(ip) {
            Ok(result) if result.has_data() => match result.decode::<GeoRecord<'_>>() {
                Ok(Some(record)) => (
                    CountryCode::from_record(record.iso_code()),
                    record.asn_number().unwrap_or(0),
                ),
                Ok(None) => (CountryCode::Unknown, 0),
                Err(_) => return false,
            },
            Ok(_) => (CountryCode::Unknown, 0),
            // 🌐 An IPv4-only MMDB rejects IPv6 lookups with InvalidInput;
            // match upstream missing-record behavior (`UNK` / `0`) so `deny_*`
            // and `allow_countries UNK` agree across IPv4-only and dual-stack files.
            Err(MaxMindDbError::InvalidInput { .. }) => (CountryCode::Unknown, 0),
            Err(_) => return false,
        };
        self.rules.permits(country, asn)
    }
}

/// ⚡ Precompiled MaxMind DB request matcher stored inside `MatcherNode`.
#[derive(Clone)]
pub struct CompiledGeoMatcher {
    inner: Option<Arc<CompiledGeoMatcherInner>>,
}

impl fmt::Debug for CompiledGeoMatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.inner {
            Some(inner) => f
                .debug_struct("CompiledGeoMatcher")
                .field("db_path", &inner.db_path)
                .field("allow_countries", &inner.rules.allow_countries.len())
                .field("deny_countries", &inner.rules.deny_countries.len())
                .field("allow_asn", &inner.rules.allow_asn.len())
                .field("deny_asn", &inner.rules.deny_asn.len())
                .finish(),
            None => f.write_str("CompiledGeoMatcher(invalid)"),
        }
    }
}

impl CompiledGeoMatcher {
    /// 🏗️ Compiles a validated `maxmind_geolocation` configuration into
    /// request-path matcher state using the shared in-memory MMDB cache.
    pub fn compile(spec: &MaxmindGeolocationMatcher) -> Self {
        match compile_validated(spec) {
            Ok(inner) => Self {
                inner: Some(Arc::new(inner)),
            },
            Err(err) => {
                // 🛡️ `validate_config` refuses invalid matchers up front; stay
                // fail-closed if a caller constructs `Router` without validating.
                tracing::error!(
                    db_path = %spec.db_path,
                    error = %err,
                    "failed to compile maxmind_geolocation matcher; failing closed"
                );
                Self { inner: None }
            }
        }
    }

    /// 🔍 Evaluates the resolved client IP against the preloaded MMDB and rule
    /// sets without performing file I/O.
    #[inline]
    pub fn matches(&self, client_ip: Option<IpAddr>) -> bool {
        let Some(inner) = &self.inner else {
            return false;
        };
        let Some(ip) = client_ip else {
            return false;
        };
        inner.matches_ip(ip.to_canonical())
    }
}

/// ✅ Validates and normalizes an ISO 3166-1 alpha-2 country code or `"UNK"`.
pub fn validate_country_code(raw: &str) -> std::result::Result<String, String> {
    CountryCode::parse(raw).map(|(normalized, _)| normalized)
}

/// 🔢 Parses a numeric ASN token (`64496` or case-insensitive `AS64496`).
pub fn parse_asn_token(raw: &str) -> std::result::Result<u32, String> {
    let digits = raw
        .get(..2)
        .filter(|prefix| prefix.eq_ignore_ascii_case("as"))
        .map(|_| &raw[2..])
        .unwrap_or(raw);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!(
            "invalid ASN '{raw}': expected a numeric ASN such as '64496' or 'AS64496'"
        ));
    }
    digits
        .parse::<u32>()
        .map_err(|err| format!("invalid ASN '{raw}': numeric ASN out of 32-bit range ({err})"))
}

/// 🛡️ Validates a `maxmind_geolocation` matcher specification at load time:
/// rules, regular file checks, MMDB header integrity, and record schema
/// compatibility (`country.iso_code` / `autonomous_system_number`).
pub fn validate_matcher_spec(spec: &MaxmindGeolocationMatcher) -> Result<()> {
    compile_validated(spec).map(|_| ())
}

fn compile_validated(spec: &MaxmindGeolocationMatcher) -> Result<CompiledGeoMatcherInner> {
    let db_path = spec.db_path.trim();
    if db_path.is_empty() {
        return Err(Error::Config(
            "maxmind_geolocation requires a non-empty db_path".to_string(),
        ));
    }

    let rules = CompiledGeoRules::from_spec(spec)?;
    let db = load_or_reuse_mmdb(db_path)?;
    probe_schema(&db, db_path, rules.needs_country(), rules.needs_asn())?;

    Ok(CompiledGeoMatcherInner {
        db_path: db_path.to_string(),
        db,
        rules,
    })
}

fn fingerprint_file(db_path: &str) -> Result<MmdbFingerprint> {
    let path = Path::new(db_path);
    let canonical_path = std::fs::canonicalize(path).map_err(|err| {
        Error::Config(format!(
            "failed to inspect MaxMind DB at '{db_path}': {err}"
        ))
    })?;
    let meta = std::fs::metadata(&canonical_path).map_err(|err| {
        Error::Config(format!(
            "failed to inspect MaxMind DB at '{db_path}': {err}"
        ))
    })?;
    if !meta.is_file() {
        return Err(Error::Config(format!(
            "MaxMind DB path '{db_path}' is not a regular file"
        )));
    }
    let len = meta.len();
    if len == 0 {
        return Err(Error::Config(format!("MaxMind DB at '{db_path}' is empty")));
    }
    if len > MAX_MMDB_FILE_BYTES {
        return Err(Error::Config(format!(
            "MaxMind DB at '{db_path}' exceeds maximum size of {MAX_MMDB_FILE_BYTES} bytes ({len} bytes)"
        )));
    }

    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;

    Ok(MmdbFingerprint {
        canonical_path,
        len,
        modified: meta.modified().ok(),
        #[cfg(unix)]
        dev: meta.dev(),
        #[cfg(unix)]
        ino: meta.ino(),
    })
}

fn load_or_reuse_mmdb(db_path: &str) -> Result<Arc<LoadedMmdb>> {
    let fingerprint = fingerprint_file(db_path)?;

    {
        let cache = MMDB_CACHE
            .lock()
            .expect("MMDB cache mutex must not be poisoned");
        if let Some(existing) = cache.get(&fingerprint).and_then(Weak::upgrade) {
            return Ok(existing);
        }
    }

    let reader = Reader::open_readfile(&fingerprint.canonical_path)
        .map_err(|err| Error::Config(format!("invalid MaxMind DB at '{db_path}': {err}")))?;
    let loaded = Arc::new(LoadedMmdb {
        reader,
        probe: Mutex::new(SchemaProbeState::default()),
    });

    let mut cache = MMDB_CACHE
        .lock()
        .expect("MMDB cache mutex must not be poisoned");
    cache.retain(|_, weak| weak.strong_count() > 0);
    if let Some(existing) = cache.get(&fingerprint).and_then(Weak::upgrade) {
        return Ok(existing);
    }
    cache.insert(fingerprint, Arc::downgrade(&loaded));
    Ok(loaded)
}

fn probe_schema(
    db: &LoadedMmdb,
    db_path: &str,
    needs_country: bool,
    needs_asn: bool,
) -> Result<()> {
    let mut state = db
        .probe
        .lock()
        .expect("MMDB schema probe mutex must not be poisoned");

    let satisfied = |probe: &SchemaProbeState| {
        probe.has_any_non_empty_record
            && (!needs_country || probe.has_country_iso_code)
            && (!needs_asn || probe.has_asn)
    };

    if !satisfied(&state) && !state.scanned_full {
        let options = WithinOptions::default().skip_empty_values();
        let iter = db
            .reader
            .networks(options)
            .map_err(|err| Error::Config(format!("invalid MaxMind DB at '{db_path}': {err}")))?;

        let mut completed = true;
        for entry in iter {
            let result = entry.map_err(|err| {
                Error::Config(format!("invalid MaxMind DB at '{db_path}': {err}"))
            })?;
            if !result.has_data() {
                continue;
            }
            let Some(record) = result.decode::<GeoRecord<'_>>().map_err(|err| {
                Error::Config(format!(
                    "incompatible MaxMind DB record schema at '{db_path}': {err}"
                ))
            })?
            else {
                continue;
            };

            state.has_any_non_empty_record = true;
            if record.iso_code().is_some() {
                state.has_country_iso_code = true;
            }
            if record.asn_number().is_some() {
                state.has_asn = true;
            }

            if satisfied(&state) {
                completed = false;
                break;
            }
        }
        if completed {
            state.scanned_full = true;
        }
    }

    if !state.has_any_non_empty_record {
        return Err(Error::Config(format!(
            "MaxMind DB at '{db_path}' contains no non-empty records"
        )));
    }
    let db_type = &db.reader.metadata().database_type;
    if needs_country && !state.has_country_iso_code {
        return Err(Error::Config(format!(
            "MaxMind DB at '{db_path}' (database_type '{db_type}') does not contain country.iso_code or country_code records required by country rules"
        )));
    }
    if needs_asn && !state.has_asn {
        return Err(Error::Config(format!(
            "MaxMind DB at '{db_path}' (database_type '{db_type}') does not contain autonomous_system_number or asn records required by ASN rules"
        )));
    }
    Ok(())
}

// MARK: - Site-level `geoip2` / `geoip2_vars` placeholder lookups

/// 🗺️ Canonicalized `{geoip2.*}` placeholder values resolved for one request IP.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Geoip2Placeholders {
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub country_geoname_id: Option<String>,
    pub country_is_eu: Option<String>,
    pub continent_code: Option<String>,
    pub continent_name: Option<String>,
    pub continent_geoname_id: Option<String>,
    pub subdivisions_1_iso_code: Option<String>,
    pub subdivisions_1_name: Option<String>,
    pub subdivisions_1_geoname_id: Option<String>,
    pub city_name: Option<String>,
    pub city_geoname_id: Option<String>,
    pub postal_code: Option<String>,
    pub location_latitude: Option<String>,
    pub location_longitude: Option<String>,
    pub location_time_zone: Option<String>,
    pub location_accuracy_radius: Option<String>,
    pub location_metro_code: Option<String>,
    pub autonomous_system_number: Option<String>,
    pub autonomous_system_organization: Option<String>,
    pub as_domain: Option<String>,
}

impl Geoip2Placeholders {
    /// 🔍 Returns the resolved value for a `{geoip2.<field>}` key (or `""`).
    ///
    /// Accepts either the full `"geoip2.<field>"` placeholder name or the bare
    /// `<field>` suffix.
    #[must_use]
    pub fn get(&self, name: &str) -> &str {
        let suffix = name.strip_prefix("geoip2.").unwrap_or(name);
        match suffix {
            "country_code" => self.country_code.as_deref().unwrap_or(""),
            "country_name" => self.country_name.as_deref().unwrap_or(""),
            "country_geoname_id" => self.country_geoname_id.as_deref().unwrap_or(""),
            "country_is_eu" | "is_in_european_union" => self.country_is_eu.as_deref().unwrap_or(""),
            "continent_code" => self.continent_code.as_deref().unwrap_or(""),
            "continent_name" => self.continent_name.as_deref().unwrap_or(""),
            "continent_geoname_id" => self.continent_geoname_id.as_deref().unwrap_or(""),
            "subdivisions_1_iso_code" => self.subdivisions_1_iso_code.as_deref().unwrap_or(""),
            "subdivisions_1_name" => self.subdivisions_1_name.as_deref().unwrap_or(""),
            "subdivisions_1_geoname_id" => self.subdivisions_1_geoname_id.as_deref().unwrap_or(""),
            "city_name" => self.city_name.as_deref().unwrap_or(""),
            "city_geoname_id" => self.city_geoname_id.as_deref().unwrap_or(""),
            "postal_code" => self.postal_code.as_deref().unwrap_or(""),
            "location_latitude" => self.location_latitude.as_deref().unwrap_or(""),
            "location_longitude" => self.location_longitude.as_deref().unwrap_or(""),
            "location_time_zone" => self.location_time_zone.as_deref().unwrap_or(""),
            "location_accuracy_radius" => self.location_accuracy_radius.as_deref().unwrap_or(""),
            "location_metro_code" => self.location_metro_code.as_deref().unwrap_or(""),
            "autonomous_system_number" => self.autonomous_system_number.as_deref().unwrap_or(""),
            "autonomous_system_organization" => {
                self.autonomous_system_organization.as_deref().unwrap_or("")
            }
            "as_domain" => self.as_domain.as_deref().unwrap_or(""),
            _ => "",
        }
    }

    fn merge_record(&mut self, record: Geoip2Record<'_>) {
        fn set_non_empty(slot: &mut Option<String>, candidate: Option<&str>) {
            if slot.is_none()
                && let Some(value) = candidate.map(str::trim).filter(|value| !value.is_empty())
            {
                *slot = Some(value.to_string());
            }
        }
        fn set_u32(slot: &mut Option<String>, candidate: Option<u32>) {
            if slot.is_none()
                && let Some(value) = candidate
            {
                *slot = Some(value.to_string());
            }
        }

        // Country
        set_non_empty(&mut self.country_code, record.country_code());
        set_non_empty(&mut self.country_name, record.country_name_value());
        if let Some(country) = record.country.as_map() {
            set_u32(&mut self.country_geoname_id, country.geoname_id.0);
            if self.country_is_eu.is_none()
                && let Some(is_eu) = country.is_in_european_union
            {
                self.country_is_eu = Some(if is_eu { "true" } else { "false" }.to_string());
            }
        }

        // Continent
        set_non_empty(&mut self.continent_code, record.continent_code_value());
        set_non_empty(&mut self.continent_name, record.continent_name_value());
        if let Some(continent) = record.continent.as_map() {
            set_u32(&mut self.continent_geoname_id, continent.geoname_id.0);
        }

        // Subdivision 1 (or IPinfo flat region / region_code)
        if let Some(sub) = record.subdivisions.first() {
            set_non_empty(&mut self.subdivisions_1_iso_code, sub.iso_code);
            set_non_empty(&mut self.subdivisions_1_name, sub.names.en_or_first());
            set_u32(&mut self.subdivisions_1_geoname_id, sub.geoname_id.0);
        }
        set_non_empty(&mut self.subdivisions_1_iso_code, record.region_code);
        set_non_empty(&mut self.subdivisions_1_name, record.region);

        // City
        set_non_empty(&mut self.city_name, record.city.name());
        if let Some(city) = record.city.as_map() {
            set_u32(&mut self.city_geoname_id, city.geoname_id.0);
        }

        // Postal
        set_non_empty(
            &mut self.postal_code,
            record
                .postal
                .as_ref()
                .and_then(|postal| postal.code)
                .or(record.postal_code),
        );

        // Location
        if self.location_latitude.is_none()
            && let Some(lat) = record
                .location
                .as_ref()
                .and_then(|loc| loc.latitude.0)
                .or(record.latitude.0)
                .filter(|val| val.is_finite())
        {
            self.location_latitude = Some(lat.to_string());
        }
        if self.location_longitude.is_none()
            && let Some(lon) = record
                .location
                .as_ref()
                .and_then(|loc| loc.longitude.0)
                .or(record.longitude.0)
                .filter(|val| val.is_finite())
        {
            self.location_longitude = Some(lon.to_string());
        }
        set_non_empty(
            &mut self.location_time_zone,
            record
                .location
                .as_ref()
                .and_then(|loc| loc.time_zone)
                .or(record.timezone)
                .or(record.time_zone),
        );
        set_u32(
            &mut self.location_accuracy_radius,
            record
                .location
                .as_ref()
                .and_then(|loc| loc.accuracy_radius.0)
                .or(record.radius.0),
        );
        set_u32(
            &mut self.location_metro_code,
            record.location.as_ref().and_then(|loc| loc.metro_code.0),
        );

        // ASN
        set_u32(&mut self.autonomous_system_number, record.asn_number());
        set_non_empty(
            &mut self.autonomous_system_organization,
            record.asn_organization(),
        );
        set_non_empty(&mut self.as_domain, record.as_domain);
    }
}

#[derive(Default)]
struct LocalizedName<'a>(Option<&'a str>);

impl<'a> LocalizedName<'a> {
    fn en_or_first(&self) -> Option<&'a str> {
        self.0
    }
}

impl<'de: 'a, 'a> serde::Deserialize<'de> for LocalizedName<'a> {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = LocalizedName<'de>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a map of locale codes to localized names")
            }

            fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(LocalizedName(None))
            }

            fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(LocalizedName(None))
            }

            fn visit_map<M>(self, mut map: M) -> std::result::Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut en_name: Option<&'de str> = None;
                let mut fallback: Option<&'de str> = None;
                while let Some(lang) = map.next_key::<&'de str>()? {
                    let value = map.next_value::<Option<&'de str>>()?;
                    let Some(text) = value.map(str::trim).filter(|text| !text.is_empty()) else {
                        continue;
                    };
                    if lang.eq_ignore_ascii_case("en") {
                        en_name = Some(text);
                    } else if fallback.is_none() {
                        fallback = Some(text);
                    }
                }
                Ok(LocalizedName(en_name.or(fallback)))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Deserialize, Default)]
struct Geoip2CountryRecord<'a> {
    #[serde(default, borrow)]
    iso_code: Option<&'a str>,
    #[serde(default)]
    geoname_id: FlexibleU32,
    #[serde(default)]
    is_in_european_union: Option<bool>,
    #[serde(default, borrow)]
    names: LocalizedName<'a>,
}

#[derive(Default)]
enum Geoip2CountryField<'a> {
    #[default]
    Missing,
    Map(Geoip2CountryRecord<'a>),
    Flat(&'a str),
}

impl<'a> Geoip2CountryField<'a> {
    fn as_map(&self) -> Option<&Geoip2CountryRecord<'a>> {
        match self {
            Self::Map(record) => Some(record),
            Self::Flat(_) | Self::Missing => None,
        }
    }

    fn iso_code(&self) -> Option<&'a str> {
        match self {
            Self::Map(record) => record.iso_code,
            Self::Flat(raw)
                if raw.len() == 2 && raw.as_bytes().iter().all(u8::is_ascii_alphabetic) =>
            {
                Some(*raw)
            }
            Self::Flat(_) | Self::Missing => None,
        }
    }

    fn country_name(&self) -> Option<&'a str> {
        match self {
            Self::Map(record) => record.names.en_or_first(),
            Self::Flat(raw)
                if !(raw.len() == 2 && raw.as_bytes().iter().all(u8::is_ascii_alphabetic)) =>
            {
                Some(*raw)
            }
            Self::Flat(_) | Self::Missing => None,
        }
    }
}

impl<'de: 'a, 'a> serde::Deserialize<'de> for Geoip2CountryField<'a> {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Geoip2CountryField<'de>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a country object or string")
            }

            fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(Geoip2CountryField::Missing)
            }

            fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(Geoip2CountryField::Missing)
            }

            fn visit_borrowed_str<E>(self, v: &'de str) -> std::result::Result<Self::Value, E> {
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    Ok(Geoip2CountryField::Missing)
                } else {
                    Ok(Geoip2CountryField::Flat(trimmed))
                }
            }

            fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if v.trim().is_empty() {
                    Ok(Geoip2CountryField::Missing)
                } else {
                    Err(E::custom("expected borrowed UTF-8 slice for country"))
                }
            }

            fn visit_map<M>(self, map: M) -> std::result::Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let record = Geoip2CountryRecord::deserialize(
                    serde::de::value::MapAccessDeserializer::new(map),
                )?;
                Ok(Geoip2CountryField::Map(record))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Deserialize, Default)]
struct Geoip2ContinentRecord<'a> {
    #[serde(default, borrow)]
    code: Option<&'a str>,
    #[serde(default)]
    geoname_id: FlexibleU32,
    #[serde(default, borrow)]
    names: LocalizedName<'a>,
}

#[derive(Default)]
enum Geoip2ContinentField<'a> {
    #[default]
    Missing,
    Map(Geoip2ContinentRecord<'a>),
    Flat(&'a str),
}

impl<'a> Geoip2ContinentField<'a> {
    fn as_map(&self) -> Option<&Geoip2ContinentRecord<'a>> {
        match self {
            Self::Map(record) => Some(record),
            Self::Flat(_) | Self::Missing => None,
        }
    }

    fn code(&self) -> Option<&'a str> {
        match self {
            Self::Map(record) => record.code,
            Self::Flat(raw)
                if raw.len() == 2 && raw.as_bytes().iter().all(u8::is_ascii_alphabetic) =>
            {
                Some(*raw)
            }
            Self::Flat(_) | Self::Missing => None,
        }
    }

    fn name(&self) -> Option<&'a str> {
        match self {
            Self::Map(record) => record.names.en_or_first(),
            Self::Flat(raw)
                if !(raw.len() == 2 && raw.as_bytes().iter().all(u8::is_ascii_alphabetic)) =>
            {
                Some(*raw)
            }
            Self::Flat(_) | Self::Missing => None,
        }
    }
}

impl<'de: 'a, 'a> serde::Deserialize<'de> for Geoip2ContinentField<'a> {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Geoip2ContinentField<'de>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a continent object or string")
            }

            fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(Geoip2ContinentField::Missing)
            }

            fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(Geoip2ContinentField::Missing)
            }

            fn visit_borrowed_str<E>(self, v: &'de str) -> std::result::Result<Self::Value, E> {
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    Ok(Geoip2ContinentField::Missing)
                } else {
                    Ok(Geoip2ContinentField::Flat(trimmed))
                }
            }

            fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if v.trim().is_empty() {
                    Ok(Geoip2ContinentField::Missing)
                } else {
                    Err(E::custom("expected borrowed UTF-8 slice for continent"))
                }
            }

            fn visit_map<M>(self, map: M) -> std::result::Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let record = Geoip2ContinentRecord::deserialize(
                    serde::de::value::MapAccessDeserializer::new(map),
                )?;
                Ok(Geoip2ContinentField::Map(record))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Deserialize, Default)]
struct Geoip2Subdivision<'a> {
    #[serde(default, borrow)]
    iso_code: Option<&'a str>,
    #[serde(default)]
    geoname_id: FlexibleU32,
    #[serde(default, borrow)]
    names: LocalizedName<'a>,
}

#[derive(Deserialize, Default)]
struct Geoip2CityRecord<'a> {
    #[serde(default)]
    geoname_id: FlexibleU32,
    #[serde(default, borrow)]
    names: LocalizedName<'a>,
}

#[derive(Default)]
enum Geoip2CityField<'a> {
    #[default]
    Missing,
    Map(Geoip2CityRecord<'a>),
    Flat(&'a str),
}

impl<'a> Geoip2CityField<'a> {
    fn as_map(&self) -> Option<&Geoip2CityRecord<'a>> {
        match self {
            Self::Map(record) => Some(record),
            Self::Flat(_) | Self::Missing => None,
        }
    }

    fn name(&self) -> Option<&'a str> {
        match self {
            Self::Map(record) => record.names.en_or_first(),
            Self::Flat(raw) => Some(*raw),
            Self::Missing => None,
        }
    }
}

impl<'de: 'a, 'a> serde::Deserialize<'de> for Geoip2CityField<'a> {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Geoip2CityField<'de>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a city object or string")
            }

            fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(Geoip2CityField::Missing)
            }

            fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(Geoip2CityField::Missing)
            }

            fn visit_borrowed_str<E>(self, v: &'de str) -> std::result::Result<Self::Value, E> {
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    Ok(Geoip2CityField::Missing)
                } else {
                    Ok(Geoip2CityField::Flat(trimmed))
                }
            }

            fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if v.trim().is_empty() {
                    Ok(Geoip2CityField::Missing)
                } else {
                    Err(E::custom("expected borrowed UTF-8 slice for city"))
                }
            }

            fn visit_map<M>(self, map: M) -> std::result::Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let record = Geoip2CityRecord::deserialize(
                    serde::de::value::MapAccessDeserializer::new(map),
                )?;
                Ok(Geoip2CityField::Map(record))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Deserialize, Default)]
struct Geoip2Postal<'a> {
    #[serde(default, borrow)]
    code: Option<&'a str>,
}

#[derive(Deserialize, Default)]
struct Geoip2Location<'a> {
    #[serde(default)]
    latitude: FlexibleF64,
    #[serde(default)]
    longitude: FlexibleF64,
    #[serde(default, borrow)]
    time_zone: Option<&'a str>,
    #[serde(default)]
    accuracy_radius: FlexibleU32,
    #[serde(default)]
    metro_code: FlexibleU32,
}

#[derive(Deserialize, Default)]
struct Geoip2Traits<'a> {
    #[serde(default)]
    autonomous_system_number: FlexibleU32,
    #[serde(default, borrow)]
    autonomous_system_organization: Option<&'a str>,
}

#[derive(Default)]
struct FlexibleF64(Option<f64>);

impl<'de> serde::Deserialize<'de> for FlexibleF64 {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = FlexibleF64;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a float, integer, or numeric string")
            }

            fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(FlexibleF64(None))
            }

            fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(FlexibleF64(None))
            }

            fn visit_f64<E>(self, v: f64) -> std::result::Result<Self::Value, E> {
                Ok(FlexibleF64(v.is_finite().then_some(v)))
            }

            fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(FlexibleF64(Some(v as f64)))
            }

            fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(FlexibleF64(Some(v as f64)))
            }

            fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E> {
                let parsed = v.trim().parse::<f64>().ok().filter(|val| val.is_finite());
                Ok(FlexibleF64(parsed))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Default)]
struct FlexibleU32(Option<u32>);

impl<'de> serde::Deserialize<'de> for FlexibleU32 {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = FlexibleU32;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an unsigned integer or numeric string")
            }

            fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(FlexibleU32(None))
            }

            fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(FlexibleU32(None))
            }

            fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(FlexibleU32(u32::try_from(v).ok()))
            }

            fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(FlexibleU32(u32::try_from(v).ok()))
            }

            fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E> {
                Ok(FlexibleU32(v.trim().parse::<u32>().ok()))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Deserialize, Default)]
struct Geoip2Record<'a> {
    #[serde(default, borrow)]
    country: Geoip2CountryField<'a>,
    #[serde(default, borrow)]
    country_code: Option<&'a str>,
    #[serde(default, borrow)]
    country_name: Option<&'a str>,
    #[serde(default, borrow)]
    continent: Geoip2ContinentField<'a>,
    #[serde(default, borrow)]
    continent_code: Option<&'a str>,
    #[serde(default, borrow)]
    subdivisions: Vec<Geoip2Subdivision<'a>>,
    #[serde(default, borrow)]
    region: Option<&'a str>,
    #[serde(default, borrow)]
    region_code: Option<&'a str>,
    #[serde(default, borrow)]
    city: Geoip2CityField<'a>,
    #[serde(default, borrow)]
    postal: Option<Geoip2Postal<'a>>,
    #[serde(default, borrow)]
    postal_code: Option<&'a str>,
    #[serde(default, borrow)]
    location: Option<Geoip2Location<'a>>,
    #[serde(default)]
    latitude: FlexibleF64,
    #[serde(default)]
    longitude: FlexibleF64,
    #[serde(default, borrow)]
    timezone: Option<&'a str>,
    #[serde(default, borrow)]
    time_zone: Option<&'a str>,
    #[serde(default)]
    radius: FlexibleU32,
    #[serde(default)]
    autonomous_system_number: FlexibleU32,
    #[serde(default, borrow)]
    autonomous_system_organization: Option<&'a str>,
    #[serde(default)]
    asn: AsnField,
    #[serde(default, borrow)]
    as_name: Option<&'a str>,
    #[serde(default, borrow)]
    as_domain: Option<&'a str>,
    #[serde(default, borrow)]
    traits: Option<Geoip2Traits<'a>>,
}

impl Geoip2Record<'_> {
    fn country_code(&self) -> Option<&str> {
        self.country
            .iso_code()
            .filter(|code| !code.is_empty())
            .or_else(|| self.country_code.filter(|code| !code.is_empty()))
    }

    fn country_name_value(&self) -> Option<&str> {
        self.country
            .country_name()
            .filter(|name| !name.is_empty())
            .or_else(|| self.country_name.filter(|name| !name.is_empty()))
    }

    fn continent_code_value(&self) -> Option<&str> {
        self.continent
            .code()
            .filter(|code| !code.is_empty())
            .or_else(|| self.continent_code.filter(|code| !code.is_empty()))
    }

    fn continent_name_value(&self) -> Option<&str> {
        self.continent.name().filter(|name| !name.is_empty())
    }

    fn asn_number(&self) -> Option<u32> {
        self.autonomous_system_number.0.or(self.asn.0).or_else(|| {
            self.traits
                .as_ref()
                .and_then(|traits| traits.autonomous_system_number.0)
        })
    }

    fn asn_organization(&self) -> Option<&str> {
        self.autonomous_system_organization
            .filter(|org| !org.is_empty())
            .or_else(|| self.as_name.filter(|org| !org.is_empty()))
            .or_else(|| {
                self.traits
                    .as_ref()
                    .and_then(|traits| traits.autonomous_system_organization)
                    .filter(|org| !org.is_empty())
            })
    }
}

fn validate_edition_id(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::Config(
            "geoip2 editionID entries must not be empty".to_string(),
        ));
    }
    let mut components = Path::new(trimmed).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) if !trimmed.contains('\\') => Ok(trimmed.to_string()),
        _ => Err(Error::Config(format!(
            "invalid geoip2 editionID '{trimmed}': expected a plain filename without path separators"
        ))),
    }
}

/// 📂 Resolves global `geoip2` configuration (`databaseDirectory`, `editionID`, `db_path`)
/// into an ordered, deduplicated list of `.mmdb` file paths.
pub fn resolve_geoip2_paths(config: &Geoip2Config) -> Result<Vec<String>> {
    let dir = match config.database_directory.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(Error::Config(
                    "geoip2 databaseDirectory must not be empty".to_string(),
                ));
            }
            Some(Path::new(trimmed))
        }
        None => None,
    };

    if !config.edition_ids.is_empty() && dir.is_none() {
        return Err(Error::Config(
            "geoip2 editionID requires databaseDirectory to be set".to_string(),
        ));
    }

    let mut resolved = Vec::new();
    let mut seen = HashSet::new();

    let push_unique = |out: &mut Vec<String>, seen: &mut HashSet<String>, path: String| {
        if seen.insert(path.clone()) {
            out.push(path);
        }
    };

    if let Some(base_dir) = dir {
        let editions: Vec<String> = if config.edition_ids.is_empty() && config.db_paths.is_empty() {
            vec!["GeoLite2-City".to_string()]
        } else {
            config
                .edition_ids
                .iter()
                .map(|raw| validate_edition_id(raw))
                .collect::<Result<Vec<_>>>()?
        };

        for edition in editions {
            let file_name = if edition
                .get(edition.len().saturating_sub(5)..)
                .is_some_and(|tail| tail.eq_ignore_ascii_case(".mmdb"))
            {
                edition
            } else {
                format!("{edition}.mmdb")
            };
            push_unique(
                &mut resolved,
                &mut seen,
                base_dir.join(file_name).to_string_lossy().into_owned(),
            );
        }
    }

    for raw in &config.db_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(Error::Config(
                "geoip2 db_path entries must not be empty".to_string(),
            ));
        }
        push_unique(&mut resolved, &mut seen, trimmed.to_string());
    }

    if resolved.is_empty() {
        return Err(Error::Config(
            "geoip2 requires at least databaseDirectory or db_path".to_string(),
        ));
    }

    Ok(resolved)
}

fn load_and_probe_geoip2_mmdb(db_path: &str) -> Result<Arc<LoadedMmdb>> {
    let db = load_or_reuse_mmdb(db_path)?;
    {
        let mut state = db
            .probe
            .lock()
            .expect("MMDB schema probe mutex must not be poisoned");
        if !state.has_valid_geoip2_record {
            let options = WithinOptions::default().skip_empty_values();
            let iter = db.reader.networks(options).map_err(|err| {
                Error::Config(format!("invalid MaxMind DB at '{db_path}': {err}"))
            })?;
            for entry in iter {
                let result = entry.map_err(|err| {
                    Error::Config(format!("invalid MaxMind DB at '{db_path}': {err}"))
                })?;
                if !result.has_data() {
                    continue;
                }
                let Some(_record) = result.decode::<Geoip2Record<'_>>().map_err(|err| {
                    Error::Config(format!(
                        "incompatible GeoIP2 DB record schema at '{db_path}': {err}"
                    ))
                })?
                else {
                    continue;
                };
                state.has_any_non_empty_record = true;
                state.has_valid_geoip2_record = true;
                break;
            }
            if !state.has_valid_geoip2_record {
                return Err(Error::Config(format!(
                    "MaxMind DB at '{db_path}' contains no non-empty records"
                )));
            }
        }
    }
    Ok(db)
}

/// 🧪 Validates global `geoip2` configuration and opens/probes every resolved MMDB.
pub fn validate_geoip2_global_config(config: &Geoip2Config) -> Result<Vec<String>> {
    let paths = resolve_geoip2_paths(config)?;
    for path in &paths {
        load_and_probe_geoip2_mmdb(path)?;
    }
    Ok(paths)
}

/// 🧪 Validates site-level `geoip2_vars` configuration and all resolved MMDB files.
pub fn validate_geoip2_vars(config: &Geoip2VarsConfig) -> Result<()> {
    if config.db_paths.is_empty() {
        return Err(Error::Config(
            "geoip2_vars requires global geoip2 { databaseDirectory ... } or db_path with at least one MMDB database"
                .to_string(),
        ));
    }
    for raw in &config.db_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(Error::Config(
                "geoip2_vars db_paths entries must not be empty".to_string(),
            ));
        }
        load_and_probe_geoip2_mmdb(trimmed)?;
    }
    Ok(())
}

/// 🌍 Precomputed runtime handle for lazy request-time `{geoip2.*}` lookups.
#[derive(Clone)]
pub struct CompiledGeoip2Vars {
    dbs: Vec<(String, Arc<LoadedMmdb>)>,
}

impl fmt::Debug for CompiledGeoip2Vars {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let paths: Vec<&str> = self.dbs.iter().map(|(path, _)| path.as_str()).collect();
        f.debug_struct("CompiledGeoip2Vars")
            .field("db_paths", &paths)
            .finish()
    }
}

impl CompiledGeoip2Vars {
    /// 🏗️ Opens (or reuses cached) MMDB readers for the validated paths in order.
    pub fn compile(config: &Geoip2VarsConfig) -> Result<Self> {
        let mut dbs = Vec::with_capacity(config.db_paths.len());
        for raw in &config.db_paths {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(Error::Config(
                    "geoip2_vars db_paths entries must not be empty".to_string(),
                ));
            }
            let db = load_and_probe_geoip2_mmdb(trimmed)?;
            dbs.push((trimmed.to_string(), db));
        }
        if dbs.is_empty() {
            return Err(Error::Config(
                "geoip2_vars requires at least one configured MMDB database".to_string(),
            ));
        }
        Ok(Self { dbs })
    }

    /// 🔍 Looks up `ip` (canonicalized) across configured MMDBs in declaration order.
    ///
    /// Earlier databases take precedence on populated fields, while later
    /// databases fill missing fields (for example `GeoLite2-City.mmdb` followed
    /// by `GeoLite2-ASN.mmdb`).
    #[must_use]
    pub fn lookup(&self, ip: IpAddr) -> Geoip2Placeholders {
        let canonical = ip.to_canonical();
        let mut out = Geoip2Placeholders::default();
        for (_, db) in &self.dbs {
            let Ok(lookup) = db.reader.lookup(canonical) else {
                continue;
            };
            if let Ok(Some(record)) = lookup.decode::<Geoip2Record<'_>>() {
                out.merge_record(record);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tempfile::TempDir;

    /// 🛠️ Minimal pure-Rust MaxMind DB v2 encoder for deterministic test fixtures.
    #[derive(Clone)]
    enum MmdbValue<'a> {
        Str(&'a str),
        Bool(bool),
        U16(u16),
        U32(u32),
        U64(u64),
        F64(f64),
        Array(Vec<MmdbValue<'a>>),
        Map(Vec<(&'a str, MmdbValue<'a>)>),
    }

    fn encode_header(buf: &mut Vec<u8>, type_code: usize, size: usize) {
        assert!(
            size < 285,
            "test MMDB encoder keeps container/scalar len < 285"
        );
        let (size_nibble, extra) = if size < 29 {
            (size as u8, None)
        } else {
            (29u8, Some((size - 29) as u8))
        };
        if type_code <= 7 {
            buf.push(((type_code as u8) << 5) | size_nibble);
        } else {
            buf.push(size_nibble);
            buf.push((type_code - 7) as u8);
        }
        if let Some(extra) = extra {
            buf.push(extra);
        }
    }

    fn encode_uint(buf: &mut Vec<u8>, type_code: usize, val: u64) {
        let bytes = val.to_be_bytes();
        let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        let trimmed = &bytes[first_nz..];
        encode_header(buf, type_code, trimmed.len());
        buf.extend_from_slice(trimmed);
    }

    fn encode_value(buf: &mut Vec<u8>, value: &MmdbValue<'_>) {
        match value {
            MmdbValue::Str(s) => {
                encode_header(buf, 2, s.len());
                buf.extend_from_slice(s.as_bytes());
            }
            MmdbValue::Bool(b) => encode_header(buf, 14, usize::from(*b)),
            MmdbValue::U16(n) => encode_uint(buf, 5, u64::from(*n)),
            MmdbValue::U32(n) => encode_uint(buf, 6, u64::from(*n)),
            MmdbValue::U64(n) => encode_uint(buf, 9, *n),
            MmdbValue::F64(n) => {
                encode_header(buf, 3, 8);
                buf.extend_from_slice(&n.to_bits().to_be_bytes());
            }
            MmdbValue::Array(items) => {
                encode_header(buf, 11, items.len());
                for item in items {
                    encode_value(buf, item);
                }
            }
            MmdbValue::Map(entries) => {
                encode_header(buf, 7, entries.len());
                for (key, val) in entries {
                    encode_value(buf, &MmdbValue::Str(key));
                    encode_value(buf, val);
                }
            }
        }
    }

    #[derive(Clone, Default)]
    struct TrieNode {
        left: Option<usize>,
        right: Option<usize>,
        data_offset: Option<usize>,
        left_data: Option<usize>,
        right_data: Option<usize>,
    }

    struct MmdbCidr<'a> {
        ip: IpAddr,
        prefix_len: u8,
        value: MmdbValue<'a>,
    }

    fn build_mmdb_bytes(ip_version: u16, db_type: &str, records: &[MmdbCidr<'_>]) -> Vec<u8> {
        let max_bits: usize = if ip_version == 6 { 128 } else { 32 };
        let mut nodes = vec![TrieNode::default()];
        let mut data_section = Vec::new();

        for entry in records {
            let data_offset = data_section.len();
            encode_value(&mut data_section, &entry.value);

            let (bits, depth): (u128, usize) = match (ip_version, entry.ip) {
                (4, IpAddr::V4(v4)) => (
                    u128::from(v4.to_bits()) << 96,
                    usize::from(entry.prefix_len),
                ),
                (6, IpAddr::V4(v4)) => {
                    (u128::from(v4.to_bits()), 96 + usize::from(entry.prefix_len))
                }
                (6, IpAddr::V6(v6)) => (v6.to_bits(), usize::from(entry.prefix_len)),
                _ => panic!("IPv6 CIDR cannot be encoded into IPv4-only test DB"),
            };

            let mut cur = 0usize;
            for bit_idx in 0..depth {
                let bit = ((bits >> (127 - bit_idx)) & 1) == 1;
                if bit_idx + 1 == depth {
                    if bit {
                        nodes[cur].right_data = Some(data_offset);
                    } else {
                        nodes[cur].left_data = Some(data_offset);
                    }
                } else {
                    let next = if bit {
                        nodes[cur].right
                    } else {
                        nodes[cur].left
                    };
                    cur = match next {
                        Some(idx) => idx,
                        None => {
                            let idx = nodes.len();
                            nodes.push(TrieNode::default());
                            if bit {
                                nodes[cur].right = Some(idx);
                            } else {
                                nodes[cur].left = Some(idx);
                            }
                            idx
                        }
                    };
                }
            }
            if depth == 0 {
                nodes[0].data_offset = Some(data_offset);
            }
        }

        let node_count = nodes.len();
        let encode_child = |child: Option<usize>, data: Option<usize>| -> u32 {
            if let Some(offset) = data {
                (node_count + 16 + offset) as u32
            } else if let Some(idx) = child {
                idx as u32
            } else {
                node_count as u32
            }
        };

        let mut out = Vec::with_capacity(node_count * 6 + 16 + data_section.len() + 128);
        for node in &nodes {
            let left = encode_child(node.left, node.left_data.or(node.data_offset));
            let right = encode_child(node.right, node.right_data.or(node.data_offset));
            out.extend_from_slice(&left.to_be_bytes()[1..4]);
            out.extend_from_slice(&right.to_be_bytes()[1..4]);
        }

        // 16 zero-byte separator + data section
        out.resize(out.len() + 16, 0);
        out.extend_from_slice(&data_section);

        // Metadata section
        let _ = max_bits;
        out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        let meta = MmdbValue::Map(vec![
            ("binary_format_major_version", MmdbValue::U16(2)),
            ("binary_format_minor_version", MmdbValue::U16(0)),
            ("build_epoch", MmdbValue::U64(1_796_000_000)),
            ("database_type", MmdbValue::Str(db_type)),
            (
                "description",
                MmdbValue::Map(vec![("en", MmdbValue::Str("Pingclair test fixture"))]),
            ),
            ("ip_version", MmdbValue::U16(ip_version)),
            ("languages", MmdbValue::Array(vec![MmdbValue::Str("en")])),
            ("node_count", MmdbValue::U32(node_count as u32)),
            ("record_size", MmdbValue::U16(24)),
        ]);
        encode_value(&mut out, &meta);
        out
    }

    fn country_primary_bytes() -> Vec<u8> {
        build_mmdb_bytes(
            6,
            "Custom-Country",
            &[
                MmdbCidr {
                    ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)),
                    prefix_len: 24,
                    value: MmdbValue::Map(vec![(
                        "country",
                        MmdbValue::Map(vec![("iso_code", MmdbValue::Str("US"))]),
                    )]),
                },
                MmdbCidr {
                    ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
                    prefix_len: 24,
                    value: MmdbValue::Map(vec![(
                        "country",
                        MmdbValue::Map(vec![("iso_code", MmdbValue::Str("TW"))]),
                    )]),
                },
                MmdbCidr {
                    ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
                    prefix_len: 24,
                    value: MmdbValue::Map(vec![(
                        "country",
                        MmdbValue::Map(vec![("iso_code", MmdbValue::Str("RU"))]),
                    )]),
                },
                MmdbCidr {
                    ip: IpAddr::V6("2001:db8:1::".parse::<Ipv6Addr>().unwrap()),
                    prefix_len: 48,
                    value: MmdbValue::Map(vec![(
                        "country",
                        MmdbValue::Map(vec![("iso_code", MmdbValue::Str("TW"))]),
                    )]),
                },
                MmdbCidr {
                    ip: IpAddr::V6("2001:db8:2::".parse::<Ipv6Addr>().unwrap()),
                    prefix_len: 48,
                    value: MmdbValue::Map(vec![(
                        "country",
                        MmdbValue::Map(vec![("iso_code", MmdbValue::Str("KP"))]),
                    )]),
                },
                MmdbCidr {
                    ip: IpAddr::V6("2001:db8:3::".parse::<Ipv6Addr>().unwrap()),
                    prefix_len: 48,
                    value: MmdbValue::Map(vec![("country", MmdbValue::Map(vec![]))]),
                },
                MmdbCidr {
                    ip: IpAddr::V6("2001:db8:4::".parse::<Ipv6Addr>().unwrap()),
                    prefix_len: 48,
                    value: MmdbValue::Map(vec![(
                        "country",
                        MmdbValue::Map(vec![("iso_code", MmdbValue::Str(""))]),
                    )]),
                },
            ],
        )
    }

    fn country_rotated_bytes() -> Vec<u8> {
        build_mmdb_bytes(
            6,
            "Custom-Country-Rotated",
            &[
                MmdbCidr {
                    ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)),
                    prefix_len: 24,
                    value: MmdbValue::Map(vec![(
                        "country",
                        MmdbValue::Map(vec![("iso_code", MmdbValue::Str("JP"))]),
                    )]),
                },
                MmdbCidr {
                    ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
                    prefix_len: 24,
                    value: MmdbValue::Map(vec![(
                        "country",
                        MmdbValue::Map(vec![("iso_code", MmdbValue::Str("DE"))]),
                    )]),
                },
                MmdbCidr {
                    ip: IpAddr::V6("2001:db8:1::".parse::<Ipv6Addr>().unwrap()),
                    prefix_len: 48,
                    value: MmdbValue::Map(vec![(
                        "country",
                        MmdbValue::Map(vec![("iso_code", MmdbValue::Str("GB"))]),
                    )]),
                },
            ],
        )
    }

    fn asn_primary_bytes() -> Vec<u8> {
        build_mmdb_bytes(
            6,
            "Custom-ASN",
            &[
                MmdbCidr {
                    ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)),
                    prefix_len: 24,
                    value: MmdbValue::Map(vec![
                        ("autonomous_system_number", MmdbValue::U32(64496)),
                        (
                            "autonomous_system_organization",
                            MmdbValue::Str("Example US"),
                        ),
                    ]),
                },
                MmdbCidr {
                    ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
                    prefix_len: 24,
                    value: MmdbValue::Map(vec![(
                        "autonomous_system_number",
                        MmdbValue::U32(64512),
                    )]),
                },
                MmdbCidr {
                    ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
                    prefix_len: 24,
                    value: MmdbValue::Map(vec![(
                        "autonomous_system_number",
                        MmdbValue::U32(15169),
                    )]),
                },
                MmdbCidr {
                    ip: IpAddr::V6("2001:db8:1::".parse::<Ipv6Addr>().unwrap()),
                    prefix_len: 48,
                    value: MmdbValue::Map(vec![(
                        "autonomous_system_number",
                        MmdbValue::U32(64496),
                    )]),
                },
                MmdbCidr {
                    ip: IpAddr::V6("2001:db8:2::".parse::<Ipv6Addr>().unwrap()),
                    prefix_len: 48,
                    value: MmdbValue::Map(vec![("autonomous_system_number", MmdbValue::U32(0))]),
                },
            ],
        )
    }

    fn combined_primary_bytes() -> Vec<u8> {
        build_mmdb_bytes(
            6,
            "Custom-Combined",
            &[
                MmdbCidr {
                    ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)),
                    prefix_len: 24,
                    value: MmdbValue::Map(vec![
                        (
                            "country",
                            MmdbValue::Map(vec![("iso_code", MmdbValue::Str("US"))]),
                        ),
                        ("autonomous_system_number", MmdbValue::U32(64496)),
                    ]),
                },
                MmdbCidr {
                    ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
                    prefix_len: 24,
                    value: MmdbValue::Map(vec![
                        (
                            "country",
                            MmdbValue::Map(vec![("iso_code", MmdbValue::Str("US"))]),
                        ),
                        ("autonomous_system_number", MmdbValue::U32(64512)),
                    ]),
                },
                MmdbCidr {
                    ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
                    prefix_len: 24,
                    value: MmdbValue::Map(vec![
                        (
                            "country",
                            MmdbValue::Map(vec![("iso_code", MmdbValue::Str("DE"))]),
                        ),
                        ("autonomous_system_number", MmdbValue::U32(64496)),
                    ]),
                },
                MmdbCidr {
                    ip: IpAddr::V6("2001:db8:1::".parse::<Ipv6Addr>().unwrap()),
                    prefix_len: 48,
                    value: MmdbValue::Map(vec![
                        (
                            "country",
                            MmdbValue::Map(vec![("iso_code", MmdbValue::Str("TW"))]),
                        ),
                        ("autonomous_system_number", MmdbValue::U32(15169)),
                    ]),
                },
            ],
        )
    }

    fn empty_primary_bytes() -> Vec<u8> {
        build_mmdb_bytes(6, "Custom-Empty", &[])
    }

    fn ipinfo_lite_primary_bytes() -> Vec<u8> {
        build_mmdb_bytes(
            6,
            "ipinfo_lite.mmdb",
            &[
                MmdbCidr {
                    ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)),
                    prefix_len: 24,
                    value: MmdbValue::Map(vec![
                        ("country_code", MmdbValue::Str("US")),
                        ("country", MmdbValue::Str("United States")),
                        ("continent_code", MmdbValue::Str("NA")),
                        ("asn", MmdbValue::Str("AS13335")),
                        ("as_name", MmdbValue::Str("Cloudflare, Inc.")),
                    ]),
                },
                MmdbCidr {
                    ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
                    prefix_len: 24,
                    value: MmdbValue::Map(vec![
                        ("country_code", MmdbValue::Str("US")),
                        ("country", MmdbValue::Str("United States")),
                        ("asn", MmdbValue::Str("AS15169")),
                    ]),
                },
                MmdbCidr {
                    ip: IpAddr::V6("2001:db8:1::".parse::<Ipv6Addr>().unwrap()),
                    prefix_len: 48,
                    value: MmdbValue::Map(vec![
                        ("country_code", MmdbValue::Str("TW")),
                        ("country", MmdbValue::Str("Taiwan")),
                        ("asn", MmdbValue::Str("AS3462")),
                    ]),
                },
                MmdbCidr {
                    ip: IpAddr::V6("2001:db8:5::".parse::<Ipv6Addr>().unwrap()),
                    prefix_len: 48,
                    value: MmdbValue::Map(vec![
                        ("country_code", MmdbValue::Str("")),
                        ("country", MmdbValue::Str("")),
                        ("asn", MmdbValue::Str("")),
                    ]),
                },
            ],
        )
    }

    fn write_test_file(dir: &TempDir, name: &str, bytes: &[u8]) -> String {
        let path = dir.path().join(name);
        fs::write(&path, bytes).expect("write test mmdb");
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn asn_and_country_parsers_match_upstream_rules() {
        assert_eq!(parse_asn_token("64496").unwrap(), 64496);
        assert_eq!(parse_asn_token("AS64496").unwrap(), 64496);
        assert_eq!(parse_asn_token("as64496").unwrap(), 64496);
        assert_eq!(parse_asn_token("0").unwrap(), 0);
        assert!(parse_asn_token("AS-EXAMPLE").is_err());
        assert!(parse_asn_token("AS").is_err());
        assert!(parse_asn_token("+64496").is_err());
        assert!(parse_asn_token("-1").is_err());
        assert!(parse_asn_token("").is_err());

        assert_eq!(validate_country_code("us").unwrap(), "US");
        assert_eq!(validate_country_code("TW").unwrap(), "TW");
        assert_eq!(validate_country_code("unk").unwrap(), "UNK");
        assert!(validate_country_code("USA").is_err());
        assert!(validate_country_code("12").is_err());
        assert!(validate_country_code("").is_err());
    }

    #[test]
    fn country_allow_deny_unk_and_precedence() {
        let dir = TempDir::new().unwrap();
        let db_path = write_test_file(&dir, "custom_feed.dat", &country_primary_bytes());

        let us: IpAddr = "203.0.113.55".parse().unwrap();
        let us_mapped: IpAddr = "::ffff:203.0.113.55".parse().unwrap();
        let tw: IpAddr = "198.51.100.12".parse().unwrap();
        let tw_v6: IpAddr = "2001:db8:1::42".parse().unwrap();
        let kp_v6: IpAddr = "2001:db8:2::9".parse().unwrap();
        let unmapped: IpAddr = "10.20.30.40".parse().unwrap();
        let empty_country: IpAddr = "2001:db8:3::1".parse().unwrap();
        let blank_iso: IpAddr = "2001:db8:4::1".parse().unwrap();

        // allow_countries permits only listed countries (UNK rejected unless listed)
        let allow_spec = MaxmindGeolocationMatcher {
            db_path: db_path.clone(),
            allow_countries: vec!["US".into(), "tw".into()],
            deny_countries: Vec::new(),
            allow_asn: Vec::new(),
            deny_asn: Vec::new(),
        };
        validate_matcher_spec(&allow_spec).unwrap();
        let allow = CompiledGeoMatcher::compile(&allow_spec);
        assert!(allow.matches(Some(us)));
        assert!(allow.matches(Some(us_mapped)));
        assert!(allow.matches(Some(tw)));
        assert!(allow.matches(Some(tw_v6)));
        assert!(!allow.matches(Some(kp_v6)));
        assert!(!allow.matches(Some(unmapped)));
        assert!(!allow.matches(Some(empty_country)));
        assert!(!allow.matches(Some(blank_iso)));
        assert!(!allow.matches(None));

        // deny_countries overrides allow_countries and returns true when permitted
        let deny_override = CompiledGeoMatcher::compile(&MaxmindGeolocationMatcher {
            db_path: db_path.clone(),
            allow_countries: vec!["US".into(), "TW".into()],
            deny_countries: vec!["TW".into()],
            allow_asn: Vec::new(),
            deny_asn: Vec::new(),
        });
        assert!(deny_override.matches(Some(us)));
        assert!(!deny_override.matches(Some(tw)));
        assert!(!deny_override.matches(Some(tw_v6)));

        // deny_countries only: UNK is allowed unless explicitly denied
        let deny_kp_unk = CompiledGeoMatcher::compile(&MaxmindGeolocationMatcher {
            db_path: db_path.clone(),
            allow_countries: Vec::new(),
            deny_countries: vec!["KP".into(), "UNK".into()],
            allow_asn: Vec::new(),
            deny_asn: Vec::new(),
        });
        assert!(deny_kp_unk.matches(Some(us)));
        assert!(!deny_kp_unk.matches(Some(kp_v6)));
        assert!(!deny_kp_unk.matches(Some(unmapped)));
        assert!(!deny_kp_unk.matches(Some(empty_country)));
        assert!(!deny_kp_unk.matches(Some(blank_iso)));

        // allow_countries UNK explicitly matches missing/empty country entries
        let allow_unk = CompiledGeoMatcher::compile(&MaxmindGeolocationMatcher {
            db_path,
            allow_countries: vec!["UNK".into()],
            deny_countries: Vec::new(),
            allow_asn: Vec::new(),
            deny_asn: Vec::new(),
        });
        assert!(!allow_unk.matches(Some(us)));
        assert!(allow_unk.matches(Some(unmapped)));
        assert!(allow_unk.matches(Some(empty_country)));
        assert!(allow_unk.matches(Some(blank_iso)));
    }

    #[test]
    fn asn_and_combined_rules_including_ipv4_only_db() {
        let dir = TempDir::new().unwrap();
        let asn_path = write_test_file(&dir, "custom_asn.mmdb", &asn_primary_bytes());
        let combined_path = write_test_file(&dir, "combined.mmdb", &combined_primary_bytes());

        let ip_64496: IpAddr = "203.0.113.10".parse().unwrap();
        let ip_64512: IpAddr = "198.51.100.10".parse().unwrap();
        let ip_zero: IpAddr = "2001:db8:2::5".parse().unwrap();

        let asn_spec = MaxmindGeolocationMatcher {
            db_path: asn_path,
            allow_countries: Vec::new(),
            deny_countries: Vec::new(),
            allow_asn: vec![64496, 64512],
            deny_asn: vec![64512],
        };
        validate_matcher_spec(&asn_spec).unwrap();
        let asn = CompiledGeoMatcher::compile(&asn_spec);
        assert!(asn.matches(Some(ip_64496)));
        assert!(asn.matches(Some("2001:db8:1::9".parse().unwrap())));
        assert!(!asn.matches(Some(ip_64512)));
        assert!(!asn.matches(Some(ip_zero)));

        let combined_spec = MaxmindGeolocationMatcher {
            db_path: combined_path,
            allow_countries: vec!["US".into()],
            deny_countries: Vec::new(),
            allow_asn: Vec::new(),
            deny_asn: vec![64512],
        };
        validate_matcher_spec(&combined_spec).unwrap();
        let combined = CompiledGeoMatcher::compile(&combined_spec);
        assert!(combined.matches(Some("203.0.113.1".parse().unwrap()))); // US, 64496
        assert!(!combined.matches(Some("198.51.100.1".parse().unwrap()))); // US, denied 64512
        assert!(!combined.matches(Some("192.0.2.1".parse().unwrap()))); // DE, not allowed

        // IPv4-only MMDB treats native IPv6 as missing (`UNK` / `0`) rather than failing
        let v4_bytes = build_mmdb_bytes(
            4,
            "Custom-V4-Only",
            &[MmdbCidr {
                ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)),
                prefix_len: 24,
                value: MmdbValue::Map(vec![(
                    "country",
                    MmdbValue::Map(vec![("iso_code", MmdbValue::Str("US"))]),
                )]),
            }],
        );
        let v4_path = write_test_file(&dir, "v4_only.mmdb", &v4_bytes);
        let v4_deny_us = CompiledGeoMatcher::compile(&MaxmindGeolocationMatcher {
            db_path: v4_path,
            allow_countries: Vec::new(),
            deny_countries: vec!["US".into()],
            allow_asn: Vec::new(),
            deny_asn: Vec::new(),
        });
        assert!(!v4_deny_us.matches(Some("203.0.113.9".parse().unwrap())));
        assert!(!v4_deny_us.matches(Some("::ffff:203.0.113.9".parse().unwrap())));
        assert!(v4_deny_us.matches(Some("2001:db8::1".parse().unwrap())));
    }

    #[test]
    fn validation_refuses_missing_empty_corrupt_and_schema_mismatched_dbs() {
        let dir = TempDir::new().unwrap();
        let country_path = write_test_file(&dir, "country.mmdb", &country_primary_bytes());
        let asn_path = write_test_file(&dir, "asn.mmdb", &asn_primary_bytes());
        let empty_path = write_test_file(&dir, "empty.mmdb", &empty_primary_bytes());
        let corrupt_path = write_test_file(&dir, "corrupt.mmdb", b"not a maxmind db");
        let zero_len_path = write_test_file(&dir, "zero.mmdb", b"");
        let missing_path = dir
            .path()
            .join("missing.mmdb")
            .to_string_lossy()
            .into_owned();

        // Missing file names db_path
        let err = validate_matcher_spec(&MaxmindGeolocationMatcher {
            db_path: missing_path.clone(),
            allow_countries: vec!["US".into()],
            deny_countries: Vec::new(),
            allow_asn: Vec::new(),
            deny_asn: Vec::new(),
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains(&missing_path), "{err}");

        // Corrupt file names db_path
        let err = validate_matcher_spec(&MaxmindGeolocationMatcher {
            db_path: corrupt_path.clone(),
            allow_countries: vec!["US".into()],
            deny_countries: Vec::new(),
            allow_asn: Vec::new(),
            deny_asn: Vec::new(),
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains(&corrupt_path), "{err}");

        // Zero-byte and empty-tree MMDBs fail validation
        for bad_path in [zero_len_path, empty_path] {
            let err = validate_matcher_spec(&MaxmindGeolocationMatcher {
                db_path: bad_path.clone(),
                allow_countries: vec!["US".into()],
                deny_countries: Vec::new(),
                allow_asn: Vec::new(),
                deny_asn: Vec::new(),
            })
            .unwrap_err()
            .to_string();
            assert!(err.contains(&bad_path), "{err}");
        }

        // Empty rules refused
        assert!(
            validate_matcher_spec(&MaxmindGeolocationMatcher {
                db_path: country_path.clone(),
                allow_countries: Vec::new(),
                deny_countries: Vec::new(),
                allow_asn: Vec::new(),
                deny_asn: Vec::new(),
            })
            .is_err()
        );

        // ASN rule on Country-only DB fails schema check
        let err = validate_matcher_spec(&MaxmindGeolocationMatcher {
            db_path: country_path.clone(),
            allow_countries: Vec::new(),
            deny_countries: Vec::new(),
            allow_asn: Vec::new(),
            deny_asn: vec![64496],
        })
        .unwrap_err()
        .to_string();
        assert!(
            err.contains(&country_path) && err.contains("autonomous_system_number"),
            "{err}"
        );

        // Country rule on ASN-only DB fails schema check
        let err = validate_matcher_spec(&MaxmindGeolocationMatcher {
            db_path: asn_path.clone(),
            allow_countries: Vec::new(),
            deny_countries: vec!["RU".into()],
            allow_asn: Vec::new(),
            deny_asn: Vec::new(),
        })
        .unwrap_err()
        .to_string();
        assert!(
            err.contains(&asn_path) && err.contains("country.iso_code"),
            "{err}"
        );
    }

    #[test]
    fn shared_cache_reuses_unchanged_db_and_reloads_when_replaced() {
        let dir = TempDir::new().unwrap();
        let db_path = write_test_file(&dir, "shared.mmdb", &country_primary_bytes());

        let spec = MaxmindGeolocationMatcher {
            db_path: db_path.clone(),
            allow_countries: vec!["US".into()],
            deny_countries: Vec::new(),
            allow_asn: Vec::new(),
            deny_asn: Vec::new(),
        };

        let first = CompiledGeoMatcher::compile(&spec);
        let second = CompiledGeoMatcher::compile(&spec);
        assert!(Arc::ptr_eq(
            &first.inner.as_ref().unwrap().db,
            &second.inner.as_ref().unwrap().db
        ));

        let test_ip: IpAddr = "203.0.113.10".parse().unwrap();
        assert!(first.matches(Some(test_ip)));

        // Replace file with a differently populated DB mapping 203.0.113.0/24 -> JP
        let staged = dir.path().join("staged.mmdb");
        fs::write(&staged, country_rotated_bytes()).unwrap();
        fs::rename(&staged, &db_path).unwrap();

        let reloaded = CompiledGeoMatcher::compile(&spec);
        assert!(!Arc::ptr_eq(
            &first.inner.as_ref().unwrap().db,
            &reloaded.inner.as_ref().unwrap().db
        ));
        assert!(!reloaded.matches(Some(test_ip)));

        let jp_spec = MaxmindGeolocationMatcher {
            db_path,
            allow_countries: vec!["JP".into()],
            deny_countries: Vec::new(),
            allow_asn: Vec::new(),
            deny_asn: Vec::new(),
        };
        assert!(CompiledGeoMatcher::compile(&jp_spec).matches(Some(test_ip)));
    }

    #[test]
    fn ipinfo_schemas_work_for_lite_and_legacy_country_asn() {
        let dir = TempDir::new().unwrap();
        let lite_path = write_test_file(&dir, "ipinfo_lite.mmdb", &ipinfo_lite_primary_bytes());

        // Modern IPinfo Lite / Core: country_code + full country name + "AS..." string
        let lite_spec = MaxmindGeolocationMatcher {
            db_path: lite_path.clone(),
            allow_countries: vec!["US".into(), "TW".into()],
            deny_countries: Vec::new(),
            allow_asn: vec![13335, 3462],
            deny_asn: Vec::new(),
        };
        validate_matcher_spec(&lite_spec).unwrap();
        let lite = CompiledGeoMatcher::compile(&lite_spec);
        assert!(lite.matches(Some("203.0.113.10".parse().unwrap()))); // US + AS13335
        assert!(!lite.matches(Some("198.51.100.10".parse().unwrap()))); // US + AS15169
        assert!(lite.matches(Some("2001:db8:1::9".parse().unwrap()))); // TW + AS3462
        assert!(!lite.matches(Some("2001:db8:5::1".parse().unwrap()))); // empty -> UNK / 0

        // Explicit UNK works on IPinfo empty strings too
        let lite_unk = CompiledGeoMatcher::compile(&MaxmindGeolocationMatcher {
            db_path: lite_path,
            allow_countries: vec!["UNK".into()],
            deny_countries: Vec::new(),
            allow_asn: Vec::new(),
            deny_asn: Vec::new(),
        });
        assert!(lite_unk.matches(Some("2001:db8:5::1".parse().unwrap())));

        // Legacy IPinfo country_asn.mmdb: flat two-letter `country` + `asn: "AS..."`
        let legacy_bytes = build_mmdb_bytes(
            6,
            "ipinfo_country_asn",
            &[MmdbCidr {
                ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)),
                prefix_len: 24,
                value: MmdbValue::Map(vec![
                    ("country", MmdbValue::Str("JP")),
                    ("country_name", MmdbValue::Str("Japan")),
                    ("asn", MmdbValue::Str("AS2497")),
                ]),
            }],
        );
        let legacy_path = write_test_file(&dir, "country_asn.mmdb", &legacy_bytes);
        let legacy_spec = MaxmindGeolocationMatcher {
            db_path: legacy_path,
            allow_countries: vec!["JP".into()],
            deny_countries: Vec::new(),
            allow_asn: vec![2497],
            deny_asn: Vec::new(),
        };
        validate_matcher_spec(&legacy_spec).unwrap();
        let legacy = CompiledGeoMatcher::compile(&legacy_spec);
        assert!(legacy.matches(Some("203.0.113.42".parse().unwrap())));
        assert!(!legacy.matches(Some("198.51.100.42".parse().unwrap())));

        // Country-only IPinfo DB (no `asn` field) still refuses ASN rules
        let ipinfo_country_only = build_mmdb_bytes(
            6,
            "ipinfo_country_only",
            &[MmdbCidr {
                ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)),
                prefix_len: 24,
                value: MmdbValue::Map(vec![
                    ("country_code", MmdbValue::Str("US")),
                    ("country", MmdbValue::Str("United States")),
                ]),
            }],
        );
        let country_only_path = write_test_file(&dir, "ipinfo_country.mmdb", &ipinfo_country_only);
        assert!(
            validate_matcher_spec(&MaxmindGeolocationMatcher {
                db_path: country_only_path,
                allow_countries: Vec::new(),
                deny_countries: Vec::new(),
                allow_asn: vec![13335],
                deny_asn: Vec::new(),
            })
            .is_err()
        );
    }

    fn city_primary_bytes() -> Vec<u8> {
        build_mmdb_bytes(
            6,
            "GeoLite2-City",
            &[
                MmdbCidr {
                    ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)),
                    prefix_len: 24,
                    value: MmdbValue::Map(vec![
                        (
                            "continent",
                            MmdbValue::Map(vec![
                                ("code", MmdbValue::Str("NA")),
                                ("geoname_id", MmdbValue::U32(6_255_149)),
                                (
                                    "names",
                                    MmdbValue::Map(vec![("en", MmdbValue::Str("North America"))]),
                                ),
                            ]),
                        ),
                        (
                            "country",
                            MmdbValue::Map(vec![
                                ("iso_code", MmdbValue::Str("US")),
                                ("geoname_id", MmdbValue::U32(6_252_001)),
                                ("is_in_european_union", MmdbValue::Bool(false)),
                                (
                                    "names",
                                    MmdbValue::Map(vec![("en", MmdbValue::Str("United States"))]),
                                ),
                            ]),
                        ),
                        (
                            "subdivisions",
                            MmdbValue::Array(vec![MmdbValue::Map(vec![
                                ("iso_code", MmdbValue::Str("CA")),
                                ("geoname_id", MmdbValue::U32(5_332_921)),
                                (
                                    "names",
                                    MmdbValue::Map(vec![("en", MmdbValue::Str("California"))]),
                                ),
                            ])]),
                        ),
                        (
                            "city",
                            MmdbValue::Map(vec![
                                ("geoname_id", MmdbValue::U32(5_391_959)),
                                (
                                    "names",
                                    MmdbValue::Map(vec![("en", MmdbValue::Str("San Francisco"))]),
                                ),
                            ]),
                        ),
                        (
                            "postal",
                            MmdbValue::Map(vec![("code", MmdbValue::Str("94107"))]),
                        ),
                        (
                            "location",
                            MmdbValue::Map(vec![
                                ("latitude", MmdbValue::F64(37.7749)),
                                ("longitude", MmdbValue::F64(-122.4194)),
                                ("time_zone", MmdbValue::Str("America/Los_Angeles")),
                                ("accuracy_radius", MmdbValue::U16(20)),
                                ("metro_code", MmdbValue::U16(807)),
                            ]),
                        ),
                    ]),
                },
                MmdbCidr {
                    ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
                    prefix_len: 24,
                    value: MmdbValue::Map(vec![
                        (
                            "continent",
                            MmdbValue::Map(vec![
                                ("code", MmdbValue::Str("AS")),
                                (
                                    "names",
                                    MmdbValue::Map(vec![("en", MmdbValue::Str("Asia"))]),
                                ),
                            ]),
                        ),
                        (
                            "country",
                            MmdbValue::Map(vec![
                                ("iso_code", MmdbValue::Str("TW")),
                                ("geoname_id", MmdbValue::U32(1_668_284)),
                                ("is_in_european_union", MmdbValue::Bool(false)),
                                (
                                    "names",
                                    MmdbValue::Map(vec![("en", MmdbValue::Str("Taiwan"))]),
                                ),
                            ]),
                        ),
                        (
                            "city",
                            MmdbValue::Map(vec![
                                ("geoname_id", MmdbValue::U32(1_668_341)),
                                (
                                    "names",
                                    MmdbValue::Map(vec![("en", MmdbValue::Str("Taipei"))]),
                                ),
                            ]),
                        ),
                        (
                            "location",
                            MmdbValue::Map(vec![
                                ("latitude", MmdbValue::F64(25.033)),
                                ("longitude", MmdbValue::F64(121.5654)),
                                ("time_zone", MmdbValue::Str("Asia/Taipei")),
                            ]),
                        ),
                    ]),
                },
                MmdbCidr {
                    ip: IpAddr::V6("2001:db8:2::".parse::<Ipv6Addr>().unwrap()),
                    prefix_len: 48,
                    value: MmdbValue::Map(vec![
                        (
                            "country",
                            MmdbValue::Map(vec![
                                ("iso_code", MmdbValue::Str("DE")),
                                ("is_in_european_union", MmdbValue::Bool(true)),
                                (
                                    "names",
                                    MmdbValue::Map(vec![("en", MmdbValue::Str("Germany"))]),
                                ),
                            ]),
                        ),
                        (
                            "city",
                            MmdbValue::Map(vec![(
                                "names",
                                MmdbValue::Map(vec![("en", MmdbValue::Str("Berlin"))]),
                            )]),
                        ),
                    ]),
                },
            ],
        )
    }

    #[test]
    fn geoip2_resolves_and_merges_city_and_asn_databases() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("GeoLite2-City.mmdb"), city_primary_bytes()).unwrap();
        fs::write(dir.path().join("GeoLite2-ASN.mmdb"), asn_primary_bytes()).unwrap();

        let resolved = validate_geoip2_global_config(&crate::config::Geoip2Config {
            database_directory: Some(dir.path().to_string_lossy().into_owned()),
            edition_ids: vec!["GeoLite2-City".into(), "GeoLite2-ASN".into()],
            db_paths: Vec::new(),
        })
        .unwrap();
        assert_eq!(resolved.len(), 2);

        let compiled = CompiledGeoip2Vars::compile(&Geoip2VarsConfig {
            mode: crate::config::Geoip2VarsMode::TrustedProxies,
            db_paths: resolved,
        })
        .unwrap();

        let v4_mapped: IpAddr = "::ffff:203.0.113.42".parse().unwrap();
        let vars = compiled.lookup(v4_mapped);
        assert_eq!(vars.get("geoip2.continent_code"), "NA");
        assert_eq!(vars.get("geoip2.continent_name"), "North America");
        assert_eq!(vars.get("geoip2.country_code"), "US");
        assert_eq!(vars.get("geoip2.country_name"), "United States");
        assert_eq!(vars.get("geoip2.country_geoname_id"), "6252001");
        assert_eq!(vars.get("geoip2.country_is_eu"), "false");
        assert_eq!(vars.get("geoip2.is_in_european_union"), "false");
        assert_eq!(vars.get("geoip2.subdivisions_1_iso_code"), "CA");
        assert_eq!(vars.get("geoip2.subdivisions_1_name"), "California");
        assert_eq!(vars.get("geoip2.subdivisions_1_geoname_id"), "5332921");
        assert_eq!(vars.get("geoip2.city_name"), "San Francisco");
        assert_eq!(vars.get("geoip2.city_geoname_id"), "5391959");
        assert_eq!(vars.get("geoip2.postal_code"), "94107");
        assert_eq!(vars.get("geoip2.location_latitude"), "37.7749");
        assert_eq!(vars.get("geoip2.location_longitude"), "-122.4194");
        assert_eq!(vars.get("geoip2.location_time_zone"), "America/Los_Angeles");
        assert_eq!(vars.get("geoip2.location_accuracy_radius"), "20");
        assert_eq!(vars.get("geoip2.location_metro_code"), "807");
        assert_eq!(vars.get("geoip2.autonomous_system_number"), "64496");
        assert_eq!(
            vars.get("geoip2.autonomous_system_organization"),
            "Example US"
        );

        let v6_eu = compiled.lookup("2001:db8:2::10".parse().unwrap());
        assert_eq!(v6_eu.get("geoip2.country_code"), "DE");
        assert_eq!(v6_eu.get("geoip2.country_is_eu"), "true");
        assert_eq!(v6_eu.get("geoip2.city_name"), "Berlin");

        let unmapped = compiled.lookup("10.0.0.1".parse().unwrap());
        assert_eq!(unmapped.get("geoip2.country_code"), "");
        assert_eq!(unmapped.get("geoip2.city_name"), "");
    }

    #[test]
    fn geoip2_supports_ipinfo_flat_city_location_and_asn_records() {
        let dir = TempDir::new().unwrap();
        let ipinfo_plus_bytes = build_mmdb_bytes(
            6,
            "ipinfo_plus",
            &[MmdbCidr {
                ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
                prefix_len: 24,
                value: MmdbValue::Map(vec![
                    ("city", MmdbValue::Str("Taipei")),
                    ("region", MmdbValue::Str("Taipei City")),
                    ("region_code", MmdbValue::Str("TPE")),
                    ("country", MmdbValue::Str("Taiwan")),
                    ("country_code", MmdbValue::Str("TW")),
                    ("continent", MmdbValue::Str("Asia")),
                    ("continent_code", MmdbValue::Str("AS")),
                    ("postal_code", MmdbValue::Str("100")),
                    ("latitude", MmdbValue::Str("25.0478")),
                    ("longitude", MmdbValue::F64(121.5319)),
                    ("timezone", MmdbValue::Str("Asia/Taipei")),
                    ("radius", MmdbValue::U32(50)),
                    ("asn", MmdbValue::Str("AS3462")),
                    (
                        "as_name",
                        MmdbValue::Str("Data Communication Business Group"),
                    ),
                    ("as_domain", MmdbValue::Str("hinet.net")),
                ]),
            }],
        );
        let db_path = write_test_file(&dir, "ipinfo_plus.mmdb", &ipinfo_plus_bytes);
        let resolved = validate_geoip2_global_config(&crate::config::Geoip2Config {
            database_directory: None,
            edition_ids: Vec::new(),
            db_paths: vec![db_path],
        })
        .unwrap();
        let compiled = CompiledGeoip2Vars::compile(&Geoip2VarsConfig {
            mode: crate::config::Geoip2VarsMode::Strict,
            db_paths: resolved,
        })
        .unwrap();
        let vars = compiled.lookup("198.51.100.7".parse().unwrap());
        assert_eq!(vars.get("geoip2.city_name"), "Taipei");
        assert_eq!(vars.get("geoip2.subdivisions_1_name"), "Taipei City");
        assert_eq!(vars.get("geoip2.subdivisions_1_iso_code"), "TPE");
        assert_eq!(vars.get("geoip2.country_name"), "Taiwan");
        assert_eq!(vars.get("geoip2.country_code"), "TW");
        assert_eq!(vars.get("geoip2.continent_name"), "Asia");
        assert_eq!(vars.get("geoip2.continent_code"), "AS");
        assert_eq!(vars.get("geoip2.postal_code"), "100");
        assert_eq!(vars.get("geoip2.location_latitude"), "25.0478");
        assert_eq!(vars.get("geoip2.location_longitude"), "121.5319");
        assert_eq!(vars.get("geoip2.location_time_zone"), "Asia/Taipei");
        assert_eq!(vars.get("geoip2.location_accuracy_radius"), "50");
        assert_eq!(vars.get("geoip2.autonomous_system_number"), "3462");
        assert_eq!(
            vars.get("geoip2.autonomous_system_organization"),
            "Data Communication Business Group"
        );
        assert_eq!(vars.get("geoip2.as_domain"), "hinet.net");
    }

    #[test]
    fn geoip2_resolution_defaults_and_rejections_fail_closed() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("GeoLite2-City.mmdb"), city_primary_bytes()).unwrap();

        // `databaseDirectory` alone defaults editionID to `GeoLite2-City`.
        let defaulted = resolve_geoip2_paths(&crate::config::Geoip2Config {
            database_directory: Some(dir.path().to_string_lossy().into_owned()),
            edition_ids: Vec::new(),
            db_paths: Vec::new(),
        })
        .unwrap();
        assert_eq!(
            defaulted,
            vec![
                dir.path()
                    .join("GeoLite2-City.mmdb")
                    .to_string_lossy()
                    .into_owned()
            ]
        );

        // `editionID` without `databaseDirectory` is rejected.
        assert!(
            resolve_geoip2_paths(&crate::config::Geoip2Config {
                database_directory: None,
                edition_ids: vec!["GeoLite2-City".into()],
                db_paths: Vec::new(),
            })
            .is_err()
        );

        // Traversal in `editionID` is rejected.
        assert!(
            resolve_geoip2_paths(&crate::config::Geoip2Config {
                database_directory: Some(dir.path().to_string_lossy().into_owned()),
                edition_ids: vec!["../secret".into()],
                db_paths: Vec::new(),
            })
            .is_err()
        );

        // Empty config / empty DB / empty geoip2_vars fail closed.
        assert!(resolve_geoip2_paths(&crate::config::Geoip2Config::default()).is_err());
        let empty_path = write_test_file(&dir, "empty.mmdb", &empty_primary_bytes());
        assert!(
            validate_geoip2_vars(&Geoip2VarsConfig {
                mode: crate::config::Geoip2VarsMode::TrustedProxies,
                db_paths: vec![empty_path],
            })
            .is_err()
        );
        assert!(validate_geoip2_vars(&Geoip2VarsConfig::default()).is_err());
    }

    #[test]
    fn committed_fixtures_match_deterministic_mmdb_builders() {
        let fixtures_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let expected: [(&str, Vec<u8>); 7] = [
            ("country_primary.mmdb", country_primary_bytes()),
            ("country_rotated.mmdb", country_rotated_bytes()),
            ("asn_primary.mmdb", asn_primary_bytes()),
            ("combined_primary.mmdb", combined_primary_bytes()),
            ("ipinfo_lite_primary.mmdb", ipinfo_lite_primary_bytes()),
            ("empty_primary.mmdb", empty_primary_bytes()),
            ("city_primary.mmdb", city_primary_bytes()),
        ];
        for (name, bytes) in expected {
            let path = fixtures_dir.join(name);
            let actual = fs::read(&path)
                .unwrap_or_else(|err| panic!("missing fixture {}: {err}", path.display()));
            assert_eq!(actual, bytes, "fixture {name} drifted from builder");
        }
    }
}
