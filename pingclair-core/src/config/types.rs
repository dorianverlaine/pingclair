// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Configuration type definitions
//!
//! These types represent the runtime configuration for Pingclair.
//!
//! # 🚫 Strict schemas on the trust surface
//!
//! Serde's default is to ignore a field it does not recognise. For most
//! settings that is merely annoying — you misspell `max_size`, nothing
//! happens, and you notice. For a setting that decides *who is trusted*, it is
//! a silent downgrade: the field you thought you set is gone, and what remains
//! is the type's default.
//!
//! The concrete failure this guards against: writing `"modde":
//! "require_and_verify"` inside `client_auth` used to deserialise cleanly and
//! validate cleanly, leaving [`ClientAuthMode::Require`] in force — a mode that
//! demands a client certificate and then never checks who signed it. The
//! operator asked for verified mutual TLS and got "any certificate at all".
//!
//! So every type below that names key material, names a trust anchor, or
//! decides how hard an identity is checked carries
//! `#[serde(deny_unknown_fields)]`: [`TlsConfig`], [`ClientAuthConfig`],
//! [`TrustPool`], [`UpstreamTlsConfig`], [`AdminConfig`], the `pki` and
//! `acme_server` types, and the DNS-01 types that hold provider credentials.
//! A typo there is a load failure, not a weaker server.
//!
//! The same rule covers the objects that say what the server *enforces* rather
//! than who it trusts, because a bound an operator believes is in force is the
//! same kind of lie: [`ResourceLimitsConfig`] and [`LongConnectionLimits`],
//! [`AccessControlConfig`], [`SecurityConfig`] and [`HstsConfig`],
//! [`LoadBalanceConfig`] and [`ProxyUpstream`], [`HealthCheckConfig`],
//! [`RetryConfig`], [`CacheConfig`], [`OverloadConfig`] and
//! [`CircuitBreakerConfig`]. The failure that added them: the H3 matrix script
//! set a body limit with a field name the schema had dropped, serde ignored it,
//! and the check passed against a default that happened to match.
//!
//! The document-shaped types — [`ServerConfig`], [`RouteConfig`], the handler
//! and matcher enums, the global options — stay lenient on purpose: they mirror
//! Caddy's own JSON, whose objects carry fields this server does not model, and
//! refusing those would refuse the configurations `adapt` exists to accept.
//! Strictness belongs to the objects we define.
//!
//! Two consequences worth knowing before adding a field. Renaming one is a
//! breaking change, so a spelling that shipped has to stay reachable through
//! an explicit `#[serde(alias = "…")]` rather than by leniency. And
//! `deny_unknown_fields` cannot coexist with `#[serde(flatten)]`, which is why
//! [`HandlerElement`] and [`NamedLogConfig`] are not on the list.

use super::{ConfigText, IpRanges, JwtAlgorithm};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Root configuration for Pingclair
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
// 🚫 Reject unknown top-level fields: a Caddy JSON document must never be
// silently parsed into an empty Pingclair config, which would report success
// while loading nothing.
#[serde(deny_unknown_fields)]
pub struct PingclairConfig {
    /// Debug mode
    #[serde(default)]
    pub debug: bool,

    /// Server configurations
    #[serde(default)]
    pub servers: Vec<ServerConfig>,

    /// 🔌 TCP listeners are independent of HTTP servers and global options.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layer4: Vec<super::Layer4Server>,

    /// Admin API configuration
    #[serde(default)]
    pub admin: Option<AdminConfig>,

    /// Global configuration
    #[serde(default)]
    pub global: GlobalConfig,

    /// Global logging configuration
    #[serde(default)]
    pub logging: LoggingConfig,
}

impl PingclairConfig {
    /// 🚫 Whether anything would answer if this configuration were run.
    ///
    /// An HTTP site, an L4 listener, and an enabled Admin API each count. A
    /// document with none of the three is not a server configuration: it
    /// starts, logs that it has nothing to do, and exits 0, which a supervisor
    /// cannot distinguish from a successful stop or a deploy that found the
    /// wrong file. Both `validate` and `run` therefore refuse it unless
    /// [`GlobalConfig::allow_empty`] says the idle process is intentional.
    pub fn serves_anything(&self) -> bool {
        !self.servers.is_empty()
            || !self.layer4.is_empty()
            || self.admin.as_ref().is_some_and(|admin| admin.enabled)
    }
}

/// 🧭 What an addressed `servers <address> { … }` block asked of one listener.
///
/// 📌 `None` means "the operator said nothing about this listener", which is
/// what makes it different from `Some(false)`: the process-wide setting applies
/// in the first case and is overridden in the second.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ListenerOptions {
    /// 🛡️ Underscore-named request fields this listener preserves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_underscore_headers: Option<Vec<String>>,
    /// 🔌 Whether this listener requires a PROXY protocol header before HTTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_protocol: Option<bool>,
    /// 🌐 Whether this listener offers HTTP/3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http3: Option<bool>,
    /// 🛡️ Proxies whose forwarded client address this listener believes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_proxies: Option<Vec<String>>,
    /// ☁️ Dynamic trusted-proxy sources for this listener (`trusted_proxies cloudflare`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_proxy_sources: Option<Vec<TrustedProxySource>>,
    /// 🛡️ The headers this listener reads the client address from, replacing
    /// the global [`GlobalConfig::client_ip_headers`] for this one socket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ip_headers: Option<Vec<String>>,
}

impl ListenerOptions {
    /// 🛡️ Whether this listener block explicitly overrides the global
    /// trusted-proxy policy (`static` rules, dynamic sources, or both).
    pub fn has_trusted_proxy_override(&self) -> bool {
        self.trusted_proxies.is_some() || self.trusted_proxy_sources.is_some()
    }
}

/// ⏱️ Default Cloudflare IP refresh interval (1 hour, matching upstream `caddy-cloudflare-ip`).
pub const fn default_cloudflare_ip_interval_ms() -> u64 {
    3_600_000
}

/// ⏱️ Default per-request HTTP timeout when fetching Cloudflare IP lists (15 seconds).
pub const fn default_cloudflare_ip_timeout_ms() -> u64 {
    15_000
}

/// ☁️ Dynamic source of trusted proxy IP/CIDR ranges fetched at runtime.
///
/// Pingclair intentionally tags this enum explicitly (`provider`) rather than
/// using an untagged representation, so invalid or unknown providers fail closed
/// during deserialization.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum TrustedProxySource {
    /// ☁️ Official Cloudflare IPv4 and IPv6 edge proxy CIDR feeds.
    Cloudflare {
        /// 🔄 Refresh interval in milliseconds.
        #[serde(default = "default_cloudflare_ip_interval_ms")]
        interval_ms: u64,
        /// ⏱️ Per-feed HTTP request timeout in milliseconds.
        #[serde(default = "default_cloudflare_ip_timeout_ms")]
        timeout_ms: u64,
    },
}

/// Global configuration options
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GlobalConfig {
    /// Global ACME email
    pub email: Option<String>,

    /// 🗄️ Store directory named by the global `storage file_system <path>`
    /// option, which takes precedence over `$PINGCLAIR_TLS_STORE` and over the
    /// platform convention.
    ///
    /// The store holds certificates, ACME account keys and the internal CA, so
    /// "which store" is the difference between two deployments on one host
    /// sharing a trust root and not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_path: Option<String>,

    /// 🗄️ Structured global TLS storage backend (`storage file_system { root ... }`,
    /// `storage s3 ...`, or `storage redis ...`).
    ///
    /// `storage_path` stays intact for `storage file_system <path>` JSON
    /// snapshots; setting both `storage_path` and `storage` is refused during
    /// compilation and validation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<TlsStorageConfig>,

    /// 📤 Directory where durable certificates are also published as plain PEM
    /// pairs (`<dir>/<domain>/{fullchain,privkey}.pem`), named by the global
    /// `cert_export_dir <path>` option. Off by default because turning it on
    /// writes a second copy of every managed private key to disk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_export_dir: Option<String>,

    /// 🏛️ Certificate authorities declared by the global `pki` block.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pki: Vec<PkiAuthority>,

    /// 🤝 Upstream's `skip_install_trust`. It describes what this server
    /// already does: the internal CA root is only ever installed by the
    /// explicit `pingclair trust` command, never automatically at startup. The
    /// option is accepted so a configuration written for upstream translates,
    /// and it changes nothing here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub skip_install_trust: bool,

    /// 📴 Upstream's `ocsp_stapling off`, the only spelling this build accepts.
    ///
    /// It describes what this server already does rather than changing it: no
    /// OCSP response is ever stapled onto a handshake here, so `off` is the
    /// behaviour in force whether or not the option is written. Were stapling
    /// implemented, this field would be the switch that turns it off; today it
    /// is the record that an operator asked for the state we are in.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ocsp_stapling_off: bool,

    /// 📡 The DNS provider every site falls back to, from the global `dns`
    /// option. It answers two different questions upstream — DNS-01 challenges
    /// and general resolution — and this field is the first of those.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsProviderConfig>,

    /// 📡 The global `acme_dns` option: switch every site's automatic
    /// certificate onto DNS-01. `Some(None)` is the bare spelling, which means
    /// "use the provider `dns` named".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acme_dns: Option<Option<DnsProviderConfig>>,

    /// 🔎 The global `tls_resolvers` option: which resolvers every DNS-01
    /// propagation check asks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_resolvers: Vec<String>,

    /// 🌐 Port the server uses for plaintext HTTP, matching Caddy's
    /// `http_port` option. The automatic port-80 companion and the default
    /// listener for non-TLS hostname sites honor this.
    #[serde(default = "default_http_port")]
    pub http_port: u16,

    /// 🔐 Port the server uses for HTTPS, matching Caddy's `https_port`
    /// option. The automatic-443 derivation and `server_requires_tls`
    /// conventions use this instead of a hard-coded 443.
    #[serde(default = "default_https_port")]
    pub https_port: u16,

    /// 📊 Whether Prometheus metrics are collected and served. Off unless
    /// asked for, matching Caddy: `{ metrics }` (or `servers { metrics }`) in a
    /// Pingclairfile, or `"metrics": true` in JSON, turns it on. A JSON document
    /// without the field means off, so the two formats agree on what silence
    /// means.
    #[serde(default)]
    pub metrics: bool,

    /// 📊 How much detail the collected metrics carry.
    ///
    /// Separate from [`GlobalConfig::metrics`], which decides *whether* to
    /// collect at all. This decides *what the series look like* — and the split
    /// matters because the expensive question in a metrics system is never
    /// "how many counters" but "how many label combinations".
    #[serde(default, skip_serializing_if = "MetricsOptions::is_default")]
    pub metrics_options: MetricsOptions,

    /// Global auto-HTTPS setting
    #[serde(default)]
    pub auto_https: AutoHttpsMode,

    /// 🚫 Whether a configuration with nothing to serve is accepted on purpose.
    ///
    /// A document with no HTTP site, no L4 listener, and no enabled Admin API
    /// describes a process that would start, log a warning, and exit 0. A
    /// supervisor cannot tell that apart from a successful stop or a broken
    /// deploy, so it is refused by default. This toggle is the explicit escape
    /// hatch for a process that is genuinely meant to sit idle — for example a
    /// placeholder instance during a staged migration.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_empty: bool,

    /// 🔐 Whether default automation uses the built-in local authority
    /// instead of public ACME, matching Caddy's global `local_certs` option.
    #[serde(default, skip_serializing_if = "is_false")]
    pub local_certs: bool,

    /// 🚫 Addresses and CIDR ranges whose connections are dropped before any
    /// TLS or HTTP is read, on the TCP listeners and the HTTP/3 UDP listener.
    ///
    /// 📌 Connection-level: it compares the socket peer, so it never sees a
    /// client behind a trusted proxy. The Pingclairfile spells it as the
    /// global `deny` option, nginx's name for the same idea. To block clients
    /// behind a proxy, a site uses `@blocked client_ip 203.0.113.0/24` followed
    /// by `abort @blocked`, which matches the verified client address instead.
    #[serde(default)]
    pub blocked_ips: Vec<String>,

    /// 🛡️ Proxy IP or CIDR ranges allowed to supply client identity headers.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,

    /// ☁️ Dynamic trusted-proxy sources (`trusted_proxies cloudflare`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_proxy_sources: Vec<TrustedProxySource>,

    /// 🛡️ The request headers a trusted proxy may name the client in, in the
    /// order they are consulted (Caddy's `client_ip_headers`).
    ///
    /// 📌 Empty means the built-in set: `X-Forwarded-For` and `Forwarded`,
    /// with `X-Real-IP` when neither was sent. `CF-Connecting-IP` is not in
    /// that set and counts only when listed here, because a trusted peer that
    /// is not Cloudflare usually passes the header through from its client
    /// untouched.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_ip_headers: Vec<String>,

    /// 🛡️ Exact names or trailing-star prefixes allowed through the underscore guard.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expected_underscore_headers: Vec<String>,

    /// 🧭 Options an addressed `servers <address> { … }` block set, keyed by
    /// the address the operator wrote.
    ///
    /// 📌 Keyed by the address *as written*, because that is the string the
    /// operator can see and the one the message names when it does not match a
    /// listener. Every reader normalizes both sides before comparing, so
    /// `:8443` and `[::]:8443` are the same listener to all of them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub listener_options: BTreeMap<String, ListenerOptions>,

    /// Max number of idle upstream connections Pingora keeps open per
    /// worker thread for reuse. Explicitly configurable rather than left
    /// as an implicit framework default, so a deployment under load has a
    /// deliberate, known ceiling on upstream connection fan-out instead of
    /// an invisible one. `None` uses Pingora's own default (128).
    #[serde(default)]
    pub upstream_keepalive_pool_size: Option<usize>,

    /// Enable HTTP/3 (QUIC) listeners on HTTPS ports. Defaults to true;
    /// set to false to serve HTTPS over TCP (HTTP/1.1 + HTTP/2) only.
    #[serde(default = "default_bool_true")]
    pub http3: bool,

    /// Worker threads **per listen service**. Pingora's default is 1, which
    /// single-threads the entire server; `None` scales to the machine's
    /// available parallelism (nginx `worker_processes auto` semantics).
    #[serde(default)]
    pub worker_threads: Option<usize>,

    /// How often hostname upstreams are re-resolved, in seconds. `0` turns
    /// re-resolution off and pins every upstream to the address it had at
    /// startup. Only names are affected: IP literals never reach a resolver.
    #[serde(default = "default_dns_refresh_secs")]
    pub dns_refresh_secs: u64,

    /// 🚰 How long a shutdown waits for requests already in flight, in
    /// seconds. `None` means wait for them however long they take, which is
    /// what Caddy does and what `grace_period` overrides.
    ///
    /// The default matters more than it looks. Pingora gives the runtime five
    /// seconds unless told otherwise, so before this existed a `SIGTERM`
    /// during a large download cut the response off mid-body: on 2026-08-05 a
    /// 20 MiB file arrived as 4.1 MiB with no error the client could see. A
    /// rolling restart did that to every download in progress.
    #[serde(default)]
    pub grace_period_secs: Option<u64>,

    /// 🔄 How early a certificate is renewed, as a fraction of its lifetime.
    ///
    /// `0.3333` means "renew once a third of the validity remains" — for a
    /// 90-day certificate, at 30 days left. Expressed as a ratio rather than a
    /// duration because that is the only form that survives the certificate
    /// lifetime changing: a fixed 30-day window renews a 7-day certificate
    /// immediately, forever.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewal_window_ratio: Option<f64>,

    /// 🌐 Bind addresses every site inherits when it names none of its own.
    ///
    /// A site's own `bind` wins. This exists so a machine with several
    /// interfaces can say once which one the server belongs on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub default_bind: Vec<String>,

    /// 🏛️ Default ACME directory URL (`acme_ca <directory_url>`).
    /// `None` selects Let's Encrypt production.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acme_ca: Option<String>,

    /// 🔑 Default ACME External Account Binding credentials (`acme_eab`).
    /// Inherited by sites that stay on the global ACME directory and do not
    /// declare their own `tls { eab ... }`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acme_eab: Option<AcmeEabConfig>,

    /// 🔐 PEM bundle of root CA certificate(s) trusted when connecting to the
    /// ACME server (`acme_ca_root <pem_file>`). `None` uses the default WebPKI
    /// trust roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acme_ca_root: Option<String>,

    /// 🔗 The ACME issuer chain an operator prefers, from `preferred_chains`.
    /// When the authority offers alternate chains, Pingclair selects the first
    /// matching chain and falls back to the authority's default when none matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_chains: Option<PreferredChains>,
    /// 🌐 Global `geoip2` database directory, editions, and explicit MMDB paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip2: Option<Geoip2Config>,
    /// 🗂️ Named filesystem backends declared by global `filesystem <name> <module> ...` options.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub filesystems: BTreeMap<String, FilesystemBackendConfig>,
}

/// 🗂️ Configuration for one named filesystem backend declared in the global block.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemBackendConfig {
    /// Built-in backend module name (for example `local` or `s3`).
    pub module: String,
    /// Optional positional arguments supplied after the module name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<String>,
    /// Flat key-to-arguments map from the backend's configuration block.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub options: BTreeMap<String, Vec<String>>,
}

impl std::fmt::Debug for FilesystemBackendConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let masked_options: BTreeMap<&str, Vec<&str>> = self
            .options
            .iter()
            .map(|(k, v)| {
                let lower = k.to_ascii_lowercase();
                let is_secret = lower == "access_id"
                    || [
                        "key",
                        "secret",
                        "token",
                        "password",
                        "auth",
                        "credential",
                        "session",
                    ]
                    .iter()
                    .any(|frag| lower.contains(frag));
                let rendered = if is_secret && !v.is_empty() {
                    vec![crate::config::SecretString::REDACTED]
                } else {
                    v.iter().map(String::as_str).collect()
                };
                (k.as_str(), rendered)
            })
            .collect();
        f.debug_struct("FilesystemBackendConfig")
            .field("module", &self.module)
            .field("arguments", &self.arguments)
            .field("options", &masked_options)
            .finish()
    }
}

/// 🌐 Global `geoip2` MMDB database settings shared across sites.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Geoip2Config {
    /// 📁 Directory scanned for `<edition>.mmdb` database files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database_directory: Option<String>,
    /// 🏷️ Edition names resolved under `database_directory` (e.g. `GeoLite2-City`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edition_ids: Vec<String>,
    /// 📄 Explicit MMDB file paths merged in declaration order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub db_paths: Vec<String>,
}

/// 🌐 Client-IP selection mode for site-level `geoip2_vars`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Geoip2VarsMode {
    /// 🛡️ Use `client_ip` after applying `trusted_proxies` (default).
    #[default]
    TrustedProxies,
    /// 🔒 Always use the direct TCP/QUIC peer address (`remote_ip`).
    Strict,
}

/// 🌐 Site-level `geoip2_vars` configuration exposing `{geoip2.*}` placeholders.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Geoip2VarsConfig {
    /// 🧭 How the client IP address is resolved per request.
    #[serde(default)]
    pub mode: Geoip2VarsMode,
    /// 📄 Resolved MMDB paths copied from `global.geoip2` or set directly.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub db_paths: Vec<String>,
}

/// 🔗 Which issuer chain to prefer when a CA offers more than one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreferredChains {
    /// The chain with the fewest PEM bytes (certmagic v0.25.6, ACMEIssuer.selectPreferredChain).
    Smallest,
    /// Any chain whose issuers include one of these common names.
    AnyCommonName(Vec<String>),
    /// Any chain whose root has one of these common names.
    RootCommonName(Vec<String>),
}

/// 🧾 Reads probe headers written either as one value or as several.
///
/// `{"X-Probe": "yes"}` and `{"X-Probe": ["yes"]}` mean the same thing, and both
/// have to keep loading: the single-string spelling is what every JSON
/// configuration written before multi-value support says, and a config that
/// stops loading on upgrade is a worse defect than the one this fixes.
///
/// 📌 Hand-written rather than `#[serde(untagged)]` on a helper enum. Untagged
/// works here — the shape is not recursive — but its failure message names
/// neither branch, so a malformed value reports "data did not match any
/// variant" and the operator has to guess which of two spellings they got
/// wrong. Startup errors are read exactly once, by someone in a hurry.
fn deserialize_probe_headers<'de, D, T>(
    deserializer: D,
) -> Result<BTreeMap<String, Vec<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + From<String>,
{
    use serde::de::{MapAccess, Visitor};

    struct Values<T>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de> + From<String>> Visitor<'de> for Values<T> {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a header value, or a list of header values")
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
            Ok(vec![value.to_string().into()])
        }

        // 📝 A tagged literal is one value, just as a legacy string is.
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                .map(|value| vec![value])
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut values = Vec::with_capacity(seq.size_hint().unwrap_or(1));
            while let Some(value) = seq.next_element::<T>()? {
                values.push(value);
            }
            Ok(values)
        }
    }

    struct Headers<T>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de> + From<String>> Visitor<'de> for Headers<T> {
        type Value = BTreeMap<String, Vec<T>>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a map of header names to values")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut headers = BTreeMap::new();
            while let Some(name) = map.next_key::<String>()? {
                let values = map.next_value_seed(ValuesSeed::<T>(std::marker::PhantomData))?;
                // 🔁 Extend rather than replace: a JSON object should not have
                // a duplicate key, but if one arrives, dropping the earlier
                // values is the exact bug this field exists to fix.
                headers.entry(name).or_insert_with(Vec::new).extend(values);
            }
            Ok(headers)
        }
    }

    struct ValuesSeed<T>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de> + From<String>> serde::de::DeserializeSeed<'de> for ValuesSeed<T> {
        type Value = Vec<T>;

        fn deserialize<D2: serde::Deserializer<'de>>(
            self,
            deserializer: D2,
        ) -> Result<Self::Value, D2::Error> {
            deserializer.deserialize_any(Values::<T>(std::marker::PhantomData))
        }
    }

    deserializer.deserialize_map(Headers::<T>(std::marker::PhantomData))
}

/// 📊 How much detail the collected metrics carry.
///
/// Every field here buys resolution with cardinality. A Prometheus series is
/// created per distinct combination of label values, so a label whose value
/// comes from the request — and `Host` does — is a label an outsider can inflate
/// by sending requests. That is why none of these are on by default and why
/// [`MetricsOptions::observe_catchall_hosts`] carries a warning rather than a
/// default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsOptions {
    /// 🏷️ Breaks the request metrics down by `Host`.
    ///
    /// Off by default: without it every request folds into one series per
    /// method and status, which is both the cheaper shape and the one that
    /// cannot be inflated from outside.
    #[serde(default, skip_serializing_if = "is_false")]
    pub per_host: bool,

    /// ⚠️ Gives a host its own label even when no site is configured for it.
    ///
    /// With `per_host` on and this off, only hosts this configuration actually
    /// serves get their own series and everything else folds into one — so the
    /// number of series is decided by the Pingclairfile, not by whoever is
    /// sending requests. Turning it on hands that decision to the sender, which
    /// on a public listener is an unbounded-memory lever; upstream documents it
    /// as not recommended, and this is why.
    #[serde(default, skip_serializing_if = "is_false")]
    pub observe_catchall_hosts: bool,

    /// 📡 Asks for OTLP push in addition to the scrape endpoint.
    ///
    /// Parsed so a configuration written for upstream still loads and still
    /// says what it meant, but Pingclair has no OTLP exporter — `run` refuses
    /// to start rather than collect metrics that silently go nowhere.
    #[serde(default, skip_serializing_if = "is_false")]
    pub otlp: bool,
}

impl MetricsOptions {
    /// 🧾 True when nothing has been asked for, so serialization can omit it.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// 🔀 Folds another block's answers into this one, keeping every `true`.
    ///
    /// Upstream merges rather than replaces because the same option can be
    /// written twice — once globally and once inside a `servers` block — and
    /// the two are read at different points in adaptation. Merging makes the
    /// order they appear in irrelevant; last-one-wins would make a
    /// configuration's meaning depend on how it happens to be laid out.
    pub fn merge(&mut self, other: &Self) {
        self.per_host |= other.per_host;
        self.observe_catchall_hosts |= other.observe_catchall_hosts;
        self.otlp |= other.otlp;
    }
}

/// 🌐 Default plaintext HTTP port, matching Caddy's default.
fn default_http_port() -> u16 {
    80
}

/// 🔐 Default HTTPS port, matching Caddy's default.
fn default_https_port() -> u16 {
    443
}

/// Default upstream re-resolution interval (seconds).
pub fn default_dns_refresh_secs() -> u64 {
    30
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            email: None,
            storage_path: None,
            storage: None,
            cert_export_dir: None,
            metrics_options: MetricsOptions::default(),
            pki: Vec::new(),
            skip_install_trust: false,
            ocsp_stapling_off: false,
            dns: None,
            acme_dns: None,
            tls_resolvers: Vec::new(),
            http_port: default_http_port(),
            https_port: default_https_port(),
            metrics: false,
            auto_https: AutoHttpsMode::default(),
            allow_empty: false,
            local_certs: false,
            blocked_ips: Vec::new(),
            trusted_proxies: Vec::new(),
            trusted_proxy_sources: Vec::new(),
            client_ip_headers: Vec::new(),
            expected_underscore_headers: Vec::new(),
            listener_options: BTreeMap::new(),
            upstream_keepalive_pool_size: None,
            http3: true,
            worker_threads: None,
            dns_refresh_secs: default_dns_refresh_secs(),
            // 🚰 `None` is "wait for in-flight requests however long they
            // take", which is Caddy's behaviour rather than a missing value.
            grace_period_secs: None,
            renewal_window_ratio: None,
            default_bind: Vec::new(),
            acme_ca: None,
            acme_eab: None,
            acme_ca_root: None,
            preferred_chains: None,
            geoip2: None,
            filesystems: BTreeMap::new(),
        }
    }
}

/// 🗄️ Shared or local TLS storage backend configured via global `storage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "module", rename_all = "snake_case", deny_unknown_fields)]
pub enum TlsStorageConfig {
    FileSystem(FileSystemStorageConfig),
    S3(S3StorageConfig),
    Redis(RedisStorageConfig),
}

/// 📂 Local directory TLS storage configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSystemStorageConfig {
    pub root: String,
}

/// ☁️ S3-compatible shared TLS storage configuration (`certmagic-s3` subset).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3StorageConfig {
    pub bucket: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_key: Option<crate::config::SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_key: Option<crate::config::SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token: Option<crate::config::SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_path_style: Option<bool>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub insecure: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

/// 🧠 Redis shared TLS storage configuration (`caddy-storage-redis` subset).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisStorageConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<crate::config::SecretString>,
    #[serde(default)]
    pub db: u32,
    // Named `prefix` on the wire so redaction's `key` substring match does not
    // mask a non-secret Redis key prefix in Admin `/config` reads.
    #[serde(default, alias = "key_prefix", skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

/// Auto-HTTPS modes
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AutoHttpsMode {
    #[default]
    On,
    Off,
    DisableRedirects,
    /// 🔐 Caddy spells this `ignore_loaded_certs` in a Caddyfile and
    /// `ignore_loaded_certificates` in JSON — the two differ, and the serde
    /// rename below carries the JSON spelling because that is what a config
    /// migrated from Caddy's admin API contains.
    #[serde(rename = "ignore_loaded_certificates")]
    IgnoreLoadedCerts,
}

/// 🗜️ Default MIME patterns eligible for reverse-proxy gzip compression.
pub const DEFAULT_GZIP_TYPES: &[&str] = &[
    "text/*",
    "application/json",
    "application/*+json",
    "application/x-ndjson",
    "application/json-seq",
    "application/xml",
    "application/*+xml",
    "application/javascript",
    "application/x-javascript",
    "image/svg+xml",
];

/// 🗜️ Builds the default reverse-proxy gzip MIME pattern list.
pub fn default_gzip_types() -> Vec<String> {
    DEFAULT_GZIP_TYPES
        .iter()
        .map(|value| (*value).to_string())
        .collect()
}

/// 🗜️ A content coding Pingclair can actually *produce* for a proxied response.
///
/// Deliberately narrower than what the config grammar accepts: the parser also
/// understands `br`, but the reverse-proxy path has no streaming Brotli
/// encoder, so the compiler rejects it rather than silently downgrading to
/// gzip. Anything present in this enum is guaranteed to have a working encoder
/// behind it — that invariant is what lets the negotiator treat the configured
/// list as offerable without further checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Encoding {
    Gzip,
    Zstd,
}

/// 🧭 A representation a file server can negotiate for a page.
///
/// 📌 Closed on purpose: the first version speaks only Markdown, and a variant
/// arrives when a second representation has a real consumer — the same rule
/// the typed sources follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Negotiation {
    /// 📝 The sibling `X.md` (or `X/index.md`) served as `text/markdown`.
    Markdown,
}

impl Encoding {
    /// The `Content-Encoding` / `Accept-Encoding` token for this coding.
    pub fn token(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Zstd => "zstd",
        }
    }

    /// Parses an `Accept-Encoding` token into a coding we can produce.
    ///
    /// Returns `None` for well-formed codings we simply do not implement
    /// (`br`, `deflate`, …) as well as for junk — the caller treats both the
    /// same way, by offering something else.
    pub fn from_token(token: &str) -> Option<Self> {
        match token.trim().to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" => Some(Self::Gzip),
            "zstd" => Some(Self::Zstd),
            _ => None,
        }
    }
}

/// 🗜️ Codings offered when a server declares no `encode` directive at all.
///
/// Gzip-only, which is what every Pingclair release through `0.1.7` did
/// unconditionally. Keeping it as the default means making `encode` real is
/// not a silent behavior change for configs that never mentioned it.
pub fn default_encodings() -> Vec<Encoding> {
    vec![Encoding::Gzip]
}

/// Server (virtual host) configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Server name / hostname
    pub name: Option<String>,

    /// 🏠 Every hostname this site serves. The primary name is also kept in
    /// [`Self::name`] for backward compatibility; the runtime registers each
    /// entry as a virtual host pointing at the same configuration.
    #[serde(default)]
    pub names: Vec<String>,

    /// 📍 Optional interface to bind the site's listener to (`bind` directive).
    /// 🛡️ It replaces the host of every `listen` entry (see
    /// [`ServerConfig::apply_bind`]), and when the site has no explicit
    /// `listen` it is the host of the automatically derived 443/80 address.
    #[serde(default)]
    pub bind: Option<String>,

    /// Listen addresses
    #[serde(default)]
    pub listen: Vec<String>,

    /// 🧭 The subset of [`Self::listen`] that requires a PROXY protocol header.
    ///
    /// Kept as a parallel list rather than folded into `listen` so the shape of
    /// `listen` stays a plain array of strings: it round-trips through the
    /// Admin API unchanged, and a configuration written before this field
    /// existed still loads as "no listener requires the header".
    ///
    /// Every entry must also appear in `listen`. An address here that is not
    /// listened on is rejected rather than ignored — silently dropping it would
    /// leave a listener the operator believes is protected accepting anything.
    #[serde(default)]
    pub proxy_protocol_listen: Vec<String>,

    /// 📴 The subset of [`Self::listen`] that must remain plaintext.
    ///
    /// An explicit `http://` address and `tls off` are listener policy, not
    /// hints. Keeping that decision beside the concrete address prevents a
    /// conventional HTTPS port from silently turning TLS back on at runtime.
    /// Every entry must also appear in `listen`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plaintext_listen: Vec<String>,

    /// TLS configuration
    #[serde(default)]
    pub tls: Option<TlsConfig>,

    /// Routes for this server
    #[serde(default)]
    pub routes: Vec<RouteConfig>,

    /// Log configuration for this server
    #[serde(default)]
    pub log: Option<LogConfig>,

    /// 🪵 Names of global channels this server also writes to.
    ///
    /// Additive rather than exclusive: a server may keep its inline `log`
    /// block *and* fan out to a shared channel, which is how "everything to
    /// stdout, errors also to a file" is expressed without duplicating the
    /// whole block.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub log_channels: Vec<String>,

    /// 🪵 Named per-site access loggers from `log <name> { … }`.
    ///
    /// A named site logger is configured by the block that declares it, in
    /// the shape upstream Caddy gives the same spelling. The name is a
    /// handle for `log_name`/`include` associations (D2); the logger itself
    /// is independent of any global channel.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub named_logs: Vec<NamedLogConfig>,

    /// 📥 Maximum request body size in bytes; `0` means no ceiling.
    ///
    /// The default is **no ceiling**, because that is what the format this
    /// server implements has: Caddy applies no request-body limit unless a
    /// configuration asks for one, so a 1 MiB default here refused an upload
    /// Caddy would have served — with nothing in the configuration or the
    /// startup log to say where the number came from. A site that wants a
    /// ceiling writes `request_body { max_size … }` or sets this directly.
    #[serde(default = "default_body_limit")]
    pub client_max_body_size: u64,

    /// 🧱 Configurable downstream resource and time bounds.
    #[serde(default)]
    pub limits: ResourceLimitsConfig,

    /// Security headers configuration
    #[serde(default)]
    pub security: SecurityConfig,

    /// 🗜️ MIME patterns eligible for reverse-proxy gzip compression.
    #[serde(default = "default_gzip_types")]
    pub gzip_types: Vec<String>,

    /// 🗜️ Content codings offered for proxied responses, in *server*
    /// preference order — the order the `encode` directive listed them.
    ///
    /// An empty list disables response compression for this server entirely
    /// (`encode off`); the field is absent from older JSON configs, which
    /// fall back to [`default_encodings`].
    #[serde(default = "default_encodings")]
    pub encodings: Vec<Encoding>,

    /// 🗜️ Response eligibility and codec settings compiled from `encode`.
    #[serde(
        default,
        skip_serializing_if = "crate::encoding::EncodeOptions::is_default"
    )]
    pub encode: crate::encoding::EncodeOptions,

    /// Custom error pages: HTTP status code → file path served for that
    /// error (404/500/502/504, ...). Falls back to the built-in plain-text
    /// response when unset or unreadable.
    #[serde(default)]
    pub error_pages: BTreeMap<u16, String>,

    /// 🚨 Status-selective routes run when a handler raises an error status.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub error_routes: Vec<ErrorRouteConfig>,

    /// 🧰 Site-level `vars` rules, least specific first; every matching rule
    /// runs so the most specific value wins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vars_routes: Vec<VarsRule>,

    /// 🌐 Site-level `geoip2_vars` configuration exposing `{geoip2.*}` placeholders.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip2_vars: Option<Geoip2VarsConfig>,
}

/// 🚨 One `handle_errors [<codes…>]` block: a status-selective error route.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorRouteConfig {
    /// Exact status codes this route handles; empty means every status.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub codes: Vec<u16>,
    /// `Nxx` ranges — `[4]` selects 400..=499 — when the block wrote them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hundreds: Vec<u8>,
    /// 🧭 Matcher-guarded handlers, run in order until one answers.
    #[serde(default)]
    pub handlers: Vec<HandlerElement>,
}

impl ErrorRouteConfig {
    /// 🚨 Whether `status` falls in this route's codes or hundred-range.
    pub fn matches(&self, status: u16) -> bool {
        // 🌐 A route with no codes at all is the catch-all: it handles every
        // error status, which is what a bare `handle_errors { … }` means.
        (self.codes.is_empty() && self.hundreds.is_empty())
            || self.codes.contains(&status)
            || self
                .hundreds
                .iter()
                .any(|hundred| status / 100 == u16::from(*hundred))
    }
}

/// 🧰 One `vars [<matcher>] <name> <value>` rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VarsRule {
    /// Optional matcher; `None` runs for every request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matcher: Option<Matcher>,
    /// 🧩 Variable names to values, set when the rule matches.
    #[serde(default)]
    pub values: BTreeMap<String, String>,
}

/// Hand-written rather than derived so `ServerConfig::default()` agrees with
/// what deserializing `{}` produces. `#[derive(Default)]` ignores the
/// `#[serde(default = ...)]` attributes, which would silently hand out an empty
/// `encodings` list — compression off, the opposite of the documented default.
/// (`client_max_body_size` agrees either way now that its default is also
/// zero; it is still written out because the two must not drift apart.)
impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            name: None,
            names: Vec::new(),
            bind: None,
            listen: Vec::new(),
            proxy_protocol_listen: Vec::new(),
            plaintext_listen: Vec::new(),
            tls: None,
            routes: Vec::new(),
            log: None,
            log_channels: Vec::new(),
            named_logs: Vec::new(),
            client_max_body_size: default_body_limit(),
            limits: ResourceLimitsConfig::default(),
            security: SecurityConfig::default(),
            gzip_types: default_gzip_types(),
            encodings: default_encodings(),
            encode: Default::default(),
            error_pages: BTreeMap::new(),
            error_routes: Vec::new(),
            vars_routes: Vec::new(),
            geoip2_vars: None,
        }
    }
}

/// 📥 No ceiling unless a configuration asks for one.
///
/// 🤡 A megabyte was the default once, and it was wrong in production: an
/// upload that worked in staging started answering `413` with nothing in the
/// configuration or the startup log saying why
/// (`test_a_site_without_request_body_has_no_body_ceiling`). Caddy serves the
/// same request. Aligning with nginx here is a *deliberate* reversal of that
/// decision, not a cleanup — it needs the incident answered first (a startup
/// line naming the effective ceiling, at the very least), so it stays out of
/// this batch.
pub fn default_body_limit() -> u64 {
    0
}

/// 🧱 Bounds one virtual host's downstream resource consumption.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimitsConfig {
    /// ⏱️ Maximum time spent reading an HTTP/1 request header.
    pub header_timeout_ms: Option<u64>,
    /// ⏱️ Maximum pause allowed while receiving request-body chunks.
    pub body_timeout_ms: Option<u64>,
    /// 💤 Maximum inactive downstream interval for ordinary requests.
    pub idle_timeout_ms: Option<u64>,
    /// ⌛ Maximum wall-clock duration after request headers are accepted.
    pub request_timeout_ms: Option<u64>,
    /// 📮 Maximum pause between two consecutive writes of a response.
    ///
    /// The reference's `send_timeout`: it bounds a *stalled* reader, not the
    /// length of a response — a slow client that keeps reading is never cut.
    /// `None` uses the process default (60s); `Some(0)` disables the bound.
    pub send_timeout_ms: Option<u64>,
    /// 🧾 Maximum number of decoded request fields, excluding pseudo-headers.
    pub max_header_count: Option<usize>,
    /// 📏 Maximum decoded request-header bytes, including names and values.
    pub max_header_bytes: Option<usize>,
    /// 🔌 Maximum simultaneous downstream transport connections per listener.
    ///
    /// `None` uses the runtime default — 512 per worker thread, the
    /// reference's `worker_connections` — resolved when a listener's service
    /// starts; `Some(0)` is refused, exactly as TCP listeners refuse it.
    pub max_connections: Option<usize>,
    /// 🔁 Requests one downstream keepalive connection serves before it is
    /// retired, the reference's `keepalive_requests`.
    ///
    /// `None` uses the runtime default (1000); `Some(0)` is refused, because
    /// the listener-wide value is the strictest configured one and an "off"
    /// zero would win every merge. Enforced on HTTP/1 today; the HTTP/2 and
    /// HTTP/3 sessions do not carry the counter while the engineering memory
    /// tracks the gap (#58).
    pub keepalive_requests: Option<u32>,
    /// 📥 Maximum downstream request-body throughput in bytes per second.
    pub upload_bytes_per_sec: Option<u64>,
    /// 📤 Maximum downstream response-body throughput in bytes per second.
    pub download_bytes_per_sec: Option<u64>,
    /// 🌊 Overrides ordinary deadlines for SSE, immediate-flush, and WebSocket traffic.
    #[serde(default)]
    pub long_connections: LongConnectionLimits,
}

/// 🌊 Deadline overrides for intentionally long-lived responses and tunnels.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LongConnectionLimits {
    /// 💤 Long-connection inactivity timeout; zero explicitly disables it.
    pub idle_timeout_ms: Option<u64>,
    /// ⌛ Long-connection wall-clock timeout; zero explicitly disables it.
    pub request_timeout_ms: Option<u64>,
}

/// 🔐 Configures downstream TLS for one server.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// 🌐 Enables automatic public certificate management.
    #[serde(default)]
    pub auto: bool,

    /// 🏛️ Enables certificates signed by Pingclair's persistent local authority.
    #[serde(default)]
    pub internal: bool,

    /// 📜 Identifies the certificate file path.
    pub cert: Option<String>,

    /// 🔑 Identifies the private key file path.
    pub key: Option<String>,

    /// 📧 Identifies the ACME account email for Let's Encrypt or a custom CA.
    pub acme_email: Option<String>,

    /// 🏛️ Per-site ACME directory URL (`tls { ca <directory_url> }`),
    /// overriding [`GlobalConfig::acme_ca`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,

    /// 🔑 Per-site ACME External Account Binding credentials
    /// (`tls { eab <key_id> <mac_key> }` or `tls { issuer acme { eab ... } }`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eab: Option<AcmeEabConfig>,

    /// 🔐 Per-site PEM root bundle(s) for verifying the ACME server's TLS
    /// certificate (`tls { ca_root <pem_file> }`), overriding
    /// [`GlobalConfig::acme_ca_root`] when non-empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ca_roots: Vec<String>,

    /// 🔗 Per-site ACME alternate-chain preference (`tls { preferred_chains … }`),
    /// overriding [`GlobalConfig::preferred_chains`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_chains: Option<PreferredChains>,

    /// 🚀 Serves this site over HTTP/3.
    ///
    /// 🌐 Defaults to true, like the global switch: whether a QUIC listener
    /// exists at all is decided by [`GlobalConfig::http3`] (the `servers {
    /// protocols … }` list), and this field is the per-site opt-out. Defaulting
    /// it to false made "did not say" indistinguishable from "turned it off",
    /// which is why the option used to do nothing at all — see issue #72.
    #[serde(default = "default_bool_true")]
    pub http3: bool,

    /// 🪪 Mutual TLS: what to ask of the client's own certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_auth: Option<ClientAuthConfig>,

    /// 📡 DNS-01 settings for this site, when it asks for the DNS challenge.
    ///
    /// Present means the site wants DNS-01 rather than HTTP-01 — including a
    /// wildcard site, which has no other option.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_challenge: Option<DnsChallengeConfig>,

    /// 🚫 Disables HTTP-01 challenges for ACME orders on this site.
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_http_challenge: bool,

    /// 🚫 Disables TLS-ALPN-01 challenges for ACME orders on this site.
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_tlsalpn_challenge: bool,

    /// 🔌 Alternate TCP port listening for ACME TLS-ALPN-01 challenges
    /// (`tls { issuer acme { alt_tlsalpn_port <port> } }`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alt_tlsalpn_port: Option<u16>,

    /// 🏷️ The server name to assume when a client sends no SNI.
    ///
    /// TLS 1.2 made SNI optional and plenty of clients still omit it: older
    /// command-line tools, health checkers, and anything connecting to a bare
    /// IP. Without a name there is nothing to select a certificate by, so the
    /// handshake has to fail — which is why naming one here is the difference
    /// between "this endpoint does not work for that client" and "it does".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_sni: Option<String>,

    /// 🔄 This site's renewal window, as a fraction of the certificate's
    /// lifetime. `None` means the process-wide default applies, which is what
    /// every site got before this field existed.
    ///
    /// 📌 Caddy models this as one automation policy per set of subjects, so a
    /// site that sets it does not replace the default for any other site — the
    /// two policies sit side by side, and which one applies is decided by name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewal_window_ratio: Option<f64>,
}

/// 🔑 ACME External Account Binding credentials (RFC 8555 §7.3.4).
///
/// Sent only when registering a new ACME account (`newAccount`). `mac_key` is
/// wrapped in [`super::SecretString`] so derived `Debug` output never reveals
/// the key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeEabConfig {
    /// Key identifier (`kid`) issued by the ACME CA.
    pub key_id: String,
    /// Base64url-encoded HMAC-SHA256 MAC key issued by the ACME CA.
    pub mac_key: super::SecretString,
}

impl AcmeEabConfig {
    /// Decodes `mac_key` from padded or unpadded base64url (RFC 8555 §7.3.4).
    ///
    /// Never echoes the key material in the returned error.
    pub fn decode_mac_key(&self) -> Result<Vec<u8>, &'static str> {
        decode_eab_mac_key(self.mac_key.expose())
    }
}

/// Decodes an ACME EAB `mac_key` from padded or unpadded base64url.
///
/// Rejects empty values, whitespace, standard base64 (`+`/`/`), malformed
/// padding, non-canonical trailing bits, and empty decoded keys. Returned
/// errors never echo the input.
pub fn decode_eab_mac_key(encoded: &str) -> Result<Vec<u8>, &'static str> {
    use base64::Engine as _;
    use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};

    if encoded.is_empty() {
        return Err("must not be empty");
    }
    let decoded = if encoded.contains('=') {
        URL_SAFE.decode(encoded)
    } else {
        URL_SAFE_NO_PAD.decode(encoded)
    }
    .map_err(|_| "must be valid base64url (padded or unpadded)")?;
    if decoded.is_empty() {
        return Err("decoded key must not be empty");
    }
    Ok(decoded)
}

/// 🏛️ One certificate authority declared by the global `pki` block.
///
/// Upstream lets a server *be* a CA and hand certificates to other clients over
/// RFC 8555. This build parses, validates and serialises that configuration and
/// refuses to perform it — see the runtime refusal in `run.rs`. Keeping the
/// shape means a configuration written for upstream still translates, which is
/// what `adapt` is for; it does not mean the server will act as a CA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PkiAuthority {
    /// 🏷️ The identifier a site's `acme_server { ca … }` refers to.
    /// Upstream calls the unnamed one `local`.
    pub id: String,

    /// 📛 Human-readable name, shown in the certificates it signs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,

    /// 📜 Common name for the root certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_cn: Option<String>,

    /// 📜 Common name for the intermediate certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intermediate_cn: Option<String>,

    /// 🔑 An existing root to sign with, rather than generating one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<PkiKeyPair>,

    /// 🔑 An existing intermediate to sign with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intermediate: Option<PkiKeyPair>,
}

/// 🔑 A certificate and key an authority signs with, loaded from disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PkiKeyPair {
    pub cert: Option<String>,
    pub key: Option<String>,
    /// 📄 How the two above are stored. Upstream's only Caddyfile spelling is
    /// `pem_file`; the field exists so a different one is refused rather than
    /// silently read as PEM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
}

/// 🏛️ A site acting as an ACME server for other clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AcmeServerConfig {
    /// 🏷️ Which `pki` authority signs what this server issues.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,

    /// ⏱️ How long the certificates it issues are valid for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifetime_secs: Option<u64>,

    /// 🌳 Sign with the root directly instead of the intermediate.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sign_with_root: bool,

    /// 🧩 Which challenges this server offers. Empty means upstream's default
    /// set, which is why "written with no arguments" and "not written" have to
    /// stay distinguishable — hence the `Option`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenges: Option<Vec<String>>,

    /// ✅ Names this server will issue for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<AcmeServerPolicy>,

    /// 🚫 Names this server refuses, checked after `allow`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny: Option<AcmeServerPolicy>,
}

/// 🧭 One half of an ACME server's issuance policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AcmeServerPolicy {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_ranges: Vec<String>,
}

/// 📡 Which DNS provider answers a DNS-01 challenge, and how it is addressed.
///
/// The arguments are the provider's own, not ours: upstream hands whatever
/// follows the name straight to the provider module, and a Cloudflare token
/// and a Route 53 hosted-zone ID have nothing in common. Keeping them as an
/// opaque list is what lets the parser stay honest about not knowing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DnsProviderConfig {
    /// 🏷️ The provider's module name, for example `cloudflare`.
    pub name: String,

    /// 🎛️ Everything written after the name, in order.
    ///
    /// 🙈 Secrets, as far as this server is concerned. The arguments are the
    /// provider's own and this code cannot tell which of them is a credential —
    /// for Cloudflare the whole thing is an API token — so all of them are
    /// treated as one. Guessing would mean guessing wrong for the next provider.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<crate::config::SecretString>,

    /// ⚙️ Named key-value settings inside a block-form DNS provider, such as
    /// `dns rfc2136 { server …; key_name …; key … }` or `dns exec { cleanup … }`.
    ///
    /// 🙈 Masked by default because several providers keep tokens or TSIG
    /// secrets in named keys rather than positional arguments.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub settings: BTreeMap<String, crate::config::SecretString>,

    /// 🔐 Environment variables passed to external hook drivers such as
    /// `dns exec`, redacted so arbitrary provider credential names never leak.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, crate::config::SecretString>,
}

/// 📡 The DNS-01 challenge settings for one site, or for the whole server.
///
/// DNS-01 is the only challenge that can prove control of a wildcard, which is
/// why it is worth its own configuration rather than a boolean: a certificate
/// for `*.example.com` cannot be obtained any other way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DnsChallengeConfig {
    /// 🏢 The provider that publishes the TXT record. `None` means "whatever
    /// the global `dns` option named", which is how upstream's bare
    /// `acme_dns` works.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<DnsProviderConfig>,

    /// 🔎 The resolvers used to *check* the record has propagated. These are
    /// deliberately not the system resolvers: a recursive resolver that has
    /// cached the old (absent) record will keep saying so, and the ACME server
    /// is asking authoritative servers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolvers: Vec<String>,

    /// ⏱️ The TTL to publish on the TXT record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,

    /// ⏳ How long to wait before even starting to check for propagation.
    /// Some providers accept a record and serve it seconds later.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub propagation_delay_secs: Option<u64>,

    /// ⌛ How long to keep checking before giving up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub propagation_timeout_secs: Option<u64>,

    /// 🔀 A delegated domain to write the record into instead, for operators
    /// who keep ACME records in a zone separate from the served one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_override_domain: Option<String>,

    /// 🏢 The zone to write the record into, instead of discovering it.
    ///
    /// 📌 `None` means "ask the provider which zone holds the challenge name",
    /// which is the only behaviour that existed before this field. Naming the
    /// zone skips that lookup, which matters when the credential may list
    /// records but not domains, or when a large account's zone list is slow to
    /// page through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,

    /// ⏱️ How long one provider API request may take before it is abandoned.
    ///
    /// 📌 The providers have a generous built-in default, because a spurious
    /// timeout here costs a renewal. The setting exists for an account whose
    /// API is slower than that, and for tests that must not wait for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_timeout_secs: Option<u64>,
}

/// 🪪 How strictly a client certificate is demanded and checked.
///
/// The four modes are upstream's, and the distinction between them is the whole
/// point: `request` asks and accepts whatever comes back, `require` insists on a
/// certificate but does not check it, `verify_if_given` checks one only if the
/// client offers it, and `require_and_verify` does both. Two of these are
/// commonly mistaken for security controls when they are not, which is why the
/// spelling has to be exact rather than a boolean.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuthMode {
    /// 🙋 Ask for a certificate; accept the connection either way.
    Request,
    /// ✋ Insist on a certificate, but do not build a trust path for it.
    #[default]
    Require,
    /// 🔍 Verify a certificate if one is offered; allow the connection if not.
    VerifyIfGiven,
    /// 🛡️ Insist on a certificate and verify it against the trust pool.
    RequireAndVerify,
}

/// 🏛️ Where the certificates a client is checked against come from.
///
/// 🛡️ Externally tagged and depth-bounded on purpose. `Combined` makes this
/// recursive, and an untagged recursive type is precisely the shape that
/// produced a remotely triggerable stack overflow in this codebase once
/// already — the Admin API deserialises straight into these types, so the
/// nesting an attacker can express is the nesting the parser has to survive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case", deny_unknown_fields)]
pub enum TrustPool {
    /// 📜 Certificates given directly, base64 DER as upstream spells them.
    Inline {
        #[serde(default)]
        trust_der: Vec<String>,
    },
    /// 📂 PEM bundles read from disk.
    File {
        #[serde(default)]
        pem_files: Vec<String>,
    },
    /// 🖥️ The host's own trust store.
    System,
    /// 🏛️ The root of a `pki` authority declared in the global block.
    PkiRoot {
        #[serde(default)]
        authority: String,
    },
    /// 🏛️ The intermediate of a `pki` authority.
    PkiIntermediate {
        #[serde(default)]
        authority: String,
    },
    /// 🧩 Several pools treated as one.
    Combined {
        #[serde(default)]
        sources: Vec<TrustPool>,
    },
}

/// 🪪 Mutual TLS configuration for one site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ClientAuthConfig {
    /// 🎚️ How strictly the certificate is demanded and checked.
    ///
    /// `None` means the operator did not write `mode`, and the default then
    /// depends on whether any trust material was supplied. Caddy makes the
    /// same distinction: a flat `trusted_ca_cert_file` is something to verify
    /// against, so it implies `require_and_verify`; a bare `client_auth` has
    /// nothing to verify against and only demands a certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ClientAuthMode>,

    /// 🏛️ The trust pool clients are verified against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_pool: Option<TrustPool>,

    /// 📜 Upstream's deprecated flat spellings, kept because configurations in
    /// the wild still use them. They are mutually exclusive with `trust_pool`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_ca_certs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_ca_cert_files: Vec<String>,

    /// 🍃 Leaf certificates pinned individually, rather than by their issuer.
    ///
    /// Pinning a leaf answers a different question from trusting a CA: not
    /// "was this signed by someone I trust" but "is this the exact
    /// certificate I was told to expect". Both can apply at once, and when
    /// they do the client must satisfy both.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_leaf_certs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_leaf_cert_files: Vec<String>,

    /// 🍃 Directories scanned for pinned leaf certificates.
    ///
    /// Every `.pem` file underneath, recursively. Kept as directories rather
    /// than expanded into paths while adapting, for two reasons: adapting a
    /// configuration must not depend on the filesystem it is adapted on, and
    /// an operator who drops a certificate into the folder expects the next
    /// reload to see it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_leaf_cert_folders: Vec<String>,
}

impl ClientAuthConfig {
    /// 🏛️ Whether this block names anything a client certificate could be
    /// checked against.
    ///
    /// The flat `trusted_ca_cert*` spellings are deprecated but still accepted;
    /// they are trust material exactly as a `trust_pool` is. Forgetting that
    /// made the default mode `require` — demand a certificate, never verify
    /// it — which admits any self-signed certificate.
    pub fn has_trust_material(&self) -> bool {
        self.trust_pool.is_some()
            || !self.trusted_ca_certs.is_empty()
            || !self.trusted_ca_cert_files.is_empty()
            || !self.trusted_leaf_certs.is_empty()
            || !self.trusted_leaf_cert_files.is_empty()
            || !self.trusted_leaf_cert_folders.is_empty()
    }

    /// 🎚️ The mode in force when `mode` was omitted.
    ///
    /// This is the one answer every loader (Caddyfile, JSON, Admin) uses, so a
    /// document cannot become weaker just because it did not go through the
    /// DSL adapter.
    pub fn resolved_mode(&self) -> ClientAuthMode {
        self.mode.unwrap_or(if self.has_trust_material() {
            ClientAuthMode::RequireAndVerify
        } else {
            ClientAuthMode::Require
        })
    }
}

/// Route configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteConfig {
    /// Path pattern to match
    pub path: String,

    /// Handler for this route
    pub handler: HandlerConfig,

    /// Allowed methods (None = all)
    #[serde(default)]
    pub methods: Option<Vec<String>>,

    /// Matcher for this route
    #[serde(default)]
    pub matcher: Option<Matcher>,
}

/// Route matcher
///
/// 🏗️ SERIALIZATION: **externally tagged** — `{"not": {"path": {"patterns":
/// ["/admin/*"]}}}`. The tag is what makes the enum recoverable. Under the
/// `untagged` representation this type used to carry, a variant was
/// identified purely by the shape of its payload, and half of these variants
/// do not have a distinguishable shape:
///
/// - `Not(inner)` serialized as *just the inner matcher*, so a round trip
///   read it back as the inner matcher and **dropped the negation** — the
///   one transformation that inverts a routing decision.
/// - `Or` and `And` are both two-element arrays, so every `Or` came back
///   as an `And`.
/// - `Query` and `Header` are both `{name, condition}`, so every `Query`
///   came back as a `Header`.
/// - `RemoteIp` and `Protocol` are both arrays of strings, like `Host`.
///
/// A Pingclairfile never went through this path — the compiler builds these
/// values directly — but JSON/TOML configs and Admin API hot reload did.
///
/// Deserialization still accepts the old shapes so `0.1.7` configs load
/// unchanged; see the `Deserialize` impl.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Matcher {
    /// Match by path
    Path { patterns: Vec<String> },

    /// Match by header
    Header {
        name: String,
        condition: MatcherCondition,
    },

    /// Match by HTTP method
    Method { methods: Vec<String> },

    /// Match by query parameter
    Query {
        name: String,
        condition: MatcherCondition,
    },

    /// Match by host
    Host(Vec<String>),

    /// 🔌 Match the immediate peer of the connection, as Caddy's `remote_ip`
    /// does: behind a trusted load balancer this is the balancer. Before
    /// #191 this variant read the forwarded client instead, which is now
    /// `ClientIp`.
    RemoteIp(IpRanges),

    /// 🛡️ Match the client after `trusted_proxies` has been applied, as
    /// Caddy's `client_ip` does.
    ClientIp(IpRanges),

    /// Match by protocol
    Protocol(Vec<String>),

    /// Match by request-scoped variable (`vars` matcher).
    Vars { name: String, values: Vec<String> },

    /// Match the request path against a regular expression; captures are
    /// written back as `{re.*}` placeholders when the matcher has a name.
    PathRegexp {
        name: Option<String>,
        pattern: String,
    },

    /// Match a header against a regular expression; captures are written
    /// back as `{re.*}` placeholders when the matcher has a name.
    HeaderRegexp {
        name: Option<String>,
        field: String,
        pattern: String,
    },

    /// 📂 Match by file existence under a document root, exactly like
    /// Caddy's `file` matcher.
    ///
    /// A match publishes `{http.matchers.file.relative}`, `.absolute`,
    /// `.type` and `.remainder` into the request-scoped variables so the
    /// rewrite that follows a `php_fastcgi` expansion can target the matched
    /// file. A candidate spelled `=404` raises that status instead of
    /// matching, matching the upstream matcher's error fallback.
    File {
        /// URI candidates tried in order; `{path}` expands to the request
        /// path, and a trailing slash demands a directory.
        try_files: Vec<String>,
        /// Filesystem root the candidates are resolved against; `None`
        /// means the current directory, like a file server without a root.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        root: Option<String>,
        /// Selection policy: `first_exist` (default), `first_exist_fallback`,
        /// `smallest_size`, `largest_size`, or `most_recently_modified`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        try_policy: Option<String>,
        /// ASCII delimiters that split the path into a script and path info.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        split_path: Vec<String>,
    },

    /// 🌍 Match by client country code or numeric ASN from a MaxMind DB
    /// (`.mmdb`) file, aligned with `porech/caddy-maxmind-geolocation`.
    MaxmindGeolocation(MaxmindGeolocationMatcher),

    /// AND combination
    And(Box<Matcher>, Box<Matcher>),

    /// OR combination
    Or(Box<Matcher>, Box<Matcher>),

    /// NOT
    Not(Box<Matcher>),
}

/// 🛡️ Maximum nesting depth allowed when deserializing recursive `and`, `or`,
/// and `not` matchers (including legacy `0.1.7` sequence pairs).
const MAX_MATCHER_DEPTH: usize = 32;

fn matcher_depth_error<E: serde::de::Error>() -> E {
    E::custom(format!(
        "matcher nesting exceeds maximum depth of {MAX_MATCHER_DEPTH}"
    ))
}

impl<'de> Deserialize<'de> for Matcher {
    /// Reads the tagged form, falling back to the shapes a `0.1.7` config
    /// could hold, without `#[serde(untagged)]` recursion.
    ///
    /// Every recursive descent (`and`, `or`, `not`, and legacy sequence pairs)
    /// carries an explicit depth counter bounded by [`MAX_MATCHER_DEPTH`], so
    /// deeply nested inputs fail with a serde error instead of overflowing the
    /// stack.
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        serde::de::DeserializeSeed::deserialize(MatcherSeed { depth: 0 }, deserializer)
    }
}

struct MatcherSeed {
    depth: usize,
}

impl<'de> serde::de::DeserializeSeed<'de> for MatcherSeed {
    type Value = Matcher;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if self.depth > MAX_MATCHER_DEPTH {
            return Err(matcher_depth_error());
        }
        deserializer.deserialize_any(MatcherVisitor { depth: self.depth })
    }
}

struct PairSeed {
    depth: usize,
}

impl<'de> serde::de::DeserializeSeed<'de> for PairSeed {
    type Value = (Box<Matcher>, Box<Matcher>);

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if self.depth > MAX_MATCHER_DEPTH {
            return Err(matcher_depth_error());
        }
        deserializer.deserialize_tuple(2, PairVisitor { depth: self.depth })
    }
}

struct PairVisitor {
    depth: usize,
}

impl<'de> serde::de::Visitor<'de> for PairVisitor {
    type Value = (Box<Matcher>, Box<Matcher>);

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a pair of matchers")
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        let left = seq
            .next_element_seed(MatcherSeed { depth: self.depth })?
            .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
        let right = seq
            .next_element_seed(MatcherSeed { depth: self.depth })?
            .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
        if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
            return Err(serde::de::Error::invalid_length(3, &self));
        }
        Ok((Box::new(left), Box::new(right)))
    }
}

enum SeqElem {
    Str(String),
    Matcher(Matcher),
}

struct SeqElemSeed {
    depth: usize,
}

impl<'de> serde::de::DeserializeSeed<'de> for SeqElemSeed {
    type Value = SeqElem;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(SeqElemVisitor { depth: self.depth })
    }
}

struct SeqElemVisitor {
    depth: usize,
}

impl<'de> serde::de::Visitor<'de> for SeqElemVisitor {
    type Value = SeqElem;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a host string or a nested matcher")
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(SeqElem::Str(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(SeqElem::Str(value))
    }

    fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        if self.depth > MAX_MATCHER_DEPTH {
            return Err(matcher_depth_error());
        }
        MatcherVisitor { depth: self.depth }
            .visit_map(map)
            .map(SeqElem::Matcher)
    }

    fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        if self.depth > MAX_MATCHER_DEPTH {
            return Err(matcher_depth_error());
        }
        MatcherVisitor { depth: self.depth }
            .visit_seq(seq)
            .map(SeqElem::Matcher)
    }
}

struct MatcherVisitor {
    depth: usize,
}

impl<'de> serde::de::Visitor<'de> for MatcherVisitor {
    type Value = Matcher;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "a tagged matcher such as {\"path\": {\"patterns\": [\"/api/*\"]}}, or a 0.1.7 untagged matcher",
        )
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        let Some(first) = seq.next_element_seed(SeqElemSeed {
            depth: self.depth + 1,
        })?
        else {
            return Ok(Matcher::Host(Vec::new()));
        };

        match first {
            SeqElem::Str(first_host) => {
                let mut hosts = vec![first_host];
                while let Some(host) = seq.next_element::<String>()? {
                    hosts.push(host);
                }
                Ok(Matcher::Host(hosts))
            }
            SeqElem::Matcher(left) => {
                let right = seq
                    .next_element_seed(MatcherSeed {
                        depth: self.depth + 1,
                    })?
                    .ok_or_else(|| serde::de::Error::invalid_length(1, &"a pair of matchers"))?;
                if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(serde::de::Error::invalid_length(3, &"a pair of matchers"));
                }
                Ok(Matcher::And(Box::new(left), Box::new(right)))
            }
        }
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        #[derive(Deserialize)]
        struct PathPayload {
            patterns: Vec<String>,
        }
        #[derive(Deserialize)]
        struct NameConditionPayload {
            name: String,
            condition: MatcherCondition,
        }
        #[derive(Deserialize)]
        struct MethodPayload {
            methods: Vec<String>,
        }
        #[derive(Deserialize)]
        struct VarsPayload {
            name: String,
            values: Vec<String>,
        }
        #[derive(Deserialize)]
        struct PathRegexpPayload {
            name: Option<String>,
            pattern: String,
        }
        #[derive(Deserialize)]
        struct HeaderRegexpPayload {
            name: Option<String>,
            field: String,
            pattern: String,
        }
        #[derive(Deserialize)]
        struct FilePayload {
            try_files: Vec<String>,
            // 📂 Mirror `Matcher::File` optional fields that serialize as absent
            // when unset so `php_fastcgi` output round-trips through `/load`.
            #[serde(default)]
            root: Option<String>,
            #[serde(default)]
            try_policy: Option<String>,
            #[serde(default)]
            split_path: Vec<String>,
        }

        let Some(first_key) = map.next_key::<String>()? else {
            return Err(serde::de::Error::invalid_length(0, &self));
        };

        let tagged = match first_key.as_str() {
            "path" => {
                let payload: PathPayload = map.next_value()?;
                Some(Matcher::Path {
                    patterns: payload.patterns,
                })
            }
            "header" => {
                let payload: NameConditionPayload = map.next_value()?;
                Some(Matcher::Header {
                    name: payload.name,
                    condition: payload.condition,
                })
            }
            "method" => {
                let payload: MethodPayload = map.next_value()?;
                Some(Matcher::Method {
                    methods: payload.methods,
                })
            }
            "query" => {
                let payload: NameConditionPayload = map.next_value()?;
                Some(Matcher::Query {
                    name: payload.name,
                    condition: payload.condition,
                })
            }
            "host" => Some(Matcher::Host(map.next_value()?)),
            "remote_ip" => {
                // 🚫 Parsed after the shape is recognized, so a bad range is
                // reported by name instead of as "not a matcher at all".
                let ips: Vec<String> = map.next_value()?;
                Some(Matcher::RemoteIp(
                    IpRanges::parse(ips).map_err(serde::de::Error::custom)?,
                ))
            }
            "client_ip" => {
                let ips: Vec<String> = map.next_value()?;
                Some(Matcher::ClientIp(
                    IpRanges::parse(ips).map_err(serde::de::Error::custom)?,
                ))
            }
            "protocol" => Some(Matcher::Protocol(map.next_value()?)),
            "vars" => {
                let payload: VarsPayload = map.next_value()?;
                Some(Matcher::Vars {
                    name: payload.name,
                    values: payload.values,
                })
            }
            "path_regexp" => {
                let payload: PathRegexpPayload = map.next_value()?;
                Some(Matcher::PathRegexp {
                    name: payload.name,
                    pattern: payload.pattern,
                })
            }
            "header_regexp" => {
                let payload: HeaderRegexpPayload = map.next_value()?;
                Some(Matcher::HeaderRegexp {
                    name: payload.name,
                    field: payload.field,
                    pattern: payload.pattern,
                })
            }
            "file" => {
                let payload: FilePayload = map.next_value()?;
                Some(Matcher::File {
                    try_files: payload.try_files,
                    root: payload.root,
                    try_policy: payload.try_policy,
                    split_path: payload.split_path,
                })
            }
            "maxmind_geolocation" => Some(Matcher::MaxmindGeolocation(map.next_value()?)),
            "and" => {
                let (left, right) = map.next_value_seed(PairSeed {
                    depth: self.depth + 1,
                })?;
                Some(Matcher::And(left, right))
            }
            "or" => {
                let (left, right) = map.next_value_seed(PairSeed {
                    depth: self.depth + 1,
                })?;
                Some(Matcher::Or(left, right))
            }
            "not" => {
                let inner = map.next_value_seed(MatcherSeed {
                    depth: self.depth + 1,
                })?;
                Some(Matcher::Not(Box::new(inner)))
            }
            _ => None,
        };

        if let Some(matcher) = tagged {
            if let Some(extra) = map.next_key::<String>()? {
                return Err(serde::de::Error::custom(format!(
                    "unexpected extra field `{extra}` in `{first_key}` matcher"
                )));
            }
            return Ok(matcher);
        }

        // Legacy `0.1.7` untagged map shapes: `{patterns}`, `{methods}`, or
        // `{name, condition}` (always read as `Header`, matching `0.1.7`).
        let mut patterns: Option<Vec<String>> = None;
        let mut methods: Option<Vec<String>> = None;
        let mut name: Option<String> = None;
        let mut condition: Option<MatcherCondition> = None;

        let mut current_key = Some(first_key);
        while let Some(key) = match current_key.take() {
            Some(key) => Some(key),
            None => map.next_key::<String>()?,
        } {
            match key.as_str() {
                "patterns" => {
                    if patterns.is_some() {
                        return Err(serde::de::Error::duplicate_field("patterns"));
                    }
                    patterns = Some(map.next_value()?);
                }
                "methods" => {
                    if methods.is_some() {
                        return Err(serde::de::Error::duplicate_field("methods"));
                    }
                    methods = Some(map.next_value()?);
                }
                "name" => {
                    if name.is_some() {
                        return Err(serde::de::Error::duplicate_field("name"));
                    }
                    name = Some(map.next_value()?);
                }
                "condition" => {
                    if condition.is_some() {
                        return Err(serde::de::Error::duplicate_field("condition"));
                    }
                    condition = Some(map.next_value()?);
                }
                other => {
                    return Err(serde::de::Error::custom(format!(
                        "unknown matcher key `{other}`"
                    )));
                }
            }
        }

        match (patterns, methods, name, condition) {
            (Some(patterns), None, None, None) => Ok(Matcher::Path { patterns }),
            (None, Some(methods), None, None) => Ok(Matcher::Method { methods }),
            (None, None, Some(name), Some(condition)) => Ok(Matcher::Header { name, condition }),
            (None, None, Some(_), None) => Err(serde::de::Error::missing_field("condition")),
            (None, None, None, Some(_)) => Err(serde::de::Error::missing_field("name")),
            _ => Err(serde::de::Error::custom(
                "legacy matcher must contain only `patterns`, only `methods`, or `name` and `condition`",
            )),
        }
    }
}

/// 🌍 Configuration for matching requests by country code and ASN from a
/// compliant `.mmdb` database (`porech/caddy-maxmind-geolocation` semantics).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaxmindGeolocationMatcher {
    /// 📂 Path to an operator-supplied MaxMind DB (`.mmdb`) file.
    pub db_path: String,
    /// 🌍 Permitted ISO 3166-1 alpha-2 country codes (or `"UNK"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_countries: Vec<String>,
    /// 🚫 Denied ISO 3166-1 alpha-2 country codes (`deny` takes precedence).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_countries: Vec<String>,
    /// 🔢 Permitted numeric Autonomous System Numbers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_asn: Vec<u32>,
    /// 🚫 Denied numeric Autonomous System Numbers (`deny` takes precedence).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_asn: Vec<u32>,
}

/// Matcher condition
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatcherCondition {
    Exists,
    Equals(String),
    Contains(String),
    StartsWith(String),
    EndsWith(String),
    Regex(String),
}

/// 🧭 One element of a `Pipeline`/`Handle`/`HandlePath` group.
///
/// The optional matcher guards the handler, matching Caddy's model of one
/// route per subdirective. The handler is flattened into the same JSON map,
/// so an element without a matcher keeps the exact shape a pipeline element
/// has always had — only a matcher-guarded element gains the `matcher` key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandlerElement {
    /// 🎯 Optional matcher; `None` runs the element for every request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matcher: Option<Matcher>,
    /// 🧩 The guarded handler.
    #[serde(flatten)]
    pub handler: HandlerConfig,
}

impl HandlerElement {
    /// 🧩 Builds an unconditional element.
    pub fn plain(handler: HandlerConfig) -> Self {
        Self {
            matcher: None,
            handler,
        }
    }

    /// 🎯 Builds a matcher-guarded element.
    pub fn with_matcher(matcher: Matcher, handler: HandlerConfig) -> Self {
        Self {
            matcher: Some(matcher),
            handler,
        }
    }
}

/// 🔑 Selects the identity charged by one rate-limit policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitKey {
    /// 🌐 Charges each verified client IP independently.
    Ip,
    /// 🌍 Charges every request reaching this limiter to one shared bucket.
    Global,
    /// 🛣️ Charges the matched route as one bucket.
    Route,
    /// 🎫 Charges the bearer token or `X-API-Key` value without retaining the secret.
    ApiKey,
    /// 🏷️ Charges the value of an arbitrary request header.
    Header(String),
    /// 🏢 Charges the value of a tenant header.
    Tenant(String),
}

/// 🔢 The HTTP versions a reverse proxy may speak upstream.
///
/// Only the combinations this build can actually produce exist here. Pingora's
/// peer takes a maximum and a minimum version, so these three are exactly the
/// reachable states — a fourth spelling would be a promise with nothing behind
/// it.
///
/// 🚫 HTTP/3 to an upstream is not one of them and is refused at load: this
/// build's upstream stack has no HTTP/3 client, and answering `versions 3` by
/// speaking HTTP/2 would be a different protocol than the one asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamHttpVersions {
    /// HTTP/1.1 only.
    Http11,
    /// HTTP/2 only — over TLS by ALPN, or prior-knowledge cleartext.
    H2,
    /// Offer HTTP/2, fall back to HTTP/1.1.
    H2AndHttp11,
}

impl UpstreamHttpVersions {
    /// 🔢 The (maximum, minimum) pair Pingora's peer wants.
    pub fn version_bounds(self) -> (u8, u8) {
        match self {
            Self::Http11 => (1, 1),
            Self::H2 => (2, 2),
            Self::H2AndHttp11 => (2, 1),
        }
    }
}

/// 🔤 One request-value-to-placeholder mapping.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct MapConfig {
    /// The request value to read, as a placeholder template.
    pub source: String,
    /// Variable names (without braces) written by this map.
    pub destinations: Vec<String>,
    /// Literal and regular-expression mappings, in evaluation order.
    #[serde(default)]
    pub mappings: Vec<MapMapping>,
    /// Values used when no mapping supplies one.
    #[serde(default)]
    pub defaults: Vec<String>,
}

/// One `map` row: a literal or regex input and its positional outputs.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct MapMapping {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_regex: Option<String>,
    /// `None` is Caddy's `-`: this destination is not mapped by this row.
    #[serde(default)]
    pub outputs: Vec<Option<String>>,
}

/// 🔇 One `log_append` field and the value template for it.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct LogAppendConfig {
    pub key: String,
    pub value: String,
    #[serde(default)]
    pub early: bool,
}

/// Handler configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HandlerConfig {
    /// Static file server
    FileServer {
        root: String,
        #[serde(default)]
        index: Vec<String>,
        #[serde(default)]
        browse: bool,
        #[serde(default)]
        browse_limit: Option<usize>,
        #[serde(default = "default_bool_true")]
        compress: bool,

        /// 🗜️ Encodings whose sidecar files may be served, in preference
        /// order (`app.js.br` for `app.js`). Empty means never look, which is
        /// upstream's default: a stale sidecar is a wrong answer, so hunting
        /// for one has to be asked for.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        precompressed: Vec<String>,

        /// 🙈 Paths this server pretends do not exist. A pattern with no
        /// separator hides any path *component* that matches it, so `.git`
        /// hides `/a/.git/b`; one with a separator is a path prefix.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        hide: Vec<String>,

        /// 🔢 Overrides the status of a successful response, for the
        /// maintenance-page shape where every file is served as 503.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<u16>,

        /// ➡️ On a miss, hand the request to the next handler instead of
        /// answering 404.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pass_thru: bool,

        /// 🔁 Redirect a directory without a trailing slash to the slashed
        /// form, and a file with one to the bare form. On by default, exactly
        /// as upstream; `disable_canonical_uris` turns it off.
        #[serde(default = "default_bool_true")]
        canonical_uris: bool,

        /// 🏷️ Extensions of sidecar files holding a precomputed ETag, tried
        /// in order before one is derived from size and mtime.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        etag_file_extensions: Vec<String>,

        /// 🧭 Representations this file server may negotiate from the file
        /// tree itself for a *page* request (a directory URL or `*.html`):
        /// when the client's `Accept` prefers one, the sibling file is served
        /// instead of the HTML. Empty means never negotiate, which is the
        /// shape every existing configuration has.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        negotiate: Vec<Negotiation>,

        /// 🗂️ Named filesystem backend selected by `file_server { fs <name> }`.
        /// `None` defaults to `{http.vars.fs}` (falling back to local disk when unset).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fs: Option<String>,
    },

    /// 🏛️ A site that acts as an ACME server for other clients.
    ///
    /// Parsed, validated and serialised; never performed. `run.rs` refuses to
    /// start when a site carries this, because a server that answers ACME
    /// requests and issues nothing is worse than one that says so.
    AcmeServer(Box<AcmeServerConfig>),

    /// Caddy-compatible template rendering (`{{now | date "..."}}`)
    Templates {
        /// Site root used to resolve `include` paths.
        #[serde(default)]
        root: Option<String>,
    },

    /// Reverse proxy
    ReverseProxy(Box<ReverseProxyConfig>),

    /// 🌊 Copies the upstream response through to the client, optionally with
    /// a different status. The body keeps streaming chunk by chunk and is
    /// never buffered whole.
    CopyResponse {
        /// Replacement status code; `None` keeps the upstream status.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status_code: Option<u16>,
    },

    /// 🧾 Copies selected upstream response headers onto the downstream
    /// response; `include` wins when both lists are present.
    CopyResponseHeaders {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        include: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        exclude: Vec<String>,
    },

    /// 🧭 Wraps the response of later handlers in the same request with the
    /// given response handlers, like Caddy's `intercept`.
    Intercept {
        /// Response handlers evaluated against the wrapped response.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        handlers: Vec<ResponseHandlerConfig>,
    },

    /// 🔐 Caddy's `forward_auth`: one auth round trip before the request
    /// continues to later handlers. A 2xx copies identity headers onto the
    /// request and moves on; anything else is answered directly.
    ForwardAuth(Box<ForwardAuthConfig>),

    /// 🔐 In-process JWT verification before later handlers run (#359).
    /// Fails closed with `401 Unauthorized` when missing, malformed, expired,
    /// or signed with an unconfigured algorithm or key.
    Jwt(Box<JwtConfig>),

    /// 🔬 Matcher-scoped request/response inspector (`trace` directive, #363).
    Trace(crate::config::observability::TraceConfig),

    /// 🌊 Streaming literal or regex text replacement on response bodies (`replace`, #360).
    ResponseReplace(ResponseReplaceConfig),

    /// 🔢 Rewrites the response status code when a response body matches (`replace_status`, #360).
    ResponseStatusReplace(ResponseStatusReplaceConfig),

    /// Redirect
    Redirect {
        to: ConfigText,
        #[serde(default = "default_redirect_code")]
        code: u16,
    },

    /// URI rewrite (internal - does not send redirect to client)
    /// Similar to Caddy's uri and rewrite directives
    Rewrite {
        /// Strip prefix from path (e.g., "/api" removes "/api/users" -> "/users")
        #[serde(default)]
        strip_prefix: Option<String>,
        /// Strip suffix from path
        #[serde(default)]
        strip_suffix: Option<String>,
        /// Replace path entirely with this value (supports {placeholders})
        #[serde(default)]
        replace: Option<String>,
        /// Regex pattern to match
        #[serde(default)]
        regex: Option<String>,
        /// Replacement string for regex (supports capture groups $1, $2, etc)
        #[serde(default)]
        regex_replace: Option<String>,

        /// 🔤 Replaces the request method, which is what the `method`
        /// directive compiles to.
        ///
        /// A rewrite is a setter for the parts of a request a later handler
        /// reads, and the method is one of those parts — so it lives here
        /// rather than in a handler of its own, exactly as upstream models it.
        /// The value is a template and is upper-cased after resolution, so
        /// `method {http.request.header.X-Verb}` behaves.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        method: Option<String>,
    },

    /// 🔪 Closes the connection without writing anything at all.
    ///
    /// Not an error page, not an empty 200 — no response. The client sees a
    /// connection that ended. This is what an operator reaches for when the
    /// right answer to a request is to give the sender nothing to learn from,
    /// which is why it must never be confused with a 444-style empty status:
    /// a status line is still an answer.
    Abort,

    /// 📊 Serves the Prometheus scrape endpoint from inside a site.
    ///
    /// The admin API has always exposed `/metrics`; this puts the same numbers
    /// on a normal route, so a scrape can reach them without the admin socket
    /// being reachable at all. That is the whole point of the directive
    /// upstream: metrics and administration are different trust boundaries, and
    /// wiring them to the same listener forces an operator to expose one to get
    /// the other.
    ///
    /// 🛡️ Nothing here restricts who may scrape. The route is as open as the
    /// site it sits in, so an endpoint on a public site wants a matcher or a
    /// `basic_auth` in front of it — the same as upstream, which also leaves
    /// that to the operator.
    Metrics {
        /// 📉 Records that the operator does not want OpenMetrics negotiation.
        ///
        /// ⚠️ Pingclair's exporter only ever writes the Prometheus text
        /// exposition format, so setting this asks for the behaviour already in
        /// effect and leaving it unset does **not** buy negotiation. It is read
        /// and kept so the configuration round-trips and so this divergence has
        /// somewhere to be written down, rather than a name the parser throws
        /// away. See `TRIAGE.md`.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        disable_openmetrics: bool,
    },

    /// 🏷️ Rewrites headers on the **request**, before later handlers read it.
    ///
    /// Distinct from [`HandlerConfig::Headers`], which rewrites the response.
    /// The two are separate directives upstream for the same reason they are
    /// separate variants here: a request header is an input to routing,
    /// authentication and the upstream call, so changing it changes what
    /// happens next — while a response header only changes what the client is
    /// told about something that already happened.
    RequestHeaders {
        #[serde(default)]
        set: BTreeMap<String, ConfigText>,
        /// 📋 Multi-valued, like the response side: two `+Name` lines are two
        /// field lines (#276). A single string still loads.
        #[serde(
            default,
            deserialize_with = "deserialize_probe_headers",
            skip_serializing_if = "BTreeMap::is_empty"
        )]
        add: BTreeMap<String, Vec<ConfigText>>,
        #[serde(default)]
        remove: Vec<String>,
        /// 🔁 Regex search-and-replace over a header's existing values, in
        /// the order written.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        replace: Vec<HeaderReplacement>,
    },

    /// 📥 Bounds this route's request body, overriding the site's limit.
    ///
    /// The site-wide `client_max_body_size` is the floor an operator sets
    /// once; this is the exception for the one route that uploads. It is a
    /// handler rather than a setting because the format makes it one — and
    /// because a matcher can then decide *which* requests get the exception,
    /// which a per-site number cannot express.
    RequestBody {
        /// Maximum body size in bytes. `None` leaves the site's limit alone.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_size: Option<u64>,
        /// Deadline for reading the request body, in milliseconds. `None`
        /// leaves it to the site's `limits`, which is what bounds it today.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        read_timeout_ms: Option<u64>,
        /// Deadline for writing the response, in milliseconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        write_timeout_ms: Option<u64>,
        /// Replacement body template. Placeholders are expanded per request; an
        /// empty string is not a replacement, which is why this is `Option` and
        /// an empty value is normalised away by the adapter.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        set: Option<String>,
    },

    /// 💬 Responds with static content, preserving an active error when status is omitted.
    Respond {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<u16>,
        body: Option<ConfigText>,
        #[serde(default)]
        headers: BTreeMap<String, String>,
    },

    /// 🚨 Static error response raised by the `error` directive.
    Error {
        #[serde(default = "default_error_status")]
        status: u16,
        /// 💬 Message rendered as the response body; the status's canonical
        /// text is used when none is given.
        #[serde(default)]
        message: Option<ConfigText>,
    },

    /// Headers modification, on the **response**.
    Headers {
        #[serde(default)]
        set: BTreeMap<String, ConfigText>,
        /// 📋 Multi-valued: two `+Set-Cookie` lines in one block are two
        /// cookies, and RFC 6265 §3 forbids folding them into one field line
        /// (#276). A single string still loads, so JSON written before
        /// multi-value support keeps working; a name may hold several values.
        #[serde(
            default,
            deserialize_with = "deserialize_probe_headers",
            skip_serializing_if = "BTreeMap::is_empty"
        )]
        add: BTreeMap<String, Vec<ConfigText>>,
        #[serde(default)]
        remove: Vec<String>,
        /// 🔁 Regex search-and-replace over values the response already
        /// carries, in the order written. Distinct from `set`, which decides
        /// the value without looking at what was there.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        replace: Vec<HeaderReplacement>,
        /// ❓ Values written only when the response does not already carry
        /// that header — the `?` modifier.
        ///
        /// Response-only, because "is it already there" needs a message to
        /// look at. The request-side equivalent is a matcher.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        default_set: BTreeMap<String, ConfigText>,
        /// 🧭 `match { … }` inside the block: the gate the whole block's
        /// operations are behind, evaluated against the finished response.
        ///
        /// `None` is the common case and costs one pointer test on the
        /// response path; the matcher is only consulted when a configuration
        /// asked for one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        require: Option<ResponseMatcher>,
    },

    /// 🚫 Marks the request as excluded from access logging (`log_skip`).
    LogSkip,

    /// 🧰 Sets request-scoped variables, visible to `{http.vars.*}`.
    Vars {
        #[serde(default)]
        values: BTreeMap<String, String>,
    },

    /// 🔤 Maps one request value to one or more request-scoped variables.
    Map(MapConfig),

    /// 🔇 Adds a field to the access-log entry.
    LogAppend(LogAppendConfig),

    /// 🏷️ Selects named access loggers for this request.
    LogName {
        #[serde(default)]
        names: Vec<String>,
    },

    /// 🧵 A sequential group: every element whose matcher accepts the request
    /// runs, in order, until one of them answers.
    ///
    /// Both `route` and `handle` compile to this. They differ only in how the
    /// block's contents were arranged — `route` keeps the order they were
    /// written in, `handle` sorts them into the format's directive order — and
    /// that difference is settled while adapting, not at request time.
    ///
    /// 🧭 `handle` blocks are still mutually exclusive **with each other**;
    /// that exclusivity lives one level up, in the route each block became,
    /// which is also where upstream puts it.
    ///
    /// 📌 The `handle` alias is for configurations serialised before
    /// 2026-08-12, when a `handle` block compiled to a first-match group by
    /// mistake. Loading them as sequential is the corrected reading of what
    /// they always meant.
    #[serde(alias = "handle")]
    Pipeline { handlers: Vec<HandlerElement> },

    /// 🎯 A mutually exclusive group: the **first matching** element owns the
    /// request and the rest never run, even if it passes through.
    ///
    /// This is what `try_files` needs — a list of candidate rewrites of which
    /// exactly one may apply — and it is *not* what the `handle` directive
    /// means, despite the name this variant used to carry.
    ///
    /// > 🤡 The two were the same variant until 2026-08-12, and the conflation
    /// > cost real behaviour: a `handle` block ran only its first matching
    /// > directive, so `handle /x/* { header X-A b; respond "ok" }` set the
    /// > header and then answered nothing. A container whose name means two
    /// > things will eventually be given the wrong one.
    #[serde(rename = "first_match")]
    FirstMatch { handlers: Vec<HandlerElement> },

    /// HTTP Basic Authentication
    /// Requires valid credentials before allowing access
    BasicAuth {
        /// Realm name shown to user
        #[serde(default = "default_auth_realm")]
        realm: String,
        /// List of allowed username:password_hash pairs
        /// 🔑 Credentials, each a hash of its declared algorithm.
        credentials: Vec<BasicAuthCredential>,
    },

    /// Rate limiting handler
    /// Limits requests per time window with optional burst
    RateLimit {
        /// Maximum requests per window
        #[serde(default = "default_rate_limit_requests")]
        requests: u64,
        /// Window duration in seconds
        #[serde(default = "default_rate_limit_window")]
        window_secs: u64,
        /// Rate limit by IP address (default: true)
        #[serde(default = "default_bool_true")]
        by_ip: bool,
        /// Extra burst allowance
        #[serde(default)]
        burst: u64,
        /// 🔑 Overrides the legacy `by_ip` switch with an explicit key source.
        #[serde(default)]
        key: Option<RateLimitKey>,
        /// 🧪 Reports exact quota state without rejecting over-limit requests.
        #[serde(default)]
        dry_run: bool,
    },

    /// Error handling
    /// Define handlers for specific error codes
    HandleErrors {
        /// Map of internal error codes to handlers
        /// Note: This is a placeholder for future implementation
        #[serde(default)]
        errors: BTreeMap<u16, Vec<HandlerConfig>>,
    },

    /// Handle with path stripping
    /// Strips the prefix from the path before executing valid handlers
    /// Similar to Caddy's handle_path directive
    HandlePath {
        /// Prefix to strip
        prefix: String,
        /// Matcher-guarded elements to execute with the stripped path
        handlers: Vec<HandlerElement>,
    },

    /// CORS (Cross-Origin Resource Sharing) handler
    /// Automatically handles preflight OPTIONS requests and adds CORS headers
    Cors {
        /// Allowed origins (e.g., ["https://example.com", "*"])
        #[serde(default)]
        allowed_origins: Vec<String>,
        /// Allowed methods (e.g., ["GET", "POST"])
        #[serde(default = "default_cors_methods")]
        allowed_methods: Vec<String>,
        /// Allowed headers
        #[serde(default = "default_cors_headers")]
        allowed_headers: Vec<String>,
        /// Exposed headers
        #[serde(default)]
        exposed_headers: Vec<String>,
        /// Allow credentials
        #[serde(default)]
        allow_credentials: bool,
        /// Max age in seconds for preflight cache
        #[serde(default = "default_cors_max_age")]
        max_age: u64,
    },

    /// Request access control evaluated before the route's terminal handler.
    /// Deny rules take precedence; populated allow lists are mandatory.
    AccessControl(AccessControlConfig),

    /// 🗂️ Rewrites the request to the first candidate that exists on disk.
    ///
    /// The candidates are URI paths, not filesystem paths: each one is looked
    /// up under [`root`](Self::TryFiles::root) and, when it exists, becomes
    /// the request's new path. Nothing is served here — the handler that runs
    /// next does that, which is why the single-page-application pattern is
    /// `try_files` followed by `file_server`. When no candidate exists the
    /// request continues with its path untouched.
    ///
    /// 📌 This is a rewrite rather than a file server because that is the only
    /// arrangement in which `root`, `index`, compression, range requests, and
    /// `Etag` keep working: the file server stays the one thing that reads
    /// files, and `try_files` only decides which path it is asked for.
    TryFiles {
        /// Candidate URI paths, tried in order. `{path}` expands to the
        /// request path; validation refuses any other placeholder, and
        /// refuses `..` in any segment.
        files: Vec<String>,
        /// Document root the candidates are resolved against. Filled in from
        /// the site's `root` directive; `None` means the working directory,
        /// matching a file server that was given no root either.
        #[serde(default)]
        root: Option<String>,
        /// Handler to run when no candidate exists. The Pingclairfile
        /// adapter never produces one — it exists for JSON configurations,
        /// which had it before `try_files` was reachable from the DSL.
        fallback: Option<Box<HandlerConfig>>,
    },
}

/// 🔐 One `copy_headers` mapping: the auth response header `from` is copied
/// onto the forwarded request as `to` (defaulting to `from`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForwardAuthHeaderMap {
    pub from: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
}

/// 🔐 The auth round trip Caddy's `forward_auth` shortcut configures.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForwardAuthConfig {
    /// Auth gateway dial address.
    pub upstream: String,
    /// URI the auth gateway is asked for; placeholders are expanded per
    /// request.
    pub uri: String,
    /// Response headers copied onto the forwarded request, with renames.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub copy_headers: Vec<ForwardAuthHeaderMap>,
    /// 🔐 Optional TLS policy for the auth gateway; absent in legacy JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_tls: Option<Box<UpstreamTlsConfig>>,
}

/// 🔐 One static verification signer entry configured under `jwt { … }`.
///
/// Field names avoid matching Admin API `CREDENTIAL_FRAGMENTS` on non-secret
/// metadata (`pem`, `pem_file`, `kid`, `alg`), while `secret_base64` carries
/// `SecretString` so redaction masks and restores symmetric keys safely.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct JwtSignerConfig {
    /// 📜 Inline PEM public key (`PUBLIC KEY`, `RSA PUBLIC KEY`, or `CERTIFICATE`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pem: Option<String>,
    /// 📄 Path to a PEM public-key file read once at configuration load time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pem_file: Option<String>,
    /// 🔒 Base64/base64url-encoded shared secret for symmetric `HS*` signers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_base64: Option<crate::config::SecretString>,
    /// 🪪 Optional JWK key identifier matched against the token header `kid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// 🔢 Signing algorithm pinned to this signer (required for HMAC `secret_base64`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<JwtAlgorithm>,
}

/// 🔐 In-process JWT verification handler configuration (`jwt { … }`).
///
/// `Debug` masks query strings and fragments on `jwks_url` while `SecretString`
/// masks symmetric secrets inside `signers`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JwtConfig {
    /// 📬 Request header carrying the bearer token (default `Authorization`).
    #[serde(default = "default_jwt_header")]
    pub from_header: String,
    /// ☁️ Remote JWKS endpoint polled on a bounded, jittered background cadence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_url: Option<String>,
    /// 📄 Local JWKS JSON file read once at configuration load time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_file: Option<String>,
    /// 🔑 Static PEM public keys or HMAC shared secrets loaded at config time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signers: Vec<JwtSignerConfig>,
    /// 🛡️ Explicit JWS algorithm allowlist (cannot mix symmetric and asymmetric).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub algorithms: Vec<JwtAlgorithm>,
    /// 🏛️ Accepted `iss` claim values; empty disables issuer matching.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issuers: Vec<String>,
    /// 🎯 Accepted `aud` claim values; required unless `allow_any_audience` is true.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audiences: Vec<String>,
    /// ⚠️ Explicitly disables `iss` claim verification when `issuers` is empty.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_any_issuer: bool,
    /// ⚠️ Explicitly disables `aud` claim verification when `audiences` is empty.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_any_audience: bool,
    /// ⏱️ Allowed clock skew for `exp` and `nbf` in milliseconds (default 30s).
    #[serde(default = "default_jwt_clock_skew_ms")]
    pub clock_skew_ms: u64,
    /// 🔄 Background JWKS refresh interval in milliseconds (default 15m).
    #[serde(default = "default_jwt_refresh_interval_ms")]
    pub jwks_refresh_interval_ms: u64,
    /// ⌛ Per-fetch JWKS HTTP timeout in milliseconds (default 5s).
    #[serde(default = "default_jwt_timeout_ms")]
    pub jwks_timeout_ms: u64,
    /// 🛡️ Maximum age a cached JWKS snapshot remains usable across outages (default 24h).
    #[serde(default = "default_jwt_max_staleness_ms")]
    pub jwks_max_staleness_ms: u64,
}

impl Default for JwtConfig {
    fn default() -> Self {
        Self {
            from_header: default_jwt_header(),
            jwks_url: None,
            jwks_file: None,
            signers: Vec::new(),
            algorithms: Vec::new(),
            issuers: Vec::new(),
            audiences: Vec::new(),
            allow_any_issuer: false,
            allow_any_audience: false,
            clock_skew_ms: default_jwt_clock_skew_ms(),
            jwks_refresh_interval_ms: default_jwt_refresh_interval_ms(),
            jwks_timeout_ms: default_jwt_timeout_ms(),
            jwks_max_staleness_ms: default_jwt_max_staleness_ms(),
        }
    }
}

impl std::fmt::Debug for JwtConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let masked_jwks_url = self
            .jwks_url
            .as_deref()
            .map(|url| url.split(['?', '#']).next().unwrap_or(url));
        f.debug_struct("JwtConfig")
            .field("from_header", &self.from_header)
            .field("jwks_url", &masked_jwks_url)
            .field("jwks_file", &self.jwks_file)
            .field("signers", &self.signers)
            .field("algorithms", &self.algorithms)
            .field("issuers", &self.issuers)
            .field("audiences", &self.audiences)
            .field("allow_any_issuer", &self.allow_any_issuer)
            .field("allow_any_audience", &self.allow_any_audience)
            .field("clock_skew_ms", &self.clock_skew_ms)
            .field("jwks_refresh_interval_ms", &self.jwks_refresh_interval_ms)
            .field("jwks_timeout_ms", &self.jwks_timeout_ms)
            .field("jwks_max_staleness_ms", &self.jwks_max_staleness_ms)
            .finish()
    }
}

fn default_jwt_header() -> String {
    "Authorization".to_string()
}

const fn default_jwt_clock_skew_ms() -> u64 {
    30_000
}

const fn default_jwt_refresh_interval_ms() -> u64 {
    15 * 60 * 1_000
}

const fn default_jwt_timeout_ms() -> u64 {
    5_000
}

const fn default_jwt_max_staleness_ms() -> u64 {
    24 * 60 * 60 * 1_000
}

impl ForwardAuthConfig {
    /// 🔐 Normalizes the legacy handler into the reverse-proxy subrequest Caddy defines.
    pub fn as_reverse_proxy_subrequest(&self) -> ReverseProxyConfig {
        let mut headers_up = BTreeMap::new();
        headers_up.insert(
            "X-Forwarded-Method".to_string(),
            ConfigText::from("{http.request.method}"),
        );
        headers_up.insert(
            "X-Forwarded-Uri".to_string(),
            ConfigText::from("{http.request.uri}"),
        );
        ReverseProxyConfig {
            upstreams: vec![self.upstream.clone()],
            rewrite_method: Some("GET".to_string()),
            rewrite_uri: Some(self.uri.clone()),
            headers_up,
            subrequest: Some(Box::new(ReverseProxySubrequestConfig {
                continue_status_classes: vec![2],
                copy_headers: self.copy_headers.clone(),
            })),
            upstream_tls: self.upstream_tls.clone().unwrap_or_default(),
            ..ReverseProxyConfig::default()
        }
    }
}

fn default_bool_true() -> bool {
    true
}

fn default_redirect_code() -> u16 {
    302
}

/// 🚦 Methods a `CORS` handler allows when it names none.
fn default_cors_methods() -> Vec<String> {
    vec![
        "GET".into(),
        "POST".into(),
        "PUT".into(),
        "DELETE".into(),
        "OPTIONS".into(),
    ]
}

/// 🏷️ Headers a `CORS` handler allows when it names none.
pub fn default_cors_headers() -> Vec<String> {
    vec![
        "Content-Type".into(),
        "Authorization".into(),
        "X-Requested-With".into(),
    ]
}

/// ⏱️ How long a preflight may be cached when the configuration says nothing.
pub fn default_cors_max_age() -> u64 {
    86400 // 24 hours
}

/// 🚨 A bare `error` raises 500, exactly as upstream defaults it.
fn default_error_status() -> u16 {
    500
}

/// 🔐 The realm a `BasicAuth` handler shows when the configuration says nothing.
pub fn default_auth_realm() -> String {
    "Restricted".to_string()
}

fn default_rate_limit_requests() -> u64 {
    100
}

fn default_rate_limit_window() -> u64 {
    60
}

/// 🔐 Hash algorithm a `basic_auth` credential declares.
///
/// The algorithm is a property of the configuration, never guessed from the
/// hash text: a `$argon2id$` string used to fall through the `$2`-prefix
/// check and authenticate anyone who typed the hash itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BasicAuthAlgorithm {
    /// 🔑 bcrypt, Caddy's default `basic_auth` algorithm.
    Bcrypt,
    /// 🔒 Argon2id, chosen with `basic_auth argon2id { … }`.
    Argon2id,
}

/// 🔁 One regex search-and-replace over the values of a request header.
///
/// The `request_header <field> <find> <replace>` form. It edits values that
/// are already there rather than setting a new one, which is why it cannot be
/// expressed as a `set`: the result depends on what the client sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderReplacement {
    /// Header name whose values are rewritten.
    pub field: String,
    /// Regular expression matched against each existing value.
    pub search_regexp: String,
    /// Replacement text; `$1`-style capture references are honoured.
    pub replace: String,
}

/// 🔐 Basic Auth credential.
#[derive(Debug, Clone, Serialize)]
pub struct BasicAuthCredential {
    /// 👤 Username presented by the client.
    pub username: String,
    /// 🔑 The password hash, in the declared algorithm's format.
    pub password: String,
    /// 🔑 Algorithm the password hash was produced with.
    pub algorithm: BasicAuthAlgorithm,
}

impl<'de> Deserialize<'de> for BasicAuthCredential {
    /// 🧩 Loads the current shape and the legacy one side by side.
    ///
    /// Documents written before the algorithm was a field said
    /// `"hashed": true` to mean bcrypt, and the old plaintext spelling
    /// (`"hashed": false` or absent) is refused rather than revived — a
    /// literal password compared against itself is the exact trap this
    /// change removes.
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Raw {
            username: String,
            password: String,
            #[serde(default)]
            algorithm: Option<BasicAuthAlgorithm>,
            #[serde(default)]
            hashed: Option<bool>,
        }

        let raw = Raw::deserialize(deserializer)?;
        let algorithm = match (raw.algorithm, raw.hashed) {
            (Some(algorithm), _) => algorithm,
            (None, Some(true)) => BasicAuthAlgorithm::Bcrypt,
            (None, _) => {
                return Err(serde::de::Error::custom(
                    "basic_auth credentials must declare a hash algorithm; plaintext \
                     passwords are refused (hash one with `pingclair hash-password`)",
                ));
            }
        };
        Ok(Self {
            username: raw.username,
            password: raw.password,
            algorithm,
        })
    }
}

/// Reverse proxy configuration
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ReverseProxyConfig {
    /// Upstream URLs
    pub upstreams: Vec<String>,

    /// 🧵 FastCGI transport chosen by `transport fastcgi` or the
    /// `php_fastcgi` shortcut. `None` means the ordinary HTTP transports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fastcgi: Option<Box<FastCgiTransportConfig>>,

    /// 🧭 Upstream discovery that happens after configuration, from DNS
    /// records rather than a fixed list. When present, `upstreams` usually
    /// stays empty; both may coexist, with dynamic peers joining the pool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic_upstream: Option<Box<DynamicUpstreamConfig>>,

    /// 🧭 Request method change applied before proxying, from Caddy's
    /// `method` subdirective; `None` forwards the client's method untouched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite_method: Option<String>,

    /// 🧭 URI template applied to the upstream request target; placeholders
    /// are expanded per request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite_uri: Option<String>,

    /// 🧱 How much of the request body to read into memory before writing any
    /// of it to the upstream. `None` or `0` streams, which is the default;
    /// `-1` is `unlimited`.
    ///
    /// 🛡️ `unlimited` does not mean unbounded memory here: the runtime holds
    /// up to its own ceiling and streams the rest. See
    /// `pingclair-proxy/src/body_buffer.rs` for why, including why nothing
    /// spills to a temporary file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_buffer_bytes: Option<i64>,

    /// 🧱 The same ceiling for the response body, applied between the upstream
    /// and the client. `None` or `0` streams; `-1` is `unlimited`, bounded by
    /// the runtime's own ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_buffer_bytes: Option<i64>,

    /// 🔢 Which HTTP versions this proxy may speak to the upstream, when the
    /// transport says so rather than the upstream scheme.
    ///
    /// `None` leaves the decision to the scheme, which is where it has always
    /// lived: `http://` is HTTP/1.1, `https://` offers h2 and falls back,
    /// `h2c://` is prior-knowledge h2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_versions: Option<UpstreamHttpVersions>,

    /// 🪪 Outbound HAProxy PROXY protocol header (`v1` or `v2`) written once
    /// per upstream TCP connection before TLS negotiation or HTTP bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_protocol: Option<super::layer4::ProxyProtocolVersion>,

    /// 🧭 Response handlers evaluated against the upstream response before
    /// the client sees it; the first matching entry wins, matcherless
    /// entries last, mirroring Caddy's `handle_response`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub handle_response: Vec<ResponseHandlerConfig>,

    /// 🔁 Turns this proxy exchange into a bounded inline subrequest.
    ///
    /// A matching response class mutates the original request and continues
    /// the handler pipeline. Every other response is streamed to the client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subrequest: Option<Box<ReverseProxySubrequestConfig>>,

    /// Per-upstream weight and backup role. When empty, every address in
    /// `upstreams` is a primary with weight one (the legacy JSON form).
    #[serde(default)]
    pub upstream_options: Vec<ProxyUpstream>,

    /// Load balancing configuration
    #[serde(default)]
    pub load_balance: LoadBalanceConfig,

    /// 🩺 Active upstream health-check configuration.
    #[serde(default)]
    pub health_check: Option<Box<HealthCheckConfig>>,

    /// 🩹 Passive health: how many backend-implicating failures within
    /// [`Self::fail_duration_ms`] mark an upstream down before it is skipped.
    /// Caddy's `max_fails`, which must be at least one; `None` keeps this
    /// proxy's default of one — the same "first failure removes it" rule a
    /// refused connection already follows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fails: Option<u32>,

    /// 🩹 Passive health: how long a failure is remembered and how long the
    /// backend stays out once `max_fails` is reached. Caddy's `fail_duration`;
    /// `None` keeps this proxy's default (ten seconds, the cooldown connect
    /// failures already used), and `Some(0)` is Caddy's "do not remember
    /// failures" — passive health off for this route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_duration_ms: Option<u64>,

    /// Headers to add to upstream request
    #[serde(default)]
    pub headers_up: BTreeMap<String, ConfigText>,

    /// Headers to add to downstream response
    #[serde(default)]
    pub headers_down: BTreeMap<String, ConfigText>,

    /// 🗄️ Response headers to append rather than replace, from `header_down
    /// +Name`.
    ///
    /// 📌 Four flat fields rather than one op-set struct, because that is how
    /// this struct already spells the request side: `headers_up` is the set
    /// half and `headers_up_remove` is the delete half. A second, nested
    /// shape here would be a second way to say the same thing.
    ///
    /// 📋 Multi-valued, because a field may be added more than once: two
    /// `+Set-Cookie` lines in one `header` block are two cookies, and RFC 6265
    /// §3 forbids folding them into one field line (#276). A single string
    /// still loads, so configurations written before this keep working.
    #[serde(
        default,
        deserialize_with = "deserialize_probe_headers",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub headers_down_add: BTreeMap<String, Vec<ConfigText>>,

    /// 🚫 Response header names to remove, from `header_down -Name`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers_down_remove: Vec<String>,

    /// ❓ Response headers written only when the response does not already
    /// carry them, from `header_down ?Name Value`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers_down_default: BTreeMap<String, ConfigText>,

    /// 🔁 Search-and-replace over a response header's existing value, from
    /// `header_down Name Search Replace`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers_down_replace: Vec<HeaderReplacement>,

    /// 🚫 Header names to take off the upstream request, from Caddy's
    /// `header_up -Name`. Applied after `headers_up`, so a name in both is
    /// removed — which is the order upstream's `HeaderOps` uses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers_up_remove: Vec<String>,

    /// 🗄️ Upstream-request headers to append rather than set, from
    /// `header_up +Name Value`.
    ///
    /// 📋 Multi-valued for the same reason as the response side: two
    /// `+Name` lines are two field lines, not one folded value (#276).
    #[serde(
        default,
        deserialize_with = "deserialize_probe_headers",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub headers_up_add: BTreeMap<String, Vec<ConfigText>>,

    /// 🔁 Search-and-replace over an upstream request header's existing value,
    /// from `header_up >Name Search Replace`.
    ///
    /// 📌 There is no request-side `?N` default: the reference refuses the
    /// modifier on requests ("a default cannot be decided without the
    /// message"), and the shared parser refuses it with that sentence instead
    /// of sending a literal `?Name` upstream (#311).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers_up_replace: Vec<HeaderReplacement>,

    /// Flush interval in milliseconds (-1 for immediate)
    pub flush_interval: Option<i64>,

    /// Read timeout in milliseconds
    pub read_timeout: Option<i64>,

    /// Write timeout in milliseconds
    pub write_timeout: Option<i64>,

    /// 🔌 Maximum time allowed for upstream connection establishment.
    pub connect_timeout: Option<i64>,

    /// ⏱️ Maximum time allowed before the upstream response header arrives.
    pub first_byte_timeout: Option<i64>,

    /// 🌊 Maximum pause allowed between upstream response-body reads.
    pub between_reads_timeout: Option<i64>,

    /// 🔁 Bounded redispatch policy for this reverse-proxy route.
    #[serde(default)]
    pub retry: Box<RetryConfig>,

    /// 🚦 Route and per-upstream admission limits.
    #[serde(default)]
    pub overload: Box<OverloadConfig>,

    /// 🔌 Per-upstream circuit-breaker policy.
    #[serde(default)]
    pub circuit_breaker: Box<CircuitBreakerConfig>,

    /// 🔐 How this route authenticates and verifies its TLS upstreams.
    #[serde(default)]
    pub upstream_tls: Box<UpstreamTlsConfig>,

    /// 🗄️ Response caching for this route, off unless configured.
    #[serde(default)]
    pub cache: Option<Box<CacheConfig>>,
}

/// 🔁 Runtime-neutral continuation policy for one inline reverse-proxy subrequest.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ReverseProxySubrequestConfig {
    /// 🎯 One-digit HTTP status classes that authorize pipeline continuation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub continue_status_classes: Vec<u16>,
    /// 🔐 Response headers copied onto the continued request after deleting each destination.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub copy_headers: Vec<ForwardAuthHeaderMap>,
}

/// 🧵 The FastCGI transport: how PHP-FPM is spoken to.
///
/// Caddy's `transport fastcgi { … }` block and the `php_fastcgi` shortcut
/// both compile into this shape. `dial_timeout`, `read_timeout` and
/// `write_timeout` are millisecond durations; `root` defaults to the site's
/// `root` directive at compile time.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct FastCgiTransportConfig {
    /// 📂 Document root reported to the responder as `DOCUMENT_ROOT`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    /// 🪚 ASCII path split delimiters (`.php`, `.php5`); comparison is
    /// case-insensitive and non-ASCII entries are refused at load time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub split_path: Vec<String>,
    /// 🧰 Extra environment variables sent to the responder.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// 🔗 Resolve `root` symlinks before reporting `DOCUMENT_ROOT`; PHP's
    /// opcache caches the path, so a changing symlink needs the real path.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub resolve_root_symlink: bool,
    /// 🔌 Connect deadline in milliseconds; default 3s like upstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dial_timeout_ms: Option<u64>,
    /// ⏱️ Read deadline in milliseconds per record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_timeout_ms: Option<u64>,
    /// ⏱️ Write deadline in milliseconds per record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_timeout_ms: Option<u64>,
    /// ⚠️ Keep the responder's stderr for the access log; discarded when off.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub capture_stderr: bool,
}

/// 🧭 A matcher evaluated against an upstream response: status and headers.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ResponseMatcher {
    /// Status codes; a one-digit value such as `2` means the whole class.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub status_codes: Vec<u16>,
    /// Header name → value patterns (`*` means "header present").
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, Vec<String>>,
}

/// 📏 Default pre-header body scan cap for `replace_status` (64 KiB, #360).
pub const DEFAULT_REPLACE_STATUS_MAX_SIZE: u64 = 64 * 1024;
/// 🧱 Hard upper bound for pre-header `replace_status` scanning (8 MiB, #360).
pub const MAX_REPLACE_STATUS_BUFFER_BYTES: u64 = 8 * 1024 * 1024;
/// 🧱 Maximum literal `<search>` pattern length so carry memory stays bounded (#360).
pub const MAX_LITERAL_SEARCH_BYTES: usize = 64 * 1024;

fn default_replace_status_max_size() -> u64 {
    DEFAULT_REPLACE_STATUS_MAX_SIZE
}

/// 🗜️ Policy governing already-compressed origin responses under `replace` / `replace_status` (#360).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CompressedResponsePolicy {
    /// 🌊 Execute before server `encode`; pass pre-compressed origin responses through untouched.
    #[default]
    BeforeEncode,
    /// 🚫 Execute before server `encode`; fail closed with `502` on non-identity `Content-Encoding`.
    Refuse,
}

/// 🔤 One literal or regular-expression search/replace rule for streaming response rewriting (#360).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplaceRuleConfig {
    /// 🔍 Substring or regular expression pattern to match.
    pub search: String,
    /// ✏️ Replacement text (supports regex capture expansions such as `$1` when `regex` is true).
    pub replace: String,
    /// 🧭 When true, interpret `search` as a regular expression; otherwise literal bytes.
    #[serde(default)]
    pub regex: bool,
}

/// 🌊 Configuration for a route-level streaming response body rewriter (`replace`, #360).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResponseReplaceConfig {
    /// 📋 Ordered search/replace rules applied incrementally as the body streams.
    #[serde(default)]
    pub replacements: Vec<ReplaceRuleConfig>,
    /// 🛡️ Optional status/header response gate evaluated before any body byte leaves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matcher: Option<ResponseMatcher>,
    /// 📏 Maximum body bytes processed before abandoning replacement and streaming the rest raw.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_size: Option<u64>,
    /// 🗜️ Explicit interaction policy when the incoming response already carries `Content-Encoding`.
    #[serde(default)]
    pub on_compressed: CompressedResponsePolicy,
}

/// 🔢 Configuration for body-matched status rewriting (`replace_status`, #360).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResponseStatusReplaceConfig {
    /// 🔍 Substring or regular expression searched inside the bounded prefix before headers commit.
    pub search: String,
    /// 🧭 When true, interpret `search` as a regular expression; otherwise literal bytes.
    #[serde(default)]
    pub regex: bool,
    /// 🔢 Target status code (`200..=599`) emitted if `search` matches within `max_size`.
    pub status_code: u16,
    /// 🛡️ Optional status/header response gate evaluated before scanning body chunks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matcher: Option<ResponseMatcher>,
    /// 🧱 Maximum prefix bytes inspected while holding headers before abandoning and flushing.
    #[serde(default = "default_replace_status_max_size")]
    pub max_size: u64,
    /// 🗜️ Explicit interaction policy when the incoming response already carries `Content-Encoding`.
    #[serde(default)]
    pub on_compressed: CompressedResponsePolicy,
}

impl Default for ResponseStatusReplaceConfig {
    fn default() -> Self {
        Self {
            search: String::new(),
            regex: false,
            status_code: 500,
            matcher: None,
            max_size: DEFAULT_REPLACE_STATUS_MAX_SIZE,
            on_compressed: CompressedResponsePolicy::BeforeEncode,
        }
    }
}

/// One ordered `handle_response` entry.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResponseHandlerConfig {
    /// Response matcher; `None` matches every response and is evaluated last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matcher: Option<ResponseMatcher>,
    /// `replace_status` shorthand: a literal status or a placeholder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<String>,
    /// Response subroute handlers, executed in order. A terminal handler
    /// (`respond`, `copy_response`, `error`) replaces or forwards the
    /// response; header-only entries mutate it in place.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub handlers: Vec<HandlerConfig>,
}

/// 🧭 The two DNS record families Caddy's `dynamic` source understands.
///
/// 🚨 This enum must stay externally tagged in JSON: an untagged shape would
/// invite the same ambiguous-deserialization class of bug the matcher types
/// guard against, and the adapter always writes one concrete variant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DynamicUpstreamConfig {
    /// 📜 A-record discovery: every address of `name` on one fixed `port`.
    A(DynamicAddrUpstream),
    /// 🧾 SRV-record discovery: the target host and port of every record.
    Srv(DynamicSrvUpstream),
}

/// 📜 A dynamic upstream resolved from the A/AAAA records of one name.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DynamicAddrUpstream {
    /// 🌐 Hostname whose address records supply the peers.
    pub name: String,
    /// 🔌 Port every discovered peer is dialed on.
    pub port: u16,
    /// ⏱️ Refresh interval in seconds; `None` follows the global `dns_refresh`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_secs: Option<u64>,
    /// 📡 Explicit DNS server addresses; empty means the system resolver.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolvers: Vec<String>,
    /// ⏱️ Per-lookup timeout in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dial_timeout_ms: Option<u64>,
    /// ⏱️ RFC 6555 fast-fallback delay in milliseconds; negative disables it.
    /// 🚫 Retained for JSON decoding compatibility; validation rejects a value
    /// because Hickory exposes no equivalent resolver-dial fallback hook.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_delay_ms: Option<i64>,
    /// 🧭 Address family filter: `ipv4`, `ipv6`, or `None` for both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versions: Option<String>,
}

/// 🧾 A dynamic upstream resolved from SRV records (RFC 2782).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DynamicSrvUpstream {
    /// 🧭 The full SRV name, or the `name` part when `service`/`proto` are set.
    pub name: String,
    /// 🏷️ Service label; the lookup name becomes `_service._proto.name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// 🌐 Protocol label (`tcp` or `udp`) used when `service` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    /// ⏱️ Refresh interval in seconds; `None` follows the global `dns_refresh`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_secs: Option<u64>,
    /// 📡 Explicit DNS server addresses; empty means the system resolver.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolvers: Vec<String>,
    /// ⏱️ Per-lookup timeout in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dial_timeout_ms: Option<u64>,
    /// ⏱️ RFC 6555 fast-fallback delay in milliseconds; negative disables it.
    /// 🚫 Retained for JSON decoding compatibility; validation rejects a value
    /// because Hickory exposes no equivalent resolver-dial fallback hook.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_delay_ms: Option<i64>,
    /// 🌤️ Milliseconds to keep serving last-known-good peers after a lookup
    /// failure; `None` fails the request instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_period_ms: Option<u64>,
}

/// 🗄️ Stores upstream responses so identical requests skip the origin.
///
/// Caching is opt-in per route. There is no global default because a wrong
/// cache does not fail loudly — it serves the wrong bytes to the wrong person,
/// and keeps doing it until the entry expires.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CacheConfig {
    /// ⏳ How long a stored response stays fresh, in seconds.
    ///
    /// Required rather than defaulted: picking a lifetime for someone else's
    /// content is exactly the decision an operator has to make deliberately.
    pub ttl_secs: u64,
    /// 📏 Hard ceiling on stored response bytes, process-wide.
    ///
    /// Unlike `ttl_secs` this one *is* defaulted, because the two questions are
    /// different. A wrong TTL serves stale content and only the operator knows
    /// the right answer; an absent ceiling lets the process grow until the box
    /// dies, and "some limit" beats "no limit" whatever the number is. The
    /// default is deliberately modest so that turning caching on cannot, by
    /// itself, be the thing that gets a server OOM-killed.
    ///
    /// The store is shared, so this bounds the whole process rather than one
    /// route: two routes with caching enabled draw on the same budget.
    #[serde(default = "default_cache_max_size_bytes")]
    pub max_size_bytes: usize,
}

/// 📏 128 MiB, the same order as nginx's `keys_zone` examples and small enough
/// to be survivable on the 512 MiB-class hosts this project benchmarks on.
pub fn default_cache_max_size_bytes() -> usize {
    128 * 1024 * 1024
}

/// 🔁 Controls safe, request-local upstream redispatch.
///
/// 🧭 The policy is the predicate, and only the predicate. Four flat fields
/// (`status_codes`, `methods`, `path_patterns`, `expressions`) used to sit
/// beside it, and the runtime read them as a *second* implementation whenever
/// `retry_match` was empty — two implementations of one rule, which is two
/// rules the moment they drift. They are still accepted from JSON through
/// the wire shape and translated here; nothing at runtime consults them.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RetryConfig {
    /// 🔢 Maximum upstream attempts, including the initial attempt.
    #[serde(default = "default_retry_attempts")]
    pub max_attempts: usize,
    /// ⌛ How long after the request arrived a new attempt may still start
    /// (`lb_try_duration`). An attempt already running is not cut by it.
    #[serde(default)]
    pub total_timeout_ms: Option<u64>,
    /// 💤 Fixed delay before each retry.
    #[serde(default)]
    pub backoff_ms: u64,

    /// 🔁 One entry per `lb_retry_match`, **any** of which permits a retry.
    ///
    /// Each `lb_retry_match` upstream is an independent matcher set and they
    /// are OR'd; conditions written *inside* one are AND'd. Folding them all
    /// into flat `status_codes`/`methods`/`path_patterns` lists — which is what
    /// this did until 2026-08-13 — loses that structure completely: two blocks
    /// saying "retry POSTs" and "retry anything under /foo" became one rule
    /// demanding both at once, and a third block could overwrite the method
    /// list of the first.
    ///
    /// 🏎️ Evaluated only after an attempt has already failed, so this is not a
    /// per-request cost; it is a per-retry-decision cost. Regexes are still
    /// compiled at load — `ProxyState` holds them — because "only on failure"
    /// is exactly when the machine is least able to afford compiling one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retry_match: Vec<RetryPredicate>,
}

/// 🧱 Deepest predicate tree accepted.
///
/// A retry rule this deep is not a configuration anyone wrote on purpose, and
/// an unbounded one is a stack overflow reachable from whoever can post a
/// config to the Admin API. This repository has already shipped that exact
/// shape once through `#[serde(untagged)]` on a recursive type, which is why
/// the enum below is tagged and why the limit is checked in `validate_config`
/// rather than trusted to a caller.
pub const MAX_RETRY_PREDICATE_DEPTH: usize = 8;

/// 🔁 One condition on whether a failed attempt may be retried.
///
/// This is a deliberately small language, not CEL. It carries exactly the
/// shapes `lb_retry_match` can express, each as a named case the runtime knows
/// how to answer — so "the configuration parsed" and "the runtime will act on
/// it" stop being two different questions. An expression the parser does not
/// recognise is refused at load rather than stored and ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RetryPredicate {
    /// Every condition must hold (`&&`).
    All { of: Vec<RetryPredicate> },
    /// Any condition may hold (`||`).
    Any { of: Vec<RetryPredicate> },
    /// The upstream answered with one of these statuses.
    Status { any_of: Vec<u16> },
    /// The upstream answered with this status or higher (`>= 500`).
    StatusAtLeast { code: u16 },
    /// 🔌 The attempt never produced a status — a dial, TLS or read failure.
    TransportError,
    /// A response header equals this value, or exists at all when `value` is
    /// `*`.
    ResponseHeader { name: String, value: String },
    /// The request method is one of these, compared case-insensitively.
    Method { any_of: Vec<String> },
    /// The request path matches one of these globs (`/foo*`).
    Path { any_of: Vec<String> },
    /// The request path matches this regular expression.
    PathRegexp { pattern: String },
    /// The request `Host` is one of these.
    Host { any_of: Vec<String> },
    /// The request arrived over this scheme (`http` / `https`).
    Protocol { name: String },
    /// A query parameter has one of these values, or exists when `*`.
    Query { key: String, any_of: Vec<String> },
    /// A request header has one of these values, or exists when `*`.
    RequestHeader { name: String, any_of: Vec<String> },
    /// A request header matches this regular expression.
    HeaderRegexp { name: String, pattern: String },
}

impl RetryPredicate {
    /// 🧱 How deeply this tree nests, counting itself as one.
    pub fn depth(&self) -> usize {
        match self {
            Self::All { of } | Self::Any { of } => {
                1 + of.iter().map(Self::depth).max().unwrap_or(0)
            }
            _ => 1,
        }
    }

    /// 🔤 Visits every regular expression in the tree, so the caller can
    /// compile them once at load instead of once per retry decision.
    /// 🔄 The single predicate the flat retry lists stood for.
    ///
    /// `status_codes` / `methods` / `path_patterns` predate `lb_retry_match`:
    /// the DSL's `retry` block still spells them, and a JSON configuration
    /// written then still carries them. The old decision was
    /// `status ∈ status_codes && method ∈ methods && (no path patterns || path
    /// matches one)`, so that is exactly what this builds — with an empty
    /// method list meaning "no method condition", and no status codes meaning
    /// "no retry at all" (`None`).
    ///
    /// One implementation, used by both configuration paths, because the
    /// failure this replaces was two of them.
    pub fn from_flat_lists(
        status_codes: Vec<u16>,
        methods: Vec<String>,
        path_patterns: Vec<String>,
    ) -> Option<Self> {
        if status_codes.is_empty() {
            return None;
        }
        let mut of = vec![Self::Status {
            any_of: status_codes,
        }];
        // 🛡️ Pushed even when empty, and an empty method list is refused by
        // `validate_config` rather than read as "any method": "no method ever
        // matches" is what the old comparison meant, and retrying a POST
        // because the list was empty is the one direction nobody asked for.
        of.push(Self::Method { any_of: methods });
        if !path_patterns.is_empty() {
            of.push(Self::Path {
                any_of: path_patterns,
            });
        }
        Some(if of.len() == 1 {
            of.pop().expect("one condition")
        } else {
            Self::All { of }
        })
    }

    /// 🌳 Visits every condition in this tree, including this one.
    ///
    /// The compiler bounds each shape with it — a status list and a method list
    /// are as reachable from a posted JSON document as the tree's depth is.
    pub fn for_each_condition(&self, visit: &mut impl FnMut(&RetryPredicate)) {
        visit(self);
        if let Self::All { of } | Self::Any { of } = self {
            for child in of {
                child.for_each_condition(visit);
            }
        }
    }

    pub fn for_each_regex(&self, visit: &mut impl FnMut(&str)) {
        match self {
            Self::All { of } | Self::Any { of } => {
                for child in of {
                    child.for_each_regex(visit);
                }
            }
            Self::PathRegexp { pattern } | Self::HeaderRegexp { pattern, .. } => visit(pattern),
            _ => {}
        }
    }
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_attempts: default_retry_attempts(),
            total_timeout_ms: None,
            backoff_ms: 0,
            retry_match: Vec::new(),
        }
    }
}

/// 🧭 A retry policy as it arrives from JSON, including the fields the
/// pre-predicate era wrote.
///
/// `status_codes`, `methods` and `path_patterns` were the whole policy before
/// `lb_retry_match` existed, and a configuration written then still carries
/// them: reading them here and translating them into a predicate is what lets
/// the runtime have a single implementation. `expressions` never took part in
/// the decision — it existed so an operator could see the text they wrote next
/// to the predicate it became — and is accepted and dropped, because the
/// predicate is the record now.
///
/// `deny_unknown_fields` lives here rather than on `RetryConfig` because a
/// hand-written `Deserialize` cannot carry the attribute; the wire shape is the
/// one that has to refuse a field nobody reads.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetryConfigWire {
    #[serde(default = "default_retry_attempts")]
    max_attempts: usize,
    #[serde(default)]
    total_timeout_ms: Option<u64>,
    #[serde(default)]
    backoff_ms: u64,
    #[serde(default)]
    status_codes: Vec<u16>,
    #[serde(default = "default_retry_methods")]
    methods: Vec<String>,
    #[serde(default)]
    path_patterns: Vec<String>,
    /// Accepted from older documents and dropped: `_` rather than an allow,
    /// because the field exists to be *read* and nothing else.
    #[serde(default, rename = "expressions")]
    _expressions: Vec<String>,
    #[serde(default)]
    retry_match: Vec<RetryPredicate>,
}

impl<'de> Deserialize<'de> for RetryConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(RetryConfig::from(RetryConfigWire::deserialize(
            deserializer,
        )?))
    }
}

impl From<RetryConfigWire> for RetryConfig {
    fn from(wire: RetryConfigWire) -> Self {
        // 🧭 Predicates win when both spellings are present: they are the
        // newer shape, and the flat lists are the fallback for documents
        // written before they existed.
        let retry_match = if wire.retry_match.is_empty() {
            RetryPredicate::from_flat_lists(
                wire.status_codes.clone(),
                wire.methods.clone(),
                wire.path_patterns.clone(),
            )
            .into_iter()
            .collect()
        } else {
            wire.retry_match
        };
        Self {
            max_attempts: wire.max_attempts,
            total_timeout_ms: wire.total_timeout_ms,
            backoff_ms: wire.backoff_ms,
            retry_match,
        }
    }
}

fn default_retry_attempts() -> usize {
    16
}

fn default_retry_methods() -> Vec<String> {
    ["GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"]
        .into_iter()
        .map(str::to_string)
        .collect()
}

/// 🚦 Bounds concurrent work before an upstream request starts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OverloadConfig {
    /// 🧱 Maximum requests executing inside this reverse-proxy route.
    #[serde(default)]
    pub max_in_flight: Option<usize>,
    /// 🕰️ Maximum requests waiting for one route execution slot.
    #[serde(default)]
    pub max_pending: usize,
    /// ⌛ Maximum time a pending request may wait.
    #[serde(default = "default_pending_timeout_ms")]
    pub pending_timeout_ms: u64,
    /// 🔌 Maximum requests simultaneously occupying one selected upstream.
    #[serde(default)]
    pub upstream_max_connections: Option<usize>,
}

impl Default for OverloadConfig {
    fn default() -> Self {
        Self {
            max_in_flight: None,
            max_pending: 0,
            pending_timeout_ms: default_pending_timeout_ms(),
            upstream_max_connections: None,
        }
    }
}

fn default_pending_timeout_ms() -> u64 {
    1_000
}

/// 🔌 Opens a per-upstream circuit after bounded failure evidence.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CircuitBreakerConfig {
    /// 🔻 Consecutive failures required to open the circuit.
    #[serde(default)]
    pub consecutive_failures: Option<u32>,
    /// 📉 Failure percentage required to open the circuit.
    #[serde(default)]
    pub error_rate_percent: Option<u8>,
    /// 🧪 Minimum observations required before error-rate evaluation.
    #[serde(default = "default_breaker_minimum_requests")]
    pub minimum_requests: usize,
    /// 🪟 Maximum observations retained in the rolling error window.
    #[serde(default = "default_breaker_window_requests")]
    pub window_requests: usize,
    /// ⏳ Time an open circuit waits before admitting half-open probes.
    #[serde(default = "default_breaker_open_duration_ms")]
    pub open_duration_ms: u64,
    /// 🚪 Successful half-open probes required to close the circuit.
    #[serde(default = "default_breaker_half_open_requests")]
    pub half_open_requests: usize,
    /// 🚨 Response statuses counted as failures; empty means every 5xx status.
    #[serde(default)]
    pub failure_statuses: Vec<u16>,
}

impl CircuitBreakerConfig {
    /// 🔌 Reports whether either opening threshold enables the breaker.
    pub fn enabled(&self) -> bool {
        self.consecutive_failures.is_some() || self.error_rate_percent.is_some()
    }
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            consecutive_failures: None,
            error_rate_percent: None,
            minimum_requests: default_breaker_minimum_requests(),
            window_requests: default_breaker_window_requests(),
            open_duration_ms: default_breaker_open_duration_ms(),
            half_open_requests: default_breaker_half_open_requests(),
            failure_statuses: Vec::new(),
        }
    }
}

fn default_breaker_minimum_requests() -> usize {
    20
}

fn default_breaker_window_requests() -> usize {
    100
}

fn default_breaker_open_duration_ms() -> u64 {
    30_000
}

fn default_breaker_half_open_requests() -> usize {
    1
}

/// 🔐 Describes how a reverse-proxy route speaks TLS to its upstreams.
///
/// Every field is inert unless the connection is actually TLS — either the
/// upstream address carries an `https://`/`h2://` scheme, or [`Self::enable`]
/// forces it. The defaults verify the upstream chain against the system trust
/// store and present no client certificate, which is what a plain
/// `reverse_proxy https://host` already did before this block existed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct UpstreamTlsConfig {
    /// 🔒 Speaks TLS even when the upstream address declares no scheme.
    #[serde(default)]
    pub enable: bool,

    /// 🏷️ Overrides the SNI sent and the name the upstream chain must match.
    ///
    /// Without this the proxy uses the upstream's configured hostname, which is
    /// the correct default; set it only when the address is an IP or an
    /// internal alias that the certificate does not name.
    #[serde(default)]
    pub server_name: Option<String>,

    /// 📜 PEM bundles that **replace** the system trust store for this route.
    ///
    /// Replacement, not addition: naming a private CA here means public CAs no
    /// longer verify for this route. That is deliberate — an internal upstream
    /// should not be satisfiable by a publicly issued certificate.
    #[serde(default)]
    pub trusted_ca_certs: Vec<String>,

    /// 🎫 PEM chain presented to the upstream for mutual TLS.
    #[serde(default)]
    pub client_cert: Option<String>,

    /// 🔑 PEM private key matching [`Self::client_cert`].
    #[serde(default)]
    pub client_key: Option<String>,

    /// ⚠️ Disables upstream certificate and hostname verification.
    ///
    /// This turns the upstream leg into unauthenticated encryption: anything
    /// able to answer on the upstream address is trusted. It exists for
    /// bootstrapping against a self-signed origin; `trusted_ca_certs` is the
    /// correct answer in every other case.
    #[serde(default)]
    pub insecure_skip_verify: bool,
}

impl UpstreamTlsConfig {
    /// 🔍 Reports whether anything here changes the default TLS behaviour.
    ///
    /// A route whose block is entirely defaults needs no compiled state, so the
    /// runtime can keep using the shared system-trust path.
    pub fn is_customized(&self) -> bool {
        self.enable
            || self.server_name.is_some()
            || !self.trusted_ca_certs.is_empty()
            || self.client_cert.is_some()
            || self.client_key.is_some()
            || self.insecure_skip_verify
    }

    /// 🎫 Returns the client certificate and key when mutual TLS is requested.
    ///
    /// Returns an error describing the missing half when only one is present,
    /// because a half-configured client identity silently degrades to an
    /// anonymous handshake and the upstream's rejection looks like a network
    /// fault.
    pub fn client_identity(&self) -> Result<Option<(&str, &str)>, &'static str> {
        match (self.client_cert.as_deref(), self.client_key.as_deref()) {
            (Some(cert), Some(key)) => Ok(Some((cert, key))),
            (None, None) => Ok(None),
            (Some(_), None) => {
                Err("tls_client_auth needs a key file, but only a certificate was configured")
            }
            (None, Some(_)) => {
                Err("tls_client_auth needs a certificate file, but only a key was configured")
            }
        }
    }
}

/// Load balancing configuration
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct LoadBalanceConfig {
    /// Strategy: round_robin, random, least_conn, ip_hash, header, cookie,
    /// query, first
    #[serde(default = "default_lb_strategy")]
    pub strategy: String,
    /// 🔑 Which request field supplies the consistent-hash key, for the
    /// strategies that hash something other than the client address.
    ///
    /// `None` for `ip_hash` and for every non-hashing strategy. The field is
    /// the header name, cookie name, or query parameter name depending on the
    /// strategy, which is why one field serves all three: they differ only in
    /// where the value is read from, never in what is done with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_key: Option<String>,
}

/// An upstream's selection properties.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyUpstream {
    /// Dial address, including an optional http/https scheme.
    pub address: String,
    /// Relative selection weight among primary (or backup) peers.
    #[serde(default = "default_upstream_weight")]
    pub weight: u32,
    /// Backup peers are only selected after every primary is unavailable.
    #[serde(default)]
    pub backup: bool,
}

fn default_upstream_weight() -> u32 {
    1
}

/// Route-level IP, Referer-host, and User-Agent access policy.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AccessControlConfig {
    /// CIDR or literal IP ranges that may access the route.
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    /// CIDR or literal IP ranges that are always rejected.
    #[serde(default)]
    pub denied_ips: Vec<String>,
    /// Referer hosts that may access the route. `*.example.com` matches
    /// subdomains; an empty Referer does not satisfy a populated allow list.
    #[serde(default)]
    pub allowed_referers: Vec<String>,
    /// Referer hosts that are always rejected.
    #[serde(default)]
    pub denied_referers: Vec<String>,
    /// Regular expressions that may match the User-Agent header.
    #[serde(default)]
    pub allowed_user_agents: Vec<String>,
    /// Regular expressions that always reject the User-Agent header.
    #[serde(default)]
    pub denied_user_agents: Vec<String>,
}

/// 🌐 The hand-written default exists for one field: `http3` is on unless a
/// site turns it off, and a derived `Default` would say false. `#[serde(default
/// = "default_bool_true")]` covers the JSON path, but the compiler builds a
/// site's TLS config from `TlsConfig::default()` before merging the directives
/// into it, so the two have to agree or "did not say" turns into "turned off"
/// before the configuration is even compiled.
impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            auto: false,
            internal: false,
            cert: None,
            key: None,
            acme_email: None,
            ca: None,
            eab: None,
            ca_roots: Vec::new(),
            preferred_chains: None,
            http3: true,
            client_auth: None,
            dns_challenge: None,
            disable_http_challenge: false,
            disable_tlsalpn_challenge: false,
            alt_tlsalpn_port: None,
            default_sni: None,
            renewal_window_ratio: None,
        }
    }
}

fn default_lb_strategy() -> String {
    // 🌐 Caddy's documented default for `lb_policy` is `random`, and this field
    // is the same decision one layer down: a configuration that names no policy
    // should send traffic the way the Caddyfile it was migrated from did.
    // Checked against <https://caddyserver.com/docs/caddyfile/directives/reverse_proxy>
    // on 2026-09-22 ("Default: random").
    "random".to_string()
}

/// 🩺 Active upstream health-check configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCheckConfig {
    /// 🛣️ Request path sent to the probe endpoint.
    pub path: String,

    /// ⏲️ Base interval between probe rounds, in seconds.
    #[serde(default = "default_health_interval")]
    pub interval: u64,

    /// ⌛ Hard timeout for one probe, in seconds.
    #[serde(default = "default_health_timeout")]
    pub timeout: u64,

    /// 🧯 Legacy failure threshold retained for JSON compatibility.
    #[serde(default = "default_health_threshold")]
    pub threshold: u32,

    /// 📨 HTTP method used for the probe.
    #[serde(default = "default_health_method")]
    pub method: String,

    /// 🏷️ Optional Host header and TLS server name override.
    #[serde(default)]
    pub host: Option<String>,

    /// 🧾 Additional request headers sent by the probe.
    ///
    /// One name maps to *several* values because HTTP allows it and the format
    /// above uses it: `health_headers { Same-Key 1; Same-Key 2 }` sends both
    /// lines, and a single-valued map silently kept only the second. Order
    /// within a name is preserved and is the order they were written.
    #[serde(default, deserialize_with = "deserialize_probe_headers")]
    pub headers: BTreeMap<String, Vec<String>>,

    /// ✅ Exact response statuses accepted as healthy.
    #[serde(default = "default_health_statuses")]
    pub expected_statuses: Vec<u16>,

    /// 🔎 Optional UTF-8 response-body fragment required for success.
    #[serde(default)]
    pub expected_body: Option<String>,

    /// 🔌 Optional health endpoint port on each backend IP.
    #[serde(default)]
    pub port: Option<u16>,

    /// 🌱 Consecutive successful probes required before recovery.
    #[serde(default = "default_health_success_threshold")]
    pub consecutive_success: u32,

    /// 🧯 Consecutive failed probes required before removal.
    #[serde(default)]
    pub consecutive_failure: Option<u32>,

    /// ♻️ Whether probes may reuse an established upstream connection.
    #[serde(default)]
    pub reuse_connection: bool,

    /// 🧱 Maximum response-body bytes a probe may read.
    #[serde(default = "default_health_body_limit")]
    pub max_response_body_bytes: usize,

    /// 🌤️ Time in milliseconds for a recovered backend to regain full traffic.
    #[serde(default)]
    pub slow_start_ms: u64,
}

fn default_health_interval() -> u64 {
    30
}

fn default_health_timeout() -> u64 {
    5
}

fn default_health_threshold() -> u32 {
    3
}

fn default_health_method() -> String {
    "GET".to_string()
}

fn default_health_statuses() -> Vec<u16> {
    vec![200]
}

fn default_health_success_threshold() -> u32 {
    1
}

pub fn default_health_body_limit() -> usize {
    64 * 1024
}

/// Admin API configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// Listen address
    pub listen: String,

    /// Enable admin API
    #[serde(default = "default_admin_enabled")]
    pub enabled: bool,

    /// 🔑 API key for authentication.
    ///
    /// 🙈 Wrapped so a `{:?}` on this struct — or on anything containing it,
    /// which includes the whole configuration — cannot print the key.
    pub api_key: Option<crate::config::SecretString>,

    /// 🌐 `Origin`/`Host` values allowed to reach the admin API.
    ///
    /// Empty means Caddy's default: the listen address itself, plus loopback.
    /// The check exists because the admin API can rewrite the whole
    /// configuration, so a browser page on any origin being able to POST to it
    /// would be a full compromise via a single visited link.
    #[serde(default)]
    pub origins: Vec<String>,

    /// 🛡️ Whether to enforce the origin check even on loopback.
    ///
    /// Off by default, matching Caddy: a developer curling their own admin
    /// endpoint sends no `Origin` at all, and refusing that would make the API
    /// unusable from the command line for no security gain.
    #[serde(default)]
    pub enforce_origin: bool,

    /// ⚠️ Explicitly permits binding the plaintext HTTP Admin API to a
    /// non-loopback address, exposing bearer keys and configuration traffic in
    /// the clear. Prefer loopback, a Unix socket, or an SSH/TLS tunnel.
    #[serde(default)]
    pub insecure_allow_plaintext_remote_admin: bool,
}

/// 🔎 The options an addressed `servers` block set for one normalized address.
///
/// 📌 A scan rather than a map lookup, on purpose: the block is keyed by the
/// address as the operator wrote it, and `:8443` and `[::]:8443` are the same
/// listener. The map holds one entry per addressed block — usually none — and
/// every caller runs on the startup or reload path, never per request.
pub fn listener_options_for<'a>(
    all: &'a BTreeMap<String, ListenerOptions>,
    address: &str,
) -> Option<&'a ListenerOptions> {
    all.iter()
        .find(|(key, _)| normalize_listen_addr(key) == address)
        .map(|(_, options)| options)
}

/// 🌐 The socket address a Caddy-style `:port` stands for.
///
/// 📌 Pingora wants a full `IP:port`; `:8443` means "every interface" and is
/// spelled `[::]:8443` once it reaches a socket. One definition, because the
/// binder, the addressed-`servers` matcher and the reload path all compare
/// these strings, and a configuration that matched in one of them and not the
/// others would apply an option to a listener that never got it.
pub fn normalize_listen_addr(addr: &str) -> String {
    match addr.strip_prefix(':') {
        Some(port) => format!("[::]:{port}"),
        None => addr.to_string(),
    }
}

impl ServerConfig {
    /// 🧭 Every address this site listens on, normalized.
    ///
    /// A site with no `listen` of its own gets the derived one: TLS sites on
    /// the HTTPS port, plaintext sites on the HTTP port, on the `bind` host (or
    /// the wildcard). 📌 The derivation lives here rather than in the binder
    /// because `validate_config` has to reach the same answer — an addressed
    /// `servers` block is refused unless its address names a listener, and a
    /// validator that could not see a derived listener would refuse a correct
    /// configuration.
    pub fn listen_addresses(&self, http_port: u16, https_port: u16) -> Vec<String> {
        if self.listen.is_empty() {
            // 🌐 Bracketed, so `bind ::1` derives `[::1]:443` rather than the
            // portless IPv6 address `::1:443`.
            let host = self
                .bind
                .as_deref()
                .and_then(super::bind::bind_socket_host)
                .unwrap_or_else(|| "[::]".to_string());
            let port = if self.tls.is_some() {
                https_port
            } else {
                http_port
            };
            return vec![format!("{host}:{port}")];
        }
        self.listen
            .iter()
            .map(|address| normalize_listen_addr(address))
            .collect()
    }
}

/// 🎧 Reads a listen address the way this project spells them.
///
/// A bare `:2019` means "every interface", which is the ordinary Caddy spelling
/// and what the data plane's own listeners use — Pingora accepts it directly.
/// `SocketAddr` does not, so anything that needs a real `SocketAddr` has to fill
/// the host in first.
///
/// 🤡 The Admin listener did not. It called `.parse().expect()`, so `admin :2019`
/// — a correct, documented configuration, and the spelling this repository's own
/// test fixtures use — panicked at startup. In release, where the profile sets
/// `panic = "abort"`, that is the whole process; in debug it killed only the
/// Admin thread, so the server came up serving traffic with no Admin API and one
/// panic line to explain it.
///
/// `None` means nothing can bind this. A host *name* is `None` on purpose: this
/// binds a socket, it does not resolve, and quietly picking one of several
/// resolved addresses would be a listener the operator did not choose.
pub fn parse_listen_addr(listen: &str) -> Option<std::net::SocketAddr> {
    if let Some(port) = listen.strip_prefix(':') {
        let port: u16 = port.parse().ok()?;
        return Some(std::net::SocketAddr::from(([0, 0, 0, 0], port)));
    }
    listen.parse().ok()
}

fn default_admin_enabled() -> bool {
    true
}

/// Global logging configuration
///
/// 📌 There used to be three more fields here — `level`, `format` and `file` —
/// and nothing in the workspace ever read them: a global logging block written
/// in JSON could set all three and be silently ignored, which is the shape this
/// repository fails closed on. Removed rather than wired, because the unnamed
/// global `log { … }` block already carries exactly these three settings into
/// [`Self::default`], and one setting with two spellings is how a configuration
/// drifts.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LoggingConfig {
    /// 🪵 Named access-log channels declared in the global block.
    ///
    /// A channel is a sink plus its format, rotation and header policy. Servers
    /// reference channels by name, and several servers referencing one channel
    /// share a single writer — which is the point: two writers on one file
    /// would interleave, so "the same channel" has to mean the same queue.
    ///
    /// The common case is an empty map and a per-server inline `log` block;
    /// channels exist for the shapes an inline block cannot express, such as
    /// sending 4xx/5xx somewhere separate from the ordinary access log.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub channels: BTreeMap<String, LogConfig>,

    /// 🪵 The default logger, configured by an unnamed global `log { … }`
    /// block. Process-level runtime logging is still environment-driven;
    /// accepting the block is what makes the format's own grammar compile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<LogConfig>,
}

/// Security headers configuration
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    /// Enable basic security headers
    #[serde(default = "default_security_enabled")]
    pub enabled: bool,

    /// X-Frame-Options header
    #[serde(default = "default_x_frame_options")]
    pub x_frame_options: String,

    /// X-Content-Type-Options header
    #[serde(default = "default_x_content_type_options")]
    pub x_content_type_options: String,

    /// X-XSS-Protection header
    #[serde(default = "default_x_xss_protection")]
    pub x_xss_protection: String,

    /// X-Permitted-Cross-Domain-Policies header
    #[serde(default = "default_x_permitted_cross_domain")]
    pub x_permitted_cross_domain: String,

    /// Referrer-Policy header
    #[serde(default = "default_referrer_policy")]
    pub referrer_policy: String,

    /// Permissions-Policy header
    #[serde(default = "default_permissions_policy")]
    pub permissions_policy: String,

    /// 🔐 The built-in `Strict-Transport-Security` policy, reachable only from
    /// a JSON configuration.
    ///
    /// 📌 A Pingclairfile has no dedicated spelling and does not need one: it
    /// writes `header Strict-Transport-Security "max-age=…"`, the same as the
    /// format it follows. The Pingclairfile compiler leaves this whole
    /// security policy off, so the two never meet there.
    #[serde(default)]
    pub hsts: Option<HstsConfig>,

    /// Content-Security-Policy header
    #[serde(default)]
    pub csp: Option<String>,
}

/// HSTS (HTTP Strict Transport Security) configuration
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct HstsConfig {
    /// Max age in seconds
    #[serde(default = "default_hsts_max_age")]
    pub max_age: u64,

    /// Include subdomains
    #[serde(default = "default_hsts_include_subdomains")]
    pub include_subdomains: bool,

    /// Preload directive
    #[serde(default = "default_hsts_preload")]
    pub preload: bool,
}

fn default_security_enabled() -> bool {
    true
}

fn default_x_frame_options() -> String {
    "DENY".to_string()
}

fn default_x_content_type_options() -> String {
    "nosniff".to_string()
}

fn default_x_xss_protection() -> String {
    "1; mode=block".to_string()
}

fn default_x_permitted_cross_domain() -> String {
    "none".to_string()
}

fn default_referrer_policy() -> String {
    "strict-origin-when-cross-origin".to_string()
}

fn default_permissions_policy() -> String {
    "geolocation=(), microphone=(), camera=()".to_string()
}

fn default_hsts_max_age() -> u64 {
    31536000 // 1 year
}

fn default_hsts_include_subdomains() -> bool {
    true
}

fn default_hsts_preload() -> bool {
    false
}

/// Per-server log configuration
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogConfig {
    /// Log output destination
    pub output: LogOutput,

    /// Log format
    pub format: LogFormat,

    /// Log level (overrides global)
    pub level: Option<String>,

    /// 🙈 Access-log field names to omit, from
    /// `format filter { fields { <name> delete } }`.
    ///
    /// `#[serde(default)]` so configs written before this field existed
    /// still load.
    #[serde(default)]
    pub exclude_fields: Vec<String>,

    /// 🔄 File rotation policy. Ignored for stdout and stderr, which are
    /// somebody else's problem to rotate.
    #[serde(default)]
    pub rotation: LogRotation,

    /// 🏷️ Request and response header names to record, lowercased.
    ///
    /// Values are masked when [`crate::server::is_sensitive_header`] says so,
    /// which is why an operator can safely name `authorization` here: the
    /// field appears, the secret does not.
    #[serde(default)]
    pub request_headers: Vec<String>,
    #[serde(default)]
    pub response_headers: Vec<String>,

    /// 🔐 Whether to record the negotiated TLS version and cipher.
    #[serde(default)]
    pub include_tls: bool,

    /// 🏠 Hostnames this logger serves, from `log { hostnames … }`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hostnames: Vec<String>,

    /// 🔌 Log sources this logger accepts, from global `log { include … }`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,

    /// 🚫 Log sources this logger excludes, from global `log { exclude … }`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,

    /// 🎲 Sampling policy from `log { sampling { … } }`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampling: Option<LogSampling>,
}

/// 🎲 Keeps the first `first` events, then every `thereafter`-th event in a
/// rolling interval — the shape Caddy's `sampling` block declares.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogSampling {
    pub interval_secs: u64,
    pub first: usize,
    pub thereafter: usize,
}

/// 🪵 A named per-site access logger from `log <name> { … }`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamedLogConfig {
    /// 🔖 The logger's handle, used by `log_name`/`include` associations.
    pub name: String,
    /// 🧾 The logger's output, format, level and rotation policy.
    #[serde(flatten)]
    pub config: LogConfig,
}

/// 🔄 When to start a new log file, and how many old ones to keep.
///
/// Rotation exists for one reason: a log that only grows eventually fills the
/// device, and a full device is precisely the failure the bounded writer was
/// built to survive. Surviving it is better than causing it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct LogRotation {
    /// 📏 Roll over once the active file reaches this many bytes. `None`
    /// disables size-based rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_size_bytes: Option<u64>,

    /// ⏳ Roll over when the active file is this old, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age_secs: Option<u64>,

    /// 🗃️ How many rotated files to keep. `None` keeps them all, which is
    /// rotation without retention — it slows the disk filling up rather than
    /// preventing it, so it is worth saying out loud.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep: Option<usize>,

    /// 🗜️ Gzip rotated files. Costs CPU once per rotation and typically wins
    /// an order of magnitude on text logs.
    #[serde(default)]
    pub compress: bool,

    /// 🧱 File mode for the active log file, from `output file { mode … }`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,

    /// 🧱 Directory mode, from `output file { dir_mode … }`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir_mode: Option<String>,

    /// 🕐 Whether rotated names use local time (`roll_local_time`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub roll_local_time: bool,

    /// ⏲️ Fixed rotation interval (`roll_interval`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roll_interval_secs: Option<u64>,

    /// 🕰️ Wall-clock rotation times (`roll_at`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roll_at: Option<String>,

    /// ⏱️ Minute-of-hour rotation times (`roll_minutes`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roll_minutes: Option<String>,

    /// 🗜️ Compression module from `roll_compression`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roll_compression: Option<String>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl LogRotation {
    /// Whether any rotation trigger is configured at all.
    /// 🔄 Whether anything can ever trigger a roll.
    ///
    /// Every trigger has to be listed here, not only the size and age ones.
    /// While only those two counted, `roll_interval 12h` on its own left
    /// rotation switched off entirely — the option was inert twice over, once
    /// because nothing read it and once because nothing armed it.
    pub fn is_enabled(&self) -> bool {
        self.max_size_bytes.is_some()
            || self.max_age_secs.is_some()
            || self.roll_interval_secs.is_some()
            || self.roll_at.is_some()
            || self.roll_minutes.is_some()
    }
}

/// Log output destination
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogOutput {
    File(String),
    Stdout,
    Stderr,
}

/// Log format
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
    Transform(crate::config::observability::LogTransformConfig),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = PingclairConfig::default();
        assert!(!config.debug);
        assert!(config.servers.is_empty());
    }

    #[test]
    fn test_json_deserialize() {
        let json = r#"{
            "debug": true,
            "servers": []
        }"#;
        let config: PingclairConfig = serde_json::from_str(json).unwrap();
        assert!(config.debug);
    }

    /// 🔐 `local_certs` stays absent in legacy documents and survives a
    /// round trip when set, so JSON configuration can carry it without
    /// re-defaulting old files.
    #[test]
    fn test_local_certs_round_trip_and_legacy_default() {
        let legacy: PingclairConfig = serde_json::from_str(r#"{"global":{}}"#).unwrap();
        assert!(!legacy.global.local_certs);

        let config: PingclairConfig =
            serde_json::from_str(r#"{"global":{"local_certs":true}}"#).unwrap();
        assert!(config.global.local_certs);
        let rendered = serde_json::to_string(&config).unwrap();
        assert!(rendered.contains("\"local_certs\":true"), "{rendered}");
    }

    /// 🧩 Legacy `hashed: true` credentials load as bcrypt, the current
    /// `algorithm` shape round-trips, and the old plaintext spelling is
    /// refused rather than revived.
    #[test]
    fn basic_auth_credential_serde_keeps_legacy_documents_working() {
        let legacy: BasicAuthCredential =
            serde_json::from_str(r#"{"username":"alice","password":"$2y$04$x","hashed":true}"#)
                .unwrap();
        assert_eq!(legacy.algorithm, BasicAuthAlgorithm::Bcrypt);

        let current: BasicAuthCredential = serde_json::from_str(
            r#"{"username":"alice","password":"$argon2id$v=19$m=47104,t=1,p=1$a$b","algorithm":"argon2id"}"#,
        )
        .unwrap();
        assert_eq!(current.algorithm, BasicAuthAlgorithm::Argon2id);
        let rendered = serde_json::to_string(&current).unwrap();
        assert!(
            rendered.contains("\"algorithm\":\"argon2id\""),
            "{rendered}"
        );

        let plaintext = serde_json::from_str::<BasicAuthCredential>(
            r#"{"username":"alice","password":"secret","hashed":false}"#,
        );
        assert!(
            plaintext.is_err(),
            "legacy plaintext must be refused, got {plaintext:?}"
        );
    }

    /// 🚨 A status-selective error route matches its exact codes, its `Nxx`
    /// ranges, and — with no codes at all — every status.
    #[test]
    fn error_route_matches_exact_codes_ranges_and_everything() {
        let route = ErrorRouteConfig {
            codes: vec![404, 410],
            hundreds: vec![4],
            handlers: Vec::new(),
        };
        assert!(route.matches(404) && route.matches(410) && route.matches(499));
        assert!(!route.matches(500) && !route.matches(301));

        let catch_all = ErrorRouteConfig {
            codes: Vec::new(),
            hundreds: Vec::new(),
            handlers: Vec::new(),
        };
        assert!(catch_all.matches(404) && catch_all.matches(503));
    }

    /// 🚫 A field the schema does not have must fail the load, not vanish.
    ///
    /// The H3 matrix script configured its body limit as
    /// `"limits": {"max_request_body_bytes": 1048576}` — a name the schema has
    /// not had for some time. Serde ignored it, the site default of 1 MiB
    /// answered instead, and the script's own 413 check passed against a limit
    /// nobody had configured: the two values happened to be equal, so the
    /// mistake stayed invisible for as long as the field has been wrong. A JSON
    /// configuration is now refused when it names something the schema does not
    /// know, for the objects that bound resources, choose upstreams, or decide
    /// retries, caching and access.
    #[test]
    fn an_unknown_limit_is_a_load_failure() {
        let stale = r#"{
            "servers": [{
                "name": "example.com",
                "listen": ["127.0.0.1:8080"],
                "limits": { "max_request_body_bytes": 1048576 },
                "routes": []
            }]
        }"#;

        let error = serde_json::from_str::<PingclairConfig>(stale)
            .expect_err("an unknown limit must be refused rather than ignored");
        assert!(
            error.to_string().contains("max_request_body_bytes"),
            "the error has to name the field the operator wrote: {error}"
        );

        // 🧭 And the spelling that does exist keeps loading, so the strictness
        // cannot be satisfied by refusing the whole object.
        let current = r#"{
            "servers": [{
                "name": "example.com",
                "listen": ["127.0.0.1:8080"],
                "limits": { "max_connections": 512 },
                "routes": []
            }]
        }"#;
        let parsed: PingclairConfig =
            serde_json::from_str(current).expect("a known limit must load");
        assert_eq!(parsed.servers[0].limits.max_connections, Some(512));
    }

    /// 🔄 A retry policy written before `lb_retry_match` existed decides the
    /// same way it always did: the flat fields become one predicate at load.
    ///
    /// That translation is the whole point of the change — the runtime used to
    /// keep a *second* implementation for exactly these documents, and two
    /// implementations of one rule drift.
    #[test]
    fn a_flat_retry_policy_becomes_a_predicate() {
        let policy: RetryConfig = serde_json::from_str(
            r#"{"max_attempts":3,"status_codes":[503],"methods":["GET"],
                "path_patterns":["/api/*"],"expressions":["{rp.status_code} == 503"]}"#,
        )
        .expect("a pre-predicate policy must still load");

        assert_eq!(
            policy.retry_match,
            vec![RetryPredicate::All {
                of: vec![
                    RetryPredicate::Status { any_of: vec![503] },
                    RetryPredicate::Method {
                        any_of: vec!["GET".to_string()]
                    },
                    RetryPredicate::Path {
                        any_of: vec!["/api/*".to_string()]
                    },
                ],
            }]
        );

        // 🛡️ Statuses without methods kept the idempotent default, not "no
        // method condition" — that is what the old fallback compared against.
        let statuses_only: RetryConfig =
            serde_json::from_str(r#"{"status_codes":[502]}"#).expect("must load");
        let condition = &statuses_only.retry_match[0];
        assert!(
            matches!(condition, RetryPredicate::All { of } if of.len() == 2),
            "expected status and the default method list, got {condition:?}"
        );

        // 🚫 A field the wire shape does not know is a load failure, which is
        // how a misspelling stays visible.
        assert!(
            serde_json::from_str::<RetryConfig>(r#"{"status_codess":[503]}"#).is_err(),
            "an unknown retry field must be refused rather than ignored"
        );
    }

    #[test]
    fn test_server_config() {
        let config = ServerConfig {
            name: Some("example.com".to_string()),
            names: vec!["example.com".to_string()],
            bind: None,
            listen: vec!["127.0.0.1:8080".to_string()],
            proxy_protocol_listen: Vec::new(),
            plaintext_listen: Vec::new(),
            tls: None,
            routes: vec![],
            log: None,
            log_channels: Vec::new(),
            named_logs: Vec::new(),
            client_max_body_size: 1024 * 1024,
            limits: ResourceLimitsConfig::default(),
            security: Default::default(),
            gzip_types: default_gzip_types(),
            encodings: default_encodings(),
            encode: Default::default(),
            error_pages: Default::default(),
            error_routes: Vec::new(),
            vars_routes: Vec::new(),
            geoip2_vars: None,
        };
        assert_eq!(config.name, Some("example.com".to_string()));
    }

    #[test]
    fn test_legacy_server_config_receives_default_gzip_types() {
        let config: ServerConfig = serde_json::from_str(r#"{"name":"example.com"}"#).unwrap();
        assert_eq!(config.gzip_types, default_gzip_types());
        assert!(config.gzip_types.contains(&"text/*".to_string()));
        assert_eq!(config.limits, ResourceLimitsConfig::default());
    }

    /// 🗜️ A `0.1.7` JSON config predates the `encodings` field entirely. It
    /// must keep compressing exactly as it did — gzip — rather than silently
    /// losing compression on upgrade.
    #[test]
    fn test_legacy_server_config_keeps_gzip_compression() {
        let config: ServerConfig = serde_json::from_str(r#"{"name":"example.com"}"#).unwrap();
        assert_eq!(config.encodings, vec![Encoding::Gzip]);
    }

    /// An explicitly empty list is `encode off`, and must survive a
    /// round-trip as "no compression" rather than being re-defaulted.
    #[test]
    fn test_empty_encodings_round_trips_as_compression_off() {
        let config: ServerConfig =
            serde_json::from_str(r#"{"name":"example.com","encodings":[]}"#).unwrap();
        assert!(config.encodings.is_empty());

        let round_tripped: ServerConfig =
            serde_json::from_str(&serde_json::to_string(&config).unwrap()).unwrap();
        assert!(round_tripped.encodings.is_empty());
    }

    #[test]
    fn test_encodings_serialize_as_wire_tokens() {
        let json = serde_json::to_string(&vec![Encoding::Zstd, Encoding::Gzip]).unwrap();
        assert_eq!(json, r#"["zstd","gzip"]"#);
    }

    /// `ServerConfig::default()` must agree with deserializing `{}` — a
    /// derived `Default` silently disagrees with the `#[serde(default = ...)]`
    /// attributes and hands out an unlimited body limit and no compression.
    #[test]
    fn test_default_matches_deserializing_an_empty_object() {
        let defaulted = ServerConfig::default();
        let deserialized: ServerConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(
            defaulted.client_max_body_size,
            deserialized.client_max_body_size
        );
        assert_eq!(
            defaulted.client_max_body_size, 0,
            "a site with no `request_body` has no request-body ceiling"
        );
        assert_eq!(defaulted.encodings, deserialized.encodings);
        assert_eq!(defaulted.gzip_types, deserialized.gzip_types);
    }

    #[test]
    fn test_reverse_proxy_config() {
        let config = ReverseProxyConfig {
            upstreams: vec!["http://localhost:3000".to_string()],
            flush_interval: Some(-1),
            ..Default::default()
        };
        assert_eq!(config.flush_interval, Some(-1));
    }

    #[test]
    fn legacy_reverse_proxy_json_keeps_timeout_behavior() {
        let config: ReverseProxyConfig =
            serde_json::from_str(r#"{"upstreams":["127.0.0.1:9000"],"read_timeout":250}"#).unwrap();
        assert_eq!(config.read_timeout, Some(250));
        assert_eq!(config.connect_timeout, None);
        assert_eq!(config.first_byte_timeout, None);
        assert_eq!(config.between_reads_timeout, None);
        assert_eq!(*config.retry, RetryConfig::default());
        assert_eq!(config.retry.max_attempts, 16);
        assert!(config.retry.retry_match.is_empty());
        assert_eq!(*config.overload, OverloadConfig::default());
        assert_eq!(*config.circuit_breaker, CircuitBreakerConfig::default());
    }

    #[test]
    fn fastcgi_transport_round_trips_and_legacy_proxies_load_without_it() {
        let fastcgi = FastCgiTransportConfig {
            root: Some("/srv/www".to_string()),
            split_path: vec![".php".to_string()],
            env: BTreeMap::from([("FOO".to_string(), "bar".to_string())]),
            resolve_root_symlink: true,
            dial_timeout_ms: Some(3_000),
            read_timeout_ms: Some(10_000),
            write_timeout_ms: Some(20_000),
            capture_stderr: true,
        };
        let json = serde_json::to_string(&fastcgi).unwrap();
        let back: FastCgiTransportConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, fastcgi);

        // 🧭 A proxy document written before FastCGI existed loads unchanged,
        // with the transport absent rather than defaulted to something wrong.
        let legacy: ReverseProxyConfig =
            serde_json::from_str(r#"{"upstreams":["127.0.0.1:9000"]}"#).unwrap();
        assert!(legacy.fastcgi.is_none());
    }

    #[test]
    fn reverse_proxy_proxy_protocol_round_trips_and_fails_closed() {
        use crate::config::ProxyProtocolVersion;

        let legacy: ReverseProxyConfig =
            serde_json::from_str(r#"{"upstreams":["127.0.0.1:9000"]}"#).unwrap();
        assert_eq!(legacy.proxy_protocol, None);

        for (raw, expected) in [
            ("v1", ProxyProtocolVersion::V1),
            ("v2", ProxyProtocolVersion::V2),
        ] {
            let cfg = ReverseProxyConfig {
                upstreams: vec!["https://127.0.0.1:10443".to_string()],
                proxy_protocol: Some(expected),
                ..Default::default()
            };
            let json = serde_json::to_string(&cfg).unwrap();
            assert!(json.contains(&format!(r#""proxy_protocol":"{raw}""#)));
            let back: ReverseProxyConfig = serde_json::from_str(&json).unwrap();
            assert_eq!(back.proxy_protocol, Some(expected));
        }

        for invalid in [
            r#"{"upstreams":["127.0.0.1:9000"],"proxy_protocol":"v3"}"#,
            r#"{"upstreams":["127.0.0.1:9000"],"proxy_protocol":"off"}"#,
            r#"{"upstreams":["127.0.0.1:9000"],"proxy_protocol":"V2"}"#,
        ] {
            assert!(
                serde_json::from_str::<ReverseProxyConfig>(invalid).is_err(),
                "expected invalid proxy_protocol to fail closed: {invalid}"
            );
        }
    }

    #[test]
    fn test_global_http3_defaults_to_true() {
        assert!(GlobalConfig::default().http3);
        assert!(GlobalConfig::default().trusted_proxies.is_empty());

        // Configs written before the switch existed must keep H3 enabled.
        let legacy: GlobalConfig = serde_json::from_str(r#"{"email":null}"#).unwrap();
        assert!(legacy.http3);

        let disabled: GlobalConfig = serde_json::from_str(r#"{"http3":false}"#).unwrap();
        assert!(!disabled.http3);
    }

    // ---- Matcher serialization ----

    fn round_trip(matcher: &Matcher) -> Matcher {
        let json = serde_json::to_string(matcher).expect("serialize");
        serde_json::from_str(&json).unwrap_or_else(|error| panic!("{json}: {error}"))
    }

    fn path(pattern: &str) -> Matcher {
        Matcher::Path {
            patterns: vec![pattern.to_string()],
        }
    }

    #[test]
    fn every_matcher_survives_a_json_round_trip() {
        let condition = MatcherCondition::Equals("v".into());
        for matcher in [
            path("/api/*"),
            Matcher::Header {
                name: "X-Test".into(),
                condition: condition.clone(),
            },
            Matcher::Method {
                methods: vec!["GET".into()],
            },
            Matcher::Query {
                name: "q".into(),
                condition,
            },
            Matcher::Host(vec!["example.com".into()]),
            Matcher::RemoteIp(IpRanges::parse(["10.0.0.1"]).unwrap()),
            Matcher::ClientIp(IpRanges::parse(["10.0.0.0/8"]).unwrap()),
            Matcher::Protocol(vec!["https".into()]),
            Matcher::And(Box::new(path("/a")), Box::new(path("/b"))),
            Matcher::Or(Box::new(path("/a")), Box::new(path("/b"))),
            Matcher::Not(Box::new(path("/admin/*"))),
            Matcher::File {
                try_files: vec!["{path}".into(), "index.php".into()],
                root: Some("/srv/www".into()),
                try_policy: Some("first_exist_fallback".into()),
                split_path: vec![".php".into()],
            },
            // 📂 What a compiled `php_fastcgi` route actually holds: the
            // optional fields are absent, and the serializer omits them, so
            // the reader must accept the sparse shape too. Before this case
            // existed the test only proved the maximal shape, which is the
            // one shape an Admin `/load` round trip never produces.
            Matcher::File {
                try_files: vec!["{path}".into(), "index.php".into()],
                root: None,
                try_policy: None,
                split_path: Vec::new(),
            },
            Matcher::MaxmindGeolocation(MaxmindGeolocationMatcher {
                db_path: "/etc/pingclair/GeoLite2-City.mmdb".into(),
                allow_countries: vec!["US".into(), "TW".into()],
                deny_countries: vec!["KP".into()],
                allow_asn: vec![64496],
                deny_asn: vec![64512],
            }),
            Matcher::MaxmindGeolocation(MaxmindGeolocationMatcher {
                db_path: "/etc/pingclair/GeoLite2-Country.mmdb".into(),
                allow_countries: Vec::new(),
                deny_countries: Vec::new(),
                allow_asn: vec![64496],
                deny_asn: Vec::new(),
            }),
        ] {
            assert_eq!(round_trip(&matcher), matcher, "{matcher:?}");
        }
    }

    /// 🧩 A pipeline element without a matcher keeps the exact JSON shape it
    /// has always had, so `0.1.7` documents still load unchanged.
    #[test]
    fn legacy_pipeline_elements_without_matcher_still_load() {
        let json = r#"{
            "type": "pipeline",
            "handlers": [
                {"type": "respond", "status": 200, "body": "ok", "headers": {}}
            ]
        }"#;
        let config: HandlerConfig = serde_json::from_str(json).expect("legacy pipeline loads");
        let HandlerConfig::Pipeline { handlers } = config else {
            panic!("expected a pipeline");
        };
        assert_eq!(handlers.len(), 1);
        assert!(handlers[0].matcher.is_none());
        assert!(matches!(handlers[0].handler, HandlerConfig::Respond { .. }));

        let serialized = serde_json::to_string(&HandlerConfig::Pipeline { handlers }).unwrap();
        assert!(
            !serialized.contains("\"matcher\""),
            "an unconditional element must not gain a matcher key: {serialized}"
        );
    }

    /// 🎯 A matcher-guarded element loads and round-trips with the matcher
    /// externally tagged alongside the handler's own `type` tag.
    #[test]
    fn matcher_guarded_pipeline_elements_round_trip() {
        let json = r#"{
            "type": "pipeline",
            "handlers": [
                {
                    "matcher": {"path": {"patterns": ["/admin/*"]}},
                    "type": "respond",
                    "status": 200,
                    "body": "x",
                    "headers": {}
                }
            ]
        }"#;
        let config: HandlerConfig = serde_json::from_str(json).expect("guarded element loads");
        let HandlerConfig::Pipeline { handlers } = config else {
            panic!("expected a pipeline");
        };
        assert_eq!(
            handlers[0].matcher,
            Some(path("/admin/*")),
            "the matcher must stay on the element"
        );

        let serialized = serde_json::to_string(&HandlerConfig::Pipeline { handlers }).unwrap();
        let again: HandlerConfig = serde_json::from_str(&serialized).expect("round trip");
        let HandlerConfig::Pipeline { handlers } = again else {
            panic!("expected a pipeline after round trip");
        };
        assert_eq!(handlers[0].matcher, Some(path("/admin/*")));
    }

    #[test]
    fn a_negation_is_not_lost_in_the_round_trip() {
        // The specific failure that motivated the tagged representation: an
        // untagged `Not` serialized as its own inner matcher, so `not path
        // /admin/*` came back as `path /admin/*` — the exact inversion of the
        // decision the operator wrote down.
        let matcher = Matcher::Not(Box::new(path("/admin/*")));
        let json = serde_json::to_string(&matcher).unwrap();

        assert_eq!(json, r#"{"not":{"path":{"patterns":["/admin/*"]}}}"#);
        assert!(
            matches!(round_trip(&matcher), Matcher::Not(_)),
            "the negation must still be there"
        );
    }

    #[test]
    fn matchers_that_share_a_payload_shape_stay_distinct() {
        // Each pair was indistinguishable under the untagged representation:
        // the first of the two always won on the way back in.
        let condition = MatcherCondition::Exists;
        let query = Matcher::Query {
            name: "q".into(),
            condition: condition.clone(),
        };
        let header = Matcher::Header {
            name: "q".into(),
            condition,
        };
        assert_eq!(round_trip(&query), query);
        assert_eq!(round_trip(&header), header);
        assert_ne!(round_trip(&query), header);

        let or = Matcher::Or(Box::new(path("/a")), Box::new(path("/b")));
        let and = Matcher::And(Box::new(path("/a")), Box::new(path("/b")));
        assert!(matches!(round_trip(&or), Matcher::Or(..)));
        assert!(matches!(round_trip(&and), Matcher::And(..)));

        let addresses = vec!["10.0.0.1".to_string()];
        assert!(matches!(
            round_trip(&Matcher::RemoteIp(
                IpRanges::parse(addresses.clone()).unwrap()
            )),
            Matcher::RemoteIp(_)
        ));
        assert!(matches!(
            round_trip(&Matcher::ClientIp(
                IpRanges::parse(addresses.clone()).unwrap()
            )),
            Matcher::ClientIp(_)
        ));
        assert!(matches!(
            round_trip(&Matcher::Protocol(addresses.clone())),
            Matcher::Protocol(_)
        ));
        assert!(matches!(
            round_trip(&Matcher::Host(addresses)),
            Matcher::Host(_)
        ));
    }

    #[test]
    fn deeply_nested_matchers_round_trip() {
        let matcher = Matcher::Not(Box::new(Matcher::And(
            Box::new(Matcher::Or(
                Box::new(path("/a")),
                Box::new(Matcher::Not(Box::new(Matcher::Host(vec![
                    "example.com".into(),
                ])))),
            )),
            Box::new(Matcher::Not(Box::new(Matcher::Method {
                methods: vec!["POST".into()],
            }))),
        )));

        assert_eq!(round_trip(&matcher), matcher);
    }

    #[test]
    fn legacy_untagged_configs_still_load() {
        // Every shape a `0.1.7` config could actually hold. These must keep
        // loading unchanged, tag or no tag.
        let cases: [(&str, Matcher); 5] = [
            (r#"{"patterns":["/api/*"]}"#, path("/api/*")),
            (
                r#"{"methods":["GET","POST"]}"#,
                Matcher::Method {
                    methods: vec!["GET".into(), "POST".into()],
                },
            ),
            (
                r#"{"name":"X-Test","condition":{"equals":"v"}}"#,
                Matcher::Header {
                    name: "X-Test".into(),
                    condition: MatcherCondition::Equals("v".into()),
                },
            ),
            (
                r#"["example.com","www.example.com"]"#,
                Matcher::Host(vec!["example.com".into(), "www.example.com".into()]),
            ),
            (
                r#"[{"patterns":["/a"]},{"patterns":["/b"]}]"#,
                Matcher::And(Box::new(path("/a")), Box::new(path("/b"))),
            ),
        ];

        for (json, expected) in cases {
            let parsed: Matcher =
                serde_json::from_str(json).unwrap_or_else(|e| panic!("{json}: {e}"));
            assert_eq!(parsed, expected, "{json}");
        }
    }

    #[test]
    fn a_legacy_shape_keeps_the_reading_it_always_had() {
        // `{name, condition}` was written by both `Header` and `Query`, and
        // `0.1.7` read it as a `Header`. Re-reading it as a `Query` now would
        // silently change how an existing config routes; the tagged form is
        // how an author says which one they meant.
        let legacy: Matcher = serde_json::from_str(r#"{"name":"q","condition":"exists"}"#).unwrap();
        assert!(matches!(legacy, Matcher::Header { .. }));

        let tagged: Matcher =
            serde_json::from_str(r#"{"query":{"name":"q","condition":"exists"}}"#).unwrap();
        assert!(matches!(tagged, Matcher::Query { .. }));
    }

    #[test]
    fn an_unrecognised_matcher_does_not_blow_the_stack() {
        // Regression, and the reason this is more than a correctness fix.
        //
        // `Not(Box<Matcher>)` was a *newtype* variant of an untagged enum, so
        // testing it meant deserializing the whole payload as a `Matcher`
        // again — with no input consumed. Any value that matched no other
        // variant therefore recursed forever, and since serde's untagged
        // replay does not go back through serde_json's parser, serde_json's
        // own recursion limit never saw it. A single unrecognised matcher
        // posted to the Admin API aborted the process with a stack overflow.
        //
        // The tagged form terminates because the tag selects one variant, and
        // the legacy fallback only recurses through a sequence, which always
        // consumes input.
        assert!(serde_json::from_str::<Matcher>(r#"{"nonsense":["/x"]}"#).is_err());

        // Deep nesting must still be refused rather than ridden all the way
        // down: serde_json caps parse depth, and every recursion here costs
        // one array level.
        let deep = format!("{}{}", "[".repeat(400), "]".repeat(400));
        assert!(serde_json::from_str::<Matcher>(&deep).is_err());
    }

    #[test]
    fn deeply_nested_recursive_matchers_fail_at_max_depth() {
        let leaf = serde_json::json!({ "path": { "patterns": ["/a"] } });

        let mut at_limit = leaf.clone();
        for _ in 0..MAX_MATCHER_DEPTH {
            at_limit = serde_json::json!({ "not": at_limit });
        }
        assert!(
            serde_json::from_value::<Matcher>(at_limit.clone()).is_ok(),
            "depth {MAX_MATCHER_DEPTH} should remain accepted"
        );

        let over_limit = serde_json::json!({ "not": at_limit });
        let err = serde_json::from_value::<Matcher>(over_limit)
            .expect_err("depth over MAX_MATCHER_DEPTH must be rejected");
        assert!(
            err.to_string().contains("maximum depth"),
            "unexpected error: {err}"
        );

        let over_limit_json = format!(
            "{}{}{}",
            r#"{"not":"#.repeat(MAX_MATCHER_DEPTH + 1),
            r#"{"path":{"patterns":["/a"]}}"#,
            "}".repeat(MAX_MATCHER_DEPTH + 1)
        );
        let err = serde_json::from_str::<Matcher>(&over_limit_json)
            .expect_err("deep `not` JSON must be rejected");
        assert!(
            err.to_string().contains("maximum depth"),
            "unexpected error: {err}"
        );

        let mut over_and = leaf.clone();
        for _ in 0..=MAX_MATCHER_DEPTH {
            over_and = serde_json::json!({ "and": [over_and, leaf] });
        }
        assert!(serde_json::from_value::<Matcher>(over_and).is_err());

        let mut over_or = leaf.clone();
        for _ in 0..=MAX_MATCHER_DEPTH {
            over_or = serde_json::json!({ "or": [over_or, leaf] });
        }
        assert!(serde_json::from_value::<Matcher>(over_or).is_err());

        let mut over_legacy_and = leaf.clone();
        for _ in 0..=MAX_MATCHER_DEPTH {
            over_legacy_and = serde_json::json!([over_legacy_and, leaf]);
        }
        assert!(serde_json::from_value::<Matcher>(over_legacy_and).is_err());
    }

    #[test]
    fn a_matcher_that_is_neither_form_is_rejected() {
        // Fail closed: an unreadable matcher must not degrade into one that
        // matches everything.
        for json in [
            r#"{"nope":{"patterns":["/a"]}}"#,
            r#"{"path":{"wrong_field":[]}}"#,
            r#""just-a-string""#,
            r#"42"#,
        ] {
            assert!(
                serde_json::from_str::<Matcher>(json).is_err(),
                "{json} should not parse"
            );
        }
    }

    #[test]
    fn matchers_round_trip_through_toml_too() {
        // The loader accepts TOML as well as JSON, and external tagging has
        // to survive both.
        let config = PingclairConfig {
            servers: vec![ServerConfig {
                name: Some("example.com".into()),
                routes: vec![RouteConfig {
                    path: "/*".into(),
                    handler: HandlerConfig::Respond {
                        status: Some(200),
                        body: None,
                        headers: BTreeMap::new(),
                    },
                    methods: None,
                    matcher: Some(Matcher::Not(Box::new(path("/admin/*")))),
                }],
                ..Default::default()
            }],
            ..Default::default()
        };

        let toml_text = toml::to_string(&config).expect("serialize TOML");
        let parsed: PingclairConfig = toml::from_str(&toml_text).expect("parse TOML");

        assert_eq!(
            parsed.servers[0].routes[0].matcher.as_ref().unwrap(),
            &Matcher::Not(Box::new(path("/admin/*"))),
            "\n{toml_text}"
        );
    }

    // MARK: - Strict schemas on the trust surface

    /// 🚫 A misspelled `mode` inside `client_auth` must fail the whole load.
    ///
    /// This is the shape that made the rule necessary. Serde used to drop the
    /// unrecognised key, `mode` fell back to its default, and the default is
    /// [`ClientAuthMode::Require`] — demand a certificate, then never ask who
    /// signed it. The operator wrote `require_and_verify`, the config loaded
    /// without a complaint, and the site accepted any certificate a client
    /// cared to present. The document below is that config with one letter
    /// added.
    #[test]
    fn a_misspelled_client_auth_mode_fails_the_load() {
        let document = r#"{
            "servers": [{
                "name": "mtls.example.com",
                "tls": {
                    "auto": true,
                    "client_auth": {
                        "modde": "require_and_verify",
                        "trust_pool": {"provider": "file", "pem_files": ["/etc/ca.pem"]}
                    }
                }
            }]
        }"#;

        let error = serde_json::from_str::<PingclairConfig>(document)
            .expect_err("a misspelled client_auth field must not load");
        let message = error.to_string();
        assert!(
            message.contains("unknown field `modde`"),
            "the error must name the field the operator mistyped; got: {message}"
        );

        // 🧭 The same document with the spelling corrected still loads, so the
        // rule refuses typos rather than the feature.
        let corrected = document.replace("modde", "mode");
        let config: PingclairConfig =
            serde_json::from_str(&corrected).expect("the corrected document must load");
        let client_auth = config.servers[0]
            .tls
            .as_ref()
            .and_then(|tls| tls.client_auth.as_ref())
            .expect("client_auth survives the round trip");
        assert_eq!(
            client_auth.resolved_mode(),
            ClientAuthMode::RequireAndVerify
        );
    }

    /// 🚫 Every type that names key material, names a trust anchor, or decides
    /// how hard an identity is checked refuses a field it does not know.
    ///
    /// Each probe below is a plausible typo — a singular where the field is
    /// plural, a plural where it is singular — chosen so that swallowing it
    /// would leave something weaker in force: an empty trust pool, the system
    /// store instead of a private CA, an admin API with no key.
    #[test]
    fn the_trust_surface_refuses_unknown_fields() {
        fn refuses<T: serde::de::DeserializeOwned>(label: &str, probe: &str, field: &str) {
            let Err(error) = serde_json::from_str::<T>(probe) else {
                panic!("{label} accepted an unknown field: {probe}");
            };
            let message = error.to_string();
            assert!(
                message.contains(&format!("unknown field `{field}`")),
                "{label} must name the unknown field; got: {message}"
            );
        }

        refuses::<TlsConfig>("TlsConfig", r#"{"clientauth": {}}"#, "clientauth");
        refuses::<ClientAuthConfig>(
            "ClientAuthConfig",
            r#"{"modde": "require_and_verify"}"#,
            "modde",
        );
        refuses::<TrustPool>(
            "TrustPool",
            r#"{"provider": "file", "pem_file": ["/etc/ca.pem"]}"#,
            "pem_file",
        );
        refuses::<UpstreamTlsConfig>(
            "UpstreamTlsConfig",
            r#"{"trusted_ca_cert": ["-----BEGIN CERTIFICATE-----"]}"#,
            "trusted_ca_cert",
        );
        refuses::<AdminConfig>(
            "AdminConfig",
            r#"{"listen": "localhost:2019", "api_keys": "s3cret"}"#,
            "api_keys",
        );
        refuses::<PkiAuthority>("PkiAuthority", r#"{"id": "local", "roots": {}}"#, "roots");
        refuses::<PkiKeyPair>(
            "PkiKeyPair",
            r#"{"certificate": "/root.pem"}"#,
            "certificate",
        );
        refuses::<AcmeServerConfig>(
            "AcmeServerConfig",
            r#"{"allowed": {"domains": ["internal.test"]}}"#,
            "allowed",
        );
        refuses::<AcmeServerPolicy>(
            "AcmeServerPolicy",
            r#"{"domain": ["internal.test"]}"#,
            "domain",
        );
        refuses::<DnsProviderConfig>(
            "DnsProviderConfig",
            r#"{"name": "cloudflare", "argument": ["{env.CF_API_TOKEN}"]}"#,
            "argument",
        );
        refuses::<DnsChallengeConfig>(
            "DnsChallengeConfig",
            r#"{"resolver": ["1.1.1.1"]}"#,
            "resolver",
        );
    }

    /// 🔁 The strict types still read back exactly what they write.
    ///
    /// Rejecting unknown fields is only safe if none of our own output counts
    /// as unknown — an admin `GET /config` followed by a `POST /load` of the
    /// same bytes has to survive, and so does an autosaved config on restart.
    #[test]
    fn the_trust_surface_round_trips_through_its_own_output() {
        fn round_trips<T>(label: &str, value: T)
        where
            T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
        {
            let rendered = serde_json::to_string(&value).expect("serialize");
            let parsed: T = serde_json::from_str(&rendered)
                .unwrap_or_else(|error| panic!("{label} cannot read its own output: {error}"));
            assert_eq!(parsed, value, "{label} changed across a round trip");
        }

        round_trips(
            "ClientAuthConfig",
            ClientAuthConfig {
                mode: Some(ClientAuthMode::RequireAndVerify),
                trust_pool: Some(TrustPool::Combined {
                    sources: vec![
                        TrustPool::System,
                        TrustPool::File {
                            pem_files: vec!["/etc/ca.pem".into()],
                        },
                        TrustPool::PkiRoot {
                            authority: "local".into(),
                        },
                    ],
                }),
                trusted_leaf_cert_folders: vec!["/etc/pinned".into()],
                ..Default::default()
            },
        );
        round_trips(
            "UpstreamTlsConfig",
            UpstreamTlsConfig {
                enable: true,
                server_name: Some("origin.internal".into()),
                trusted_ca_certs: vec!["/etc/origin-ca.pem".into()],
                client_cert: Some("/etc/client.pem".into()),
                client_key: Some("/etc/client.key".into()),
                insecure_skip_verify: false,
            },
        );
        round_trips(
            "PkiAuthority",
            PkiAuthority {
                id: "local".into(),
                name: Some("Pingclair Local".into()),
                root_cn: Some("Pingclair Local Root".into()),
                intermediate_cn: Some("Pingclair Local Intermediate".into()),
                root: Some(PkiKeyPair {
                    cert: Some("/root.pem".into()),
                    key: Some("/root.key".into()),
                    format: Some("pem_file".into()),
                }),
                intermediate: None,
            },
        );
        round_trips(
            "AcmeServerConfig",
            AcmeServerConfig {
                ca: Some("local".into()),
                lifetime_secs: Some(86_400),
                sign_with_root: true,
                challenges: Some(vec!["http-01".into()]),
                allow: Some(AcmeServerPolicy {
                    domains: vec!["internal.test".into()],
                    ip_ranges: vec!["10.0.0.0/8".into()],
                }),
                deny: None,
            },
        );
        round_trips(
            "DnsChallengeConfig",
            DnsChallengeConfig {
                provider: Some(DnsProviderConfig {
                    name: "cloudflare".into(),
                    arguments: vec!["{env.CF_API_TOKEN}".into()],
                    settings: BTreeMap::from([("region".into(), "us-east-1".into())]),
                    env: BTreeMap::from([("HOOK_TOKEN".into(), "secret".into())]),
                }),
                resolvers: vec!["1.1.1.1".into()],
                ttl_secs: Some(60),
                propagation_delay_secs: Some(10),
                propagation_timeout_secs: Some(120),
                challenge_override_domain: Some("acme.example.net".into()),
                zone: Some("example.com".into()),
                request_timeout_secs: Some(30),
            },
        );
        round_trips(
            "Geoip2Config",
            Geoip2Config {
                database_directory: Some("/var/lib/geoip".into()),
                edition_ids: vec!["GeoLite2-City".into(), "GeoLite2-ASN".into()],
                db_paths: vec!["/var/lib/geoip/ipinfo_lite.mmdb".into()],
            },
        );
        round_trips(
            "Geoip2VarsConfig",
            Geoip2VarsConfig {
                mode: Geoip2VarsMode::Strict,
                db_paths: vec!["/var/lib/geoip/GeoLite2-City.mmdb".into()],
            },
        );
    }

    #[test]
    fn response_replace_and_status_replace_round_trip_and_deny_unknown_fields() {
        let replace_handler = HandlerConfig::ResponseReplace(ResponseReplaceConfig {
            replacements: vec![
                ReplaceRuleConfig {
                    search: "http://origin".into(),
                    replace: "https://edge".into(),
                    regex: false,
                },
                ReplaceRuleConfig {
                    search: r"foo([0-9]+)".into(),
                    replace: "bar-$1".into(),
                    regex: true,
                },
            ],
            matcher: Some(ResponseMatcher {
                status_codes: vec![200],
                headers: BTreeMap::from([("Content-Type".into(), vec!["text/*".into()])]),
            }),
            max_size: Some(1_048_576),
            on_compressed: CompressedResponsePolicy::Refuse,
        });
        let json = serde_json::to_string(&replace_handler).unwrap();
        assert!(json.contains(r#""type":"response_replace""#), "{json}");
        let back: HandlerConfig = serde_json::from_str(&json).unwrap();
        let HandlerConfig::ResponseReplace(decoded) = back else {
            panic!("expected ResponseReplace variant");
        };
        assert_eq!(decoded.replacements.len(), 2);
        assert_eq!(decoded.max_size, Some(1_048_576));
        assert_eq!(decoded.on_compressed, CompressedResponsePolicy::Refuse);

        let status_handler = HandlerConfig::ResponseStatusReplace(ResponseStatusReplaceConfig {
            search: "upstream overloaded".into(),
            regex: false,
            status_code: 503,
            matcher: None,
            max_size: 32 * 1024,
            on_compressed: CompressedResponsePolicy::BeforeEncode,
        });
        let status_json = serde_json::to_string(&status_handler).unwrap();
        assert!(
            status_json.contains(r#""type":"response_status_replace""#),
            "{status_json}"
        );
        let back_status: HandlerConfig = serde_json::from_str(&status_json).unwrap();
        let HandlerConfig::ResponseStatusReplace(decoded_status) = back_status else {
            panic!("expected ResponseStatusReplace variant");
        };
        assert_eq!(decoded_status.status_code, 503);
        assert_eq!(decoded_status.max_size, 32 * 1024);

        let defaulted: ResponseStatusReplaceConfig =
            serde_json::from_str(r#"{"search":"err","status_code":429}"#).unwrap();
        assert_eq!(defaulted.max_size, DEFAULT_REPLACE_STATUS_MAX_SIZE);
        assert_eq!(
            defaulted.on_compressed,
            CompressedResponsePolicy::BeforeEncode
        );

        for bad_json in [
            r#"{"type":"response_replace","replacements":[{"search":"a","replace":"b","typo":1}]}"#,
            r#"{"type":"response_replace","replacements":[{"search":"a","replace":"b"}],"unknown":true}"#,
            r#"{"type":"response_replace","replacements":[{"search":"a","replace":"b"}],"on_compressed":"defer"}"#,
            r#"{"type":"response_status_replace","search":"err","status_code":500,"extra":1}"#,
        ] {
            assert!(
                serde_json::from_str::<HandlerConfig>(bad_json).is_err(),
                "must fail closed on invalid config: {bad_json}"
            );
        }
    }
}
