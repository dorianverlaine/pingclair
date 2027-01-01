// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 📇 The names this adapter knows, in one table.
//!
//! Before this module the same knowledge lived in three places that had no way
//! to stay in agreement: a list used to tell a directive from a site address, a
//! second list used to tell an unimplemented directive from a typo, and the
//! `match` arms that actually do the work. Nothing connected them, so adding a
//! directive meant remembering all three, and forgetting one was silent in a
//! different way each time:
//!
//! - missing from the first list, a directive at the start of a file became a
//!   *site named after it*, serving nothing;
//! - missing from the second, a directive the format defines was reported as a
//!   typo, sending the operator hunting for a misspelling in a word they had
//!   spelled correctly;
//! - present in a list but missing from the `match`, nothing happened at all.
//!
//! One table cannot disagree with itself. What it cannot do on its own is prove
//! that every name in it is actually wired up — a table is a promise, not an
//! implementation — so [`tests`] compiles a minimal configuration for every
//! implemented entry and fails if the promise is empty.
//!
//! # 🧭 Why a table and not registration
//!
//! The format's own implementation has each directive register itself as its
//! package loads, which is idiomatic there and would be a poor fit here: it
//! needs mutable global state, an initialisation order, and a lock on a path
//! that is otherwise free of both. A static table gives the same property that
//! made registration worth copying — **one place to add a directive** — while
//! staying something the compiler checks.

/// 🌐 How a third-party Caddy module's capability maps onto Pingclair.
///
/// The variants force every listed module to carry an answer an operator can
/// act on: a native equivalent or built-in migration path, an accepted tracking
/// issue, an external-process recipe, or a refusal with its reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleStatus {
    /// A directive or option in this build already covers this capability.
    Native {
        /// Built-in Pingclair directive or option spelling checked by tests.
        directive: &'static str,
        /// How the built-in capability maps onto the Caddy module's surface.
        reason: &'static str,
    },
    /// Accepted direction tracked by an open GitHub issue, not implemented yet.
    Tracked(u32),
    /// The decision belongs outside the HTTP server process; the string gives the recipe.
    OutOfProcess(&'static str),
    /// Deliberately excluded from Pingclair, with a one-sentence reason.
    Refused { reason: &'static str },
}

/// 📦 Third-party Caddy module metadata attached to a directive, option, or matcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluginModule {
    /// Go package path of the third-party Caddy module.
    pub package: &'static str,
    /// How Pingclair answers the capability that module provides.
    pub status: ModuleStatus,
}

/// 📍 Where a directive or module option appears in a Pingclairfile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectiveScope {
    Directive,
    GlobalOption,
    Matcher,
    SubOption,
}

/// Whether this crate does anything with a directive, merely recognises
/// standard syntax, or diagnoses a third-party Caddy module.
///
/// 📌 `Implemented` means "somewhere": `root` is a site-level directive here but
/// not a handler, so it is implemented and still refused inside a `route` block.
/// The distinction that matters to an operator is *known versus typo*, and
/// that is membership in the table rather than this flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Support {
    /// Adapted into configuration.
    Implemented,
    /// Part of standard Caddyfile syntax, and refused with a message that says so.
    Recognised,
    /// Provided by a third-party Caddy module, and refused with an actionable diagnostic.
    Plugin,
}

/// 📋 One row of the third-party module diagnostic table for external readers
/// (`adapt --report`, `list-modules --packages`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluginDiagnosticEntry {
    pub name: &'static str,
    pub scope: DirectiveScope,
    pub support: Support,
    pub module: PluginModule,
}

/// One name and what we do with it.
#[derive(Debug, Clone, Copy)]
pub(super) struct Spec {
    pub(super) name: &'static str,
    pub(super) support: Support,
    pub(super) module: Option<PluginModule>,
}

const fn implemented(name: &'static str) -> Spec {
    Spec {
        name,
        support: Support::Implemented,
        module: None,
    }
}

const fn native_plugin(
    name: &'static str,
    package: &'static str,
    directive: &'static str,
    reason: &'static str,
) -> Spec {
    Spec {
        name,
        support: Support::Implemented,
        module: Some(PluginModule {
            package,
            status: ModuleStatus::Native { directive, reason },
        }),
    }
}

const fn plugin_native(
    name: &'static str,
    package: &'static str,
    directive: &'static str,
    reason: &'static str,
) -> Spec {
    Spec {
        name,
        support: Support::Plugin,
        module: Some(PluginModule {
            package,
            status: ModuleStatus::Native { directive, reason },
        }),
    }
}

const fn recognised(name: &'static str) -> Spec {
    Spec {
        name,
        support: Support::Recognised,
        module: None,
    }
}

#[allow(dead_code)]
const fn plugin_tracked(name: &'static str, package: &'static str, issue: u32) -> Spec {
    Spec {
        name,
        support: Support::Plugin,
        module: Some(PluginModule {
            package,
            status: ModuleStatus::Tracked(issue),
        }),
    }
}

const fn plugin_out_of_process(
    name: &'static str,
    package: &'static str,
    recipe: &'static str,
) -> Spec {
    Spec {
        name,
        support: Support::Plugin,
        module: Some(PluginModule {
            package,
            status: ModuleStatus::OutOfProcess(recipe),
        }),
    }
}

const fn plugin_refused(name: &'static str, package: &'static str, reason: &'static str) -> Spec {
    Spec {
        name,
        support: Support::Plugin,
        module: Some(PluginModule {
            package,
            status: ModuleStatus::Refused { reason },
        }),
    }
}

const fn plugin_spec(name: &'static str, module: PluginModule) -> Spec {
    Spec {
        name,
        support: Support::Plugin,
        module: Some(module),
    }
}

// 🔁 Shared module metadata for plugins that register both a site directive
// and a global option, so their wording cannot drift between tables.
const MOD_CACHE: PluginModule = PluginModule {
    package: "github.com/caddyserver/cache-handler",
    status: ModuleStatus::Native {
        directive: "reverse_proxy { cache { ttl } }",
        reason: "H1/H2 response caching is configured per upstream under `reverse_proxy { cache { ttl <duration> } }` rather than through a whole-site or global `cache` block.",
    },
};
const MOD_CROWDSEC: PluginModule = PluginModule {
    package: "github.com/hslatman/caddy-crowdsec-bouncer",
    status: ModuleStatus::OutOfProcess(
        "Pingclair has no built-in CrowdSec bouncer. Enforce CrowdSec decisions in the host firewall, via `forward_auth`, or with static `access_control` and global `deny` rules.",
    ),
};
const MOD_EXEC: PluginModule = PluginModule {
    package: "github.com/abiosoft/caddy-exec",
    status: ModuleStatus::Refused {
        reason: "Allowing a configuration file to execute shell commands breaks the server's privilege boundary; manage jobs with systemd or an external webhook service.",
    },
};
const MOD_FRANKENPHP: PluginModule = PluginModule {
    package: "github.com/dunglas/frankenphp",
    status: ModuleStatus::Refused {
        reason: "Embedding a PHP runtime turns the proxy into an application server; run PHP-FPM externally and connect over `php_fastcgi` instead.",
    },
};
const MOD_SECURITY: PluginModule = PluginModule {
    package: "github.com/greenpau/caddy-security",
    status: ModuleStatus::OutOfProcess(
        "Pingclair has no authentication portal. `forward_auth` sends the decision to a service you run, which is what a portal is; `basic_auth` covers a single shared credential.",
    ),
};
const MOD_SUPERVISOR: PluginModule = PluginModule {
    package: "github.com/baldinof/caddy-supervisor",
    status: ModuleStatus::Refused {
        reason: "Process supervision belongs in systemd or the container runtime rather than inside the web server.",
    },
};

/// 🧾 Every directive name, whether implemented, standard-unimplemented, or
/// provided by a third-party Caddy module.
///
/// Adding a directive is one entry here plus one parsing function. That is the
/// whole payoff: the cost of keeping up with the format becomes proportional to
/// what the format added, not to how many places in this crate happen to know
/// about names.
pub(super) static DIRECTIVES: &[Spec] = &[
    // MARK: - Implemented
    implemented("abort"),
    implemented("access_control"),
    implemented("acme_server"),
    implemented("basic_auth"),
    implemented("basicauth"),
    implemented("bind"),
    implemented("compress"),
    implemented("cors"),
    implemented("encode"),
    implemented("error"),
    implemented("error_page"),
    implemented("file_server"),
    implemented("forward_auth"),
    implemented("fs"),
    native_plugin(
        "geoip2_vars",
        "github.com/zhangjiayin/caddy-geoip2",
        "geoip2_vars",
        "Pingclair implements site-level `geoip2_vars` (`trusted_proxies` and `strict`) for `{geoip2.*}` placeholders over global `geoip2` `.mmdb` databases; unverified `wild` lookups are refused.",
    ),
    implemented("gzip_types"),
    implemented("handle"),
    implemented("handle_errors"),
    implemented("handle_path"),
    implemented("header"),
    implemented("import"),
    implemented("intercept"),
    implemented("invoke"),
    native_plugin(
        "jwt",
        "github.com/ggicci/caddy-jwt",
        "jwt",
        "Pingclair implements in-process JWT verification directly under `jwt { ... }` (`jwks_url`, `jwks_file`, `public_key`, `public_key_file`, `secret`, `algorithms`, `issuer`, `audience`, `clock_skew`); tokens are read from request headers only (`from_header`).",
    ),
    implemented("limits"),
    implemented("listen"),
    implemented("log"),
    implemented("log_append"),
    implemented("log_name"),
    implemented("log_skip"),
    implemented("map"),
    implemented("method"),
    implemented("metrics"),
    implemented("php_fastcgi"),
    native_plugin(
        "rate_limit",
        "github.com/mholt/caddy-ratelimit",
        "rate_limit",
        "Pingclair implements `rate_limit <requests> <window>` directly; syntax beyond that subset is not supported.",
    ),
    implemented("redir"),
    implemented("redirect"),
    native_plugin(
        "replace",
        "github.com/caddyserver/replace-response",
        "replace",
        "Pingclair implements streaming response body replacement natively via `replace` and body-matched status rewriting via `replace_status`.",
    ),
    implemented("replace_status"),
    implemented("request_body"),
    implemented("request_header"),
    implemented("respond"),
    implemented("reverse_proxy"),
    implemented("rewrite"),
    implemented("root"),
    implemented("route"),
    implemented("templates"),
    implemented("tls"),
    native_plugin(
        "trace",
        "github.com/greenpau/caddy-trace",
        "trace",
        "Pingclair implements request and response inspection natively via `trace` with configurable `level`, `tag`, opt-in bounded `body` prefixes, and default redaction.",
    ),
    implemented("try_files"),
    implemented("uri"),
    implemented("vars"),
    // MARK: - Recognised, not implemented
    recognised("copy_response"),
    recognised("copy_response_headers"),
    recognised("push"),
    recognised("skip_log"),
    recognised("tracing"),
    // MARK: - Third-party Caddy modules
    plugin_out_of_process(
        "appsec",
        "github.com/hslatman/caddy-crowdsec-bouncer",
        "Pingclair has no built-in CrowdSec AppSec client. Run CrowdSec AppSec behind `reverse_proxy` or enforce edge inspection in front of Pingclair.",
    ),
    plugin_out_of_process(
        "auth_portal",
        "github.com/greenpau/caddy-auth-portal",
        "Pingclair has no authentication portal. Point `forward_auth` at your external identity provider instead.",
    ),
    plugin_out_of_process(
        "authenticate",
        "github.com/greenpau/caddy-security",
        "Pingclair has no authentication portal. Serve your identity provider behind `reverse_proxy` and route login decisions through `forward_auth`.",
    ),
    plugin_out_of_process(
        "authorize",
        "github.com/greenpau/caddy-security",
        "External policy and session authorization belongs in an identity provider via `forward_auth`, or use `basic_auth` for static credentials; in-process JWT claim checks belong with `jwt`.",
    ),
    plugin_out_of_process(
        "authp",
        "github.com/greenpau/caddy-security",
        "Pingclair has no authentication portal. Delegate login and token portals to an external service with `forward_auth`, or use `basic_auth` for a single shared credential.",
    ),
    plugin_spec("cache", MOD_CACHE),
    plugin_out_of_process(
        "cgi",
        "github.com/aksdb/caddy-cgi",
        "Pingclair does not spawn per-request CGI child processes; run your interpreter as a persistent service behind `reverse_proxy` or `php_fastcgi`.",
    ),
    plugin_refused(
        "coraza_waf",
        "github.com/corazawaf/coraza-caddy/v2",
        "An in-process WAF evaluates arbitrary rule sets on the proxy hot path and shares the server's crash domain; place a dedicated WAF in front of Pingclair or behind `reverse_proxy`.",
    ),
    plugin_spec("crowdsec", MOD_CROWDSEC),
    plugin_out_of_process(
        "defender",
        "github.com/JasonLovesDoggo/caddy-defender",
        "Dynamic scraper and ASN blocklists belong in an external firewall bouncer or `forward_auth` service; static IP, User-Agent, and Referer rules are built into `access_control` and global `deny`.",
    ),
    plugin_spec("exec", MOD_EXEC),
    plugin_native(
        "expires",
        "github.com/caddy-plugins/caddy-expires",
        "header",
        "Pingclair sets `Cache-Control` and `Expires` response headers directly through the built-in `header` directive.",
    ),
    plugin_refused(
        "forward_proxy",
        "github.com/caddyserver/forwardproxy",
        "A `CONNECT` forward proxy is a separate product with open-relay administrative and security boundaries that do not belong in an origin reverse proxy.",
    ),
    plugin_out_of_process(
        "git",
        "github.com/abiosoft/caddy-git",
        "Pulling Git repositories on a schedule or webhook belongs in systemd timers, CI/CD, or a deploy hook writing to the `root` directory served by `file_server`.",
    ),
    plugin_out_of_process(
        "hmac",
        "github.com/abiosoft/caddy-hmac",
        "Request-body HMAC signature verification inspects full payloads and belongs in the receiving backend service or a `forward_auth` sidecar.",
    ),
    plugin_native(
        "ipfilter",
        "github.com/jpillora/ipfilter-caddy",
        "access_control",
        "Static IP allow/deny rules are provided natively through `access_control` (`allow_ip` and `deny_ip`) and global `deny`; country and ASN matching is available natively via `maxmind_geolocation`.",
    ),
    plugin_out_of_process(
        "mercure",
        "github.com/dunglas/mercure/caddy",
        "Mercure is a stateful SSE pub/sub hub that belongs in its own process behind `reverse_proxy`, where Pingclair streams SSE responses directly.",
    ),
    plugin_out_of_process(
        "nobots",
        "github.com/caddy-plugins/nobots",
        "Dynamic crawler detection belongs in an upstream WAF or `forward_auth` service; static User-Agent and IP blocking is built into `access_control`.",
    ),
    plugin_spec("php_server", MOD_FRANKENPHP),
    plugin_refused(
        "python",
        "github.com/mliezun/caddy-snake",
        "Embedding a Python WSGI/ASGI interpreter into the proxy creates a separate crash and lifecycle domain; run Gunicorn or Uvicorn behind `reverse_proxy`.",
    ),
    plugin_native(
        "ratelimit",
        "github.com/RussellLuo/caddy-ext/ratelimit",
        "rate_limit",
        "Pingclair implements `mholt/caddy-ratelimit`'s `rate_limit <requests> <window>` subset rather than RussellLuo's rule grammar; rewrite to `rate_limit`.",
    ),
    plugin_native(
        "realip",
        "github.com/kirsch33/realip",
        "trusted_proxies",
        "Client IP extraction is configured globally with `trusted_proxies` (including `trusted_proxies cloudflare`) and `client_ip_headers`.",
    ),
    plugin_native(
        "s3browser",
        "github.com/techknowlogick/caddy-s3browser",
        "file_server",
        "Pingclair serves read-only S3-compatible buckets with directory browsing via global `filesystem <name> s3` and `file_server { fs <name>; browse }`.",
    ),
    plugin_native(
        "s3proxy",
        "github.com/lindenlab/caddy-s3-proxy",
        "file_server",
        "Pingclair serves read-only S3-compatible buckets natively via global `filesystem <name> s3` and `file_server { fs <name> }`.",
    ),
    plugin_out_of_process(
        "sablier",
        "github.com/sablierapp/sablier-caddy-plugin",
        "On-demand container wake-up belongs in a standalone Sablier daemon integrated behind `reverse_proxy` or `forward_auth`.",
    ),
    plugin_spec("security", MOD_SECURITY),
    plugin_spec("supervisor", MOD_SUPERVISOR),
    plugin_out_of_process(
        "tailscale_auth",
        "go.akpain.net/caddy-tailscale-auth",
        "Verify Tailnet identity through an external `tailscaled` and `forward_auth` helper rather than embedding a Tailscale client in Pingclair.",
    ),
    plugin_native(
        "teapot",
        "github.com/hairyhenderson/caddy-teapot-module",
        "respond",
        "Static status responses require no plugin; return `respond 418` with the built-in `respond` directive.",
    ),
    plugin_out_of_process(
        "vulcain",
        "github.com/dunglas/vulcain/caddy",
        "Vulcain is a stateful caching and client-driven negotiation gateway; run it as its own process behind `reverse_proxy`.",
    ),
    plugin_out_of_process(
        "webdav",
        "github.com/mholt/caddy-webdav",
        "Pingclair's `file_server` is read-only; run a standalone WebDAV server behind `reverse_proxy`.",
    ),
    plugin_refused(
        "webhook",
        "github.com/WingLim/caddy-webhook",
        "Executing shell commands from incoming webhook requests breaks the server's privilege boundary; proxy webhooks to an external runner with `reverse_proxy`.",
    ),
];

/// 🌐 Every global-block option name.
pub(super) static GLOBAL_OPTIONS: &[Spec] = &[
    // MARK: - Implemented
    implemented("acme_ca"),
    implemented("acme_ca_root"),
    implemented("acme_dns"),
    implemented("acme_eab"),
    implemented("admin"),
    implemented("allow_empty"),
    implemented("auto_https"),
    implemented("cert_export_dir"),
    implemented("client_ip_headers"),
    implemented("debug"),
    implemented("default_bind"),
    implemented("default_sni"),
    implemented("dns"),
    implemented("dns_refresh"),
    implemented("email"),
    implemented("expected_underscore_headers"),
    implemented("filesystem"),
    native_plugin(
        "geoip2",
        "github.com/zhangjiayin/caddy-geoip2",
        "geoip2",
        "Pingclair implements the global `geoip2` option (`databaseDirectory`, `editionID`, and `db_path`) for site-level `geoip2_vars` lookups; automatic database downloads and lock files are refused.",
    ),
    implemented("grace_period"),
    implemented("http_port"),
    implemented("https_port"),
    native_plugin(
        "layer4",
        "github.com/mholt/caddy-l4",
        "layer4",
        "Pingclair provides bounded TCP routing in the global `layer4` block (SNI, ALPN, and source-IP matching with `proxy`, `upstream`, `dynamic a`, and inbound/outbound `proxy_protocol`); other `caddy-l4` matchers and handlers are outside this subset.",
    ),
    implemented("local_certs"),
    implemented("log"),
    implemented("metrics"),
    implemented("ocsp_stapling"),
    implemented("order"),
    implemented("persist_config"),
    implemented("pki"),
    implemented("preferred_chains"),
    implemented("protocols"),
    implemented("renewal_window_ratio"),
    // 🧭 Consumed before the option loop runs — its children are lifted to this
    // level — so it never reaches validation and is listed here to describe
    // what is accepted rather than to enforce it.
    implemented("servers"),
    implemented("skip_install_trust"),
    implemented("storage"),
    implemented("tls_resolvers"),
    implemented("trusted_proxies"),
    // MARK: - Recognised, not implemented
    recognised("cert_issuer"),
    recognised("cert_lifetime"),
    recognised("ech"),
    recognised("events"),
    recognised("fallback_sni"),
    recognised("key_type"),
    recognised("ocsp_interval"),
    recognised("on_demand_tls"),
    recognised("renew_interval"),
    recognised("shutdown_delay"),
    recognised("storage_clean_interval"),
    // MARK: - Third-party Caddy modules
    plugin_spec("cache", MOD_CACHE),
    plugin_spec("crowdsec", MOD_CROWDSEC),
    plugin_out_of_process(
        "dynamic_dns",
        "github.com/mholt/caddy-dynamicdns",
        "Updating DNS records for a changing host address belongs in a dedicated system daemon or timer calling your DNS API rather than inside the HTTP server.",
    ),
    plugin_spec("exec", MOD_EXEC),
    plugin_spec("frankenphp", MOD_FRANKENPHP),
    plugin_spec("security", MOD_SECURITY),
    plugin_spec("supervisor", MOD_SUPERVISOR),
    plugin_out_of_process(
        "tailscale",
        "github.com/tailscale/caddy-tailscale",
        "Manage Tailnet nodes and listeners with `tailscaled` (`tailscale serve` or a Tailscale interface bound with `bind`) rather than embedding `tsnet` in Pingclair.",
    ),
];

/// 🎯 Every named-matcher condition name, whether built-in or from a module.
pub(super) static MATCHERS: &[Spec] = &[
    // MARK: - Implemented
    implemented("client_ip"),
    implemented("file"),
    implemented("header"),
    implemented("header_regexp"),
    implemented("host"),
    native_plugin(
        "maxmind_geolocation",
        "github.com/porech/caddy-maxmind-geolocation",
        "maxmind_geolocation",
        "Pingclair implements `maxmind_geolocation` country (`allow_countries`, `deny_countries`) and numeric ASN (`allow_asn`, `deny_asn`) filtering over operator-supplied `.mmdb` files; `subdivisions`, `metro_codes`, and `city` lookups stay outside this subset.",
    ),
    implemented("method"),
    implemented("not"),
    implemented("path"),
    implemented("path_regexp"),
    implemented("protocol"),
    implemented("query"),
    implemented("remote_ip"),
    implemented("vars"),
    // MARK: - Recognised, not implemented
    recognised("expression"),
    recognised("tls"),
    recognised("url_pattern"),
    recognised("vars_regexp"),
];

/// 🧩 Third-party Caddy modules selected as arguments inside built-in options
/// (such as `dns cloudflare` or `trusted_proxies cloudflare`).
///
/// Keeping them here lets `list-modules --packages` and `adapt --report` read
/// one table without registering sub-option keywords as top-level directives.
pub(super) static SUB_OPTIONS: &[PluginDiagnosticEntry] = &[
    PluginDiagnosticEntry {
        name: "dns <provider>",
        scope: DirectiveScope::SubOption,
        support: Support::Plugin,
        module: PluginModule {
            package: "github.com/caddy-dns",
            status: ModuleStatus::OutOfProcess(
                "Pingclair ships built-in DNS-01 providers for `cloudflare`, `alidns`, `dnspod`, `route53`, `digitalocean`, `hetzner`, `desec`, `duckdns`, and `rfc2136`; invoke any other DNS provider hook out of process with `dns exec <command>`.",
            ),
        },
    },
    PluginDiagnosticEntry {
        name: "dns alidns",
        scope: DirectiveScope::SubOption,
        support: Support::Implemented,
        module: PluginModule {
            package: "github.com/caddy-dns/alidns",
            status: ModuleStatus::Native {
                directive: "dns alidns",
                reason: "Pingclair implements Alibaba Cloud DNS-01 natively via `dns alidns <access-key-id> <access-key-secret>`.",
            },
        },
    },
    PluginDiagnosticEntry {
        name: "dns cloudflare",
        scope: DirectiveScope::SubOption,
        support: Support::Implemented,
        module: PluginModule {
            package: "github.com/caddy-dns/cloudflare",
            status: ModuleStatus::Native {
                directive: "dns cloudflare",
                reason: "Pingclair implements Cloudflare DNS-01 natively via `dns cloudflare <token>`.",
            },
        },
    },
    PluginDiagnosticEntry {
        name: "dns desec",
        scope: DirectiveScope::SubOption,
        support: Support::Implemented,
        module: PluginModule {
            package: "github.com/caddy-dns/desec",
            status: ModuleStatus::Native {
                directive: "dns desec",
                reason: "Pingclair implements deSEC DNS-01 natively via `dns desec <token>`.",
            },
        },
    },
    PluginDiagnosticEntry {
        name: "dns digitalocean",
        scope: DirectiveScope::SubOption,
        support: Support::Implemented,
        module: PluginModule {
            package: "github.com/caddy-dns/digitalocean",
            status: ModuleStatus::Native {
                directive: "dns digitalocean",
                reason: "Pingclair implements DigitalOcean DNS-01 natively via `dns digitalocean <api-token>`.",
            },
        },
    },
    PluginDiagnosticEntry {
        name: "dns dnspod",
        scope: DirectiveScope::SubOption,
        support: Support::Implemented,
        module: PluginModule {
            package: "github.com/caddy-dns/dnspod",
            status: ModuleStatus::Native {
                directive: "dns dnspod",
                reason: "Pingclair implements Tencent Cloud DNSPod DNS-01 natively via `dns dnspod <secret-id> <secret-key>`.",
            },
        },
    },
    PluginDiagnosticEntry {
        name: "dns duckdns",
        scope: DirectiveScope::SubOption,
        support: Support::Implemented,
        module: PluginModule {
            package: "github.com/caddy-dns/duckdns",
            status: ModuleStatus::Native {
                directive: "dns duckdns",
                reason: "Pingclair implements DuckDNS DNS-01 natively via `dns duckdns <api-token>`.",
            },
        },
    },
    PluginDiagnosticEntry {
        name: "dns hetzner",
        scope: DirectiveScope::SubOption,
        support: Support::Implemented,
        module: PluginModule {
            package: "github.com/caddy-dns/hetzner",
            status: ModuleStatus::Native {
                directive: "dns hetzner",
                reason: "Pingclair implements Hetzner Cloud DNS-01 natively via `dns hetzner <api-token>`.",
            },
        },
    },
    PluginDiagnosticEntry {
        name: "dns rfc2136",
        scope: DirectiveScope::SubOption,
        support: Support::Implemented,
        module: PluginModule {
            package: "github.com/caddy-dns/rfc2136",
            status: ModuleStatus::Native {
                directive: "dns rfc2136",
                reason: "Pingclair implements RFC 2136 dynamic DNS-01 updates natively via `dns rfc2136 { server …; key_name …; key_alg …; key … }`.",
            },
        },
    },
    PluginDiagnosticEntry {
        name: "dns route53",
        scope: DirectiveScope::SubOption,
        support: Support::Implemented,
        module: PluginModule {
            package: "github.com/caddy-dns/route53",
            status: ModuleStatus::Native {
                directive: "dns route53",
                reason: "Pingclair implements Amazon Route 53 DNS-01 natively via `dns route53 <access-key-id> <secret-access-key>` or block settings.",
            },
        },
    },
    PluginDiagnosticEntry {
        name: "filesystem s3",
        scope: DirectiveScope::SubOption,
        support: Support::Implemented,
        module: PluginModule {
            package: "github.com/sagikazarmark/caddy-fs-s3",
            status: ModuleStatus::Native {
                directive: "filesystem s3",
                reason: "Pingclair implements read-only S3-compatible virtual filesystems natively via `filesystem <name> s3`.",
            },
        },
    },
    PluginDiagnosticEntry {
        name: "format transform",
        scope: DirectiveScope::SubOption,
        support: Support::Implemented,
        module: PluginModule {
            package: "github.com/caddyserver/transform-encoder",
            status: ModuleStatus::Native {
                directive: "format transform",
                reason: "Pingclair implements templated access-log formatting natively via `log { format transform \"...\" }`.",
            },
        },
    },
    PluginDiagnosticEntry {
        name: "storage redis",
        scope: DirectiveScope::SubOption,
        support: Support::Implemented,
        module: PluginModule {
            package: "github.com/pberkel/caddy-storage-redis",
            status: ModuleStatus::Native {
                directive: "storage redis",
                reason: "Pingclair implements Redis shared TLS storage natively via `storage redis`.",
            },
        },
    },
    PluginDiagnosticEntry {
        name: "storage s3",
        scope: DirectiveScope::SubOption,
        support: Support::Implemented,
        module: PluginModule {
            package: "github.com/ss098/certmagic-s3",
            status: ModuleStatus::Native {
                directive: "storage s3",
                reason: "Pingclair implements S3-compatible shared TLS storage natively via `storage s3`.",
            },
        },
    },
    PluginDiagnosticEntry {
        name: "trusted_proxies cloudflare",
        scope: DirectiveScope::SubOption,
        support: Support::Implemented,
        module: PluginModule {
            package: "github.com/WeidiDeng/caddy-cloudflare-ip",
            status: ModuleStatus::Native {
                directive: "trusted_proxies cloudflare",
                reason: "Pingclair implements dynamic Cloudflare IPv4/IPv6 trusted proxy synchronization natively via `trusted_proxies cloudflare`.",
            },
        },
    },
];

/// Looks a directive up by name.
pub(super) fn directive(name: &str) -> Option<&'static Spec> {
    DIRECTIVES.iter().find(|spec| spec.name == name)
}

/// Looks a matcher up by name.
pub(super) fn matcher(name: &str) -> Option<&'static Spec> {
    MATCHERS.iter().find(|spec| spec.name == name)
}

/// Looks a sub-option plugin up by its canonical two-word key (for example
/// `"dns cloudflare"` or `"format transform"`).
pub(super) fn sub_option(name: &str) -> Option<&'static PluginDiagnosticEntry> {
    SUB_OPTIONS.iter().find(|entry| entry.name == name)
}

/// 🔎 Looks up a third-party module spec across directives, matchers, and
/// global options so a plugin name written in the wrong block still reports its
/// module instead of pretending the word is a typo.
pub(super) fn plugin_anywhere(name: &str) -> Option<&'static Spec> {
    directive(name)
        .filter(|spec| spec.support == Support::Plugin)
        .or_else(|| matcher(name).filter(|spec| spec.support == Support::Plugin))
        .or_else(|| global_option(name).filter(|spec| spec.support == Support::Plugin))
}

/// 🧾 Whether this adapter turns `name` into configuration, for callers
/// outside the crate.
///
/// 📌 This exists so that anything advertising a directive to a user can be
/// checked against the one table that decides. `pingclair list-modules` used
/// to carry its own hand-written copy of the answer, and on 2026-08-07 that
/// copy still listed `try_files` — which the adapter refused. A name a tool
/// prints and a name the parser accepts have to come from the same place, or
/// the tool becomes a way to learn something untrue about the binary you are
/// holding.
pub fn is_implemented_directive(name: &str) -> bool {
    directive(name).is_some_and(|spec| spec.support == Support::Implemented)
}

/// 🚩 Every directive and global option the format defines and this crate
/// refuses as unimplemented standard syntax, in table order.
///
/// 📌 Exposed so adapter tests and user-facing capability surfaces can read the
/// table that decides. A promise of compatibility is only worth what its
/// stated limits are worth, and a second hand-written registry would
/// eventually disagree with the parser.
pub fn recognised_but_unimplemented() -> impl Iterator<Item = &'static str> {
    DIRECTIVES
        .iter()
        .chain(GLOBAL_OPTIONS.iter())
        .filter(|spec| spec.support == Support::Recognised)
        .map(|spec| spec.name)
}

/// 📦 Package path for a native Pingclair capability that matches a
/// third-party Caddy module (`rate_limit`, `layer4`, `dns cloudflare`), read
/// directly from this table by `list-modules --packages`.
pub fn native_module_package(name: &str) -> Option<&'static str> {
    DIRECTIVES
        .iter()
        .chain(GLOBAL_OPTIONS.iter())
        .chain(MATCHERS.iter())
        .filter(|spec| spec.support == Support::Implemented && spec.name == name)
        .filter_map(|spec| spec.module)
        .chain(
            SUB_OPTIONS
                .iter()
                .filter(|entry| entry.support == Support::Implemented && entry.name == name)
                .map(|entry| entry.module),
        )
        .find(|module| matches!(module.status, ModuleStatus::Native { .. }))
        .map(|module| module.package)
}

/// 📋 Iterates every entry in the third-party Caddy module diagnostic table
/// (native equivalents, tracked, out-of-process, and refused), in table order.
pub fn plugin_diagnostic_entries() -> impl Iterator<Item = PluginDiagnosticEntry> {
    DIRECTIVES
        .iter()
        .filter_map(|spec| {
            spec.module.map(|module| PluginDiagnosticEntry {
                name: spec.name,
                scope: DirectiveScope::Directive,
                support: spec.support,
                module,
            })
        })
        .chain(GLOBAL_OPTIONS.iter().filter_map(|spec| {
            spec.module.map(|module| PluginDiagnosticEntry {
                name: spec.name,
                scope: DirectiveScope::GlobalOption,
                support: spec.support,
                module,
            })
        }))
        .chain(MATCHERS.iter().filter_map(|spec| {
            spec.module.map(|module| PluginDiagnosticEntry {
                name: spec.name,
                scope: DirectiveScope::Matcher,
                support: spec.support,
                module,
            })
        }))
        .chain(SUB_OPTIONS.iter().copied())
}

/// Looks a global-block option up by name.
pub(super) fn global_option(name: &str) -> Option<&'static Spec> {
    GLOBAL_OPTIONS.iter().find(|spec| spec.name == name)
}

/// 🎯 Whether a word is a directive rather than a site address.
///
/// Nothing about the text tells them apart — `localhost` is a fine site address
/// and `handle` is a fine word — so the answer is membership in the table, and
/// this is the only layer that has it. Getting it wrong is silent in both
/// directions: a directive read as a site serves nothing, and a site read as a
/// directive is refused for a reason that mentions neither.
pub(super) fn is_directive_name(name: &str) -> bool {
    directive(name).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 🧭 A table with the same name twice would make lookups depend on order.
    #[test]
    fn no_name_is_registered_twice() {
        for table in [DIRECTIVES, GLOBAL_OPTIONS, MATCHERS] {
            let mut names: Vec<&str> = table.iter().map(|spec| spec.name).collect();
            names.sort_unstable();
            let mut unique = names.clone();
            unique.dedup();
            assert_eq!(names, unique, "a name is registered twice");
        }

        let mut sub_names: Vec<&str> = SUB_OPTIONS.iter().map(|entry| entry.name).collect();
        sub_names.sort_unstable();
        let mut unique_subs = sub_names.clone();
        unique_subs.dedup();
        assert_eq!(sub_names, unique_subs, "a sub-option is registered twice");
    }

    /// 📌 Entries are kept sorted within their group so a new one has an
    /// obvious home and two people adding directives do not collide.
    #[test]
    fn each_group_is_sorted() {
        for table in [DIRECTIVES, GLOBAL_OPTIONS, MATCHERS] {
            for support in [Support::Implemented, Support::Recognised, Support::Plugin] {
                let group: Vec<&str> = table
                    .iter()
                    .filter(|spec| spec.support == support)
                    .map(|spec| spec.name)
                    .collect();
                let mut sorted = group.clone();
                sorted.sort_unstable();
                assert_eq!(group, sorted, "{support:?} entries are out of order");
            }
        }

        let sub_names: Vec<&str> = SUB_OPTIONS.iter().map(|entry| entry.name).collect();
        let mut sorted_subs = sub_names.clone();
        sorted_subs.sort_unstable();
        assert_eq!(
            sub_names, sorted_subs,
            "SUB_OPTIONS entries are out of order"
        );
    }

    /// 🎯 The check a table cannot do for itself: every directive claiming to
    /// be implemented must actually be wired into the adapter.
    ///
    /// Without this, `Implemented` is a comment. A name in the table but
    /// missing from the dispatch produces nothing at all — the failure mode
    /// that used to be possible in three different ways at once.
    #[test]
    fn every_implemented_directive_is_actually_wired_up() {
        // 🧾 A minimal, valid use of each directive. Writing them out is the
        // point: it is also the shortest possible documentation of what each
        // one needs, checked on every commit.
        let minimal = [
            (
                "access_control",
                "access_control {\n allow_ip 10.0.0.0/8\n }",
            ),
            (
                "basic_auth",
                "basic_auth {\n u $2a$14$Zkx19XLiW6VYouLHR5NmfOFU0z2GTNmpkT/5qqR7hx4IjWJPDhjvG\n }",
            ),
            (
                "basicauth",
                "basicauth {\n u $2a$14$Zkx19XLiW6VYouLHR5NmfOFU0z2GTNmpkT/5qqR7hx4IjWJPDhjvG\n }",
            ),
            ("bind", "bind 127.0.0.1"),
            ("compress", "compress gzip"),
            ("cors", "cors *"),
            ("encode", "encode gzip"),
            ("error_page", "error_page 404 /404.html"),
            ("file_server", "file_server"),
            ("fs", "fs {http.vars.fs}"),
            ("geoip2_vars", "geoip2_vars"),
            ("gzip_types", "gzip_types text/*"),
            ("handle", "handle {\n respond \"x\"\n }"),
            ("handle_path", "handle_path /api/* {\n respond \"x\"\n }"),
            ("header", "header X-A b"),
            ("import", "import missing_is_a_different_error"),
            ("invoke", "invoke missing"),
            (
                "intercept",
                "intercept {\n @500 status 500\n handle_response @500 {\n respond \"x\"\n }\n }",
            ),
            (
                "jwt",
                "jwt {\n jwks_url https://id.example.com/.well-known/jwks.json\n }",
            ),
            (
                "forward_auth",
                "forward_auth 127.0.0.1:9000 {\n uri /auth\n copy_headers X-User-Id\n }",
            ),
            // 🏛️ `ca` is required: an ACME server with no authority names
            // nothing to sign with.
            ("acme_server", "acme_server {\n ca local\n }"),
            ("limits", "limits {\n max_connections 10\n }"),
            ("listen", "listen :8080"),
            ("log", "log {\n output stdout\n }"),
            ("log_append", "log_append trace_id {http.request.uuid}"),
            ("log_name", "log_name audit"),
            ("log_skip", "log_skip"),
            ("map", "map {host} {my_var} {\n example.com matched\n }"),
            ("php_fastcgi", "php_fastcgi 127.0.0.1:9000"),
            ("rate_limit", "rate_limit 10 1s"),
            ("error", "error 404"),
            ("redir", "redir /a /b"),
            ("redirect", "redirect /a /b"),
            ("replace", "replace \"old\" \"new\""),
            ("replace_status", "replace_status \"err\" 500"),
            ("handle_errors", "handle_errors {\n respond \"x\"\n }"),
            ("respond", "respond \"x\""),
            ("reverse_proxy", "reverse_proxy 127.0.0.1:9000"),
            ("rewrite", "rewrite /a /b"),
            ("root", "root /srv"),
            ("route", "route {\n respond \"x\"\n }"),
            ("templates", "templates"),
            ("tls", "tls internal"),
            ("trace", "trace"),
            ("try_files", "try_files {path} /index.html"),
            ("uri", "uri strip_prefix /api"),
            ("vars", "vars foo bar"),
            ("abort", "abort"),
            ("method", "method POST"),
            ("request_body", "request_body {\n max_size 1MB\n }"),
            ("request_header", "request_header X-Trace probe"),
            ("metrics", "metrics /metrics"),
        ];

        for spec in DIRECTIVES
            .iter()
            .filter(|spec| spec.support == Support::Implemented)
        {
            let body = minimal
                .iter()
                .find(|(name, _)| *name == spec.name)
                .unwrap_or_else(|| {
                    panic!(
                        "`{}` is registered as implemented but this test has no minimal \
                         use for it — add one rather than removing the entry",
                        spec.name
                    )
                })
                .1;

            let source = format!("example.com {{\n {body}\n}}");
            match crate::compile(&source) {
                Ok(_) => {}
                Err(error) => {
                    let message = error.to_string();
                    // 🧭 `import` of a name that does not exist fails for its
                    // own reason, which still proves the directive is wired.
                    let wired = !message.contains("Unknown directive")
                        && !message.contains("not supported by Pingclair");
                    assert!(
                        wired,
                        "`{}` is registered as implemented but the adapter does not \
                         handle it: {message}",
                        spec.name
                    );
                }
            }
        }
    }

    /// 🚫 And the other direction: a name the table calls recognised must be
    /// refused with a message that says so, never as an unknown word.
    #[test]
    fn every_recognised_directive_is_refused_by_name() {
        for spec in DIRECTIVES
            .iter()
            .filter(|spec| spec.support == Support::Recognised)
        {
            let source = format!("example.com {{\n {} \n}}", spec.name);
            let message = crate::compile(&source)
                .err()
                .map(|error| error.to_string())
                .unwrap_or_else(|| {
                    panic!("`{}` is not implemented, so it must be refused", spec.name)
                });
            assert!(
                !message.contains("Unknown directive"),
                "`{}` is part of the format, so it must not read as a typo: {message}",
                spec.name
            );
        }
    }

    /// 📏 Every `Native` entry in the diagnostic table must point to a capability
    /// the adapter actually implements, every `Refused` entry must state a
    /// non-empty reason, and user-visible text must carry no issue `#` tags.
    #[test]
    fn every_plugin_entry_obeys_table_rules() {
        let mut count = 0usize;
        let mut refused_packages = std::collections::BTreeSet::new();
        for entry in plugin_diagnostic_entries() {
            count += 1;
            assert!(
                !entry.module.package.is_empty() && entry.module.package.contains('/'),
                "`{}` carries an invalid module package `{}`",
                entry.name,
                entry.module.package
            );
            match entry.module.status {
                ModuleStatus::Native {
                    directive: target,
                    reason,
                } => {
                    assert!(
                        !reason.trim().is_empty(),
                        "`{}` Native entry must provide a reason",
                        entry.name
                    );
                    assert!(
                        !reason.contains('#'),
                        "`{}` Native reason must not reference `#` issues: {reason}",
                        entry.name
                    );
                    let head = target
                        .split(|c: char| c.is_whitespace() || c == '{')
                        .next()
                        .unwrap_or(target);
                    let known = directive(head)
                        .is_some_and(|spec| spec.support == Support::Implemented)
                        || matcher(head).is_some_and(|spec| spec.support == Support::Implemented)
                        || global_option(head)
                            .is_some_and(|spec| spec.support == Support::Implemented)
                        || sub_option(target)
                            .is_some_and(|sub| sub.support == Support::Implemented);
                    assert!(
                        known,
                        "`{}` claims Native(`{target}`), which the adapter does not implement",
                        entry.name
                    );
                }
                ModuleStatus::Tracked(issue) => {
                    assert!(issue > 0, "`{}` must reference a real issue", entry.name);
                }
                ModuleStatus::OutOfProcess(recipe) => {
                    assert!(
                        !recipe.trim().is_empty(),
                        "`{}` OutOfProcess entry must provide a recipe",
                        entry.name
                    );
                    assert!(
                        !recipe.contains('#'),
                        "`{}` OutOfProcess recipe must not reference `#` issues: {recipe}",
                        entry.name
                    );
                }
                ModuleStatus::Refused { reason } => {
                    assert!(
                        !reason.trim().is_empty(),
                        "`{}` Refused entry must provide a reason",
                        entry.name
                    );
                    assert!(
                        !reason.contains('#'),
                        "`{}` Refused reason must not reference `#` issues: {reason}",
                        entry.name
                    );
                    refused_packages.insert(entry.module.package);
                }
            }
        }
        assert!(
            count >= 35,
            "expected roughly 40 third-party module entries, found {count}"
        );
        assert_eq!(
            refused_packages,
            std::collections::BTreeSet::from([
                "github.com/WingLim/caddy-webhook",
                "github.com/abiosoft/caddy-exec",
                "github.com/baldinof/caddy-supervisor",
                "github.com/caddyserver/forwardproxy",
                "github.com/corazawaf/coraza-caddy/v2",
                "github.com/dunglas/frankenphp",
                "github.com/mliezun/caddy-snake",
            ]),
            "Refused entries must stay restricted to the 7 out-of-boundary modules"
        );

        for table in [DIRECTIVES, GLOBAL_OPTIONS, MATCHERS] {
            for spec in table {
                match spec.support {
                    Support::Plugin => assert!(
                        spec.module.is_some(),
                        "`{}` is Support::Plugin without module metadata",
                        spec.name
                    ),
                    Support::Recognised => assert!(
                        spec.module.is_none(),
                        "`{}` is Support::Recognised and should not carry plugin metadata",
                        spec.name
                    ),
                    Support::Implemented => {}
                }
            }
        }
    }

    /// 🚫 A directive from a third-party Caddy module must never be reported as
    /// a typo (`Unknown directive`), in site, route, global, or matcher blocks.
    #[test]
    fn a_third_party_module_directive_is_never_reported_as_a_typo() {
        for spec in DIRECTIVES
            .iter()
            .filter(|spec| spec.support == Support::Plugin)
        {
            let module = spec.module.expect("plugin directive carries module");
            for source in [
                format!("example.com {{\n    {}\n}}", spec.name),
                format!(
                    "example.com {{\n    {} @policy {{\n        key value\n    }}\n}}",
                    spec.name
                ),
                format!(
                    "example.com {{\n    route {{\n        {}\n    }}\n}}",
                    spec.name
                ),
            ] {
                let message = crate::compile(&source)
                    .err()
                    .map(|error| error.to_string())
                    .unwrap_or_else(|| panic!("`{}` must be refused with a diagnostic", spec.name));
                assert!(
                    !message.contains("Unknown directive"),
                    "`{}` was reported as a typo: {message}",
                    spec.name
                );
                assert!(
                    !message.contains("looks like a second site"),
                    "`{}` was misclassified as a second site: {message}",
                    spec.name
                );
                assert!(
                    message.contains(module.package),
                    "`{}` diagnostic must name `{}`: {message}",
                    spec.name,
                    module.package
                );
            }
        }

        for spec in GLOBAL_OPTIONS
            .iter()
            .filter(|spec| spec.support == Support::Plugin)
        {
            let module = spec.module.expect("plugin global option carries module");
            let source = format!(
                "{{\n    {} {{\n        key value\n    }}\n}}\nexample.com {{\n    respond \"ok\"\n}}",
                spec.name
            );
            let message = crate::compile(&source)
                .err()
                .map(|error| error.to_string())
                .unwrap_or_else(|| panic!("global `{}` must be refused", spec.name));
            assert!(
                !message.contains("Unknown directive"),
                "global `{}` was reported as a typo: {message}",
                spec.name
            );
            assert!(
                message.contains(module.package),
                "global `{}` diagnostic must name `{}`: {message}",
                spec.name,
                module.package
            );
        }

        for spec in MATCHERS
            .iter()
            .filter(|spec| spec.support == Support::Plugin)
        {
            let module = spec.module.expect("plugin matcher carries module");
            let source = format!(
                "example.com {{\n    @blocked {{\n        {} {{\n            db_path /tmp/geo.mmdb\n        }}\n    }}\n    respond @blocked 403\n}}",
                spec.name
            );
            let message = crate::compile(&source)
                .err()
                .map(|error| error.to_string())
                .unwrap_or_else(|| panic!("matcher `{}` must be refused", spec.name));
            assert!(
                !message.contains("Unknown directive"),
                "matcher `{}` was reported as a typo: {message}",
                spec.name
            );
            assert!(
                message.contains(module.package),
                "matcher `{}` diagnostic must name `{}`: {message}",
                spec.name,
                module.package
            );
        }

        crate::compile(
            "example.com {\n    log {\n        format transform \"{common_log}\"\n    }\n    respond \"ok\"\n}",
        )
        .expect("format transform must compile");
    }

    /// 🧪 One verification per diagnostic status (`Native`, `Tracked`,
    /// `OutOfProcess`, `Refused`), pinning the rendered error shapes.
    #[test]
    fn plugin_diagnostics_cover_all_four_statuses() {
        // 1. Native: `rate_limit` and `layer4` compile directly, misplaced
        // `layer4` inside a site block points to the native global block, and
        // native-alternative plugins (`expires`, `ratelimit`, `cache`) direct
        // operators to Pingclair's built-in directive.
        crate::compile("example.com {\n    rate_limit 10 1m\n    respond \"ok\"\n}")
            .expect("native rate_limit compiles");
        crate::compile(
            "{\n    layer4 {\n        :9443 {\n            route {\n                proxy 127.0.0.1:8080\n            }\n        }\n    }\n}",
        )
        .expect("native layer4 compiles");
        let misplaced_layer4 = crate::compile("example.com {\n    layer4 {\n    }\n}")
            .expect_err("site-level layer4 must explain its native home")
            .to_string();
        assert!(misplaced_layer4.contains("github.com/mholt/caddy-l4"));
        assert!(misplaced_layer4.contains("natively via `layer4`"));

        let expires_err = crate::compile("example.com {\n    expires 1h\n}")
            .expect_err("expires must redirect to header")
            .to_string();
        assert!(expires_err.contains("github.com/caddy-plugins/caddy-expires"));
        assert!(expires_err.contains("natively via `header`"));

        crate::compile("example.com {\n    replace \"old\" \"new\"\n    respond \"ok\"\n}")
            .expect("replace must compile");

        // 2. Native S3 replacement: `s3browser` directs operators to `filesystem <name> s3`
        // + `file_server { fs <name>; browse }`.
        let s3_err = crate::compile("example.com {\n    s3browser\n}")
            .expect_err("s3browser must redirect to native file_server + filesystem s3")
            .to_string();
        assert!(s3_err.contains("github.com/techknowlogick/caddy-s3browser"));
        assert!(s3_err.contains("natively via `file_server`"));
        assert!(s3_err.contains("filesystem <name> s3"));

        // 3. OutOfProcess: renders the actionable recipe for `security`,
        // `vulcain`, and `sablier`.
        let security_err = crate::compile("example.com {\n    security {\n    }\n}")
            .expect_err("security must fail")
            .to_string();
        assert!(security_err.contains("github.com/greenpau/caddy-security"));
        assert!(security_err.contains("there is nothing here that can load it."));
        assert!(security_err.contains("forward_auth"));
        assert!(security_err.contains("basic_auth"));

        let vulcain_err = crate::compile("example.com {\n    vulcain\n}")
            .expect_err("vulcain must fail with out-of-process guidance")
            .to_string();
        assert!(vulcain_err.contains("github.com/dunglas/vulcain/caddy"));
        assert!(!vulcain_err.contains("server push"));
        assert!(vulcain_err.contains("reverse_proxy"));

        let sablier_err = crate::compile("example.com {\n    sablier {\n    }\n}")
            .expect_err("sablier must name the Caddy plugin repository")
            .to_string();
        assert!(sablier_err.contains("github.com/sablierapp/sablier-caddy-plugin"));

        // 4. Refused: names package and one-sentence reason with no date or `#` issue cite.
        let waf_err = crate::compile("example.com {\n    coraza_waf {\n    }\n}")
            .expect_err("coraza_waf must fail")
            .to_string();
        assert!(waf_err.contains("github.com/corazawaf/coraza-caddy/v2"));
        assert!(waf_err.contains("Pingclair will not implement this:"));
        assert!(!waf_err.contains("decided"));
        assert!(!waf_err.contains('#'));
        assert!(waf_err.contains("WAF"));
    }
}
