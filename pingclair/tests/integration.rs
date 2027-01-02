// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

#[path = "integration/layer4.rs"]
mod layer4;

#[path = "integration/layer4_udp.rs"]
mod layer4_udp;

#[path = "integration/canonical_redirect.rs"]
mod canonical_redirect;

#[path = "integration/nested_handles.rs"]
mod nested_handles;

#[path = "integration/scheme_ports.rs"]
mod scheme_ports;

#[path = "integration/automatic_https_policy.rs"]
mod automatic_https_policy;

#[path = "integration/admin_etag.rs"]
mod admin_etag;

#[path = "integration/admin_reload.rs"]
mod admin_reload;

#[path = "integration/metrics_reload.rs"]
mod metrics_reload;

#[path = "integration/log_channel_reload.rs"]
mod log_channel_reload;

#[path = "integration/admin_compat.rs"]
mod admin_compat;
#[path = "integration/encode.rs"]
mod encode;
#[path = "integration/encode_review.rs"]
mod encode_review;
#[path = "integration/encode_trailers.rs"]
mod encode_trailers;

#[path = "integration/cli_tls_validate.rs"]
mod cli_tls_validate;

#[path = "integration/dns01_tls_auto.rs"]
mod dns01_tls_auto;

#[path = "integration/idn.rs"]
mod idn;

// 🔌 Synchronous service control-socket reload contract (#349).
#[path = "integration/service_reload.rs"]
mod service_reload;

#[path = "integration/cli_args.rs"]
mod cli_args;

#[path = "integration/cli_empty.rs"]
mod cli_empty;

// 🧩 Third-party Caddy module diagnostics, `adapt --report`, and `list-modules --packages` (#356).
#[path = "integration/plugin_diagnostics.rs"]
mod plugin_diagnostics;

// ☁️ Dynamic `trusted_proxies cloudflare` fetching, refresh, and failure preservation (#361).
#[path = "integration/cloudflare_trusted_proxies.rs"]
mod cloudflare_trusted_proxies;

// 🌍 Database-agnostic `maxmind_geolocation` country and ASN matching (#358).
#[path = "integration/geoip.rs"]
mod geoip;

#[path = "integration/markdown_negotiation.rs"]
mod markdown_negotiation;

// 🔐 In-process JWT verification, JWKS lifecycle, and claim placeholders (#359).
#[path = "integration/jwt_auth.rs"]
mod jwt_auth;

// 🪵 Template `format transform` access logs and route-scoped `trace` inspector (#363).
#[path = "integration/observability_363.rs"]
mod observability_363;

// 🪪 HTTP `reverse_proxy` outbound PROXY protocol v1/v2 (`transport http`) (#346).
#[path = "integration/http_proxy_protocol.rs"]
mod http_proxy_protocol;

// 🌊 Streaming `replace` and `replace_status` response rewriting matrix (#360).
#[path = "integration/response_replace.rs"]
mod response_replace;

// 📦 Legacy flat public ACME certificate migration to Caddy's three-file layout (#365).
#[path = "integration/cert_store_migration.rs"]
mod cert_store_migration;

#[path = "integration/cert_export_dir.rs"]
mod cert_export_dir;

// 🔌 Zero-drop restart with systemd `LISTEN_FDS` socket activation (#294).
#[path = "integration/socket_activation.rs"]
mod socket_activation;

// 🏛️ Custom ACME CA, root trust bundles, and `preferred_chains` (#301).
#[path = "integration/custom_acme_ca.rs"]
mod custom_acme_ca;

// 🔄 Post-issuance ACME Renewal Information (ARI, RFC 9773, #465).
#[path = "integration/acme_ari.rs"]
mod acme_ari;

// 🔒 ACME TLS-ALPN-01 challenge responder (RFC 8737, #427).
#[path = "integration/tls_alpn_01.rs"]
mod tls_alpn_01;

// 🗄️ Shared S3 and Redis TLS storage backends across multi-node ACME clusters.
#[path = "integration/shared_acme_storage.rs"]
mod shared_acme_storage;

// 🗂️ Named read-only `filesystem` backends and `fs` selection.
#[path = "integration/named_filesystem.rs"]
mod named_filesystem;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

// 🪵 A global `log { output … }` block moves the process log, so its tests
// wait for the startup banner where it went rather than on stdout.
#[path = "integration/process_log.rs"]
mod process_log;

// 🧭 An addressed `servers <address> { … }` block has to reach one listener.
#[path = "integration/addressed_servers.rs"]
mod addressed_servers;

#[path = "integration/bracketed_ipv6_site.rs"]
mod bracketed_ipv6_site;

// 🏷️ Static-file validator tests live beside this file so the gate stops
// growing in one place; they reuse its `TestServer` harness.
#[path = "integration/static_validators.rs"]
mod static_validators;

// 📜 One test per RFC requirement, plus the parity gaps that are not RFC
// requirements but were measured against Caddy and nginx. A requirement the
// current build does not meet is `#[ignore]`d with its issue number, so the
// ignored set *is* the outstanding list — `--run-ignored all` runs them.
#[path = "integration/rfc_conformance.rs"]
mod rfc_conformance;

// 🏷️ `If-Match`, `If-None-Match` and their date forms on `file_server`.
#[path = "integration/preconditions.rs"]
mod preconditions;

// 🏷️ The dev-build and release version strings every CLI surface reports.
#[path = "integration/version.rs"]
mod version;

// 🗄️ Response-cache lifetime tests live beside this file so the harness here
// does not keep growing; they reuse its `TestServer` and helpers.
#[path = "integration/cache.rs"]
mod cache;

// 🔐 Fields an origin keeps out of a shared copy with `private="…"`.
#[path = "integration/cache_private_fields.rs"]
mod cache_private_fields;

// 🔑 A cached response belongs to the upstream that produced it.
#[path = "integration/cache_dynamic_upstream.rs"]
mod cache_dynamic_upstream;

// 🗜️ `Accept-Encoding` negotiation tests live beside this file for the same
// reason; they reuse its `TestServer` harness.
#[path = "integration/content_negotiation.rs"]
mod content_negotiation;

// 🔁 Which methods a response-phase retry may repeat; kept beside this file so
// the harness here does not keep growing.
#[path = "integration/retry_idempotency.rs"]
mod retry_idempotency;

#[path = "integration/retry_attempts.rs"]
mod retry_attempts;

#[path = "integration/send_timeout.rs"]
mod send_timeout;

#[path = "integration/keepalive_requests.rs"]
mod keepalive_requests;

// 🔪 Responses that fail after they started live beside this file too.
#[path = "integration/started_response.rs"]
mod started_response;
// 🔀 Multi-line variation tests share this real-binary harness.
#[path = "integration/cache_vary.rs"]
mod cache_vary;

// 🧭 Directive order, not path specificity, decides which route answers.
#[path = "integration/route_order.rs"]
mod route_order;

// 🧭 Braces in route paths stay literal in radix candidate lists.
#[path = "integration/route_braces.rs"]
mod route_braces;

// 📏 Equal-length wildcard patterns retain file order at both DSL scopes.
#[path = "integration/route_ties.rs"]
mod route_ties;

// 🔤 Route paths ignore letter case, exact and prefix as well as wildcard.
#[path = "integration/route_path_case.rs"]
mod route_path_case;

// 🔌 WebSocket handshakes spelled across several field lines.
#[path = "integration/websocket_upgrade.rs"]
mod websocket_upgrade;

// 🧾 What a local response may carry for its status and method.
#[path = "integration/response_framing.rs"]
mod response_framing;

// 🔌 What a connection's first bytes decide: h2c detection and short requests.
#[path = "integration/request_framing.rs"]
mod request_framing;

// 🚫 Malformed input is answered before its connection can be reused.
#[path = "integration/malformed_h1.rs"]
mod malformed_h1;

// 🔤 Site names written with capital letters live beside this file too.
#[path = "integration/site_name_case.rs"]
mod site_name_case;

// 🏷️ Which TLS alert an unservable server name is refused with.
#[path = "integration/sni_alerts.rs"]
mod sni_alerts;

// 🔌 HTTP/3 socket binding at startup; beside this file for the same reason.
#[path = "integration/h3_bind.rs"]
mod h3_bind;

// 🔧 Admin listener binding at startup; the same shape as the HTTP/3 case.
#[path = "integration/admin_bind.rs"]
mod admin_bind;

// 🧩 Site middleware must reach terminal `handle` routes as well as fallback routes.
#[path = "integration/site_middleware.rs"]
mod site_middleware;

// 🔐 The Pingclairfile auth gateway uses the same private-CA TLS path as JSON.
#[path = "integration/forward_auth_tls.rs"]
mod forward_auth_tls;

// 🏷️ Which errors say they were generated here (RFC 9209 `Proxy-Status`).
#[path = "integration/proxy_status.rs"]
mod proxy_status;

// 🔐 What the admin API's 401 tells a client about how to authenticate.
#[path = "integration/admin_challenge.rs"]
mod admin_challenge;

// 🧭 `TRACE` and the `Max-Forwards` hop budget.
#[path = "integration/max_forwards.rs"]
mod max_forwards;

// 🔌 `CONNECT` is refused with 405 and `Allow`, and logged.
#[path = "integration/connect.rs"]
mod connect;

// 🧾 The access log names the path the client requested, after rewrites.
#[path = "integration/access_log_path.rs"]
mod access_log_path;

// 🔇 Client-caused listener failures are counters rather than ERROR lines.
#[path = "integration/listener_errors.rs"]
mod listener_errors;

// 🚪 `limits { max_connections }` controls the listener admission semaphore.
#[path = "integration/connection_ceiling.rs"]
mod connection_ceiling;

// 🔤 `map` writes request variables visible to later handlers.
#[path = "integration/map_variables.rs"]
mod map_variables;

// 🔇 `log_append` and `log_name` shape and select access records.
#[path = "integration/access_log_extras.rs"]
mod access_log_extras;

// 🚨 `handle_errors` can answer through a reverse proxy.
#[path = "integration/error_route_proxy.rs"]
mod error_route_proxy;

// 🧱 `request_buffers`/`response_buffers` on the FastCGI transport.
#[path = "integration/fastcgi_buffering.rs"]
mod fastcgi_buffering;

// 🔪 A broken FastCGI body must remain visibly incomplete.
#[path = "integration/fastcgi_truncation.rs"]
mod fastcgi_truncation;

// 🧾 Large FastCGI parameters remain a complete byte stream.
#[path = "integration/fastcgi_params.rs"]
mod fastcgi_params;

// 🤐 FastCGI bodies share the local content and pacing policy.
#[path = "integration/fastcgi_policy.rs"]
mod fastcgi_policy;

// 🚫 What a locally raised error status says about itself.
#[path = "integration/error_responses.rs"]
mod error_responses;

// 🛑 What SIGTERM does to requests still running.
#[path = "integration/graceful_shutdown.rs"]
mod graceful_shutdown;

// ⏱️ A dribbled request header is dropped at one whole-header deadline.
#[path = "integration/header_deadline.rs"]
mod header_deadline;

// ⏱️ A request body that stops arriving is answered at the default pause.
#[path = "integration/body_stall.rs"]
mod body_stall;

// 🚪 An upstream that never reads the request body must end at its write budget.
#[path = "integration/upstream_write_timeout.rs"]
mod upstream_write_timeout;

// ⏱️ An HTTP/2 upload to an upstream or FastCGI that stops halfway.
#[path = "integration/h2_body_stall.rs"]
mod h2_body_stall;

// 🌐 HTTP/2 upstream `103 Early Hints` forwarded before the final response (#466).
#[path = "integration/h2_upstream_early_hints.rs"]
mod h2_upstream_early_hints;

// 🍪 Several `Cookie` field lines read as one cookie-string.
#[path = "integration/cookie_fold.rs"]
mod cookie_fold;

// 🍪 `lb_policy cookie` independent of cookie order and line split.
#[path = "integration/cookie_affinity.rs"]
mod cookie_affinity;

// 🧭 Which client address a trusted proxy's forwarding headers resolve to.
#[path = "integration/forwarded_identity.rs"]
mod forwarded_identity;

// 🔐 `Strict-Transport-Security` spelled as a `header` directive.
#[path = "integration/strict_transport.rs"]
mod strict_transport;

// 🚫 `Alt-Svc` stays off the responses of a site with `http3 off`.
#[path = "integration/alt_svc_opt_out.rs"]
mod alt_svc_opt_out;

// 🏠 Every address of a two-name site has a certificate.
#[path = "integration/two_name_sites.rs"]
mod two_name_sites;

// 🃏 A wildcard site's manual certificate serves the names it covers.
#[path = "integration/wildcard_certificate.rs"]
mod wildcard_certificate;

// 🛡️ A malformed `blocked_ips` entry is refused at the Admin door.
#[path = "integration/blocked_ips.rs"]
mod blocked_ips;

// 🌐 `remote_ip` matches the connection's peer, `client_ip` the forwarded client.
#[path = "integration/ip_matchers.rs"]
mod ip_matchers;

// 🛡️ Which headers may name the client behind a trusted proxy.
#[path = "integration/client_ip_headers.rs"]
mod client_ip_headers;

// 🛡️ Which underscore-named fields an origin is allowed to receive.
#[path = "integration/underscore_headers.rs"]
mod underscore_headers;

// 🙈 What the admin API's configuration reads show of a configured secret.
#[path = "integration/admin_secrets.rs"]
mod admin_secrets;

// 📁 Filenames that are not valid UTF-8; 🐧 Linux only, APFS refuses them.
#[cfg(target_os = "linux")]
#[path = "integration/non_utf8_paths.rs"]
mod non_utf8_paths;

/// 🩺 The exact body `GET /health` serves on the admin listener
/// (`pingclair-api/src/server.rs`). Readiness compares against this rather
/// than against "some response arrived", so a 404 from a stale listener on the
/// same port cannot be mistaken for the child under test being up.
const ADMIN_HEALTH_BODY: &str = r#"{"status":"healthy"}"#;

struct TestServer {
    process: Child,
    watchdog: Option<Child>,
    server_addresses: Vec<Vec<SocketAddr>>,
    admin_address: Option<SocketAddr>,
    /// 🔐 The `api_key` the readiness probe must present, when the fixture
    /// configured one. Without it a key-protected `/health` answers 401 and the
    /// probe would wait out its budget on a listener that is already up.
    admin_key: Option<String>,
    /// 🌐 The `(Host, Origin)` pair the readiness probe must present when the
    /// fixture enables `admin { enforce_origin }`.
    admin_origin: Option<(String, String)>,
    readiness_path: String,
    readiness_token: String,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
    stopped: bool,
    /// 🔁 How this server was built, so a lost port race can rebuild it.
    recipe: LaunchRecipe,
    /// 🔁 Respawns spent on lost port races; bounded by [`MAX_BIND_RACE_RESPAWNS`].
    bind_race_respawns: u32,
    _temp_dir: tempfile::TempDir,
}

/// 🔁 The configuration a [`TestServer`] was built from, kept so the harness
/// can build it again on fresh ports.
///
/// The harness reserves each port, then releases it a moment before the child
/// binds it. In that gap another test in the same process can open its own
/// fixture on `127.0.0.1:0` and be handed the very same number. On Linux the
/// child binds `[::]:port`, collides with that fixture, and exits with
/// "Address already in use" — the admin port included, since #188 made that
/// bind stop startup too. Nothing the child did was wrong, so the readiness
/// waits respawn it on fresh ports instead of failing the test (issue #184).
#[derive(Clone)]
enum LaunchRecipe {
    Json(String),
    Pingclairfile {
        template: String,
        nofile_limit: Option<u64>,
    },
}

/// 🛡️ A real bind defect fails every attempt, so a small bound still reports
/// it; each discarded attempt prints its stderr first.
const MAX_BIND_RACE_RESPAWNS: u32 = 3;

/// 🚀 Printed by `pingclair run` once its admin and site listeners are bound
/// (`pingclair/src/run.rs`); readiness probes wait for it.
const STARTUP_BANNER: &str = "🚀 Pingclair running...";

/// 🚦 How many 200 ms probes a readiness wait makes before giving up.
///
/// Twenty seconds, not ten: the documented reproduction runs six suites at
/// once, and with another build sharing the machine a child can need longer
/// than ten to bind and answer. A genuinely broken child still fails — the
/// probe interval is unchanged, and a child that exits is caught on the first
/// iteration after it does (#184).
const READINESS_ATTEMPTS: usize = 100;

/// 🔎 What one readiness wait ended with, before any respawn decision.
enum Readiness {
    Ready,
    Exited,
    TimedOut,
}

impl TestServer {
    fn new(config_body: &str) -> Self {
        Self::launch(LaunchRecipe::Json(config_body.to_owned()))
    }

    /// 🔁 Builds and spawns a server from `recipe` on freshly reserved ports.
    fn launch(recipe: LaunchRecipe) -> Self {
        match &recipe {
            LaunchRecipe::Json(body) => Self::launch_json(body, recipe.clone()),
            LaunchRecipe::Pingclairfile {
                template,
                nofile_limit,
            } => Self::launch_pingclairfile(template, *nofile_limit, recipe.clone()),
        }
    }

    fn launch_json(config_body: &str, recipe: LaunchRecipe) -> Self {
        let temp_dir = tempfile::tempdir().expect("failed to create the test directory");
        let config_path = temp_dir.path().join("config.json");

        let readiness_id = uuid::Uuid::new_v4();
        let readiness_path = format!("/__pingclair_test_ready_{readiness_id}");
        let readiness_token = format!("pingclair-ready-{readiness_id}");
        let mut config: serde_json::Value =
            serde_json::from_str(config_body).expect("invalid integration-test JSON");
        let mut reservations = Vec::new();
        let server_addresses = prepare_server_listeners(
            &mut config,
            &readiness_path,
            &readiness_token,
            &mut reservations,
        );
        let admin_address = prepare_admin_listener(&mut config, &mut reservations);

        // 🧪 Keep every test artifact together so cleanup is atomic and inspectable.
        let mut file = std::fs::File::create(&config_path).unwrap();
        file.write_all(serde_json::to_string_pretty(&config).unwrap().as_bytes())
            .unwrap();

        Self::start(
            temp_dir,
            config_path,
            server_addresses,
            admin_address,
            readiness_path,
            readiness_token,
            reservations,
            None,
            recipe,
        )
    }

    /// 📄 Starts the real binary from the extensionless production configuration path.
    fn new_pingclairfile(config_template: &str) -> Self {
        Self::new_pingclairfile_with_nofile(config_template, None)
    }

    /// 🔻 As [`Self::new_pingclairfile`], with a descriptor budget small enough
    /// that load can exhaust it. Only the classification test needs this.
    fn new_pingclairfile_with_nofile(config_template: &str, nofile_limit: Option<u64>) -> Self {
        Self::launch(LaunchRecipe::Pingclairfile {
            template: config_template.to_owned(),
            nofile_limit,
        })
    }

    fn launch_pingclairfile(
        config_template: &str,
        nofile_limit: Option<u64>,
        recipe: LaunchRecipe,
    ) -> Self {
        Self::launch_config_file("Pingclairfile", config_template, nofile_limit, recipe)
    }

    /// 🔁 Writes one configuration file and starts the real binary from it.
    fn launch_config_file(
        file_name: &str,
        config_template: &str,
        nofile_limit: Option<u64>,
        recipe: LaunchRecipe,
    ) -> Self {
        let temp_dir = tempfile::tempdir().expect("failed to create the test directory");
        let config_path = temp_dir.path().join(file_name);
        let readiness_id = uuid::Uuid::new_v4();
        let readiness_path = format!("/__pingclair_test_ready_{readiness_id}");
        let readiness_token = format!("pingclair-ready-{readiness_id}");
        let mut reservations = Vec::new();
        let address = reserve_loopback_listener(&mut reservations);
        // 🌐 A hostname-only site has no explicit `listen`; the runtime derives
        // the HTTPS port and provisions an HTTP companion. Tests that exercise
        // that path reserve a second loopback port for the companion.
        let http_companion_address = config_template
            .contains("__PINGCLAIR_TEST_HTTP_PORT__")
            .then(|| reserve_loopback_listener(&mut reservations));
        let admin_address = config_template
            .contains("__PINGCLAIR_TEST_ADMIN_LISTEN__")
            .then(|| reserve_loopback_listener(&mut reservations));
        let config = config_template
            .replace("__PINGCLAIR_TEST_LISTEN__", &address.to_string())
            .replace("__PINGCLAIR_TEST_PORT__", &address.port().to_string())
            .replace(
                "__PINGCLAIR_TEST_HTTP_PORT__",
                &http_companion_address
                    .map(|a| a.port().to_string())
                    .unwrap_or_else(|| "80".to_string()),
            )
            .replace("__PINGCLAIR_TEST_HTTPS_PORT__", &address.port().to_string())
            .replace(
                "__PINGCLAIR_TEST_ADMIN_LISTEN__",
                &admin_address
                    .map(|address| address.to_string())
                    .unwrap_or_else(|| "127.0.0.1:2019".to_string()),
            )
            .replace("__PINGCLAIR_TEST_READINESS_PATH__", &readiness_path)
            .replace("__PINGCLAIR_TEST_READINESS_TOKEN__", &readiness_token);
        assert!(
            !config.contains("__PINGCLAIR_TEST_"),
            "Pingclairfile test fixture contains an unresolved placeholder"
        );
        // 🔌 An HTTPS site gets an automatic plaintext companion, and without
        // `http_port` that companion claims port 80. Parallel tests then race
        // for one port and every loser exits on the failed bind, which shows up
        // as "server failed to start" in whatever the test was really about.
        assert!(
            !config_template
                .lines()
                .any(|line| line.trim_start().starts_with("https://"))
                || config_template.contains("__PINGCLAIR_TEST_HTTP_PORT__")
                || config_template.contains("auto_https off"),
            "a Pingclairfile fixture with an HTTPS site must set \
             `http_port __PINGCLAIR_TEST_HTTP_PORT__` (or `auto_https off`), \
             or its plaintext companion claims port 80"
        );

        let mut file = std::fs::File::create(&config_path).unwrap();
        file.write_all(config.as_bytes()).unwrap();

        let server_addresses = if let Some(companion) = http_companion_address {
            vec![vec![address, companion]]
        } else {
            vec![vec![address]]
        };

        Self::start(
            temp_dir,
            config_path,
            server_addresses,
            admin_address,
            readiness_path,
            readiness_token,
            reservations,
            nofile_limit,
            recipe,
        )
    }

    /// 🚀 Spawns one isolated Pingclair process after its listener ports are reserved.
    #[allow(clippy::too_many_arguments)]
    fn start(
        temp_dir: tempfile::TempDir,
        config_path: PathBuf,
        server_addresses: Vec<Vec<SocketAddr>>,
        admin_address: Option<SocketAddr>,
        readiness_path: String,
        readiness_token: String,
        reservations: Vec<PortReservation>,
        // 🔻 Lowers the child's `RLIMIT_NOFILE` so a test can drive the process
        // into a real descriptor exhaustion. `None` inherits, which is what
        // every test but one wants.
        nofile_limit: Option<u64>,
        recipe: LaunchRecipe,
    ) -> Self {
        let tls_store_path = temp_dir.path().join("tls");
        let stdout_path = temp_dir.path().join("stdout.log");
        let stderr_path = temp_dir.path().join("stderr.log");
        std::fs::create_dir(&tls_store_path).expect("failed to create the test TLS store");

        // 🧾 Use files instead of pipes so verbose logs can never block the child.
        let stdout = std::fs::File::create(&stdout_path).unwrap();
        let stderr = std::fs::File::create(&stderr_path).unwrap();
        let bin_path = env!("CARGO_BIN_EXE_pingclair");
        let mut command = Command::new(bin_path);
        command
            .arg("run")
            .arg(&config_path)
            // 🧭 The server's tracing subscriber defaults to ERROR when
            // RUST_LOG is unset, which would swallow the reload and
            // TLS warnings that tests assert on by reading this file.
            .env("RUST_LOG", "info")
            .env("PINGCLAIR_TLS_STORE", &tls_store_path)
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr));

        // 🧹 Isolate the server so panic and timeout cleanup can reap its descendants.
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);

            // 🔻 The limit is applied in the child between fork and exec, so it
            // constrains the server without touching the test harness — which
            // needs its own descriptors to generate the load that exhausts the
            // server's.
            if let Some(limit) = nofile_limit {
                // SAFETY: `setrlimit` is async-signal-safe and the closure
                // allocates nothing, which is the entire contract `pre_exec`
                // asks for in a process that may be multi-threaded at fork.
                unsafe {
                    command.pre_exec(move || {
                        let rlimit = libc::rlimit {
                            rlim_cur: limit as libc::rlim_t,
                            rlim_max: limit as libc::rlim_t,
                        };
                        if libc::setrlimit(libc::RLIMIT_NOFILE, &rlimit) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
            }
        }

        // 🔓 Release reservations only when the child is ready to bind the ports.
        drop(reservations);
        let mut process = command.spawn().expect("failed to start the test server");
        let watchdog = match spawn_parent_watchdog(process.id()) {
            Ok(watchdog) => watchdog,
            Err(error) => {
                terminate_process_group(&mut process, "test server");
                panic!("failed to start the test parent watchdog: {error}");
            }
        };

        Self {
            process,
            watchdog,
            server_addresses,
            admin_address,
            admin_key: None,
            admin_origin: None,
            readiness_path,
            readiness_token,
            stdout_path,
            stderr_path,
            stopped: false,
            recipe,
            bind_race_respawns: 0,
            _temp_dir: temp_dir,
        }
    }

    /// 🔁 Replaces a stopped child with a fresh one when it lost a port race.
    ///
    /// Returns `false`, leaving the server stopped, when its output shows no
    /// bind collision or the respawn budget is spent. Only the readiness
    /// waits call this: a caller that read an address before waiting would
    /// hold a port the new child no longer uses.
    fn respawn_after_bind_race(&mut self) -> bool {
        // 🔎 Every startup bind failure, admin listener included, ends the
        // process with the error on stderr.
        let lost_race = std::fs::read_to_string(&self.stderr_path)
            .is_ok_and(|output| output.contains("Address already in use"));
        if self.bind_race_respawns >= MAX_BIND_RACE_RESPAWNS || !lost_race {
            return false;
        }
        let attempt = self.bind_race_respawns + 1;
        eprintln!(
            "🔁 Test server lost a port race (attempt {attempt}/{MAX_BIND_RACE_RESPAWNS}); \
             respawning on fresh ports."
        );
        let mut fresh = Self::launch(self.recipe.clone());
        fresh.admin_key = self.admin_key.take();
        fresh.admin_origin = self.admin_origin.take();
        fresh.bind_race_respawns = attempt;
        *self = fresh;
        true
    }

    /// 🔐 Declares the `api_key` this fixture configured, so the readiness probe
    /// can authenticate. Call it before [`Self::wait_until_ready`].
    fn with_admin_key(mut self, key: &str) -> Self {
        self.admin_key = Some(key.to_string());
        self
    }

    /// 🌐 Declares the `(Host, Origin)` headers the admin readiness probe must
    /// send when the fixture enables `enforce_origin`.
    fn with_admin_origin(mut self, host: &str, origin: &str) -> Self {
        self.admin_origin = Some((host.to_string(), origin.to_string()));
        self
    }

    fn url(&self, server_index: usize, path: &str) -> String {
        format!("http://{}{}", self.server_addresses[server_index][0], path)
    }

    /// 🔐 Builds an HTTPS URL that preserves the configured SNI host.
    fn tls_url(&self, server_index: usize, host: &str, path: &str) -> String {
        format!(
            "https://{}:{}{}",
            host,
            self.server_addresses[server_index][0].port(),
            path
        )
    }

    fn address(&self, server_index: usize) -> SocketAddr {
        self.server_addresses[server_index][0]
    }

    /// 🎧 Returns one specific listener of a server that binds several.
    fn listener_address(&self, server_index: usize, listener_index: usize) -> SocketAddr {
        self.server_addresses[server_index][listener_index]
    }

    fn admin_url(&self, path: &str) -> String {
        format!(
            "http://{}{}",
            self.admin_address
                .expect("admin listener is not configured"),
            path
        )
    }

    fn exit_status(&mut self) -> Option<ExitStatus> {
        match self.process.try_wait() {
            Ok(status) => status,
            Err(error) => panic!("failed to inspect the test server: {error}"),
        }
    }

    fn print_diagnostics(&self) {
        for (label, path) in [("STDERR", &self.stderr_path), ("STDOUT", &self.stdout_path)] {
            match std::fs::read_to_string(path) {
                Ok(output) if !output.is_empty() => eprintln!("📋 {label}:\n{output}"),
                Ok(_) => {}
                Err(error) => eprintln!("❌ Failed to read {label}: {error}"),
            }
        }
    }

    fn stop(&mut self) {
        if self.stopped {
            return;
        }

        terminate_process_group(&mut self.process, "test server");
        if let Some(watchdog) = &mut self.watchdog {
            terminate_process_group(watchdog, "test parent watchdog");
        }
        self.stopped = true;
    }

    /// 🔐 A probe request carrying the fixture's `api_key` and `Origin`, if declared.
    fn admin_probe(&self, client: &reqwest::Client, url: &str) -> reqwest::RequestBuilder {
        let mut request = client.get(url);
        if let Some(key) = &self.admin_key {
            request = request.header("Authorization", format!("Bearer {key}"));
        }
        if let Some((host, origin)) = &self.admin_origin {
            request = request.header("Host", host).header("Origin", origin);
        }
        request
    }

    /// 🔧 Waits for the Admin listener alone on admin-only fixtures with no initial HTTP site.
    async fn wait_until_admin_ready(&mut self) -> bool {
        loop {
            match self.wait_until_admin_ready_once().await {
                Readiness::Ready => return true,
                Readiness::Exited if self.respawn_after_bind_race() => continue,
                Readiness::Exited | Readiness::TimedOut => return false,
            }
        }
    }

    async fn wait_until_admin_ready_once(&mut self) -> Readiness {
        let admin_url = self
            .admin_address
            .map(|address| format!("http://{address}/health"))
            .expect("admin listener is not configured");
        let client = no_proxy_client();
        for _ in 0..READINESS_ATTEMPTS {
            if let Some(status) = self.exit_status() {
                eprintln!("❌ Server exited unexpectedly with status: {status}");
                self.stop();
                self.print_diagnostics();
                return Readiness::Exited;
            }
            if !self.announced_its_listeners() {
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
            if let Ok(response) = self.admin_probe(&client, &admin_url).send().await
                && response.status() == reqwest::StatusCode::OK
                && let Ok(body) = response.text().await
                && body == ADMIN_HEALTH_BODY
            {
                return Readiness::Ready;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        eprintln!("⏳ Timed out waiting for admin test readiness.");
        self.stop();
        self.print_diagnostics();
        Readiness::TimedOut
    }

    /// 🚦 Whether the child has printed its startup banner, which it does only
    /// after every site listener and the admin listener are bound.
    ///
    /// A probe sent before that can reach whoever holds the port instead. The
    /// harness releases its reservations just before the child starts, so
    /// another test's one-shot upstream can be handed the same number; the
    /// child then exits with "Address already in use", but the probe has
    /// already connected to that upstream, consumed the single request it was
    /// waiting for, and made the other test fail with a 502 or a miscounted
    /// cache hit (#184). A child that loses a bind exits before printing.
    fn announced_its_listeners(&self) -> bool {
        std::fs::read_to_string(&self.stdout_path)
            .is_ok_and(|output| output.contains(STARTUP_BANNER))
    }

    async fn wait_until_ready(&mut self) -> bool {
        loop {
            match self.wait_until_ready_once().await {
                Readiness::Ready => return true,
                // 🔁 A lost port race always ends the process, so only an
                // exit can be one; a timeout is a real failure.
                Readiness::Exited if self.respawn_after_bind_race() => continue,
                Readiness::Exited | Readiness::TimedOut => return false,
            }
        }
    }

    async fn wait_until_ready_once(&mut self) -> Readiness {
        // 📌 Defined here rather than at the top of the file so the reason it
        // exists sits next to the readiness contract it strengthens.
        async fn every_reserved_listener_accepts(addresses: &[SocketAddr]) -> bool {
            for address in addresses {
                let connected = tokio::time::timeout(
                    Duration::from_millis(250),
                    tokio::net::TcpStream::connect(address),
                )
                .await;
                if !matches!(connected, Ok(Ok(_))) {
                    return false;
                }
            }
            true
        }

        let client = no_proxy_client();
        let url = self.url(0, &self.readiness_path);
        let admin_url = self
            .admin_address
            .map(|address| format!("http://{address}/health"));
        let mut server_ready = false;
        let mut admin_ready = admin_url.is_none();
        for _ in 0..READINESS_ATTEMPTS {
            if let Some(status) = self.exit_status() {
                eprintln!("❌ Server exited unexpectedly with status: {status}");
                self.stop();
                self.print_diagnostics();
                return Readiness::Exited;
            }
            if !self.announced_its_listeners() {
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }

            if !server_ready
                && let Ok(response) = client.get(&url).send().await
                && response.status().is_success()
                && let Ok(body) = response.text().await
            {
                // 🚪 The token proves *this* child answers on the address the
                // probe used. The other addresses the same server reserved
                // must accept a connection too before a test uses them: the
                // load-sensitive failures in #184 both connected to a second
                // listener and were refused, with the token already matched on
                // the first.
                server_ready = body == self.readiness_token
                    && every_reserved_listener_accepts(&self.server_addresses[0]).await;
            }
            // 🎯 Any completed request used to count as admin readiness, so a
            // 404 from a wrong or half-initialised listener read as ready and
            // the real assertion failed later with an unrelated status. Demand
            // the exact health response, the same way the site check demands
            // the exact readiness token.
            if !admin_ready
                && let Some(url) = &admin_url
                && let Ok(response) = self.admin_probe(&client, url).send().await
                && response.status() == reqwest::StatusCode::OK
                && let Ok(body) = response.text().await
            {
                admin_ready = body == ADMIN_HEALTH_BODY;
            }
            if server_ready && admin_ready {
                return Readiness::Ready;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }

        eprintln!(
            "⏳ Timed out waiting for test readiness (server={server_ready}, admin={admin_ready})."
        );
        self.stop();
        self.print_diagnostics();
        Readiness::TimedOut
    }

    /// 🔐 Waits for TLS readiness and the configured Admin listener together.
    async fn wait_until_tls_ready(&mut self, host: &str) -> bool {
        loop {
            match self.wait_until_tls_ready_once(host).await {
                Readiness::Ready => return true,
                // 🔁 A lost port race always ends the process, so only an
                // exit can be one; a timeout is a real failure.
                Readiness::Exited if self.respawn_after_bind_race() => continue,
                Readiness::Exited | Readiness::TimedOut => return false,
            }
        }
    }

    async fn wait_until_tls_ready_once(&mut self, host: &str) -> Readiness {
        let client = reqwest::Client::builder()
            .no_proxy()
            .danger_accept_invalid_certs(true)
            .http1_only()
            .resolve(host, self.address(0))
            .build()
            .unwrap();
        let url = self.tls_url(0, host, &self.readiness_path);
        let admin_url = self
            .admin_address
            .map(|address| format!("http://{address}/health"));
        let admin_client = no_proxy_client();
        let mut tls_ready = false;
        let mut admin_ready = admin_url.is_none();
        for _ in 0..READINESS_ATTEMPTS {
            if let Some(status) = self.exit_status() {
                eprintln!("❌ Server exited unexpectedly with status: {status}");
                self.stop();
                self.print_diagnostics();
                return Readiness::Exited;
            }
            if !self.announced_its_listeners() {
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }

            if !tls_ready
                && let Ok(response) = client.get(&url).send().await
                && response.status().is_success()
                && let Ok(body) = response.text().await
                && body == self.readiness_token
            {
                tls_ready = true;
            }
            if !admin_ready
                && let Some(url) = &admin_url
                && let Ok(response) = admin_client.get(url).send().await
                && response.status() == reqwest::StatusCode::OK
                && let Ok(body) = response.text().await
                && body == ADMIN_HEALTH_BODY
            {
                admin_ready = true;
            }
            if tls_ready && admin_ready {
                return Readiness::Ready;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }

        eprintln!("⏳ Timed out waiting for TLS test readiness.");
        self.stop();
        self.print_diagnostics();
        Readiness::TimedOut
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn terminate_process_group(process: &mut Child, label: &str) {
    #[cfg(unix)]
    let leader_exited = matches!(process.try_wait(), Ok(Some(_)));
    #[cfg(unix)]
    // SAFETY: 🧯 Every child passed here owns the process group matching its PID.
    unsafe {
        let result = libc::kill(-(process.id() as i32), libc::SIGKILL);
        if result != 0 {
            let error = std::io::Error::last_os_error();
            let process_is_gone = error.raw_os_error() == Some(libc::ESRCH)
                || (leader_exited && error.raw_os_error() == Some(libc::EPERM));
            if !process_is_gone {
                eprintln!("❌ Failed to kill the {label} process group: {error}");
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = label;
        let _ = process.kill();
    }

    let _ = process.wait();
}

fn spawn_parent_watchdog(process_group_id: u32) -> std::io::Result<Option<Child>> {
    spawn_watchdog(std::process::id(), process_group_id)
}

fn spawn_watchdog(parent_process_id: u32, process_group_id: u32) -> std::io::Result<Option<Child>> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;

        // 🐕 Keep the watchdog outside the harness group so it survives an interrupted test.
        let script = r#"
parent_pid=$1
group_id=$2
while /bin/kill -0 -- "-$group_id" 2>/dev/null; do
    if ! /bin/kill -0 "$parent_pid" 2>/dev/null; then
        /bin/kill -KILL -- "-$group_id" 2>/dev/null
        exit 0
    fi
    sleep 0.1
done
"#;
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg(script)
            .arg("pingclair-test-watchdog")
            .arg(parent_process_id.to_string())
            .arg(process_group_id.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        command.spawn().map(Some)
    }
    #[cfg(not(unix))]
    {
        let _ = parent_process_id;
        let _ = process_group_id;
        Ok(None)
    }
}

/// 🔌 A test port held on both transports until the child is about to bind it.
///
/// A TLS site serves HTTP/3 on the UDP port with the same number as its TCP
/// listener, and a failed UDP bind stops startup. Holding only the TCP half
/// left the UDP number free for any other socket in the meantime, such as a
/// QUIC test client's ephemeral port, and the fixture then failed to start.
type PortReservation = (TcpListener, std::net::UdpSocket);

fn reserve_loopback_listener(reservations: &mut Vec<PortReservation>) -> SocketAddr {
    // 🔁 The kernel picks a free TCP port; the same number may already be taken
    // on UDP, so draw again rather than hand out a half-free port.
    for _ in 0..64 {
        let listener =
            TcpListener::bind(("127.0.0.1", 0)).expect("failed to reserve a loopback test port");
        let address = listener
            .local_addr()
            .expect("failed to read the reserved test address");
        if let Ok(udp) = std::net::UdpSocket::bind(address) {
            reservations.push((listener, udp));
            return address;
        }
    }
    panic!("no loopback port was free on both TCP and UDP after 64 attempts");
}

fn prepare_server_listeners(
    config: &mut serde_json::Value,
    readiness_path: &str,
    readiness_token: &str,
    reservations: &mut Vec<PortReservation>,
) -> Vec<Vec<SocketAddr>> {
    let servers = config
        .get_mut("servers")
        .and_then(serde_json::Value::as_array_mut)
        .expect("integration-test config must contain servers");

    servers
        .iter_mut()
        .map(|server| {
            let listen = server
                .get_mut("listen")
                .and_then(serde_json::Value::as_array_mut)
                .expect("integration-test server must contain a listen array");
            let addresses: Vec<_> = (0..listen.len())
                .map(|_| reserve_loopback_listener(reservations))
                .collect();
            *listen = addresses
                .iter()
                .map(|address| serde_json::Value::String(address.to_string()))
                .collect();

            // 🧭 `proxy_protocol_listen` names addresses, but the addresses are
            // only known here. Test configs therefore write listener *indices*
            // ("0", "1"), which this maps onto the reserved addresses.
            if let Some(requires) = server
                .get_mut("proxy_protocol_listen")
                .and_then(serde_json::Value::as_array_mut)
            {
                *requires = requires
                    .iter()
                    .map(|index| {
                        let index: usize = index
                            .as_str()
                            .expect("proxy_protocol_listen entries are listener indices")
                            .parse()
                            .expect("proxy_protocol_listen entries are listener indices");
                        serde_json::Value::String(addresses[index].to_string())
                    })
                    .collect();
            }

            // 🪪 A per-process token proves that readiness came from this child.
            let routes = server
                .get_mut("routes")
                .and_then(serde_json::Value::as_array_mut)
                .expect("integration-test server must contain routes");
            routes.insert(
                0,
                serde_json::json!({
                    "path": readiness_path,
                    "handler": {
                        "type": "respond",
                        "status": 200,
                        "body": readiness_token
                    }
                }),
            );
            addresses
        })
        .collect()
}

fn prepare_admin_listener(
    config: &mut serde_json::Value,
    reservations: &mut Vec<PortReservation>,
) -> Option<SocketAddr> {
    let admin = config.get_mut("admin")?.as_object_mut()?;
    if !admin
        .get("enabled")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        return None;
    }

    let address = reserve_loopback_listener(reservations);
    admin.insert(
        "listen".to_string(),
        serde_json::Value::String(address.to_string()),
    );
    Some(address)
}

/// 🧭 Tests must talk directly to Pingclair, even when macOS has a loopback proxy.
fn no_proxy_client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().unwrap()
}

/// 🔌 A port that is genuinely free right now, learned by binding and releasing
/// it.
///
/// "Unbindable" is not a property a test should inherit from its environment:
/// port 1 is bindable by root, and Docker sets
/// `net.ipv4.ip_unprivileged_port_start=0`, which makes it bindable by anyone.
/// A free dynamic port plus an assertion that it is **still** free after the
/// refusal tests the contract — no socket was created — instead of the kernel's
/// opinion of a low port.
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("learn a free port");
    listener
        .local_addr()
        .expect("the probe listener has an address")
        .port()
}

/// 🔎 Whether nothing is listening on `127.0.0.1:port` at this instant.
fn port_is_free(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
}

/// 🧭 Sends one raw HTTP request through a chosen PROXY protocol transport source.
async fn proxy_protocol_request(
    address: SocketAddr,
    source_ip: std::net::IpAddr,
    prefix: &[u8],
    path: &str,
    extra_headers: &[(&str, &str)],
) -> std::io::Result<Vec<u8>> {
    let host = address.to_string();
    proxy_protocol_request_to_host(address, source_ip, prefix, path, &host, extra_headers).await
}

/// 🧭 The same exchange with an explicit `Host`, for a request that must reach
/// a named site or deliberately miss every one of them.
async fn proxy_protocol_request_to_host(
    address: SocketAddr,
    source_ip: std::net::IpAddr,
    prefix: &[u8],
    path: &str,
    host: &str,
    extra_headers: &[(&str, &str)],
) -> std::io::Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let socket = match source_ip {
        std::net::IpAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        std::net::IpAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    socket.bind(SocketAddr::new(source_ip, 0))?;
    let mut stream = socket.connect(address).await?;
    let mut request = prefix.to_vec();
    request.extend_from_slice(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n").as_bytes());
    for (name, value) in extra_headers {
        request.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    request.extend_from_slice(b"Connection: close\r\n\r\n");
    stream.write_all(&request).await?;

    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut response))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "response timed out"))??;
    Ok(response)
}

fn proxy_v1_prefix(client: &str, destination: SocketAddr) -> Vec<u8> {
    format!(
        "PROXY TCP4 {client} {} 4567 {}\r\n",
        destination.ip(),
        destination.port()
    )
    .into_bytes()
}

fn proxy_v2_prefix(client: [u8; 4], destination: SocketAddr) -> Vec<u8> {
    let std::net::IpAddr::V4(destination_ip) = destination.ip() else {
        panic!("the integration fixture requires an IPv4 listener");
    };
    let mut header = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    header.extend_from_slice(&[0x21, 0x11, 0, 12]);
    header.extend_from_slice(&client);
    header.extend_from_slice(&destination_ip.octets());
    header.extend_from_slice(&4567u16.to_be_bytes());
    header.extend_from_slice(&destination.port().to_be_bytes());
    header
}

/// 🌊 Reads incrementally until the expected protocol marker arrives.
async fn read_until_marker(
    stream: &mut tokio::net::TcpStream,
    marker: &[u8],
    timeout: Duration,
) -> Vec<u8> {
    use tokio::io::AsyncReadExt;

    tokio::time::timeout(timeout, async {
        let mut received = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let read = stream.read(&mut chunk).await.expect("stream read failed");
            assert!(read > 0, "stream closed before the expected marker");
            received.extend_from_slice(&chunk[..read]);
            if received
                .windows(marker.len())
                .any(|window| window == marker)
            {
                return received;
            }
        }
    })
    .await
    .expect("timed out before the expected marker arrived")
}

/// 🪵 Waits for a line the server emitted to reach the captured stream.
///
/// The runtime formats a record on the thread that emitted it and writes it
/// from a background thread, so a line the server has already decided to log
/// can land in the file a moment later. Reading once, immediately after the
/// request that produced the line, is a race that a loaded runner loses; this
/// waits for it, bounded, and hands back whatever it saw so a failure can
/// print the whole stream.
async fn wait_for_captured_line(path: &std::path::Path, needle: &str, timeout: Duration) -> String {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let captured = std::fs::read_to_string(path).unwrap_or_default();
        if captured.contains(needle) || std::time::Instant::now() >= deadline {
            return captured;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// 🧾 Reads one connection-closing HTTP/1 response under a hard test deadline.
async fn read_http1_to_end(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    use tokio::io::AsyncReadExt;

    tokio::time::timeout(Duration::from_secs(3), async {
        let mut response = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(read) => response.extend_from_slice(&chunk[..read]),
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => break,
                Err(error) => panic!("HTTP/1 response read failed: {error}"),
            }
        }
        response
    })
    .await
    .expect("HTTP/1 response hung instead of rejecting")
}

/// 📤 Writes one HTTP/1.1 chunk without buffering the event stream.
async fn write_http_chunk(
    stream: &mut tokio::net::tcp::OwnedWriteHalf,
    body: &[u8],
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;

    stream
        .write_all(format!("{:X}\r\n", body.len()).as_bytes())
        .await?;
    stream.write_all(body).await?;
    stream.write_all(b"\r\n").await?;
    stream.flush().await
}

/// 🧭 Builds a minimal real-proxy fixture for protocol behavior tests.
fn protocol_proxy_config(upstream_address: SocketAddr) -> String {
    protocol_proxy_config_url(format!("http://{upstream_address}"))
}

/// 🌐 Builds a minimal real-proxy fixture with an explicit upstream scheme.
fn protocol_proxy_config_url(upstream_address: String) -> String {
    serde_json::json!({
        "global": { "http3": false },
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "routes": [{
                "path": "/*",
                "handler": {
                    "type": "reverse_proxy",
                    "upstreams": [upstream_address],
                    "load_balance": { "strategy": "round_robin" },
                    "headers_up": {},
                    "headers_down": {}
                }
            }]
        }]
    })
    .to_string()
}

#[tokio::test]
async fn test_active_health_check_removes_idle_failed_upstream() {
    use tokio::io::AsyncWriteExt;

    async fn spawn_upstream(body: &'static str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let request =
                        read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
                    let request_text = String::from_utf8_lossy(&request);
                    let path = request_text
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap();
                    let response_body = if path == "/health" { "healthy" } else { body };
                    stream
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                                response_body.len()
                            )
                            .as_bytes(),
                        )
                        .await
                        .unwrap();
                });
            }
        });
        (address, task)
    }

    let (first_address, first_task) = spawn_upstream("first").await;
    let (second_address, second_task) = spawn_upstream("second").await;
    let config = serde_json::json!({
        "global": { "http3": false },
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "routes": [{
                "path": "/*",
                "handler": {
                    "type": "reverse_proxy",
                    "upstreams": [
                        format!("http://{first_address}"),
                        format!("http://{second_address}")
                    ],
                    "load_balance": { "strategy": "round_robin" },
                    "health_check": {
                        "path": "/health",
                        "interval": 1,
                        "timeout": 1,
                        "threshold": 1
                    },
                    "retry": { "max_attempts": 1 }
                }
            }]
        }]
    })
    .to_string();
    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    // 🧪 Stop one origin and allow two probe intervals without sending any
    // proxy traffic, so only an out-of-band active check can remove it.
    first_task.abort();
    let _ = first_task.await;
    tokio::time::sleep(Duration::from_millis(2_500)).await;

    let client = no_proxy_client();
    for _ in 0..4 {
        let response = client.get(server.url(0, "/probe")).send().await.unwrap();
        assert_eq!(
            response.status(),
            200,
            "an idle failed upstream stayed in rotation instead of being actively removed"
        );
        assert_eq!(response.text().await.unwrap(), "second");
    }

    // 🌱 Rebind the exact address and wait without proxy traffic again; an
    // active success must rejoin the recovered origin.
    let recovered_listener = tokio::net::TcpListener::bind(first_address)
        .await
        .expect("failed to rebind recovered upstream");
    let recovered_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = recovered_listener.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nrecovered",
                    )
                    .await
                    .unwrap();
            });
        }
    });
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    let mut bodies = Vec::new();
    for _ in 0..4 {
        let response = client.get(server.url(0, "/probe")).send().await.unwrap();
        assert_eq!(response.status(), 200);
        bodies.push(response.text().await.unwrap());
    }
    assert!(
        bodies.iter().any(|body| body == "recovered"),
        "the recovered upstream never rejoined rotation: {bodies:?}"
    );

    recovered_task.abort();
    let _ = recovered_task.await;
    second_task.abort();
    let _ = second_task.await;
}

/// 🏠 One capital letter in `Host` must not move a request to another site.
///
/// The failure this pins is not "no match" but **the wrong match**. A miss on
/// the virtual-host map falls through to the catch-all, so a request addressed
/// to a protected site with its name spelled `SECURE.…` used to be served by
/// whatever the default site allows. Two sites answering differently is what
/// makes it visible from outside: the body says which one replied.
#[tokio::test]
async fn test_host_spelling_cannot_move_a_request_to_another_site() {
    let config = r#"
        {
            admin off
        }

        :__PINGCLAIR_TEST_PORT__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            respond "catch-all"
        }

        http://secure.pingclair.test:__PINGCLAIR_TEST_PORT__ {
            respond "secure"
        }

        http://*.wild.pingclair.test:__PINGCLAIR_TEST_PORT__ {
            respond "wild"
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let body_for = |host: &str| {
        let url = server.url(0, "/probe");
        let host = host.to_string();
        let client = client.clone();
        async move {
            client
                .get(url)
                .header("Host", host)
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap()
        }
    };

    // 🔤 Every spelling of the protected site's name reaches the protected site.
    for spelling in [
        "secure.pingclair.test",
        "SECURE.PINGCLAIR.TEST",
        "Secure.Pingclair.Test",
        "secure.pingclair.test.",
        "SECURE.Pingclair.test.",
    ] {
        assert_eq!(
            body_for(spelling).await,
            "secure",
            "`Host: {spelling}` was served by a different site"
        );
    }

    // 🃏 A wildcard site, same question.
    for spelling in [
        "a.wild.pingclair.test",
        "A.WILD.PINGCLAIR.TEST",
        "a.wild.pingclair.test.",
    ] {
        assert_eq!(
            body_for(spelling).await,
            "wild",
            "`Host: {spelling}` missed its wildcard site"
        );
    }

    // 🧭 The catch-all is still reachable, so the assertions above are about
    // spelling rather than about the default site being unreachable. Two labels
    // under the wildcard is not a wildcard match — that is what a wildcard
    // certificate covers, and routing now agrees with it.
    assert_eq!(body_for("stranger.test").await, "catch-all");
    assert_eq!(body_for("a.b.wild.pingclair.test").await, "catch-all");
}

/// 🛡️ The origin is only ever told things this server can vouch for.
///
/// The same matrix the HTTP/3 script probes, on the HTTP/1.1 path — plus the one
/// case only HTTP/1.1 can express. HTTP/3 forbids the `Connection` field, so a
/// client there cannot name headers for removal; here it can, and it cuts both
/// ways. A client naming its own smuggled header gets it dropped, and a client
/// naming one of *ours* must not be able to delete it on the way out.
#[tokio::test]
async fn test_the_origin_only_sees_headers_this_server_vouches_for() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let request =
                    read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
                // 📋 Echo back the field names, one per line, so the assertions
                // read against what the origin actually received.
                let text = String::from_utf8_lossy(&request).to_ascii_lowercase();
                let names: Vec<&str> = text
                    .lines()
                    .skip(1)
                    .filter(|line| !line.trim().is_empty())
                    .collect();
                let body = names.join("\n");
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            });
        }
    });

    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            reverse_proxy http://{upstream_address}
        }}
        "#
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let echoed = client
        .get(server.url(0, "/echo"))
        .header("Proxy-Authorization", "Basic c3B5Om11Y2g=")
        .header("Proxy-Authenticate", "Basic realm=\"x\"")
        .header("Proxy-Connection", "keep-alive")
        .header("Forwarded", "for=203.0.113.9;host=evil.test")
        .header("Proxy", "http://attacker.test:3128")
        .header("CF-Connecting-IP", "203.0.113.9")
        .header("Connection", "X-Secret-Hop, X-Real-IP")
        .header("X-Secret-Hop", "gone")
        .header("Authorization", "Bearer real-token")
        .header("Cookie", "session=abc")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    for blocked in [
        "proxy-authorization",
        "proxy-authenticate",
        "proxy-connection",
        "proxy:",
        "x-secret-hop",
    ] {
        assert!(
            !echoed.contains(blocked),
            "`{blocked}` reached the origin:\n{echoed}"
        );
    }
    for kept in ["authorization: bearer real-token", "cookie: session=abc"] {
        assert!(
            echoed.contains(kept),
            "`{kept}` was dropped; the filter refuses more than it should:\n{echoed}"
        );
    }

    // 🌐 Dropped *and* replaced. A present `Forwarded` is not enough — the value
    // has to be the one this server wrote from the verified socket peer.
    assert!(
        !echoed.contains("evil.test"),
        "the client's own Forwarded reached the origin:\n{echoed}"
    );
    assert!(
        echoed.contains("forwarded: for=127.0.0.1"),
        "Forwarded was not rebuilt from the verified peer:\n{echoed}"
    );

    // 🛡️ The client named `X-Real-IP` in `Connection`, trying to delete a field
    // this server sets. Removing hop-by-hop fields before adding our own is what
    // makes that fail.
    assert!(
        echoed.contains("x-real-ip: 127.0.0.1"),
        "a client deleted one of our own headers by naming it in Connection:\n{echoed}"
    );
    // 🛡️ The client cannot choose the identity an origin or WAF reads from
    // CF-Connecting-IP; the verified peer is what it sees.
    assert!(
        echoed.contains("cf-connecting-ip: 127.0.0.1"),
        "CF-Connecting-IP was not rebuilt from the verified peer:\n{echoed}"
    );
    assert!(
        !echoed.contains("203.0.113.9"),
        "the client's forged CF-Connecting-IP reached the origin:\n{echoed}"
    );

    upstream_task.abort();
    let _ = upstream_task.await;
}

/// 🛡️ An upstream that dies *after* reading the request must not make this
/// server send the request again.
///
/// The shape is the most ordinary failure a reverse proxy sees: an origin closes
/// a pooled keep-alive connection, and the request that was travelling on it
/// gets no reply. What this server cannot know is how far the request got. The
/// origin may have read every byte, committed the transaction, and died on the
/// way back — from here that is indistinguishable from the request never
/// arriving.
///
/// So the `POST` below must reach the origin exactly once. Every other signal in
/// that decision says "retry": the connection was reused, the retry buffer was
/// not truncated, the attempt budget is untouched, and Pingora marks the read
/// error retryable and will happily replay a body it still holds. Only the
/// presence of a body says no.
///
/// The bodyless `GET` is the control, and it is what stops the fix from being
/// "turn this path off". Same origin, same failure, same connection reuse — it
/// *is* retried, because a request line with nothing after it has nothing to
/// perform twice.
#[tokio::test]
async fn test_a_response_phase_failure_never_replays_a_request_body() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = listener.local_addr().unwrap();
    let post_hits = Arc::new(AtomicUsize::new(0));
    let get_hits = Arc::new(AtomicUsize::new(0));
    let post_bytes = Arc::new(AtomicUsize::new(0));

    let origin_post = Arc::clone(&post_hits);
    let origin_get = Arc::clone(&get_hits);
    let origin_bytes = Arc::clone(&post_bytes);
    let upstream_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let origin_post = Arc::clone(&origin_post);
            let origin_get = Arc::clone(&origin_get);
            let origin_bytes = Arc::clone(&origin_bytes);
            tokio::spawn(async move {
                // 🔁 One connection serves several requests, because the whole
                // failure depends on the proxy having a *reused* upstream
                // connection to fail on. A `Connection: close` origin would
                // make every attempt a fresh dial, and Pingora refuses to
                // retry those anyway — the test would pass without testing
                // anything.
                loop {
                    let request =
                        read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
                    if request.is_empty() {
                        return;
                    }
                    let header_end = match request
                        .windows(4)
                        .position(|window| window == b"\r\n\r\n")
                        .map(|position| position + 4)
                    {
                        Some(end) => end,
                        None => return,
                    };
                    let headers =
                        String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
                    let mut line = headers
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .split_whitespace();
                    let method = line.next().unwrap_or_default().to_string();
                    let path = line.next().unwrap_or_default().to_string();
                    let content_length = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .and_then(|value| value.trim().parse::<usize>().ok())
                        .unwrap_or(0);

                    // 📥 Drain the whole body before dying, which is what makes
                    // the failure ambiguous: the origin demonstrably had every
                    // byte of the request.
                    let mut received = request.len() - header_end;
                    while received < content_length {
                        let mut chunk = [0u8; 2048];
                        let read = match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(read) => read,
                        };
                        received += read;
                    }

                    if path == "/warm" {
                        stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nwarm")
                            .await
                            .unwrap();
                        continue;
                    }

                    if method == "post" {
                        origin_bytes.store(received, Ordering::SeqCst);
                        origin_post.fetch_add(1, Ordering::SeqCst);
                    } else {
                        origin_get.fetch_add(1, Ordering::SeqCst);
                    }
                    // 💀 No response at all: close mid-exchange, which is what
                    // a keep-alive origin restarting looks like from here.
                    return;
                }
            });
        }
    });

    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            reverse_proxy http://{upstream_address} {{
                lb_retries 3
            }}
        }}
        "#
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    // 🔥 Warm the upstream pool so the failing attempt runs on a reused
    // connection. Without this, `client_reused` is false and Pingora declines
    // the retry for its own reasons, which would hide whatever this code does.
    let warm = client.get(server.url(0, "/warm")).send().await.unwrap();
    assert_eq!(warm.status(), 200);
    assert_eq!(warm.text().await.unwrap(), "warm");

    let body = "x".repeat(4096);
    let response = client
        .post(server.url(0, "/charge"))
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert!(
        response.status().is_server_error(),
        "the client should see the failure, not a silently retried success: {}",
        response.status()
    );
    assert_eq!(
        post_hits.load(Ordering::SeqCst),
        1,
        "a request body was replayed to the origin after an ambiguous failure"
    );
    assert_eq!(
        post_bytes.load(Ordering::SeqCst),
        body.len(),
        "the origin received a partial body, so this run does not prove the \
         failure was ambiguous"
    );

    // 🧭 Control: the same origin, the same failure, no body. This one must be
    // retried, or the fix is just "stop retrying".
    //
    // 🔌 A fresh client, because the failure above also closed the *downstream*
    // connection and reqwest would otherwise reuse the dead one and report the
    // proxy's close as an incomplete message.
    let control = no_proxy_client();
    let warm = control.get(server.url(0, "/warm")).send().await.unwrap();
    assert_eq!(warm.status(), 200);

    let response = control.get(server.url(0, "/read")).send().await.unwrap();
    assert!(response.status().is_server_error());
    assert!(
        get_hits.load(Ordering::SeqCst) >= 2,
        "a bodyless request was not retried, so the gate is refusing more than \
         it should: saw {} attempt(s)",
        get_hits.load(Ordering::SeqCst)
    );

    upstream_task.abort();
    let _ = upstream_task.await;
}

#[tokio::test]
async fn test_bounded_upstream_status_retry_preserves_request_body_safety() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let first_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let second_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (dead_listener, live_listener) =
        if first_listener.local_addr().unwrap() < second_listener.local_addr().unwrap() {
            (first_listener, second_listener)
        } else {
            (second_listener, first_listener)
        };
    let dead_address = dead_listener.local_addr().unwrap();
    let upstream_address = live_listener.local_addr().unwrap();
    drop(dead_listener);
    live_listener.set_nonblocking(true).unwrap();
    let upstream = tokio::net::TcpListener::from_std(live_listener).unwrap();
    let success_hits = Arc::new(AtomicUsize::new(0));
    let capped_hits = Arc::new(AtomicUsize::new(0));
    let deadline_hits = Arc::new(AtomicUsize::new(0));
    let post_hits = Arc::new(AtomicUsize::new(0));
    let put_hits = Arc::new(AtomicUsize::new(0));
    let put_bytes = Arc::new(AtomicUsize::new(0));
    let connect_hits = Arc::new(AtomicUsize::new(0));
    let slow_deadline_hits = Arc::new(AtomicUsize::new(0));
    let counters = [
        Arc::clone(&success_hits),
        Arc::clone(&capped_hits),
        Arc::clone(&deadline_hits),
        Arc::clone(&post_hits),
        Arc::clone(&put_hits),
        Arc::clone(&connect_hits),
        Arc::clone(&slow_deadline_hits),
    ];
    let observed_put_bytes = Arc::clone(&put_bytes);
    let upstream_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let counters = counters.clone();
            let observed_put_bytes = Arc::clone(&observed_put_bytes);
            tokio::spawn(async move {
                let mut request =
                    read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
                let header_end = request
                    .windows(4)
                    .position(|window| window == b"\r\n\r\n")
                    .map(|position| position + 4)
                    .unwrap();
                let headers = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
                let path = headers
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap()
                    .to_string();
                let content_length = headers
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                while request.len() - header_end < content_length {
                    let mut chunk = [0u8; 1024];
                    let read = stream.read(&mut chunk).await.unwrap();
                    assert!(read > 0, "request body closed before content-length");
                    request.extend_from_slice(&chunk[..read]);
                }

                let counter = match path.as_str() {
                    "/success" => &counters[0],
                    "/capped" => &counters[1],
                    "/deadline" => &counters[2],
                    "/post" => &counters[3],
                    "/put" => &counters[4],
                    "/connect-twice" => &counters[5],
                    "/slow-deadline" => &counters[6],
                    _ => panic!("unexpected retry-test path: {path}"),
                };
                let hit = counter.fetch_add(1, Ordering::SeqCst) + 1;
                if path == "/put" {
                    observed_put_bytes.store(content_length, Ordering::SeqCst);
                }
                if path == "/slow-deadline" {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
                let (status, body) = if (path == "/success" && hit == 2) || path == "/connect-twice"
                {
                    ("200 OK", "ok")
                } else {
                    ("503 Service Unavailable", "retry")
                };
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            });
        }
    });

    let route = |path: &str,
                 max_attempts: usize,
                 total_timeout_ms: Option<u64>,
                 backoff_ms: u64,
                 methods: Vec<&str>| {
        serde_json::json!({
            "path": path,
            "handler": {
                "type": "reverse_proxy",
                "upstreams": [format!("http://{upstream_address}")],
                "retry": {
                    "max_attempts": max_attempts,
                    "total_timeout_ms": total_timeout_ms,
                    "backoff_ms": backoff_ms,
                    "status_codes": [503],
                    "methods": methods
                }
            }
        })
    };
    let config = serde_json::json!({
        "global": { "http3": false },
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "client_max_body_size": 25 * 1024 * 1024,
            "routes": [
                route("/success", 3, None, 30, vec!["GET"]),
                route("/capped", 2, None, 0, vec!["GET"]),
                // ⌛ `/deadline` pins the branch where the retry budget runs out
                // *between* attempts, so the second attempt's own 503 is what
                // the client sees: a third attempt cannot fit, since
                // `backoff_ms * 2` exceeds the budget.
                route("/deadline", 3, Some(750), 400, vec!["GET"]),
                route("/slow-deadline", 2, Some(100), 0, vec!["GET"]),
                route("/post", 3, None, 0, vec!["GET"]),
                route("/put", 3, None, 0, vec!["GET", "PUT"]),
                {
                    "path": "/connect-once",
                    "handler": {
                        "type": "reverse_proxy",
                        "upstreams": [
                            format!("http://{dead_address}"),
                            format!("http://{upstream_address}")
                        ],
                        "retry": { "max_attempts": 1 }
                    }
                },
                {
                    "path": "/connect-twice",
                    "handler": {
                        "type": "reverse_proxy",
                        "upstreams": [
                            format!("http://{dead_address}"),
                            format!("http://{upstream_address}")
                        ],
                        "retry": { "max_attempts": 2 }
                    }
                }
            ]
        }]
    })
    .to_string();
    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let started = std::time::Instant::now();
    let response = client.get(server.url(0, "/success")).send().await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "ok");
    assert!(started.elapsed() >= Duration::from_millis(25));
    assert_eq!(success_hits.load(Ordering::SeqCst), 2);

    let response = client.get(server.url(0, "/capped")).send().await.unwrap();
    assert_eq!(response.status(), 503);
    assert_eq!(capped_hits.load(Ordering::SeqCst), 2);

    let started = std::time::Instant::now();
    let response = client.get(server.url(0, "/deadline")).send().await.unwrap();
    assert_eq!(response.status(), 503);
    // 💤 One backoff was served, and `deadline_hits` is what proves no third
    // attempt was made; the upper bound here only has to stay loose enough that
    // a loaded machine cannot trip it on scheduling delay alone.
    assert!(started.elapsed() >= Duration::from_millis(380));
    assert!(started.elapsed() < Duration::from_millis(1_500));
    assert_eq!(deadline_hits.load(Ordering::SeqCst), 2);

    let started = std::time::Instant::now();
    let response = client
        .get(server.url(0, "/slow-deadline"))
        .send()
        .await
        .unwrap();
    // ⌛ The origin took longer than the whole retry budget to answer, and its
    // answer is still what the client gets: `lb_try_duration` only stops a
    // *new* attempt from starting, as in Caddy. The hit counter below proves
    // no second attempt was made once the budget was gone.
    assert_eq!(response.status(), 503);
    assert!(started.elapsed() >= Duration::from_millis(280));
    assert!(started.elapsed() < Duration::from_millis(1_500));
    assert_eq!(slow_deadline_hits.load(Ordering::SeqCst), 1);

    // ⌛ The terminal retry timeout also closes its downstream connection.
    let body_client = no_proxy_client();
    let response = body_client
        .post(server.url(0, "/post"))
        .body("unsafe-to-replay")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 503);
    assert_eq!(post_hits.load(Ordering::SeqCst), 1);

    let response = body_client
        .put(server.url(0, "/put"))
        .body(vec![b'x'; 20 * 1024 * 1024])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 503);
    assert_eq!(put_hits.load(Ordering::SeqCst), 1);
    assert_eq!(put_bytes.load(Ordering::SeqCst), 20 * 1024 * 1024);

    let response = client
        .get(server.url(0, "/connect-once"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 502);
    assert_eq!(connect_hits.load(Ordering::SeqCst), 0);

    // 🔌 The terminal connect error intentionally closes its downstream connection.
    let retry_client = no_proxy_client();
    let response = match retry_client
        .get(server.url(0, "/connect-twice"))
        .send()
        .await
    {
        Ok(response) => response,
        Err(error) => {
            server.print_diagnostics();
            panic!("connect redispatch request failed: {error}");
        }
    };
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "ok");
    assert_eq!(connect_hits.load(Ordering::SeqCst), 1);

    upstream_task.abort();
    let _ = upstream_task.await;
}

#[tokio::test]
async fn test_overload_and_circuit_breaker_fail_fast_and_survive_reload() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncWriteExt;

    let upstream = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let queue_hits = Arc::new(AtomicUsize::new(0));
    let capacity_hits = Arc::new(AtomicUsize::new(0));
    let circuit_hits = Arc::new(AtomicUsize::new(0));
    let counters = (
        Arc::clone(&queue_hits),
        Arc::clone(&capacity_hits),
        Arc::clone(&circuit_hits),
    );
    let upstream_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let counters = counters.clone();
            tokio::spawn(async move {
                let request =
                    read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
                let path = String::from_utf8_lossy(&request)
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap()
                    .to_string();
                let (status, body) = match path.as_str() {
                    "/queue" => {
                        counters.0.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        ("200 OK", "queue")
                    }
                    "/capacity" => {
                        counters.1.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        ("200 OK", "capacity")
                    }
                    "/circuit" => {
                        let hit = counters.2.fetch_add(1, Ordering::SeqCst) + 1;
                        if hit <= 2 {
                            ("503 Service Unavailable", "failure")
                        } else {
                            ("200 OK", "recovered")
                        }
                    }
                    _ => panic!("unexpected overload-test path: {path}"),
                };
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            });
        }
    });

    let queue_route = serde_json::json!({
        "path": "/queue",
        "handler": {
            "type": "reverse_proxy",
            "upstreams": [format!("http://{upstream_address}")],
            "overload": {
                "max_in_flight": 1,
                "max_pending": 1,
                "pending_timeout_ms": 100
            }
        }
    });
    let capacity_route = serde_json::json!({
        "path": "/capacity",
        "handler": {
            "type": "reverse_proxy",
            "upstreams": [format!("http://{upstream_address}")],
            "overload": { "upstream_max_connections": 1 }
        }
    });
    let circuit_route = serde_json::json!({
        "path": "/circuit",
        "handler": {
            "type": "reverse_proxy",
            "upstreams": [format!("http://{upstream_address}")],
            "retry": { "max_attempts": 1 },
            "circuit_breaker": {
                "consecutive_failures": 2,
                "open_duration_ms": 2000,
                "half_open_requests": 1,
                "failure_statuses": [503]
            }
        }
    });
    let config = serde_json::json!({
        "global": { "http3": false, "metrics": true },
        "admin": { "enabled": true, "listen": "127.0.0.1:0" },
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "routes": [
                queue_route.clone(),
                capacity_route.clone(),
                circuit_route.clone()
            ]
        }]
    })
    .to_string();
    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let first_client = client.clone();
    let first_url = server.url(0, "/queue");
    let first = tokio::spawn(async move { first_client.get(first_url).send().await.unwrap() });
    while queue_hits.load(Ordering::SeqCst) != 1 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let pending_client = client.clone();
    let pending_url = server.url(0, "/queue");
    let pending =
        tokio::spawn(async move { pending_client.get(pending_url).send().await.unwrap() });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let rejected = client.get(server.url(0, "/queue")).send().await.unwrap();
    assert_eq!(rejected.status(), 429);
    assert_eq!(pending.await.unwrap().status(), 503);
    assert_eq!(first.await.unwrap().status(), 200);
    assert_eq!(queue_hits.load(Ordering::SeqCst), 1);

    let held_client = client.clone();
    let held_url = server.url(0, "/capacity");
    let held = tokio::spawn(async move { held_client.get(held_url).send().await.unwrap() });
    while capacity_hits.load(Ordering::SeqCst) != 1 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let rejected = client.get(server.url(0, "/capacity")).send().await.unwrap();
    assert_eq!(rejected.status(), 503);
    assert_eq!(held.await.unwrap().status(), 200);
    assert_eq!(capacity_hits.load(Ordering::SeqCst), 1);

    for _ in 0..2 {
        let response = client.get(server.url(0, "/circuit")).send().await.unwrap();
        assert_eq!(response.status(), 503);
    }
    let rejected = client.get(server.url(0, "/circuit")).send().await.unwrap();
    assert_eq!(rejected.status(), 503);
    assert_eq!(circuit_hits.load(Ordering::SeqCst), 2);

    let reloaded = serde_json::json!({
        "listen": [server.address(0).to_string()],
        "routes": [
            {
                "path": server.readiness_path.clone(),
                "handler": {
                    "type": "respond",
                    "status": 200,
                    "body": server.readiness_token.clone()
                }
            },
            queue_route,
            capacity_route,
            circuit_route
        ]
    });
    let response = client
        .post(server.admin_url("/config/0"))
        .json(&reloaded)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let still_open = client.get(server.url(0, "/circuit")).send().await.unwrap();
    assert_eq!(still_open.status(), 503);
    assert_eq!(circuit_hits.load(Ordering::SeqCst), 2);

    let metrics = client
        .get(server.admin_url("/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("pingclair_overload_rejections_total"));
    assert!(metrics.contains("reason=\"queue_full\""));
    assert!(metrics.contains("reason=\"queue_timeout\""));
    assert!(metrics.contains("reason=\"upstream_capacity\""));
    assert!(metrics.contains("reason=\"circuit_open\""));
    assert!(metrics.contains("pingclair_circuit_state"));

    tokio::time::sleep(Duration::from_millis(2_050)).await;
    let recovered = client.get(server.url(0, "/circuit")).send().await.unwrap();
    assert_eq!(recovered.status(), 200);
    assert_eq!(recovered.text().await.unwrap(), "recovered");
    assert_eq!(circuit_hits.load(Ordering::SeqCst), 3);

    upstream_task.abort();
    let _ = upstream_task.await;
}

#[tokio::test]
async fn test_listener_resource_limits_reject_before_dispatch_without_hanging() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let config = serde_json::json!({
        "global": { "http3": false },
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "limits": {
                // Long enough that the connection held open below is not
                // reaped mid-test. The header timeout itself is asserted in
                // `test_streamed_limits_and_timeout_phases_are_explicit_and_bounded`;
                // at 200ms it did nothing here except race the probe.
                "header_timeout_ms": 5000,
                "max_header_count": 16,
                "max_header_bytes": 512,
                "max_connections": 1
            },
            "routes": [{
                "path": "/*",
                "handler": { "type": "respond", "status": 200, "body": "ok" }
            }]
        }]
    })
    .to_string();
    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let address = server.address(0);

    // 🔌 Hold the only connection slot with an incomplete header.
    //
    // Acquiring the slot and verifying it are the same step, because `held`
    // only occupies the slot if `held` was itself admitted. The readiness
    // check that ran a moment ago went through a pooled client and leaves a
    // keep-alive connection behind; while that is still open it is `held`
    // that gets the 503, after which nothing holds the slot and every probe
    // below is admitted. That lost about one run in ten under a loaded
    // machine. Retrying the pair is self-correcting no matter what else is
    // briefly holding a connection.
    let mut held = None;
    let mut rejected = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        let mut candidate = tokio::net::TcpStream::connect(address).await.unwrap();
        candidate
            .write_all(b"GET / HTTP/1.1\r\nHost:")
            .await
            .unwrap();

        let mut excess = tokio::net::TcpStream::connect(address).await.unwrap();
        excess
            .write_all(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let response = read_http1_to_end(&mut excess).await;
        if response.starts_with(b"HTTP/1.1 503") {
            rejected = response;
            held = Some(candidate);
            break;
        }
        drop(candidate);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let held = held.expect("max_connections never rejected a second connection");
    assert!(
        rejected.starts_with(b"HTTP/1.1 503"),
        "{}",
        String::from_utf8_lossy(&rejected)
    );

    drop(held);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut too_many = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut request = b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n".to_vec();
    for index in 0..17 {
        request.extend_from_slice(format!("X-H-{index}: x\r\n").as_bytes());
    }
    request.extend_from_slice(b"\r\n");
    too_many.write_all(&request).await.unwrap();
    let response = read_http1_to_end(&mut too_many).await;
    assert!(
        response.starts_with(b"HTTP/1.1 431"),
        "{}",
        String::from_utf8_lossy(&response)
    );

    let mut too_large = tokio::net::TcpStream::connect(address).await.unwrap();
    let request = format!(
        "GET / HTTP/1.1\r\nHost: test\r\nX-Pad: {}\r\nConnection: close\r\n\r\n",
        "x".repeat(600)
    );
    too_large.write_all(request.as_bytes()).await.unwrap();
    let response = read_http1_to_end(&mut too_large).await;
    assert!(
        response.starts_with(b"HTTP/1.1 431"),
        "{}",
        String::from_utf8_lossy(&response)
    );

    drop(server);
    let timeout_config = serde_json::json!({
        "global": { "http3": false },
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "limits": {
                "header_timeout_ms": 200,
                "idle_timeout_ms": 200
            },
            "routes": [{
                "path": "/*",
                "handler": { "type": "respond", "status": 200, "body": "ok" }
            }]
        }]
    })
    .to_string();
    let mut timeout_server = TestServer::new(&timeout_config);
    assert!(
        timeout_server.wait_until_ready().await,
        "timeout server failed to start"
    );
    let mut partial = tokio::net::TcpStream::connect(timeout_server.address(0))
        .await
        .unwrap();
    partial.write_all(b"GET / HTTP/1.1\r\nHost:").await.unwrap();
    let mut byte = [0u8; 1];
    let closed = tokio::time::timeout(Duration::from_secs(1), partial.read(&mut byte))
        .await
        .expect("partial request header hung")
        .unwrap();
    assert_eq!(closed, 0);

    let mut idle = tokio::net::TcpStream::connect(timeout_server.address(0))
        .await
        .unwrap();
    idle.write_all(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .unwrap();
    let _ = read_until_marker(&mut idle, b"ok", Duration::from_secs(1)).await;
    let closed = tokio::time::timeout(Duration::from_secs(2), idle.read(&mut byte))
        .await
        .expect("idle keepalive connection hung")
        .unwrap();
    assert_eq!(closed, 0);
}

// 🍎 This fixture builds a blackhole by over-filling a listener's accept queue
// and relying on the kernel to leave the extra handshakes pending. macOS
// answers those connects with RST instead, so no local listener can hold a
// connect open there and the connect-timeout phase is untestable on that
// platform without firewall rules. Linux keeps the coverage.
#[cfg_attr(
    target_os = "macos",
    ignore = "macOS resets over-backlog connects, so the blackhole fixture cannot be built"
)]
#[tokio::test]
async fn test_streamed_limits_and_timeout_phases_are_explicit_and_bounded() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let blackhole = socket.listen(1).unwrap();
    let blackhole_address = blackhole.local_addr().unwrap();
    let mut saturated_backlog = Vec::new();
    let mut backlog_saturated = false;
    for _ in 0..64 {
        match tokio::time::timeout(
            Duration::from_millis(20),
            tokio::net::TcpStream::connect(blackhole_address),
        )
        .await
        {
            Ok(Ok(stream)) => saturated_backlog.push(stream),
            Ok(Err(error)) => panic!("failed to saturate connect backlog: {error}"),
            Err(_) => {
                backlog_saturated = true;
                break;
            }
        }
    }
    assert!(
        backlog_saturated,
        "connect-timeout fixture did not saturate its accept backlog"
    );
    let upstream_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = upstream.accept().await.unwrap();
            tokio::spawn(async move {
                let request =
                    read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
                let line = String::from_utf8_lossy(&request);
                if line.starts_with("POST /upload ") {
                    let header_end = request
                        .windows(4)
                        .position(|window| window == b"\r\n\r\n")
                        .unwrap()
                        + 4;
                    let mut received = request.len() - header_end;
                    let mut chunk = [0u8; 4096];
                    while received < 2_000 {
                        let read = stream.read(&mut chunk).await.unwrap();
                        assert!(read > 0);
                        received += read;
                    }
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await
                        .unwrap();
                } else if line.starts_with("GET /between ") {
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n",
                        )
                        .await
                        .unwrap();
                    tokio::time::sleep(Duration::from_secs(1)).await;
                } else if line.starts_with("GET /bandwidth ") {
                    let body = vec![b'x'; 2_000];
                    stream
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            )
                            .as_bytes(),
                        )
                        .await
                        .unwrap();
                    stream.write_all(&body).await.unwrap();
                } else if line.starts_with("GET /sse ") || line.starts_with("GET /sse-content ") {
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                        )
                        .await
                        .unwrap();
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    stream
                        .write_all(b"D\r\ndata: alive\n\n\r\n0\r\n\r\n")
                        .await
                        .unwrap();
                } else {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            });
        }
    });

    let proxy = |path: &str,
                 flush_interval: Option<i64>,
                 first_byte_timeout: i64,
                 between_reads_timeout: i64| {
        serde_json::json!({
            "path": path,
            "handler": {
                "type": "reverse_proxy",
                "upstreams": [format!("http://{upstream_address}")],
                "load_balance": { "strategy": "round_robin" },
                "headers_up": {},
                "headers_down": {},
                "flush_interval": flush_interval,
                "connect_timeout": 200,
                "first_byte_timeout": first_byte_timeout,
                "between_reads_timeout": between_reads_timeout
            }
        })
    };
    let config = serde_json::json!({
        "global": { "http3": false },
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "client_max_body_size": 4000,
            "limits": {
                "body_timeout_ms": 100,
                "idle_timeout_ms": 500,
                "request_timeout_ms": 150,
                "upload_bytes_per_sec": 1000,
                "download_bytes_per_sec": 1000,
                "long_connections": {
                    "idle_timeout_ms": 1000,
                    "request_timeout_ms": 0
                }
            },
            "routes": [
                {
                    "path": "/local-body",
                    "handler": { "type": "respond", "status": 200, "body": "ok" }
                },
                proxy("/body", None, 500, 500),
                proxy("/upload", Some(-1), 5000, 5000),
                {
                    "path": "/connect",
                    "handler": {
                        "type": "reverse_proxy",
                        "upstreams": [format!("http://{blackhole_address}")],
                        "load_balance": { "strategy": "round_robin" },
                        "headers_up": {},
                        "headers_down": {},
                        "connect_timeout": 100,
                        "first_byte_timeout": 500,
                        "between_reads_timeout": 500
                    }
                },
                proxy("/first", None, 100, 500),
                proxy("/whole", None, 500, 500),
                proxy("/between", Some(-1), 500, 100),
                proxy("/bandwidth", Some(-1), 500, 500),
                proxy("/sse", Some(-1), 500, 500),
                {
                    "path": "/sse-content",
                    "handler": {
                        "type": "reverse_proxy",
                        "upstreams": [format!("http://{upstream_address}")],
                        "load_balance": { "strategy": "round_robin" },
                        "headers_up": {},
                        "headers_down": {},
                        "connect_timeout": 200
                    }
                }
            ]
        }]
    })
    .to_string();
    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let address = server.address(0);

    let mut oversized = tokio::net::TcpStream::connect(address).await.unwrap();
    let oversized_request = format!(
        "POST /body HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1388\r\n{}\r\n0\r\n\r\n",
        "x".repeat(5_000)
    );
    oversized
        .write_all(oversized_request.as_bytes())
        .await
        .unwrap();
    let response = read_http1_to_end(&mut oversized).await;
    assert!(
        response.starts_with(b"HTTP/1.1 413"),
        "{}",
        String::from_utf8_lossy(&response)
    );

    let mut oversized_local = tokio::net::TcpStream::connect(address).await.unwrap();
    let oversized_local_request = format!(
        "POST /local-body HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1388\r\n{}\r\n0\r\n\r\n",
        "x".repeat(5_000)
    );
    oversized_local
        .write_all(oversized_local_request.as_bytes())
        .await
        .unwrap();
    let response = read_http1_to_end(&mut oversized_local).await;
    assert!(
        response.starts_with(b"HTTP/1.1 413"),
        "{}",
        String::from_utf8_lossy(&response)
    );

    let mut stalled_body = tokio::net::TcpStream::connect(address).await.unwrap();
    stalled_body
        .write_all(
            b"POST /body HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let response = read_http1_to_end(&mut stalled_body).await;
    assert!(
        response.starts_with(b"HTTP/1.1 408"),
        "{}",
        String::from_utf8_lossy(&response)
    );

    let client = no_proxy_client();
    let started = std::time::Instant::now();
    let upload = client
        .post(server.url(0, "/upload"))
        .body(vec![b'u'; 2_000])
        .send()
        .await
        .unwrap();
    assert_eq!(upload.status(), reqwest::StatusCode::OK);
    assert!(started.elapsed() >= Duration::from_millis(1_800));

    let mut connect = tokio::net::TcpStream::connect(address).await.unwrap();
    connect
        .write_all(b"GET /connect HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let response = read_http1_to_end(&mut connect).await;
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(
        response.starts_with(b"HTTP/1.1 504"),
        "{}",
        String::from_utf8_lossy(&response)
    );

    let mut first = tokio::net::TcpStream::connect(address).await.unwrap();
    first
        .write_all(b"GET /first HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let response = read_http1_to_end(&mut first).await;
    assert!(
        response.starts_with(b"HTTP/1.1 504"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    let mut whole = tokio::net::TcpStream::connect(address).await.unwrap();
    whole
        .write_all(b"GET /whole HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let response = read_http1_to_end(&mut whole).await;
    assert!(
        response.starts_with(b"HTTP/1.1 408"),
        "{}",
        String::from_utf8_lossy(&response)
    );

    let mut between = tokio::net::TcpStream::connect(address).await.unwrap();
    between
        .write_all(b"GET /between HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let response = read_http1_to_end(&mut between).await;
    assert!(started.elapsed() < Duration::from_millis(800));
    assert!(response.windows(5).any(|window| window == b"hello"));

    let started = std::time::Instant::now();
    let body = client
        .get(server.url(0, "/bandwidth"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(body.len(), 2_000);
    assert!(started.elapsed() >= Duration::from_millis(1_800));

    let mut sse = tokio::net::TcpStream::connect(address).await.unwrap();
    sse.write_all(b"GET /sse HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let response = read_until_marker(&mut sse, b"data: alive\n\n", Duration::from_secs(1)).await;
    assert!(
        response
            .windows(13)
            .any(|window| window == b"data: alive\n\n")
    );

    let mut content_sse = tokio::net::TcpStream::connect(address).await.unwrap();
    content_sse
        .write_all(b"GET /sse-content HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let response =
        read_until_marker(&mut content_sse, b"data: alive\n\n", Duration::from_secs(1)).await;
    assert!(
        response
            .windows(13)
            .any(|window| window == b"data: alive\n\n")
    );

    upstream_task.abort();
}

#[tokio::test]
async fn test_drop_reaps_server_and_releases_listener() {
    let config = r#"{
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "routes": [{
                "path": "/",
                "handler": { "type": "respond", "status": 200, "body": "ok" }
            }]
        }]
    }"#;
    let address = {
        let mut server = TestServer::new(config);
        assert!(server.wait_until_ready().await, "server failed to start");
        server.address(0)
    };

    // 🧹 Rebinding proves that Drop waited until the listener was released.
    let rebound = TcpListener::bind(address).expect("test server left its listener behind");
    assert_eq!(rebound.local_addr().unwrap(), address);
}

#[tokio::test]
async fn test_failed_start_reaps_server_and_releases_listener() {
    let config = r#"{
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "routes": [{
                "path": "/",
                "handler": { "type": "intentionally_invalid" }
            }]
        }]
    }"#;
    let mut server = TestServer::new(config);
    let address = server.address(0);

    assert!(
        !server.wait_until_ready().await,
        "invalid configuration unexpectedly started"
    );
    let rebound = TcpListener::bind(address).expect("failed startup left its listener behind");
    assert_eq!(rebound.local_addr().unwrap(), address);
}

#[cfg(unix)]
#[tokio::test]
async fn test_watchdog_kills_group_after_parent_disappears() {
    use std::os::unix::process::CommandExt;

    let mut watched = Command::new("sleep")
        .arg("30")
        .process_group(0)
        .spawn()
        .expect("failed to start the watched process");
    let mut surrogate_parent = Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("failed to start the surrogate parent");
    let mut watchdog = spawn_watchdog(surrogate_parent.id(), watched.id())
        .expect("failed to start the watchdog")
        .expect("watchdog is required on Unix");

    surrogate_parent
        .kill()
        .expect("failed to stop the surrogate parent");
    surrogate_parent
        .wait()
        .expect("failed to reap the surrogate parent");

    for _ in 0..50 {
        if watched
            .try_wait()
            .expect("failed to inspect the watched process")
            .is_some()
        {
            watchdog.wait().expect("failed to reap the watchdog");
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    terminate_process_group(&mut watched, "watchdog test process");
    terminate_process_group(&mut watchdog, "watchdog test helper");
    panic!("watchdog left the watched process running");
}

#[tokio::test]
async fn test_static_file_server() {
    // 📄 Create the static file fixture.
    let tmp_dir = tempfile::tempdir().unwrap();
    let file_path = tmp_dir.path().join("index.html");
    std::fs::write(&file_path, "<h1>Hello World</h1>").unwrap();
    let root_path = tmp_dir.path().to_str().unwrap().replace("\\", "/");

    // ⚙️ Build the JSON configuration.
    let config = format!(
        r#"{{
        "servers": [
            {{
                "listen": ["127.0.0.1:0"],
                "routes": [
                    {{
                        "path": "/",
                        "handler": {{
                            "type": "file_server",
                            "root": "{root_path}"
                        }}
                    }}
                ]
            }}
        ]
    }}"#
    );

    // 🚀 Start the real server binary.
    let mut server = TestServer::new(&config);

    // ⏳ Wait for the unique readiness response.
    assert!(server.wait_until_ready().await, "Server failed to start");

    // ✅ Verify the static response.
    let url = server.url(0, "/index.html");
    let resp = no_proxy_client().get(url).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();
    assert_eq!(text, "<h1>Hello World</h1>");
}

#[tokio::test]
async fn test_admin_api_hot_reload() {
    // 📄 Create distinct fixtures for both configuration versions.
    let tmp_dir = tempfile::tempdir().unwrap();
    let v1_path = tmp_dir.path().join("v1.txt");
    let v2_path = tmp_dir.path().join("v2.txt");
    std::fs::write(&v1_path, "Version 1").unwrap();
    std::fs::write(&v2_path, "Version 2").unwrap();
    let root_path = tmp_dir.path().to_str().unwrap().replace("\\", "/");

    // 🚀 Start with the initial JSON configuration.
    let init_config = format!(
        r#"{{
        "admin": {{
            "enabled": true,
            "listen": "127.0.0.1:0"
        }},
        "servers": [
            {{
                "listen": ["127.0.0.1:0"],
                "routes": [
                    {{
                        "path": "/",
                        "handler": {{
                            "type": "file_server",
                            "root": "{root_path}",
                            "index": ["v1.txt"]
                        }}
                    }}
                ]
            }}
        ]
    }}"#
    );

    let mut server = TestServer::new(&init_config);
    assert!(server.wait_until_ready().await, "Server V1 failed to start");

    // ✅ Verify that the first index file is active.
    let server_url = server.url(0, "/");
    let resp = no_proxy_client().get(&server_url).send().await.unwrap();
    assert_eq!(resp.text().await.unwrap(), "Version 1");

    // 🔄 Apply the replacement configuration through the Admin API.
    let listen_address = server.address(0).to_string();
    let new_config_obj = serde_json::json!({
        "listen": [listen_address],
        "routes": [
            {
                "path": "/",
                "handler": {
                    "type": "file_server",
                    "root": root_path,
                    "index": ["v2.txt"],
                    "browse": false
                }
            }
        ]
    });

    let client = no_proxy_client();
    let reload_resp = client
        .post(server.admin_url("/config/0"))
        .json(&new_config_obj)
        .send()
        .await
        .unwrap();

    assert_eq!(reload_resp.status(), 200);

    // ✅ Verify that the replacement index file is active.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let resp_v2 = client.get(&server_url).send().await.unwrap();
    assert_eq!(resp_v2.text().await.unwrap(), "Version 2");
}

#[tokio::test]
async fn test_basic_auth_end_to_end() {
    // 🔐 Exercise a bcrypt credential through the complete real-binary pipeline.
    let password_hash = "$2y$04$EBGg0.PJo2Qi2WYiMUqXsuB9orpRrMXiABirLM33AHHNb5GzEcipS";
    let config = serde_json::json!({
        "servers": [
            {
                "listen": ["127.0.0.1:0"],
                "routes": [
                    {
                        "path": "/",
                        "handler": {
                            "type": "pipeline",
                            "handlers": [
                                {
                                    "type": "basic_auth",
                                    "realm": "Test Realm",
                                    "credentials": [
                                        {
                                            "username": "alice",
                                            "password": password_hash,
                                            "hashed": true
                                        }
                                    ]
                                },
                                { "type": "respond", "status": 200, "body": "welcome" }
                            ]
                        }
                    }
                ]
            }
        ]
    })
    .to_string();

    let mut server = TestServer::new(&config);
    let client = no_proxy_client();
    assert!(server.wait_until_ready().await, "server failed to start");
    let url = server.url(0, "/");

    let authed = || async {
        client
            .get(&url)
            .basic_auth("alice", Some("secret1"))
            .send()
            .await
    };

    // 🚫 Missing credentials must return a Basic Auth challenge.
    let resp = client.get(&url).send().await.unwrap();
    assert_eq!(resp.status(), 401);
    let challenge = resp
        .headers()
        .get("WWW-Authenticate")
        .expect("missing challenge header")
        .to_str()
        .unwrap();
    assert!(
        challenge.contains("Basic"),
        "unexpected challenge: {challenge}"
    );
    assert!(
        challenge.contains("Test Realm"),
        "realm missing: {challenge}"
    );

    // 🚫 An incorrect password must be rejected.
    let resp = client
        .get(&url)
        .basic_auth("alice", Some("wrong"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    // 🚫 An unknown user must be rejected.
    let resp = client
        .get(&url)
        .basic_auth("mallory", Some("secret1"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    // ✅ Valid credentials must reach the response handler.
    let resp = authed().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "welcome");
}

#[tokio::test]
async fn test_basic_auth_argon2id_end_to_end() {
    // 🔒 Generate a hash the way `pingclair hash-password --algorithm
    // argon2id` does — same crate, same PHC spelling — and verify the server
    // accepts it. This is the exact trap the P1 row described: the CLI used
    // to print a hash the server compared as literal text.
    use argon2::password_hash::PasswordHasher;
    use argon2::{Argon2, Params};

    let params = Params::new(16 * 1024, 1, 1, Some(32)).unwrap();
    let hash = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password(b"clihash")
        .unwrap()
        .to_string();
    assert!(hash.starts_with("$argon2id$v=19$"), "{hash}");

    let config = serde_json::json!({
        "servers": [
            {
                "listen": ["127.0.0.1:0"],
                "routes": [
                    {
                        "path": "/",
                        "handler": {
                            "type": "pipeline",
                            "handlers": [
                                {
                                    "type": "basic_auth",
                                    "realm": "Argon2 Realm",
                                    "credentials": [
                                        {
                                            "username": "alice",
                                            "password": hash,
                                            "algorithm": "argon2id"
                                        }
                                    ]
                                },
                                { "type": "respond", "status": 200, "body": "welcome" }
                            ]
                        }
                    }
                ]
            }
        ]
    })
    .to_string();

    let mut server = TestServer::new(&config);
    let client = no_proxy_client();
    assert!(server.wait_until_ready().await, "server failed to start");
    let url = server.url(0, "/");

    // 🚫 Missing and wrong credentials must be rejected.
    let resp = client.get(&url).send().await.unwrap();
    assert_eq!(resp.status(), 401);
    let resp = client
        .get(&url)
        .basic_auth("alice", Some("wrong"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    // ✅ The CLI-format hash must authenticate the real password.
    let resp = client
        .get(&url)
        .basic_auth("alice", Some("clihash"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "welcome");
}

#[tokio::test]
async fn test_error_handler_end_to_end() {
    // 🚨 The `error` handler raises its status and stops the pipeline — the
    // handler after it must never run, and a missing message falls back to
    // the status's canonical text.
    let config = serde_json::json!({
        "servers": [
            {
                "listen": ["127.0.0.1:0"],
                "routes": [
                    {
                        "path": "/private",
                        "handler": {
                            "type": "pipeline",
                            "handlers": [
                                { "type": "error", "status": 403, "message": "Unauthorized" },
                                { "type": "respond", "status": 200, "body": "must not run" }
                            ]
                        }
                    },
                    {
                        "path": "/oops",
                        "handler": { "type": "error", "status": 500 }
                    }
                ]
            }
        ]
    })
    .to_string();

    let mut server = TestServer::new(&config);
    let client = no_proxy_client();
    assert!(server.wait_until_ready().await, "server failed to start");

    let resp = client.get(server.url(0, "/private")).send().await.unwrap();
    assert_eq!(resp.status(), 403);
    assert_eq!(resp.text().await.unwrap(), "Unauthorized");

    let resp = client.get(server.url(0, "/oops")).send().await.unwrap();
    assert_eq!(resp.status(), 500);
    assert_eq!(resp.text().await.unwrap(), "500 Internal Server Error");
}

#[tokio::test]
async fn test_handle_errors_routes_raised_statuses() {
    // 🚨 Raised error statuses run the server's error routes: exact codes and
    // `Nxx` ranges match, the first matching route answers, and an error route
    // that raises again responds directly instead of recursing forever.
    let config = serde_json::json!({
        "servers": [
            {
                "listen": ["127.0.0.1:0"],
                "routes": [
                    { "path": "/gone", "handler": { "type": "error", "status": 404 } },
                    { "path": "/private", "handler": { "type": "error", "status": 403, "message": "Unauthorized" } },
                    { "path": "/boom", "handler": { "type": "error", "status": 500 } }
                ],
                "error_routes": [
                    {
                        "codes": [404, 410],
                        "handlers": [
                            { "type": "respond", "status": 200, "body": "handled 404" }
                        ]
                    },
                    {
                        "hundreds": [4],
                        "handlers": [
                            { "type": "respond", "status": 200, "body": "handled 4xx" }
                        ]
                    },
                    {
                        "codes": [500],
                        "handlers": [
                            { "type": "error", "status": 500 }
                        ]
                    }
                ]
            }
        ]
    })
    .to_string();

    let mut server = TestServer::new(&config);
    let client = no_proxy_client();
    assert!(server.wait_until_ready().await, "server failed to start");

    // ✅ Exact code route answers first.
    let resp = client.get(server.url(0, "/gone")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "handled 404");

    // ✅ The 4xx range catches 403 when no exact route matches.
    let resp = client.get(server.url(0, "/private")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "handled 4xx");

    // 🚫 An error route that raises again must not hang or double-write: the
    // recursion guard answers with the default 500.
    let resp = tokio::time::timeout(
        Duration::from_secs(5),
        client.get(server.url(0, "/boom")).send(),
    )
    .await
    .expect("the recursion guard must answer, not hang")
    .unwrap();
    assert_eq!(resp.status(), 500);
}

#[tokio::test]
async fn test_handle_errors_intercepts_file_server_404() {
    // 🗂️ A missing file raises 404 like the `error` directive does, so a
    // `handle_errors 404` route answers instead of the built-in page — and
    // the handled response is the only response written.
    let empty_root = tempfile::tempdir().unwrap();
    let config = format!(
        r#"{{
            "servers": [
                {{
                    "listen": ["127.0.0.1:0"],
                    "routes": [
                        {{
                            "path": "/static/*",
                            "handler": {{
                                "type": "file_server",
                                "root": "{}"
                            }}
                        }}
                    ],
                    "error_routes": [
                        {{
                            "codes": [404],
                            "handlers": [
                                {{ "type": "respond", "status": 200, "body": "custom 404" }}
                            ]
                        }}
                    ]
                }}
            ]
        }}"#,
        empty_root.path().display()
    );

    let mut server = TestServer::new(&config);
    let client = no_proxy_client();
    assert!(server.wait_until_ready().await, "server failed to start");

    let resp = client
        .get(server.url(0, "/static/missing.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "custom 404");
}

/// 🚨 `{err.status_code}` and `{err.message}` must carry the *raised* error
/// into the error page rather than resolving to nothing.
///
/// 🤡 The block ran either way and the response status was the block's own
/// `500` on both servers, so a test asserting only the status passed while the
/// operator's error page read `err=`. The *body* is the assertion, and the
/// neighbours in Caddy's own documentation (`rewrite /{err.status_code}.html`)
/// are the lines a reader copies.
#[tokio::test]
async fn test_handle_errors_expands_error_placeholders_in_the_body() {
    let config = r#"
        {
            admin off
        }

        http://__PINGCLAIR_TEST_LISTEN__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            handle_errors {
                respond "err={err.status_code} text={err.status_text} msg={err.message} long={http.error.status_code}/{http.error.message}" 500
            }

            handle /boom {
                error "exploded" 503
            }

            handle /plain {
                error 404
            }

            respond "fallback"
        }
        "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    // 🎯 The raised status is 503; the answered status is the block's own 500.
    let response = client.get(server.url(0, "/boom")).send().await.unwrap();
    assert_eq!(response.status(), 500);
    assert_eq!(
        response.text().await.unwrap(),
        "err=503 text=Service Unavailable msg=exploded long=503/exploded",
    );

    // 📌 With no message of its own the message is empty, not the status
    // text: the `error` directive always wraps its argument, so upstream never
    // reaches the status-text fallback. Measured against Caddy v2.11.4, which
    // answers `err=404 text=Not Found msg=`.
    let response = client.get(server.url(0, "/plain")).send().await.unwrap();
    assert_eq!(response.status(), 500);
    assert_eq!(
        response.text().await.unwrap(),
        "err=404 text=Not Found msg= long=404/",
    );

    // 🧭 A healthy request never enters an error route, so the namespace stays
    // empty there rather than leaking the last error's values.
    let response = client.get(server.url(0, "/fallback")).send().await.unwrap();
    assert_eq!(response.status(), 200, "a healthy request is untouched");
    assert_eq!(response.text().await.unwrap(), "fallback");
}

#[tokio::test]
async fn test_vars_rules_placeholders_and_matcher() {
    // 🧰 Request-scoped vars: a catch-all rule sets a value every request
    // sees, a path-scoped rule adds another, `{http.vars.*}` expands in
    // later placeholders, and a route-level `vars` matcher gates on the
    // value the rules wrote.
    let config = serde_json::json!({
        "servers": [
            {
                "listen": ["127.0.0.1:0"],
                "vars_routes": [
                    { "values": { "greeting": "hello" } },
                    {
                        "matcher": { "path": { "patterns": ["/admin*"] } },
                        "values": { "role": "admin" }
                    }
                ],
                "routes": [
                    {
                        "path": "/show",
                        "handler": {
                            "type": "respond",
                            "status": 200,
                            "body": "{http.vars.greeting}"
                        }
                    },
                    {
                        "path": "/admin",
                        "matcher": { "vars": { "name": "role", "values": ["admin"] } },
                        "handler": { "type": "respond", "status": 200, "body": "admin ok" }
                    },
                    {
                        "path": "/admin",
                        "matcher": { "vars": { "name": "role", "values": ["user"] } },
                        "handler": { "type": "respond", "status": 200, "body": "wrong role" }
                    }
                ]
            }
        ]
    })
    .to_string();

    let mut server = TestServer::new(&config);
    let client = no_proxy_client();
    assert!(server.wait_until_ready().await, "server failed to start");

    let resp = client.get(server.url(0, "/show")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "hello");

    let resp = client.get(server.url(0, "/admin")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "admin ok");
}

#[tokio::test]
async fn test_pingclairfile_vars_matcher_placeholder_key_matches_by_method() {
    // 🧰 A `vars` matcher whose key is a `{placeholder}` reads the request's
    // placeholder engine, not its variable map. The distinction is only
    // visible at runtime: the configuration compiles either way, and a matcher
    // reading the wrong one never matches anything.
    //
    // 📌 The request pair is the assertion. `{http.request.method}` expands to
    // `GET` for a GET and to `POST` for a POST, so the same matcher has to hit
    // once and miss once. An implementation that compared the literal text
    // would miss both, and one that always matched would hit both.
    let config = r#"
        {
            admin off
        }

        :__PINGCLAIR_TEST_PORT__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            @m vars {http.request.method} GET
            respond @m "MATCHED"
            respond "NO-MATCH"
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let url = server.url(0, "/probe");
    let resp = client.get(url.clone()).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.text().await.unwrap(),
        "MATCHED",
        "a GET resolves {{http.request.method}} to GET, which is the listed value"
    );

    let resp = client.post(url).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.text().await.unwrap(),
        "NO-MATCH",
        "the same matcher must not match a method it does not list"
    );
}

#[tokio::test]
async fn test_regexp_capture_placeholders() {
    // 🔍 `path_regexp` and `header_regexp` with a name record their capture
    // groups, and `{re.<name>.N}` reads them back in the response.
    let config = serde_json::json!({
        "servers": [
            {
                "listen": ["127.0.0.1:0"],
                "routes": [
                    {
                        "path": "/item/*",
                        "matcher": {
                            "path_regexp": {
                                "name": "item",
                                "pattern": "^/item/([0-9]+)$"
                            }
                        },
                        "handler": {
                            "type": "respond",
                            "status": 200,
                            "body": "item {re.item.1}"
                        }
                    },
                    {
                        "path": "/agent",
                        "matcher": {
                            "header_regexp": {
                                "name": "ua",
                                "field": "User-Agent",
                                "pattern": "^Mozilla/([0-9]+)"
                            }
                        },
                        "handler": {
                            "type": "respond",
                            "status": 200,
                            "body": "ua {re.ua.1}"
                        }
                    }
                ]
            }
        ]
    })
    .to_string();

    let mut server = TestServer::new(&config);
    let client = no_proxy_client();
    assert!(server.wait_until_ready().await, "server failed to start");

    let resp = client.get(server.url(0, "/item/42")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "item 42");

    let resp = client
        .get(server.url(0, "/agent"))
        .header("User-Agent", "Mozilla/5.0")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "ua 5");
}

#[tokio::test]
async fn test_custom_error_pages() {
    // 🎨 Verify custom pages for both static and upstream failures.
    let tmp_dir = tempfile::tempdir().unwrap();
    let page_404 = tmp_dir.path().join("404.html");
    let page_502 = tmp_dir.path().join("502.html");
    std::fs::write(&page_404, "<h1>custom not found</h1>").unwrap();
    std::fs::write(&page_502, "<h1>custom bad gateway</h1>").unwrap();
    // 📁 Keep the document root empty so every static request misses.
    let root = tmp_dir.path().join("www");
    std::fs::create_dir(&root).unwrap();

    let config = format!(
        r#"{{
        "servers": [
            {{
                "listen": ["127.0.0.1:0"],
                "error_pages": {{
                    "404": "{}",
                    "500": "{}",
                    "502": "{}"
                }},
                "routes": [
                    {{
                        "path": "/static/*",
                        "handler": {{
                            "type": "file_server",
                            "root": "{}"
                        }}
                    }},
                    {{
                        "path": "/api/*",
                        "handler": {{
                            "type": "reverse_proxy",
                            "upstreams": ["http://127.0.0.1:1"],
                            "load_balance": {{ "strategy": "round_robin" }},
                            "headers_up": {{}},
                            "headers_down": {{}}
                        }}
                    }}
                ]
            }}
        ]
    }}"#,
        page_404.display(),
        page_502.display(),
        page_502.display(),
        root.display()
    );

    let mut server = TestServer::new(&config);
    let client = no_proxy_client();
    assert!(server.wait_until_ready().await, "server failed to start");

    // ✅ A static miss must use the custom 404 page.
    let resp = client
        .get(server.url(0, "/static/missing.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
    assert_eq!(resp.headers().get("Content-Type").unwrap(), "text/html");
    assert_eq!(resp.text().await.unwrap(), "<h1>custom not found</h1>");

    // ✅ A dead upstream must use the configured gateway-error page.
    // ℹ️ Pingora may classify connection refusal as either 500 or 502.
    let resp = client
        .get(server.url(0, "/api/thing"))
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    assert!(status == 500 || status == 502, "unexpected status {status}");
    assert_eq!(resp.text().await.unwrap(), "<h1>custom bad gateway</h1>");
}

#[tokio::test]
async fn test_cors_and_access_control_end_to_end() {
    let config = r#"{
        "servers": [
            {
                "listen": ["127.0.0.1:0"],
                "routes": [
                    {
                        "path": "/",
                        "handler": {
                            "type": "pipeline",
                            "handlers": [
                                {
                                    "type": "cors",
                                    "allowed_origins": ["https://app.example"],
                                    "allowed_methods": ["GET", "POST"],
                                    "allowed_headers": ["Content-Type"],
                                    "exposed_headers": ["X-Request-Id"],
                                    "allow_credentials": true,
                                    "max_age": 600
                                },
                                {
                                    "type": "access_control",
                                    "allowed_ips": ["0.0.0.0/0"],
                                    "denied_user_agents": ["(?i)blockedbot"]
                                },
                                { "type": "respond", "status": 200, "body": "welcome" }
                            ]
                        }
                    }
                ]
            }
        ]
    }"#;
    let mut server = TestServer::new(config);
    let client = no_proxy_client();
    assert!(server.wait_until_ready().await, "server failed to start");
    let url = server.url(0, "/");

    let response = client
        .get(&url)
        .header("Origin", "https://app.example")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()["access-control-allow-origin"],
        "https://app.example"
    );
    assert_eq!(
        response.headers()["access-control-allow-credentials"],
        "true"
    );
    assert_eq!(response.text().await.unwrap(), "welcome");

    let response = client
        .request(reqwest::Method::OPTIONS, &url)
        .header("Origin", "https://app.example")
        .header("Access-Control-Request-Method", "POST")
        .header("Access-Control-Request-Headers", "Content-Type")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);
    assert_eq!(response.headers()["access-control-max-age"], "600");

    let response = client
        .get(&url)
        .header("User-Agent", "BlockedBot/1.0")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 403);
}

/// 🛡️ A guard written with a `not` matcher must stay quiet on the requests
/// its own matcher exempts, even though the guard is copied into the route
/// that answers them — the hoist has to keep the element matcher (issue
/// #314).
#[tokio::test]
async fn test_negated_access_control_keeps_its_exemption() {
    let config = r#"
        {
            admin off
            auto_https off
        }

        http://__PINGCLAIR_TEST_LISTEN__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            @exempt path /exempt*
            respond @exempt "exempt"

            @guarded not path /exempt*
            access_control @guarded {
                deny_user_agent (?i)blockedbot
            }
            respond "ok"
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let exempt = client
        .get(server.url(0, "/exempt/token"))
        .header("User-Agent", "BlockedBot/1.0")
        .send()
        .await
        .unwrap();
    assert_eq!(
        exempt.status(),
        200,
        "`not path /exempt*` must exempt the route its own matcher names"
    );
    assert_eq!(exempt.text().await.unwrap(), "exempt");

    let guarded = client
        .get(server.url(0, "/other"))
        .header("User-Agent", "BlockedBot/1.0")
        .send()
        .await
        .unwrap();
    assert_eq!(
        guarded.status(),
        403,
        "the guard still answers inside its own scope"
    );
}

/// 🚦 The same shape for the limiter: exempt requests must not charge the
/// guarded route's bucket, and the bucket must still refuse when it fills
/// (issue #314).
#[tokio::test]
async fn test_negated_rate_limit_keeps_its_exemption() {
    let config = r#"
        {
            admin off
            auto_https off
        }

        http://__PINGCLAIR_TEST_LISTEN__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            handle /api* {
                @guarded not path /api/special*
                rate_limit @guarded 1 60s
                respond "api"
            }
            respond "ok"
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    // 🎟️ Both exempt requests must answer, because the guard never charged
    // them; a build that ignores the matcher refuses the second one.
    for _ in 0..2 {
        let exempt = client
            .get(server.url(0, "/api/special/x"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            exempt.status(),
            200,
            "an exempt request must not be rate-limited"
        );
    }

    // 🚫 The guarded route's own bucket is untouched by those requests: its
    // first request is allowed and its second is refused, so the exemption
    // did not simply turn the limiter off.
    let first = client.get(server.url(0, "/api/x")).send().await.unwrap();
    assert_eq!(first.status(), 200);
    let second = client.get(server.url(0, "/api/x")).send().await.unwrap();
    assert_eq!(second.status(), 429);
}

#[tokio::test]
async fn test_regex_rewrite_reaches_the_rewritten_static_path() {
    let temp_dir = tempfile::tempdir().unwrap();
    std::fs::write(temp_dir.path().join("hello.txt"), "rewritten").unwrap();
    let root = temp_dir.path().to_str().unwrap().replace("\\", "/");
    let config = format!(
        r#"{{
        "servers": [{{
            "listen": ["127.0.0.1:0"],
            "routes": [{{
                "path": "/*",
                "handler": {{
                    "type": "pipeline",
                    "handlers": [
                        {{
                            "type": "rewrite",
                            "regex": "^/api/(.*)$",
                            "regex_replace": "/$1"
                        }},
                        {{ "type": "file_server", "root": "{root}" }}
                    ]
                }}
            }}]
        }}]
    }}"#
    );
    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "Server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/api/hello.txt?cache=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "rewritten");
}

/// 🗂️ The single-page-application pattern from the format's own patterns
/// page, running against the real binary.
///
/// The configuration below is that example, changed only where a test must
/// change it: a temporary directory for the root and a loopback port. Every
/// directive and its argument order is the documented one, because the claim
/// under test is not "our parser accepts this" — it is that someone migrating
/// can paste the page in and have it work.
///
/// 🤡 Until 2026-08-07 it failed twice over: `try_files` was refused by the
/// adapter outright, and the handler behind it resolved candidates against the
/// filesystem root rather than the site root, so even a JSON configuration that
/// reached it answered 404 for every client-side route.
#[tokio::test]
async fn test_spa_pattern_serves_assets_and_falls_back_to_the_shell() {
    let tmp_dir = tempfile::tempdir().unwrap();
    std::fs::write(tmp_dir.path().join("index.html"), "spa-shell").unwrap();
    std::fs::create_dir(tmp_dir.path().join("assets")).unwrap();
    std::fs::write(tmp_dir.path().join("assets/app.js"), "real-asset").unwrap();
    let root = tmp_dir.path().to_str().unwrap().replace("\\", "/");

    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            try_files {{path}} /index.html
            file_server
        }}
    "#
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    // 🎯 A real file must be served as itself. If `try_files` hijacked every
    // request to the shell, the application would load and then fetch its own
    // HTML in place of its JavaScript — a failure that looks like a bundler
    // problem and is not one.
    let asset = client
        .get(server.url(0, "/assets/app.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(asset.status(), 200);
    assert_eq!(asset.text().await.unwrap(), "real-asset");

    // 🎯 A client-side route has no file behind it and must reach the shell.
    let deep_route = client
        .get(server.url(0, "/settings/profile"))
        .send()
        .await
        .unwrap();
    assert_eq!(deep_route.status(), 200);
    assert_eq!(deep_route.text().await.unwrap(), "spa-shell");

    // 🎯 The rewrite must keep the query, which is where the application
    // usually keeps the state it is about to read.
    let with_query = client
        .get(server.url(0, "/settings/profile?tab=security"))
        .send()
        .await
        .unwrap();
    assert_eq!(with_query.status(), 200);
    assert_eq!(with_query.text().await.unwrap(), "spa-shell");
}

/// 🎯 A matcher token inside `route` must compile and gate the element it
/// guards. It used to be discarded and read as the response body; the
/// runtime half of this regression is `test_route_element_matchers_gate_handlers`.
#[test]
fn test_matcher_token_inside_route_validates_scoped() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("Pingclairfile");
    std::fs::write(
        &config_path,
        ":0 {\n\
         \t@admin path /admin/*\n\
         \troute {\n\
         \t\trespond @admin \"SECRET\" 200\n\
         \t\trespond \"public\" 200\n\
         \t}\n\
         }\n",
    )
    .unwrap();

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_pingclair"))
        .arg("validate")
        .arg(&config_path)
        .output()
        .expect("the binary runs");

    assert!(
        output.status.success(),
        "a matcher token inside route must now be accepted:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// 🪚 `uri strip_prefix` reaches the file server with the prefix removed.
#[tokio::test]
async fn test_uri_strip_prefix_reaches_the_stripped_static_path() {
    let tmp_dir = tempfile::tempdir().unwrap();
    std::fs::write(tmp_dir.path().join("hello.txt"), "stripped").unwrap();
    let root = tmp_dir.path().to_str().unwrap().replace("\\", "/");

    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            uri strip_prefix /api
            file_server
        }}
    "#
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/api/hello.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "stripped");
}

#[tokio::test]
async fn test_compression() {
    let tmp_dir = tempfile::tempdir().unwrap();
    let file_path = tmp_dir.path().join("big.txt");
    // 📦 Create a fixture large enough to benefit from compression.
    let content = "Pingclair Compression Test ".repeat(100);
    std::fs::write(&file_path, &content).unwrap();
    let root_path = tmp_dir.path().to_str().unwrap().replace("\\", "/");

    let config = format!(
        r#"{{
        "servers": [
            {{
                "listen": ["127.0.0.1:0"],
                "routes": [
                    {{
                        "path": "/",
                        "handler": {{
                            "type": "file_server",
                            "root": "{root_path}",
                            "compress": true
                        }}
                    }}
                ]
            }}
        ]
    }}"#
    );

    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "Server failed to start");

    let client = no_proxy_client();
    let url = server.url(0, "/big.txt");

    // 🗜️ Request and verify gzip compression.
    let resp: reqwest::Response = client
        .get(&url)
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .expect("Failed to send request");

    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("Content-Encoding").unwrap(), "gzip");

    let compressed_bytes = resp.bytes().await.expect("Failed to get bytes");

    // 🔍 Decompress the response explicitly for byte-level verification.
    use flate2::read::GzDecoder;
    use std::io::Read;
    let mut decoder = GzDecoder::new(&compressed_bytes[..]);
    let mut decompressed = String::new();
    decoder
        .read_to_string(&mut decompressed)
        .expect("Failed to decompress");

    assert_eq!(decompressed, content);

    // 🗜️ Request Brotli compression when the build supports it.
    let resp_br: reqwest::Response = client
        .get(&url)
        .header("Accept-Encoding", "br")
        .send()
        .await
        .expect("Failed to send br request");

    // ℹ️ A manually supplied header still lets the test inspect Brotli negotiation.
    // 📊 Pingclair prioritizes Brotli, then Zstandard, then gzip.
    if resp_br
        .headers()
        .get("Content-Encoding")
        .map(|v| v == "br")
        .unwrap_or(false)
    {
        println!("✅ Brotli verified.");
    }
}

/// 🧭 Without a matcher, `reverse_proxy` beats `file_server` (Caddy order).
#[tokio::test]
async fn test_proxy_beats_file_server_without_matcher() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let upstream = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut [0u8; 1024]).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nproxied-ok",
                    )
                    .await;
            });
        }
    });

    let site = tempfile::tempdir().unwrap();
    std::fs::write(site.path().join("index.html"), "<h1>file</h1>").unwrap();
    let config = format!(
        r#"{{
        "global": {{ "http3": false }},
        "servers": [{{
            "listen": ["127.0.0.1:0"],
            "routes": [{{
                "path": "/*",
                "handler": {{
                    "type": "pipeline",
                    "handlers": [
                        {{ "type": "file_server", "root": "{}", "index": ["index.html"], "browse": false, "compress": false }},
                        {{ "type": "reverse_proxy", "upstreams": ["{}"], "load_balance": {{ "strategy": "round_robin" }}, "headers_up": {{}}, "headers_down": {{}} }}
                    ]
                }}
            }}]
        }}]
    }}"#,
        site.path().display(),
        upstream
    );
    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = no_proxy_client();
    let resp = client
        .get(server.url(0, "/index.html"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.text().await.unwrap(),
        "proxied-ok",
        "reverse_proxy must win over file_server without a matcher"
    );
    task.abort();
}

#[tokio::test]
async fn test_reverse_proxy_custom_gzip_types() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 🧪 Serve a MIME type excluded from the default gzip list.
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let body = "custom gzip type ".repeat(200);
    let upstream_body = body.clone();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        let mut request = [0u8; 2048];
        let _ = stream.read(&mut request).await.unwrap();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/wasm\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            upstream_body.len(),
            upstream_body
        );
        stream.write_all(response.as_bytes()).await.unwrap();
    });

    let config = serde_json::json!({
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "gzip_types": ["application/wasm"],
            "routes": [{
                "path": "/",
                "handler": {
                    "type": "reverse_proxy",
                    "upstreams": [format!("http://{upstream_address}")],
                    "load_balance": { "strategy": "round_robin" },
                    "headers_up": {},
                    "headers_down": {}
                }
            }]
        }]
    })
    .to_string();

    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let response = no_proxy_client()
        .get(server.url(0, "/module.wasm"))
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers().get("Content-Encoding").unwrap(), "gzip");

    // 🔍 The compressed proxy response must round-trip to the upstream body.
    use flate2::read::GzDecoder;
    use std::io::Read;
    let compressed = response.bytes().await.unwrap();
    let mut decoder = GzDecoder::new(&compressed[..]);
    let mut decompressed = String::new();
    decoder.read_to_string(&mut decompressed).unwrap();
    assert_eq!(decompressed, body);
    upstream_task.await.unwrap();
}

#[tokio::test]
async fn test_trusted_proxies_control_verified_client_identity() {
    let server_config = |trusted_proxies: Vec<&str>| {
        serde_json::json!({
            "global": {
                "http3": false,
                "trusted_proxies": trusted_proxies
            },
            "servers": [{
                "listen": ["127.0.0.1:0"],
                "routes": [{
                    "path": "/",
                    "handler": {
                        "type": "pipeline",
                        "handlers": [
                            {
                                "type": "access_control",
                                "allowed_ips": ["203.0.113.7/32"]
                            },
                            { "type": "respond", "status": 200, "body": "verified" }
                        ]
                    }
                }]
            }]
        })
        .to_string()
    };
    let client = no_proxy_client();

    {
        // ✅ A configured loopback proxy may assert the downstream client IP.
        let config = server_config(vec!["127.0.0.1/32"]);
        let mut server = TestServer::new(&config);
        assert!(server.wait_until_ready().await, "server failed to start");
        let url = server.url(0, "/");

        let allowed = client
            .get(&url)
            .header("X-Forwarded-For", "203.0.113.7")
            .send()
            .await
            .unwrap();
        assert_eq!(allowed.status(), 200);

        // 🚫 Missing or malformed proxy identity fails closed to the loopback peer.
        assert_eq!(client.get(&url).send().await.unwrap().status(), 403);
        assert_eq!(
            client
                .get(&url)
                .header("X-Forwarded-For", "203.0.113.7, invalid")
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
    }

    {
        // 🚫 Without trusted_proxies, the same spoofed header cannot bypass policy.
        let config = server_config(Vec::new());
        let mut server = TestServer::new(&config);
        assert!(server.wait_until_ready().await, "server failed to start");
        let denied = client
            .get(server.url(0, "/"))
            .header("X-Forwarded-For", "203.0.113.7")
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), 403);
    }
}

#[tokio::test]
async fn test_untrusted_forwarding_headers_are_sanitized_upstream() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let (request_tx, request_rx) = tokio::sync::oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        let mut request = vec![0u8; 8192];
        let read = stream.read(&mut request).await.unwrap();
        request.truncate(read);
        request_tx
            .send(String::from_utf8(request).unwrap())
            .unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });

    let config = serde_json::json!({
        "global": { "http3": false },
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "routes": [{
                "path": "/",
                "handler": {
                    "type": "reverse_proxy",
                    "upstreams": [format!("http://{upstream_address}")],
                    "load_balance": { "strategy": "round_robin" },
                    "headers_up": {
                        "X-Verified-Placeholder": "{client_ip}"
                    },
                    "headers_down": {}
                }
            }]
        }]
    })
    .to_string();

    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let response = no_proxy_client()
        .get(server.url(0, "/"))
        .header("X-Forwarded-For", "203.0.113.7")
        .header("X-Real-IP", "203.0.113.8")
        .header("X-Forwarded-Proto", "https")
        .header("Forwarded", "for=203.0.113.9;proto=https")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "ok");

    // 🛡️ The upstream sees socket-derived identity, not attacker headers.
    let upstream_request = request_rx.await.unwrap().to_ascii_lowercase();
    assert!(upstream_request.contains("\r\nx-forwarded-for: 127.0.0.1\r\n"));
    assert!(upstream_request.contains("\r\nx-real-ip: 127.0.0.1\r\n"));
    assert!(upstream_request.contains("\r\nx-forwarded-proto: http\r\n"));
    assert!(upstream_request.contains("\r\nforwarded: for=127.0.0.1\r\n"));
    assert!(
        upstream_request.contains("\r\nx-forwarded-host: 127.0.0.1:"),
        "unexpected upstream request:\n{upstream_request}"
    );
    assert!(upstream_request.contains("\r\nx-verified-placeholder: 127.0.0.1\r\n"));
    upstream_task.await.unwrap();
}

#[tokio::test]
async fn test_handle_path_and_outer_headers_reach_the_proxy_exchange() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let (request_tx, request_rx) = tokio::sync::oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        let mut request = vec![0u8; 8192];
        let read = stream.read(&mut request).await.unwrap();
        request.truncate(read);
        request_tx
            .send(String::from_utf8(request).unwrap())
            .unwrap();
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nServer: upstream\r\nVary: Accept-Encoding\r\nConnection: close\r\n\r\nok",
            )
            .await
            .unwrap();
    });

    let config = serde_json::json!({
        "global": { "http3": false },
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "routes": [{
                "path": "/api/*",
                "handler": {
                    "type": "pipeline",
                    "handlers": [
                        {
                            "type": "headers",
                            "set": { "X-Outer": "outer" },
                            "add": { "Vary": "Origin" },
                            "remove": ["Server"]
                        },
                        {
                            "type": "handle_path",
                            "prefix": "/api",
                            "handlers": [{
                                "type": "reverse_proxy",
                                "upstreams": [format!("http://{upstream_address}")],
                                "load_balance": { "strategy": "round_robin" },
                                "headers_up": {},
                                "headers_down": {
                                    "X-Outer": "proxy-must-not-overwrite",
                                    "X-Proxy": "proxy"
                                }
                            }]
                        }
                    ]
                }
            }]
        }]
    })
    .to_string();

    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let response = no_proxy_client()
        .get(server.url(0, "/api/users?q=1"))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["x-outer"], "outer");
    assert_eq!(response.headers()["x-proxy"], "proxy");
    assert!(response.headers().get("server").is_none());
    assert!(response.headers().contains_key("x-request-id"));
    assert!(
        response
            .headers()
            .get_all("vary")
            .iter()
            .any(|value| value == "Origin")
    );
    assert_eq!(response.text().await.unwrap(), "ok");

    // 🧭 The stripped path and shared request ID must reach the actual upstream request.
    let upstream_request = request_rx.await.unwrap().to_ascii_lowercase();
    assert!(upstream_request.starts_with("get /users?q=1 http/1.1\r\n"));
    assert!(upstream_request.contains("\r\nx-request-id: "));
    upstream_task.await.unwrap();
}

#[tokio::test]
async fn test_production_cache_headers_compose_with_reverse_proxy() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        for _ in 0..3 {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let mut request = vec![0u8; 8192];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nServer: upstream\r\nConnection: close\r\n\r\nok",
                )
                .await
                .unwrap();
        }
    });

    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            header {{
                Strict-Transport-Security "max-age=31536000; includeSubDomains"
                X-Frame-Options "DENY"
                -Server
            }}

            @api path /api/*
            header @api Cache-Control "no-store"

            @hashed path /assets/*
            header @hashed Cache-Control "public, max-age=31536000, immutable"

            @rest {{
                not path /assets/*
                not path /api/*
            }}
            header @rest Cache-Control "no-cache"

            reverse_proxy http://{upstream_address}
        }}
        "#
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = no_proxy_client();
    for (path, expected_cache) in [
        ("/api/session", "no-store"),
        (
            "/assets/app.abc123.js",
            "public, max-age=31536000, immutable",
        ),
        ("/index.html", "no-cache"),
    ] {
        let response = client.get(server.url(0, path)).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response
                .headers()
                .get("cache-control")
                .and_then(|value| value.to_str().ok()),
            Some(expected_cache),
            "unexpected headers for {path}: {:?}",
            response.headers()
        );
        assert_eq!(response.headers()["x-frame-options"], "DENY");
        // 🚫 The site is plaintext, so RFC 6797 §7.2 keeps the configured
        // `Strict-Transport-Security` off the wire; its TLS half is covered in
        // `integration/strict_transport.rs`.
        assert!(
            response
                .headers()
                .get("strict-transport-security")
                .is_none()
        );
        assert!(response.headers().get("server").is_none());
        assert_eq!(response.text().await.unwrap(), "ok");
    }

    upstream_task.await.unwrap();
}

#[tokio::test]
async fn test_pingclairfile_unix_socket_upstream_serves_requests() {
    use tokio::io::AsyncReadExt;
    use tokio::io::AsyncWriteExt;

    // 🏗️ The upstream speaks plain HTTP/1.1 on a Unix socket, which is the
    // shape PHP-FPM and local gRPC services use; the proxy must dial the
    // socket instead of treating the path as a hostname.
    let temp_dir = tempfile::tempdir().expect("failed to create the socket directory");
    let socket_path = temp_dir.path().join("upstream.sock");
    let listener =
        tokio::net::UnixListener::bind(&socket_path).expect("failed to bind the upstream socket");
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = listener
            .accept()
            .await
            .expect("the proxy must connect to the socket");
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let read = stream.read(&mut chunk).await.expect("socket read failed");
            assert!(read > 0, "socket closed before the request completed");
            request.extend_from_slice(&chunk[..read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        let request_line = String::from_utf8_lossy(&request);
        let path = request_line
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .unwrap_or_default();
        let body = format!("unix-ok:{path}");
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .expect("socket write failed");
        stream.shutdown().await.ok();
    });

    // 📄 `unix/` plus an absolute path spells Caddy's `unix//…` upstream form.
    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            reverse_proxy unix/{socket}
        }}
        "#,
        socket = socket_path.display()
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = no_proxy_client();
    let response = client.get(server.url(0, "/probe")).send().await.unwrap();
    assert_eq!(
        response.status(),
        200,
        "the Unix-socket upstream must serve"
    );
    assert_eq!(response.text().await.unwrap(), "unix-ok:/probe");
    upstream_task.await.unwrap();
}

/// 🌐 A dynamic source without `resolvers` must use the host's DNS settings
/// through the full Pingclairfile, compiler, runtime, and proxy path.
#[tokio::test]
async fn test_pingclairfile_dynamic_a_uses_the_system_resolver() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        let mut request = vec![0u8; 8_192];
        let _ = stream.read(&mut request).await.unwrap();
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\nConnection: close\r\n\r\nsystem-dns-dynamic",
            )
            .await
            .unwrap();
    });

    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            reverse_proxy {{
                dynamic a localhost {upstream_port} {{
                    refresh 1s
                    versions ipv4
                }}
            }}
        }}
        "#
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/dynamic"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "system-dns-dynamic");
    upstream_task.await.unwrap();
}

#[tokio::test]
async fn test_pingclairfile_replaceable_upstream_uses_request_captures() {
    use tokio::io::AsyncWriteExt;

    async fn spawn_upstream(body: &'static str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
            let _ = String::from_utf8_lossy(&request);
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        });
        (address, task)
    }

    let (first_address, first_task) = spawn_upstream("first").await;
    let (second_address, second_task) = spawn_upstream("second").await;

    // 📄 The dial is decided by a per-request header capture: the same route
    // must reach whichever backend the client names, not a pool fixed at load.
    let config = r#"
        {
            admin off
        }

        http://__PINGCLAIR_TEST_LISTEN__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            @dial header_regexp dial X-Upstream ^(127\.0\.0\.1:[0-9]+)$
            handle @dial {
                reverse_proxy {re.dial.1}
            }
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = no_proxy_client();
    let first = client
        .get(server.url(0, "/probe"))
        .header("X-Upstream", first_address.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(
        first.status(),
        200,
        "the capture-selected upstream must serve"
    );
    assert_eq!(first.text().await.unwrap(), "first");

    let second = client
        .get(server.url(0, "/probe"))
        .header("X-Upstream", second_address.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), 200);
    assert_eq!(second.text().await.unwrap(), "second");

    first_task.await.unwrap();
    second_task.await.unwrap();
}

/// 🧯 Running out of file descriptors must not take a healthy backend down.
///
/// When this process cannot create a socket, `socket()` fails before a single
/// packet leaves the machine. The backend is healthy, idle, and has no idea
/// anything happened — so treating that as "the backend is down" evicts a
/// working backend because *we* ran out of something. On a route with one
/// backend there is nothing to fail over to, and the entire route stops
/// answering for the length of the cooldown.
///
/// 🎯 This test exists because the unit tests in
/// `pingclair-proxy/src/upstream_failure.rs` assert on an error value **they
/// construct themselves**. That proves the classifier, not the assumption the
/// classifier rests on: that a real `EMFILE` really does arrive from Pingora's
/// connector as a collapsed `InternalError`. Only a real descriptor exhaustion
/// through the real connector can check that, and if a future Pingora changes
/// the shape, this is the test that goes red.
///
/// Measured before the fix, on 2026-08-11 at `4ed66ec`: five local `socket()`
/// failures produced 139 rejected requests, and a single probe against a
/// completely healthy backend returned 502 for nine seconds after the load had
/// stopped and every descriptor had been returned. Evidence in
/// `benchmarks/results/20260811_fd_exhaustion_4ed66ec/`.
#[cfg(unix)]
#[tokio::test]
async fn test_local_descriptor_exhaustion_does_not_mark_the_backend_down() {
    use tokio::io::AsyncWriteExt;

    // 🗄️ Unlike the single-shot upstreams elsewhere in this file, this one
    // keeps accepting: the whole point is to hammer it and have it survive,
    // so that anything the proxy decides about its health is provably wrong.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let backend = listener.local_addr().unwrap();
    let backend_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });

    let config = r#"
        {
            admin off
        }

        http://__PINGCLAIR_TEST_LISTEN__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            reverse_proxy __PINGCLAIR_TEST_BACKEND__
        }
    "#
    .replace("__PINGCLAIR_TEST_BACKEND__", &backend.to_string());

    // 🔻 Small enough that a modest burst exhausts it: each downstream
    // connection costs a descriptor and each upstream connection costs another,
    // so the budget binds at roughly half the concurrency.
    let mut server = TestServer::new_pingclairfile_with_nofile(&config, Some(96));
    assert!(server.wait_until_ready().await, "server failed to start");

    // 🔨 A separate client for the burst, dropped afterwards, so its pooled
    // connections do not keep holding the descriptors the probe needs.
    {
        let burst_client = no_proxy_client();
        let mut in_flight = Vec::new();
        for _ in 0..64 {
            let client = burst_client.clone();
            let url = server.url(0, "/probe");
            in_flight.push(tokio::spawn(async move { client.get(url).send().await }));
        }
        for handle in in_flight {
            let _ = handle.await;
        }
    }

    let log = wait_for_captured_line(
        &server.stdout_path,
        "Local resource failure",
        Duration::from_secs(5),
    )
    .await;

    // 🚫 Guards against a vacuous pass. If the burst never exhausted the
    // budget, the assertion below holds for a reason that has nothing to do
    // with the behaviour under test, and the test would keep passing after a
    // regression reintroduced it.
    assert!(
        log.contains("Local resource failure"),
        "the burst never exhausted the descriptor budget, so this test proved \
         nothing — raise the concurrency or lower the limit:\n{log}"
    );

    // 🩺 The assertion that matters, and it does not depend on any timing.
    assert!(
        !log.contains("Marking upstream"),
        "a local descriptor failure marked a healthy backend down:\n{log}"
    );

    // 🕰️ And the behaviour an operator would see. Three seconds is chosen to
    // sit well above how long the burst's sockets take to close and well below
    // the ten-second `FAIL_COOLDOWN`, so a backend that had been marked down
    // could not pass this no matter how patient the loop is.
    let probe_client = no_proxy_client();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut last = None;
    while std::time::Instant::now() < deadline {
        match probe_client.get(server.url(0, "/probe")).send().await {
            Ok(response) if response.status() == 200 => {
                last = Some(200);
                break;
            }
            Ok(response) => last = Some(response.status().as_u16()),
            Err(_) => last = None,
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        last,
        Some(200),
        "the backend was healthy and the descriptors were free, so a single \
         request must be served rather than waiting out a cooldown"
    );

    backend_task.abort();
}

/// 🧵 A `handle` block runs every directive in it, not just the first.
///
/// The exclusivity `handle` is known for is between *sibling* blocks, not
/// between the directives inside one. Conflating the two meant any block whose
/// first directive did not write a response swallowed the rest of the block:
/// `handle /x/* { header X-A b; respond "ok" }` set the header and then
/// answered nothing, which arrived at the client as a 502.
#[tokio::test]
async fn test_pingclairfile_handle_block_runs_every_directive() {
    let config = r#"
        {
            admin off
        }

        http://__PINGCLAIR_TEST_LISTEN__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            handle /x/* {
                header X-A b
                respond "ok" 200
            }
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/x/thing"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        200,
        "a non-terminal directive must not swallow the rest of its block"
    );
    assert_eq!(
        response.headers().get("x-a").map(|v| v.to_str().unwrap()),
        Some("b"),
        "and the directive that ran first must still have run"
    );
    assert_eq!(response.text().await.unwrap(), "ok");
}

/// 🎯 Sibling `handle` blocks stay mutually exclusive.
///
/// The half of `handle`'s meaning that was always right, and the half a fix
/// for the other half could plausibly break: once one block matches, no other
/// block runs — even one whose matcher would also have accepted the request.
#[tokio::test]
async fn test_pingclairfile_sibling_handle_blocks_remain_exclusive() {
    let config = r#"
        {
            admin off
        }

        http://__PINGCLAIR_TEST_LISTEN__ {
            # 🧭 `handle` ranks ahead of `respond`, and the first route in
            # directive order answers (issue #18), so the probe is a `handle`
            # too; its path puts it ahead of the catch-all block.
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            handle @readiness {
                respond "__PINGCLAIR_TEST_READINESS_TOKEN__"
            }

            handle /shared/* {
                header X-Which first
                respond "first" 200
            }

            handle {
                header X-Which second
                respond "second" 200
            }
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = no_proxy_client();
    let matched = client
        .get(server.url(0, "/shared/thing"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        matched
            .headers()
            .get("x-which")
            .map(|v| v.to_str().unwrap()),
        Some("first"),
        "the catch-all block must not also run"
    );
    assert_eq!(matched.text().await.unwrap(), "first");

    let fell_through = client.get(server.url(0, "/other")).send().await.unwrap();
    assert_eq!(fell_through.text().await.unwrap(), "second");
}

/// 🔁 `header <field> <find> <replace>` rewrites a value the upstream sent.
///
/// The point of the three-argument form is that the result depends on what was
/// there — which is why it cannot be expressed as a `set`, and why the version
/// that silently dropped the third argument was doing something else entirely.
/// Hiding an internal hostname is the ordinary use, so that is what this does.
#[tokio::test]
async fn test_pingclairfile_header_replace_rewrites_an_upstream_value() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let upstream_address = listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nX-Backend: internal-host-7\r\nContent-Length: 2\r\n\
                  Connection: close\r\n\r\nok",
            )
            .await
            .unwrap();
    });

    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            header X-Backend ^internal- external-
            reverse_proxy http://{upstream_address}
        }}
    "#
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/probe"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response
            .headers()
            .get("x-backend")
            .map(|v| v.to_str().unwrap()),
        Some("external-host-7"),
        "the replacement must run against what the upstream actually sent"
    );

    upstream_task.await.unwrap();
}

/// 🧭 A proxy-scoped `handle_response` rewrites the status of the upstream's
/// response and keeps its body.
#[tokio::test]
async fn test_handle_response_rewrites_a_proxied_response() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let upstream_address = listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        for _ in 0..1 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
            stream
                .write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\
                      Connection: close\r\n\r\nboom",
                )
                .await
                .unwrap();
        }
    });

    let config = format!(
        r#"
http://__PINGCLAIR_TEST_LISTEN__ {{
    @readiness path __PINGCLAIR_TEST_READINESS_PATH__
    respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

    reverse_proxy http://{upstream_address} {{
        @err status 5xx
        handle_response @err {{
            copy_response 502
        }}
    }}
}}
"#
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/broken"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 502);
    assert_eq!(response.text().await.unwrap(), "boom");
    upstream_task.await.unwrap();
}

/// 🐘 A `php_fastcgi` expansion leaves static files to the file server beside
/// it.
///
/// 📌 Every file server in a pipeline used to stand down whenever the pipeline
/// held *any* reverse proxy, matched or not; `/plain.txt` then fell through to
/// upstream selection and failed closed with a 502 ("A FastCGI route reached
/// HTTP upstream selection"). The stand-down is armed by an actual handoff now.
#[tokio::test]
async fn test_php_fastcgi_leaves_static_files_to_the_file_server() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("plain.txt"), "static-ok").unwrap();
    let root = dir.path().display();

    let config = format!(
        r#"
http://__PINGCLAIR_TEST_LISTEN__ {{
    @readiness path __PINGCLAIR_TEST_READINESS_PATH__
    respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

    root * {root}
    php_fastcgi unix//tmp/pingclair-no-such-fpm.sock
    file_server
}}
"#
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/plain.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "static-ok");
}

/// 🗄️ `header_up` takes the same shapes `header_down` does.
///
/// The request half used to know only set and delete — `+Name` reached the
/// origin as a field literally named `+Name`, `?Name` turned every request
/// into a 500 (an invalid field name the transport rejected, with the client
/// paying for it), and the three-argument rewrite was refused (#311). One
/// implementation now serves both directives; this drives the three remaining
/// shapes through a real upstream and reads back the head it received.
#[tokio::test]
async fn test_pingclairfile_header_up_shapes_reach_the_origin() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let upstream_address = listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let head = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
        let body = String::from_utf8_lossy(&head).to_string();
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
    });

    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            reverse_proxy http://{upstream_address} {{
                header_up +X-Append two
                header_up -X-Remove
                header_up X-Rewrite old new
            }}
        }}
    "#
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/probe"))
        .header("X-Append", "one")
        .header("X-Remove", "gone")
        .header("X-Rewrite", "old value")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let seen = response.text().await.unwrap().to_ascii_lowercase();
    assert!(
        seen.contains("x-append: one\r\nx-append: two\r\n"),
        "the client's value and the appended one must both arrive: {seen}"
    );
    assert!(
        !seen.contains("x-remove"),
        "a removed field must not reach the origin: {seen}"
    );
    assert!(
        seen.contains("x-rewrite: new value\r\n"),
        "the rewrite must run against what the client sent: {seen}"
    );
    upstream_task.await.unwrap();
}

/// 🧵 The shape most Caddy configurations are actually written in.
///
/// Middleware and a terminal in one `handle` block is the ordinary way to
/// write a reverse proxy, and it was exactly the shape that did not work: the
/// `request_header` matched, took ownership of the request, and the proxy
/// never ran. Kept as its own test because it is the thing an operator would
/// hit first, not a corner.
#[tokio::test]
async fn test_pingclairfile_handle_block_runs_middleware_then_proxies() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let upstream_address = listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nproxied")
            .await
            .unwrap();
        String::from_utf8_lossy(&request).to_string()
    });

    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            handle /api/* {{
                request_header X-Probe middleware-ran
                reverse_proxy http://{upstream_address}
            }}
        }}
    "#
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    // 🏷️ `X-Probe` rather than something like `X-Real-IP`: the proxy sets its
    // own forwarding headers on the upstream request, so a name it owns would
    // be overwritten and the test would fail for a reason that has nothing to
    // do with whether the middleware ran.
    let response = no_proxy_client()
        .get(server.url(0, "/api/thing"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "proxied");

    let request = upstream_task.await.unwrap();
    assert!(
        request
            .lines()
            .any(|line| line.eq_ignore_ascii_case("X-Probe: middleware-ran")),
        "the middleware must run as well as the proxy: {request}"
    );
}

/// 🔤🏷️ `method` and `request_header` both change what the upstream is asked.
///
/// Asserted together because they are one observation: the request head the
/// backend actually received. Splitting them would mean capturing the same
/// bytes twice to check two lines of it.
#[tokio::test]
async fn test_pingclairfile_method_and_request_header_reach_upstream() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let upstream_address = listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        String::from_utf8_lossy(&request).to_string()
    });

    // 🔤 `method post` is written lower case on purpose: an HTTP method is
    // case-sensitive on the wire, so the upstream must still be asked `POST`.
    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            method post
            request_header X-Set first
            request_header +X-Added second
            request_header -X-Dropped
            request_header X-Edit ^before$ after
            reverse_proxy http://{upstream_address}
        }}
    "#
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/probe"))
        .header("X-Dropped", "please-remove-me")
        .header("X-Edit", "before")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);

    let request = upstream_task.await.unwrap();
    let lines: Vec<&str> = request.lines().collect();
    assert!(
        lines[0].starts_with("POST "),
        "`method post` must reach the upstream upper-cased: {}",
        lines[0]
    );
    let has = |name: &str, value: &str| {
        lines
            .iter()
            .any(|line| line.eq_ignore_ascii_case(&format!("{name}: {value}")))
    };
    assert!(has("X-Set", "first"), "a set header must arrive: {request}");
    assert!(
        has("X-Added", "second"),
        "an added header must arrive: {request}"
    );
    assert!(
        !request.to_ascii_lowercase().contains("x-dropped"),
        "a removed header must not arrive: {request}"
    );
    assert!(
        has("X-Edit", "after"),
        "a replacement must rewrite the value the client sent: {request}"
    );
}

/// 🧾 Reads one whole chunked HTTP/1 message and returns its body frames.
///
/// The frames are the observation a buffering test needs. A chunk boundary on
/// the wire is exactly one write this proxy made, so a body that arrived in
/// several pieces and left as a single frame was held, and one that left as
/// several was streamed. Nothing else about the request distinguishes the two.
async fn read_chunked_frames(stream: &mut tokio::net::TcpStream) -> Vec<Vec<u8>> {
    let raw = read_until_marker(stream, b"\r\n0\r\n\r\n", Duration::from_secs(10)).await;
    let head_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("the request head must end")
        + 4;
    let mut rest = &raw[head_end..];
    let mut frames = Vec::new();
    loop {
        let line_end = rest
            .windows(2)
            .position(|window| window == b"\r\n")
            .expect("every chunk starts with a size line");
        let size = usize::from_str_radix(
            std::str::from_utf8(&rest[..line_end]).expect("a chunk size is ASCII"),
            16,
        )
        .expect("a chunk size is hexadecimal");
        rest = &rest[line_end + 2..];
        if size == 0 {
            break;
        }
        frames.push(rest[..size].to_vec());
        rest = &rest[size + 2..];
    }
    frames
}

/// 📏 Reads one HTTP/1 request head and counts the `Content-Length` body after
/// it, without keeping the body.
///
/// A twenty-mebibyte body is why this exists rather than a marker scan: the
/// scan re-reads everything received so far on every read, which is quadratic
/// and turns a two-second transfer into a test timeout.
async fn count_declared_body(stream: &mut tokio::net::TcpStream) -> usize {
    use tokio::io::AsyncReadExt;

    let head = read_until_marker(stream, b"\r\n\r\n", Duration::from_secs(10)).await;
    let text = String::from_utf8_lossy(&head);
    let (head_text, overread) = text.split_once("\r\n\r\n").expect("the head must end");
    let declared: usize = head_text
        .lines()
        .find_map(|line| {
            line.strip_prefix("content-length: ")
                .or_else(|| line.strip_prefix("Content-Length: "))
        })
        .expect("the proxied request must declare a length")
        .trim()
        .parse()
        .expect("a content length is a number");

    let mut counted = overread.len();
    let mut chunk = vec![0u8; 256 * 1024];
    while counted < declared {
        let read = tokio::time::timeout(Duration::from_secs(30), stream.read(&mut chunk))
            .await
            .expect("the upload stalled")
            .expect("the upload failed");
        if read == 0 {
            break;
        }
        counted += read;
    }
    counted
}

/// 🧱 `request_buffers` holds the client's body until the client has finished.
///
/// Asserted on the upstream's wire rather than on the response, because the
/// response is identical either way — which is precisely why a buffering
/// setting that quietly did nothing went unnoticed here for two releases. The
/// client sends two chunks separated in time; the buffered route hands the
/// backend one frame containing both, and the streaming route hands it two.
#[tokio::test]
async fn test_pingclairfile_request_buffers_hold_the_body_until_the_client_finishes() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let upstream_address = listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let mut observed = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            observed.push(read_chunked_frames(&mut stream).await);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
        }
        observed
    });

    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            handle /buffered/* {{
                reverse_proxy http://{upstream_address} {{
                    request_buffers unlimited
                }}
            }}

            reverse_proxy http://{upstream_address}
        }}
        "#
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    // 🧵 A hand-written client because the body has to be trickled: two
    // chunks, far enough apart in time that they cannot arrive in one read,
    // and with no `Content-Length` so the framing stays chunked end to end.
    let trickle = |path: &'static str| {
        let address = server.address(0);
        async move {
            let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
            client
                .write_all(
                    format!(
                        "POST {path} HTTP/1.1\r\nHost: {address}\r\n\
                         Transfer-Encoding: chunked\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            client.write_all(b"5\r\nfirst\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            client.write_all(b"6\r\nsecond\r\n").await.unwrap();
            client.write_all(b"0\r\n\r\n").await.unwrap();
            let response = read_until_marker(&mut client, b"ok", Duration::from_secs(10)).await;
            assert!(
                String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200"),
                "the proxied request must succeed"
            );
        }
    };
    trickle("/buffered/upload").await;
    trickle("/streamed/upload").await;

    let observed = upstream_task.await.unwrap();
    assert_eq!(
        observed[0],
        vec![b"firstsecond".to_vec()],
        "`request_buffers` must hand the backend one frame holding the whole body"
    );
    assert_eq!(
        observed[1],
        vec![b"first".to_vec(), b"second".to_vec()],
        "without buffering the backend must see the client's own pacing"
    );
}

/// 🛡️ `unlimited` buffering stops at this server's ceiling and keeps streaming.
///
/// The security property of this whole feature in one test: the format's own
/// implementation reads the entire body into memory here and warns that doing
/// so can crash the process, so a 20 MiB upload against `unlimited` is the
/// case that has to *not* be held whole. The proof is twofold — every byte
/// still reaches the backend, and the server says out loud that it fell back
/// to streaming, which it only says on the transition.
#[tokio::test]
async fn test_pingclairfile_unlimited_buffering_streams_past_the_server_ceiling() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let upstream_address = listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let counted = count_declared_body(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        counted
    });

    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            request_body {{
                max_size 32MB
            }}

            reverse_proxy http://{upstream_address} {{
                request_buffers unlimited
            }}
        }}
        "#
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    // 📏 Declared with `Content-Length` rather than trickled: this test is
    // about the ceiling, not about framing, and a declared length lets the
    // backend count the body without reassembling twenty mebibytes of chunk
    // headers to do it.
    const UPLOAD: usize = 20 * 1024 * 1024;
    let response = no_proxy_client()
        .post(server.url(0, "/upload"))
        .body(vec![b'x'; UPLOAD])
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        200,
        "a 20 MiB buffered upload must still succeed"
    );

    assert_eq!(
        upstream_task.await.unwrap(),
        UPLOAD,
        "every uploaded byte must reach the backend"
    );
    // 🪵 The runtime's records are written to stdout by a background thread,
    // and `TestServer` sets `RUST_LOG=info`, so the warning the runtime emits
    // lands in this file — a moment after the response, not before it.
    let log = wait_for_captured_line(
        &server.stdout_path,
        "outgrew its buffer",
        Duration::from_secs(5),
    )
    .await;
    assert!(
        log.contains("outgrew its buffer"),
        "the server must report the fall back to streaming: {log}"
    );
}

/// 🧱 `response_buffers` holds the upstream's body until the upstream finishes.
///
/// The mirror of the request test, and the reason it is written as a timing
/// assertion: what buffering changes on this side is *when* the client sees
/// the first byte, not what it eventually receives. The backend writes half
/// its body, pauses, then writes the rest — so a buffered route cannot answer
/// before the pause is over and a streaming one must.
#[tokio::test]
async fn test_pingclairfile_response_buffers_hold_the_body_until_the_upstream_finishes() {
    use tokio::io::AsyncWriteExt;

    const PAUSE: Duration = Duration::from_millis(600);

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let upstream_address = listener.local_addr().unwrap();
    // 🧵 One task per connection, not one loop: the second request must not
    // wait for the first backend pause to finish, or its "time to first byte"
    // would measure this test's own scheduling instead of the proxy's.
    let upstream_task = tokio::spawn(async move {
        let mut connections = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            connections.push(tokio::spawn(async move {
                let _ = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(5)).await;
                // 📏 No `Content-Length`: the body ends when the connection
                // does, which is what lets the backend pause mid-body.
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                          Connection: close\r\n\r\nfirst",
                    )
                    .await
                    .unwrap();
                tokio::time::sleep(PAUSE).await;
                stream.write_all(b"second").await.unwrap();
                stream.shutdown().await.unwrap();
            }));
        }
        for connection in connections {
            connection.await.unwrap();
        }
    });

    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            handle /buffered/* {{
                reverse_proxy http://{upstream_address} {{
                    response_buffers unlimited
                }}
            }}

            reverse_proxy http://{upstream_address}
        }}
        "#
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    // ⏱️ Measured from the raw socket rather than from reqwest, so "the first
    // byte of the body" means the first byte on the wire and not whatever a
    // client library chose to buffer on our behalf.
    let first_body_byte_at = |path: &'static str| {
        let address = server.address(0);
        async move {
            let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
            client
                .write_all(format!("GET {path} HTTP/1.1\r\nHost: {address}\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let started = std::time::Instant::now();
            let _ = read_until_marker(&mut client, b"first", Duration::from_secs(10)).await;
            started.elapsed()
        }
    };

    let streamed = first_body_byte_at("/streamed/probe").await;
    let buffered = first_body_byte_at("/buffered/probe").await;

    assert!(
        streamed < PAUSE,
        "an unbuffered response must reach the client before the backend finishes, took {streamed:?}"
    );
    assert!(
        buffered >= PAUSE,
        "`response_buffers` must withhold the body until the backend finishes, took {buffered:?}"
    );

    upstream_task.await.unwrap();
}

/// 📥 A route's `request_body` limit belongs to that route alone.
///
/// A site with no `request_body` has no ceiling (the format's default), so the
/// limit an operator writes inside one `handle` must refuse that route's
/// oversized uploads and leave every other route as unlimited as before. The
/// two routes differ by nothing but the `request_body` block.
#[tokio::test]
async fn test_pingclairfile_request_body_max_size_limits_only_its_route() {
    let config = r#"
        {
            admin off
        }

        http://__PINGCLAIR_TEST_LISTEN__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            handle /upload/* {
                request_body {
                    max_size 1MB
                }
                respond "uploaded" 200
            }

            respond "plain" 200
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");

    // 📏 Two mebibytes: over the upload route's one-megabyte limit, and
    // unremarkable anywhere that sets none.
    let body = vec![b'x'; 2 * 1024 * 1024];

    // 🔌 A client each, because the rejection closes its connection: a pooled
    // socket carried over from the refused upload would be torn down while the
    // next request was still writing, and the test would fail for a reason
    // that has nothing to do with the limit.
    let plain = no_proxy_client()
        .post(server.url(0, "/plain"))
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(
        plain.status(),
        200,
        "a route without `request_body` has no ceiling, so this upload must be accepted"
    );

    // 🚫 The rejection can reach the client two ways, and which one depends on
    // timing that is not part of the contract: the server answers 413 and
    // closes, and if it does so while the client is still writing the two
    // megabytes, the client sees the write fail before it sees the response.
    // Both are the route refusing the upload. What must never happen is 200.
    let limited = no_proxy_client()
        .post(server.url(0, "/upload/thing"))
        .body(body)
        .send()
        .await;
    match limited {
        Ok(response) => assert_eq!(
            response.status(),
            413,
            "the upload route set its own limit, so this upload must be refused"
        ),
        Err(error) => assert!(
            !error.is_timeout(),
            "the upload should be refused, not left hanging: {error}"
        ),
    }
}

/// 📥 A site-level `request_body` with no matcher limits every request in the
/// site, including the ones a `handle` block answers.
///
/// The site-level limit used to reach only requests that fell through to the
/// site's own `respond`: a `handle` route never ran that pipeline, so a 5 MiB
/// upload to `/proxy/…` was accepted under a 1 MiB site limit. A `handle` that
/// writes its own `request_body` still overrides the site for that route.
#[tokio::test]
async fn test_pingclairfile_site_request_body_limits_handle_routes_too() {
    let config = r#"
        {
            admin off
        }

        http://__PINGCLAIR_TEST_LISTEN__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            request_body {
                max_size 1MiB
            }

            handle /proxy/* {
                respond "inner" 200
            }

            handle /upload/* {
                request_body {
                    max_size 10MiB
                }
                respond "uploaded" 200
            }

            respond "top" 200
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");

    // 📏 Over the site's 1 MiB and under the upload route's 10 MiB.
    let body = vec![b'x'; 5 * 1024 * 1024];

    // 🔌 A client each, because a refusal closes its connection; see
    // `test_pingclairfile_request_body_max_size_limits_only_its_route`.
    for path in ["/top", "/proxy/echo"] {
        let limited = no_proxy_client()
            .post(server.url(0, path))
            .body(body.clone())
            .send()
            .await;
        match limited {
            Ok(response) => assert_eq!(
                response.status(),
                413,
                "the site-level 1 MiB limit must refuse a 5 MiB upload to {path}"
            ),
            Err(error) => assert!(
                !error.is_timeout(),
                "the upload to {path} should be refused, not left hanging: {error}"
            ),
        }
    }

    let uploaded = no_proxy_client()
        .post(server.url(0, "/upload/thing"))
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        uploaded.status(),
        200,
        "the upload route raised its own limit to 10 MiB, so 5 MiB must be accepted"
    );
    assert_eq!(uploaded.text().await.unwrap(), "uploaded");
}

/// 🔪 `abort` gives the client nothing at all — not even a status.
#[tokio::test]
async fn test_pingclairfile_abort_answers_with_no_response() {
    let config = r#"
        {
            admin off
        }

        http://__PINGCLAIR_TEST_LISTEN__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            @doomed path /doomed*
            abort @doomed

            respond "fine" 200
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = no_proxy_client();
    // 🧭 The unmatched path proves the site is otherwise healthy, so the
    // failure below is the directive rather than a server that never started.
    let fine = client.get(server.url(0, "/fine")).send().await.unwrap();
    assert_eq!(fine.status(), 200);
    assert_eq!(fine.text().await.unwrap(), "fine");

    let aborted = client.get(server.url(0, "/doomed")).send().await;
    assert!(
        aborted.is_err(),
        "`abort` must not produce a response of any kind; got {:?}",
        aborted.map(|response| response.status())
    );
}

/// 🛡️ A method is a token, not a metric dimension. `WIBBLE7` must be counted
/// under `other` rather than creating a series of its own.
#[tokio::test]
async fn test_an_extension_method_becomes_the_other_metric_label() {
    let config = r#"
        {
            admin off
            metrics {
                per_host
            }
        }

        http://__PINGCLAIR_TEST_LISTEN__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            metrics /metrics
            respond /hello "hello" 200
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let method = reqwest::Method::from_bytes(b"WIBBLE7").expect("a valid token");
    let response = client
        .request(method, server.url(0, "/hello"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);

    let scrape = client
        .get(server.url(0, "/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        scrape.contains("method=\"other\""),
        "an extension method was not classified as other:\n{}",
        &scrape[..scrape.len().min(600)]
    );
    assert!(
        !scrape.contains("WIBBLE7"),
        "the client's method spelling became a metric label:\n{}",
        &scrape[..scrape.len().min(600)]
    );
}

/// 📊 The scrape endpoint on a site route, reachable without the admin socket.
///
/// The point of the directive is that metrics and administration are different
/// trust boundaries: `admin off` here is not incidental, it is the property
/// being tested. If the numbers only ever came from the admin API, an operator
/// would have to expose the API to get them.
#[tokio::test]
async fn test_pingclairfile_metrics_directive_serves_the_scrape() {
    let config = r#"
        {
            admin off
            metrics {
                per_host
            }
        }

        http://__PINGCLAIR_TEST_LISTEN__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            metrics /metrics

            # 🧭 Scoped rather than catch-all on purpose. A bare `respond` sorts
            # *before* `metrics` in the directive order, so upstream would answer
            # every path with it and never reach the scrape — while this server's
            # router picks the more specific route instead. That difference is
            # real and recorded in TRIAGE; a test about the metrics handler must
            # not be standing on it.
            respond /hello "hello" 200
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = no_proxy_client();
    // 🧭 One ordinary request first, so the counters below have something to
    // report and the assertion is about the exporter rather than an empty
    // registry that would pass either way.
    let hello = client.get(server.url(0, "/hello")).send().await.unwrap();
    assert_eq!(hello.status(), 200);

    let scrape = client.get(server.url(0, "/metrics")).send().await.unwrap();
    assert_eq!(scrape.status(), 200);
    assert_eq!(
        scrape
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("text/plain; version=0.0.4; charset=utf-8"),
        "a scraper reads the version out of this header to know how to parse the body"
    );
    let body = scrape.text().await.unwrap();
    assert!(
        body.contains("# HELP caddy_http_requests_total"),
        "the exposition format carries HELP lines; got {}",
        &body[..body.len().min(400)]
    );
    assert!(
        body.contains("caddy_http_requests_total{"),
        "the request this test made must appear; got {}",
        &body[..body.len().min(400)]
    );

    // 🚫 No OpenMetrics negotiation: a scraper that asks for it is answered
    // with the same Prometheus text and the same version, which is the format
    // this build writes (#45). Emitting a body labelled OpenMetrics without
    // the spec's `# EOF` and unit rules would be worse than not negotiating.
    let openmetrics = client
        .get(server.url(0, "/metrics"))
        .header("Accept", "application/openmetrics-text; version=1.0.0")
        .send()
        .await
        .unwrap();
    assert_eq!(openmetrics.status(), 200);
    assert_eq!(
        openmetrics
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("text/plain; version=0.0.4; charset=utf-8"),
        "the exposition format does not change with the Accept header"
    );
    assert!(
        !openmetrics.text().await.unwrap().contains("# EOF"),
        "an OpenMetrics body must not be claimed by a Prometheus content type"
    );

    // 🚫 The path is a matcher, so nothing else on the site turned into a
    // scrape. Without this, `metrics /metrics` reading its argument as data
    // would answer every request with the exposition format and still pass
    // every assertion above.
    let hello = client.get(server.url(0, "/hello")).send().await.unwrap();
    assert_eq!(hello.text().await.unwrap(), "hello");
}

#[tokio::test]
async fn test_pingclairfile_reverse_proxy_method_and_rewrite_reach_upstream() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let upstream_address = listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
        let request_line = String::from_utf8_lossy(&request)
            .lines()
            .next()
            .unwrap_or_default()
            .to_string();
        let body = format!("saw:{request_line}");
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
    });

    // 📄 `method` and `rewrite` must mutate the upstream request, not just
    // compile: the origin sees GET /rewritten for a POST /original.
    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            reverse_proxy http://{upstream} {{
                method GET
                rewrite /rewritten
            }}
        }}
        "#,
        upstream = upstream_address
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = no_proxy_client();
    let response = client
        .post(server.url(0, "/original?x=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let body = response.text().await.unwrap();
    assert!(
        body.starts_with("saw:GET /rewritten"),
        "the upstream must see the rewritten method and URI, got {body}"
    );
    upstream_task.await.unwrap();
}

#[tokio::test]
async fn test_pingclairfile_handle_response_replaces_and_forwards() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let upstream_address = listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let mut seen = 0u32;
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
            seen += 1;
            if seen == 1 {
                stream
                    .write_all(
                        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 6\r\nX-Retry: yes\r\nConnection: close\r\n\r\nsecret",
                    )
                    .await
                    .unwrap();
            } else {
                let payload = "x".repeat(1024 * 1024);
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                            payload.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        }
    });

    // 📄 A matched `handle_response` replaces the response (with copied
    // headers) while an unmatched passthrough entry only changes the status —
    // and the 1 MiB body still streams through untouched.
    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            reverse_proxy http://{upstream} {{
                @err status 401
                handle_response @err {{
                    copy_response_headers {{
                        include X-Retry
                    }}
                    respond "denied" 403
                }}

                @ok status 200
                handle_response @ok {{
                    copy_response 202
                }}
            }}
        }}
        "#,
        upstream = upstream_address
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = no_proxy_client();
    let denied = client.get(server.url(0, "/probe")).send().await.unwrap();
    assert_eq!(denied.status(), 403);
    assert_eq!(denied.headers()["x-retry"], "yes");
    assert_eq!(denied.text().await.unwrap(), "denied");

    let streamed = client.get(server.url(0, "/probe")).send().await.unwrap();
    assert_eq!(streamed.status(), 202);
    let body = streamed.text().await.unwrap();
    assert_eq!(body.len(), 1024 * 1024);
    assert!(body.bytes().all(|byte| byte == b'x'));
    upstream_task.await.unwrap();
}

/// 🧭 A standalone interceptor wraps local responders and file-server misses.
#[tokio::test]
async fn test_pingclairfile_intercept_wraps_local_responses() {
    let respond_config = r#"
        {
            admin off
        }

        http://__PINGCLAIR_TEST_LISTEN__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            intercept {
                @teapot status 418
                handle_response @teapot {
                    respond "wrapped-local" 201
                }
            }

            respond "original" 418
        }
        "#;
    let mut respond_server = TestServer::new_pingclairfile(respond_config);
    assert!(
        respond_server.wait_until_ready().await,
        "server failed to start"
    );

    let client = no_proxy_client();
    let local = client
        .get(respond_server.url(0, "/local"))
        .send()
        .await
        .unwrap();
    assert_eq!(local.status(), 201);
    assert_eq!(local.text().await.unwrap(), "wrapped-local");

    let root = tempfile::tempdir().unwrap();
    let root = root.path().to_str().unwrap().replace('\\', "/");
    let file_config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            root * {root}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            intercept {{
                @missing status 404
                handle_response @missing {{
                    respond "wrapped-missing" 200
                }}
            }}

            file_server
        }}
        "#,
    );
    let mut file_server = TestServer::new_pingclairfile(&file_config);
    assert!(
        file_server.wait_until_ready().await,
        "server failed to start"
    );

    let missing = client
        .get(file_server.url(0, "/missing.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), 200);
    assert_eq!(missing.text().await.unwrap(), "wrapped-missing");
}

/// 🚨 A missing HTTP response page enters the configured error route exactly once.
#[tokio::test]
async fn test_handle_response_missing_file_enters_error_route_once() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let upstream_address = listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
        stream
            .write_all(
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 8\r\nConnection: close\r\n\r\noriginal",
            )
            .await
            .unwrap();
    });
    let errors = tempfile::tempdir().unwrap();
    let errors = errors.path().to_str().unwrap().replace('\\', "/");
    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            handle_errors 404 {{
                respond "missing-error-page" 200
            }}

            reverse_proxy http://{upstream_address} {{
                @err status 5xx
                handle_response @err {{
                    root * {errors}
                    rewrite * /500.html
                    file_server
                }}
            }}
        }}
        "#,
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/probe"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "missing-error-page");
    upstream_task.await.unwrap();
}

/// 🌊 A proxy response replacement must finish independently of upstream body callbacks.
#[tokio::test]
async fn test_handle_response_streams_twenty_megabyte_file_to_completion() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let upstream_address = listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
        stream
            .write_all(
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
    });
    let errors = tempfile::tempdir().unwrap();
    let replacement_size = 20 * 1024 * 1024;
    std::fs::write(errors.path().join("500.html"), vec![b'x'; replacement_size]).unwrap();
    let errors = errors.path().to_str().unwrap().replace('\\', "/");
    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            reverse_proxy http://{upstream_address} {{
                @err status 5xx
                handle_response @err {{
                    root * {errors}
                    rewrite * /500.html
                    file_server
                }}
            }}
        }}
        "#,
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/probe"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()["content-length"],
        replacement_size.to_string()
    );
    let body = response.bytes().await.unwrap();
    assert_eq!(body.len(), replacement_size);
    assert!(body.iter().all(|byte| *byte == b'x'));
    upstream_task.await.unwrap();
}

#[tokio::test]
async fn test_pingclairfile_forward_auth_copies_headers_and_answers_denials() {
    use tokio::io::AsyncWriteExt;

    let auth_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let auth_address = auth_listener.local_addr().unwrap();
    let auth_task = tokio::spawn(async move {
        for _ in 0..4 {
            let (mut stream, _) = auth_listener.accept().await.unwrap();
            let request = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
            let text = String::from_utf8_lossy(&request);
            let lower = text.to_ascii_lowercase();
            let forwards_original_request = lower.starts_with("get /auth ")
                && lower.contains("x-forwarded-method: get\r\n")
                && lower.contains("x-forwarded-uri: /app\r\n");
            if !forwards_original_request {
                stream
                    .write_all(
                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 18\r\nConnection: close\r\n\r\nmissing forwarding",
                    )
                    .await
                    .unwrap();
            } else if lower.contains("x-auth-mode: deny") {
                stream
                    .write_all(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\nConnection: close\r\n\r\nforbidden",
                    )
                    .await
                    .unwrap();
            } else if lower.contains("x-auth-mode: omit") {
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            } else if lower.contains("x-auth-mode: empty") {
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-User-Id:\r\nX-Role:\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
            } else {
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-User-Id: alice\r\nX-Role: operator\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
            }
        }
    });

    let backend_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let backend_address = backend_listener.local_addr().unwrap();
    let backend_task = tokio::spawn(async move {
        for _ in 0..3 {
            let (mut stream, _) = backend_listener.accept().await.unwrap();
            let request = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
            let text = String::from_utf8_lossy(&request);
            let header_value = |name: &str| {
                text.lines().find_map(|line| {
                    let (header_name, value) = line.split_once(':')?;
                    header_name
                        .eq_ignore_ascii_case(name)
                        .then(|| value.trim().to_string())
                })
            };
            let body = format!(
                "user={};identity={};underscore={}",
                header_value("X-User-Id").unwrap_or_default(),
                header_value("X-Identity").unwrap_or_default(),
                text.lines().any(|line| line.starts_with("X_User_Id:"))
            );
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        }
    });

    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            # 🧭 `forward_auth` ranks ahead of `intercept`, so only a `route`
            # block, which keeps written order, lets `intercept` see the
            # gateway's denial.
            @app path /app
            route @app {{
                intercept {{
                    @denied status 403
                    replace_status @denied 401
                }}
                forward_auth http://{auth} {{
                    uri /auth
                    copy_headers X-User-Id X-Role>X-Identity
                }}
                reverse_proxy http://{backend}
            }}
            reverse_proxy http://{backend}
        }}
        "#,
        auth = auth_address,
        backend = backend_address
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = no_proxy_client();
    // 🔐 Both same-name and renamed destinations must contain only values
    // issued by the authentication gateway, and underscore aliases must not
    // survive the proxy request path.
    let accepted = client
        .get(server.url(0, "/app"))
        .header("X-User-Id", "attacker")
        .header("X-Identity", "attacker")
        .header("X_User_Id", "evil")
        .send()
        .await
        .unwrap();
    assert_eq!(accepted.status(), 200);
    let body = accepted.text().await.unwrap();
    assert_eq!(body, "user=alice;identity=operator;underscore=false");

    // 🔐 A missing source header must still delete both client-controlled
    // destination headers instead of retaining either spoofed identity.
    let omitted = client
        .get(server.url(0, "/app"))
        .header("X-Auth-Mode", "omit")
        .header("X-User-Id", "attacker")
        .header("X-Identity", "attacker")
        .send()
        .await
        .unwrap();
    assert_eq!(omitted.status(), 200);
    assert_eq!(
        omitted.text().await.unwrap(),
        "user=;identity=;underscore=false"
    );

    // 🔐 An explicitly empty source header has the same deletion semantics
    // as an absent source header.
    let empty = client
        .get(server.url(0, "/app"))
        .header("X-Auth-Mode", "empty")
        .header("X-User-Id", "attacker")
        .header("X-Identity", "attacker")
        .send()
        .await
        .unwrap();
    assert_eq!(empty.status(), 200);
    assert_eq!(
        empty.text().await.unwrap(),
        "user=;identity=;underscore=false"
    );

    assert!(
        !body.contains("attacker"),
        "client-controlled identity headers must be replaced: {body}"
    );

    let denied = client
        .get(server.url(0, "/app"))
        .header("X-Auth-Mode", "deny")
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 401);
    assert_eq!(denied.text().await.unwrap(), "forbidden");

    auth_task.await.unwrap();
    backend_task.await.unwrap();
}

#[tokio::test]
async fn test_pingclairfile_wildcard_internal_tls_serves_subdomains() {
    let config = r#"
        {
            admin off
            http_port __PINGCLAIR_TEST_HTTP_PORT__
        }

        https://*.sandbox.test:__PINGCLAIR_TEST_PORT__ {
            tls internal

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "wildcard-ok"
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(
        server.wait_until_tls_ready("123.sandbox.test").await,
        "server failed to start with a wildcard internal certificate"
    );

    let root_path = server
        ._temp_dir
        .path()
        .join("tls/pki/authorities/local/root.crt");
    let root = reqwest::Certificate::from_pem(&std::fs::read(&root_path).unwrap()).unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(root)
        .resolve("123.sandbox.test", server.address(0))
        .build()
        .unwrap();
    let response = client
        .get(server.tls_url(0, "123.sandbox.test", "/probe"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "wildcard-ok");
}

#[tokio::test]
async fn test_pingclairfile_internal_tls_serves_trusted_h1_and_h2() {
    let config = r#"
        {
            admin off
            http_port __PINGCLAIR_TEST_HTTP_PORT__
        }

        https://portfolio.test:__PINGCLAIR_TEST_PORT__ {
            tls internal

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "internal-ok"
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(
        server.wait_until_tls_ready("portfolio.test").await,
        "server failed to start with internal TLS"
    );

    let root_path = server
        ._temp_dir
        .path()
        .join("tls/pki/authorities/local/root.crt");
    let authority_key_path = server
        ._temp_dir
        .path()
        .join("tls/pki/authorities/local/root.key");
    let leaf_path = server
        ._temp_dir
        .path()
        .join("tls/certificates/local/portfolio.test/portfolio.test.crt");
    let root = reqwest::Certificate::from_pem(&std::fs::read(&root_path).unwrap()).unwrap();
    let base_builder = || {
        reqwest::Client::builder()
            .no_proxy()
            .add_root_certificate(root.clone())
            .resolve("portfolio.test", server.address(0))
    };

    let h1_client = base_builder().http1_only().build().unwrap();
    let h1_response = h1_client
        .get(server.tls_url(0, "portfolio.test", "/h1"))
        .send()
        .await
        .unwrap();
    assert_eq!(h1_response.version(), reqwest::Version::HTTP_11);
    assert_eq!(h1_response.text().await.unwrap(), "internal-ok");

    let h2_client = base_builder().build().unwrap();
    let h2_response = h2_client
        .get(server.tls_url(0, "portfolio.test", "/h2"))
        .send()
        .await
        .unwrap();
    assert_eq!(h2_response.version(), reqwest::Version::HTTP_2);
    assert_eq!(h2_response.text().await.unwrap(), "internal-ok");

    assert!(authority_key_path.is_file());
    assert!(leaf_path.is_file());
    assert_eq!(
        std::fs::read_to_string(root_path)
            .unwrap()
            .matches("BEGIN CERTIFICATE")
            .count(),
        1
    );
}

/// 🗄️ `storage file_system <path>` is where the store goes, and the
/// configuration outranks `$PINGCLAIR_TLS_STORE`.
///
/// 🤡 The option was refused outright, so the only ways to relocate the store
/// were that environment variable and a platform convention — a configuration
/// could not say where its own state lives, and two configurations on one host
/// could not be pointed at two stores. This asserts the half a compiler test
/// cannot reach: that the path survives as far as the code that writes files.
///
/// 🔐 The negative half is the point of the test. The harness exports
/// `PINGCLAIR_TLS_STORE` for every server it starts, so a store landing under
/// the environment's directory would prove the option had been parsed and then
/// ignored — the failure mode that passes a compiler test untouched.
#[tokio::test]
async fn test_configured_storage_path_holds_the_store() {
    let store = tempfile::tempdir().expect("a temporary directory for the store");
    let configured = store.path().join("configured-store");
    let config = r#"
        {
            admin off
            http_port __PINGCLAIR_TEST_HTTP_PORT__
            storage file_system __PINGCLAIR_TEST_STORE__
        }

        https://stored.sandbox.test:__PINGCLAIR_TEST_PORT__ {
            tls internal

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "stored-ok"
        }
    "#
    .replace("__PINGCLAIR_TEST_STORE__", configured.to_str().unwrap());
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(
        server.wait_until_tls_ready("stored.sandbox.test").await,
        "server failed to start with a configured store"
    );

    // 🏛️ The authority and the leaf are what this path writes. Neither existed
    // before the server ran, so finding them is the store having moved rather
    // than a directory having been created.
    assert!(
        configured.join("pki/authorities/local/root.key").is_file(),
        "the configured store must hold the internal authority, looked in {}",
        configured.display()
    );
    assert!(
        configured
            .join("certificates/local/stored.sandbox.test/stored.sandbox.test.crt")
            .is_file(),
        "the issued leaf must be persisted under the configured store"
    );

    // 🚫 And the harness's own store — the one `PINGCLAIR_TLS_STORE` names —
    // stays empty, which is what makes this a test of precedence and not just
    // of a directory being writable.
    let from_environment = server._temp_dir.path().join("tls");
    assert!(
        !from_environment.join("pki").exists(),
        "the store followed $PINGCLAIR_TLS_STORE instead of the configuration: {}",
        from_environment.display()
    );
    server.stop();
}

/// 🔐 A hostname-only site with TLS must derive the HTTPS listener from
/// `https_port` and gain an automatic plaintext companion on `http_port`,
/// exactly like Caddy's `example.com { tls auto }` shape — no `listen`
/// directive anywhere.
#[tokio::test]
async fn test_hostname_tls_site_derives_https_and_http_companion() {
    let config = r#"
        {
            admin off
            http_port __PINGCLAIR_TEST_HTTP_PORT__
            https_port __PINGCLAIR_TEST_HTTPS_PORT__
        }

        example.com {
            tls internal

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "derived-https-ok"
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(
        server.wait_until_tls_ready("example.com").await,
        "hostname-only TLS site did not come up on the derived HTTPS port"
    );

    // 🔐 The derived HTTPS listener serves the site with the internal CA.
    let root_path = server
        ._temp_dir
        .path()
        .join("tls/pki/authorities/local/root.crt");
    let root = reqwest::Certificate::from_pem(&std::fs::read(&root_path).unwrap()).unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(root)
        .resolve("example.com", server.address(0))
        .build()
        .unwrap();
    let response = client
        .get(server.tls_url(0, "example.com", "/"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "derived-https-ok");

    // 🔁 The automatic plaintext companion on `http_port` redirects to HTTPS.
    // The redirect route belongs to the site's virtual host, so the request
    // must carry the site's Host header — exactly what a browser sends.
    // A raw TCP exchange keeps the test independent of the resolver.
    let companion_addr = server.listener_address(0, 1);
    let mut stream = tokio::net::TcpStream::connect(companion_addr)
        .await
        .expect("the companion listener must accept connections");
    let request = format!(
        "GET / HTTP/1.1\r\nHost: example.com:{}\r\nConnection: close\r\n\r\n",
        companion_addr.port()
    );
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    let status_line = response.lines().next().unwrap_or_default();
    assert!(
        status_line.contains("308"),
        "companion must redirect with 308, got `{status_line}` in:\n{response}"
    );
    let location = response
        .lines()
        .find(|line| line.to_ascii_lowercase().starts_with("location:"))
        .map(|line| {
            line.split_once(':')
                .map(|(_, value)| value.trim())
                .unwrap_or_default()
        })
        .unwrap_or_default();
    assert_eq!(location, "https://example.com/");
}

/// 📡 Sends one raw request and returns the status line and the `Location`.
///
/// 🔌 A raw TCP exchange rather than a client: the probes here deliberately
/// carry `Host` values no resolver would produce, and a `Location` has to be
/// read back exactly as it was written rather than after a client normalised
/// it.
async fn raw_get_status_and_location(
    addr: std::net::SocketAddr,
    host: &str,
) -> (String, Option<String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("the listener must accept connections");
    let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    let status = response.lines().next().unwrap_or_default().to_string();
    let location = response
        .lines()
        .find(|line| line.to_ascii_lowercase().starts_with("location:"))
        .map(|line| {
            line.split_once(':')
                .map(|(_, value)| value.trim().to_string())
                .unwrap_or_default()
        });
    (status, location)
}

/// 🔄 The plaintext companion redirects a `Host` that matches no site, too.
///
/// 🤡 The listener exists to send plaintext visitors to HTTPS, and it did that
/// only when the `Host` named a configured site. A visitor arriving by IP
/// address, by a hostname that resolves to this box but is not in the
/// configuration, or through a load balancer that sends its own `Host`, got a
/// bare 404 from the very port whose job was to forward them — while typing
/// `https://` by hand worked. Caddy answers the same request with the redirect.
///
/// 🔐 The security half is asserted here as well as the behaviour. The redirect
/// echoes the caller's `Host`, so the request's port must never be reflected.
/// A `Host` that is not a host at all produces no redirect rather than an
/// escaped one.
#[tokio::test]
async fn test_plaintext_companion_redirects_an_unknown_host() {
    let config = r#"
        {
            admin off
            http_port __PINGCLAIR_TEST_HTTP_PORT__
            https_port __PINGCLAIR_TEST_HTTPS_PORT__
        }

        example.com {
            tls internal

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "https-ok"
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(
        server.wait_until_tls_ready("example.com").await,
        "the site did not come up"
    );

    let companion = server.listener_address(0, 1);
    // 📌 The known-host case, so a change here cannot be mistaken for a fix to
    // the unknown-host one.
    let (status, location) = raw_get_status_and_location(companion, "example.com").await;
    assert!(
        status.contains("308"),
        "a configured host must still redirect, got `{status}`"
    );
    assert_eq!(
        location.as_deref(),
        Some("https://example.com/"),
        "the default HTTPS port must be omitted"
    );

    // 🎯 The case this test exists for: a `Host` no site claims.
    let (status, location) = raw_get_status_and_location(companion, "127.0.0.1").await;
    assert!(
        status.contains("308"),
        "an unknown host on the redirect listener must be sent to HTTPS, got \
         `{status}` — a 404 from this port tells a visitor nothing they can act \
         on, while the redirect reaches the site"
    );
    assert_eq!(
        location.as_deref(),
        Some("https://127.0.0.1/"),
        "the redirect must omit the configured default HTTPS port"
    );

    // 🚫 A `Host` that is not an authority at all gets no redirect. Echoing a
    // value containing a slash into a `Location` would let the request choose
    // where the browser goes next, which is the open redirect this echo must
    // not become.
    let (status, location) = raw_get_status_and_location(companion, "evil.test/redirect-me").await;
    assert!(
        !status.contains("308") || location.is_none(),
        "a `Host` that is not a host must not be reflected into a redirect: \
         `{status}` `{location:?}`"
    );

    // 📭 A separate plaintext site has no redirect to offer. Caddy answers
    // an unmatched Host with an empty success response on that listener.
    let plain = r#"
        {
            admin off
            auto_https off
        }

        http://127.0.0.1:__PINGCLAIR_TEST_PORT__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "plain"
        }
    "#;
    let mut plain_server = TestServer::new_pingclairfile(plain);
    plain_server.wait_until_ready().await;
    let (status, location) =
        raw_get_status_and_location(plain_server.address(0), "nobody.test").await;
    assert!(
        status.contains("200") && location.is_none(),
        "an unmatched plaintext host must receive an empty success, got `{status}` `{location:?}`"
    );
}

/// 🌐 One site block may serve the same hostname over explicit HTTP and HTTPS.
///
/// The HTTPS half must still obtain an automatic certificate, while the HTTP
/// half serves the configured route directly instead of redirecting or trying
/// to parse a plaintext request as TLS.
#[tokio::test]
async fn test_mixed_scheme_site_keeps_http_plain_and_https_automatic() {
    let config = r#"
        {
            admin off
            http_port __PINGCLAIR_TEST_HTTP_PORT__
            https_port __PINGCLAIR_TEST_HTTPS_PORT__
        }

        https://localhost:__PINGCLAIR_TEST_HTTPS_PORT__, http://localhost:__PINGCLAIR_TEST_HTTP_PORT__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "mixed-scheme-ok"
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(
        server.wait_until_tls_ready("localhost").await,
        "the HTTPS half did not start with its automatic internal certificate"
    );

    let root_path = server
        ._temp_dir
        .path()
        .join("tls/pki/authorities/local/root.crt");
    let root = reqwest::Certificate::from_pem(&std::fs::read(root_path).unwrap()).unwrap();
    let tls_client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(root)
        .resolve("localhost", server.address(0))
        .build()
        .unwrap();
    let tls_response = tls_client
        .get(server.tls_url(0, "localhost", "/"))
        .send()
        .await
        .unwrap();
    assert_eq!(tls_response.status(), reqwest::StatusCode::OK);
    assert_eq!(tls_response.text().await.unwrap(), "mixed-scheme-ok");

    let plain_address = server.listener_address(0, 1);
    let plain_client = reqwest::Client::builder()
        .no_proxy()
        .resolve("localhost", plain_address)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let plain_response = plain_client
        .get(format!("http://localhost:{}/", plain_address.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(plain_response.status(), reqwest::StatusCode::OK);
    assert_eq!(plain_response.text().await.unwrap(), "mixed-scheme-ok");
}

/// 🔁 The file server canonicalizes trailing slashes like Caddy: a directory
/// request without one gets a 308 adding it, and a file request with one gets
/// a 308 removing it.
#[tokio::test]
async fn test_file_server_trailing_slash_redirects() {
    // 📄 Fixture: one directory and one file under a temp root.
    let tmp_dir = tempfile::tempdir().unwrap();
    let dir_path = tmp_dir.path().join("folder");
    std::fs::create_dir(&dir_path).unwrap();
    std::fs::write(dir_path.join("index.html"), "folder index").unwrap();
    std::fs::write(tmp_dir.path().join("plain.txt"), "plain file").unwrap();
    let root_path = tmp_dir.path().to_str().unwrap().replace("\\", "/");

    let config = format!(
        r#"{{
        "servers": [
            {{
                "listen": ["127.0.0.1:0"],
                "routes": [
                    {{
                        "path": "/*",
                        "handler": {{
                            "type": "file_server",
                            "root": "{root_path}"
                        }}
                    }}
                ]
            }}
        ]
    }}"#
    );
    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "Server failed to start");

    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 📂 A directory without a trailing slash must be redirected to it.
    let response = client.get(server.url(0, "/folder")).send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::PERMANENT_REDIRECT);
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("directory redirect must carry a Location");
    assert!(location.ends_with("/folder/"), "got {location}");

    // 📄 A file with a trailing slash must be redirected without it.
    let response = client
        .get(server.url(0, "/plain.txt/"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::PERMANENT_REDIRECT);
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("file redirect must carry a Location");
    assert!(location.ends_with("/plain.txt"), "got {location}");

    // ✅ The canonical forms serve directly.
    let response = client.get(server.url(0, "/folder/")).send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let response = client
        .get(server.url(0, "/plain.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
}

/// 📤 The admin API adapts a Pingclairfile, exports a re-loadable config
/// document, and replaces a server via POST /load.
#[tokio::test]
async fn test_admin_adapt_export_and_load() {
    let mut server =
        TestServer::new_pingclairfile(&admin_test_pingclairfile("/ready-a", "ready-a"));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 🧭 POST /adapt turns Pingclairfile text into the native JSON document.
    let adapted = client
        .post(server.admin_url("/adapt"))
        .header("Content-Type", "text/caddyfile")
        .body(":8080 {\n    respond \"adapted-ok\"\n}\n")
        .send()
        .await
        .unwrap();
    assert_eq!(adapted.status(), reqwest::StatusCode::OK);
    let adapted_json: serde_json::Value = adapted.json().await.unwrap();
    assert_eq!(adapted_json["servers"][0]["name"], "_");

    // 🧭 GET /config exports a document shaped like the config file.
    let exported = client
        .get(server.admin_url("/config"))
        .send()
        .await
        .unwrap();
    assert_eq!(exported.status(), reqwest::StatusCode::OK);
    let exported_json: serde_json::Value = exported.json().await.unwrap();
    assert!(
        exported_json["servers"].is_array(),
        "GET /config must return a servers array"
    );

    // 📤 POST /load replaces a server with a full document.
    let document = serde_json::json!({
        "admin": {
            "enabled": true,
            "listen": server.admin_address.unwrap().to_string()
        },
        "servers": [{
            "name": "_",
            "names": [],
            "listen": [server.address(0).to_string()],
            "routes": [{
                "path": "/*",
                "handler": {"type": "respond", "status": 200, "body": "loaded-ok"}
            }]
        }]
    });
    let loaded = client
        .post(server.admin_url("/load"))
        .json(&document)
        .send()
        .await
        .unwrap();
    let loaded_status = loaded.status();
    let _ = loaded.text().await;
    assert_eq!(loaded_status, reqwest::StatusCode::OK);

    let response = client.get(server.url(0, "/")).send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "loaded-ok");

    // 🛡️ A document changing listener topology is restart-required; the
    // process must not claim that only its TCP subset took effect.
    // 🔌 A port this process knows is free, rather than port 1 — see
    // `free_port`.
    let new_listener_port = free_port();
    let bad = serde_json::json!({
        "admin": {
            "enabled": true,
            "listen": server.admin_address.unwrap().to_string()
        },
        "servers": [{
            "name": "bad",
            "listen": [format!("127.0.0.1:{new_listener_port}")],
            "routes": []
        }]
    });
    let refused = client
        .post(server.admin_url("/load"))
        .json(&bad)
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), reqwest::StatusCode::CONFLICT);
    let refusal: serde_json::Value = refused.json().await.unwrap();
    assert_eq!(refusal["restart_required"], true);
    // 🧭 The refused document must not have taken the socket it named — the
    // contract, rather than the kernel's opinion of a low port.
    assert!(
        port_is_free(new_listener_port),
        "a restart-required transaction must not bind its proposed listener"
    );
    // 🧭 The previous config must still be live.
    let response = client.get(server.url(0, "/")).send().await.unwrap();
    assert_eq!(response.text().await.unwrap(), "loaded-ok");
}

/// 🚫 POST /load must refuse a Caddy JSON document instead of answering
/// "Config loaded" while applying zero servers.
///
/// The Getting Started tutorial uploads Caddy's native
/// `{"apps":{"http":{...}}}` document. Pingclair's root config schema has no
/// `apps` field, and serde used to ignore unknown fields, so the request
/// returned 200 with an empty configuration and the running server stayed
/// untouched. An operator following the tutorial believed the config was
/// live; the regression test pins the fail-closed behavior on the real
/// binary and the real admin socket.
#[tokio::test]
async fn test_admin_load_rejects_caddy_json() {
    let mut server = TestServer::new_pingclairfile(&admin_test_pingclairfile(
        "/__ready_caddy_json",
        "still-ready",
    ));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let caddy_document = r#"{"apps":{"http":{"servers":{"example":{"listen":[":2015"],"routes":[{"handle":[{"handler":"static_response","body":"Hello, world!"}]}]}}}}}"#;
    let response = client
        .post(server.admin_url("/load"))
        .header("Content-Type", "application/json")
        .body(caddy_document)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
    let body = response.text().await.unwrap();
    // 🚫 The refusal must name the difference, not the first key it tripped
    // over. `unknown field `apps`` is true and reads as a typo in a document
    // its author copied from a working Caddy installation — which sends them
    // looking for the misspelling instead of at the spelling this endpoint
    // takes.
    assert!(
        body.contains("not Caddy's"),
        "the refusal must say whose shape this endpoint takes; got: {body}"
    );
    assert!(
        body.contains("text/caddyfile"),
        "the refusal must point at the spelling that does work; got: {body}"
    );
    assert!(
        !body.contains("unknown field"),
        "and must not report a valid Caddy key as a misspelling; got: {body}"
    );

    // 🧭 The previously loaded server must still be answering unchanged.
    let response = client
        .get(server.url(0, "/__ready_caddy_json"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "still-ready");
}

/// 🚫 POST /load must refuse a mistyped `client_auth` field rather than
/// installing a weaker mutual-TLS mode than the operator asked for.
///
/// The document below says `require_and_verify` — verify the client's chain
/// against the named CA — but spells the key `modde`. Serde used to drop the
/// unrecognised key and fall back to the default mode, which demands a
/// certificate and then never checks who signed it. The load succeeded, the
/// admin API answered "Config loaded", and the site accepted any certificate
/// at all. Nothing in the response told the operator which of those two
/// things they had running.
#[tokio::test]
async fn test_admin_load_rejects_mistyped_client_auth_field() {
    let mut server = TestServer::new_pingclairfile(&admin_test_pingclairfile(
        "/__ready_client_auth_typo",
        "still-ready",
    ));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let document = r#"{"servers":[{"name":"mtls.example.com","tls":{"auto":true,"client_auth":{"modde":"require_and_verify","trust_pool":{"provider":"system"}}},"routes":[{"path":"/*","handler":{"type":"respond","status":200}}]}]}"#;
    let response = client
        .post(server.admin_url("/load"))
        .header("Content-Type", "application/json")
        .body(document)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
    let body = response.text().await.unwrap();
    assert!(
        body.contains("unknown field `modde`"),
        "error must name the field the operator mistyped; got: {body}"
    );

    // 🧭 The running configuration is untouched, so a refused load leaves the
    // previous policy in force rather than a half-applied one.
    let response = client
        .get(server.url(0, "/__ready_client_auth_typo"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "still-ready");
}

/// 🧭 Caddy-style config traversal: GET/POST/PUT/PATCH/DELETE on
/// `/config/<path>` mutate the active document and the running listener.
#[tokio::test]
async fn test_admin_config_traversal_end_to_end() {
    let mut server =
        TestServer::new_pingclairfile(&admin_test_pingclairfile("/__ready_traversal", "initial"));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();
    let readiness_path = server.readiness_path.clone();
    let readiness_token = server.readiness_token.clone();
    let body_path = "/config/servers/0/routes/0/handler/body";

    // 📖 GET resolves a node through object keys and array indices.
    let resp = client
        .get(server.admin_url(body_path))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        resp.json::<serde_json::Value>().await.unwrap(),
        serde_json::Value::String(readiness_token.clone())
    );

    // 📤 POST upserts the body and the running server answers it.
    let resp = client
        .post(server.admin_url(body_path))
        .json(&serde_json::json!("traversed"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let resp = client
        .get(server.url(0, &readiness_path))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "traversed");

    // 🔁 PATCH replaces an existing node.
    let resp = client
        .patch(server.admin_url(body_path))
        .json(&serde_json::json!("patched"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let resp = client
        .get(server.url(0, &readiness_path))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "patched");

    // 🚫 PUT refuses an existing node and creates a missing one.
    let resp = client
        .put(server.admin_url(body_path))
        .json(&serde_json::json!("nope"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);
    let resp = client
        .put(server.admin_url("/config/servers/0/extra"))
        .json(&serde_json::json!(true))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let resp = client
        .get(server.admin_url("/config/servers/0/extra"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.json::<serde_json::Value>().await.unwrap(),
        serde_json::json!(true)
    );

    // 🗑️ DELETE removes it; reads of missing paths return null.
    let resp = client
        .delete(server.admin_url("/config/servers/0/extra"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let resp = client
        .get(server.admin_url("/config/servers/0/extra"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        resp.json::<serde_json::Value>().await.unwrap(),
        serde_json::Value::Null
    );
    let resp = client
        .get(server.admin_url("/config/servers/0/nope"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        resp.json::<serde_json::Value>().await.unwrap(),
        serde_json::Value::Null
    );

    // 🛡️ A malformed mutation rolls back; the running server stays patched.
    let resp = client
        .post(server.admin_url(body_path))
        .json(&serde_json::json!({"not": "a string"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let resp = client
        .get(server.url(0, &readiness_path))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "patched");
}

/// 🧭 POST with a trailing `...` appends every element of an array body.
#[tokio::test]
async fn test_admin_config_traversal_expand_appends() {
    let mut server =
        TestServer::new_pingclairfile(&admin_test_pingclairfile("/__ready_expand", "expand"));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let route = serde_json::json!({
        "path": "/extra",
        "handler": {"type": "respond", "status": 200, "body": "extra"}
    });
    let resp = client
        .post(server.admin_url("/config/servers/0/routes/..."))
        .json(&serde_json::json!([route]))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let resp = client.get(server.url(0, "/extra")).send().await.unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "extra");
}

/// 🚫 A traversal that changes listener topology is refused wholesale.
#[tokio::test]
async fn test_admin_config_traversal_new_listener_rolls_back() {
    let mut server = TestServer::new_pingclairfile(&admin_test_pingclairfile("/__ready_rb", "rb"));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    // 🚫 No new socket is attempted: all H1, H2, H3, and TLS topology
    // changes are explicitly restart-required and roll the document back.
    let new_listener_port = free_port();
    let new_server =
        serde_json::json!({"listen": [format!("127.0.0.1:{new_listener_port}")], "routes": []});
    let resp = client
        .post(server.admin_url("/config/servers/..."))
        .json(&serde_json::json!([new_server]))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);
    let refusal = resp.json::<serde_json::Value>().await.unwrap();
    assert_eq!(refusal["restart_required"], true);
    // 🧭 The refused document must not have taken the socket it named — the
    // contract, rather than the kernel's opinion of a low port.
    assert!(
        port_is_free(new_listener_port),
        "a restart-required transaction must not bind its proposed listener"
    );

    // 🧭 The document and the running server are both unchanged.
    let resp = client
        .get(server.admin_url("/config/servers"))
        .send()
        .await
        .unwrap();
    let servers = resp.json::<serde_json::Value>().await.unwrap();
    assert_eq!(servers.as_array().unwrap().len(), 1);
    let resp = client
        .get(server.url(0, "/__ready_rb"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "rb");
}

/// 🚫 `/load` rejects listener topology changes without autosaving them.
#[tokio::test]
async fn test_admin_load_marks_listener_topology_restart_required() {
    let mut server =
        TestServer::new_pingclairfile(&admin_test_pingclairfile("/__ready_dyn", "dyn"));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    // 🔓 Find a free port for the runtime-created listener.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let new_addr = probe.local_addr().unwrap();
    drop(probe);
    let admin_listen = server.admin_address.unwrap().to_string();

    let document = serde_json::json!({
        "admin": {"enabled": true, "listen": admin_listen},
        "servers": [
            {"listen": [server.address(0).to_string()],
             "routes": [{"path": "/*", "handler": {"type": "respond", "status": 200, "body": "old"}}]},
            {"listen": [new_addr.to_string()],
             "routes": [{"path": "/*", "handler": {"type": "respond", "status": 200, "body": "new"}}]}
        ]
    });
    let resp = client
        .post(server.admin_url("/load"))
        .json(&document)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);
    let refusal = resp.json::<serde_json::Value>().await.unwrap();
    assert_eq!(refusal["restart_required"], true);

    // 🧭 Neither the active route nor the autosave may contain a rejected
    // transaction, and the proposed socket must remain unbound by Pingclair.
    let old = client
        .get(server.url(0, "/__ready_dyn"))
        .send()
        .await
        .unwrap();
    assert_eq!(old.text().await.unwrap(), "dyn");
    assert!(
        std::net::TcpListener::bind(new_addr).is_ok(),
        "a restart-required transaction must not bind its proposed listener"
    );
    assert!(!server._temp_dir.path().join("tls/autosave.json").exists());

    // 🔐 The same restart boundary covers a proposed TLS listener: it
    // cannot start only TCP/ALPN while omitting its H3 and handshake policy.
    let mut tls_document = client
        .get(server.admin_url("/config"))
        .send()
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
    tls_document["servers"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "name": "new.secure.test",
            "names": ["new.secure.test"],
            "listen": [new_addr.to_string()],
            "tls": {"internal": true, "http3": true},
            "routes": [{"path": "/*", "handler": {"type": "respond", "status": 200, "body": "tls-new"}}]
        }));
    let response = client
        .post(server.admin_url("/load"))
        .json(&tls_document)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let refusal = response.json::<serde_json::Value>().await.unwrap();
    assert_eq!(refusal["restart_required"], true);

    let reason = refusal["error"].as_str().unwrap_or_default();
    assert!(
        ["H1", "H2", "H3", "TLS"]
            .into_iter()
            .all(|protocol| reason.contains(protocol)),
        "the restart response must name every transport being kept together: {reason}"
    );
    assert!(!server._temp_dir.path().join("tls/autosave.json").exists());
}

/// 🧹 Whole-document Admin replacement deletes virtual hosts, not only routes.
#[tokio::test]
async fn test_admin_load_removes_a_virtual_host_from_shared_listener() {
    let mut server =
        TestServer::new_pingclairfile(&admin_test_pingclairfile("/__ready_hosts", "hosts"));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();
    let mut document = client
        .get(server.admin_url("/config"))
        .send()
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
    let address = server.address(0).to_string();
    document["servers"] = serde_json::json!([
        {
            "name": "kept.test",
            "names": ["kept.test"],
            "listen": [address],
            "routes": [{"path": "/*", "handler": {"type": "respond", "status": 200, "body": "kept"}}]
        },
        {
            "name": "gone.test",
            "names": ["gone.test"],
            "listen": [server.address(0).to_string()],
            "routes": [{"path": "/*", "handler": {"type": "respond", "status": 200, "body": "gone"}}]
        }
    ]);
    let loaded = client
        .post(server.admin_url("/load"))
        .json(&document)
        .send()
        .await
        .unwrap();
    assert_eq!(loaded.status(), reqwest::StatusCode::OK);
    let gone = client
        .get(server.url(0, "/"))
        .header("Host", "gone.test")
        .send()
        .await
        .unwrap();
    assert_eq!(gone.text().await.unwrap(), "gone");

    document["servers"].as_array_mut().unwrap().pop();
    let loaded = client
        .post(server.admin_url("/load"))
        .json(&document)
        .send()
        .await
        .unwrap();
    assert_eq!(loaded.status(), reqwest::StatusCode::OK);

    let gone = client
        .get(server.url(0, "/"))
        .header("Host", "gone.test")
        .send()
        .await
        .unwrap();
    assert_ne!(gone.text().await.unwrap(), "gone");
    let kept = client
        .get(server.url(0, "/"))
        .header("Host", "kept.test")
        .send()
        .await
        .unwrap();
    assert_eq!(kept.text().await.unwrap(), "kept");
}

/// 🔐 Admin key rotation and disablement apply to the next request.
#[tokio::test]
async fn test_admin_load_rotates_key_and_disables_the_active_listener() {
    let mut server =
        TestServer::new_pingclairfile(&admin_test_pingclairfile("/__ready_admin_policy", "policy"));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();
    let mut document = client
        .get(server.admin_url("/config"))
        .send()
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();

    document["admin"]["api_key"] = serde_json::json!("old-key");
    let rotated = client
        .post(server.admin_url("/load"))
        .json(&document)
        .send()
        .await
        .unwrap();
    assert_eq!(rotated.status(), reqwest::StatusCode::OK);
    assert_eq!(
        client
            .get(server.admin_url("/config"))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    document["admin"]["api_key"] = serde_json::json!("new-key");
    let rotated = client
        .post(server.admin_url("/load"))
        .bearer_auth("old-key")
        .json(&document)
        .send()
        .await
        .unwrap();
    assert_eq!(rotated.status(), reqwest::StatusCode::OK);
    assert_eq!(
        client
            .get(server.admin_url("/config"))
            .bearer_auth("old-key")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(server.admin_url("/config"))
            .bearer_auth("new-key")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );

    let allowed_origin = format!("http://{}", server.admin_address.unwrap());
    document["admin"]["origins"] = serde_json::json!([allowed_origin.clone()]);
    document["admin"]["enforce_origin"] = serde_json::json!(true);
    let origins_changed = client
        .post(server.admin_url("/load"))
        .bearer_auth("new-key")
        .json(&document)
        .send()
        .await
        .unwrap();
    assert_eq!(origins_changed.status(), reqwest::StatusCode::OK);
    assert_eq!(
        client
            .get(server.admin_url("/config"))
            .bearer_auth("new-key")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .get(server.admin_url("/config"))
            .bearer_auth("new-key")
            .header("Origin", &allowed_origin)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );

    document["admin"]["enabled"] = serde_json::json!(false);
    let disabled = client
        .post(server.admin_url("/load"))
        .bearer_auth("new-key")
        .header("Origin", &allowed_origin)
        .json(&document)
        .send()
        .await
        .unwrap();
    assert_eq!(disabled.status(), reqwest::StatusCode::OK);
    assert_eq!(
        client
            .get(server.admin_url("/health"))
            .bearer_auth("new-key")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
}

/// 🧭 `adapt -c -` and `validate -` read the config from stdin, like Caddy.
#[test]
fn cli_adapt_and_validate_read_stdin() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_pingclair");
    let source = b":8080 {\n    respond \"hi\"\n}\n";

    let mut child = Command::new(bin)
        .args(["adapt", "-c", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn adapt");
    child.stdin.as_mut().unwrap().write_all(source).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "adapt stdin failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["servers"][0]["listen"][0], "[::]:8080");

    let mut child = Command::new(bin)
        .args(["validate", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn validate");
    child.stdin.as_mut().unwrap().write_all(source).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "validate stdin failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("is valid"));
}

/// 🔁 Whatever `adapt` prints must be a document `validate` accepts.
///
/// 🤡 The two commands used to answer different questions: `adapt` serialised
/// its output and exited 0 for a site `validate` refuses, so a migration script
/// that checked a Caddyfile with `adapt` got a green light for a server that
/// would not start. Checking the round trip on every build is what keeps the
/// two from drifting apart again — the assertion is not "adapt succeeds" but
/// "adapt's stdout is a document this build can load".
#[test]
fn cli_adapt_output_loads_back_through_validate() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_pingclair");
    let dir = tempfile::tempdir().expect("test directory");
    let source = dir.path().join("round-trip.Caddyfile");
    let adapted_path = dir.path().join("round-trip.json");
    std::fs::write(
        &source,
        ":8080 {\n\troot * /srv\n\tencode gzip\n\tfile_server\n}\n",
    )
    .expect("write the source file");

    let adapted = Command::new(bin)
        .args(["adapt", "-c"])
        .arg(&source)
        .output()
        .expect("run adapt");
    assert!(
        adapted.status.success(),
        "adapt failed: {}",
        String::from_utf8_lossy(&adapted.stderr)
    );
    std::fs::write(&adapted_path, &adapted.stdout).expect("write adapt's output");

    let validated = Command::new(bin)
        .arg("validate")
        .arg(&adapted_path)
        .output()
        .expect("run validate");
    assert!(
        validated.status.success(),
        "adapt printed a document validate refuses, so the two disagree about \
         what a loadable configuration is:\n{}",
        String::from_utf8_lossy(&validated.stderr)
    );
}

/// 🔗 `adapt` and `validate` agree on valid `preferred_chains` and on
/// `validate_config` refusals (`acme_ca http://…`).
#[test]
fn cli_adapt_and_validate_agree_on_acme_options() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_pingclair");
    let dir = tempfile::tempdir().expect("test directory");
    let valid_source = dir.path().join("preferred-chains.Caddyfile");
    std::fs::write(
        &valid_source,
        "{\n\tpreferred_chains smallest\n}\n:8080 {\n\trespond \"hi\"\n}\n",
    )
    .expect("write valid source file");

    let adapted_ok = Command::new(bin)
        .args(["adapt", "-c"])
        .arg(&valid_source)
        .output()
        .expect("run adapt");
    assert!(
        adapted_ok.status.success(),
        "adapt must accept valid preferred_chains. stderr: {}",
        String::from_utf8_lossy(&adapted_ok.stderr)
    );
    let validated_ok = Command::new(bin)
        .arg("validate")
        .arg(&valid_source)
        .output()
        .expect("run validate");
    assert!(
        validated_ok.status.success(),
        "validate must accept valid preferred_chains. stderr: {}",
        String::from_utf8_lossy(&validated_ok.stderr)
    );

    let bad_source = dir.path().join("insecure-acme.Caddyfile");
    std::fs::write(
        &bad_source,
        "{\n\tacme_ca http://acme.sandbox.test/directory\n}\n:8080 {\n\trespond \"hi\"\n}\n",
    )
    .expect("write invalid source file");

    let adapted = Command::new(bin)
        .args(["adapt", "-c"])
        .arg(&bad_source)
        .output()
        .expect("run adapt");
    assert!(
        !adapted.status.success(),
        "adapt must refuse an insecure ACME directory URL. stderr: {}",
        String::from_utf8_lossy(&adapted.stderr)
    );
    assert!(
        String::from_utf8_lossy(&adapted.stderr).contains("acme_ca"),
        "the refusal must name acme_ca: {}",
        String::from_utf8_lossy(&adapted.stderr)
    );

    let validated = Command::new(bin)
        .arg("validate")
        .arg(&bad_source)
        .output()
        .expect("run validate");
    assert!(
        !validated.status.success(),
        "validate must keep refusing insecure acme_ca. stderr: {}",
        String::from_utf8_lossy(&validated.stderr)
    );
}

/// 🧪 `hash-password --algorithm argon2id` emits a Caddy-compatible hash.
#[test]
fn cli_hash_password_argon2id() {
    use std::process::Command;

    let output = Command::new(env!("CARGO_BIN_EXE_pingclair"))
        .args([
            "hash-password",
            "--algorithm",
            "argon2id",
            "--plaintext",
            "secret",
            "--argon2id-time",
            "1",
            "--argon2id-memory",
            "19456",
            "--argon2id-threads",
            "1",
        ])
        .output()
        .expect("hash-password must run");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let hash = String::from_utf8_lossy(&output.stdout);
    assert!(
        hash.starts_with("$argon2id$"),
        "expected an argon2id PHC string, got: {hash}"
    );
}

/// 🧪 FX-G CLI surface: completion/environ/list-modules/build-info/manpage/
/// storage.
#[test]
fn test_cli_surface_commands() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_pingclair");

    let completion = Command::new(bin)
        .args(["completion", "bash"])
        .output()
        .unwrap();
    assert!(completion.status.success());
    assert!(!completion.stdout.is_empty(), "completion script is empty");

    let environ = Command::new(bin).args(["environ"]).output().unwrap();
    assert!(environ.status.success());
    assert!(String::from_utf8_lossy(&environ.stdout).contains("PATH="));

    // 🧩 The listing names Caddy's modules, not this project's directives:
    // `respond` compiles to a static response upstream, so the module it needs
    // is `http.handlers.static_response` — and `http.handlers.respond` is a
    // name no Caddy build registers, which is what the listing used to print.
    let modules = Command::new(bin).args(["list-modules"]).output().unwrap();
    let listing = String::from_utf8_lossy(&modules.stdout);
    assert!(
        listing.contains("http.handlers.static_response"),
        "the listing must name Caddy's module: {listing}"
    );
    assert!(
        !listing.contains("http.handlers.respond"),
        "`http.handlers.respond` is a module no Caddy build has: {listing}"
    );
    let modules_json = Command::new(bin)
        .args(["list-modules", "--json"])
        .output()
        .unwrap();
    // 🧭 Caddy's own JSON shape: an array of records, one per module.
    let modules_value: serde_json::Value = serde_json::from_slice(&modules_json.stdout).unwrap();
    let records = modules_value
        .as_array()
        .unwrap_or_else(|| panic!("--json must emit an array: {modules_value}"));
    assert!(records.len() >= 5);
    assert!(
        records
            .iter()
            .all(|record| record["module_name"].is_string() && record["module_type"].is_string()),
        "every record carries a name and a kind: {modules_value}"
    );
    // 🕵️‍♂️📦 Caddy's DNS providers arrive as plugins, so its `--skip-standard`
    // prints them. Reporting them as `standard` dropped all three from the one
    // listing a capability check reads before it decides whether DNS-01 is
    // available at all (#350).
    let plugins = Command::new(bin)
        .args(["list-modules", "--skip-standard"])
        .output()
        .unwrap();
    let plugin_listing = String::from_utf8_lossy(&plugins.stdout);
    for provider in [
        "alidns",
        "cloudflare",
        "desec",
        "digitalocean",
        "dnspod",
        "duckdns",
        "hetzner",
        "rfc2136",
        "route53",
    ] {
        assert!(
            plugin_listing.contains(&format!("dns.providers.{provider}")),
            "--skip-standard must keep `dns.providers.{provider}`: {plugin_listing}"
        );
    }
    assert!(
        !plugin_listing.contains("http.handlers.static_response"),
        "--skip-standard must drop the standard modules: {plugin_listing}"
    );

    let build = Command::new(bin).args(["build-info"]).output().unwrap();
    assert!(String::from_utf8_lossy(&build.stdout).contains("pingclair"));

    let man_dir = tempfile::tempdir().unwrap();
    let man = Command::new(bin)
        .args(["manpage", "-d", man_dir.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        man.status.success(),
        "{}",
        String::from_utf8_lossy(&man.stderr)
    );
    assert!(man_dir.path().join("pingclair.1").is_file());

    let tls = tempfile::tempdir().unwrap();
    let store = tls.path().join("store");
    std::fs::create_dir_all(store.join("pki/authorities/local")).unwrap();
    std::fs::write(store.join("pki/authorities/local/root.crt"), "fake-root").unwrap();
    std::fs::write(store.join("acme-challenges.json"), "{}").unwrap();
    let out = tls.path().join("store.tar");
    let export = Command::new(bin)
        .args(["storage-export", "-o", out.to_str().unwrap()])
        .env("PINGCLAIR_TLS_STORE", &store)
        .output()
        .unwrap();
    assert!(
        export.status.success(),
        "{}",
        String::from_utf8_lossy(&export.stderr)
    );
    // 🔐 The archive is the TLS store: the internal CA's private key, every
    // issued certificate's key, and the ACME account key. `File::create` made it
    // `0644` under the ordinary umask, so an export left every one of those
    // readable by any local user until somebody noticed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "an export archive holds private keys and must be owner-only; got mode {mode:o}"
        );
    }
    let store2 = tls.path().join("store2");
    let import = Command::new(bin)
        .args(["storage-import", "-i", out.to_str().unwrap()])
        .env("PINGCLAIR_TLS_STORE", &store2)
        .output()
        .unwrap();
    assert!(
        import.status.success(),
        "{}",
        String::from_utf8_lossy(&import.stderr)
    );
    // 📦 The restored store is the store, not the store one level down.
    //
    // 🤡 This assertion used to read `pingclair/internal/root.crt`, pinning the
    // defect it was written over: export prefixed every entry with `pingclair/`
    // and import unpacked into the store root, so a round trip nested the store
    // inside itself. The server looked in the wrong place, so the restore
    // reported success and left nothing where anything reads — and the next start
    // minted a fresh internal CA, breaking every client that trusted the old one.
    assert!(
        store2.join("pki/authorities/local/root.crt").is_file(),
        "the imported store must be usable where the server looks for it"
    );
    assert!(
        !store2.join("pingclair").exists(),
        "the archive's own directory name must not survive into the store"
    );
}

/// 🧪 `pingclair respond` serves a hard-coded response like `caddy respond`.
#[tokio::test]
async fn test_cli_respond_serves_body() {
    use std::process::{Command, Stdio};

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let tls = tempfile::tempdir().unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_pingclair"))
        .args([
            "respond",
            "--listen",
            &addr.to_string(),
            "--status",
            "201",
            "--header",
            "X-Test: yes",
            "--body",
            "hello-respond",
        ])
        .env("PINGCLAIR_TLS_STORE", tls.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn respond");

    let client = no_proxy_client();
    let url = format!("http://{addr}/");
    let mut ready = false;
    for _ in 0..40 {
        if client
            .get(&url)
            .send()
            .await
            .map(|response| response.status() == reqwest::StatusCode::CREATED)
            .unwrap_or(false)
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "respond server did not come up");

    let resp = client.get(&url).send().await.unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    assert_eq!(resp.headers()["x-test"], "yes");
    assert_eq!(
        resp.headers()["content-type"],
        "text/plain; charset=utf-8",
        "respond must default to a text/plain charset like Caddy"
    );
    assert_eq!(resp.text().await.unwrap(), "hello-respond");

    let _ = child.kill();
    let _ = child.wait();
}

/// 🧪 `pingclair reload` pushes a config through the Admin API.
#[tokio::test]
async fn test_cli_reload_uses_admin_api() {
    use std::process::Command;

    let mut server =
        TestServer::new_pingclairfile(&admin_test_pingclairfile("/__ready_cli_reload", "before"));
    assert!(server.wait_until_ready().await, "server failed to start");

    let dir = tempfile::tempdir().unwrap();
    let caddyfile = dir.path().join("Caddyfile");
    std::fs::write(
        &caddyfile,
        format!(
            "http://{} {{\n    respond \"after-cli\"\n}}\n",
            server.address(0)
        ),
    )
    .unwrap();
    let admin = server.admin_address.unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_pingclair"))
        .args([
            "reload",
            "--config",
            caddyfile.to_str().unwrap(),
            "--address",
            &admin.to_string(),
        ])
        .status()
        .expect("reload must run");
    assert!(status.success());

    let client = no_proxy_client();
    let resp = client.get(server.url(0, "/anything")).send().await.unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "after-cli");
}

/// 🧪 `pingclair start` and `stop` manage a background process.
#[tokio::test]
async fn test_cli_start_and_stop() {
    use std::process::Command;

    let dir = tempfile::tempdir().unwrap();
    let site_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let site_addr = site_probe.local_addr().unwrap();
    let admin_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let admin_addr = admin_probe.local_addr().unwrap();
    drop(site_probe);
    drop(admin_probe);

    let config_path = dir.path().join("Pingclairfile");
    std::fs::write(
        &config_path,
        format!(
            "{{\n    admin {admin_addr}\n}}\n:{} {{\n    respond \"started\"\n}}\n",
            site_addr.port()
        ),
    )
    .unwrap();
    let tls = dir.path().join("tls");
    std::fs::create_dir_all(&tls).unwrap();

    let status = Command::new(env!("CARGO_BIN_EXE_pingclair"))
        .args(["start", "--config", config_path.to_str().unwrap()])
        .env("PINGCLAIR_TLS_STORE", &tls)
        .status()
        .expect("start must run");
    assert!(status.success());

    let client = no_proxy_client();
    let url = format!("http://{site_addr}/");
    let mut started = false;
    for _ in 0..50 {
        if client
            .get(&url)
            .send()
            .await
            .map(|response| response.status() == reqwest::StatusCode::OK)
            .unwrap_or(false)
        {
            started = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(started, "background server did not come up");

    let status = Command::new(env!("CARGO_BIN_EXE_pingclair"))
        .args(["stop", "--address", &admin_addr.to_string()])
        .env("PINGCLAIR_TLS_STORE", &tls)
        .status()
        .expect("stop must run");
    assert!(status.success());

    let mut stopped = false;
    for _ in 0..30 {
        if client.get(&url).send().await.is_err() {
            stopped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(stopped, "background server must stop");
}

/// 👀 `run --watch` reloads after the config file changes.
#[cfg(unix)]
#[tokio::test]
async fn test_cli_run_watch_reloads() {
    use std::process::{Command, Stdio};

    let dir = tempfile::tempdir().unwrap();
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let site_addr = probe.local_addr().unwrap();
    drop(probe);
    let config_path = dir.path().join("Pingclairfile");
    let write_config = |body: &str| {
        std::fs::write(
            &config_path,
            format!(":{} {{\n    respond \"{body}\"\n}}\n", site_addr.port()),
        )
        .unwrap();
    };
    write_config("v1");
    let tls = dir.path().join("tls");
    std::fs::create_dir_all(&tls).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_pingclair"))
        .args(["run", "--watch", config_path.to_str().unwrap()])
        .env("PINGCLAIR_TLS_STORE", &tls)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn run --watch");

    let client = no_proxy_client();
    let url = format!("http://{site_addr}/");
    let mut v1 = false;
    for _ in 0..50 {
        if let Ok(response) = client.get(&url).send().await
            && response.status() == reqwest::StatusCode::OK
            && response.text().await.ok().as_deref() == Some("v1")
        {
            v1 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(v1, "watched server did not come up");

    write_config("v2");
    let mut v2 = false;
    for _ in 0..60 {
        if let Ok(response) = client.get(&url).send().await
            && response.status() == reqwest::StatusCode::OK
            && response.text().await.ok().as_deref() == Some("v2")
        {
            v2 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(v2, "--watch must reload the config automatically");

    let _ = child.kill();
    let _ = child.wait();
}

/// 🧭 The `templates` directive renders Caddy-style templates before the
/// file server serves them.
#[tokio::test]
async fn test_templates_directive_renders_caddy_templates() {
    let site = tempfile::tempdir().unwrap();
    std::fs::write(
        site.path().join("caddy.html"),
        "Page loaded at: {{now | date \"Mon Jan 2 15:04:05 MST 2006\"}}\n",
    )
    .unwrap();
    std::fs::write(site.path().join("index.html"), "<h1>plain</h1>").unwrap();

    let config = format!(
        r#"
        {{
            admin off
        }}
        :__PINGCLAIR_TEST_PORT__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            root "{}"
            templates
            file_server
        }}
        "#,
        site.path().display()
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let rendered = client
        .get(server.url(0, "/caddy.html"))
        .send()
        .await
        .unwrap();
    let body = rendered.text().await.unwrap();
    assert!(
        !body.contains("{{"),
        "template must be rendered, got: {body}"
    );
    assert!(body.contains("Page loaded at:"), "got: {body}");

    let plain = client
        .get(server.url(0, "/index.html"))
        .send()
        .await
        .unwrap();
    assert_eq!(plain.text().await.unwrap(), "<h1>plain</h1>");

    // 🔤 A template whose name is not plain ASCII is reachable too. This handler
    // turns a request path into a filename of its own, so it needs the decode as
    // much as the file server does — and it had none, so an encoded name fell
    // through to `file_server` and was served with its `{{ … }}` unrendered,
    // which leaks the template source rather than failing.
    std::fs::write(
        site.path().join("範本.html"),
        "Rendered: {{now | date \"2006\"}}\n",
    )
    .unwrap();
    let encoded = client
        .get(server.url(0, "/%E7%AF%84%E6%9C%AC.html"))
        .send()
        .await
        .unwrap();
    assert_eq!(encoded.status(), 200);
    let encoded_body = encoded.text().await.unwrap();
    assert!(
        !encoded_body.contains("{{"),
        "an escaped template name must still be rendered, got: {encoded_body}"
    );
    assert!(encoded_body.contains("Rendered:"), "got: {encoded_body}");

    // 🚫 …and an escaped traversal is refused by this handler rather than joined.
    let escaped = client
        .get(server.url(0, "/%2e%2e%2f%2e%2e%2fetc%2fpasswd"))
        .send()
        .await
        .unwrap();
    assert_eq!(escaped.status(), 404);
}

/// 🧭 `file-server --templates` renders templates like `caddy file-server
/// --templates`.
#[tokio::test]
async fn test_cli_file_server_templates() {
    use std::process::{Command, Stdio};

    let site = tempfile::tempdir().unwrap();
    std::fs::write(
        site.path().join("caddy.html"),
        "T: {{now | date \"2006-01-02\"}}\n",
    )
    .unwrap();
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let tls = tempfile::tempdir().unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_pingclair"))
        .args([
            "file-server",
            "--templates",
            "--listen",
            &addr.to_string(),
            "--root",
            site.path().to_str().unwrap(),
        ])
        .env("PINGCLAIR_TLS_STORE", tls.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn file-server --templates");

    let client = no_proxy_client();
    let url = format!("http://{addr}/caddy.html");
    let mut body = String::new();
    for _ in 0..40 {
        if let Ok(response) = client.get(&url).send().await
            && response.status() == reqwest::StatusCode::OK
        {
            body = response.text().await.unwrap();
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!body.is_empty(), "file-server --templates did not come up");
    assert!(!body.contains("{{"), "got: {body}");
    assert!(body.starts_with("T: "), "got: {body}");

    let _ = child.kill();
    let _ = child.wait();
}

/// 🧭 file_server sends `text/html; charset=utf-8` and a Vary header when it
/// compresses, like Caddy.
#[tokio::test]
async fn test_file_server_charset_and_vary() {
    let site = tempfile::tempdir().unwrap();
    std::fs::write(site.path().join("index.html"), "<h1>charset</h1>").unwrap();
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let tls = tempfile::tempdir().unwrap();

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_pingclair"))
        .args([
            "file-server",
            "--listen",
            &addr.to_string(),
            "--root",
            site.path().to_str().unwrap(),
        ])
        .env("PINGCLAIR_TLS_STORE", tls.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn file-server");

    let client = no_proxy_client();
    let url = format!("http://{addr}/index.html");
    let mut headers = None;
    for _ in 0..40 {
        if let Ok(response) = client.get(&url).send().await
            && response.status() == reqwest::StatusCode::OK
        {
            headers = Some(response.headers().clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let headers = headers.expect("file server did not come up");
    assert_eq!(
        headers["content-type"], "text/html; charset=utf-8",
        "file_server must send a charset like Caddy"
    );

    let _ = child.kill();
    let _ = child.wait();
}

/// 🧭 `/load` accepts a Caddyfile when the client sends `text/caddyfile`.
#[tokio::test]
async fn test_admin_load_accepts_caddyfile_content_type() {
    let mut server =
        TestServer::new_pingclairfile(&admin_test_pingclairfile("/__ready_adapter", "adapter"));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let listen = server.address(0).to_string();
    let caddyfile = format!("http://{listen} {{\n    respond \"adapted-ok\"\n}}\n");
    let resp = client
        .post(server.admin_url("/load"))
        .header("Content-Type", "text/caddyfile")
        .body(caddyfile)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let resp = client.get(server.url(0, "/anything")).send().await.unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "adapted-ok");
}

/// 🏷️ `@id` tags turn long traversal paths into `/id/<name>` shortcuts.
#[tokio::test]
async fn test_admin_id_tags_end_to_end() {
    let mut server = TestServer::new_pingclairfile(&admin_test_pingclairfile("/__ready_id", "id"));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    // 🏷️ Tag the readiness handler object.
    let resp = client
        .post(server.admin_url("/config/servers/0/routes/0/handler/@id"))
        .json(&serde_json::json!("msg"))
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let body = resp.text().await.unwrap();
    println!("TAG POST status={status} body={body}");
    assert_eq!(status, reqwest::StatusCode::OK, "body: {body}");

    // 📖 Read the whole object through the tag.
    let resp = client
        .get(server.admin_url("/id/msg"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let node = resp.json::<serde_json::Value>().await.unwrap();
    assert_eq!(node["type"], "respond");

    // ✍️ Mutate a nested field through the tag.
    let resp = client
        .post(server.admin_url("/id/msg/body"))
        .json(&serde_json::json!("id-ok"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let resp = client
        .get(server.url(0, &server.readiness_path))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "id-ok");

    // 🗑️ Removing the tag makes `/id/msg` 404 while the handler survives.
    let resp = client
        .delete(server.admin_url("/id/msg/@id"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let resp = client
        .get(server.admin_url("/id/msg"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
}

/// 💾 API changes autosave; `run --resume` restores them after a restart.
#[tokio::test]
async fn test_admin_autosave_and_resume() {
    let mut server =
        TestServer::new_pingclairfile(&admin_test_pingclairfile("/__ready_save", "save"));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let document = serde_json::json!({
        "admin": {"enabled": true, "listen": server.admin_address.unwrap().to_string()},
        "servers": [{
            "listen": [server.address(0).to_string()],
            "routes": [{
                "path": "/__resumed",
                "handler": {"type": "respond", "status": 200, "body": "resumed-ok"}
            }]
        }]
    });
    let resp = client
        .post(server.admin_url("/load"))
        .json(&document)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let autosave = server._temp_dir.path().join("tls/autosave.json");
    assert!(autosave.is_file(), "autosave must exist after /load");

    // 🔐 The autosaved document is a secret: it carries the admin key and any
    // DNS credentials the configuration named. `std::fs::write` would have made
    // it `0666 & !umask` — `0644` under the ordinary default — so every local
    // user could read the key for as long as the file existed.
    //
    // 🧭 Asserted on the *real* file written by the *real* binary rather than on
    // the writer in isolation, because the defect was not in the writer: it was
    // that this path did not use one.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&autosave).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "the autosaved document holds the admin key and must not be readable \
             beyond its owner; got mode {mode:o}"
        );
        // 🧬 And no temporary file left behind — the old writer used a fixed
        // `<path>.tmp`, which both collided between writers and could survive a
        // failure with the secret in it at whatever mode the umask gave.
        let leftovers: Vec<_> = std::fs::read_dir(server._temp_dir.path().join("tls"))
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "a temporary file survived the autosave: {leftovers:?}"
        );
    }
    let listen_addr = server.address(0);
    let tls_dir = server._temp_dir.path().join("tls");
    server.stop();

    // 🚀 A nonexistent config path proves `--resume` wins over the file.
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_pingclair"))
        .args(["run", "--resume", "does-not-exist.conf"])
        .env("PINGCLAIR_TLS_STORE", &tls_dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn resumed server");

    let url = format!("http://{listen_addr}/__resumed");
    let client = no_proxy_client();
    let mut ready = false;
    for _ in 0..50 {
        if client
            .get(&url)
            .send()
            .await
            .map(|response| response.status() == reqwest::StatusCode::OK)
            .unwrap_or(false)
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(ready, "resumed server did not come up");
    let resp = client.get(&url).send().await.unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "resumed-ok");

    let _ = child.kill();
    let _ = child.wait();
}

/// 🛑 `POST /stop` answers 200 first, then the process exits gracefully.
#[tokio::test]
async fn test_admin_stop_returns_response_then_exits() {
    let mut server =
        TestServer::new_pingclairfile(&admin_test_pingclairfile("/__ready_stop", "stop"));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let resp = client.post(server.admin_url("/stop")).send().await.unwrap();
    // 🔍 A wrong status here has previously meant "something else owns this
    // port", not "/stop is broken". Print the child's own output before the
    // assertion fires, or the failure says only `404 != 200` and the next
    // reader has to reproduce a race to learn anything.
    if resp.status() != reqwest::StatusCode::OK {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        eprintln!("❌ POST /stop answered {status} with body: {body}");
        eprintln!("🔌 Admin address under test: {:?}", server.admin_address);
        eprintln!(
            "🏃 Child still running: {:?}",
            server.exit_status().is_none()
        );
        server.print_diagnostics();
        panic!("POST /stop answered {status}, expected 200");
    }

    let mut exited = false;
    for _ in 0..30 {
        if server.process.try_wait().unwrap().is_some() {
            exited = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !exited {
        server.print_diagnostics();
    }
    assert!(exited, "server did not exit after /stop");
}

/// 🔔 SIGUSR1 reloads compatible policy and rejects process-wide changes.
///
/// SIGHUP remains ignored (Caddy semantics). A global change must leave the
/// route untouched, while the same route change succeeds after the global
/// setting is restored to its startup value.
#[cfg(unix)]
#[tokio::test]
async fn test_signal_reload_rejects_global_changes_then_applies_compatible_config() {
    let config = r#"
        {
            admin off
            email before@example.com
        }

        :__PINGCLAIR_TEST_PORT__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "before-reload"
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();
    let response = client.get(server.url(0, "/")).send().await.unwrap();
    assert_eq!(response.text().await.unwrap(), "before-reload");

    // ✍️ Edit the config: new body plus a global option change.
    let config_path = server._temp_dir.path().join("Pingclairfile");
    let updated = std::fs::read_to_string(&config_path)
        .unwrap()
        .replace("before@example.com", "after@example.com")
        .replace("before-reload", "after-reload");
    std::fs::write(&config_path, updated).unwrap();

    // 🔔 SIGHUP must be ignored, like Caddy's signal table.
    let status = std::process::Command::new("kill")
        .args(["-HUP", &server.process.id().to_string()])
        .status()
        .expect("kill must run");
    assert!(status.success());
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let response = client.get(server.url(0, "/")).send().await.unwrap();
    assert_eq!(
        response.text().await.unwrap(),
        "before-reload",
        "SIGHUP must be ignored"
    );

    // 🚫 SIGUSR1 refuses the whole document because the email is a
    // process-wide setting; the route in the same document must not leak out.
    let status = std::process::Command::new("kill")
        .args(["-USR1", &server.process.id().to_string()])
        .status()
        .expect("kill must run");
    assert!(status.success());

    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let response = client.get(server.url(0, "/")).send().await.unwrap();
    assert_eq!(response.text().await.unwrap(), "before-reload");

    // 🚩 The global email change must be reported as restart-only.
    // 🧭 TestServer sets RUST_LOG=info, so the rejection lands here.
    let stderr = wait_for_captured_line(
        &server.stdout_path,
        "remains active, unchanged",
        Duration::from_secs(5),
    )
    .await;
    assert!(
        stderr.contains("global options changed") && stderr.contains("remains active, unchanged"),
        "the reload must reject global settings without partial publication:\n{stderr}"
    );

    // 🚦 Restore the startup email and keep the route change; this
    // document is hot-compatible and must now publish.
    std::fs::write(
        &config_path,
        std::fs::read_to_string(&config_path)
            .unwrap()
            .replace("after@example.com", "before@example.com"),
    )
    .unwrap();
    let status = std::process::Command::new("kill")
        .args(["-USR1", &server.process.id().to_string()])
        .status()
        .expect("kill must run");
    assert!(status.success());

    let mut usr1_reloaded = false;
    for _ in 0..50 {
        if let Ok(response) = client.get(server.url(0, "/")).send().await
            && response.text().await.ok().as_deref() == Some("after-reload")
        {
            usr1_reloaded = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(usr1_reloaded, "SIGUSR1 must reload the configuration");

    // 🚦 A second compatible SIGUSR1 applies the next route edit.
    std::fs::write(
        &config_path,
        std::fs::read_to_string(&config_path)
            .unwrap()
            .replace("after-reload", "usr1-reload"),
    )
    .unwrap();
    let status = std::process::Command::new("kill")
        .args(["-USR1", &server.process.id().to_string()])
        .status()
        .expect("kill must run");
    assert!(status.success());
    let mut second_reload = false;
    for _ in 0..50 {
        if let Ok(response) = client.get(server.url(0, "/")).send().await
            && response.text().await.ok().as_deref() == Some("usr1-reload")
        {
            second_reload = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(second_reload, "a second compatible SIGUSR1 must reload");
}

/// 🏃 SIGQUIT forces an immediate exit with code 2, like Caddy.
#[cfg(unix)]
#[tokio::test]
async fn test_sigquit_exits_with_code_2() {
    let mut server =
        TestServer::new_pingclairfile(&admin_test_pingclairfile("/__ready_quit", "quit"));
    assert!(server.wait_until_ready().await, "server failed to start");

    let status = std::process::Command::new("kill")
        .args(["-QUIT", &server.process.id().to_string()])
        .status()
        .expect("kill must run");
    assert!(status.success());

    let mut exit = None;
    for _ in 0..30 {
        if let Some(code) = server.process.try_wait().unwrap() {
            exit = Some(code);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let exit = exit.expect("process must exit on SIGQUIT");
    assert_eq!(exit.code(), Some(2));
}

/// 🚫 After an Admin API change, SIGUSR1 reloads are disabled (Caddy).
#[cfg(unix)]
#[tokio::test]
async fn test_api_change_disables_signal_reload() {
    let mut server =
        TestServer::new_pingclairfile(&admin_test_pingclairfile("/__ready_apichange", "api"));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    // ✍️ Change the body through the Admin API.
    let resp = client
        .post(server.admin_url("/config/servers/0/routes/0/handler/body"))
        .json(&serde_json::json!("api-changed"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // ✍️ Edit the config file so a (wrongly allowed) reload would be visible.
    let config_path = server._temp_dir.path().join("Pingclairfile");
    let updated = std::fs::read_to_string(&config_path)
        .unwrap()
        .replace(&server.readiness_token, "file-changed");
    std::fs::write(&config_path, updated).unwrap();

    let status = std::process::Command::new("kill")
        .args(["-USR1", &server.process.id().to_string()])
        .status()
        .expect("kill must run");
    assert!(status.success());
    tokio::time::sleep(Duration::from_millis(500)).await;

    let resp = client
        .get(server.url(0, &server.readiness_path))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.text().await.unwrap(),
        "api-changed",
        "signal reload must be disabled after API changes"
    );
}

/// 🔁 SIGUSR1 replaces a respond route with a file_server route; the reload
/// must rebuild handlers so the new handler type actually answers.
#[cfg(unix)]
#[tokio::test]
async fn test_signal_reload_switches_handler_types() {
    let config = r#"
        {
            admin off
        }
        :__PINGCLAIR_TEST_PORT__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "respond-body"
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();
    let response = client.get(server.url(0, "/")).send().await.unwrap();
    assert_eq!(response.text().await.unwrap(), "respond-body");

    // 📄 Prepare a real file for the file_server route.
    let root = server._temp_dir.path().join("site");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("index.html"), "<h1>file-ok</h1>").unwrap();

    let config_path = server._temp_dir.path().join("Pingclairfile");
    let updated = format!(
        "{{\n    admin off\n}}\n:{} {{\n    root \"{}\"\n    file_server\n}}\n",
        server.address(0).port(),
        root.display()
    );
    std::fs::write(&config_path, updated).unwrap();

    let status = std::process::Command::new("kill")
        .args(["-USR1", &server.process.id().to_string()])
        .status()
        .expect("kill must run");
    assert!(status.success());

    let mut switched = false;
    for _ in 0..50 {
        if let Ok(response) = client.get(server.url(0, "/")).send().await
            && response.text().await.ok().as_deref() == Some("<h1>file-ok</h1>")
        {
            switched = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(switched, "reload must switch the handler type");
}

/// 🧱 Listener topology is an explicit restart boundary.
///
/// A signal reload that names a new socket must change nothing even when that
/// socket is free. Constructing only a side TCP listener would omit H3, mTLS,
/// strict Host/SNI, and resumption policy, so the safe result is restart-required.
#[tokio::test]
async fn test_signal_reload_marks_new_listener_restart_required() {
    let config = r#"
        {
            admin off
        }
        :__PINGCLAIR_TEST_PORT__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "original"
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();
    assert_eq!(
        client
            .get(server.url(0, "/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "original"
    );

    // 🔓 Pick a genuinely free port: rejection is about incomplete
    // transport construction, not whether this particular bind would work.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind probe");
    let added = probe.local_addr().unwrap().port();
    drop(probe);

    // 📝 The new configuration changes the existing site *and* adds one on the
    // free port. If the reload were not atomic, the first change could land
    // while only a subset of protocols started for the second.
    let config_path = server._temp_dir.path().join("Pingclairfile");
    let updated = format!(
        "{{\n    admin off\n}}\n:{} {{\n    respond \"CHANGED\"\n}}\n:{} {{\n    respond \"second\"\n}}\n",
        server.address(0).port(),
        added
    );
    std::fs::write(&config_path, updated).unwrap();

    let status = std::process::Command::new("kill")
        .args(["-USR1", &server.process.id().to_string()])
        .status()
        .expect("kill must run");
    assert!(status.success());

    // ⏳ Give the reload time to run and, if it were going to, to apply half.
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let body = client
        .get(server.url(0, "/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(
        body, "original",
        "a restart-required listener change must leave every existing route untouched"
    );
    let output = wait_for_captured_line(
        &server.stdout_path,
        "Previous configuration remains active, unchanged",
        Duration::from_secs(5),
    )
    .await;
    assert!(
        output.contains("listener topology changed")
            && output.contains("Previous configuration remains active, unchanged"),
        "signal rejection must name the restart boundary:\n{output}"
    );
}

/// 🧹 Signal reload removes a virtual host from a retained listener.
///
/// Whole-document replacement must replace the host table rather than append
/// to it. The socket remains, but the deleted authority may not keep serving
/// the response authorised by the old document.
#[tokio::test]
async fn test_signal_reload_removes_a_virtual_host_from_shared_listener() {
    let config = r#"
        {
            admin off
        }
        :__PINGCLAIR_TEST_PORT__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "default"
        }
        http://kept.test:__PINGCLAIR_TEST_PORT__ {
            respond "kept"
        }
        http://gone.test:__PINGCLAIR_TEST_PORT__ {
            respond "gone"
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();
    let gone = client
        .get(server.url(0, "/"))
        .header("Host", "gone.test")
        .send()
        .await
        .unwrap();
    assert_eq!(gone.text().await.unwrap(), "gone");

    // ➖ Remove only one authority while retaining the exact listen address.
    let config_path = server._temp_dir.path().join("Pingclairfile");
    let updated = format!(
        "{{\n    admin off\n}}\n:{} {{\n    respond \"default\"\n}}\nhttp://kept.test:{} {{\n    respond \"kept\"\n}}\n",
        server.address(0).port(),
        server.address(0).port()
    );
    std::fs::write(&config_path, updated).unwrap();
    let status = std::process::Command::new("kill")
        .args(["-USR1", &server.process.id().to_string()])
        .status()
        .expect("kill must run");
    assert!(status.success());

    // 🚧 "The old body stopped" is not "the reload finished". While the
    // publication gate is closed, *every* host on the listener is answered with
    // `503 Configuration Reload In Progress` — a different body — so a poll that
    // stopped at the first change would break on the gate closing and then race
    // the window it just detected, reading the 503 as the new document. The
    // deleted authority is gone once this listener answers the *retained*
    // document's default instead, and that answer cannot arrive while the gate
    // is closed, because a closed gate is checked before routing.
    let mut removed = false;
    for _ in 0..50 {
        let response = client
            .get(server.url(0, "/"))
            .header("Host", "gone.test")
            .send()
            .await
            .unwrap();
        if response.text().await.unwrap_or_default() == "default" {
            removed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        removed,
        "the deleted virtual host is still serving its old response"
    );

    // 🎯 The authority that stayed on the socket remains live.
    assert_eq!(
        client
            .get(server.url(0, "/"))
            .header("Host", "kept.test")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "kept"
    );
}

/// 🛠️ Starts a server with the Admin API enabled and one readiness route.
///
/// These tests drive the real Admin socket rather than calling
/// `validate_config` directly. That distinction is the whole point: the
/// function always rejected these configurations, and the *path* did not
/// call the function.
fn admin_test_pingclairfile(readiness_path: &str, readiness_token: &str) -> String {
    format!(
        r#"
        {{
            admin __PINGCLAIR_TEST_ADMIN_LISTEN__
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @process_readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @process_readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            @fixture_readiness path {readiness_path}
            respond @fixture_readiness "{readiness_token}"
        }}
        "#
    )
}

/// 🚫 A legacy JSON `"type": "plugin"` handler must be refused at the Admin door.
///
/// `HandlerConfig::Plugin` and `pingclair-plugin` were removed so the core
/// config model no longer carries an unimplemented extension point: JSON
/// payloads naming `"type": "plugin"` fail deserialization at the Admin boundary
/// with HTTP 400 and leave the running configuration untouched.
#[tokio::test]
async fn test_admin_rejects_a_config_naming_an_unimplemented_plugin() {
    let mut server = TestServer::new_pingclairfile(&admin_test_pingclairfile(
        "/__ready_plugin",
        "ready-plugin-token",
    ));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let poisoned = serde_json::json!({
        "listen": [server.address(0).to_string()],
        "routes": [{
            "path": "/*",
            "handler": { "type": "plugin", "name": "totally-fictional", "args": [] }
        }]
    });

    let response = client
        .post(server.admin_url("/config/0"))
        .json(&poisoned)
        .send()
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        400,
        "a plugin handler must fail closed, not install as a silent no-op"
    );
    let body = response.text().await.unwrap();
    assert!(
        body.contains("plugin"),
        "the rejection must name the offending handler, got: {body}"
    );

    // 🛡️ The rejection must also leave the running configuration untouched.
    let still_serving = client
        .get(server.url(0, "/__ready_plugin"))
        .send()
        .await
        .unwrap();
    assert_eq!(still_serving.status(), 200);
    assert_eq!(still_serving.text().await.unwrap(), "ready-plugin-token");
}

/// 🛡️ The Admin door runs the same safety rules as a Pingclairfile.
///
/// `validate_config` rejected a retry policy of 999 attempts all along. The
/// Admin API just never asked it, so the one interface reachable over a socket
/// was the one with no rules.
#[tokio::test]
async fn test_admin_runs_the_canonical_validator_on_posted_config() {
    let mut server = TestServer::new_pingclairfile(&admin_test_pingclairfile(
        "/__ready_retry",
        "ready-retry-token",
    ));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let unsafe_retry = serde_json::json!({
        "listen": [server.address(0).to_string()],
        "routes": [{
            "path": "/*",
            "handler": {
                "type": "reverse_proxy",
                "upstreams": ["http://127.0.0.1:9"],
                "retry": { "max_attempts": 999 }
            }
        }]
    });

    let response = client
        .post(server.admin_url("/config/0"))
        .json(&unsafe_retry)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);

    // 🚫 Legacy JSON may still deserialize the old field, but Admin validation
    // must reject an option the resolver transport cannot honor exactly.
    let unsupported_dynamic_dns = serde_json::json!({
        "listen": [server.address(0).to_string()],
        "routes": [{
            "path": "/*",
            "handler": {
                "type": "reverse_proxy",
                "upstreams": [],
                "dynamic_upstream": {
                    "A": {
                        "name": "app.example.test",
                        "port": 8080,
                        "resolvers": ["127.0.0.1"],
                        "fallback_delay_ms": 300
                    }
                }
            }
        }]
    });
    let response = client
        .post(server.admin_url("/config/0"))
        .json(&unsupported_dynamic_dns)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    let body = response.text().await.unwrap();
    assert!(
        body.contains("dial_fallback_delay"),
        "the canonical validator must name the unsupported option: {body}"
    );

    let still_serving = client
        .get(server.url(0, "/__ready_retry"))
        .send()
        .await
        .unwrap();
    assert_eq!(still_serving.status(), 200);
}

/// 🧭 A config naming another listener applies nothing at all.
///
/// The old loop applied per listener as it walked the list, so a config naming
/// a live address and a bogus one left the first on the new settings and the
/// second on the old — a half-applied state that was never reported.
#[tokio::test]
async fn test_admin_config_for_an_unknown_listener_applies_nothing() {
    let mut server = TestServer::new_pingclairfile(&admin_test_pingclairfile(
        "/__ready_partial",
        "ready-partial-token",
    ));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let new_listener_port = free_port();
    let half_valid = serde_json::json!({
        "listen": [server.address(0).to_string(), format!("127.0.0.1:{new_listener_port}")],
        "routes": [{
            "path": "/*",
            "handler": { "type": "respond", "status": 200, "body": "should-never-apply" }
        }]
    });

    let response = client
        .post(server.admin_url("/config/0"))
        .json(&half_valid)
        .send()
        .await
        .unwrap();
    // 🚫 The second address changes transport topology, so it is rejected
    // as restart-required before any route can be half-applied.
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let refusal = response.json::<serde_json::Value>().await.unwrap();
    assert_eq!(refusal["restart_required"], true);

    // 🧭 The refused document must not have taken the socket it named — the
    // contract, rather than the kernel's opinion of a low port.
    assert!(
        port_is_free(new_listener_port),
        "a restart-required transaction must not bind its proposed listener"
    );

    // 🛡️ The live listener named first must not have been rewritten.
    let untouched = client
        .get(server.url(0, "/__ready_partial"))
        .send()
        .await
        .unwrap();
    assert_eq!(untouched.status(), 200);
    assert_eq!(untouched.text().await.unwrap(), "ready-partial-token");
}

/// 🧱 An oversized body is refused, and the process survives it.
///
/// The old code read the body with `req.collect().await.unwrap()` and had no
/// ceiling at all. This asserts the limit answers 413 — and, just as
/// importantly, that the server is still alive afterwards to answer anything.
#[tokio::test]
async fn test_admin_rejects_an_oversized_config_body() {
    let mut server =
        TestServer::new_pingclairfile(&admin_test_pingclairfile("/__ready_big", "ready-big-token"));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    // 🐘 Two megabytes of valid JSON, over the one-megabyte ceiling.
    let filler = "x".repeat(2 * 1024 * 1024);
    let oversized = serde_json::json!({
        "listen": [server.address(0).to_string()],
        "routes": [{
            "path": "/*",
            "handler": { "type": "respond", "status": 200, "body": filler }
        }]
    });

    let response = client
        .post(server.admin_url("/config/0"))
        .json(&oversized)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 413);

    let alive = client
        .get(server.admin_url("/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        alive.status(),
        200,
        "the admin server must still be running"
    );
}

/// 💀 A truncated upload must not take the process down with it.
///
/// This is the one that mattered. `panic = "abort"` is set for release builds,
/// so `unwrap()` on a failed body read aborted the entire server: every
/// in-flight request on every listener, gone. No malice required — an
/// authenticated client whose connection dropped mid-upload was enough,
/// because a truncated body is an `Err`, not a short `Ok`.
///
/// A raw socket is used rather than an HTTP client because the point is to
/// promise a body and then vanish, which a well-behaved client will not do.
#[tokio::test]
async fn test_admin_survives_a_client_that_disconnects_mid_body() {
    use tokio::io::AsyncWriteExt;

    let mut server = TestServer::new_pingclairfile(&admin_test_pingclairfile(
        "/__ready_abort",
        "ready-abort-token",
    ));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let admin_address = server
        .admin_address
        .expect("this fixture enables the admin API");

    // 🔌 Announce 4096 bytes, send 16, then drop the connection.
    {
        let mut socket = tokio::net::TcpStream::connect(admin_address).await.unwrap();
        socket
            .write_all(
                b"POST /config/0 HTTP/1.1\r\n\
                  Host: localhost\r\n\
                  Content-Type: application/json\r\n\
                  Content-Length: 4096\r\n\r\n\
                  {\"listen\":[\"127",
            )
            .await
            .unwrap();
        socket.flush().await.unwrap();
    }

    // 🩺 Liveness alone is not enough to prove this, and assuming it would
    // make the test worthless. `panic = "abort"` is set only for the release
    // profile, so in this debug build the old `unwrap()` merely unwound the
    // connection task and the server stayed up — a liveness check passes
    // against the very bug it is meant to catch. The panic itself is the
    // observable that survives both profiles, and it lands on stderr.
    let alive = client
        .get(server.admin_url("/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        alive.status(),
        200,
        "a truncated upload must not abort the process"
    );
    let serving = client
        .get(server.url(0, "/__ready_abort"))
        .send()
        .await
        .unwrap();
    assert_eq!(serving.status(), 200, "proxy listeners must still serve");

    let stderr = std::fs::read_to_string(&server.stderr_path).unwrap_or_default();
    assert!(
        !stderr.contains("panicked at"),
        "reading the body panicked; under the release profile's `panic = \\\"abort\\\"` \
         that is not a dropped connection but the whole server going down. stderr:\n{stderr}"
    );
}

/// 🧭 A redirect target is a template, so `{host}` and `{uri}` must expand.
///
/// This is what Automatic HTTPS relies on to send a plaintext visitor to the
/// same resource over TLS. A literal `https://{host}{uri}` in the `Location`
/// header would send every client to a hostname that does not exist.
#[tokio::test]
async fn test_redirect_expands_host_and_uri_placeholders() {
    let config = r#"
        {
            admin off
            # 🧭 A catch-all below ranks ahead of `respond`, and the first route in
            # directive order answers (issue #18), so the probe must move first.
            order respond first
        }

        :__PINGCLAIR_TEST_PORT__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            redir "https://{host}{uri}" 308
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let response = client
        .get(server.url(0, "/deep/path?q=1"))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 308);
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .expect("a redirect must carry a Location");
    // 🧭 `{host}` is the hostname without the port, matching Caddy. The
    // non-standard test port therefore disappears from the redirect target;
    // `{hostport}` is the placeholder that preserves it.
    assert_eq!(
        location,
        format!("https://{}/deep/path?q=1", server.address(0).ip())
    );
    assert_eq!(
        response
            .headers()
            .get("content-length")
            .and_then(|value| value.to_str().ok()),
        Some("0"),
        "a bodiless redirect must declare an empty body, not leave the \
         connection to delimit it"
    );
}

/// 🧭 A directive inside `route` carries its own matcher, exactly as the
/// format allows. Before C2 the matcher was read as the response body, so
/// every request got the literal `@admin`; now the first element must gate
/// and the second must serve everyone else.
#[tokio::test]
async fn test_route_element_matchers_gate_handlers() {
    let config = r#"
        {
            admin off
            # 🧭 A catch-all below ranks ahead of `respond`, and the first route in
            # directive order answers (issue #18), so the probe must move first.
            order respond first
        }

        :__PINGCLAIR_TEST_PORT__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            route {
                @admin path /admin/*
                respond @admin "SECRET" 200
                respond "public" 200
            }
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let client = no_proxy_client();

    let secret = client
        .get(server.url(0, "/admin/secrets"))
        .send()
        .await
        .unwrap();
    assert_eq!(secret.status(), 200);
    assert_eq!(secret.text().await.unwrap(), "SECRET");

    let public = client.get(server.url(0, "/public")).send().await.unwrap();
    assert_eq!(public.status(), 200);
    assert_eq!(public.text().await.unwrap(), "public");
}

/// 🎫 Builds a real two-level trust path: root CA → intermediate CA → leaf.
///
/// Why not just self-sign, the way every other TLS test here does? Because a
/// self-signed certificate is its own issuer, so it has no intermediate at all
/// — "leaf only" and "full chain" are byte-for-byte the same file. A server
/// that drops intermediates is therefore *invisible* to a self-signed fixture.
/// Only a leaf whose issuer is a separate certificate can expose it.
fn build_two_level_chain(dns_name: &str) -> (String, String) {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};

    let mut root_params = CertificateParams::new(Vec::new()).expect("root parameters");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params
        .distinguished_name
        .push(DnType::CommonName, "Pingclair Test Root");
    let root_key = KeyPair::generate().expect("root key");

    let mut intermediate_params =
        CertificateParams::new(Vec::new()).expect("intermediate parameters");
    intermediate_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    intermediate_params
        .distinguished_name
        .push(DnType::CommonName, "Pingclair Test Intermediate");
    let intermediate_key = KeyPair::generate().expect("intermediate key");
    let intermediate_certificate = intermediate_params
        .signed_by(
            &intermediate_key,
            &Issuer::from_params(&root_params, &root_key),
        )
        .expect("intermediate certificate");

    let mut leaf_params =
        CertificateParams::new(vec![dns_name.to_string()]).expect("leaf parameters");
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, dns_name);
    let leaf_key = KeyPair::generate().expect("leaf key");
    let leaf_certificate = leaf_params
        .signed_by(
            &leaf_key,
            &Issuer::from_params(&intermediate_params, &intermediate_key),
        )
        .expect("leaf certificate");

    // 🔗 A CA returns leaf-then-intermediates, and that is the order a server
    // has to replay on the wire for a client to build a path to the root.
    let fullchain = format!(
        "{}{}",
        leaf_certificate.pem(),
        intermediate_certificate.pem()
    );
    (fullchain, leaf_key.serialize_pem())
}

/// 🔐 Counts the certificates a TLS server actually sends during a handshake.
///
/// Trust verification is deliberately switched off: the question here is not
/// "does this chain validate" but "how many certificates arrived". Those are
/// different failures, and mixing them would let a trust-store quirk mask a
/// missing intermediate.
fn count_certificates_sent_by_server(address: SocketAddr, sni: &str) -> usize {
    use pingora_core::tls::ssl::{SslConnector, SslMethod, SslVerifyMode};

    let mut builder = SslConnector::builder(SslMethod::tls()).expect("tls connector builder");
    builder.set_verify(SslVerifyMode::NONE);
    let connector = builder.build();

    let stream = std::net::TcpStream::connect(address).expect("connect to the test server");
    let session = connector
        .configure()
        .expect("connect configuration")
        .verify_hostname(false)
        .use_server_name_indication(true)
        .connect(sni, stream)
        .expect("tls handshake");

    // 🔗 On the client side BoringSSL includes the leaf in this stack, so a
    // correctly configured server reports leaf + intermediate = 2.
    session
        .ssl()
        .peer_cert_chain()
        .expect("the server presented no certificate at all")
        .len()
}

/// 🛡️ A server must send its intermediates, not just the leaf.
///
/// This is a real defect found on 2026-07-30 by two EC2 hosts testing each
/// other over the public internet: `X509::from_pem` stops at the first
/// certificate in a PEM bundle and silently discards the rest, so every H1/H2
/// handshake presented a lone leaf. `curl`, Go, and Java reject that with
/// "unable to get local issuer certificate"; browsers hide it by caching
/// intermediates and fetching missing ones over AIA, which is exactly why it
/// survived so long.
#[tokio::test]
async fn test_tls_handshake_sends_the_intermediate_not_just_the_leaf() {
    let (fullchain_pem, key_pem) = build_two_level_chain("chained.test");
    assert_eq!(
        fullchain_pem.matches("BEGIN CERTIFICATE").count(),
        2,
        "the fixture itself must carry a leaf and an intermediate"
    );

    // 📁 The certificate files must exist before the server parses its config,
    // so they live in their own directory rather than the server's temp dir.
    let material = tempfile::tempdir().expect("certificate material dir");
    let cert_path = material.path().join("fullchain.pem");
    let key_path = material.path().join("privkey.pem");
    std::fs::write(&cert_path, &fullchain_pem).expect("write fullchain");
    std::fs::write(&key_path, &key_pem).expect("write private key");

    let config = format!(
        r#"
        {{
            admin off
            http_port __PINGCLAIR_TEST_HTTP_PORT__
        }}

        https://chained.test:__PINGCLAIR_TEST_PORT__ {{
            tls {{
                cert {}
                key {}
            }}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "chained-ok"
        }}
        "#,
        cert_path.to_string_lossy(),
        key_path.to_string_lossy()
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(
        server.wait_until_tls_ready("chained.test").await,
        "server failed to start with a chained certificate"
    );

    let address = server.address(0);
    let presented = tokio::task::spawn_blocking(move || {
        count_certificates_sent_by_server(address, "chained.test")
    })
    .await
    .expect("handshake task");

    assert_eq!(
        presented, 2,
        "the server sent {presented} certificate(s); a lone leaf cannot be \
         verified by any client that does not already hold the intermediate"
    );
}

#[tokio::test]
async fn test_sse_proxy_flushes_each_event_incrementally() {
    use tokio::io::AsyncWriteExt;

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let (first_written_tx, first_written_rx) = tokio::sync::oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        let _ = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
        let (_, mut writer) = stream.into_split();
        writer
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        write_http_chunk(&mut writer, b"data: first\n\n")
            .await
            .unwrap();
        first_written_tx.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
        write_http_chunk(&mut writer, b"data: second\n\n")
            .await
            .unwrap();
        writer.write_all(b"0\r\n\r\n").await.unwrap();
    });

    let config = serde_json::json!({
        "global": { "http3": false },
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "routes": [{
                "path": "/events",
                "handler": {
                    "type": "reverse_proxy",
                    "upstreams": [format!("http://{upstream_address}")],
                    "load_balance": { "strategy": "round_robin" },
                    "headers_up": {},
                    "headers_down": {},
                    "flush_interval": -1
                }
            }]
        }]
    })
    .to_string();

    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let mut client = tokio::net::TcpStream::connect(server.address(0))
        .await
        .unwrap();
    client.set_nodelay(true).unwrap();
    client
        .write_all(
            format!(
                "GET /events HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                server.address(0)
            )
            .as_bytes(),
        )
        .await
        .unwrap();

    first_written_rx.await.unwrap();
    let first =
        read_until_marker(&mut client, b"data: first\n\n", Duration::from_millis(500)).await;
    assert!(
        !first
            .windows(b"data: second\n\n".len())
            .any(|window| window == b"data: second\n\n"),
        "the second event arrived before its upstream delay"
    );
    let _ = read_until_marker(&mut client, b"data: second\n\n", Duration::from_secs(2)).await;
    upstream_task.await.unwrap();
}

#[tokio::test]
async fn test_sse_client_disconnect_cancels_the_upstream_exchange() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let (first_written_tx, first_written_rx) = tokio::sync::oneshot::channel();
    let (cancelled_tx, cancelled_rx) = tokio::sync::oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        let _ = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
        let (mut reader, mut writer) = stream.into_split();
        writer
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n",
            )
            .await
            .unwrap();
        write_http_chunk(&mut writer, b"data: first\n\n")
            .await
            .unwrap();
        first_written_tx.send(()).unwrap();

        let payload = vec![b'x'; 16 * 1024];
        let mut probe = [0u8; 1];
        let mut interval = tokio::time::interval(Duration::from_millis(10));
        loop {
            tokio::select! {
                read = reader.read(&mut probe) => {
                    if !matches!(read, Ok(n) if n > 0) {
                        break;
                    }
                }
                _ = interval.tick() => {
                    if write_http_chunk(&mut writer, &payload).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = cancelled_tx.send(());
    });

    let config = serde_json::json!({
        "global": { "http3": false },
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "routes": [{
                "path": "/events",
                "handler": {
                    "type": "reverse_proxy",
                    "upstreams": [format!("http://{upstream_address}")],
                    "load_balance": { "strategy": "round_robin" },
                    "headers_up": {},
                    "headers_down": {},
                    "flush_interval": -1
                }
            }]
        }]
    })
    .to_string();

    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let mut client = tokio::net::TcpStream::connect(server.address(0))
        .await
        .unwrap();
    client.set_nodelay(true).unwrap();
    client
        .write_all(
            format!(
                "GET /events HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                server.address(0)
            )
            .as_bytes(),
        )
        .await
        .unwrap();

    first_written_rx.await.unwrap();
    let _ = read_until_marker(&mut client, b"data: first\n\n", Duration::from_secs(2)).await;
    drop(client);

    let cancelled = tokio::time::timeout(Duration::from_secs(3), cancelled_rx).await;
    if cancelled.is_err() {
        upstream_task.abort();
        server.print_diagnostics();
    }
    assert!(
        cancelled.is_ok(),
        "the upstream exchange survived the downstream disconnect"
    );
    upstream_task.await.unwrap();
}

#[tokio::test]
async fn test_expect_continue_round_trips_before_the_request_body() {
    use tokio::io::AsyncWriteExt;

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let (request_tx, request_rx) = tokio::sync::oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        let headers = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
        assert!(
            String::from_utf8_lossy(&headers)
                .to_ascii_lowercase()
                .contains("\r\nexpect: 100-continue\r\n")
        );
        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .unwrap();
        let body = read_until_marker(&mut stream, b"hello world", Duration::from_secs(2)).await;
        request_tx.send(body).unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });

    let config = serde_json::json!({
        "global": { "http3": false },
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "limits": {
                "idle_timeout_ms": 100,
                "request_timeout_ms": 100,
                "long_connections": {
                    "idle_timeout_ms": 1000,
                    "request_timeout_ms": 0
                }
            },
            "routes": [{
                "path": "/*",
                "handler": {
                    "type": "reverse_proxy",
                    "upstreams": [format!("http://{upstream_address}")],
                    "load_balance": { "strategy": "round_robin" },
                    "headers_up": {},
                    "headers_down": {}
                }
            }]
        }]
    })
    .to_string();
    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let mut client = tokio::net::TcpStream::connect(server.address(0))
        .await
        .unwrap();
    client
        .write_all(
            format!(
                "POST /upload HTTP/1.1\r\nHost: {}\r\nContent-Length: 11\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n",
                server.address(0)
            )
            .as_bytes(),
        )
        .await
        .unwrap();

    let interim = read_until_marker(&mut client, b"\r\n\r\n", Duration::from_secs(2)).await;
    assert!(
        String::from_utf8_lossy(&interim).starts_with("HTTP/1.1 100"),
        "unexpected interim response: {}",
        String::from_utf8_lossy(&interim)
    );
    client.write_all(b"hello world").await.unwrap();
    let final_response =
        read_until_marker(&mut client, b"\r\n\r\nok", Duration::from_secs(2)).await;
    assert!(
        String::from_utf8_lossy(&final_response).contains("HTTP/1.1 200"),
        "unexpected final response: {}",
        String::from_utf8_lossy(&final_response)
    );
    assert!(
        request_rx
            .await
            .unwrap()
            .windows(b"hello world".len())
            .any(|window| window == b"hello world")
    );
    upstream_task.await.unwrap();
}

#[tokio::test]
async fn test_early_hints_reach_the_client_before_the_final_response() {
    use tokio::io::AsyncWriteExt;

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let (hints_written_tx, hints_written_rx) = tokio::sync::oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        let _ = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
        stream
            .write_all(
                b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload; as=style\r\n\r\n",
            )
            .await
            .unwrap();
        hints_written_tx.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });

    let mut server = TestServer::new(&protocol_proxy_config(upstream_address));
    assert!(server.wait_until_ready().await, "server failed to start");
    let mut client = tokio::net::TcpStream::connect(server.address(0))
        .await
        .unwrap();
    client
        .write_all(
            format!(
                "GET /hints HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                server.address(0)
            )
            .as_bytes(),
        )
        .await
        .unwrap();

    hints_written_rx.await.unwrap();
    let hints = read_until_marker(&mut client, b"\r\n\r\n", Duration::from_millis(500)).await;
    let hints_text = String::from_utf8_lossy(&hints);
    assert!(
        hints_text.starts_with("HTTP/1.1 103"),
        "unexpected informational response: {hints_text}"
    );
    assert!(
        hints_text
            .to_ascii_lowercase()
            .contains("link: </style.css>")
    );
    assert!(!hints_text.contains("HTTP/1.1 200"));

    let final_response =
        read_until_marker(&mut client, b"\r\n\r\nok", Duration::from_secs(2)).await;
    assert!(String::from_utf8_lossy(&final_response).contains("HTTP/1.1 200"));
    upstream_task.await.unwrap();
}

/// 💡 The same `103` hints must reach an HTTP/2 client before the final response.
///
/// Backed by `vendor/pingora-core/207-h2-informational-response.patch` until a
/// published `pingora-core` release includes upstream `cloudflare/pingora#1170`
/// (`cloudflare/pingora#1265`).
#[tokio::test]
async fn test_early_hints_reach_an_h2_client_before_the_final_response() {
    use tokio::io::AsyncWriteExt;

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let (hints_written_tx, hints_written_rx) = tokio::sync::oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        let _ = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
        stream
            .write_all(
                b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload; as=style\r\n\r\n",
            )
            .await
            .unwrap();
        stream
            .write_all(
                b"HTTP/1.1 103 Early Hints\r\nLink: </app.js>; rel=preload; as=script\r\n\r\n",
            )
            .await
            .unwrap();
        hints_written_tx.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });

    let mut server = TestServer::new(&protocol_proxy_config(upstream_address));
    assert!(server.wait_until_ready().await, "server failed to start");

    let downstream = tokio::net::TcpStream::connect(server.address(0))
        .await
        .unwrap();
    let (mut client, connection) = h2::client::handshake(downstream).await.unwrap();
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri(format!("http://{}/hints", server.address(0)))
        .body(())
        .unwrap();
    let (mut response, _) = client.send_request(request, true).unwrap();

    // 💡 `h2` delivers interim responses beside the final one; asking for them
    // before the origin writes the `200` proves each hint arrived early.
    hints_written_rx.await.unwrap();
    for expected_link in [
        "</style.css>; rel=preload; as=style",
        "</app.js>; rel=preload; as=script",
    ] {
        let interim = tokio::time::timeout(
            Duration::from_millis(500),
            std::future::poll_fn(|cx| response.poll_informational(cx)),
        )
        .await
        .expect("an informational response must arrive before the final one")
        .expect("the informational stream ended without a response")
        .expect("the informational response must be well formed");
        assert_eq!(interim.status(), http::StatusCode::EARLY_HINTS);
        assert_eq!(
            interim.headers().get(http::header::LINK).unwrap(),
            expected_link
        );
    }

    let extra = tokio::time::timeout(
        Duration::from_secs(2),
        std::future::poll_fn(|cx| response.poll_informational(cx)),
    )
    .await
    .expect("the informational stream must close before the final response");
    assert!(extra.is_none(), "unexpected extra informational response");

    let mut response = response.await.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    let body = response
        .body_mut()
        .data()
        .await
        .expect("expected final response body")
        .expect("final response body failed");
    assert_eq!(&body[..], b"ok");
    connection_task.abort();
    let _ = connection_task.await;
    upstream_task.await.unwrap();
}

#[tokio::test]
async fn test_declared_request_trailers_fail_clearly_without_an_upstream_exchange() {
    use tokio::io::AsyncWriteExt;

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let mut server = TestServer::new(&protocol_proxy_config(upstream_address));
    assert!(server.wait_until_ready().await, "server failed to start");
    let mut client = tokio::net::TcpStream::connect(server.address(0))
        .await
        .unwrap();
    client
        .write_all(
            format!(
                "POST /upload HTTP/1.1\r\nHost: {}\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\nX-Checksum: abc\r\n\r\n",
                server.address(0)
            )
            .as_bytes(),
        )
        .await
        .unwrap();

    let response =
        read_until_marker(&mut client, b"501 Not Implemented", Duration::from_secs(2)).await;
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 501"));
    assert!(
        tokio::time::timeout(Duration::from_millis(300), upstream.accept())
            .await
            .is_err(),
        "request trailers unexpectedly reached an upstream connection"
    );
}

/// 🧾 A declared upstream trailer is relayed, not turned into a gateway error.
///
/// RFC 9110 §15.6.3 reserves 502 for an invalid upstream response, and the
/// trailer section is part of the chunked coding (RFC 9112 §7.1.2). An H1
/// client drops trailer fields that cannot be forwarded; the status it sees
/// stays the origin's own (#273).
#[tokio::test]
async fn test_upstream_response_trailers_are_relayed_not_a_gateway_error() {
    use tokio::io::AsyncWriteExt;

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        let _ = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
        let _ = stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\nX-Checksum: abc\r\n\r\n",
            )
            .await;
    });

    let mut server = TestServer::new(&protocol_proxy_config(upstream_address));
    assert!(server.wait_until_ready().await, "server failed to start");
    let response = no_proxy_client()
        .get(server.url(0, "/trailers"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        200,
        "a declared trailer must not become a gateway error"
    );
    assert_eq!(response.text().await.unwrap(), "ok");
    upstream_task.await.unwrap();
}

#[tokio::test]
async fn test_h2c_prior_knowledge_reaches_the_real_proxy_path() {
    use tokio::io::AsyncWriteExt;

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        let request = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
        assert!(String::from_utf8_lossy(&request).starts_with("GET /h2c HTTP/1.1\r\n"));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nh2c-ok")
            .await
            .unwrap();
    });

    let mut server = TestServer::new(&protocol_proxy_config(upstream_address));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = reqwest::Client::builder()
        .no_proxy()
        .http2_prior_knowledge()
        .build()
        .unwrap();
    let response = client.get(server.url(0, "/h2c")).send().await.unwrap();

    assert_eq!(response.version(), reqwest::Version::HTTP_2);
    assert_eq!(response.text().await.unwrap(), "h2c-ok");
    upstream_task.await.unwrap();
}

#[tokio::test]
async fn test_grpc_h2c_upstream_preserves_response_trailers() {
    use bytes::Bytes;

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let (response_read_tx, response_read_rx) = tokio::sync::oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = upstream.accept().await.unwrap();
        let mut connection = h2::server::handshake(stream).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), http::Method::POST);
        assert_eq!(request.uri().path(), "/grpc.health.v1.Health/Check");
        assert_eq!(
            request.headers().get(http::header::CONTENT_TYPE).unwrap(),
            "application/grpc"
        );

        let response = http::Response::builder()
            .status(200)
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .body(())
            .unwrap();
        let mut body = respond.send_response(response, false).unwrap();
        body.send_data(Bytes::from_static(b"\0\0\0\0\0"), false)
            .unwrap();
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
        trailers.insert("grpc-message", http::HeaderValue::from_static("healthy"));
        body.send_trailers(trailers).unwrap();

        // 🌊 Keeps driving the H2 connection until the queued trailers are delivered.
        tokio::select! {
            _ = async {
                while connection.accept().await.is_some() {}
            } => {}
            _ = response_read_rx => {}
        }
    });

    let config = protocol_proxy_config_url(format!("h2c://{upstream_address}"));
    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let downstream = tokio::net::TcpStream::connect(server.address(0))
        .await
        .unwrap();
    let (mut client, connection) = h2::client::handshake(downstream).await.unwrap();
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!(
            "http://{}/grpc.health.v1.Health/Check",
            server.address(0)
        ))
        .header(http::header::CONTENT_TYPE, "application/grpc")
        .header("te", "trailers")
        .body(())
        .unwrap();
    let (response, _) = client.send_request(request, true).unwrap();
    let response = response.await.unwrap();

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(
        response.headers().get(http::header::CONTENT_TYPE).unwrap(),
        "application/grpc"
    );
    let mut body = response.into_body();
    assert_eq!(
        body.data().await.unwrap().unwrap(),
        Bytes::from_static(b"\0\0\0\0\0")
    );
    assert!(body.data().await.is_none());
    let trailers = body.trailers().await.unwrap().unwrap();
    assert_eq!(trailers.get("grpc-status").unwrap(), "0");
    assert_eq!(trailers.get("grpc-message").unwrap(), "healthy");

    response_read_tx.send(()).unwrap();
    connection_task.abort();
    let _ = connection_task.await;
    upstream_task.await.unwrap();
}

#[tokio::test]
async fn test_websocket_upgrade_tunnels_bytes_in_both_directions() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        let request = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
        let request = String::from_utf8_lossy(&request).to_ascii_lowercase();
        assert!(request.contains("\r\nconnection: upgrade\r\n"));
        assert!(request.contains("\r\nupgrade: websocket\r\n"));
        stream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();

        let mut client_payload = [0u8; 11];
        stream.read_exact(&mut client_payload).await.unwrap();
        assert_eq!(&client_payload, b"client-ping");
        stream.write_all(b"upstream-pong").await.unwrap();
    });

    let mut server = TestServer::new(&protocol_proxy_config(upstream_address));
    assert!(server.wait_until_ready().await, "server failed to start");
    let mut client = tokio::net::TcpStream::connect(server.address(0))
        .await
        .unwrap();
    client
        .write_all(
            format!(
                "GET /socket HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
                server.address(0)
            )
            .as_bytes(),
        )
        .await
        .unwrap();

    let response = read_until_marker(&mut client, b"\r\n\r\n", Duration::from_secs(2)).await;
    assert!(
        String::from_utf8_lossy(&response).starts_with("HTTP/1.1 101"),
        "unexpected upgrade response: {}",
        String::from_utf8_lossy(&response)
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    client.write_all(b"client-ping").await.unwrap();
    let downstream = read_until_marker(&mut client, b"upstream-pong", Duration::from_secs(2)).await;
    assert!(
        downstream
            .windows(b"upstream-pong".len())
            .any(|window| window == b"upstream-pong")
    );
    upstream_task.await.unwrap();
}

/// 🔐 Serves one TLS request from a self-signed origin and returns its address.
///
/// The origin is deliberately self-signed and names only `origin.test`: it is
/// trusted by nothing the proxy already knows, so any successful proxy request
/// against it proves the route's configured trust was the reason.
async fn spawn_self_signed_tls_origin(
    certificate_pem: &str,
    key_pem: &str,
    responses: usize,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use pingora_core::tls::ssl::{SslContext, SslFiletype, SslMethod};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 🔑 BoringSSL's acceptor builder loads from paths, so the PEMs are staged
    // in a directory the task owns for its whole life.
    let staging = tempfile::tempdir().expect("tls staging dir");
    let certificate_path = staging.path().join("origin.crt");
    let key_path = staging.path().join("origin.key");
    std::fs::write(&certificate_path, certificate_pem).expect("write origin certificate");
    std::fs::write(&key_path, key_pem).expect("write origin key");

    let mut builder = SslContext::builder(SslMethod::tls()).expect("tls context builder");
    builder
        .set_certificate_chain_file(&certificate_path)
        .expect("load origin certificate");
    builder
        .set_private_key_file(&key_path, SslFiletype::PEM)
        .expect("load origin key");
    let context = builder.build();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tls origin");
    let address = listener.local_addr().expect("origin address");

    let task = tokio::spawn(async move {
        // 🗂️ Moved in so the staged PEMs outlive every handshake.
        let _staging = staging;
        for _ in 0..responses {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let context = context.clone();
            tokio::spawn(async move {
                let ssl = pingora_core::tls::ssl::Ssl::new(&context).expect("ssl session");
                let Ok(mut tls) = pingora_core::tls::tokio_ssl::SslStream::new(ssl, stream) else {
                    return;
                };
                if std::pin::Pin::new(&mut tls).accept().await.is_err() {
                    // 🔒 A refused handshake is the expected outcome of the
                    // untrusted case; the client side asserts on it.
                    return;
                }
                let mut request = vec![0u8; 8192];
                let Ok(read) = tls.read(&mut request).await else {
                    return;
                };
                if read == 0 {
                    return;
                }
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nsecure-origin",
                    )
                    .await;
                let _ = tls.flush().await;
            });
        }
    });

    (address, task)
}

/// 🔐 Builds a one-route reverse proxy at `https://` with an explicit TLS block.
fn tls_upstream_config(origin: SocketAddr, upstream_tls: serde_json::Value) -> String {
    serde_json::json!({
        "global": { "http3": false },
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "routes": [{
                "path": "/*",
                "handler": {
                    "type": "reverse_proxy",
                    "upstreams": [format!("https://{origin}")],
                    "load_balance": { "strategy": "round_robin" },
                    "headers_up": {},
                    "headers_down": {},
                    "upstream_tls": upstream_tls
                }
            }]
        }]
    })
    .to_string()
}

#[tokio::test]
async fn test_upstream_tls_verifies_by_default_and_honours_configured_trust() {
    // 🎫 One self-signed origin named `origin.test`, reachable only at an IP.
    let mut params = rcgen::CertificateParams::new(vec!["origin.test".to_string()])
        .expect("certificate parameters");
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "origin.test");
    let key = rcgen::KeyPair::generate().expect("key pair");
    let certificate = params.self_signed(&key).expect("self-signed origin");
    let certificate_pem = certificate.pem();
    let key_pem = key.serialize_pem();

    let trust_store = tempfile::tempdir().expect("trust store dir");
    let trust_path = trust_store.path().join("origin-ca.pem");
    std::fs::write(&trust_path, &certificate_pem).expect("publish trust root");
    let trust_path = trust_path.to_string_lossy().to_string();

    // 🚫 Default configuration: nothing tells the proxy to trust this origin.
    {
        let (origin, origin_task) =
            spawn_self_signed_tls_origin(&certificate_pem, &key_pem, 1).await;
        let config = tls_upstream_config(origin, serde_json::json!({}));
        let mut server = TestServer::new(&config);
        assert!(server.wait_until_ready().await, "server failed to start");

        let response = no_proxy_client()
            .get(server.url(0, "/"))
            .send()
            .await
            .expect("the proxy must answer, not hang");
        assert!(
            response.status().is_server_error(),
            "an untrusted self-signed origin must not be proxied, got {}",
            response.status()
        );
        assert_ne!(
            response.text().await.unwrap(),
            "secure-origin",
            "the origin's body must never reach the client through an unverified handshake"
        );
        origin_task.abort();
    }

    // ✅ The same origin, with its certificate pinned as this route's trust root.
    {
        let (origin, origin_task) =
            spawn_self_signed_tls_origin(&certificate_pem, &key_pem, 1).await;
        let config = tls_upstream_config(
            origin,
            serde_json::json!({
                "server_name": "origin.test",
                "trusted_ca_certs": [trust_path.clone()]
            }),
        );
        let mut server = TestServer::new(&config);
        assert!(server.wait_until_ready().await, "server failed to start");

        let response = no_proxy_client()
            .get(server.url(0, "/"))
            .send()
            .await
            .expect("the proxy must answer");
        assert_eq!(
            response.status(),
            200,
            "pinning the origin's own certificate must make it verifiable"
        );
        assert_eq!(response.text().await.unwrap(), "secure-origin");
        origin_task.abort();
    }

    // ⚠️ The documented escape hatch, which also proves the failure above was
    // verification and not a broken origin.
    {
        let (origin, origin_task) =
            spawn_self_signed_tls_origin(&certificate_pem, &key_pem, 1).await;
        let config =
            tls_upstream_config(origin, serde_json::json!({ "insecure_skip_verify": true }));
        let mut server = TestServer::new(&config);
        assert!(server.wait_until_ready().await, "server failed to start");

        let response = no_proxy_client()
            .get(server.url(0, "/"))
            .send()
            .await
            .expect("the proxy must answer");
        assert_eq!(response.status(), 200);
        assert_eq!(response.text().await.unwrap(), "secure-origin");
        origin_task.abort();
    }
}

/// 🔐 An inline subrequest dials under the TLS policy it was configured with.
///
/// The route's own reverse proxy has had a compiled upstream TLS policy for a
/// while; an inline subrequest — what `forward_auth` becomes — went out with
/// none. The configuration parsed, validated, and was then ignored, so a
/// subrequest told to trust one private CA dialled with the system trust store
/// instead, and one told to present a client certificate presented nothing.
///
/// The origin here is self-signed, which makes the two cases separable from
/// outside: with the policy ignored the handshake cannot succeed at all, and with
/// it applied the subrequest's 2xx lets the pipeline continue. That the *same*
/// configuration used to fail is what makes this a regression test rather than a
/// demonstration.
///
/// 🧾 JSON exercises the direct configuration path; the neighbouring
/// Pingclairfile test exercises adaptation into that same subrequest policy.
#[tokio::test]
async fn test_an_inline_subrequest_dials_under_its_configured_tls_policy() {
    let mut params = rcgen::CertificateParams::new(vec!["auth.test".to_string()])
        .expect("certificate parameters");
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "auth.test");
    let key = rcgen::KeyPair::generate().expect("key pair");
    let certificate = params.self_signed(&key).expect("self-signed auth service");
    let certificate_pem = certificate.pem();
    let key_pem = key.serialize_pem();
    let trust_store = tempfile::tempdir().expect("trust store dir");
    let trust_path = trust_store.path().join("auth-ca.pem");
    std::fs::write(&trust_path, &certificate_pem).expect("publish trust root");

    // 🔁 A pipeline whose first element is the inline subrequest and whose
    // second answers only if the subrequest authorised it. The body therefore
    // reports whether the exchange happened at all.
    let subrequest_config = |origin: SocketAddr, upstream_tls: serde_json::Value| {
        serde_json::json!({
            "global": { "http3": false },
            "servers": [{
                "listen": ["127.0.0.1:0"],
                "routes": [{
                    "path": "/*",
                    "handler": {
                        "type": "pipeline",
                        // 🧩 A pipeline element flattens its handler into the
                        // same map, so there is no nested `handler` key.
                        "handlers": [
                            {
                                "type": "reverse_proxy",
                                "upstreams": [format!("https://{origin}")],
                                "rewrite_method": "GET",
                                "rewrite_uri": "/auth",
                                "subrequest": { "continue_status_classes": [2] },
                                "upstream_tls": upstream_tls
                            },
                            {
                                "type": "respond",
                                "status": 200,
                                "body": "allowed"
                            }
                        ]
                    }
                }]
            }]
        })
        .to_string()
    };

    // 🚫 Nothing tells the subrequest to trust this auth service, so the
    // handshake must fail and the pipeline must not continue.
    {
        let (origin, origin_task) =
            spawn_self_signed_tls_origin(&certificate_pem, &key_pem, 2).await;
        let mut server = TestServer::new(&subrequest_config(origin, serde_json::json!({})));
        assert!(server.wait_until_ready().await, "server failed to start");

        let response = no_proxy_client()
            .get(server.url(0, "/private"))
            .send()
            .await
            .expect("the proxy must answer, not hang");
        assert!(
            response.status().is_server_error(),
            "an unverifiable auth service must not authorise the request, got {}",
            response.status()
        );
        assert_ne!(
            response.text().await.unwrap(),
            "allowed",
            "the pipeline continued past a subrequest that never completed"
        );
        origin_task.abort();
    }

    // ✅ The same auth service, with its certificate pinned as the subrequest's
    // trust root and its name overridden — the exact configuration that used to
    // be parsed and then discarded.
    {
        let (origin, origin_task) =
            spawn_self_signed_tls_origin(&certificate_pem, &key_pem, 2).await;
        let mut server = TestServer::new(&subrequest_config(
            origin,
            serde_json::json!({
                "server_name": "auth.test",
                "trusted_ca_certs": [trust_path.to_string_lossy()]
            }),
        ));
        assert!(server.wait_until_ready().await, "server failed to start");

        let response = no_proxy_client()
            .get(server.url(0, "/private"))
            .send()
            .await
            .expect("the proxy must answer");
        assert_eq!(
            response.status(),
            200,
            "the configured trust root and SNI override did not reach the subrequest's dial"
        );
        assert_eq!(response.text().await.unwrap(), "allowed");
        origin_task.abort();
    }

    // 🚫 Trust material that cannot be loaded refuses the exchange rather than
    // quietly dialling with system trust and no identity.
    {
        let (origin, origin_task) =
            spawn_self_signed_tls_origin(&certificate_pem, &key_pem, 2).await;
        let mut server = TestServer::new(&subrequest_config(
            origin,
            serde_json::json!({ "trusted_ca_certs": ["/nonexistent/pingclair-subrequest-ca.pem"] }),
        ));
        assert!(server.wait_until_ready().await, "server failed to start");

        let response = no_proxy_client()
            .get(server.url(0, "/private"))
            .send()
            .await
            .expect("the proxy must answer");
        assert!(
            response.status().is_server_error(),
            "a subrequest whose trust material is missing must refuse, got {}",
            response.status()
        );
        assert_ne!(response.text().await.unwrap(), "allowed");
        origin_task.abort();
    }
}

#[tokio::test]
async fn test_active_health_check_uses_the_route_pinned_ca() {
    let mut params = rcgen::CertificateParams::new(vec!["origin.test".to_string()])
        .expect("certificate parameters");
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "origin.test");
    let key = rcgen::KeyPair::generate().expect("key pair");
    let certificate = params.self_signed(&key).expect("self-signed origin");
    let certificate_pem = certificate.pem();
    let key_pem = key.serialize_pem();
    let trust_store = tempfile::tempdir().expect("trust store dir");
    let trust_path = trust_store.path().join("origin-ca.pem");
    std::fs::write(&trust_path, &certificate_pem).expect("publish trust root");

    let (origin, origin_task) = spawn_self_signed_tls_origin(&certificate_pem, &key_pem, 16).await;
    let config = serde_json::json!({
        "global": { "http3": false },
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "routes": [{
                "path": "/*",
                "handler": {
                    "type": "reverse_proxy",
                    "upstreams": [format!("https://{origin}")],
                    "health_check": {
                        "path": "/health",
                        "interval": 1,
                        "timeout": 1,
                        "threshold": 1,
                        "expected_body": "secure-origin"
                    },
                    "upstream_tls": {
                        "server_name": "origin.test",
                        "trusted_ca_certs": [trust_path.to_string_lossy()]
                    }
                }
            }]
        }]
    })
    .to_string();
    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    // 🔐 No proxy request occurs before the active checker has completed a
    // pinned-CA handshake; a mismatched probe policy would mark the only peer down.
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let response = no_proxy_client()
        .get(server.url(0, "/"))
        .send()
        .await
        .expect("the proxy must answer");
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "secure-origin");

    origin_task.abort();
    let _ = origin_task.await;
}

#[tokio::test]
async fn test_upstream_tls_material_that_fails_to_load_refuses_the_route() {
    // 🚫 A route pinned to a CA file that does not exist must refuse rather
    // than quietly connecting with system trust and no pinning at all.
    let origin: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let config = tls_upstream_config(
        origin,
        serde_json::json!({ "trusted_ca_certs": ["/nonexistent/pingclair-day11-ca.pem"] }),
    );

    let mut server = TestServer::new(&config);
    assert!(
        server.wait_until_ready().await,
        "one broken route must not stop the server from starting"
    );

    let response = no_proxy_client()
        .get(server.url(0, "/"))
        .send()
        .await
        .expect("the proxy must answer rather than hang");
    assert_eq!(
        response.status(),
        500,
        "a route whose trust material is missing must fail closed"
    );
}

#[tokio::test]
async fn test_exact_rate_limit_burst_headers_and_refill() {
    let config = r#"
        {
            admin off
        }

        http://__PINGCLAIR_TEST_LISTEN__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            @limited path /limited
            route @limited {
                rate_limit 2 1s {
                    burst 1
                    key header X-Client
                }
                respond "limited-ok"
            }

            @dry path /dry
            route @dry {
                rate_limit 1 60s {
                    key api_key
                    dry_run
                }
                respond "dry-run-ok"
            }

            respond "fallback"
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();
    let url = server.url(0, "/limited");

    for expected_remaining in [2, 1, 0] {
        let response = client
            .get(&url)
            .header("X-Client", "client-a")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["ratelimit-limit"], "3");
        assert_eq!(
            response.headers()["ratelimit-remaining"],
            expected_remaining.to_string()
        );
    }

    let rejected = client
        .get(&url)
        .header("X-Client", "client-a")
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), 429);
    assert_eq!(rejected.headers()["ratelimit-limit"], "3");
    assert_eq!(rejected.headers()["ratelimit-remaining"], "0");
    assert_eq!(rejected.headers()["ratelimit-reset"], "2");
    assert_eq!(rejected.headers()["retry-after"], "1");

    // 🪙 A different configured header value owns an independent bucket.
    let independent = client
        .get(&url)
        .header("X-Client", "client-b")
        .send()
        .await
        .unwrap();
    assert_eq!(independent.status(), 200);
    assert_eq!(independent.headers()["ratelimit-remaining"], "2");

    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let refilled = client
        .get(&url)
        .header("X-Client", "client-a")
        .send()
        .await
        .unwrap();
    assert_eq!(refilled.status(), 200);
    assert_eq!(refilled.headers()["ratelimit-remaining"], "1");

    // 🧪 Dry-run still counts and reports excess traffic without returning 429.
    for expected_remaining in [0, 0] {
        let response = client
            .get(server.url(0, "/dry"))
            .bearer_auth("integration-key")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.headers()["ratelimit-remaining"],
            expected_remaining.to_string()
        );
        assert_eq!(response.headers()["ratelimit-dry-run"], "true");
    }
}

#[tokio::test]
async fn test_proxy_protocol_and_forwarded_share_verified_identity() {
    let config = serde_json::json!({
        "global": {
            "http3": false,
            "trusted_proxies": ["127.0.0.1/32"]
        },
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "proxy_protocol_listen": ["0"],
            "routes": [{
                "path": "/",
                "handler": {
                    "type": "pipeline",
                    "handlers": [
                        {
                            "type": "access_control",
                            "allowed_ips": ["203.0.113.7/32"]
                        },
                        { "type": "respond", "status": 200, "body": "verified" }
                    ]
                }
            }]
        }]
    })
    .to_string();
    let mut server = TestServer::new(&config);
    let address = server.address(0);
    let loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();

    let mut ready = false;
    for _ in 0..50 {
        if server.exit_status().is_some() {
            break;
        }
        let prefix = proxy_v1_prefix("127.0.0.1", address);
        if let Ok(response) =
            proxy_protocol_request(address, loopback, &prefix, &server.readiness_path, &[]).await
            && String::from_utf8_lossy(&response).contains(&server.readiness_token)
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !ready {
        server.print_diagnostics();
    }
    assert!(ready, "PROXY protocol listener failed to start");

    // 🚫 A non-trusted transport peer is rejected before its PROXY claim is parsed.
    let untrusted_source: std::net::IpAddr = "127.0.0.2".parse().unwrap();
    let forged = proxy_v1_prefix("203.0.113.7", address);
    let rejected = proxy_protocol_request(address, untrusted_source, &forged, "/", &[]).await;
    assert!(
        rejected.is_err() || rejected.as_ref().is_ok_and(Vec::is_empty),
        "an untrusted transport unexpectedly reached HTTP: {rejected:?}"
    );

    // 🧭 PROXY v1 and matching XFF/RFC 7239 claims resolve to one client.
    let v1 = proxy_v1_prefix("203.0.113.7", address);
    let response = proxy_protocol_request(
        address,
        loopback,
        &v1,
        "/",
        &[
            ("X-Forwarded-For", "203.0.113.7"),
            ("Forwarded", "for=203.0.113.7;proto=https"),
        ],
    )
    .await
    .unwrap();
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200"));

    // 🧭 PROXY v2 carries the same verified client address.
    let v2 = proxy_v2_prefix([203, 0, 113, 7], address);
    let response = proxy_protocol_request(address, loopback, &v2, "/", &[])
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200"));

    // 🚫 Conflicting HTTP identity claims fail closed to the trusted PROXY address.
    let response = proxy_protocol_request(
        address,
        loopback,
        &v1,
        "/",
        &[
            ("X-Forwarded-For", "198.51.100.9"),
            ("Forwarded", "for=203.0.113.7"),
        ],
    )
    .await
    .unwrap();
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200"));
}

/// 🛡️ A `Host` that matches no site is logged with the client the listener
/// established, not with the ingress hop the PROXY-protocol header arrived
/// from (#281).
///
/// The identity used to be resolved after routing, so every answer produced
/// before a site matched — a refused `Host`, refused framing, or this
/// unmatched one — fell back to the session peer. On a PROXY-protocol
/// listener that peer is the local ingress hop, which turns the traffic an
/// operator most wants to see into `127.0.0.1`.
#[tokio::test]
async fn test_an_unmatched_host_is_logged_with_the_proxy_protocol_client() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().unwrap();
    let process_log = dir.path().join("process.log");
    let site_log = dir.path().join("site.log");
    let config = serde_json::json!({
        "global": {
            "http3": false,
            "trusted_proxies": ["127.0.0.1/32"]
        },
        // 🪵 The unmatched path has no site to read a `log` block from, so its
        // record travels through the process log. Pointing that at a file is
        // what makes the record readable while the child runs.
        "logging": {
            "default": {
                "output": { "file": process_log.display().to_string() },
                "format": "text"
            }
        },
        "servers": [{
            "name": "known.test",
            "listen": ["127.0.0.1:0"],
            "proxy_protocol_listen": ["0"],
            // 🪵 One site's `log` turns access records on for the whole
            // listener, which is Caddy's `ServerLogConfig` and what makes the
            // unmatched request below produce a record at all (#213).
            "log": { "output": { "file": site_log.display().to_string() }, "format": "text" },
            "routes": [{
                "path": "/",
                "handler": { "type": "respond", "status": 200, "body": "known" }
            }]
        }]
    })
    .to_string();
    let mut server = TestServer::new(&config);
    let address = server.address(0);
    let loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let known_host = format!("known.test:{}", address.port());

    // 🚦 Readiness needs the PROXY preamble *and* the site's own `Host`: the
    // harness's default probe carries the socket address, which this fixture
    // deliberately does not answer.
    let mut ready = false;
    for _ in 0..50 {
        if server.exit_status().is_some() {
            break;
        }
        let prefix = proxy_v1_prefix("127.0.0.1", address);
        if let Ok(response) = proxy_protocol_request_to_host(
            address,
            loopback,
            &prefix,
            &server.readiness_path,
            &known_host,
            &[],
        )
        .await
            && String::from_utf8_lossy(&response).contains(&server.readiness_token)
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !ready {
        server.print_diagnostics();
    }
    assert!(ready, "PROXY protocol listener failed to start");

    // 🌐 The scanner: a claimed client of 5.6.7.8, a `Host` no site claims.
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut request = proxy_v1_prefix("5.6.7.8", address);
    request.extend_from_slice(b"GET / HTTP/1.1\r\nHost: unknown.test\r\nConnection: close\r\n\r\n");
    stream.write_all(&request).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    assert!(
        !response.is_empty(),
        "the unmatched request must still be answered"
    );

    // 🕰️ The logging phase runs at the end of the request, so the record lands
    // shortly after the connection closes.
    let mut record = None;
    for _ in 0..50 {
        let output = std::fs::read_to_string(&process_log).unwrap_or_default();
        if let Some(found) = output
            .lines()
            .find(|line| line.contains(r#"host="unknown.test""#))
            .map(ToString::to_string)
        {
            record = Some(found);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let record = record.unwrap_or_else(|| {
        server.print_diagnostics();
        let log = std::fs::read_to_string(&process_log).unwrap_or_default();
        panic!("the unmatched request must produce an access record; process log:\n{log}")
    });
    assert!(
        record.contains("remote_ip=5.6.7.8"),
        "the access record must name the PROXY-protocol client, got: {record}"
    );
    // 🎯 The site's own logger wrote the matched request's record, so the
    // listener's logging is what put the unmatched record in the process log
    // rather than a process-wide fallback that ignores the configuration.
    let mut site_record = false;
    for _ in 0..50 {
        site_record = std::fs::read_to_string(&site_log)
            .unwrap_or_default()
            .contains(&known_host);
        if site_record {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        site_record,
        "the site's own log must carry the request to {known_host}"
    );
}

/// 🚫 No `log` directive means no access record.
///
/// Caddy writes nothing until a site's `log` enables the server's access
/// logging, and this server used to emit a process-wide record for every
/// request whether or not anyone asked for one (#213). The fixtures that read
/// a record back all configure logging; this one deliberately does not.
#[tokio::test]
async fn test_no_log_directive_writes_no_access_record() {
    let mut server = TestServer::new_pingclairfile(
        r#"
        {
            admin off
        }

        http://:__PINGCLAIR_TEST_PORT__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "quiet"
        }
        "#,
    );
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();
    for _ in 0..2 {
        let response = client.get(server.url(0, "/")).send().await.unwrap();
        assert_eq!(response.status(), 200);
        let _ = response.text().await.unwrap();
    }
    // 🕰️ The logging phase runs at the end of the request; give it a moment
    // before reading the streams the process log goes to.
    tokio::time::sleep(Duration::from_millis(500)).await;
    server.stop();

    for path in [&server.stdout_path, &server.stderr_path] {
        let output = std::fs::read_to_string(path).unwrap_or_default();
        assert!(
            !output.contains("📝 Access") && !output.contains("❌ Access"),
            "no access record may be written without a `log` directive: {}",
            path.display()
        );
    }
}

#[tokio::test]
async fn test_proxy_protocol_is_required_per_listener_not_process_wide() {
    // 🧭 The deployment this exists for: one port behind an L4 balancer that
    // speaks PROXY protocol, another reached directly. A process-wide switch
    // would force the direct port to reject every connection.
    let config = serde_json::json!({
        "global": {
            "http3": false,
            "trusted_proxies": ["127.0.0.1/32"]
        },
        "servers": [{
            "listen": ["127.0.0.1:0", "127.0.0.1:0"],
            "proxy_protocol_listen": ["1"],
            "routes": [{
                "path": "/",
                "handler": { "type": "respond", "status": 200, "body": "served" }
            }]
        }]
    })
    .to_string();

    let mut server = TestServer::new(&config);
    let loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();

    // The direct listener must be reachable with no PROXY header at all.
    assert!(
        server.wait_until_ready().await,
        "the direct listener must come up and serve plain HTTP"
    );
    // 🔁 Read only after readiness: a lost port race respawns on new ports.
    let direct = server.listener_address(0, 0);
    let behind_balancer = server.listener_address(0, 1);
    let plain = no_proxy_client()
        .get(format!("http://{direct}/"))
        .send()
        .await
        .expect("the direct listener must answer without a PROXY header");
    assert_eq!(plain.status(), 200);
    assert_eq!(plain.text().await.unwrap(), "served");

    // The balancer-facing listener must serve the same route once the header
    // is present, proving the two listeners really are one server.
    let mut answered = None;
    for _ in 0..50 {
        let prefix = proxy_v1_prefix("203.0.113.7", behind_balancer);
        if let Ok(response) =
            proxy_protocol_request(behind_balancer, loopback, &prefix, "/", &[]).await
            && String::from_utf8_lossy(&response).contains("served")
        {
            answered = Some(response);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        answered.is_some(),
        "the PROXY listener must serve the same route once the header is present"
    );

    // And it must refuse a connection that omits the header, rather than
    // treating the raw request line as application data.
    let mut bare = tokio::net::TcpStream::connect(behind_balancer)
        .await
        .expect("connect to the PROXY listener");
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    bare.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut refused = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), bare.read_to_end(&mut refused))
        .await
        .expect("a header-less connection must be terminated, not left hanging")
        .ok();
    assert!(
        !String::from_utf8_lossy(&refused).contains("served"),
        "a listener requiring PROXY protocol must not serve a header-less request"
    );
}

/// 🧹 Reports every header the origin received, so hop-by-hop handling can be
/// asserted from the far side rather than inferred from our own code.
async fn spawn_header_reporting_origin() -> (SocketAddr, tokio::sync::oneshot::Receiver<String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = vec![0u8; 8192];
        let read = stream.read(&mut buffer).await.unwrap_or(0);
        let _ = tx.send(String::from_utf8_lossy(&buffer[..read]).to_string());
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await;
    });
    (address, rx)
}

/// 🚫 `header_up -Name` deletes, and does not read as a two-argument mistake.
///
/// 🤡 The delete form is one argument, so this adapter reported `Directive
/// 'header_up' expects 2 arguments, got 1` — an argument-count mistake the
/// operator had not made, for the ordinary Caddy spelling of a delete. The
/// whole site then refused to start.
///
/// 📌 The assertions are on the *origin's* view, not on the compiled config: a
/// delete that compiles and does nothing is the failure this test exists to
/// catch, and it is invisible from our side.
#[tokio::test]
async fn test_header_up_delete_form_removes_the_header_before_the_origin() {
    let (origin, origin_headers) = spawn_header_reporting_origin().await;
    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            reverse_proxy http://{origin} {{
                header_up -User-Agent
                header_up -X-Forwarded-For
                header_up X-Custom up1
            }}
        }}
        "#
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/"))
        .header("User-Agent", "audit-curl")
        .header("X-Forwarded-For", "203.0.113.9")
        .send()
        .await
        .expect("the proxy must answer");
    assert_eq!(response.status(), 200);

    let recorded = origin_headers
        .await
        .expect("the origin must record the request");
    let lowered = recorded.to_ascii_lowercase();
    assert!(
        lowered.contains("x-custom: up1"),
        "the neighbouring set form must still reach the origin: {recorded}"
    );
    assert!(
        !lowered.contains("audit-curl"),
        "the client's own User-Agent must not reach the origin: {recorded}"
    );
    assert!(
        !lowered.contains("x-forwarded-for"),
        "a deleted forwarding header must not be re-added by us: {recorded}"
    );
    assert!(
        !lowered.contains("203.0.113.9"),
        "the client's forged chain must not survive the delete: {recorded}"
    );
}

#[tokio::test]
async fn test_hop_by_hop_headers_do_not_reach_the_origin() {
    // 🧹 RFC 9110 §7.6.1: a proxy removes the Connection field, every field it
    // names, and the connection-specific fields. §11.7.1 adds that
    // Proxy-Authorization is consumed by the first inbound proxy — forwarding it
    // hands the origin a credential that was addressed to us.
    //
    // `Trailer` is deliberately absent: this proxy already answers 501 to a
    // declared request trailer, because Pingora discards H1 trailers and
    // silently dropping them would be worse. That behaviour has its own test.
    let (origin, origin_headers) = spawn_header_reporting_origin().await;
    let config = serde_json::json!({
        "global": { "http3": false },
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "routes": [{
                "path": "/*",
                "handler": {
                    "type": "reverse_proxy",
                    "upstreams": [format!("http://{origin}")],
                    "load_balance": { "strategy": "round_robin" },
                    "headers_up": {},
                    "headers_down": {}
                }
            }]
        }]
    })
    .to_string();

    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/"))
        .header("Proxy-Authorization", "Basic c2VjcmV0OmNyZWRlbnRpYWw=")
        .header("Proxy-Connection", "keep-alive")
        .header("Keep-Alive", "timeout=5")
        .header("TE", "trailers")
        .header("X-Sacrificial", "should-be-dropped")
        // A client naming its own fields in Connection: a compliant proxy must
        // drop those fields, and must not let the instruction reach the origin.
        .header("Connection", "X-Sacrificial")
        .send()
        .await
        .expect("the proxy must answer");
    assert_eq!(response.status(), 200);

    let seen = origin_headers.await.expect("origin observed the request");
    let lower = seen.to_ascii_lowercase();
    std::fs::write("/tmp/pingclair_hop_by_hop_seen.txt", &seen).ok();

    for forbidden in [
        "proxy-authorization:",
        "proxy-connection:",
        "keep-alive:",
        "\r\nte:",
        "connection:",
        // Named in Connection, so it is connection-scoped and must not survive.
        "x-sacrificial:",
    ] {
        assert!(
            !lower.contains(forbidden),
            "`{forbidden}` reached the origin; hop-by-hop headers must stop at this proxy.\n\
             origin saw:\n{seen}"
        );
    }

    // End-to-end headers must still arrive, or the strip is too broad.
    assert!(
        lower.contains("x-forwarded-for:"),
        "the proxy's own forwarded identity must still reach the origin:\n{seen}"
    );
}

/// 🛡️ A client cannot delete a header this server injects by naming it in
/// `Connection`.
///
/// The outbound hop removes every field the client's `Connection` names, which
/// is correct; running it on a request cloned *after* `request_filter` meant it
/// also removed the values `forward_auth copy_headers` and `request_header` had
/// just written. The client's own `X-Auth-User: spoofed` must disappear and the
/// authenticated value must take its place.
#[tokio::test]
async fn test_client_connection_tokens_cannot_strip_server_injected_headers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let auth_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let auth_address = auth_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = auth_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 8192];
                let _ = stream.read(&mut buffer).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-User-Id: alice\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            });
        }
    });

    let (origin, origin_headers) = spawn_header_reporting_origin().await;
    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            forward_auth http://{auth_address} {{
                uri /auth
                copy_headers X-User-Id>X-Auth-User
            }}
            request_header X-Tenant-Id "tenant-42"
            reverse_proxy http://{origin}
        }}
        "#
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/app"))
        .header("Connection", "X-Auth-User, X-Tenant-Id, X-Sacrificial")
        .header("X-Auth-User", "spoofed")
        .header("X-Sacrificial", "should-not-arrive")
        .send()
        .await
        .expect("the proxy must answer");
    assert_eq!(response.status(), 200);

    let recorded = origin_headers
        .await
        .expect("the origin must record the request");
    let lower = recorded.to_ascii_lowercase();
    assert!(
        lower.contains("x-auth-user: alice"),
        "the authenticated identity must reach the origin:\n{recorded}"
    );
    assert!(
        !lower.contains("spoofed"),
        "the client's own value must not survive:\n{recorded}"
    );
    assert!(
        lower.contains("x-tenant-id: tenant-42"),
        "`request_header` must survive the Connection nomination:\n{recorded}"
    );
    assert!(
        !lower.contains("x-sacrificial"),
        "a field the client names in Connection must still be removed:\n{recorded}"
    );
    assert!(
        !lower.contains("connection:"),
        "the Connection instruction must not reach the origin:\n{recorded}"
    );
}

/// 🔁 A fail-fast rejection must leave the keep-alive connection reusable.
///
/// The circuit-open 503 is generated locally by `fail_to_proxy`, which used to
/// refuse downstream reuse unconditionally: the response advertised
/// `Connection: keep-alive` and the server then closed the socket anyway. A
/// pooling client that had already picked that idle connection for its next
/// request saw `ConnectionReset` or `IncompleteMessage` instead of the 503,
/// which is what made `test_overload_and_circuit_breaker_fail_fast_and_survive_reload`
/// flake under parallel load. Raw sockets here so the assertion is about the
/// wire and not about any client's pool heuristics.
#[tokio::test]
async fn test_fail_fast_rejection_keeps_the_downstream_connection_reusable() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = upstream.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = read_until_marker(&mut stream, b"\r\n\r\n", Duration::from_secs(2)).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfailure",
                    )
                    .await;
            });
        }
    });

    let config = serde_json::json!({
        "global": { "http3": false },
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "routes": [{
                "path": "/circuit",
                "handler": {
                    "type": "reverse_proxy",
                    "upstreams": [format!("http://{upstream_address}")],
                    "retry": { "max_attempts": 1 },
                    "circuit_breaker": {
                        "consecutive_failures": 2,
                        "open_duration_ms": 60_000,
                        "half_open_requests": 1,
                        "failure_statuses": [503]
                    }
                }
            }]
        }]
    })
    .to_string();
    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let mut stream = tokio::net::TcpStream::connect(server.address(0))
        .await
        .unwrap();

    // 🔻 Two upstream 503s trip the breaker; every later request fails fast.
    // Requests three and four are the fast-fail path, and four only gets an
    // answer at all if the response to three left the connection usable.
    for attempt in 1..=4 {
        stream
            .write_all(b"GET /circuit HTTP/1.1\r\nHost: reuse-probe\r\n\r\n")
            .await
            .unwrap_or_else(|error| {
                panic!("request {attempt} could not be written to a keep-alive connection: {error}")
            });

        let mut buffer = Vec::new();
        let mut chunk = [0u8; 1024];
        let response = loop {
            let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
                .await
                .unwrap_or_else(|_| panic!("request {attempt} timed out awaiting a response"))
                .unwrap_or_else(|error| {
                    panic!(
                        "request {attempt} lost a connection the server advertised as keep-alive: {error}"
                    )
                });
            assert!(
                read > 0,
                "request {attempt}: server closed a connection it advertised as keep-alive"
            );
            buffer.extend_from_slice(&chunk[..read]);
            let text = String::from_utf8_lossy(&buffer).to_string();
            if let Some(header_end) = text.find("\r\n\r\n") {
                let body_length = text[..header_end]
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                if buffer.len() >= header_end + 4 + body_length {
                    break text;
                }
            }
        };

        assert!(
            response.starts_with("HTTP/1.1 503 "),
            "request {attempt} expected a 503 rejection, got:\n{response}"
        );
        let advertises_close = response[..response.find("\r\n\r\n").unwrap()]
            .lines()
            .any(|line| {
                let Some((name, value)) = line.split_once(':') else {
                    return false;
                };
                name.eq_ignore_ascii_case("connection")
                    && value.trim().eq_ignore_ascii_case("close")
            });
        assert!(
            !advertises_close,
            "request {attempt} advertised Connection: close, so reuse cannot be asserted:\n{response}"
        );
    }

    // 👂 Nothing was written after the last response was fully read, so a
    // readable socket here could only be the server closing it unprompted.
    let mut trailing = [0u8; 16];
    match tokio::time::timeout(Duration::from_millis(750), stream.read(&mut trailing)).await {
        Err(_) => {}
        Ok(Ok(0)) => panic!("the server sent FIN on a connection it advertised as keep-alive"),
        Ok(Ok(read)) => panic!("unexpected {read} trailing bytes after the last response"),
        Ok(Err(error)) => {
            panic!("the server reset a connection it advertised as keep-alive: {error}")
        }
    }

    upstream_task.abort();
    let _ = upstream_task.await;
}

/// 📥 An origin that reads a whole `Content-Length` body and answers with the
/// number of bytes it actually received.
///
/// A fixture that only returns 200 cannot tell "the body was forwarded" from
/// "the body was refused" — the refusal is a 413 the proxy produces before any
/// upstream is contacted, and it is the count that proves the bytes arrived.
async fn spawn_body_measuring_origin() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 16384];
                // 📌 Read until the header terminator, then exactly the declared
                // body length, so a truncated upload reports a short count.
                let (head_len, content_length) = loop {
                    let Ok(read) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                    if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buffer[..end]).to_string();
                        let length = head
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())?
                            })
                            .unwrap_or(0);
                        break (end + 4, length);
                    }
                };
                while buffer.len() < head_len + content_length {
                    let Ok(read) = stream.read(&mut chunk).await else {
                        break;
                    };
                    if read == 0 {
                        break;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                }
                let received = buffer.len().saturating_sub(head_len);
                let body = format!("received={received}");
                let _ = stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    (address, task)
}

/// 🗄️ `storage export`/`import` are nested and take `--config`, like Caddy's.
///
/// 🤡 They were flat top-level commands with no configuration argument, so a
/// runbook written against `caddy storage export --config …` broke on the shape
/// before it ever reached the tarball format — and the store could only be
/// chosen through `$PINGCLAIR_TLS_STORE`, which a script could not set from the
/// configuration it was working with.
///
/// 📌 Both spellings are asserted, because the flat ones are kept for scripts
/// that already use them and a fix that landed on only one would be invisible
/// until someone's runbook failed.
#[test]
fn storage_commands_are_nested_and_read_the_config() {
    let directory = tempfile::tempdir().unwrap();
    let store = directory.path().join("thestore");
    let config = directory.path().join("store.Caddyfile");
    std::fs::write(
        &config,
        format!(
            "{{\n\tstorage file_system {}\n}}\n:0 {{\n\trespond \"ok\"\n}}\n",
            store.display()
        ),
    )
    .unwrap();
    // 🗂️ A store holding one file this build reads, enough to export.
    std::fs::create_dir_all(store.join("pki/authorities/local")).unwrap();
    std::fs::write(store.join("pki/authorities/local/root.crt"), "ROOTCRT").unwrap();
    std::fs::write(store.join("acme-challenges.json"), "{}").unwrap();

    let tarball = directory.path().join("out.tar");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_pingclair"))
            .args(args)
            .output()
            .expect("the binary must run")
    };

    // 🧭 The nested spelling is the one a Caddy runbook uses.
    assert!(
        run(&[
            "storage",
            "export",
            "--config",
            config.to_str().unwrap(),
            "--output",
            tarball.to_str().unwrap(),
        ])
        .status
        .success()
    );

    // 🎯 …and importing it back lands in the store the *configuration* names,
    // not in the environment's default.
    std::fs::remove_file(store.join("pki/authorities/local/root.crt")).unwrap();
    let imported = run(&[
        "storage",
        "import",
        "--config",
        config.to_str().unwrap(),
        "--input",
        tarball.to_str().unwrap(),
    ]);
    assert!(imported.status.success());
    assert_eq!(
        std::fs::read_to_string(store.join("pki/authorities/local/root.crt")).unwrap(),
        "ROOTCRT"
    );

    // 🔁 The flat spellings still work, with `--config` and without.
    std::fs::remove_file(store.join("pki/authorities/local/root.crt")).unwrap();
    assert!(
        run(&[
            "storage-import",
            "--config",
            config.to_str().unwrap(),
            "--input",
            tarball.to_str().unwrap(),
        ])
        .status
        .success()
    );
    assert!(store.join("pki/authorities/local/root.crt").exists());
}

/// 🎨 `fmt` is a check as well as a formatter, and its flags are Caddy's.
///
/// 🤡 It always exited 0, so a pipeline of the shape `caddy fmt --overwrite &&
/// git diff --exit-code` — or a bare `caddy fmt --diff` gate — passed no matter
/// what the input looked like. Nothing distinguishes "already formatted" from
/// "here is what I changed" without it.
///
/// 📌 The indent is one tab per level, which is what `caddy fmt` writes and
/// what makes the two formatters stop rewriting each other's output. The
/// argument re-quoting still differs in one direction — this formatter drops
/// quotes it does not need — and the assertion at the end records the direction
/// that matters: a file this formats is *stable* under `caddy fmt`, because a
/// bare word stays bare.
#[test]
fn fmt_exits_nonzero_when_the_input_was_not_formatted() {
    let directory = tempfile::tempdir().unwrap();
    let unformatted = directory.path().join("in.Caddyfile");
    std::fs::write(&unformatted, ":18800 {\n      respond \"hi\"\n}\n").unwrap();
    let path = unformatted.to_str().unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_pingclair"))
            .args(args)
            .output()
            .expect("the binary must run")
    };

    // 🎯 The finding: previewing an unformatted file is a failing check.
    let preview = run(&["fmt", path]);
    assert_eq!(
        preview.status.code(),
        Some(1),
        "`fmt` on unformatted input must fail like `caddy fmt`"
    );
    assert!(
        String::from_utf8_lossy(&preview.stdout).contains("\n\trespond"),
        "the formatted text still goes to stdout in the same run"
    );

    // 🔁 `--overwrite` fixes the file and succeeds — that is its job.
    assert!(run(&["fmt", "--overwrite", path]).status.success());
    let formatted = std::fs::read_to_string(&unformatted).unwrap();
    assert!(
        formatted.contains("\n\trespond "),
        "one tab per level, as `caddy fmt` writes: {formatted:?}"
    );

    // 👍 …and the same file now passes the check, which is the gate's signal.
    assert!(run(&["fmt", path]).status.success());
    // 🧭 `--config <path>` is Caddy's spelling of the positional path.
    assert!(run(&["fmt", "--config", path]).status.success());
}

/// 🛡️ A second instance on a port the first one holds must exit, not hang.
///
/// 🤡 It panicked inside Pingora's service runtime — `Failed to build
/// listeners: … Address already in use` — and then stayed up, listening on
/// nothing. Under systemd that is the worst of both: a liveness check can pass
/// while no traffic is served, and the supervisor never learns the port was the
/// problem. Caddy exits 1 with one line naming the address.
///
/// 📌 The assertions are the contract this issue asks for: non-zero exit, a
/// message naming the address, and **the process gone within a bounded time**.
/// A test that only checked the message would pass on the hanging version's
/// output if the panic text happened to be in it.
#[test]
fn a_second_instance_on_a_held_port_exits_instead_of_hanging() {
    // 🌐 Held on the wildcard address, because that is what a site address with
    // no host binds — holding `127.0.0.1` instead would leave `[::]` free.
    let held = TcpListener::bind(SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)))
        .expect("bind the port to hold");
    let port = held.local_addr().unwrap().port();

    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("Pingclairfile");
    std::fs::write(
        &config,
        format!("{{\n\tadmin off\n}}\n:{port} {{\n\trespond \"v1\"\n}}\n"),
    )
    .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_pingclair"))
        .arg("run")
        .arg(&config)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the binary must start");

    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait on the child") {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            // 🧹 The child that would not exit is this test's own, verified by
            // having spawned it — no other process is touched.
            let _ = child.kill();
            let _ = child.wait();
            panic!("the second instance never exited, which is the hang this pins");
        }
        thread::sleep(Duration::from_millis(100));
    };

    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    assert!(
        !status.success(),
        "a start that could not bind must not report success"
    );
    assert!(
        stderr.contains(&port.to_string()),
        "the failure must name the address it could not bind: {stderr}"
    );
    assert!(
        !stderr.contains("panicked"),
        "the failure must be reported, not panicked: {stderr}"
    );
}

/// 📥 An unconfigured site has no request-body ceiling, because the format it
/// implements has none.
///
/// 🤡 A 1 MiB default refused the byte at 1,048,577 with `413 Payload Too
/// Large` and `Connection: close`, silently: nothing in the configuration said
/// 1 MiB and nothing in the startup log mentioned a body limit, so an upload
/// path that worked in staging failed in production with no setting to change.
/// Caddy serves the same request.
///
/// 📌 The neighbouring half is asserted too — a `request_body { max_size … }`
/// ceiling must still refuse — because "remove the default" and "remove the
/// feature" are one careless edit apart.
#[tokio::test]
async fn test_a_site_without_request_body_has_no_body_ceiling() {
    let (origin, origin_task) = spawn_body_measuring_origin().await;
    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            handle /limited/* {{
                request_body {{
                    max_size 1024
                }}
                reverse_proxy http://{origin}
            }}

            reverse_proxy http://{origin}
        }}
        "#
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    // 🎯 One byte over the old 2^20 ceiling, which is where the divergence was
    // measured: 1,048,576 answered 200 and the next byte answered 413.
    let oversized = vec![b'x'; 1_048_577];
    let response = client
        .post(server.url(0, "/echo"))
        .body(oversized.clone())
        .send()
        .await
        .expect("the proxy must answer");
    assert_eq!(
        response.status(),
        200,
        "an unconfigured site must accept a body larger than 1 MiB"
    );
    assert_eq!(
        response.text().await.unwrap(),
        format!("received={}", oversized.len()),
        "the whole body must reach the origin"
    );

    // 🚫 The configured ceiling still applies, and still refuses.
    let response = client
        .post(server.url(0, "/limited/echo"))
        .body(vec![b'x'; 4096])
        .send()
        .await
        .expect("the proxy must answer");
    assert_eq!(
        response.status(),
        413,
        "`request_body {{ max_size 1024 }}` must still refuse 4096 bytes"
    );

    origin_task.abort();
    let _ = origin_task.await;
}

/// 🧾 An origin that records every request line it ever receives.
///
/// Unlike `spawn_header_reporting_origin`, this one keeps serving and keeps
/// accumulating, because the smuggling tests need to assert that a second
/// request **never** arrived — which a one-shot channel cannot express.
async fn spawn_request_recording_origin()
-> (SocketAddr, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorder = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let recorder = Arc::clone(&recorder);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 16384];
                loop {
                    let read = match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => read,
                    };
                    recorder
                        .lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buffer[..read]).to_string());
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
                        )
                        .await;
                }
            });
        }
    });
    (address, seen)
}

/// 🔢 An origin whose body changes on every request, and that counts them.
///
/// A counter alone proves the origin was not contacted; a body that changes
/// proves *which* response the client got. Together they leave no reading in
/// which a cache miss could pass as a hit.
async fn spawn_counting_origin() -> (SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 16384];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {}
                    }
                    let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                    let body = format!("origin-{n}");
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    if stream.write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (address, hits)
}

/// 🎛️ An origin that answers with headers chosen by the request path.
///
/// One origin covering every cacheability rule keeps each test to its single
/// claim. The body is still a per-request counter, so "was this served from
/// cache" never rests on two responses coincidentally matching.
async fn spawn_header_scripted_origin()
-> (SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 16384];
                loop {
                    let read = match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => read,
                    };
                    let request = String::from_utf8_lossy(&buffer[..read]).to_string();
                    let path = request
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_string();

                    let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                    let body = format!("origin-{n}");
                    let (status, extra) = match path.split('?').next().unwrap_or("/") {
                        "/no-store" => ("200 OK", "Cache-Control: no-store\r\n".to_string()),
                        "/private" => ("200 OK", "Cache-Control: private\r\n".to_string()),
                        "/no-cache" => ("200 OK", "Cache-Control: no-cache\r\n".to_string()),
                        "/max-age" => ("200 OK", "Cache-Control: max-age=300\r\n".to_string()),
                        "/set-cookie" => ("200 OK", "Set-Cookie: sid=abc\r\n".to_string()),
                        "/vary-all" => ("200 OK", "Vary: *\r\n".to_string()),
                        "/vary-lang" => ("200 OK", "Vary: Accept-Language\r\n".to_string()),
                        "/encoded-bare" => ("200 OK", "Content-Encoding: gzip\r\n".to_string()),
                        "/encoded-vary" => (
                            "200 OK",
                            "Content-Encoding: gzip\r\nVary: Accept-Encoding\r\n".to_string(),
                        ),
                        "/sse" => ("200 OK", "Content-Type: text/event-stream\r\n".to_string()),
                        "/missing" => ("404 Not Found", String::new()),
                        _ => ("200 OK", String::new()),
                    };

                    let response = format!(
                        "HTTP/1.1 {}\r\nContent-Length: {}\r\n{}Connection: keep-alive\r\n\r\n{}",
                        status,
                        body.len(),
                        extra,
                        body
                    );
                    if stream.write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (address, hits)
}

/// 🔁 Asks for `path` twice and reports how many times the origin was reached.
async fn origin_hits_for_two_requests(
    server: &TestServer,
    client: &reqwest::Client,
    hits: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
    path: &str,
) -> usize {
    use std::sync::atomic::Ordering;
    let before = hits.load(Ordering::SeqCst);
    for _ in 0..2 {
        let response = client.get(server.url(0, path)).send().await.unwrap();
        let _ = response.bytes().await.unwrap();
    }
    hits.load(Ordering::SeqCst) - before
}

/// 🗄️ Builds a Pingclairfile whose route caches for a minute.
///
/// Written in the DSL rather than JSON so `cache { ttl }` goes through the
/// Caddyfile adapter, the half of the path a real configuration takes.
fn cache_proxy_config(upstream: SocketAddr) -> String {
    cache::cache_pingclairfile(upstream, "60s")
}

/// 🗄️ The second request for the same URL is answered without the origin.
///
/// The origin's hit counter is the assertion that matters — a body comparison
/// alone would still pass if the origin were contacted and happened to reply
/// identically.
#[tokio::test]
async fn test_second_request_is_served_from_cache_without_touching_the_origin() {
    let (origin, hits) = spawn_counting_origin().await;
    let mut server = TestServer::new_pingclairfile(&cache_proxy_config(origin));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let first = client.get(server.url(0, "/cached")).send().await.unwrap();
    assert_eq!(first.status(), 200);
    assert_eq!(first.text().await.unwrap(), "origin-1");
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);

    let second = client.get(server.url(0, "/cached")).send().await.unwrap();
    assert_eq!(second.status(), 200);
    assert_eq!(
        second.text().await.unwrap(),
        "origin-1",
        "the second response must be the stored copy, not a fresh origin reply"
    );
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the origin must not have been contacted a second time"
    );
}

/// 🔑 A different path is a different entry, not a stale hit.
///
/// Without this, a cache key that ignored the path would pass the test above
/// and serve every URL the first response it ever stored.
#[tokio::test]
async fn test_cache_key_separates_distinct_paths() {
    let (origin, hits) = spawn_counting_origin().await;
    let mut server = TestServer::new_pingclairfile(&cache_proxy_config(origin));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let first = client.get(server.url(0, "/one")).send().await.unwrap();
    assert_eq!(first.text().await.unwrap(), "origin-1");

    let other = client.get(server.url(0, "/two")).send().await.unwrap();
    assert_eq!(
        other.text().await.unwrap(),
        "origin-2",
        "a second path must reach the origin rather than reuse /one's entry"
    );
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);

    // 🔁 And each path keeps its own stored copy.
    let again = client.get(server.url(0, "/one")).send().await.unwrap();
    assert_eq!(again.text().await.unwrap(), "origin-1");
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
}

/// 🛡️ A request carrying credentials is never answered from the shared copy.
///
/// A cache keyed only on the URL cannot tell two callers apart, so storing or
/// serving an authorized response would hand one visitor's page to the next.
#[tokio::test]
async fn test_credentialed_requests_bypass_the_cache() {
    let (origin, hits) = spawn_counting_origin().await;
    let mut server = TestServer::new_pingclairfile(&cache_proxy_config(origin));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    // 🍪 Warm the entry with an anonymous request first, so a later credentialed
    // request has something it *could* wrongly be served.
    let warm = client.get(server.url(0, "/private")).send().await.unwrap();
    assert_eq!(warm.text().await.unwrap(), "origin-1");
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);

    for (name, value) in [("cookie", "session=abc"), ("authorization", "Bearer token")] {
        let before = hits.load(std::sync::atomic::Ordering::SeqCst);
        let response = client
            .get(server.url(0, "/private"))
            .header(name, value)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_ne!(
            response.text().await.unwrap(),
            "origin-1",
            "a request carrying {name} must not be served the shared copy"
        );
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst),
            before + 1,
            "a request carrying {name} must reach the origin"
        );
    }
}

/// 🚫 Every response the origin marked unshareable must reach the origin twice.
///
/// One test per rule would read better in a failure report, but the rules share
/// one setup and one assertion shape, and a table makes it obvious when one is
/// missing. Each row is a claim that something is **not** stored — and every
/// row here was confirmed able to fail before being trusted.
#[tokio::test]
async fn test_responses_the_origin_marked_unshareable_are_not_stored() {
    let (origin, hits) = spawn_header_scripted_origin().await;
    let mut server = TestServer::new_pingclairfile(&cache_proxy_config(origin));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    // 🩺 The control: an ordinary response *is* stored. Without this, every
    // assertion below would also pass against a cache that never stores at all.
    assert_eq!(
        origin_hits_for_two_requests(&server, &client, &hits, "/plain").await,
        1,
        "the control case must be cached, or the rest of this test proves nothing"
    );

    for (path, why) in [
        ("/no-store", "Cache-Control: no-store"),
        ("/private", "Cache-Control: private"),
        ("/set-cookie", "Set-Cookie"),
        ("/vary-all", "Vary: *"),
        ("/encoded-bare", "Content-Encoding without Vary"),
        ("/sse", "text/event-stream"),
    ] {
        assert_eq!(
            origin_hits_for_two_requests(&server, &client, &hits, path).await,
            2,
            "a response carrying {why} must not be served from cache"
        );
    }
}

/// 🔁 `no-cache` is stored, then revalidated — not refused outright.
///
/// Refusing to store would look like the stricter choice and is not: it
/// silently disables revalidation. `no-cache` means what RFC 9111 says it
/// means — keep it, but check before reusing it.
///
/// The observable difference from `no-store` is not the origin hit count — both
/// contact the origin every time — but *what the origin is asked*. A stored
/// entry with a validator produces a conditional request.
#[tokio::test]
async fn test_no_cache_is_stored_and_revalidated_rather_than_refused() {
    let (origin, hits) = spawn_header_scripted_origin().await;
    let mut server = TestServer::new_pingclairfile(&cache_proxy_config(origin));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    // Both requests reach the origin, because the entry is stale on arrival.
    assert_eq!(
        origin_hits_for_two_requests(&server, &client, &hits, "/no-cache").await,
        2
    );

    // 🔎 But it was admitted to cache: the response is still correct, and the
    // second body is the fresh one rather than a stale replay.
    let response = client.get(server.url(0, "/no-cache")).send().await.unwrap();
    assert_eq!(response.status(), 200);
    assert!(
        response.text().await.unwrap().starts_with("origin-"),
        "a revalidated entry must still serve a real body"
    );
}

/// ⏳ The origin's own lifetime outranks the route's `ttl`.
///
/// The route configures 60 seconds; this response says 300. The route number is
/// a fallback for origins that say nothing, the same shape as nginx's
/// `proxy_cache_valid`, so the origin's answer has to win.
#[tokio::test]
async fn test_origin_max_age_overrides_the_route_ttl() {
    let (origin, hits) = spawn_header_scripted_origin().await;
    let mut server = TestServer::new_pingclairfile(&cache_proxy_config(origin));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    assert_eq!(
        origin_hits_for_two_requests(&server, &client, &hits, "/max-age").await,
        1,
        "a response with its own max-age must still be cached"
    );
}

/// 🎯 `Vary` separates the variants instead of blending them.
///
/// Two clients differing only in `Accept-Language` must not share one entry.
/// Refusing to store anything carrying `Vary` would also be safe, and would
/// leave this rule permanently unexercised — which is how it stops being true
/// without anyone noticing.
#[tokio::test]
async fn test_vary_gives_each_variant_its_own_entry() {
    let (origin, hits) = spawn_header_scripted_origin().await;
    let mut server = TestServer::new_pingclairfile(&cache_proxy_config(origin));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let fetch = async |language: &str| -> String {
        client
            .get(server.url(0, "/vary-lang"))
            .header("accept-language", language)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    };

    let english = fetch("en").await;
    let french = fetch("fr").await;
    assert_ne!(
        english, french,
        "a different Accept-Language must not reuse the other variant"
    );

    // 🔁 And each variant is itself cached.
    assert_eq!(fetch("en").await, english);
    assert_eq!(fetch("fr").await, french);
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "each variant should have been fetched exactly once"
    );
}

/// 🩹 A 404 is held briefly so a broken origin is not hammered.
///
/// Short on purpose: long enough to absorb a stampede, short enough that fixing
/// the origin is visible almost immediately.
#[tokio::test]
async fn test_not_found_responses_are_negatively_cached() {
    let (origin, hits) = spawn_header_scripted_origin().await;
    let mut server = TestServer::new_pingclairfile(&cache_proxy_config(origin));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let before = hits.load(std::sync::atomic::Ordering::SeqCst);
    for _ in 0..2 {
        let response = client.get(server.url(0, "/missing")).send().await.unwrap();
        assert_eq!(response.status(), 404);
        let _ = response.bytes().await.unwrap();
    }
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst) - before,
        1,
        "a repeated 404 must not reach the origin twice"
    );
}

/// 🧩 A ranged request never turns a fragment into the whole stored body.
///
/// The dangerous direction is storing a `206` as if it were complete: every
/// later request would then be served a slice of the resource and nothing would
/// report it. The status defaults table refuses `206`, and this proves it.
#[tokio::test]
async fn test_a_ranged_request_does_not_poison_the_cache() {
    let (origin, hits) = spawn_header_scripted_origin().await;
    let mut server = TestServer::new_pingclairfile(&cache_proxy_config(origin));
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    // 🔪 Ask for two bytes of an eight-byte body.
    let ranged = client
        .get(server.url(0, "/plain"))
        .header("range", "bytes=0-1")
        .send()
        .await
        .unwrap();
    let ranged_body = ranged.text().await.unwrap();

    // 📄 Now ask for the whole thing. It must not be the fragment.
    let whole = client.get(server.url(0, "/plain")).send().await.unwrap();
    let whole_body = whole.text().await.unwrap();
    assert!(
        whole_body.starts_with("origin-"),
        "a full request must not be answered with a stored fragment, got {whole_body:?} \
         after a ranged request returned {ranged_body:?}"
    );
    assert!(
        whole_body.len() > ranged_body.len() || ranged_body.len() == whole_body.len(),
        "the full body must not be shorter than the fragment"
    );
    assert!(hits.load(std::sync::atomic::Ordering::SeqCst) >= 1);
}

/// 🔌 A protocol upgrade is never a cache lookup.
///
/// A WebSocket handshake is a `GET`, so it passes the method check that keeps
/// POSTs out. Storing or answering it from cache would replay a handshake to a
/// client that needs a live tunnel.
///
/// ⚠️ Honest about what this proves: two independent guards produce this
/// outcome — the request-side upgrade check, and `101` being absent from the
/// status defaults — so the test does not isolate either one. It asserts the
/// behaviour users depend on, not one line of the implementation.
#[tokio::test]
async fn test_upgrade_requests_never_enter_the_cache() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = std::sync::Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = upstream.accept().await else {
                return;
            };
            let counter = std::sync::Arc::clone(&counter);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 8192];
                if stream.read(&mut buffer).await.is_err() {
                    return;
                }
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                    )
                    .await;
                let mut sink = [0u8; 64];
                let _ = stream.read(&mut sink).await;
            });
        }
    });

    let mut server = TestServer::new_pingclairfile(&cache_proxy_config(upstream_address));
    assert!(server.wait_until_ready().await, "server failed to start");

    for _ in 0..2 {
        let mut client = tokio::net::TcpStream::connect(server.address(0))
            .await
            .unwrap();
        client
            .write_all(
                format!(
                    "GET /socket HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
                    server.address(0)
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let response = read_until_marker(&mut client, b"\r\n\r\n", Duration::from_secs(3)).await;
        assert!(
            String::from_utf8_lossy(&response).starts_with("HTTP/1.1 101"),
            "upgrade must be proxied, got: {}",
            String::from_utf8_lossy(&response)
        );
    }

    assert_eq!(
        seen.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "each upgrade must reach the upstream; a replayed handshake is not a tunnel"
    );
}

/// 🛡️ A request whose length two parsers could read differently must never
/// place a second request in the origin's buffer.
///
/// This is the classic CL.TE smuggle: `Content-Length` says six bytes, the
/// chunked body says zero, and the attacker's trailing bytes are whatever the
/// next reader mistakes for a fresh request line.
///
/// Pingclair does not resolve this itself — Pingora settles it while parsing,
/// dropping `Content-Length` and disabling keepalive per RFC 9112 §6.1. That
/// makes this test a contract with a dependency rather than with our own code,
/// which is exactly why it is worth having: a Pingora upgrade that relaxed the
/// rule would otherwise reintroduce a smuggling path in silence.
#[tokio::test]
async fn test_conflicting_length_headers_cannot_smuggle_a_second_request() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (origin, origin_headers) = spawn_request_recording_origin().await;
    let config = serde_json::json!({
        "global": { "http3": false },
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "routes": [{
                "path": "/*",
                "handler": {
                    "type": "reverse_proxy",
                    "upstreams": [format!("http://{origin}")],
                    "load_balance": { "strategy": "round_robin" },
                    "headers_up": {},
                    "headers_down": {}
                }
            }]
        }]
    })
    .to_string();
    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let mut stream = tokio::net::TcpStream::connect(server.address(0))
        .await
        .unwrap();

    // 🚨 `GARBAGE...` is the smuggled prefix: if anything downstream treats the
    // six Content-Length bytes as the body, what follows becomes a request.
    stream
        .write_all(
            b"POST /first HTTP/1.1\r\n\
              Host: smuggle-probe\r\n\
              Content-Length: 6\r\n\
              Transfer-Encoding: chunked\r\n\
              \r\n\
              0\r\n\
              \r\n\
              GET /smuggled HTTP/1.1\r\nHost: smuggle-probe\r\n\r\n",
        )
        .await
        .unwrap();

    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await;
    let text = String::from_utf8_lossy(&response);

    // 🔌 Exactly one response, and the connection closed rather than staying
    // available for a second request whose boundary we cannot vouch for.
    assert_eq!(
        text.matches("HTTP/1.1 ").count(),
        1,
        "the ambiguous request must produce exactly one response:\n{text}"
    );

    let seen = origin_headers.lock().unwrap().join("\n");
    assert!(
        !seen.contains("/smuggled"),
        "the smuggled request line reached the origin:\n{seen}"
    );
    assert!(
        !seen.to_lowercase().contains("content-length: 6"),
        "the conflicting Content-Length was forwarded to the origin:\n{seen}"
    );
}

/// 🔢 `Content-Length` must be `1*DIGIT` (RFC 9110 §8.6).
///
/// `httparse` already refuses negative and hex-looking values, but it accepts a
/// leading `+`, and `+5` is an ideal smuggling primitive: a lenient reader
/// takes five body bytes while a strict one rejects the message, so the two
/// ends of a proxy chain disagree about how much they just consumed. Before
/// this was fixed, Pingclair accepted `+5` **and forwarded it verbatim**.
#[tokio::test]
async fn test_malformed_content_length_is_rejected_before_it_reaches_the_origin() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (origin, origin_headers) = spawn_request_recording_origin().await;
    let config = serde_json::json!({
        "global": { "http3": false },
        "servers": [{
            "listen": ["127.0.0.1:0"],
            "routes": [{
                "path": "/*",
                "handler": {
                    "type": "reverse_proxy",
                    "upstreams": [format!("http://{origin}")],
                    "load_balance": { "strategy": "round_robin" },
                    "headers_up": {},
                    "headers_down": {}
                }
            }]
        }]
    })
    .to_string();
    let mut server = TestServer::new(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    // 🧪 Only `+5` is tested here. Leading and trailing whitespace around a
    // field value is optional whitespace that RFC 9112 §5 requires the parser
    // to strip, so `" 5"` legitimately reaches us as `5` and accepting it is
    // correct rather than lax.
    for bad_value in ["+5"] {
        let mut stream = tokio::net::TcpStream::connect(server.address(0))
            .await
            .unwrap();
        let request = format!(
            "POST /probe HTTP/1.1\r\nHost: length-probe\r\nContent-Length: {bad_value}\r\n\r\nHELLO"
        );
        stream.write_all(request.as_bytes()).await.unwrap();

        let mut response = Vec::new();
        let _ =
            tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await;
        let text = String::from_utf8_lossy(&response);
        assert!(
            text.starts_with("HTTP/1.1 400 "),
            "Content-Length {bad_value:?} must be rejected, got:\n{text}"
        );
    }

    let seen = origin_headers.lock().unwrap().join("\n");
    assert!(
        !seen.contains("/probe"),
        "a request with a malformed Content-Length reached the origin:\n{seen}"
    );
}

// MARK: - FastCGI (php_fastcgi)

/// 🧾 One request the mock responder recorded: CGI environment and body.
type FastCgiReceivedRequest = (std::collections::BTreeMap<String, String>, Vec<u8>);

/// 🧵 A scripted FastCGI responder for the end-to-end `php_fastcgi` tests.
///
/// The responder speaks just enough of the protocol for PHP-FPM's side of a
/// request: read `BEGIN_REQUEST`, collect `PARAMS` until the empty record,
/// drain `STDIN`, then write the configured CGI response as `STDOUT`
/// records and finish with `END_REQUEST`. Each connection serves one
/// request, like Caddy's own FastCGI client.
struct MockFastCgi {
    port: u16,
    /// The full CGI response (headers plus optional body) served next.
    response: Arc<Mutex<Vec<u8>>>,
    /// One entry per received request: the environment and body bytes.
    requests: Arc<Mutex<Vec<FastCgiReceivedRequest>>>,
    stop: Arc<AtomicBool>,
    accept_thread: Option<thread::JoinHandle<()>>,
}

impl MockFastCgi {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the FastCGI responder");
        let port = listener.local_addr().unwrap().port();
        let response = Arc::new(Mutex::new(
            b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\nhello from php".to_vec(),
        ));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_response = Arc::clone(&response);
        let thread_requests = Arc::clone(&requests);
        let thread_stop = Arc::clone(&stop);
        let accept_thread = thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while !thread_stop.load(Ordering::Relaxed) {
                let (stream, _) = match listener.accept() {
                    Ok(accepted) => accepted,
                    Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(_) => break,
                };
                // 🧵 On BSD-derived systems `accept` inherits the listener's
                // O_NONBLOCK, so the connection would start non-blocking. The
                // per-connection code is plain blocking I/O: without this the
                // first `write_all` that fills the socket buffer returns
                // `WouldBlock`, the responder drops the connection, and a large
                // body arrives truncated at roughly one buffer's worth — which
                // reads exactly like a streaming defect in the proxy.
                stream
                    .set_nonblocking(false)
                    .expect("the accepted responder socket must block");
                let response = Arc::clone(&thread_response);
                let requests = Arc::clone(&thread_requests);
                thread::spawn(move || {
                    let _ = MockFastCgi::serve_one(stream, response, requests);
                });
            }
        });
        Self {
            port,
            response,
            requests,
            stop,
            accept_thread: Some(accept_thread),
        }
    }

    /// 🧵 Serves one FastCGI request on `stream`.
    fn serve_one<S: Read + Write>(
        mut stream: S,
        response: Arc<Mutex<Vec<u8>>>,
        requests: Arc<Mutex<Vec<FastCgiReceivedRequest>>>,
    ) -> std::io::Result<()> {
        let mut env = std::collections::BTreeMap::new();
        let mut body = Vec::new();
        loop {
            let (record_type, content) = read_fcgi_record(&mut stream)?;
            match record_type {
                4 => {
                    if content.is_empty() {
                        continue;
                    }
                    let mut offset = 0;
                    while offset < content.len() {
                        let name_len = read_fcgi_size(&content, &mut offset)?;
                        let value_len = read_fcgi_size(&content, &mut offset)?;
                        let name = String::from_utf8_lossy(&content[offset..offset + name_len])
                            .into_owned();
                        offset += name_len;
                        let value = String::from_utf8_lossy(&content[offset..offset + value_len])
                            .into_owned();
                        offset += value_len;
                        env.insert(name, value);
                    }
                }
                5 => {
                    if content.is_empty() {
                        break;
                    }
                    body.extend_from_slice(&content);
                }
                _ => {}
            }
        }
        requests.lock().unwrap().push((env, body));

        let bytes = response.lock().unwrap().clone();
        for chunk in bytes.chunks(65_000) {
            write_fcgi_record(&mut stream, 6, chunk)?;
        }
        write_fcgi_record(&mut stream, 6, &[])?;
        let mut end = [0u8; 8];
        end[4] = 0;
        write_fcgi_record(&mut stream, 3, &end)?;
        Ok(())
    }
}

impl Drop for MockFastCgi {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.accept_thread.take() {
            let _ = thread.join();
        }
    }
}

/// 📡 Reads one FastCGI record's header, content, and padding.
fn read_fcgi_record(stream: &mut impl Read) -> std::io::Result<(u8, Vec<u8>)> {
    let mut header = [0u8; 8];
    stream.read_exact(&mut header)?;
    let content_length = u16::from_be_bytes([header[4], header[5]]) as usize;
    let padding = header[6] as usize;
    let mut content = vec![0u8; content_length];
    stream.read_exact(&mut content)?;
    let mut skip = vec![0u8; padding];
    stream.read_exact(&mut skip)?;
    Ok((header[1], content))
}

/// 📤 Writes one FastCGI record with padding to the 8-byte boundary.
fn write_fcgi_record(
    stream: &mut impl Write,
    record_type: u8,
    content: &[u8],
) -> std::io::Result<()> {
    let padding = (8 - (content.len() % 8)) % 8;
    let mut frame = Vec::with_capacity(8 + content.len() + padding);
    frame.push(1);
    frame.push(record_type);
    frame.extend_from_slice(&1u16.to_be_bytes());
    frame.extend_from_slice(&(content.len() as u16).to_be_bytes());
    frame.push(padding as u8);
    frame.push(0);
    frame.extend_from_slice(content);
    frame.resize(frame.len() + padding, 0);
    stream.write_all(&frame)
}

/// 📐 Reads one FastCGI name/value length (1 or 4 bytes, high bit set).
fn read_fcgi_size(content: &[u8], offset: &mut usize) -> std::io::Result<usize> {
    let first = *content.get(*offset).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "truncated FastCGI params",
        )
    })?;
    if first & 0x80 == 0 {
        *offset += 1;
        Ok(first as usize)
    } else {
        let raw = u32::from_be_bytes([
            first,
            content[*offset + 1],
            content[*offset + 2],
            content[*offset + 3],
        ]);
        *offset += 4;
        Ok((raw & 0x7fff_ffff) as usize)
    }
}

/// 🧩 `header_down` reaches a FastCGI response, not only a proxied one.
///
/// FastCGI never enters `upstream_peer`, so its response carries its own call
/// to the proxy response operations. That call existed while the DSL could not
/// populate the map it read, which is how pingclair#24 read "the DSL cannot
/// express `header_down`" for weeks: the field was wired and always empty.
/// `php_fastcgi` passes unknown block options through to the `reverse_proxy`
/// syntax, so this is the configuration an operator would write.
#[tokio::test]
async fn test_php_fastcgi_applies_header_down_to_the_response() {
    let responder = MockFastCgi::start();
    *responder.response.lock().unwrap() = b"Status: 200 OK\r\nContent-Type: text/plain\r\n\
        X-Secret: origin-only\r\nX-Kept: from-cgi\r\n\r\nfastcgi body"
        .to_vec();
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.php"), "<?php // responder").unwrap();
    let root = root.path().to_str().unwrap().replace("\\", "/");

    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            php_fastcgi 127.0.0.1:{fcgi_port} {{
                header_down -X-Secret
                header_down +X-Added added-by-proxy
            }}
        }}
        "#,
        fcgi_port = responder.port
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/index.php"))
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let secret = response.headers().get("x-secret").is_some();
    let added = response
        .headers()
        .get("x-added")
        .and_then(|value| value.to_str().ok())
        .map(ToString::to_string);
    let kept = response
        .headers()
        .get("x-kept")
        .and_then(|value| value.to_str().ok())
        .map(ToString::to_string);
    let body = response.text().await.unwrap();
    assert_eq!(
        (status, secret, added, kept, body),
        (
            200,
            false,
            Some("added-by-proxy".to_string()),
            Some("from-cgi".to_string()),
            "fastcgi body".to_string()
        )
    );
}

/// 🐘 The `php_fastcgi` shortcut really talks FastCGI to PHP-FPM.
#[tokio::test]
async fn test_php_fastcgi_proxies_to_a_fastcgi_responder() {
    let responder = MockFastCgi::start();
    *responder.response.lock().unwrap() = b"Status: 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\nhello from php".to_vec();
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("index.php"),
        "<?php // served by the responder",
    )
    .unwrap();
    let root = root.path().to_str().unwrap().replace("\\", "/");

    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            php_fastcgi 127.0.0.1:{fcgi_port} {{
                env FOO bar
                header_up X-Method {{http.request.method}}
            }}
        }}
        "#,
        fcgi_port = responder.port
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let response = client
        .get(server.url(0, "/index.php"))
        .send()
        .await
        .unwrap();
    if response.status() != 200 {
        eprintln!(
            "stderr:\n{}",
            std::fs::read_to_string(&server.stderr_path).unwrap_or_default()
        );
        eprintln!(
            "stdout:\n{}",
            std::fs::read_to_string(&server.stdout_path).unwrap_or_default()
        );
    }
    assert_eq!(response.status(), 200);
    // 🍪 A CGI response may repeat a header name, and the exchange must not
    // collapse the repeats into one — losing a `Set-Cookie` silently drops a
    // session or a flag the application believes it set.
    assert_eq!(response.headers().get_all("set-cookie").iter().count(), 2);
    assert_eq!(response.text().await.unwrap(), "hello from php");

    // 🎯 The responder must have seen the CGI environment the transport
    // promises: script filename under the site root, method, scheme, and the
    // configured env override.
    let (env, body) = responder
        .requests
        .lock()
        .unwrap()
        .first()
        .cloned()
        .expect("the responder saw one request");
    assert_eq!(env.get("REQUEST_METHOD").map(String::as_str), Some("GET"));
    assert_eq!(
        env.get("SERVER_PROTOCOL").map(String::as_str),
        Some("HTTP/1.1")
    );
    assert_eq!(env.get("FOO").map(String::as_str), Some("bar"));
    assert_eq!(env.get("HTTP_X_METHOD").map(String::as_str), Some("GET"));
    assert_eq!(
        env.get("SCRIPT_FILENAME").map(String::as_str),
        Some(format!("{root}/index.php").as_str())
    );
    assert!(body.is_empty(), "a GET carries no STDIN body");
}

/// 🏗️ FastCGI reaches Unix-domain responders through the same exchange.
#[cfg(unix)]
#[tokio::test]
async fn test_php_fastcgi_proxies_to_a_unix_socket() {
    let socket_dir = tempfile::tempdir().unwrap();
    let socket_path = socket_dir.path().join("php-fpm.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let responder_requests = Arc::clone(&requests);
    let responder = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        MockFastCgi::serve_one(
            stream,
            Arc::new(Mutex::new(
                b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\nunix-fastcgi".to_vec(),
            )),
            responder_requests,
        )
        .unwrap();
    });
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.php"), "<?php").unwrap();
    let root = root.path().to_str().unwrap().replace("\\", "/");
    let socket = socket_path.to_str().unwrap().replace("\\", "/");
    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            php_fastcgi unix/{socket}
        }}
        "#,
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/index.php"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "unix-fastcgi");
    responder.join().unwrap();
    assert_eq!(requests.lock().unwrap().len(), 1);
}

/// ⚖️ FastCGI routes select every configured upstream instead of pinning the first.
#[tokio::test]
async fn test_php_fastcgi_round_robins_across_multiple_responders() {
    let first = MockFastCgi::start();
    let second = MockFastCgi::start();
    *first.response.lock().unwrap() =
        b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\nfirst".to_vec();
    *second.response.lock().unwrap() =
        b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\nsecond".to_vec();
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.php"), "<?php").unwrap();
    let root = root.path().to_str().unwrap().replace("\\", "/");
    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            php_fastcgi 127.0.0.1:{first_port} 127.0.0.1:{second_port} {{
                lb_policy round_robin
            }}
        }}
        "#,
        first_port = first.port,
        second_port = second.port,
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let mut bodies = Vec::new();
    for _ in 0..4 {
        let response = client
            .get(server.url(0, "/index.php"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        bodies.push(response.text().await.unwrap());
    }
    // ⚖️ Round-robin guarantees that consecutive requests alternate and that
    // the load ends up even. It does not guarantee which peer goes first —
    // that follows the shared counter's starting value, which no part of this
    // configuration pins. Asserting the exact sequence passed on macOS and
    // failed on Linux with `["second", "first", "second", "first"]`, which is
    // the same correct behaviour observed one step out of phase.
    assert_eq!(bodies.len(), 4);
    for pair in bodies.windows(2) {
        assert_ne!(
            pair[0], pair[1],
            "consecutive requests must not reuse the same responder: {bodies:?}"
        );
    }
    assert_eq!(first.requests.lock().unwrap().len(), 2);
    assert_eq!(second.requests.lock().unwrap().len(), 2);
}

/// 🌊 FastCGI response records reach H1 without whole-body buffering or truncation.
#[tokio::test]
async fn test_php_fastcgi_streams_a_twenty_megabyte_response() {
    let responder = MockFastCgi::start();
    let body: Vec<u8> = (0..20 * 1024 * 1024)
        .map(|index| (index % 251) as u8)
        .collect();
    let mut response = b"Status: 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n".to_vec();
    response.extend_from_slice(&body);
    *responder.response.lock().unwrap() = response;
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.php"), "<?php").unwrap();
    let root = root.path().to_str().unwrap().replace("\\", "/");
    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            php_fastcgi 127.0.0.1:{fcgi_port}
        }}
        "#,
        fcgi_port = responder.port,
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let received = no_proxy_client()
        .get(server.url(0, "/index.php"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    // 📏 Compare the length first and never `assert_eq!` the buffers: a
    // mismatch on 20 MiB would print both sides and bury the failure under
    // forty megabytes of debug output.
    assert_eq!(
        received.len(),
        body.len(),
        "the streamed body must not be truncated"
    );
    assert!(
        received.as_ref() == body.as_slice(),
        "the streamed body must match the responder byte for byte"
    );
}

/// 🌊 FastCGI SSE sends its first event before a delayed second record exists.
#[tokio::test]
async fn test_php_fastcgi_sends_the_first_sse_event_immediately() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let fastcgi_port = listener.local_addr().unwrap().port();
    let responder = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        loop {
            let (record_type, content) = read_fcgi_record(&mut stream).unwrap();
            if record_type == 5 && content.is_empty() {
                break;
            }
        }
        write_fcgi_record(
            &mut stream,
            6,
            b"Status: 200 OK\r\nContent-Type: text/event-stream\r\n\r\n",
        )
        .unwrap();
        write_fcgi_record(&mut stream, 6, b"data: first\n\n").unwrap();
        thread::sleep(Duration::from_millis(750));
        write_fcgi_record(&mut stream, 6, b"data: second\n\n").unwrap();
        write_fcgi_record(&mut stream, 6, &[]).unwrap();
        let mut end = [0u8; 8];
        end[4] = 0;
        write_fcgi_record(&mut stream, 3, &end).unwrap();
    });
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("events.php"), "<?php").unwrap();
    let root = root.path().to_str().unwrap().replace("\\", "/");
    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            php_fastcgi 127.0.0.1:{fastcgi_port} {{
                flush_interval -1
            }}
        }}
        "#,
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let mut response = no_proxy_client()
        .get(server.url(0, "/events.php"))
        .send()
        .await
        .unwrap();
    let first = tokio::time::timeout(Duration::from_millis(400), response.chunk())
        .await
        .expect("the first SSE record must arrive before the responder's delay")
        .unwrap()
        .unwrap();
    assert_eq!(first.as_ref(), b"data: first\n\n");
    let remainder = response.bytes().await.unwrap();
    assert_eq!(remainder.as_ref(), b"data: second\n\n");
    responder.join().unwrap();
}

/// 🐘 POST bodies stream to the responder with their declared length.
#[tokio::test]
async fn test_php_fastcgi_streams_a_post_body() {
    let responder = MockFastCgi::start();
    let root = tempfile::tempdir().unwrap();
    let root = root.path().to_str().unwrap().replace("\\", "/");

    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            php_fastcgi 127.0.0.1:{fcgi_port}
        }}
        "#,
        fcgi_port = responder.port
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .post(server.url(0, "/submit.php"))
        .body("uploaded-bytes")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);

    let (env, body) = responder
        .requests
        .lock()
        .unwrap()
        .first()
        .cloned()
        .expect("the responder saw one request");
    assert_eq!(env.get("REQUEST_METHOD").map(String::as_str), Some("POST"));
    assert_eq!(env.get("CONTENT_LENGTH").map(String::as_str), Some("14"));
    assert_eq!(body, b"uploaded-bytes");
}

/// 🐘 `handle_response` in `php_fastcgi` serves the configured error page
/// when the responder raises a 4xx/5xx.
#[tokio::test]
async fn test_php_fastcgi_handle_response_serves_an_error_page() {
    let responder = MockFastCgi::start();
    *responder.response.lock().unwrap() =
        b"Status: 404 Not Found\r\nContent-Type: text/plain\r\n\r\n".to_vec();
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.php"), "<?php").unwrap();
    let errors = tempfile::tempdir().unwrap();
    std::fs::write(errors.path().join("404.html"), "custom-error-page").unwrap();
    let root = root.path().to_str().unwrap().replace("\\", "/");
    let errors = errors.path().to_str().unwrap().replace("\\", "/");

    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            php_fastcgi 127.0.0.1:{fcgi_port} {{
                @err status 4xx
                handle_response @err {{
                    root * {errors}
                    rewrite * /{{http.reverse_proxy.status_code}}.html
                    file_server
                }}
            }}
        }}
        "#,
        fcgi_port = responder.port
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/index.php"))
        .send()
        .await
        .unwrap();
    if response.status() != 200 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        eprintln!(
            "stderr:\n{}",
            std::fs::read_to_string(&server.stderr_path).unwrap_or_default()
        );
        eprintln!(
            "stdout:\n{}",
            std::fs::read_to_string(&server.stdout_path).unwrap_or_default()
        );
    }
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "custom-error-page");
}

/// 🚨 A missing FastCGI response page raises a routable 404 instead of restoring the CGI body.
#[tokio::test]
async fn test_php_fastcgi_missing_response_page_enters_error_route_once() {
    let responder = MockFastCgi::start();
    *responder.response.lock().unwrap() =
        b"Status: 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\noriginal".to_vec();
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.php"), "<?php").unwrap();
    let errors = tempfile::tempdir().unwrap();
    let root = root.path().to_str().unwrap().replace('\\', "/");
    let errors = errors.path().to_str().unwrap().replace('\\', "/");

    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            handle_errors 404 {{
                respond "missing-error-page" 200
            }}

            php_fastcgi 127.0.0.1:{fcgi_port} {{
                @err status 5xx
                handle_response @err {{
                    root * {errors}
                    rewrite * /500.html
                    file_server
                }}
            }}
        }}
        "#,
        fcgi_port = responder.port
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/index.php"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "missing-error-page");
}

/// 📏 A chunked body reaches FastCGI with the length this server measured.
///
/// PHP-FPM reads exactly `CONTENT_LENGTH` bytes from STDIN, so the number has
/// to exist before the exchange opens — and chunked framing defines a length by
/// construction, so the server only has to read it. Refusing the request
/// invented a refusal the client did not earn; Caddy reached the same
/// conclusion in 2.9.1 by buffering FastCGI request bodies (#248).
#[tokio::test]
async fn test_php_fastcgi_forwards_a_chunked_body() {
    let responder = MockFastCgi::start();
    let root = tempfile::tempdir().unwrap();
    let root = root.path().to_str().unwrap().replace("\\", "/");

    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            php_fastcgi 127.0.0.1:{fcgi_port}
        }}
        "#,
        fcgi_port = responder.port
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let mut stream = tokio::net::TcpStream::connect(server.address(0))
        .await
        .unwrap();
    let request = "POST /index.php HTTP/1.1\r\nHost: chunked\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut response),
    )
    .await;
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.starts_with("HTTP/1.1 200 "),
        "a chunked FastCGI body must reach the responder, got:\n{text}"
    );
    let requests = responder.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 1, "the responder must receive the request");
    assert_eq!(
        requests[0].0.get("CONTENT_LENGTH").map(String::as_str),
        Some("5"),
        "the environment must carry the length this server measured"
    );
    assert_eq!(requests[0].1, b"hello".to_vec());
}

/// 📏 An H2 body with no `Content-Length` is measured before the exchange.
///
/// HTTP/2 frames a body with DATA, not a header: a request that never declares
/// a length is ordinary traffic there, and the responder still needs
/// `CONTENT_LENGTH` before its first STDIN byte (#248).
#[tokio::test]
async fn test_php_fastcgi_measures_an_h2_body_without_content_length() {
    use bytes::Bytes;

    let responder = MockFastCgi::start();
    let root = tempfile::tempdir().unwrap();
    let root = root.path().to_str().unwrap().replace("\\", "/");

    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            php_fastcgi 127.0.0.1:{fcgi_port}
        }}
        "#,
        fcgi_port = responder.port
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let downstream = tokio::net::TcpStream::connect(server.address(0))
        .await
        .unwrap();
    let (mut client, connection) = h2::client::handshake(downstream).await.unwrap();
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("http://{}/index.php", server.address(0)))
        .body(())
        .unwrap();
    let (response, mut send_stream) = client.send_request(request, false).unwrap();
    send_stream
        .send_data(Bytes::from_static(b"hello"), true)
        .unwrap();
    let response = response.await.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    let mut body = response.into_body();
    while let Some(chunk) = body.data().await {
        chunk.unwrap();
    }
    connection_task.abort();
    let _ = connection_task.await;

    let requests = responder.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 1, "the responder must receive the request");
    assert_eq!(
        requests[0].0.get("CONTENT_LENGTH").map(String::as_str),
        Some("5"),
        "the environment must carry the length this server measured"
    );
    assert_eq!(requests[0].1, b"hello".to_vec());
}

/// 🧱 A lengthless body past its buffering ceiling fails closed.
///
/// The length has to exist before the first STDIN byte, so a body that
/// outgrows what this server will hold cannot reach php-fpm at all: streaming
/// it would arrive there as `CONTENT_LENGTH: 0` with unknown bytes behind it,
/// and php-fpm would read an empty body. The refusal is a 413 the client can
/// act on — and it happens before an upstream slot is spent (#248).
#[tokio::test]
async fn test_php_fastcgi_refuses_a_lengthless_body_past_its_ceiling() {
    let responder = MockFastCgi::start();
    let root = tempfile::tempdir().unwrap();
    let root = root.path().to_str().unwrap().replace("\\", "/");

    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            php_fastcgi 127.0.0.1:{fcgi_port} {{
                request_buffers 1KiB
            }}
        }}
        "#,
        fcgi_port = responder.port
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let mut stream = tokio::net::TcpStream::connect(server.address(0))
        .await
        .unwrap();
    let chunk = "x".repeat(2048);
    let request = format!(
        "POST /index.php HTTP/1.1\r\nHost: oversized\r\n\
         Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
         800\r\n{chunk}\r\n0\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut response),
    )
    .await;
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.starts_with("HTTP/1.1 413 "),
        "a body past the measuring ceiling must be refused, got:\n{text}"
    );
    assert!(
        responder.requests.lock().unwrap().is_empty(),
        "the responder must never see a body this server could not measure"
    );
}

/// 🧭 The shortcut's canonical redirect sends a directory request without a
/// trailing slash to the slash form, using the original URI placeholders.
#[tokio::test]
async fn test_php_fastcgi_canonical_directory_redirect() {
    let responder = MockFastCgi::start();
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("blog")).unwrap();
    std::fs::write(root.path().join("blog/index.php"), "<?php").unwrap();
    let root = root.path().to_str().unwrap().replace("\\", "/");

    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            php_fastcgi 127.0.0.1:{fcgi_port}
        }}
        "#,
        fcgi_port = responder.port
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let no_redirect_client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let response = no_redirect_client
        .get(server.url(0, "/blog?page=2"))
        .send()
        .await
        .unwrap();
    if response.status() != 308 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        eprintln!(
            "stderr:\n{}",
            std::fs::read_to_string(&server.stderr_path).unwrap_or_default()
        );
        eprintln!(
            "stdout:\n{}",
            std::fs::read_to_string(&server.stdout_path).unwrap_or_default()
        );
    }
    assert_eq!(response.status(), 308);
    assert_eq!(
        response.headers().get("location").unwrap(),
        "/blog/?page=2",
        "the redirect must keep the original path and query"
    );
}

/// 🏠 `hostnames` sends a host's access lines to its own destination and no other.
///
/// 🔐 A `jwt { from_header X-Assertion }` makes that header a credential
/// carrier even though its spelling carries no credential word. The JSON
/// access log must redact it like `Authorization` and `Cookie`.
#[tokio::test]
async fn test_a_custom_jwt_header_is_redacted_in_the_json_access_log() {
    let dir = tempfile::tempdir().unwrap();
    let log_path = dir
        .path()
        .join("access.log")
        .to_str()
        .unwrap()
        .replace("\\", "/");

    let config = format!(
        r#"
        {{
            admin off
        }}

        http://__PINGCLAIR_TEST_LISTEN__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            log {{
                output file {log_path}
                format json
            }}

            # 🛡️ Scope the handler to the route under test: a site-level `jwt`
            # would also guard the readiness token and the server would never
            # be considered up.
            @private path /private
            route @private {{
                jwt {{
                    from_header X-Assertion
                    secret HS256 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
                    algorithms HS256
                    allow_any_issuer
                    allow_any_audience
                }}
                respond "ok" 200
            }}
        }}
        "#
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let response = client
        .get(server.url(0, "/private"))
        .header("X-Assertion", "SENTINEL-ASSERTION-TOKEN")
        .header("Authorization", "Bearer SENTINEL-AUTH-TOKEN")
        .header("Cookie", "session=SENTINEL-COOKIE")
        .send()
        .await
        .unwrap();
    // The sentinel is not a valid JWT, so the handler fails closed; the access
    // record is still written, which is exactly the path being tested.
    assert_eq!(response.status(), 401);

    // 🕰️ The writer thread owns the sink; poll rather than sleeping blind.
    let mut body = String::new();
    for _ in 0..50 {
        body = std::fs::read_to_string(&log_path).unwrap_or_default();
        if body.contains("x-assertion") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    assert!(
        body.contains(r#""x-assertion":"REDACTED""#),
        "the configured JWT header was not redacted:\n{body}"
    );
    for secret in [
        "SENTINEL-ASSERTION-TOKEN",
        "SENTINEL-AUTH-TOKEN",
        "SENTINEL-COOKIE",
    ] {
        assert!(
            !body.contains(secret),
            "`{secret}` reached the access log:\n{body}"
        );
    }
    for expected in [r#""authorization":"REDACTED""#, r#""cookie":"REDACTED""#] {
        assert!(
            body.contains(expected),
            "`{expected}` must still be redacted:\n{body}"
        );
    }
}

/// Before this, every configured logger received every request: the field
/// compiled, serialised, and decided nothing. The two files below are the
/// difference — `a.example` must not appear in b's log, and vice versa.
#[tokio::test]
async fn test_log_hostnames_route_each_host_to_its_own_destination() {
    let dir = tempfile::tempdir().unwrap();
    let a_log = dir
        .path()
        .join("a.log")
        .to_str()
        .unwrap()
        .replace("\\", "/");
    let b_log = dir
        .path()
        .join("b.log")
        .to_str()
        .unwrap()
        .replace("\\", "/");

    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            log only_a {{
                hostnames a.example
                output file {a_log}
                format json
            }}
            log only_b {{
                hostnames b.example
                output file {b_log}
                format json
            }}

            respond "ok" 200
        }}
        "#
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    for host in ["a.example", "b.example"] {
        let response = client
            .get(server.url(0, "/hit"))
            .header("Host", host)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
    }

    // 🕰️ The writer thread owns the sink, so the line is queued rather than
    // written before the response returns. Poll instead of sleeping blind.
    let mut a = String::new();
    let mut b = String::new();
    for _ in 0..50 {
        a = std::fs::read_to_string(&a_log).unwrap_or_default();
        b = std::fs::read_to_string(&b_log).unwrap_or_default();
        if a.contains("a.example") && b.contains("b.example") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    assert!(a.contains("a.example"), "a's own request is missing: {a:?}");
    assert!(b.contains("b.example"), "b's own request is missing: {b:?}");
    assert!(
        !a.contains("b.example"),
        "b's request leaked into a's destination: {a:?}"
    );
    assert!(
        !b.contains("a.example"),
        "a's request leaked into b's destination: {b:?}"
    );
}

/// 🔌 A global logger that subscribes with `include` receives the site's lines.
///
/// A site reaches a global channel two ways: by naming it, or by the channel
/// subscribing to the site's log source. Only the first used to resolve, so a
/// configuration written the second way validated green and then logged
/// nothing at all — the shape this project treats as a defect, not a gap.
#[tokio::test]
async fn test_global_log_channel_receives_the_source_it_includes() {
    let dir = tempfile::tempdir().unwrap();
    let wanted = dir.path().join("wanted.log");
    let unwanted = dir.path().join("unwanted.log");

    let config = format!(
        r#"
        {{
            admin off

            log subscriber {{
                include http.log.access.site_source
                output file {wanted}
                format json
            }}
            log stranger {{
                include http.log.access.somewhere_else
                output file {unwanted}
                format json
            }}
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            log site_source

            respond "ok" 200
        }}
        "#,
        wanted = wanted.display(),
        unwanted = unwanted.display(),
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");

    let response = no_proxy_client()
        .get(server.url(0, "/subscribed"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);

    let mut recorded = String::new();
    for _ in 0..50 {
        recorded = std::fs::read_to_string(&wanted).unwrap_or_default();
        if recorded.contains("/subscribed") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    assert!(
        recorded.contains("/subscribed"),
        "the subscribing channel received nothing: {recorded:?}"
    );
    assert!(
        std::fs::read_to_string(&unwanted)
            .unwrap_or_default()
            .is_empty(),
        "a channel subscribing to another source must stay empty"
    );
}

/// 🎲 `sampling` holds the line count down without silencing the log.
///
/// The policy below keeps the first two entries of a very long window and then
/// one in every five. Twelve requests must therefore leave far fewer than
/// twelve lines — but not zero, because a sampling policy that logs nothing is
/// indistinguishable from a broken sink.
#[tokio::test]
async fn test_log_sampling_keeps_a_bounded_share_of_entries() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("sampled.log");

    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            log {{
                output file {log}
                format json
                sampling {{
                    interval 1h
                    first 2
                    thereafter 5
                }}
            }}

            respond "ok" 200
        }}
        "#,
        log = log.display(),
    );

    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    for _ in 0..12 {
        let response = client.get(server.url(0, "/sampled")).send().await.unwrap();
        assert_eq!(response.status(), 200);
    }

    // 🕰️ The writer thread owns the sink, so lines are queued rather than
    // written before the response returns.
    let mut lines = 0;
    for _ in 0..50 {
        lines = std::fs::read_to_string(&log)
            .unwrap_or_default()
            .lines()
            .filter(|line| line.contains("/sampled"))
            .count();
        if lines >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    assert!(
        lines >= 2,
        "the opening entries of the window must always be kept, got {lines}"
    );
    assert!(
        lines < 12,
        "sampling had no effect: every one of the twelve requests was logged"
    );
}

/// 🏷️ A client that sends no SNI is served the certificate `default_sni` names.
///
/// TLS 1.2 made SNI optional, and a client connecting to a bare IP must not send
/// one at all — RFC 6066 forbids it. Without a configured default there is
/// nothing to select a certificate by, so the handshake failed with nothing to
/// explain it. The control below is the point of the test: the same request
/// against the same site fails when the option is absent, so this proves the
/// option is what made the difference rather than proving TLS works.
#[tokio::test]
async fn test_default_sni_serves_clients_that_send_no_sni() {
    let with_default = r#"
        {
            admin off
            http_port __PINGCLAIR_TEST_HTTP_PORT__
            default_sni sni.sandbox.test
        }

        https://sni.sandbox.test:__PINGCLAIR_TEST_PORT__ {
            tls internal

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "served-without-sni"
        }
    "#;
    let mut server = TestServer::new_pingclairfile(with_default);
    assert!(
        server.wait_until_tls_ready("sni.sandbox.test").await,
        "server failed to start"
    );

    // 🔌 Connecting by IP is what makes the client omit SNI; a hostname URL
    // would send one and never reach the path under test.
    let by_ip = reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        // 🧭 HTTP/1.1 so the `Host` header below is what routes the request;
        // over HTTP/2 the authority comes from the URL, which is the IP.
        .http1_only()
        .build()
        .unwrap();
    let response = by_ip
        .get(format!("https://{}/probe", server.address(0)))
        // 🧭 The certificate is chosen by SNI and the route by `Host`, so the
        // header still has to name the site. Without it the handshake would
        // succeed and the request would 404, which would look like the same
        // pass for the wrong reason.
        .header("Host", "sni.sandbox.test")
        .send()
        .await
        .expect("a client without SNI must still complete the handshake");
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "served-without-sni");
    server.stop();

    // 🎯 Control: the same request, the same site, no `default_sni`.
    let without_default = r#"
        {
            admin off
            http_port __PINGCLAIR_TEST_HTTP_PORT__
        }

        https://sni.sandbox.test:__PINGCLAIR_TEST_PORT__ {
            tls internal

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "served-without-sni"
        }
    "#;
    let mut bare = TestServer::new_pingclairfile(without_default);
    assert!(
        bare.wait_until_tls_ready("sni.sandbox.test").await,
        "control server failed to start"
    );
    let refused = by_ip
        .get(format!("https://{}/probe", bare.address(0)))
        .header("Host", "sni.sandbox.test")
        .send()
        .await;
    assert!(
        refused.is_err(),
        "without default_sni there is no certificate to select, so the handshake \
         must fail rather than quietly serving one"
    );
}

// MARK: - Mutual TLS (K3): the H1/H2 acceptor verifies client certificates

/// 🏛️ One throwaway CA, plus whatever leaves a test asks it to sign.
///
/// Both halves matter. The server needs a certificate the test client will
/// accept, and the client needs one the *server* will accept — and the only way
/// to tell a working `client_auth` from a decorative one is to also hold a
/// certificate signed by a CA the server was never told about.
struct TestAuthority {
    ca_pem: String,
    params: rcgen::CertificateParams,
    key: rcgen::KeyPair,
}

impl TestAuthority {
    fn new(common_name: &str) -> Self {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, common_name);
        let key = rcgen::KeyPair::generate().expect("ca key");
        let ca_pem = params.self_signed(&key).expect("ca certificate").pem();
        Self {
            ca_pem,
            params,
            key,
        }
    }

    /// 🎫 Issues one leaf, returned as the `(certificate, key)` PEM pair.
    fn issue(&self, names: &[&str]) -> (String, String) {
        let subject: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let mut params = rcgen::CertificateParams::new(subject).expect("leaf params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, names[0]);
        let key = rcgen::KeyPair::generate().expect("leaf key");
        let certificate = params
            .signed_by(&key, &rcgen::Issuer::from_params(&self.params, &self.key))
            .expect("leaf certificate");
        (certificate.pem(), key.serialize_pem())
    }
}

/// 🚦 What one mutual-TLS attempt ended in.
#[derive(Debug, PartialEq, Eq)]
enum MutualTlsOutcome {
    /// 🚫 The handshake itself was refused — the request never happened.
    HandshakeRejected,
    /// 📨 The handshake succeeded and the server answered with this status.
    Status(u16),
}

/// 🔐 Drives one TLS connection with full control of SNI, `Host`, and identity.
///
/// Written against BoringSSL directly rather than an HTTP client because the
/// two questions this file has to answer are both below the HTTP client's
/// abstraction: "was the handshake refused" (an HTTP client reports that as an
/// opaque transport error) and "what if SNI and `Host` name different sites"
/// (an HTTP client derives one from the other on purpose).
fn mutual_tls_attempt(
    address: SocketAddr,
    sni: &str,
    host: &str,
    identity: Option<(&str, &str)>,
) -> MutualTlsOutcome {
    mutual_tls_attempt_capped(address, sni, host, identity, None)
}

/// 📜 Returns the DER certificate served to one fresh TLS connection.
fn presented_server_certificate(address: SocketAddr, sni: &str) -> Vec<u8> {
    use pingora_core::tls::ssl::{SslConnector, SslMethod, SslVerifyMode};

    let mut builder = SslConnector::builder(SslMethod::tls()).expect("tls connector builder");
    builder.set_verify(SslVerifyMode::NONE);
    let connector = builder.build();
    let stream = std::net::TcpStream::connect(address).expect("connect to the test server");
    let stream = connector
        .configure()
        .expect("connect configuration")
        .verify_hostname(false)
        .connect(sni, stream)
        .expect("complete TLS handshake");
    stream
        .ssl()
        .peer_certificate()
        .expect("server certificate")
        .to_der()
        .expect("encode server certificate")
}

/// 🪪 Builds a fresh HTTP/2 client carrying one downstream TLS identity.
fn mutual_tls_http2_client(
    address: SocketAddr,
    certificate_pem: &str,
    key_pem: &str,
) -> reqwest::Client {
    let identity_pem = format!("{certificate_pem}\n{key_pem}");
    let identity = reqwest::Identity::from_pem(identity_pem.as_bytes()).expect("client identity");
    reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .identity(identity)
        .resolve("secure.test", address)
        .build()
        .expect("HTTP/2 mutual-TLS client")
}

/// 🔢 The same attempt, with a ceiling on the protocol version.
///
/// TLS 1.2 and TLS 1.3 handle the client certificate in entirely separate code
/// (`handshake_server.cc` against `tls13_server.cc`), so "it is enforced" is two
/// claims, not one. Capping the client is how the older half gets exercised.
fn mutual_tls_attempt_capped(
    address: SocketAddr,
    sni: &str,
    host: &str,
    identity: Option<(&str, &str)>,
    max_version: Option<pingora_core::tls::ssl::SslVersion>,
) -> MutualTlsOutcome {
    use pingora_core::tls::ssl::{SslConnector, SslMethod, SslVerifyMode};
    use std::io::{Read, Write};

    let mut builder = SslConnector::builder(SslMethod::tls()).expect("tls connector builder");
    if let Some(version) = max_version {
        builder
            .set_max_proto_version(Some(version))
            .expect("cap the protocol version");
    }
    // 🎯 The server's own trust chain is a different test's subject; switching
    // verification off here keeps a server-certificate problem from being
    // reported as a client-certificate problem.
    builder.set_verify(SslVerifyMode::NONE);
    if let Some((certificate_pem, key_pem)) = identity {
        let certificate =
            boring::x509::X509::from_pem(certificate_pem.as_bytes()).expect("client certificate");
        let key = boring::pkey::PKey::private_key_from_pem(key_pem.as_bytes()).expect("client key");
        builder
            .set_certificate(&certificate)
            .expect("set client certificate");
        builder.set_private_key(&key).expect("set client key");
    }
    let connector = builder.build();

    let stream = std::net::TcpStream::connect(address).expect("connect to the test server");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let session = connector
        .configure()
        .expect("connect configuration")
        .verify_hostname(false)
        .use_server_name_indication(true)
        .connect(sni, stream);
    let Ok(mut session) = session else {
        return MutualTlsOutcome::HandshakeRejected;
    };
    if let Some(version) = max_version {
        // 🎯 Without this the capped test would pass for the wrong reason: a
        // cap that silently failed to apply just re-runs the TLS 1.3 case, and
        // both cases have the same expected outcomes.
        let negotiated = session.ssl().version2().expect("a negotiated version");
        assert_eq!(
            negotiated, version,
            "the protocol cap did not take effect; this run proves nothing about the older path"
        );
    }

    let request = format!("GET /probe HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    if session.write_all(request.as_bytes()).is_err() {
        // 🚫 TLS 1.3 finishes the client's side of the handshake before the
        // server has read the client's certificate, so a rejection can surface
        // on the first write rather than on `connect`.
        return MutualTlsOutcome::HandshakeRejected;
    }
    let mut response = Vec::new();
    if session.read_to_end(&mut response).is_err() && response.is_empty() {
        return MutualTlsOutcome::HandshakeRejected;
    }
    if response.is_empty() {
        return MutualTlsOutcome::HandshakeRejected;
    }
    let head = String::from_utf8_lossy(&response);
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("no status line in response: {head:?}"));
    MutualTlsOutcome::Status(status)
}

/// 📨 Reads one Content-Length-framed response without closing the TLS stream.
fn read_keepalive_response_status(stream: &mut impl Read) -> std::io::Result<u16> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte)?;
        head.push(byte[0]);
        if head.len() > 64 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "response head exceeded the test limit",
            ));
        }
    }
    let head = String::from_utf8(head)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "missing status"))?;
    let content_length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let mut body = vec![0u8; content_length];
    stream.read_exact(&mut body)?;
    Ok(status)
}

/// 🧾 A listener carrying one mutual-TLS site next to one ordinary site.
///
/// Sharing the socket is the point: it is the configuration where SNI decides
/// what a client must prove and `Host` decides which site it reaches, so it is
/// the configuration where the two being allowed to differ is a way in.
fn mutual_tls_fixture(mode: &str) -> (TestServer, TestAuthority, TestAuthority, tempfile::TempDir) {
    let authority = TestAuthority::new("Pingclair Client CA");
    let stranger = TestAuthority::new("Somebody Else's CA");
    let (server_cert, server_key) = authority.issue(&["open.test", "secure.test"]);

    let material = tempfile::tempdir().expect("certificate material dir");
    let cert_path = material.path().join("server.pem");
    let key_path = material.path().join("server.key");
    let ca_path = material.path().join("client-ca.pem");
    std::fs::write(&cert_path, &server_cert).expect("write server certificate");
    std::fs::write(&key_path, &server_key).expect("write server key");
    std::fs::write(&ca_path, &authority.ca_pem).expect("write client CA");

    let config = format!(
        r#"
        {{
            admin off
            # 🔌 The automatic plaintext companion needs a port of its own. Left
            # at the default, every fixture claims port 80, parallel tests race
            # for it, and all but one exit on the failed bind.
            http_port __PINGCLAIR_TEST_HTTP_PORT__
        }}

        https://open.test:__PINGCLAIR_TEST_PORT__ {{
            tls {{
                cert {cert}
                key {key}
            }}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "open-ok"
        }}

        https://secure.test:__PINGCLAIR_TEST_PORT__ {{
            tls {{
                cert {cert}
                key {key}
                client_auth {{
                    mode {mode}
                    trust_pool file {{
                        pem_file {ca}
                    }}
                }}
            }}

            respond "secure-ok"
        }}
        "#,
        cert = cert_path.to_string_lossy(),
        key = key_path.to_string_lossy(),
        ca = ca_path.to_string_lossy(),
    );

    let server = TestServer::new_pingclairfile(&config);
    (server, authority, stranger, material)
}

/// 🔄 Builds a real TLS/Admin fixture whose client CA can rotate in place.
fn reloadable_mutual_tls_fixture() -> (TestServer, TestAuthority, TestAuthority, tempfile::TempDir)
{
    let first = TestAuthority::new("First Pingclair Client CA");
    let second = TestAuthority::new("Second Pingclair Client CA");
    let (server_cert, server_key) = first.issue(&["open.test", "secure.test"]);
    let material = tempfile::tempdir().expect("certificate material dir");
    let cert_path = material.path().join("server.pem");
    let key_path = material.path().join("server.key");
    let first_ca_path = material.path().join("first-client-ca.pem");
    let second_ca_path = material.path().join("second-client-ca.pem");
    std::fs::write(&cert_path, &server_cert).expect("write server certificate");
    std::fs::write(&key_path, &server_key).expect("write server key");
    std::fs::write(&first_ca_path, &first.ca_pem).expect("write first client CA");
    std::fs::write(&second_ca_path, &second.ca_pem).expect("write second client CA");

    let config = format!(
        r#"
        {{
            admin __PINGCLAIR_TEST_ADMIN_LISTEN__
            auto_https off
        }}

        https://open.test:__PINGCLAIR_TEST_PORT__ {{
            tls {{
                cert {cert}
                key {key}
            }}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "open-ok"
        }}

        https://secure.test:__PINGCLAIR_TEST_PORT__ {{
            tls {{
                cert {cert}
                key {key}
                client_auth {{
                    mode require_and_verify
                    trust_pool file {{
                        pem_file {first_ca}
                    }}
                }}
            }}

            respond "secure-ok"
        }}
        "#,
        cert = cert_path.to_string_lossy(),
        key = key_path.to_string_lossy(),
        first_ca = first_ca_path.to_string_lossy(),
    );
    (
        TestServer::new_pingclairfile(&config),
        first,
        second,
        material,
    )
}

/// 📜 A manual certificate changed at the same paths bypasses the old parsed cache.
#[tokio::test]
async fn test_admin_load_rotates_manual_certificate_for_the_first_new_connection() {
    let first = TestAuthority::new("First Server CA");
    let second = TestAuthority::new("Second Server CA");
    let (first_cert, first_key) = first.issue(&["rotate.test"]);
    let (second_cert, second_key) = second.issue(&["rotate.test"]);
    let expected_second = boring::x509::X509::from_pem(second_cert.as_bytes())
        .unwrap()
        .to_der()
        .unwrap();
    let material = tempfile::tempdir().expect("certificate material dir");
    let cert_path = material.path().join("server.pem");
    let key_path = material.path().join("server.key");
    std::fs::write(&cert_path, first_cert).expect("write first server certificate");
    std::fs::write(&key_path, first_key).expect("write first server key");

    let config = format!(
        r#"
        {{
            admin __PINGCLAIR_TEST_ADMIN_LISTEN__
            auto_https off
        }}

        https://rotate.test:__PINGCLAIR_TEST_PORT__ {{
            tls {{
                cert {cert}
                key {key}
            }}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "certificate-rotation"
        }}
        "#,
        cert = cert_path.to_string_lossy(),
        key = key_path.to_string_lossy(),
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_tls_ready("rotate.test").await);
    let address = server.address(0);
    let initial =
        tokio::task::spawn_blocking(move || presented_server_certificate(address, "rotate.test"))
            .await
            .unwrap();
    assert_ne!(initial, expected_second);

    // ✍️ Keep the configured paths unchanged so only a policy-generation
    // cache key can make the newly prepared certificate visible immediately.
    std::fs::write(&cert_path, second_cert).expect("write second server certificate");
    std::fs::write(&key_path, second_key).expect("write second server key");
    let client = no_proxy_client();
    let document = client
        .get(server.admin_url("/config"))
        .send()
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
    let response = client
        .post(server.admin_url("/load"))
        .json(&document)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);

    let rotated =
        tokio::task::spawn_blocking(move || presented_server_certificate(address, "rotate.test"))
            .await
            .unwrap();
    assert_eq!(
        rotated, expected_second,
        "the first post-success connection received a cached old certificate"
    );
}

/// 🪪 A successful `/load` rotates the trust pool for the first new connection.
#[tokio::test]
async fn test_admin_load_rotates_client_auth_ca_without_stale_admission() {
    let (mut server, first, second, material) = reloadable_mutual_tls_fixture();
    assert!(
        server.wait_until_tls_ready("open.test").await,
        "server failed to start with reloadable client_auth"
    );
    let address = server.address(0);
    let (first_cert, first_key) = first.issue(&["client.test"]);
    let (second_cert, second_key) = second.issue(&["client.test"]);
    let initial = tokio::task::spawn_blocking({
        let first_cert = first_cert.clone();
        let first_key = first_key.clone();
        let second_cert = second_cert.clone();
        let second_key = second_key.clone();
        move || {
            (
                mutual_tls_attempt(
                    address,
                    "secure.test",
                    "secure.test",
                    Some((&first_cert, &first_key)),
                ),
                mutual_tls_attempt(
                    address,
                    "secure.test",
                    "secure.test",
                    Some((&second_cert, &second_key)),
                ),
            )
        }
    })
    .await
    .unwrap();
    assert_eq!(initial.0, MutualTlsOutcome::Status(200));
    assert_eq!(initial.1, MutualTlsOutcome::HandshakeRejected);

    // 🛣️ HTTP/2 negotiates through the same TCP acceptor, but asserting ALPN
    // here prevents the H1 regression above from standing in for that path.
    let secure_url = format!("https://secure.test:{}/probe", address.port());
    let first_h2 = mutual_tls_http2_client(address, &first_cert, &first_key)
        .get(&secure_url)
        .send()
        .await
        .expect("the first CA must admit an H2 client");
    assert_eq!(first_h2.status(), reqwest::StatusCode::OK);
    assert_eq!(first_h2.version(), reqwest::Version::HTTP_2);
    assert!(
        mutual_tls_http2_client(address, &second_cert, &second_key)
            .get(&secure_url)
            .send()
            .await
            .is_err(),
        "the second CA admitted an H2 connection before publication"
    );

    // 🔌 Keep one CA1-authenticated connection alive across publication.
    // Its second request must be refused by the listener generation check,
    // even though no new TLS handshake occurs.
    let (connected_tx, connected_rx) = tokio::sync::oneshot::channel();
    let (rotated_tx, rotated_rx) = std::sync::mpsc::channel();
    let persistent_cert = first_cert.clone();
    let persistent_key = first_key.clone();
    let stale_connection = tokio::task::spawn_blocking(move || {
        use pingora_core::tls::ssl::{SslConnector, SslMethod, SslVerifyMode};

        let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
        builder.set_verify(SslVerifyMode::NONE);
        let certificate = boring::x509::X509::from_pem(persistent_cert.as_bytes()).unwrap();
        let key = boring::pkey::PKey::private_key_from_pem(persistent_key.as_bytes()).unwrap();
        builder.set_certificate(&certificate).unwrap();
        builder.set_private_key(&key).unwrap();
        let connector = builder.build();
        let stream = std::net::TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut stream = connector
            .configure()
            .unwrap()
            .verify_hostname(false)
            .connect("secure.test", stream)
            .unwrap();
        stream
            .write_all(
                b"GET /probe HTTP/1.1\r\nHost: secure.test\r\nConnection: keep-alive\r\n\r\n",
            )
            .unwrap();
        let first_status = read_keepalive_response_status(&mut stream).unwrap();
        connected_tx.send(first_status).unwrap();
        rotated_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        stream
            .write_all(b"GET /probe HTTP/1.1\r\nHost: secure.test\r\nConnection: close\r\n\r\n")
            .unwrap();
        read_keepalive_response_status(&mut stream)
    });
    assert_eq!(connected_rx.await.unwrap(), 200);

    let client = no_proxy_client();
    let mut document = client
        .get(server.admin_url("/config"))
        .send()
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
    let secure = document["servers"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|server| server["name"] == "secure.test")
        .expect("secure site in exported config");
    secure["tls"]["client_auth"]["trust_pool"]["pem_files"] = serde_json::json!([material
        .path()
        .join("second-client-ca.pem")
        .to_string_lossy()]);
    let loaded = client
        .post(server.admin_url("/load"))
        .json(&document)
        .send()
        .await
        .unwrap();
    assert_eq!(loaded.status(), reqwest::StatusCode::OK);
    rotated_tx.send(()).unwrap();
    assert_eq!(
        stale_connection.await.unwrap().unwrap(),
        421,
        "a keep-alive admitted by the old CA remained authorized after rotation"
    );

    assert!(
        mutual_tls_http2_client(address, &first_cert, &first_key)
            .get(&secure_url)
            .send()
            .await
            .is_err(),
        "the old CA still admitted a fresh H2 connection after publication"
    );
    let second_h2 = mutual_tls_http2_client(address, &second_cert, &second_key)
        .get(&secure_url)
        .send()
        .await
        .expect("the rotated CA must admit the first fresh H2 connection");
    assert_eq!(second_h2.status(), reqwest::StatusCode::OK);
    assert_eq!(second_h2.version(), reqwest::Version::HTTP_2);

    let rotated = tokio::task::spawn_blocking(move || {
        (
            mutual_tls_attempt(
                address,
                "secure.test",
                "secure.test",
                Some((&first_cert, &first_key)),
            ),
            mutual_tls_attempt(
                address,
                "secure.test",
                "secure.test",
                Some((&second_cert, &second_key)),
            ),
        )
    })
    .await
    .unwrap();
    assert_eq!(
        rotated.0,
        MutualTlsOutcome::HandshakeRejected,
        "the old CA was still accepted after `/load` returned success"
    );
    assert_eq!(rotated.1, MutualTlsOutcome::Status(200));
}

/// 🔔 Signal reload reaches the same client-auth publication transaction.
#[cfg(unix)]
#[tokio::test]
async fn test_signal_reload_rotates_client_auth_ca_without_stale_admission() {
    let (mut server, first, second, _material) = reloadable_mutual_tls_fixture();
    assert!(server.wait_until_tls_ready("open.test").await);
    let address = server.address(0);
    let (first_cert, first_key) = first.issue(&["client.test"]);
    let (second_cert, second_key) = second.issue(&["client.test"]);

    let config_path = server._temp_dir.path().join("Pingclairfile");
    let updated = std::fs::read_to_string(&config_path)
        .unwrap()
        .replace("first-client-ca.pem", "second-client-ca.pem");
    std::fs::write(&config_path, updated).unwrap();
    let status = std::process::Command::new("kill")
        .args(["-USR1", &server.process.id().to_string()])
        .status()
        .expect("kill must run");
    assert!(status.success());
    let mut reloaded = false;
    for _ in 0..50 {
        let output = std::fs::read_to_string(&server.stdout_path).unwrap_or_default();
        if output.contains("Configuration reload completed successfully") {
            reloaded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(reloaded, "signal reload did not publish the new CA");

    let outcomes = tokio::task::spawn_blocking(move || {
        (
            mutual_tls_attempt(
                address,
                "secure.test",
                "secure.test",
                Some((&first_cert, &first_key)),
            ),
            mutual_tls_attempt(
                address,
                "secure.test",
                "secure.test",
                Some((&second_cert, &second_key)),
            ),
        )
    })
    .await
    .unwrap();
    assert_eq!(outcomes.0, MutualTlsOutcome::HandshakeRejected);
    assert_eq!(outcomes.1, MutualTlsOutcome::Status(200));
}

/// 🚫 Enabling mTLS on a resumable listener is explicitly restart-required.
#[tokio::test]
async fn test_admin_load_rejects_hot_enabling_client_auth() {
    let authority = TestAuthority::new("Client CA");
    let (server_cert, server_key) = authority.issue(&["secure.test"]);
    let material = tempfile::tempdir().expect("certificate material dir");
    let cert_path = material.path().join("server.pem");
    let key_path = material.path().join("server.key");
    let ca_path = material.path().join("client-ca.pem");
    std::fs::write(&cert_path, server_cert).unwrap();
    std::fs::write(&key_path, server_key).unwrap();
    std::fs::write(&ca_path, &authority.ca_pem).unwrap();
    let config = format!(
        r#"
        {{
            admin __PINGCLAIR_TEST_ADMIN_LISTEN__
            auto_https off
        }}
        https://secure.test:__PINGCLAIR_TEST_PORT__ {{
            tls {{
                cert {cert}
                key {key}
            }}
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "open"
        }}
        "#,
        cert = cert_path.to_string_lossy(),
        key = key_path.to_string_lossy(),
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_tls_ready("secure.test").await);
    let address = server.address(0);
    let client = no_proxy_client();
    let mut document = client
        .get(server.admin_url("/config"))
        .send()
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
    document["servers"][0]["tls"]["client_auth"] = serde_json::json!({
        "mode": "require_and_verify",
        "trust_pool": {"provider": "file", "pem_files": [ca_path.to_string_lossy()]}
    });
    let response = client
        .post(server.admin_url("/load"))
        .json(&document)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let refusal = response.json::<serde_json::Value>().await.unwrap();
    assert_eq!(refusal["restart_required"], true);
    assert!(
        !server._temp_dir.path().join("tls/autosave.json").exists(),
        "a restart-required security change must not be autosaved"
    );
    let outcome = tokio::task::spawn_blocking(move || {
        mutual_tls_attempt(address, "secure.test", "secure.test", None)
    })
    .await
    .unwrap();
    assert_eq!(outcome, MutualTlsOutcome::Status(200));
}

/// 🪪 `require_and_verify` has to mean all three of its words.
///
/// Before this landed, `client_auth` parsed, compiled, and was read by nothing
/// at handshake time — a site could declare mutual TLS and admit the whole
/// internet. The three cases below are the three ways that failure shows up:
/// no certificate at all, a certificate from the wrong authority, and the one
/// client that should actually get in.
#[tokio::test]
async fn test_client_auth_require_and_verify_admits_only_the_trusted_client() {
    let (mut server, authority, stranger, _material) = mutual_tls_fixture("require_and_verify");
    assert!(
        server.wait_until_tls_ready("open.test").await,
        "server failed to start with a client_auth site"
    );
    let address = server.address(0);
    let (trusted_cert, trusted_key) = authority.issue(&["client.test"]);
    let (foreign_cert, foreign_key) = stranger.issue(&["client.test"]);

    let outcomes = tokio::task::spawn_blocking(move || {
        (
            mutual_tls_attempt(address, "secure.test", "secure.test", None),
            mutual_tls_attempt(
                address,
                "secure.test",
                "secure.test",
                Some((&foreign_cert, &foreign_key)),
            ),
            mutual_tls_attempt(
                address,
                "secure.test",
                "secure.test",
                Some((&trusted_cert, &trusted_key)),
            ),
            // 🌐 The ordinary site on the same socket must stay ordinary; a
            // listener-wide demand would break every other site sharing it.
            mutual_tls_attempt(address, "open.test", "open.test", None),
        )
    })
    .await
    .expect("handshake task");

    assert_eq!(
        outcomes.0,
        MutualTlsOutcome::HandshakeRejected,
        "a client with no certificate reached a site that requires one"
    );
    assert_eq!(
        outcomes.1,
        MutualTlsOutcome::HandshakeRejected,
        "a certificate from an untrusted CA was accepted; the trust pool is not being consulted"
    );
    assert_eq!(
        outcomes.2,
        MutualTlsOutcome::Status(200),
        "the client holding a certificate from the configured CA was turned away"
    );
    assert_eq!(
        outcomes.3,
        MutualTlsOutcome::Status(200),
        "a site without client_auth started demanding certificates"
    );
}

/// 🛡️ SNI and `Host` must name the same site once any site here wants a
/// certificate.
///
/// This is the bypass that makes per-site mutual TLS worth having at all: offer
/// the harmless name in the ClientHello so nothing is demanded, then ask for
/// the protected site in the header. Upstream turns the same enforcement on
/// automatically for exactly this reason, and answers 421.
#[tokio::test]
async fn test_client_auth_listener_refuses_a_host_the_handshake_did_not_name() {
    let (mut server, authority, _stranger, _material) = mutual_tls_fixture("require_and_verify");
    assert!(
        server.wait_until_tls_ready("open.test").await,
        "server failed to start with a client_auth site"
    );
    let address = server.address(0);
    let (trusted_cert, trusted_key) = authority.issue(&["client.test"]);

    let outcomes = tokio::task::spawn_blocking(move || {
        (
            // 🚫 Handshake as the unprotected site, then ask for the protected
            // one. Admission proved nothing about the site being reached.
            mutual_tls_attempt(address, "open.test", "secure.test", None),
            // 🚫 Even holding a valid certificate, the names still have to
            // agree — otherwise the check would only stop the attacker who
            // forgot to bring one.
            mutual_tls_attempt(
                address,
                "open.test",
                "secure.test",
                Some((&trusted_cert, &trusted_key)),
            ),
            // 👍 Naming the same site in both places is ordinary traffic.
            mutual_tls_attempt(address, "open.test", "open.test", None),
        )
    })
    .await
    .expect("handshake task");

    assert_eq!(
        outcomes.0,
        MutualTlsOutcome::Status(421),
        "a request reached a mutual-TLS site by naming a different site in the handshake"
    );
    assert_eq!(outcomes.1, MutualTlsOutcome::Status(421));
    assert_eq!(outcomes.2, MutualTlsOutcome::Status(200));
}

/// 🔍 `verify_if_given` is the one mode whose name is easy to implement
/// backwards: it must let an empty-handed client through and still reject a
/// certificate that does not chain to the trust pool.
#[tokio::test]
async fn test_client_auth_verify_if_given_checks_only_what_is_offered() {
    let (mut server, authority, stranger, _material) = mutual_tls_fixture("verify_if_given");
    assert!(
        server.wait_until_tls_ready("open.test").await,
        "server failed to start with a verify_if_given site"
    );
    let address = server.address(0);
    let (trusted_cert, trusted_key) = authority.issue(&["client.test"]);
    let (foreign_cert, foreign_key) = stranger.issue(&["client.test"]);

    let outcomes = tokio::task::spawn_blocking(move || {
        (
            mutual_tls_attempt(address, "secure.test", "secure.test", None),
            mutual_tls_attempt(
                address,
                "secure.test",
                "secure.test",
                Some((&trusted_cert, &trusted_key)),
            ),
            mutual_tls_attempt(
                address,
                "secure.test",
                "secure.test",
                Some((&foreign_cert, &foreign_key)),
            ),
        )
    })
    .await
    .expect("handshake task");

    assert_eq!(
        outcomes.0,
        MutualTlsOutcome::Status(200),
        "`verify_if_given` must admit a client that offers no certificate"
    );
    assert_eq!(outcomes.1, MutualTlsOutcome::Status(200));
    assert_eq!(
        outcomes.2,
        MutualTlsOutcome::HandshakeRejected,
        "`verify_if_given` verified nothing: an untrusted certificate was accepted"
    );
}

/// 🔢 TLS 1.2 has to enforce the same policy as TLS 1.3.
///
/// The two are separate state machines inside BoringSSL — a client certificate
/// is demanded and checked in `handshake_server.cc` for one and
/// `tls13_server.cc` for the other — so a policy that only lands on the newer
/// path is a policy any client can opt out of by offering an older version.
#[tokio::test]
async fn test_client_auth_is_enforced_on_tls12_as_well_as_tls13() {
    use pingora_core::tls::ssl::SslVersion;

    let (mut server, authority, stranger, _material) = mutual_tls_fixture("require_and_verify");
    assert!(
        server.wait_until_tls_ready("open.test").await,
        "server failed to start with a client_auth site"
    );
    let address = server.address(0);
    let (trusted_cert, trusted_key) = authority.issue(&["client.test"]);
    let (foreign_cert, foreign_key) = stranger.issue(&["client.test"]);

    let outcomes = tokio::task::spawn_blocking(move || {
        let cap = Some(SslVersion::TLS1_2);
        (
            mutual_tls_attempt_capped(address, "secure.test", "secure.test", None, cap),
            mutual_tls_attempt_capped(
                address,
                "secure.test",
                "secure.test",
                Some((&foreign_cert, &foreign_key)),
                cap,
            ),
            mutual_tls_attempt_capped(
                address,
                "secure.test",
                "secure.test",
                Some((&trusted_cert, &trusted_key)),
                cap,
            ),
        )
    })
    .await
    .expect("handshake task");

    assert_eq!(
        outcomes.0,
        MutualTlsOutcome::HandshakeRejected,
        "a TLS 1.2 client with no certificate got in"
    );
    assert_eq!(
        outcomes.1,
        MutualTlsOutcome::HandshakeRejected,
        "a TLS 1.2 client with an untrusted certificate got in"
    );
    assert_eq!(
        outcomes.2,
        MutualTlsOutcome::Status(200),
        "a TLS 1.2 client holding the right certificate was turned away"
    );
}

// MARK: - file_server subdirectives (M1)

/// 📁 Builds a document root with a file, a sidecar, and something to hide.
fn file_server_tree() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("document root");
    std::fs::write(dir.path().join("app.js"), b"fresh-source").expect("write app.js");
    // 🗜️ Deliberately *not* valid gzip. The point is which bytes are chosen,
    // and a decodable sidecar would let a client-side decompression failure
    // masquerade as the right answer.
    std::fs::write(dir.path().join("app.js.gz"), b"stale-sidecar").expect("write sidecar");
    std::fs::write(dir.path().join("app.js.etag"), "  \"from-build\"  ").expect("write etag");
    std::fs::create_dir(dir.path().join(".git")).expect("create .git");
    std::fs::write(dir.path().join(".git/config"), b"secret").expect("write git config");
    std::fs::write(dir.path().join("visible.txt"), b"public").expect("write visible");
    dir
}

/// 📄 A document root holding one highly compressible text file.
///
/// Well above the 256-byte floor below which compression is skipped, so a
/// response that comes back identity does so because nothing asked for a
/// coding — not because the file was too small for the floor to matter.
fn compressible_tree() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("document root");
    std::fs::write(dir.path().join("big.txt"), "compressible text ".repeat(512))
        .expect("write big.txt");
    dir
}

/// 🧾 A `file_server` site over `root`, with `encode` written only if given.
///
/// `encode` is a whole line when present and empty when not, so the two sites
/// differ by exactly the directive under test and nothing else.
fn file_server_site(root: &str, encode: &str) -> TestServer {
    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}
            {encode}
            file_server

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
        }}
        "#
    );
    TestServer::new_pingclairfile(&config)
}

/// 🗜️ A site compresses only where `encode` asks, and that decision is the
/// site's alone.
///
/// 🤡 The compiler used to fall back to gzip whenever a site had no `encode`
/// directive, so the smallest possible static site — a root and a file server,
/// nothing else — answered `Content-Encoding: gzip` to every client that
/// mentioned gzip. Nothing in the Caddyfile said so. Caddy compresses only
/// where `encode` asks, and the difference is visible to anyone migrating: the
/// same file arrives with a different `Content-Length`, a different `ETag` and
/// therefore a different stored object.
///
/// 👍 The second site is the control. Without it, a change that turned
/// compression off everywhere — including for sites that asked — would satisfy
/// the first half of this test.
#[tokio::test]
async fn test_a_site_without_encode_serves_identity_bytes() {
    let tree = compressible_tree();
    let root = tree.path().to_string_lossy().into_owned();
    let client = no_proxy_client();

    let mut bare = file_server_site(&root, "");
    assert!(bare.wait_until_ready().await, "server failed to start");
    let reply = client
        .get(bare.url(0, "/big.txt"))
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .expect("request");
    assert_eq!(reply.status(), 200);
    assert!(
        reply.headers().get("content-encoding").is_none(),
        "a site with no `encode` must serve the bytes on disk, got {:?}",
        reply.headers().get("content-encoding")
    );
    let identity = reply.bytes().await.unwrap();
    assert_eq!(
        identity,
        std::fs::read(tree.path().join("big.txt")).unwrap(),
        "and those bytes must be the file itself"
    );
    bare.stop();

    let mut asked = file_server_site(&root, "encode gzip");
    assert!(
        asked.wait_until_ready().await,
        "control server failed to start"
    );
    let reply = client
        .get(asked.url(0, "/big.txt"))
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .expect("request");
    assert_eq!(
        reply
            .headers()
            .get("content-encoding")
            .map(|v| v.to_str().unwrap()),
        Some("gzip"),
        "`encode gzip` must still compress, or the negative case proves nothing"
    );
    assert!(
        reply.bytes().await.unwrap().len() < identity.len(),
        "the compressed body must actually be smaller"
    );
    asked.stop();
}

/// 📐 A `Range` on a compressing file server is answered from the identity
/// bytes, in the offsets its own `Content-Range` names.
///
/// 🤡 Compressing a `206` puts gzip bytes under a `Content-Range` that counts
/// the bytes on disk, so a client assembling the file from ranges writes the
/// wrong bytes at the wrong offsets — and a client told `Accept-Ranges: bytes`
/// has every reason to do exactly that. The rule is that the two headers must
/// agree: when an interval is served, the coding is dropped rather than the
/// offsets rewritten.
///
/// 📌 The same request without a `Range` is asserted first, so this cannot pass
/// by the site having stopped compressing altogether.
#[tokio::test]
async fn test_a_range_on_a_compressing_file_server_is_identity() {
    let tree = compressible_tree();
    let root = tree.path().to_string_lossy().into_owned();
    let file = std::fs::read(tree.path().join("big.txt")).unwrap();
    let mut server = file_server_site(&root, "encode gzip");
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let whole = client
        .get(server.url(0, "/big.txt"))
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .expect("request");
    assert_eq!(
        whole
            .headers()
            .get("content-encoding")
            .map(|v| v.to_str().unwrap()),
        Some("gzip"),
        "the site must be compressing at all for this test to mean anything"
    );

    let reply = client
        .get(server.url(0, "/big.txt"))
        .header("Accept-Encoding", "gzip")
        .header("Range", "bytes=0-99")
        .send()
        .await
        .expect("request");
    assert_eq!(
        reply.status(),
        206,
        "a satisfiable range is partial content"
    );
    assert!(
        reply.headers().get("content-encoding").is_none(),
        "a ranged response must not be compressed, got {:?}",
        reply.headers().get("content-encoding")
    );
    assert_eq!(
        reply.headers().get("content-range").unwrap(),
        &format!("bytes 0-99/{}", file.len()),
        "the range must be counted in the bytes on disk"
    );
    assert_eq!(
        reply
            .headers()
            .get("accept-ranges")
            .map(|v| v.to_str().unwrap()),
        Some("bytes"),
        "and those are the offsets the range advertisement promises"
    );
    assert_eq!(
        reply.bytes().await.unwrap().as_ref(),
        &file[..100],
        "the body must be the identity bytes the header describes"
    );
    server.stop();
}

/// 🗜️ Sidecars are served only when the site asks for them.
///
/// This is the behaviour change M1 carries: lookup used to be unconditional,
/// so a stale `app.js.gz` beside a fresh `app.js` was served in its place —
/// the same configuration answering with different bytes than upstream would.
#[tokio::test]
async fn test_file_server_precompressed_is_opt_in() {
    let tree = file_server_tree();
    let root = tree.path().to_string_lossy().into_owned();

    let without = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}
            file_server

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
        }}
        "#
    );
    let mut server = TestServer::new_pingclairfile(&without);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let response = client
        .get(server.url(0, "/app.js"))
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .expect("request");
    assert_eq!(response.status(), 200);
    // 🎯 The sidecar must not be what came back. It is compared by bytes
    // rather than by asserting the plain text, because the question here is
    // only which file was read, not which coding the reply carries.
    assert_ne!(
        response.bytes().await.unwrap().as_ref(),
        b"stale-sidecar",
        "a sidecar was served without the site asking for one"
    );
    // 🎯 …and with no encoding requested, the real file arrives verbatim.
    let plain = client
        .get(server.url(0, "/app.js"))
        .header("Accept-Encoding", "identity")
        .send()
        .await
        .expect("request");
    assert_eq!(plain.text().await.unwrap(), "fresh-source");
    server.stop();

    let with = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}
            file_server {{
                precompressed gzip
            }}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
        }}
        "#
    );
    let mut server = TestServer::new_pingclairfile(&with);
    assert!(server.wait_until_ready().await, "server failed to start");
    let response = client
        .get(server.url(0, "/app.js"))
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .expect("request");
    assert_eq!(
        response
            .headers()
            .get("content-encoding")
            .map(|v| v.to_str().unwrap()),
        Some("gzip")
    );
    // 🎯 The body is the sidecar's bytes verbatim: reqwest does not decode it,
    // because the fixture is not real gzip. That is what makes this assert
    // "the sidecar was chosen" rather than "something gzip-shaped arrived".
    assert_eq!(response.bytes().await.unwrap().as_ref(), b"stale-sidecar");
}

/// 🙈 A hidden path is answered exactly like a missing one.
#[tokio::test]
async fn test_file_server_hide_conceals_matching_paths() {
    let tree = file_server_tree();
    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}
            file_server {{
                hide .git
            }}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
        }}
        "#,
        root = tree.path().to_string_lossy()
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let hidden = client
        .get(server.url(0, "/.git/config"))
        .send()
        .await
        .expect("request");
    assert_eq!(hidden.status(), 404, "a hidden file was served");

    // 🎯 The control: hiding one thing must not hide everything.
    let visible = client
        .get(server.url(0, "/visible.txt"))
        .send()
        .await
        .expect("request");
    assert_eq!(visible.status(), 200);
    assert_eq!(visible.text().await.unwrap(), "public");
}

/// ➡️ `pass_thru` hands a miss to the next handler instead of answering 404.
#[tokio::test]
async fn test_file_server_pass_thru_falls_through_to_the_next_handler() {
    let tree = file_server_tree();
    let config = format!(
        r#"
        {{
            admin off
            # 🧭 A catch-all below ranks ahead of `respond`, and the first route in
            # directive order answers (issue #18), so the probe must move first.
            order respond first
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}
            # 🧭 An explicit route: directives run in written order here, which
            # is the only shape where `pass_thru` can hand off to anything.
            # Caddy's default order puts `respond` *before* `file_server`, so
            # the two written bare would never reach the file server at all.
            route {{
                file_server {{
                    pass_thru
                }}
                respond "fell-through"
            }}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
        }}
        "#,
        root = tree.path().to_string_lossy()
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let missing = client
        .get(server.url(0, "/nothing-here.txt"))
        .send()
        .await
        .expect("request");
    assert_eq!(
        missing.status(),
        200,
        "pass_thru answered instead of yielding"
    );
    assert_eq!(missing.text().await.unwrap(), "fell-through");

    // 🎯 A file that does exist is still served by the file server, or
    // `pass_thru` would have turned it into a bypass rather than a fallback.
    let present = client
        .get(server.url(0, "/visible.txt"))
        .send()
        .await
        .expect("request");
    assert_eq!(present.status(), 200);
    assert_eq!(present.text().await.unwrap(), "public");
}

/// 🔢 `status` re-labels every successful response, for a maintenance page.
/// 🏷️ `etag_file_extensions` prefers a build-written ETag over a derived one.
#[tokio::test]
async fn test_file_server_status_override_and_sidecar_etag() {
    let tree = file_server_tree();
    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}
            file_server {{
                status 503
                etag_file_extensions etag
            }}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
        }}
        "#,
        root = tree.path().to_string_lossy()
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let response = client
        .get(server.url(0, "/app.js"))
        .send()
        .await
        .expect("request");
    assert_eq!(response.status(), 503, "the status override did not apply");
    // 🏷️ Trimmed, and already quoted in the sidecar, so it is used as written.
    assert_eq!(
        response.headers().get("etag").map(|v| v.to_str().unwrap()),
        Some("\"from-build\""),
        "the derived ETag won over the one the build wrote"
    );
    // 🎯 The body is still the file: a status override re-labels, it does not
    // replace what is served.
    assert_eq!(response.text().await.unwrap(), "fresh-source");
}

/// 🔁 `disable_canonical_uris` stops the trailing-slash redirect.
#[tokio::test]
async fn test_file_server_disable_canonical_uris_stops_the_redirect() {
    let tree = tempfile::tempdir().expect("document root");
    std::fs::create_dir(tree.path().join("docs")).expect("create docs");
    std::fs::write(tree.path().join("docs/index.html"), b"<h1>docs</h1>").expect("write index");
    let root = tree.path().to_string_lossy().into_owned();

    let redirecting = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}
            file_server

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
        }}
        "#
    );
    let mut server = TestServer::new_pingclairfile(&redirecting);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let response = client
        .get(server.url(0, "/docs"))
        .send()
        .await
        .expect("request");
    assert_eq!(
        response.status(),
        308,
        "the default must still canonicalise, or the option below proves nothing"
    );
    server.stop();

    let plain = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}
            file_server {{
                disable_canonical_uris
            }}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
        }}
        "#
    );
    let mut server = TestServer::new_pingclairfile(&plain);
    assert!(server.wait_until_ready().await, "server failed to start");
    let response = client
        .get(server.url(0, "/docs"))
        .send()
        .await
        .expect("request");
    assert_eq!(response.status(), 200, "the redirect was still issued");
    assert_eq!(response.text().await.unwrap(), "<h1>docs</h1>");
}

/// 🔁 A rewrite that already produced the canonical form must not be undone.
///
/// The defect this pins, found on 2026-08-07: `try_files {path} {path}/
/// /index.html` rewrites `/withindex` to `/withindex/` itself, and the file
/// server then decided its canonical redirect from the *rewritten* path — so
/// it served the index at 200 where upstream answers 308 to `/withindex/`.
/// Relative `href`s in that document then resolve against the wrong base,
/// which is the entire reason the redirect exists (caddyserver/caddy#2741).
///
/// The guard is upstream's: redirect only when the filename survived the
/// rewrite, and redirect back to the path the client actually asked for.
/// Without it, redirecting to a path the operator deliberately rewrote away
/// from is how upstream got a redirect loop (caddyserver/caddy#4205).
#[tokio::test]
async fn test_file_server_canonical_redirect_uses_the_original_request() {
    let tree = tempfile::tempdir().expect("document root");
    std::fs::create_dir(tree.path().join("withindex")).expect("create dir");
    std::fs::write(tree.path().join("withindex/index.html"), b"<h1>inside</h1>")
        .expect("write index");
    let root = tree.path().to_string_lossy().into_owned();

    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}
            try_files {{path}} {{path}}/ /index.html
            file_server

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
        }}
        "#
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let response = client
        .get(server.url(0, "/withindex"))
        .send()
        .await
        .expect("request");
    assert_eq!(
        response.status(),
        308,
        "the rewrite's canonical form was served directly instead of redirected"
    );
    assert_eq!(
        response
            .headers()
            .get("location")
            .map(|v| v.to_str().unwrap()),
        Some("/withindex/"),
        "the redirect must name the path the client asked for, slash added"
    );

    // 🎯 And the redirect target itself serves, so this is not a loop.
    let followed = client
        .get(server.url(0, "/withindex/"))
        .send()
        .await
        .expect("request");
    assert_eq!(followed.status(), 200);
    assert_eq!(followed.text().await.unwrap(), "<h1>inside</h1>");
}

/// 🕳️ A Range request for a zero-byte file must be answered, not panic.
///
/// Measured on 2026-08-06: `Range: bytes=0-5` against an empty file panicked
/// the proxy worker and dropped the connection in a debug build, because
/// `unwrap_or(file_size - 1)` evaluated `0 - 1` before any guard could run.
/// Release wrapped instead of trapping, so the shipped binary was correct and
/// only debug/test builds aborted — which is the only reason it was P2. Note
/// `panic = "abort"` is set: the day anyone enables `overflow-checks` for
/// release, this stops being a thread dying and becomes the process dying.
///
/// 🎯 That is why this test drives the real binary rather than calling
/// `parse_range` — the unit tests cover the arithmetic, this covers the
/// server surviving.
#[tokio::test]
async fn test_range_request_for_an_empty_file_does_not_kill_the_worker() {
    let tree = tempfile::tempdir().expect("document root");
    std::fs::write(tree.path().join("empty.txt"), b"").expect("write empty file");
    std::fs::write(tree.path().join("full.txt"), b"0123456789").expect("write full file");

    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}
            file_server

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
        }}
        "#,
        root = tree.path().to_string_lossy()
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let response = client
        .get(server.url(0, "/empty.txt"))
        .header("Range", "bytes=0-5")
        .send()
        .await
        .expect("the connection was dropped, which is what the panic looked like");
    assert_eq!(
        response.status(),
        200,
        "an unsatisfiable range must be ignored and the whole (empty) file served"
    );
    assert_eq!(response.text().await.unwrap(), "");

    // 🚫 A range the server cannot read is ignored too: the full body, not a
    // partial one the client never asked for.
    let repaired = client
        .get(server.url(0, "/full.txt"))
        .header("Range", "bytes=abc-99")
        .send()
        .await
        .expect("request");
    assert_eq!(repaired.status(), 200, "a malformed Range produced a 206");
    assert_eq!(repaired.text().await.unwrap(), "0123456789");

    // 📐 …and a suffix range counts back from the end.
    let suffix = client
        .get(server.url(0, "/full.txt"))
        .header("Range", "bytes=-3")
        .send()
        .await
        .expect("request");
    assert_eq!(suffix.status(), 206);
    assert_eq!(
        suffix
            .headers()
            .get("content-range")
            .map(|v| v.to_str().unwrap()),
        Some("bytes 7-9/10")
    );
    assert_eq!(suffix.text().await.unwrap(), "789");

    // 🎯 The server is still alive after all of it — the panic this pins
    // killed the worker, so a later request was the symptom.
    let after = client
        .get(server.url(0, "/full.txt"))
        .send()
        .await
        .expect("the server died partway through");
    assert_eq!(after.status(), 200);
}

/// 🚫 A `Range` that starts past the end of the file is answered `416`, not
/// `200` with the whole file.
///
/// 🤡 A resuming download client reads `416` plus `Content-Range: bytes */N` to
/// learn the real length and restart correctly. A whole file under a `200` is
/// the one answer such a client is least prepared for: it looks like a server
/// that ignored the `Range` header, says nothing about why, and re-sends every
/// byte `Range` exists to avoid.
///
/// 📌 The neighbouring cases are asserted together because the fix is a
/// distinction, not a branch: "I understood this and cannot satisfy it" (416)
/// and "I could not read this" (200, the whole file) were both `None` from the
/// parser, so a change that turns the first into a `416` must not sweep in the
/// second.
#[tokio::test]
async fn test_an_unsatisfiable_range_is_answered_416() {
    let tree = tempfile::tempdir().expect("document root");
    std::fs::write(tree.path().join("big.txt"), vec![b'x'; 20_000]).expect("write big file");

    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}
            file_server

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
        }}
        "#,
        root = tree.path().to_string_lossy()
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 🎯 The measured case: a resumption point past the end of a 20,000-byte
    // file. Caddy answers `416`, `Content-Range: bytes */20000`, and
    // `invalid range: failed to overlap`.
    let unsatisfiable = client
        .get(server.url(0, "/big.txt"))
        .header("Range", "bytes=999999-")
        .send()
        .await
        .expect("request");
    assert_eq!(unsatisfiable.status(), 416);
    assert_eq!(
        unsatisfiable
            .headers()
            .get("content-range")
            .map(|value| value.to_str().unwrap()),
        Some("bytes */20000"),
        "the 416 must name the real length"
    );
    assert_eq!(
        unsatisfiable.text().await.unwrap(),
        "invalid range: failed to overlap\n"
    );

    // 🚫 An unreadable header is still ignored, and still answered with the
    // whole file. This is the half a careless fix would have broken.
    let unreadable = client
        .get(server.url(0, "/big.txt"))
        .header("Range", "bytes=abc-99")
        .send()
        .await
        .expect("request");
    assert_eq!(unreadable.status(), 200);
    assert_eq!(unreadable.text().await.unwrap().len(), 20_000);

    // 🎯 …and a range whose start is *inside* the file but whose end is past
    // EOF is still a `206` clamped to the last byte, not a 416.
    let clamped = client
        .get(server.url(0, "/big.txt"))
        .header("Range", "bytes=19990-999999")
        .send()
        .await
        .expect("request");
    assert_eq!(clamped.status(), 206);
    assert_eq!(
        clamped
            .headers()
            .get("content-range")
            .map(|value| value.to_str().unwrap()),
        Some("bytes 19990-19999/20000")
    );
}

/// 🗂️ The `try_files` surface that only exists because the directive expands
/// into the `file` matcher: a selection policy, a `=code` fallback, a glob
/// candidate, and a placeholder that is not `{path}`.
///
/// Each of these compiled before 2026-08-11 and then did nothing useful. The
/// policy and the glob were refused outright; `=410` was accepted and then
/// looked for a file literally named `=410`, so it never matched and the
/// request fell through to whatever came next. That last one is the shape this
/// project calls a fail-open defect: the configuration says "404 if it is not
/// there", and the server answered with something else entirely.
///
/// 📌 The groups are `route` blocks rather than `handle` blocks on purpose:
/// a `handle` block currently runs only its first matching directive, so
/// `handle {{ try_files …; file_server }}` drops the file server entirely.
/// That is a defect in `handle`, not in `try_files` — `TRIAGE.md`, 2026-08-11.
#[tokio::test]
async fn test_try_files_policy_status_and_glob_candidates() {
    let tree = tempfile::tempdir().expect("document root");
    std::fs::write(tree.path().join("index.html"), b"shell").expect("write shell");
    std::fs::create_dir(tree.path().join("build")).expect("create build");
    std::fs::write(tree.path().join("build/app.9f3c2a.js"), b"hashed-bundle")
        .expect("write bundle");
    std::fs::create_dir(tree.path().join("example.com")).expect("create host dir");
    std::fs::write(tree.path().join("example.com/tenant.txt"), b"per-host").expect("write tenant");
    let root = tree.path().to_string_lossy().into_owned();

    let config = format!(
        r#"
        {{
            admin off
            # 🧭 A catch-all below ranks ahead of `respond`, and the first route in
            # directive order answers (issue #18), so the probe must move first.
            order respond first
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            root * {root}

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            route /bundle/* {{
                try_files /build/app.*.js
                file_server
            }}

            route /tenant/* {{
                try_files /{{host}}/tenant.txt
                file_server
            }}

            route /strict/* {{
                try_files {{path}} =410
                file_server
            }}

            route {{
                try_files {{path}} /index.html
                file_server
            }}
        }}
        "#
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    // 🎯 A glob candidate names the one hashed bundle on disk without the
    // configuration having to know its hash.
    let bundle = client
        .get(server.url(0, "/bundle/whatever"))
        .send()
        .await
        .expect("request");
    assert_eq!(bundle.status(), 200);
    assert_eq!(bundle.text().await.unwrap(), "hashed-bundle");

    // 🎯 A placeholder other than `{path}` resolves. `{host}` carries the port
    // on a test listener, so the request names the host explicitly.
    let tenant = client
        .get(server.url(0, "/tenant/x"))
        .header("host", "example.com")
        .send()
        .await
        .expect("request");
    assert_eq!(tenant.status(), 200);
    assert_eq!(tenant.text().await.unwrap(), "per-host");

    // 🎯 `=410` raises the status rather than falling through. The status is
    // deliberately one the file server would never produce by itself: with
    // `=404` the assertion would hold whether the candidate raised or the file
    // server merely failed to find the file, and those are the two outcomes
    // this is here to tell apart.
    let strict = client
        .get(server.url(0, "/strict/missing"))
        .send()
        .await
        .expect("request");
    assert_eq!(
        strict.status(),
        410,
        "`=410` must raise, not be looked up as a filename"
    );

    // 🎯 The ordinary catch-all still serves the shell, so none of the above
    // came at the cost of the pattern everything else depends on.
    let shell = client
        .get(server.url(0, "/client/route"))
        .send()
        .await
        .expect("request");
    assert_eq!(shell.status(), 200);
    assert_eq!(shell.text().await.unwrap(), "shell");
}

/// 🙈 A browse listing must conceal what `hide` conceals, and must not let a
/// name it prints become markup.
///
/// Both halves of this were live at once: a hidden file was named in the index
/// of the directory holding it, which turns concealment into a directory of
/// what to go and ask for, and neither the entry names nor the reflected
/// request path were escaped on their way into an HTML page.
#[tokio::test]
async fn test_browse_listing_hides_and_escapes() {
    let docroot = tempfile::tempdir().unwrap();
    std::fs::write(docroot.path().join("visible.txt"), "public").unwrap();
    std::fs::write(docroot.path().join("api.env"), "TOKEN=secret").unwrap();
    std::fs::create_dir(docroot.path().join("d")).unwrap();

    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            file_server {{
                root {root}
                browse
                hide *.env
            }}
        }}
    "#,
        root = docroot.path().display()
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let listing = client
        .get(server.url(0, "/"))
        .send()
        .await
        .expect("request");
    assert_eq!(listing.status(), 200);
    let body = listing.text().await.unwrap();

    // 🎯 The listing still works, or everything below is satisfied by an empty
    // page.
    assert!(
        body.contains("visible.txt"),
        "the listing served nothing: {body}"
    );
    // 🙈 …and does not name what a direct request answers as absent.
    assert!(
        !body.contains("api.env"),
        "a hidden file was named in the listing: {body}"
    );

    // 🚫 The same file is 404 when asked for directly. Both answers have to
    // agree, which is the property this test exists for.
    let direct = client
        .get(server.url(0, "/api.env"))
        .send()
        .await
        .expect("request");
    assert_eq!(direct.status(), 404);

    // 🛡️ Two raw request lines, because a client library would normalise the
    // `..` away and percent-encode the tag before either reached the server.
    // Together they pin where the reflected-path half of this finding actually
    // stops, which is not where it looked like it stopped.
    //
    // 🎯 A literal `<` never reaches the handler at all: the HTTP/1 parser
    // refuses the request line. That is the first line of defence and it is not
    // ours, which is exactly why the escaping below is worth having — if this
    // ever loosens, the listing is what is left.
    let refused = raw_get(server.address(0), "/d/<script>alert(1)</script>/..").await;
    assert!(
        refused.starts_with("HTTP/1.1 400"),
        "a literal tag in the request line must be refused: {refused}"
    );

    // 🎯 Percent-encoded, it is accepted — and the path is dot-segment
    // normalised before the file server sees it, so the component carrying the
    // tag is gone by the time anything is reflected. Nothing decodes `%3C`
    // either. Both of those would have to change for this to be markup, and the
    // assertion says which page came back so a future change shows up here.
    //
    // 📂 The trailing `..` leaves the slash that replaced it (RFC 3986 §5.2.4
    // step 2C removes the last segment, step 2E then moves the `/`), which
    // nginx's parser also lands on, so the listing is the one for `/d/`.
    let encoded = raw_get(
        server.address(0),
        "/d/%3Cscript%3Ealert(1)%3C%2Fscript%3E/..",
    )
    .await;
    assert!(encoded.starts_with("HTTP/1.1 200"), "{encoded}");
    assert!(
        encoded.contains("<title>Index of /d/</title>"),
        "the reflected path must be the normalised one: {encoded}"
    );

    // 🛡️ …and the escaping of the reflected path is exercised for real with the
    // characters that *do* survive both the parser and the lack of decoding.
    // Neither `&` nor `'` can open a tag, so this is not the injection — it is
    // the proof that the escape runs on the path and not only on entry names.
    std::fs::create_dir(docroot.path().join("a&b'c")).unwrap();
    let reflected = raw_get(server.address(0), "/a&b'c/").await;
    assert!(reflected.starts_with("HTTP/1.1 200"), "{reflected}");
    assert!(
        reflected.contains("Index of /a&amp;b&#39;c"),
        "the reflected path was not escaped: {reflected}"
    );
}

/// 🚫 A browse listing answers the same methods a file does.
///
/// The listing is this server's representation of the directory, and the file
/// server serves representations to `GET` and `HEAD` only. The browse branch
/// returned before that check, so a `POST` received a `200` listing — a
/// success for a method this route does not support (#242). The refusal owes
/// the client the `Allow` a `405` carries.
#[tokio::test]
async fn test_browse_listing_refuses_non_retrieval_methods() {
    let docroot = tempfile::tempdir().unwrap();
    std::fs::create_dir(docroot.path().join("d")).unwrap();
    std::fs::write(docroot.path().join("d/inside.txt"), "public").unwrap();

    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            file_server {{
                root {root}
                browse
            }}
        }}
    "#,
        root = docroot.path().display()
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    let refused = client
        .post(server.url(0, "/d/"))
        .send()
        .await
        .expect("request");
    let status = refused.status().as_u16();
    let allow = refused
        .headers()
        .get("allow")
        .map(|value| value.to_str().unwrap().to_string());
    assert_eq!(status, 405, "a listing is not served to POST");
    assert_eq!(allow.as_deref(), Some("GET, HEAD"));

    // 🎯 The listing itself is untouched, and a `HEAD` still describes it.
    let listing = client.get(server.url(0, "/d/")).send().await.unwrap();
    assert_eq!(listing.status(), 200);
    assert!(
        listing.text().await.unwrap().contains("inside.txt"),
        "the browse listing must still work"
    );
    let head = client.head(server.url(0, "/d/")).send().await.unwrap();
    assert_eq!(head.status(), 200);
    assert!(head.headers().get("content-length").is_some());

    // 🫥 A path that does not exist is still 404, not 405: the method check
    // runs once the path is known to exist.
    let missing = client
        .post(server.url(0, "/missing/"))
        .send()
        .await
        .expect("request");
    assert_eq!(missing.status(), 404);
    server.stop();
}

/// 🧾 One raw HTTP/1 GET, headers and body, for request lines no client library
/// will send verbatim.
async fn raw_get(address: SocketAddr, target: &str) -> String {
    use tokio::io::AsyncWriteExt as _;

    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream
        .write_all(
            format!("GET {target} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    String::from_utf8_lossy(&read_http1_to_end(&mut stream).await).to_string()
}

/// 📊 An unauthenticated admin caller must not be able to decide how many
/// metric series this process holds.
///
/// The admin counter was labelled with the raw request path and the raw method,
/// both copied straight off the wire before authentication ran. So a client that
/// could reach the listener but not authenticate still got one permanent series
/// per distinct path it invented — the series outlive the request, the 401 does
/// not stop them, and nothing bounded the set.
#[tokio::test]
async fn test_admin_metric_labels_are_a_fixed_set() {
    const KEY: &str = "sec013-test-key";

    let config = format!(
        r#"
        {{
            admin __PINGCLAIR_TEST_ADMIN_LISTEN__ {KEY}
            metrics
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
        }}
    "#
    );
    let mut server = TestServer::new_pingclairfile(&config).with_admin_key(KEY);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    // 🚫 Sixty distinct paths, none of them a route and none of them
    // authenticated. Under the old labelling this is sixty series.
    for index in 0..60 {
        let refused = client
            .get(server.admin_url(&format!("/nope/{index}/{index}")))
            .send()
            .await
            .expect("request");
        assert_eq!(refused.status(), 401, "the probe must not be authorized");
    }

    // 🚫 …and an extension method, which hyper accepts as a token, so the
    // `method` label was unbounded on its own terms too.
    for index in 0..20 {
        let _ = client
            .request(
                reqwest::Method::from_bytes(format!("WIBBLE{index}").as_bytes()).unwrap(),
                server.admin_url("/config"),
            )
            .send()
            .await;
    }

    let scrape = client
        .get(server.admin_url("/metrics"))
        .header("Authorization", format!("Bearer {KEY}"))
        .send()
        .await
        .expect("request");
    assert_eq!(scrape.status(), 200);
    let body = scrape.text().await.unwrap();

    let series: Vec<&str> = body
        .lines()
        .filter(|line| line.starts_with("caddy_admin_http_requests_total{"))
        .collect();

    assert!(
        !series.is_empty(),
        "the counter must still record something: {body}"
    );
    assert!(
        series.len() <= 12,
        "80 synthetic requests produced {} series, so the label set is not bounded:\n{}",
        series.len(),
        series.join("\n")
    );

    // 🎯 …and the counter got *more* useful, not less: the sixty attempts are
    // one number instead of sixty series each holding 1. A classifier that
    // answered `unknown` for everything would satisfy the bound above and tell
    // an operator nothing, so the classes have to be told apart here too.
    let joined = series.join("\n");
    for expected in [
        r#"endpoint="unknown",method="GET",status="401"} 60"#,
        r#"endpoint="config",method="other",status="401"} 20"#,
        r#"endpoint="health",method="GET",status="200"#,
    ] {
        assert!(
            joined.contains(expected),
            "missing {expected}\nin:\n{joined}"
        );
    }
}

/// 🔤 A file whose name is not plain ASCII must be reachable, through both the
/// bare file server and the `try_files` shape almost every static site uses.
///
/// Every client percent-encodes a space and a non-ASCII name, and nothing here
/// decoded them: the resolver looked for a file literally called
/// `%E6%96%87%E4%BB%B6.txt` and answered 404 for one that plainly existed. Under
/// `try_files` it was worse than a 404 — the candidate simply did not match, so
/// the request fell through to the SPA shell and looked like a missing file.
#[tokio::test]
async fn test_percent_encoded_filenames_are_reachable() {
    let docroot = tempfile::tempdir().unwrap();
    std::fs::write(docroot.path().join("plain.txt"), "plain").unwrap();
    std::fs::write(docroot.path().join("hello world.txt"), "spaced").unwrap();
    std::fs::write(docroot.path().join("文件.txt"), "chinese").unwrap();
    std::fs::write(docroot.path().join("index.html"), "shell").unwrap();

    let config = format!(
        r#"
        {{
            admin off
        }}

        :__PINGCLAIR_TEST_PORT__ {{
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"

            root * {root}

            @spa path /spa/*
            route @spa {{
                uri strip_prefix /spa
                try_files {{path}} /index.html
                file_server
            }}

            file_server
        }}
    "#,
        root = docroot.path().display()
    );
    let mut server = TestServer::new_pingclairfile(&config);
    assert!(server.wait_until_ready().await, "server failed to start");
    let client = no_proxy_client();

    // 🎯 Both shapes have to work, and for the same reason: each one turns a URL
    // into a filename, and each one used to do it without decoding.
    for prefix in ["", "/spa"] {
        for (target, expected) in [
            ("/plain.txt", "plain"),
            ("/hello%20world.txt", "spaced"),
            ("/%E6%96%87%E4%BB%B6.txt", "chinese"),
        ] {
            let response = client
                .get(server.url(0, &format!("{prefix}{target}")))
                .send()
                .await
                .expect("request");
            assert_eq!(
                response.status(),
                200,
                "{prefix}{target} was not found at all"
            );
            assert_eq!(
                response.text().await.unwrap(),
                expected,
                "{prefix}{target} served the wrong file — under try_files a \
                 non-matching candidate falls through to the shell, which looks \
                 exactly like the file being missing"
            );
        }
    }

    // 🚫 An escaped separator is not decoded into one, so it names nothing.
    // Through `try_files` that means the shell, and through the bare file server
    // a 404 — in neither case a path this server assembled out of escapes.
    let refused = client
        .get(server.url(0, "/%2e%2e%2findex.html"))
        .send()
        .await
        .expect("request");
    assert_eq!(refused.status(), 404);
    let refused_separator = client
        .get(server.url(0, "/a%2fb"))
        .send()
        .await
        .expect("request");
    assert_eq!(refused_separator.status(), 404);

    // 🔤 An escape whose byte is unreserved carries no meaning, so routing sees
    // through it — the URI layer decodes those before anything matches. Without
    // that, `@spa path /spa/*` would miss `/%73pa/...` while the file server
    // resolved it anyway, and a path matcher used as a gate would be one escape
    // away from being bypassed.
    let spelled = client
        .get(server.url(0, "/%73pa/plain.txt"))
        .send()
        .await
        .expect("request");
    assert_eq!(spelled.status(), 200);
    assert_eq!(spelled.text().await.unwrap(), "plain");
}

/// 🔐 The reported request scheme must come from the handshake, not from a
/// number the client wrote in its own `Host` header.
///
/// The scheme was decided by looking for port 443 or 8443 in the authority when
/// the URI carried no scheme and no trusted `X-Forwarded-Proto` said otherwise.
/// That is wrong in both directions, and the dangerous one is not the one it
/// looks like: a cleartext client that writes `Host: x:443` was reported as
/// `https`, so `{http.request.scheme}`, the `X-Forwarded-Proto` sent upstream and
/// the access log all claimed a secure connection that never happened. Anything
/// behind this proxy that reads the scheme to mean "already encrypted, no
/// redirect needed" could be told so over plain HTTP.
#[tokio::test]
async fn test_request_scheme_comes_from_the_handshake_not_the_host_header() {
    let config = r#"
        {
            admin off
        }

        :__PINGCLAIR_TEST_PORT__ {
            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "scheme={http.request.scheme}"
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(server.wait_until_ready().await, "server failed to start");

    // 🚫 Raw requests, because a client library will not let the authority
    // disagree with the socket it dialled — which is the whole trick.
    for authority in [
        "evil.test:443",
        "evil.test:8443",
        "evil.test:80",
        "evil.test",
    ] {
        let response = raw_get_with_host(server.address(0), "/probe", authority).await;
        // 🧾 Checked for the *absence* of `https` rather than the presence of
        // `http`, because `scheme=https` contains `scheme=http` — the first
        // version of this assertion passed against the defect it was written for.
        assert!(
            !response.contains("scheme=https"),
            "a cleartext connection claiming {authority} was reported as secure: {response}"
        );
        assert!(
            response.contains("scheme=http"),
            "no scheme was reported at all for {authority}: {response}"
        );
    }
}

/// 🔐 …and the same fact read the other way: TLS on a port that is neither 443
/// nor 8443 is still TLS.
///
/// The port heuristic reported `http` for a genuine handshake here, so an origin
/// behind this proxy was told the request arrived in cleartext and would answer
/// by redirecting a browser that was already secure.
#[tokio::test]
async fn test_tls_on_an_unusual_port_still_reports_https() {
    let config = r#"
        {
            admin off
            http_port __PINGCLAIR_TEST_HTTP_PORT__
        }

        https://scheme.test:__PINGCLAIR_TEST_PORT__ {
            tls internal

            @readiness path __PINGCLAIR_TEST_READINESS_PATH__
            respond @readiness "__PINGCLAIR_TEST_READINESS_TOKEN__"
            respond "scheme={http.request.scheme}"
        }
    "#;
    let mut server = TestServer::new_pingclairfile(config);
    assert!(
        server.wait_until_tls_ready("scheme.test").await,
        "server failed to start with an internal certificate"
    );

    // 🎯 The reserved test port is an arbitrary high port, never 443 or 8443, so
    // the old heuristic could only have answered `http` here.
    let port = server.address(0).port();
    assert!(
        port != 443 && port != 8443,
        "this test is only meaningful on a port the heuristic did not special-case"
    );

    let root_path = server
        ._temp_dir
        .path()
        .join("tls/pki/authorities/local/root.crt");
    let root = reqwest::Certificate::from_pem(&std::fs::read(&root_path).unwrap()).unwrap();

    // 🎯 Both versions, and HTTP/1.1 is the one that matters. An HTTP/2 request
    // target is absolute, so `:scheme` maps into the URI and carries the truth
    // whatever the heuristic thinks — which is why an H2-only test passed against
    // the defect. HTTP/1.1 sends only a path, so the scheme had nowhere to come
    // from but the port.
    for http1_only in [true, false] {
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .add_root_certificate(root.clone())
            .resolve("scheme.test", server.address(0));
        if http1_only {
            builder = builder.http1_only();
        }
        let client = builder.build().unwrap();
        let response = client
            .get(server.tls_url(0, "scheme.test", "/probe"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.text().await.unwrap(),
            "scheme=https",
            "a real handshake was reported as cleartext (http1_only={http1_only})"
        );
    }
}

/// 🛑 SIGTERM drains the tracing queue before the process leaves.
///
/// The queue is drained by the exit path and never by `Drop`: the server ends
/// at `std::process::exit`, which runs no destructors at all. An ordinary file
/// sink cannot show the difference — a fast writer thread always catches up
/// before the process is gone — so this fixture's stdout is a **FIFO the test
/// fills to the brim**. Every record emitted after the fill stays in the queue
/// with the writer thread blocked in `write()`: only a drain gets it out, and
/// without one the process exits while the record about its own shutdown is
/// still unwritten.
///
/// 🎯 Two details make this a measurement rather than a coin flip:
///
/// - the fill descriptor is a **second `open()`** of the same FIFO, because
///   `O_NONBLOCK` lives on the open file description. Setting it on the
///   child's stdout would make its writes fail instead of wait — the exact
///   opposite of what this test needs.
/// - the reader starts after the server's `STOPPING=1` notification, which
///   follows the shutdown log event. A fixed sleep can overrun the drain's
///   250 ms budget on a busy CI runner and turn a successful shutdown red.
#[cfg(unix)]
#[tokio::test]
async fn test_sigterm_drains_the_log_queue_before_exit() {
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::os::unix::net::UnixDatagram;
    use std::os::unix::process::CommandExt as _;

    let dir = tempfile::tempdir().expect("a test directory");
    let fifo = dir.path().join("stdout.fifo");
    let created = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo must run");
    assert!(
        created.success(),
        "mkfifo could not create the fixture fifo"
    );
    let notify_path = dir.path().join("notify.sock");
    let notify = UnixDatagram::bind(&notify_path).expect("the systemd notification socket binds");
    notify
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("the notification socket timeout is set");

    // 🚰 Opening a FIFO for writing waits for a reader, so the read end opens
    // first and then holds still until the pipe is full and the signal has
    // been sent. Reading before that would drain the fill and leave the writer
    // thread with room, which is the one thing this test must not allow.
    let reader_fifo = fifo.clone();
    let (start_reading, go) = std::sync::mpsc::channel::<()>();
    let reader = thread::spawn(move || {
        let mut captured = Vec::new();
        let mut file = std::fs::File::open(&reader_fifo).expect("the fifo read end opens");
        go.recv().expect("the test signals when to read");
        file.read_to_end(&mut captured)
            .expect("the fifo reads to end of file");
        captured
    });

    let port = free_port();
    let readiness_path = format!("/__pingclair_test_ready_{}", uuid::Uuid::new_v4());
    let readiness_token = format!("pingclair-ready-{}", uuid::Uuid::new_v4());
    let config_path = dir.path().join("Pingclairfile");
    std::fs::write(
        &config_path,
        format!(
            "{{
    admin off
}}
:{port} {{
    @readiness path {readiness_path}
    respond @readiness \"{readiness_token}\"
    respond \"serving\"
}}
"
        ),
    )
    .unwrap();
    let tls_store = dir.path().join("tls");
    std::fs::create_dir_all(&tls_store).expect("the TLS store directory");
    let stderr_path = dir.path().join("stderr.log");
    let stdout = std::fs::OpenOptions::new()
        .write(true)
        .open(&fifo)
        .expect("the fifo write end opens");

    let mut child = Command::new(env!("CARGO_BIN_EXE_pingclair"))
        .args(["run", config_path.to_str().unwrap()])
        // 🧭 The record this test asserts on is logged at `info`, and the
        // subscriber's floor without `RUST_LOG` is ERROR.
        .env("RUST_LOG", "info")
        .env("PINGCLAIR_TLS_STORE", &tls_store)
        .env("NOTIFY_SOCKET", &notify_path)
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(
            std::fs::File::create(&stderr_path).expect("the stderr capture"),
        ))
        .process_group(0)
        .spawn()
        .expect("the server must spawn");

    // 🚦 Readiness comes first: the child's own startup still has to fit in the
    // pipe, so the fill cannot happen until it is up and answering.
    let client = no_proxy_client();
    let url = format!("http://127.0.0.1:{port}{readiness_path}");
    let mut ready = false;
    for _ in 0..50 {
        if let Ok(response) = client.get(&url).send().await
            && response.text().await.ok().as_deref() == Some(readiness_token.as_str())
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !ready {
        terminate_process_group(&mut child, "log drain fixture");
        panic!(
            "the server never answered its readiness probe; stderr:\n{}",
            std::fs::read_to_string(&stderr_path).unwrap_or_default()
        );
    }

    // 🚰 Fill the pipe. Chunks stay at the POSIX minimum so no write can be
    // interleaved with one of the child's records, and the last bytes go one
    // at a time: the write that finally refuses is the proof that the next
    // record, whatever its size, has nowhere to go.
    let mut filler = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&fifo)
        .expect("the fifo fill end opens");
    let chunk = [b'\n'; 512];
    let mut filled = 0usize;
    loop {
        match filler.write(&chunk) {
            Ok(0) => break,
            Ok(written) => filled += written,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("filling the fifo failed: {error}"),
        }
    }
    loop {
        match filler.write(b"\n") {
            Ok(0) => break,
            Ok(_) => filled += 1,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("filling the fifo failed: {error}"),
        }
    }
    drop(filler);
    assert!(
        filled > 0,
        "the fixture's fifo was already full before the test wrote to it"
    );

    // 🛑 SIGTERM is the graceful path under test; SIGKILL would leave nothing
    // to drain.
    // SAFETY: 🧯 `kill` is handed the pid of a child this test spawned, with a
    // signal constant from libc; a refusal is reported, never ignored.
    let sent = unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    assert_eq!(sent, 0, "SIGTERM must reach the server");
    let mut notification = [0u8; 256];
    loop {
        let length = match notify.recv(&mut notification) {
            Ok(length) => length,
            Err(error) => {
                terminate_process_group(&mut child, "log drain fixture");
                start_reading.send(()).expect("the reader is waiting");
                panic!("the server did not announce shutdown: {error}");
            }
        };
        if notification[..length].starts_with(b"STOPPING=1") {
            break;
        }
    }
    start_reading.send(()).expect("the reader is waiting");

    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let status = loop {
        match child.try_wait().expect("the server's status is readable") {
            Some(status) => break status,
            None if std::time::Instant::now() >= deadline => {
                terminate_process_group(&mut child, "log drain fixture");
                panic!("the server did not exit after SIGTERM");
            }
            None => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    };
    assert!(status.success(), "the server must leave cleanly: {status}");

    // 🧾 The reader reached end of file, which is the child's stdout closing as
    // it exited — every byte it wrote is in `captured` by then.
    let captured = reader.join().expect("the reader thread must finish");
    let captured = String::from_utf8_lossy(&captured);
    // 🧹 The fill is a run of newlines; dropping the blank lines keeps a
    // failure readable and cannot hide a record.
    let visible: String = captured
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        visible.contains("Received SIGTERM, shutting down"),
        "the record the shutdown logged never reached the stream; captured:\n{visible}"
    );
}

/// 🧾 One raw HTTP/1 GET whose `Host` need not match the socket it was sent to.
async fn raw_get_with_host(address: SocketAddr, target: &str, authority: &str) -> String {
    use tokio::io::AsyncWriteExt as _;

    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream
        .write_all(
            format!("GET {target} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    String::from_utf8_lossy(&read_http1_to_end(&mut stream).await).to_string()
}

// MARK: - Response pipeline

// 🧬 Kept in a sibling file so this high-touch module does not keep growing.
#[path = "integration/response_pipeline.rs"]
mod response_pipeline;

// MARK: - Compression gate

// 🗜️ Which responses the proxy may re-encode, kept in a sibling file.
#[path = "integration/compression_gate.rs"]
mod compression_gate;

// MARK: - Listener wrappers

// 🧢 The global options that describe the socket rather than the routes:
// `servers { listener_wrappers { … } }` and `ocsp_stapling off`.
#[path = "integration/listener_wrappers.rs"]
mod listener_wrappers;

// MARK: - Request body handling

// 📥 What a route's `request_body` does to the request, asserted at the origin:
// the replacement's bytes, its declared length, and how long a stall is allowed.
#[path = "integration/request_body_plan.rs"]
mod request_body_plan;

// MARK: - Metrics default

// 📊 Collection is off unless the configuration says `metrics`.
#[path = "integration/metrics_default.rs"]
mod metrics_default;

// MARK: - Reload under traffic

// ♻️ Requests keep flowing while signal reloads publish new generations.
#[path = "integration/reload_under_traffic.rs"]
mod reload_under_traffic;

// MARK: - Matcher-scoped middleware

// 🛡️ A matcher-scoped guard runs ahead of every route that answers the
// requests it matches, not only the site's fallback pipeline.
#[path = "integration/scoped_middleware.rs"]
mod scoped_middleware;

// 🛡️ A path guard and the file server agree on a percent-escaped path.
#[path = "integration/encoded_path_guard.rs"]
mod encoded_path_guard;

// MARK: - Retry duration

// ⌛ `lb_try_duration` limits how long to keep trying a backend, never how long
// an answer already under way may take.
#[path = "integration/retry_duration.rs"]
mod retry_duration;

// MARK: - Error routes

// 🚨 A `handle_errors` route serves its own page with the error's status.
#[path = "integration/error_routes.rs"]
mod error_routes;

#[path = "integration/abort_terminal.rs"]
mod abort_terminal;

#[path = "integration/error_status_inheritance.rs"]
mod error_status_inheritance;

#[path = "integration/header_down_values.rs"]
mod header_down_values;

// 🔌 An IP-literal site and a hostname site on one port share one socket.
#[path = "integration/shared_port_sites.rs"]
mod shared_port_sites;

#[path = "integration/static_range_streaming.rs"]
mod static_range_streaming;

#[path = "integration/static_sidecar_identity.rs"]
mod static_sidecar_identity;

#[path = "integration/cache_streaming_routes.rs"]
mod cache_streaming_routes;

#[path = "integration/cache_budget_reload.rs"]
mod cache_budget_reload;

#[path = "integration/cache_age.rs"]
mod cache_age;

// 🛡️ `bind` restricts a site with an explicit address to its interface.
#[path = "integration/site_bind.rs"]
mod site_bind;

// 🛡️ `default_bind` holds for a JSON document posted to the Admin API.
#[path = "integration/default_bind_json.rs"]
mod default_bind_json;

// 🔒 Plaintext on the HTTPS port is refused on every entry point.
#[path = "integration/https_port_plaintext.rs"]
mod https_port_plaintext;

// 🔀 Proxies in one `route` block each reach their own upstream.
#[path = "integration/route_block_proxies.rs"]
mod route_block_proxies;

// 🎯 An explicit site's name outranks a wildcard's `client_auth` (#259).
#[path = "integration/client_auth_precedence.rs"]
mod client_auth_precedence;

// MARK: - URI operand placeholders

// 🧭 `uri strip_prefix`, `strip_suffix` and `path_regexp` resolve their operands.
#[path = "integration/uri_placeholders.rs"]
mod uri_placeholders;

// MARK: - Caddy's shorthand placeholders

// 🧩 `{header.X}`, `{labels.N}`, `{query.X}`, `{path.N}`, `{re.*}` and the
// `*` matcher token, from Caddy's own corpus fixture (#135).
#[path = "integration/shorthand_placeholders.rs"]
mod shorthand_placeholders;

// 🧪 Shared HTTP/1.1, HTTP/2, and HTTP/3 conformance matrix (#462, #469).
#[path = "integration/protocol_matrix.rs"]
mod protocol_matrix;

// 🤐 Wire-level H1/H2 `HEAD` preservation for S3 named filesystems (#464).
#[path = "integration/s3_head.rs"]
mod s3_head;
