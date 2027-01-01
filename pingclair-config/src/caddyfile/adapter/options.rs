// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

use super::AdapterError;
use super::args::{
    expect_one_argument, parse_dns_refresh, parse_renewal_window_ratio, parse_required_duration,
};
use super::logs::adapt_log_block;
use crate::caddyfile::parser::ast::*;
use crate::caddyfile::parser::caddy_ast::{Block, Directive};

// MARK: - Global Block

pub(super) fn adapt_global(d: Directive) -> Result<GlobalBlock, AdapterError> {
    let mut global = GlobalBlock::default();
    if let Some(block) = d.block {
        // 🧭 Lift any nested `servers { … }` children to this level first, so
        // the loop below sees one flat list of options regardless of how the
        // operator chose to group them.
        let directives = expand_servers_block(&mut global, block.directives)?;
        // 🛡️ Whether a `trusted_proxies` line has been seen in this block; see
        // `refuse_second_trusted_proxies` for why a second one is an error.
        let mut trusted_proxies_seen = false;

        for sub in directives {
            match sub.name.as_str() {
                "layer4" => global.layer4.extend(super::layer4::adapt(&sub)?),
                // 🪵 `log <name> { … }` declares a named channel. Several
                // servers may reference one channel, and they share a single
                // writer — two writers on one file would interleave, so "the
                // same channel" has to mean the same queue.
                "log" => {
                    if sub.args.len() > 1 {
                        return Err(AdapterError::ArgumentCount("log".into(), 1, sub.args.len()));
                    }
                    let Some(channel_block) = sub.block else {
                        return Err(AdapterError::InvalidArgument(
                            "log".into(),
                            "a global `log` option needs a block describing its output".into(),
                        ));
                    };
                    let channel = adapt_log_block(channel_block)?;
                    // 🚫 `hostnames` selects which request hosts reach a
                    // logger, and a global logger is not attached to a site
                    // block, so there is nothing for it to select from. Upstream
                    // refuses it here; accepting it would leave an operator with
                    // a host filter that quietly never applies.
                    if !channel.hostnames.is_empty() {
                        return Err(AdapterError::InvalidArgument(
                            "log".into(),
                            "hostnames is not allowed in the log global options".into(),
                        ));
                    }
                    let logging = global.logging.get_or_insert_with(Default::default);
                    let Some(name) = sub.args.first().cloned() else {
                        // 🧭 An unnamed global `log` configures the *default*
                        // logger — the process-wide sink, which is where Caddy
                        // sends its own lifecycle messages rather than access
                        // records. The compiled field existed and nothing read
                        // it, so the block used to compile, validate, and write
                        // nowhere: the one shape this adapter accepted and then
                        // did nothing with. The runtime now honours it
                        // (`pingclair::logging::apply_process_log`).
                        //
                        // 🚫 A second one is refused rather than merged, for the
                        // same reason a redeclared channel is: the second would
                        // silently win and the first would vanish.
                        if logging.default.is_some() {
                            return Err(AdapterError::InvalidArgument(
                                "log".into(),
                                "the default logger is declared twice".into(),
                            ));
                        }
                        logging.default = Some(channel);
                        continue;
                    };
                    // 🚫 A redeclared channel is a mistake, not a merge: the
                    // second block would silently win and the first one's
                    // output would vanish.
                    if logging.channels.insert(name.clone(), channel).is_some() {
                        return Err(AdapterError::InvalidArgument(
                            "log".into(),
                            format!("channel `{name}` is declared twice"),
                        ));
                    }
                }
                // 🔢 Consumed before any site is adapted, in `adapt_from`,
                // because the order has to exist before the first site uses it.
                // Accepted (and already validated) here so it does not fall
                // through to the unknown-option arm.
                "order" => {}
                "debug" => {
                    // 🚩 `debug fales` used to parse as "debug off": a typo
                    // silently disabled the very diagnostics being asked for.
                    // Caddy's `debug` is a bare flag, so any argument is a
                    // mistake worth rejecting.
                    if !sub.args.is_empty() {
                        return Err(AdapterError::ArgumentCount(
                            "debug".into(),
                            0,
                            sub.args.len(),
                        ));
                    }
                    global.debug = Some(true);
                }
                "email" => {
                    global.email = sub.args.first().cloned();
                }
                "http_port" => {
                    let value = expect_one_argument(&sub)?;
                    global.http_port = Some(value.parse::<u16>().map_err(|_| {
                        AdapterError::InvalidArgument("http_port".into(), value.to_string())
                    })?);
                }
                "https_port" => {
                    let value = expect_one_argument(&sub)?;
                    global.https_port = Some(value.parse::<u16>().map_err(|_| {
                        AdapterError::InvalidArgument("https_port".into(), value.to_string())
                    })?);
                }
                "metrics" => {
                    if !sub.args.is_empty() {
                        return Err(AdapterError::ArgumentCount(
                            "metrics".into(),
                            0,
                            sub.args.len(),
                        ));
                    }
                    // 📊 Bare `metrics` still means "collect", which is what it
                    // has always meant here. The block only adds detail, so an
                    // empty one is not an error and does not switch anything off.
                    global.metrics = Some(true);
                    if let Some(block) = &sub.block {
                        let parsed = parse_metrics_options(block, MetricsScope::Global)?;
                        global.metrics_options.merge(&parsed);
                    }
                }
                // 🚫 A configuration that names nothing to serve is refused by
                // `validate` and `run`, because a process with no listener is
                // indistinguishable from a clean stop to a supervisor. This
                // bare flag is the documented way to say the idle process is
                // intentional, so it takes no argument: `allow_empty off` would
                // read like the default and quietly mean nothing.
                "allow_empty" => {
                    if !sub.args.is_empty() {
                        return Err(AdapterError::ArgumentCount(
                            "allow_empty".into(),
                            0,
                            sub.args.len(),
                        ));
                    }
                    global.allow_empty = true;
                }
                "auto_https" => {
                    let arg = sub
                        .args
                        .first()
                        .ok_or_else(|| AdapterError::ArgumentCount("auto_https".into(), 1, 0))?;
                    match arg.as_str() {
                        "on" => global.auto_https = Some(AutoHttpsMode::On),
                        "off" => global.auto_https = Some(AutoHttpsMode::Off),
                        "disable_redirects" => {
                            global.auto_https = Some(AutoHttpsMode::DisableRedirects)
                        }
                        // 🔐 `ignore_loaded_certs` asks for the opposite of the
                        // default skip: a site that already has a certificate
                        // loaded is automated anyway, so the certificate
                        // authority is still consulted for its name. Caddy
                        // reaches this by inverting the `HasCertificateForSubject`
                        // skip (caddy v2.11.4, modules/caddyhttp/autohttps.go:208-214);
                        // this build inverts the matching clause in
                        // `public_issuance_domains`.
                        "ignore_loaded_certs" => {
                            global.auto_https = Some(AutoHttpsMode::IgnoreLoadedCerts)
                        }
                        // 🚫 `disable_certs` is real Caddy syntax this build
                        // does not implement; named explicitly rather than
                        // reported as a bare invalid argument.
                        "disable_certs" => {
                            return Err(AdapterError::UnsupportedFeature(
                                format!("auto_https {arg}"),
                                "only on, off, disable_redirects and ignore_loaded_certs \
                                 are implemented"
                                    .into(),
                            ));
                        }
                        _ => {
                            return Err(AdapterError::InvalidArgument(
                                "auto_https".into(),
                                arg.clone(),
                            ));
                        }
                    }
                }
                // 🚰 `grace_period <duration>` — how long shutdown waits for
                // requests already in flight. Caddy waits forever by default,
                // and so do we; this option is how an operator trades that for
                // a bounded restart.
                "grace_period" => {
                    // 🕐 Rounded up, so a sub-second grace period asks for one
                    // second rather than for zero — `grace_period 500ms` must
                    // not silently become "kill everything immediately".
                    global.grace_period_secs = Some(parse_required_duration(&sub)?.div_ceil(1000));
                }
                "admin" => {
                    // 🌐 `admin <addr> { origins …; enforce_origin }`. The
                    // block used to compile with its contents silently dropped,
                    // leaving the endpoint without the origin checks the
                    // operator had written down — then it was made a hard
                    // rejection, and now it is implemented.
                    let mut origins = Vec::new();
                    let mut enforce_origin = false;
                    if let Some(block) = sub.block.clone() {
                        for entry in block.directives {
                            match entry.name.as_str() {
                                "origins" => {
                                    if entry.args.is_empty() {
                                        return Err(AdapterError::InvalidArgument(
                                            "admin origins".into(),
                                            "list at least one allowed origin".into(),
                                        ));
                                    }
                                    origins.extend(entry.args.iter().cloned());
                                }
                                "enforce_origin" => {
                                    if !entry.args.is_empty() {
                                        return Err(AdapterError::ArgumentCount(
                                            "enforce_origin".into(),
                                            0,
                                            entry.args.len(),
                                        ));
                                    }
                                    enforce_origin = true;
                                }
                                other => {
                                    return Err(AdapterError::UnknownDirective(format!(
                                        "admin: {other}"
                                    )));
                                }
                            }
                        }
                    }
                    match sub.args.first() {
                        // `admin off` explicitly disables the admin API
                        Some(arg) if arg == "off" => {
                            global.admin = Some(AdminDirective {
                                listen: String::new(),
                                enabled: false,
                                api_key: None,
                                origins: Vec::new(),
                                enforce_origin: false,
                            });
                        }
                        // `admin <listen> [api_key]` — the optional second
                        // argument is the Bearer token for the admin API.
                        Some(arg) => {
                            global.admin = Some(AdminDirective {
                                listen: arg.clone(),
                                enabled: true,
                                api_key: sub.args.get(1).cloned(),
                                origins,
                                enforce_origin,
                            });
                        }
                        // 🌐 No address means the default admin endpoint,
                        // exactly as upstream parses it — `admin { origins
                        // … }` must not demand an address Caddy does not.
                        None => {
                            global.admin = Some(AdminDirective {
                                listen: "127.0.0.1:2019".into(),
                                enabled: true,
                                api_key: None,
                                origins,
                                enforce_origin,
                            });
                        }
                    }
                }
                "local_certs" => {
                    // 🔐 A bare toggle, like Caddy's: default automation
                    // switches to the built-in local authority. Any argument
                    // is a mistake, because `local_certs off` would read like
                    // it disabled the option while Caddy's flag parser ignores
                    // the word entirely — a silent misreading either way.
                    if !sub.args.is_empty() {
                        return Err(AdapterError::ArgumentCount(
                            "local_certs".into(),
                            0,
                            sub.args.len(),
                        ));
                    }
                    global.local_certs = true;
                }
                "persist_config" => {
                    // 💾 `persist_config off` is the only accepted spelling,
                    // exactly as upstream parses it: Caddy's admin API
                    // persists the loaded config by default, and this server
                    // never does, so `off` is the behaviour we already have.
                    // `on` and a bare option are refused rather than guessed.
                    match sub.args.as_slice() {
                        [value] if value == "off" => global.persist_config_off = true,
                        [value] => {
                            return Err(AdapterError::InvalidArgument(
                                "persist_config".into(),
                                format!("must be 'off', got {value}"),
                            ));
                        }
                        [_, _, ..] => {
                            return Err(AdapterError::InvalidArgument(
                                "persist_config".into(),
                                "must be a single 'off'".into(),
                            ));
                        }
                        [] => {
                            return Err(AdapterError::ArgumentCount("persist_config".into(), 1, 0));
                        }
                    }
                }
                // 📴 `ocsp_stapling off` — the one spelling upstream accepts,
                // and the one that matches what this build does. No OCSP
                // response is stapled onto a handshake here, so `off` asks for
                // nothing to change; `on` and the bare option would ask for
                // stapling that does not exist, and a configuration that reads
                // as if it were enabled while nothing is stapled is the failure
                // this refusal exists to prevent.
                //
                // 📌 Upstream refuses both of those too, with `invalid argument
                // 'on'` and a wrong-argument-count error, so nothing that loads
                // in Caddy is turned away here. The message says more than
                // "wrong argument", because the interesting fact for a
                // migrating operator is that stapling is absent rather than
                // misconfigured.
                "ocsp_stapling" => match sub.args.as_slice() {
                    [value] if value == "off" => global.ocsp_stapling_off = true,
                    [value] => {
                        return Err(AdapterError::UnsupportedFeature(
                            "global: ocsp_stapling".into(),
                            format!(
                                "this build staples no OCSP response onto any handshake, so \
                                 `off` is the only spelling that describes it; `{value}` asks \
                                 for stapling that is not implemented"
                            ),
                        ));
                    }
                    [_, _, ..] => {
                        return Err(AdapterError::ArgumentCount(
                            "ocsp_stapling".into(),
                            1,
                            sub.args.len(),
                        ));
                    }
                    [] => {
                        return Err(AdapterError::ArgumentCount("ocsp_stapling".into(), 1, 0));
                    }
                },
                "trusted_proxies" => {
                    refuse_second_trusted_proxies(&mut trusted_proxies_seen)?;
                    parse_trusted_proxies(
                        &sub,
                        &mut global.trusted_proxies,
                        &mut global.trusted_proxy_sources,
                    )?;
                }
                "client_ip_headers" => {
                    global.client_ip_headers = parse_client_ip_headers(&sub.args)?;
                }
                // 🚫 nginx's `deny`: peers refused before any TLS or HTTP is
                // read, on every TCP listener and the HTTP/3 socket. It
                // compares the socket peer, so a client behind a trusted
                // proxy is blocked per site with a `client_ip` matcher and
                // `abort` instead. Lines accumulate, as nginx's do.
                "deny" => {
                    parse_deny(&sub.args, &mut global.blocked_ips)?;
                }
                "expected_underscore_headers" => {
                    global.expected_underscore_headers = super::underscore_headers::parse(&sub)?;
                }
                // 📡 `dns <provider> [args…]` names the provider used both for
                // DNS-01 challenges and, upstream, for general resolution. We
                // only have the first meaning, which is why `acme_dns` below
                // is what actually switches a site's challenge over.
                // 🏛️ Parsed so a configuration written for upstream still
                // translates; this build never acts as a CA, and the refusal
                // to do so lives at startup where it can be acted on.
                "pki" => {
                    global.pki = super::tls::parse_pki_block(&sub)?;
                }
                // 🤝 A bare toggle describing behaviour we already have: the
                // internal CA root is installed only by `pingclair trust`,
                // never automatically. Refusing an argument rather than
                // ignoring one, because `skip_install_trust off` would read
                // like it re-enabled something.
                "skip_install_trust" => {
                    if !sub.args.is_empty() {
                        return Err(AdapterError::ArgumentCount(
                            "skip_install_trust".into(),
                            0,
                            sub.args.len(),
                        ));
                    }
                    global.skip_install_trust = true;
                }
                "dns" => {
                    global.dns = Some(super::tls::parse_dns_provider(&sub, "dns")?);
                }
                // 📡 `acme_dns [<provider> [args…]]` moves automatic issuance
                // onto DNS-01 for every site that has not said otherwise. The
                // bare spelling means "use whatever `dns` named", which is why
                // the field is an `Option<Option<…>>` rather than a provider:
                // "not asked for" and "asked for, unnamed" are different
                // answers, and only the second one is an error when no `dns`
                // option exists.
                "acme_dns" => {
                    global.acme_dns = Some(if sub.args.is_empty() && sub.block.is_none() {
                        None
                    } else {
                        Some(super::tls::parse_dns_provider(&sub, "acme_dns")?)
                    });
                }
                // 🔎 `tls_resolvers <ip…>` — which resolvers a propagation
                // check asks. Not the system resolvers on purpose: a recursive
                // resolver that cached the record's absence keeps saying so.
                "tls_resolvers" => {
                    if sub.args.is_empty() {
                        return Err(AdapterError::ArgumentCount("tls_resolvers".into(), 1, 0));
                    }
                    global.tls_resolvers = sub.args.clone();
                }
                "dns_refresh" => {
                    let Some(value) = sub.args.first() else {
                        return Err(AdapterError::ArgumentCount("dns_refresh".into(), 1, 0));
                    };
                    global.dns_refresh_secs = Some(parse_dns_refresh(value)?);
                }
                // 🏷️ The same reader as the site-level `tls { default_sni … }`,
                // so the two spellings cannot accept different things.
                "default_sni" => {
                    global.default_sni = Some(super::tls::parse_default_sni(&sub)?);
                }
                // 🔄 A fraction of the certificate's lifetime, not a duration.
                // That distinction is the whole point of the option: a fixed
                // window renews a short-lived certificate the moment it is
                // issued, over and over.
                "renewal_window_ratio" => {
                    global.renewal_window_ratio = Some(parse_renewal_window_ratio(&sub)?);
                }
                // 🗄️ `storage <module> [<arg>] [{ ... }]` selects the local
                // filesystem directory or a shared S3 / Redis backend.
                "storage" => {
                    if global.storage_path.is_some() || global.storage.is_some() {
                        return Err(AdapterError::InvalidArgument(
                            "storage".into(),
                            "a second `storage` global option is not allowed".into(),
                        ));
                    }
                    let (storage_path, storage) = adapt_storage_global(&sub)?;
                    global.storage_path = storage_path;
                    global.storage = storage;
                }
                // 📤 `cert_export_dir <path>` publishes plain PEM copies for
                // other daemons on the host (`<path>/<domain>/{fullchain,privkey}.pem`).
                // Off by default because it writes a second copy of each private key.
                "cert_export_dir" => {
                    if sub.block.is_some() {
                        return Err(AdapterError::InvalidArgument(
                            "cert_export_dir".into(),
                            "cert_export_dir takes a directory path, not a block".into(),
                        ));
                    }
                    let [path] = sub.args.as_slice() else {
                        return Err(AdapterError::ArgumentCount(
                            "cert_export_dir".into(),
                            1,
                            sub.args.len(),
                        ));
                    };
                    if global.cert_export_dir.is_some() {
                        return Err(AdapterError::InvalidArgument(
                            "cert_export_dir".into(),
                            "a second `cert_export_dir` global option is not allowed".into(),
                        ));
                    }
                    global.cert_export_dir = Some(path.clone());
                }
                // 🌐 Addresses every site without its own `bind` inherits.
                "default_bind" => {
                    global.default_bind = vec![super::listen_directive::single_bind_address(
                        "default_bind",
                        &sub.args,
                    )?];
                }
                // 🏛️ `acme_ca <directory_url>` selects a custom or staging ACME CA.
                "acme_ca" => {
                    if sub.block.is_some() {
                        return Err(AdapterError::InvalidArgument(
                            "acme_ca".into(),
                            "acme_ca takes an HTTPS directory URL, not a block".into(),
                        ));
                    }
                    let [url] = sub.args.as_slice() else {
                        return Err(AdapterError::ArgumentCount(
                            "acme_ca".into(),
                            1,
                            sub.args.len(),
                        ));
                    };
                    if global.acme_ca.is_some() {
                        return Err(AdapterError::InvalidArgument(
                            "acme_ca".into(),
                            "a second `acme_ca` global option is not allowed".into(),
                        ));
                    }
                    global.acme_ca = Some(url.clone());
                }
                // 🔑 `acme_eab { key_id <id>; mac_key <key> }` binds new ACME
                // accounts using RFC 8555 §7.3.4 External Account Binding.
                "acme_eab" => {
                    if global.acme_eab.is_some() {
                        return Err(AdapterError::InvalidArgument(
                            "acme_eab".into(),
                            "a second `acme_eab` global option is not allowed".into(),
                        ));
                    }
                    global.acme_eab = Some(parse_acme_eab_global(&sub)?);
                }
                // 🔐 `acme_ca_root <pem_file>` trusts a custom PEM root bundle
                // when connecting to the ACME server.
                "acme_ca_root" => {
                    if sub.block.is_some() {
                        return Err(AdapterError::InvalidArgument(
                            "acme_ca_root".into(),
                            "acme_ca_root takes a PEM file path, not a block".into(),
                        ));
                    }
                    let [path] = sub.args.as_slice() else {
                        return Err(AdapterError::ArgumentCount(
                            "acme_ca_root".into(),
                            1,
                            sub.args.len(),
                        ));
                    };
                    if global.acme_ca_root.is_some() {
                        return Err(AdapterError::InvalidArgument(
                            "acme_ca_root".into(),
                            "a second `acme_ca_root` global option is not allowed".into(),
                        ));
                    }
                    global.acme_ca_root = Some(path.clone());
                }
                "preferred_chains" => {
                    if global.preferred_chains.is_some() {
                        return Err(AdapterError::InvalidArgument(
                            "preferred_chains".into(),
                            "a second `preferred_chains` global option is not allowed".into(),
                        ));
                    }
                    global.preferred_chains = Some(parse_preferred_chains(&sub)?);
                }
                "geoip2" => {
                    if global.geoip2.is_some() {
                        return Err(AdapterError::InvalidArgument(
                            "geoip2".into(),
                            "a second `geoip2` global block is not allowed; combine editions and db_path entries in one block".into(),
                        ));
                    }
                    global.geoip2 = Some(adapt_geoip2_global(&sub)?);
                }
                "filesystem" => {
                    let (name, backend) = adapt_filesystem_global(&sub)?;
                    if global.filesystems.insert(name.clone(), backend).is_some() {
                        return Err(AdapterError::InvalidArgument(
                            "filesystem".into(),
                            format!("filesystem `{name}` is declared twice"),
                        ));
                    }
                }
                "protocols" => {
                    parse_protocols(&sub.args, &mut global.protocols)?;
                }
                // 🧢 `servers { listener_wrappers { … } }` names the wrappers
                // that wrap every listener of every server declared here.
                // `expand_servers_block` lifts the block's children to this
                // level, so the option arrives here as if it had been written
                // beside `protocols`.
                //
                // 📌 What it means is decided name by name in
                // `parse_listener_wrappers`: the wrapper whose meaning this
                // build has is honoured, and the rest are refused by name with
                // the reason rather than accepted and dropped.
                "listener_wrappers" => {
                    // 📌 No argument may precede the block: `listener_wrappers
                    // proxy_protocol { … }` is not a spelling upstream reads.
                    if !sub.args.is_empty() {
                        return Err(AdapterError::ArgumentCount(
                            "listener_wrappers".into(),
                            0,
                            sub.args.len(),
                        ));
                    }
                    let Some(block) = sub.block else {
                        return Err(AdapterError::InvalidArgument(
                            "global: listener_wrappers".into(),
                            "the wrappers to apply are named in a block".into(),
                        ));
                    };
                    global.listener_proxy_protocol = parse_listener_wrappers(&block)?;
                }
                // 🚩 An unrecognised global directive is a typo, and a silently
                // ignored typo is a silently missing setting. `trusted_proxis`
                // would have meant "no trusted proxies at all" while reading
                // like the opposite — the same shape as `encode gzipp` and
                // `listen :443 proxy_protocol`, both of which were fixed for
                // exactly this reason.
                //
                // 🚫 Options that are real Caddy syntax but not implemented
                // here get a distinct message so a migrating Caddyfile is not
                // mistaken for a typo.
                //
                // 🏷️ `timeouts` is one of those, and it belongs to a listener
                // rather than to the whole server: it read as a typo before
                // because `expand_servers_block` lifts the block's children to
                // this level, where no arm knew it and the fallback below found
                // it in neither list — so the operator was told they had
                // invented a word that Caddy loads.
                //
                // 📌 Named and refused rather than implemented: per-listener
                // timeouts need a capability this build does not have, and the
                // message says so rather than calling it unknown.
                "timeouts" => {
                    if sub.block.is_none() {
                        return Err(AdapterError::InvalidArgument(
                            "global: timeouts".into(),
                            "the timeouts to set are named in a block".into(),
                        ));
                    }
                    return Err(AdapterError::UnsupportedFeature(
                        "global: timeouts".into(),
                        "this `servers` sub-option is not implemented yet".into(),
                    ));
                }
                other => {
                    if let Some(spec) = super::registry::global_option(other) {
                        if let Some(error) = super::plugin_error_for_spec(other, spec) {
                            return Err(error);
                        }
                        // TODO(v0.3): implement the remaining global options
                        // (default_bind, storage, on_demand_tls, ...).
                        return Err(AdapterError::UnsupportedFeature(
                            format!("global: {other}"),
                            "this Caddy global option is not implemented yet".into(),
                        ));
                    }
                    if let Some(spec) = super::registry::plugin_anywhere(other)
                        && let Some(error) = super::plugin_error_for_spec(other, spec)
                    {
                        return Err(error);
                    }
                    return Err(AdapterError::UnknownDirective(format!("global: {other}")));
                }
            }
        }
    }
    Ok(global)
}

/// 🏠 Whether a token is an address rather than the name of an ip_source
/// module.
///
/// The two share one position — `trusted_proxies <first> …` — so telling them
/// apart is what lets the bare compatibility spelling and the current
/// `static`-prefixed one coexist without guessing.
fn looks_like_address(token: &str) -> bool {
    token.parse::<ipnet::IpNet>().is_ok() || token.parse::<std::net::IpAddr>().is_ok()
}

/// 🏠 Whether a host is a bind wildcard rather than a name a client can send.
///
/// These are the addresses that mean "every interface". A request's `Host`
/// header never carries one, so a site registered under one is unreachable —
/// which is why they must collapse to the catch-all name instead.
pub(super) fn is_wildcard_host(host: &str) -> bool {
    matches!(host, "[::]" | "::" | "0.0.0.0" | "[::0]")
}

/// Flatten Caddy's nested `servers [<address>] { ... }` block.
///
/// ```text
/// {
///     servers {
///         protocols h1 h2
///     }
/// }
/// ```
///
/// 🚫 The children are lifted to the global level, which would **drop** the
/// optional address: an option written for one listener would apply to every
/// listener. For `metrics` that is exactly right — upstream hoists it to the
/// app either way, so the address never selected anything to begin with. Any
/// other option under an address is refused by name, because two addressed
/// blocks that disagree would otherwise resolve silently to the second one.
///
/// 🚫 The nested `metrics` block is checked here rather than after flattening,
/// because flattening is what destroys the distinction: upstream accepts only
/// `per_host` in this position, and once the block has been lifted it is
/// indistinguishable from a global one that accepts three more names. Checking
/// afterwards would silently widen what a `servers` block may say.
pub(super) fn expand_servers_block(
    global: &mut GlobalBlock,
    directives: Vec<Directive>,
) -> Result<Vec<Directive>, AdapterError> {
    let mut result = Vec::new();
    for d in directives {
        if d.name != "servers" {
            result.push(d);
            continue;
        }
        let Some(block) = d.block else {
            continue;
        };
        for child in &block.directives {
            if child.name == "metrics"
                && let Some(inner) = &child.block
            {
                parse_metrics_options(inner, MetricsScope::Server)?;
            }
            // 🌐 Checked before flattening, for the same reason as `metrics`:
            // once lifted, a `servers` child is indistinguishable from the
            // top-level option, which keeps its own bare spelling.
            if child.name == "trusted_proxies" {
                require_ip_source_module(&child.args)?;
            }
        }
        // 🧭 The addressless form means "every listener", upstream included, so
        // its children are lifted to the global level exactly as written.
        if d.args.is_empty() {
            result.extend(block.directives);
            continue;
        }
        let address = d.args.join(" ");
        let normalized_address = pingclair_core::config::normalize_listen_addr(&address);
        // 🚫 A duplicate is refused rather than merged: the second block would
        // silently win and the first one's settings would vanish, which is the
        // shape this whole option exists to stop. Upstream refuses it too
        // ("cannot have 'servers' global options with duplicate listener
        // addresses"). Compare normalized addresses so `:8080` and `[::]:8080`
        // cannot bypass the check.
        if global.listener_options.keys().any(|existing| {
            pingclair_core::config::normalize_listen_addr(existing) == normalized_address
        }) {
            return Err(AdapterError::InvalidArgument(
                "servers".into(),
                format!("`servers {address}` is declared twice"),
            ));
        }
        let mut options = ListenerOptions::default();
        for child in &block.directives {
            match child.name.as_str() {
                // 📊 Upstream lifts `metrics` to the whole app whatever the
                // address says, so it selects nothing here — but it still has
                // to be *merged*, not swallowed, or the nested block's options
                // would vanish with the address that was never theirs.
                "metrics" => {
                    global.metrics = Some(true);
                    if let Some(inner) = &child.block {
                        let parsed = parse_metrics_options(inner, MetricsScope::Server)?;
                        global.metrics_options.merge(&parsed);
                    }
                }
                "listener_wrappers" => {
                    options.proxy_protocol = Some(parse_listener_wrappers_child(child)?);
                }
                "protocols" => {
                    let mut protocols = Vec::new();
                    parse_protocols(&child.args, &mut protocols)?;
                    options.http3 = Some(protocols.contains(&Protocol::H3));
                }
                "trusted_proxies" => {
                    let mut seen = options.trusted_proxies.is_some()
                        || options.trusted_proxy_sources.is_some();
                    refuse_second_trusted_proxies(&mut seen)?;
                    let mut rules = Vec::new();
                    let mut sources = Vec::new();
                    parse_trusted_proxies(child, &mut rules, &mut sources)?;
                    if !sources.is_empty() {
                        options.trusted_proxy_sources = Some(sources);
                    } else {
                        options.trusted_proxies = Some(rules);
                    }
                }
                "client_ip_headers" => {
                    options.client_ip_headers = Some(parse_client_ip_headers(&child.args)?);
                }
                "expected_underscore_headers" => {
                    options.expected_underscore_headers =
                        Some(super::underscore_headers::parse(child)?);
                }
                // 🚫 Everything else has no meaning for one listener — `admin`,
                // `email`, `pki`, `storage` are process-wide — or is a setting
                // this build does not implement at all. Applying it to every
                // listener would widen what the operator asked for; dropping it
                // would be silent. Refused, and the message names the options
                // that do work here, because those are the ones an operator
                // migrating a Caddyfile can move inside the block.
                other => {
                    return Err(AdapterError::UnsupportedFeature(
                        format!("global: servers {address} {{ {other} }}"),
                        format!(
                            "only `listener_wrappers`, `protocols`, `trusted_proxies`, \
                             `client_ip_headers`, `expected_underscore_headers` and `metrics` can be set for one listener; `{other}` is process-wide, \
                             so write it without an address (`servers {{ {other} … }}`) to apply \
                             it to every listener"
                        ),
                    ));
                }
            }
        }
        global.listener_options.insert(address, options);
    }
    Ok(result)
}

/// 🔌 One `listener_wrappers` child of an addressed `servers` block.
///
/// 🧭 Upstream's addressed spelling puts the wrapper in a block; the global
/// spelling this repository already parses is the same shape, so the meaning is
/// decided in one place and the address only decides *where* it applies.
fn parse_listener_wrappers_child(child: &Directive) -> Result<bool, AdapterError> {
    if !child.args.is_empty() {
        return Err(AdapterError::ArgumentCount(
            "listener_wrappers".into(),
            0,
            child.args.len(),
        ));
    }
    let Some(block) = &child.block else {
        return Err(AdapterError::InvalidArgument(
            "global: listener_wrappers".into(),
            "the wrappers to apply are named in a block".into(),
        ));
    };
    parse_listener_wrappers(block)
}

/// 🛡️ Parses one `trusted_proxies` line's rules into `into`.
///
/// 🌐 Caddy 2.11 reads the first token as the *name of an ip_source module*, not
/// as an address, so the ordinary spelling of a current Caddyfile is
/// `trusted_proxies static 12.34.56.0/24`. Stock Caddy registers exactly one
/// such module — `http.ip_sources.static`, whose own arguments are the ranges
/// (`modules/caddyhttp/ip_range.go` at `ff6da121`) — so `static` is stripped and
/// its ranges are what gets stored.
///
/// 📌 The bare address list is this build's own top-level option, which Caddy
/// does not have at all, and which this repository's documentation has always
/// spelled without `static`; it keeps loading there. Inside `servers {}`, the
/// position Caddy does define, the bare form is refused before this function
/// runs (`require_ip_source_module`), because Caddy refuses it too.
fn parse_trusted_proxies(
    directive: &Directive,
    into: &mut Vec<String>,
    sources: &mut Vec<pingclair_core::config::TrustedProxySource>,
) -> Result<(), AdapterError> {
    if directive.args.is_empty() {
        return Err(AdapterError::ArgumentCount("trusted_proxies".into(), 1, 0));
    }
    match directive.args.first().map(String::as_str) {
        Some("cloudflare") => {
            if directive.args.len() > 1 {
                return Err(AdapterError::InvalidArgument(
                    "trusted_proxies cloudflare".into(),
                    format!("unexpected argument `{}`", directive.args[1]),
                ));
            }
            sources.push(parse_cloudflare_trusted_proxies(directive.block.as_ref())?);
            return Ok(());
        }
        _ => {
            if directive.block.is_some() {
                return Err(AdapterError::InvalidArgument(
                    "trusted_proxies".into(),
                    "only the `cloudflare` ip_source accepts a configuration block".into(),
                ));
            }
        }
    }
    let rules: &[String] = match directive.args.first().map(String::as_str) {
        Some("static") => &directive.args[1..],
        Some(other) if !looks_like_address(other) => {
            return Err(AdapterError::UnsupportedFeature(
                format!("trusted_proxies {other}"),
                format!(
                    "`{other}` names an ip_source module; this build implements \
                     `static` and `cloudflare`"
                ),
            ));
        }
        _ => &directive.args,
    };
    for rule in rules {
        // 🧭 `private_ranges` is a keyword *inside* `static`, not a module of
        // its own: upstream expands it in `StaticIPRange.UnmarshalCaddyfile` to
        // the six prefixes of `internal.PrivateRangesCIDR()`.
        if rule == "private_ranges" {
            into.extend(
                pingclair_core::config::PRIVATE_RANGES
                    .iter()
                    .map(|range| (*range).to_string()),
            );
            continue;
        }
        if !looks_like_address(rule) {
            return Err(AdapterError::InvalidArgument(
                "trusted_proxies".into(),
                format!("invalid IP or CIDR `{rule}`"),
            ));
        }
        into.push(rule.clone());
    }
    Ok(())
}

/// ☁️ Parses the optional `{ interval <d>; timeout <d> }` block of
/// `trusted_proxies cloudflare`, matching `WeidiDeng/caddy-cloudflare-ip`.
pub(super) fn parse_cloudflare_trusted_proxies(
    block: Option<&Block>,
) -> Result<pingclair_core::config::TrustedProxySource, AdapterError> {
    let mut interval_ms = None;
    let mut timeout_ms = None;

    if let Some(block) = block {
        for entry in &block.directives {
            if entry.block.is_some() {
                return Err(AdapterError::InvalidArgument(
                    format!("trusted_proxies cloudflare: {}", entry.name),
                    "does not accept a nested block".into(),
                ));
            }
            match entry.name.as_str() {
                "interval" => {
                    if interval_ms.is_some() {
                        return Err(AdapterError::InvalidArgument(
                            "trusted_proxies cloudflare".into(),
                            "duplicate `interval` option".into(),
                        ));
                    }
                    interval_ms = Some(parse_required_duration(entry)?);
                }
                "timeout" => {
                    if timeout_ms.is_some() {
                        return Err(AdapterError::InvalidArgument(
                            "trusted_proxies cloudflare".into(),
                            "duplicate `timeout` option".into(),
                        ));
                    }
                    timeout_ms = Some(parse_required_duration(entry)?);
                }
                other => {
                    return Err(AdapterError::UnknownDirective(format!(
                        "trusted_proxies cloudflare: {other}"
                    )));
                }
            }
        }
    }

    Ok(pingclair_core::config::TrustedProxySource::Cloudflare {
        interval_ms: interval_ms
            .unwrap_or_else(pingclair_core::config::default_cloudflare_ip_interval_ms),
        timeout_ms: timeout_ms
            .unwrap_or_else(pingclair_core::config::default_cloudflare_ip_timeout_ms),
    })
}

/// 🚫 Parses one global `deny` line: addresses, CIDR ranges, or
/// `private_ranges`, the same shorthand `trusted_proxies` takes.
fn parse_deny(args: &[String], into: &mut Vec<String>) -> Result<(), AdapterError> {
    if args.is_empty() {
        return Err(AdapterError::ArgumentCount("deny".into(), 1, 0));
    }
    for rule in args {
        if rule == "private_ranges" {
            into.extend(
                pingclair_core::config::PRIVATE_RANGES
                    .iter()
                    .map(|range| (*range).to_string()),
            );
        } else if looks_like_address(rule) {
            into.push(rule.clone());
        } else {
            return Err(AdapterError::InvalidArgument(
                "deny".into(),
                format!("invalid IP or CIDR `{rule}`"),
            ));
        }
    }
    Ok(())
}

/// 🌐 Refuses a `servers {}` `trusted_proxies` line that does not name an
/// ip_source module.
///
/// Inside `servers {}` Caddy reads the first token as a module name and refuses
/// `trusted_proxies 10.0.0.0/8` with "module not registered:
/// http.ip_sources.10.0.0.0/8" (from memory, `serveroptions.go`, v2.11). A file
/// that loaded here would be one Caddy refuses, and the operator would carry
/// the spelling that works nowhere else; refusing it with the fix in the
/// message keeps one spelling valid on both.
fn require_ip_source_module(args: &[String]) -> Result<(), AdapterError> {
    match args.first() {
        Some(first) if looks_like_address(first) => Err(AdapterError::InvalidArgument(
            "trusted_proxies".into(),
            format!(
                "inside `servers {{}}` the first argument names an ip_source module; \
                 write `trusted_proxies static {}`",
                args.join(" ")
            ),
        )),
        _ => Ok(()),
    }
}

/// 🛡️ Refuses a second `trusted_proxies` line in one scope.
///
/// Caddy keeps only the last line in a `servers {}` block — each one replaces
/// the source the previous one set (from memory, `serveroptions.go`, v2.11) —
/// while this adapter used to add them together. The same file therefore
/// trusted *more* peers here than upstream, and a peer that is trusted may name
/// any client address it likes. Neither reading is obviously the one the
/// operator meant, so the file is refused and the message says to put every
/// range on one line.
fn refuse_second_trusted_proxies(seen: &mut bool) -> Result<(), AdapterError> {
    if std::mem::replace(seen, true) {
        return Err(AdapterError::InvalidArgument(
            "trusted_proxies".into(),
            "a second `trusted_proxies` line in the same scope would replace the \
             first in Caddy but add to it here; list every range on one line"
                .into(),
        ));
    }
    Ok(())
}

/// 🛡️ Parses one `client_ip_headers` line: header names, in the order they
/// are consulted.
///
/// 🚫 A name that is not a valid header field name is refused here, where the
/// line can be pointed at, rather than at startup, where it could only be
/// dropped — and a dropped name means the client address silently comes from
/// somewhere the operator did not choose.
fn parse_client_ip_headers(args: &[String]) -> Result<Vec<String>, AdapterError> {
    if args.is_empty() {
        return Err(AdapterError::ArgumentCount(
            "client_ip_headers".into(),
            1,
            0,
        ));
    }
    for name in args {
        if http::HeaderName::from_bytes(name.as_bytes()).is_err() {
            return Err(AdapterError::InvalidArgument(
                "client_ip_headers".into(),
                format!("`{name}` is not a valid header name"),
            ));
        }
    }
    Ok(args.to_vec())
}

/// 🗂️ Parses `filesystem <name> <module> [<args...>] [{ <key> <args...> }]`.
fn adapt_filesystem_global(
    sub: &Directive,
) -> Result<(String, pingclair_core::config::FilesystemBackendConfig), AdapterError> {
    if sub.args.len() < 2 {
        return Err(AdapterError::ArgumentCount(
            "filesystem".into(),
            2,
            sub.args.len(),
        ));
    }
    let name = sub.args[0].clone();
    let module = sub.args[1].clone();
    let arguments = sub.args[2..].to_vec();
    let mut options = std::collections::BTreeMap::new();
    if let Some(block) = &sub.block {
        for entry in &block.directives {
            if entry.block.is_some() {
                return Err(AdapterError::InvalidArgument(
                    format!("filesystem {name}"),
                    format!("option `{}` does not accept a nested block", entry.name),
                ));
            }
            if options
                .insert(entry.name.clone(), entry.args.clone())
                .is_some()
            {
                return Err(AdapterError::InvalidArgument(
                    format!("filesystem {name}"),
                    format!("option `{}` is declared twice", entry.name),
                ));
            }
        }
    }
    Ok((
        name,
        pingclair_core::config::FilesystemBackendConfig {
            module,
            arguments,
            options,
        },
    ))
}

/// 🌍 Parses the global `geoip2 { … }` block (`databaseDirectory`, `editionID`, `db_path`).
///
/// Automatic download and update-lock options (`accountId`, `licenseKey`,
/// `updateUrl`, `updateFrequency`, `lockFile`) fail closed: Pingclair never
/// downloads third-party databases at runtime.
fn adapt_geoip2_global(
    sub: &Directive,
) -> Result<pingclair_core::config::Geoip2Config, AdapterError> {
    if !sub.args.is_empty() {
        return Err(AdapterError::ArgumentCount(
            "geoip2".into(),
            0,
            sub.args.len(),
        ));
    }
    let Some(block) = &sub.block else {
        return Err(AdapterError::InvalidArgument(
            "geoip2".into(),
            "geoip2 expects a `{ … }` block with `databaseDirectory` or `db_path`".into(),
        ));
    };

    let mut cfg = pingclair_core::config::Geoip2Config::default();
    for entry in &block.directives {
        match entry.name.as_str() {
            "databaseDirectory" | "database_directory" => {
                if entry.block.is_some() {
                    return Err(AdapterError::InvalidArgument(
                        "geoip2 databaseDirectory".into(),
                        "unexpected nested block".into(),
                    ));
                }
                let [dir] = entry.args.as_slice() else {
                    return Err(AdapterError::ArgumentCount(
                        "geoip2 databaseDirectory".into(),
                        1,
                        entry.args.len(),
                    ));
                };
                let trimmed = dir.trim();
                if trimmed.is_empty() {
                    return Err(AdapterError::InvalidArgument(
                        "geoip2 databaseDirectory".into(),
                        "directory path must not be empty".into(),
                    ));
                }
                if cfg.database_directory.is_some() {
                    return Err(AdapterError::InvalidArgument(
                        "geoip2 databaseDirectory".into(),
                        "databaseDirectory may only appear once in `geoip2`".into(),
                    ));
                }
                cfg.database_directory = Some(trimmed.to_string());
            }
            "editionID" | "edition_id" => {
                if entry.block.is_some() {
                    return Err(AdapterError::InvalidArgument(
                        "geoip2 editionID".into(),
                        "unexpected nested block".into(),
                    ));
                }
                if entry.args.is_empty() {
                    return Err(AdapterError::ArgumentCount("geoip2 editionID".into(), 1, 0));
                }
                for arg in &entry.args {
                    for part in arg.split(',') {
                        let trimmed = part.trim();
                        if trimmed.is_empty() {
                            return Err(AdapterError::InvalidArgument(
                                "geoip2 editionID".into(),
                                "editionID must not contain empty entries".into(),
                            ));
                        }
                        cfg.edition_ids.push(trimmed.to_string());
                    }
                }
            }
            "db_path" => {
                if entry.block.is_some() {
                    return Err(AdapterError::InvalidArgument(
                        "geoip2 db_path".into(),
                        "unexpected nested block".into(),
                    ));
                }
                if entry.args.is_empty() {
                    return Err(AdapterError::ArgumentCount("geoip2 db_path".into(), 1, 0));
                }
                for raw in &entry.args {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        return Err(AdapterError::InvalidArgument(
                            "geoip2 db_path".into(),
                            "db_path entries must not be empty".into(),
                        ));
                    }
                    cfg.db_paths.push(trimmed.to_string());
                }
            }
            "accountId" | "account_id" | "licenseKey" | "license_key" | "updateUrl"
            | "update_url" | "updateFrequency" | "update_frequency" | "lockFile" | "lock_file" => {
                return Err(AdapterError::UnsupportedFeature(
                    format!("geoip2 {}", entry.name),
                    "Pingclair never automatically downloads databases or manages external update locks; supply `.mmdb` files via `databaseDirectory`/`editionID` or `db_path`".into(),
                ));
            }
            other => {
                return Err(AdapterError::UnknownDirective(format!("geoip2: {other}")));
            }
        }
    }

    pingclair_core::geoip::resolve_geoip2_paths(&cfg)
        .map_err(|err| AdapterError::InvalidArgument("geoip2".into(), err.to_string()))?;

    Ok(cfg)
}

/// 🌐 Parses one `protocols` line into `into`.
fn parse_protocols(args: &[String], into: &mut Vec<Protocol>) -> Result<(), AdapterError> {
    for arg in args {
        match arg.to_lowercase().as_str() {
            "h1" => into.push(Protocol::H1),
            "h2" => into.push(Protocol::H2),
            "h3" => into.push(Protocol::H3),
            other => {
                return Err(AdapterError::InvalidArgument(
                    "protocols".into(),
                    other.to_string(),
                ));
            }
        }
    }
    Ok(())
}

/// 📊 Where a `metrics` block was written, which decides what it may say.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MetricsScope {
    /// Directly in the global block, where all three options are available.
    Global,
    /// Nested inside `servers`, where upstream accepts only `per_host` — and
    /// warns that the whole nesting is deprecated in favour of the global form.
    Server,
}

/// 📊 Reads `metrics { per_host | observe_catchall_hosts | otlp }`.
///
/// Every option is a bare flag with no arguments, so an argument is a typo
/// rather than a value and is refused as one. Unknown names are refused too:
/// a metrics option that quietly does nothing is the worst kind of silence,
/// because the configuration and the dashboards both look correct and only the
/// data disagrees.
fn parse_metrics_options(
    block: &Block,
    scope: MetricsScope,
) -> Result<pingclair_core::config::MetricsOptions, AdapterError> {
    let mut options = pingclair_core::config::MetricsOptions::default();
    for option in &block.directives {
        if !option.args.is_empty() {
            return Err(AdapterError::ArgumentCount(
                format!("metrics {}", option.name),
                0,
                option.args.len(),
            ));
        }
        match (option.name.as_str(), scope) {
            ("per_host", _) => options.per_host = true,
            ("observe_catchall_hosts", MetricsScope::Global) => {
                options.observe_catchall_hosts = true;
            }
            ("otlp", MetricsScope::Global) => options.otlp = true,
            // 🚫 Real names, wrong place. Saying so beats "unrecognized",
            // which would send an operator looking for a spelling mistake.
            ("observe_catchall_hosts" | "otlp", MetricsScope::Server) => {
                return Err(AdapterError::InvalidArgument(
                    format!("metrics {}", option.name),
                    "only `per_host` may appear inside a `servers` block; write this one in \
                     the global `metrics` block instead"
                        .into(),
                ));
            }
            (other, _) => {
                return Err(AdapterError::InvalidArgument(
                    "metrics".into(),
                    format!(
                        "`{other}` is not a metrics option; expected `per_host`, \
                         `observe_catchall_hosts` or `otlp`"
                    ),
                ));
            }
        }
    }
    Ok(options)
}

/// 🧢 Reads the names inside `servers { listener_wrappers { … } }`.
///
/// Returns whether a PROXY protocol header is required on every listener of
/// every server the block applies to — the one wrapper whose meaning this build
/// can honour. Caddy ships three (`caddy.listeners.*`), and the other two are
/// refused here with the reason rather than accepted:
///
/// - `tls` is what upstream's own default chain starts with, so the first
///   position is refused upstream as well ("it is unnecessary to specify the
///   TLS listener wrapper in the first position because that is the default").
///   Here TLS is chosen per site by automatic HTTPS rather than by a wrapper,
///   so there is nothing for the name to select.
/// - `http_redirect` is the wrapper that makes a plaintext listener answer a
///   redirect to HTTPS. This build's redirect belongs to automatic HTTPS and
///   covers the companion plaintext port it creates itself; a listener declared
///   outright with `listen` is not wrapped, so accepting the name would promise
///   a redirect that never happens.
///
/// 🚫 A name this build does not know is refused as unimplemented rather than as
/// a typo: upstream's set of wrappers is open to plugins, so "not in the list"
/// here is not evidence that the operator invented the word.
fn parse_listener_wrappers(block: &Block) -> Result<bool, AdapterError> {
    let mut proxy_protocol = false;
    for wrapper in &block.directives {
        match wrapper.name.as_str() {
            "proxy_protocol" => {
                if let Some(inner) = &wrapper.block {
                    parse_proxy_protocol_options(inner)?;
                }
                proxy_protocol = true;
            }
            "tls" | "http_redirect" => {
                let reason = if wrapper.name == "tls" {
                    "TLS is chosen per site by automatic HTTPS, not by a listener wrapper, so \
                     this name has nothing to select; Caddy refuses it in the first position \
                     for the same reason"
                } else {
                    "the HTTP-to-HTTPS redirect here belongs to automatic HTTPS on the \
                     plaintext companion port it creates, not to a wrapper that can be \
                     selected per listener; a listener declared with `listen` would not \
                     redirect"
                };
                return Err(AdapterError::UnsupportedFeature(
                    format!("global: listener_wrappers {}", wrapper.name),
                    reason.into(),
                ));
            }
            other => {
                return Err(AdapterError::UnsupportedFeature(
                    format!("global: listener_wrappers {other}"),
                    format!(
                        "`{other}` is not a listener wrapper this build has; the ones Caddy \
                         ships are `proxy_protocol`, `tls` and `http_redirect`"
                    ),
                ));
            }
        }
    }
    Ok(proxy_protocol)
}

/// 🧭 Reads `proxy_protocol`'s own block in a `listener_wrappers` list.
///
/// 🎯 The behaviour implemented here is upstream's `fallback_policy require`:
/// a connection that arrives without a PROXY header is refused. That is the
/// strict end of upstream's five policies, and it is the one this build's
/// `listen … proxy_protocol` already had, so the bare wrapper name means the
/// same thing — 📌 which is a real difference from upstream, where the bare
/// name defaults to `ignore` and answers such a connection anyway (measured
/// against `caddy v2.11.4`, see the README).
///
/// Refusing the permissive policies is the whole point of reading this block at
/// all: `ignore` and `skip` name a server that answers a client which never
/// sent the header, which is exactly what a configuration asking for
/// `proxy_protocol` is trying to prevent — and accepting the name while doing
/// the opposite would be a setting that silently means something else.
fn parse_proxy_protocol_options(block: &Block) -> Result<(), AdapterError> {
    for option in &block.directives {
        match (option.name.as_str(), option.args.as_slice()) {
            // 🔁 The spelling of what this build already does. Accepting it
            // costs nothing and lets an operator say in upstream's own words
            // what they are getting.
            ("fallback_policy", [policy]) if policy == "require" => {}
            ("fallback_policy", [policy]) => {
                return Err(AdapterError::UnsupportedFeature(
                    format!("global: listener_wrappers proxy_protocol fallback_policy {policy}"),
                    format!(
                        "`{policy}` is not the policy this build implements; a connection \
                         without a PROXY header is refused here, which upstream spells \
                         `require`. Accepting `{policy}` would answer a client that never \
                         sent the header"
                    ),
                ));
            }
            ("fallback_policy", []) => {
                return Err(AdapterError::ArgumentCount(
                    "proxy_protocol fallback_policy".into(),
                    1,
                    0,
                ));
            }
            // 🛡️ `allow`/`deny` narrow who may send a header. This build decides
            // that with `trusted_proxies` — the same ranges the per-listener
            // spelling uses — so an `allow` here would read as narrowing that
            // trust while leaving it untouched.
            ("allow" | "deny", _) => {
                return Err(AdapterError::UnsupportedFeature(
                    format!("global: listener_wrappers proxy_protocol {}", option.name),
                    "the sources whose header is believed are the `trusted_proxies` ranges, \
                     as they are for `listen … proxy_protocol`; a list here would read as \
                     narrowing that trust while leaving it as it was"
                        .into(),
                ));
            }
            // 🕰️ Upstream waits five seconds for the header by default. The
            // ingress here has its own read deadline, and there is no knob for
            // it, so the name is refused rather than accepted as a no-op.
            ("timeout", _) => {
                return Err(AdapterError::UnsupportedFeature(
                    "global: listener_wrappers proxy_protocol timeout".into(),
                    "this build's PROXY header read has its own deadline and no per-listener \
                     knob; the value would not be honoured"
                        .into(),
                ));
            }
            (other, _) => {
                return Err(AdapterError::UnsupportedFeature(
                    format!("global: listener_wrappers proxy_protocol {other}"),
                    format!(
                        "`{other}` is not a `proxy_protocol` option; the ones Caddy defines \
                         are `timeout`, `allow`, `deny` and `fallback_policy`"
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// 🔑 Reads the global `acme_eab { key_id <id>; mac_key <key> }` block.
fn parse_acme_eab_global(
    directive: &Directive,
) -> Result<pingclair_core::config::AcmeEabConfig, AdapterError> {
    if !directive.args.is_empty() {
        return Err(AdapterError::ArgumentCount(
            "acme_eab".into(),
            0,
            directive.args.len(),
        ));
    }
    let Some(block) = &directive.block else {
        return Err(AdapterError::InvalidArgument(
            "acme_eab".into(),
            "acme_eab requires a `{ key_id <id>; mac_key <key> }` block".into(),
        ));
    };

    let mut key_id: Option<String> = None;
    let mut mac_key: Option<pingclair_core::config::SecretString> = None;
    for sub in &block.directives {
        if sub.block.is_some() {
            return Err(AdapterError::BlockNotAllowed(format!(
                "acme_eab {}",
                sub.name
            )));
        }
        match sub.name.as_str() {
            "key_id" => {
                let [value] = sub.args.as_slice() else {
                    return Err(AdapterError::ArgumentCount(
                        "acme_eab key_id".into(),
                        1,
                        sub.args.len(),
                    ));
                };
                if key_id.is_some() {
                    return Err(AdapterError::InvalidArgument(
                        "acme_eab key_id".into(),
                        "duplicate `key_id` in `acme_eab` block".into(),
                    ));
                }
                key_id = Some(value.clone());
            }
            "mac_key" => {
                let [value] = sub.args.as_slice() else {
                    return Err(AdapterError::ArgumentCount(
                        "acme_eab mac_key".into(),
                        1,
                        sub.args.len(),
                    ));
                };
                if mac_key.is_some() {
                    return Err(AdapterError::InvalidArgument(
                        "acme_eab mac_key".into(),
                        "duplicate `mac_key` in `acme_eab` block".into(),
                    ));
                }
                mac_key = Some(pingclair_core::config::SecretString::from(value.as_str()));
            }
            other => {
                return Err(AdapterError::UnknownDirective(format!("acme_eab: {other}")));
            }
        }
    }

    let (Some(key_id), Some(mac_key)) = (key_id, mac_key) else {
        return Err(AdapterError::InvalidArgument(
            "acme_eab".into(),
            "acme_eab requires both `key_id` and `mac_key`".into(),
        ));
    };
    Ok(pingclair_core::config::AcmeEabConfig { key_id, mac_key })
}

/// 🔗 Reads `preferred_chains smallest` or a block naming issuer common names.
///
/// The two spellings are exclusive, and so are the two block keys — a chain
/// cannot be both "any of these issuers" and "rooted at one of these". Upstream
/// refuses the combinations for the same reason, and refusing here keeps a
/// configuration from meaning one thing on paper and another once loaded.
///
/// 📌 Shared by global `preferred_chains` and per-site `tls { preferred_chains … }`
/// so both scopes enforce identical syntax and error rules.
pub(super) fn parse_preferred_chains(
    directive: &Directive,
) -> Result<pingclair_core::config::PreferredChains, AdapterError> {
    use pingclair_core::config::PreferredChains;

    if let Some(argument) = directive.args.first() {
        if argument != "smallest" {
            return Err(AdapterError::InvalidArgument(
                "preferred_chains".into(),
                format!("`{argument}` is not a chain preference; expected `smallest`"),
            ));
        }
        if directive.args.len() > 1 || directive.block.is_some() {
            return Err(AdapterError::InvalidArgument(
                "preferred_chains".into(),
                "`smallest` takes nothing else".into(),
            ));
        }
        return Ok(PreferredChains::Smallest);
    }

    let Some(block) = &directive.block else {
        return Err(AdapterError::ArgumentCount("preferred_chains".into(), 1, 0));
    };
    let mut any_common_name: Option<Vec<String>> = None;
    let mut root_common_name: Option<Vec<String>> = None;
    for sub in &block.directives {
        let target = match sub.name.as_str() {
            "any_common_name" => &mut any_common_name,
            "root_common_name" => &mut root_common_name,
            other => {
                return Err(AdapterError::UnknownDirective(format!(
                    "preferred_chains: {other}"
                )));
            }
        };
        if sub.block.is_some() {
            return Err(AdapterError::BlockNotAllowed(format!(
                "preferred_chains {}",
                sub.name
            )));
        }
        if sub.args.is_empty() {
            return Err(AdapterError::ArgumentCount(
                format!("preferred_chains {}", sub.name),
                1,
                0,
            ));
        }
        target
            .get_or_insert_with(Vec::new)
            .extend(sub.args.iter().cloned());
    }
    match (any_common_name, root_common_name) {
        (Some(names), None) => Ok(PreferredChains::AnyCommonName(names)),
        (None, Some(names)) => Ok(PreferredChains::RootCommonName(names)),
        (Some(_), Some(_)) => Err(AdapterError::InvalidArgument(
            "preferred_chains".into(),
            "`any_common_name` and `root_common_name` cannot both be set".into(),
        )),
        (None, None) => Err(AdapterError::InvalidArgument(
            "preferred_chains".into(),
            "the block sets nothing; name `any_common_name` or `root_common_name`".into(),
        )),
    }
}

fn adapt_storage_global(
    sub: &Directive,
) -> Result<
    (
        Option<String>,
        Option<pingclair_core::config::TlsStorageConfig>,
    ),
    AdapterError,
> {
    let Some(module) = sub.args.first().map(String::as_str) else {
        return Err(AdapterError::ArgumentCount("storage".into(), 1, 0));
    };
    let rest = &sub.args[1..];
    match module {
        "file_system" => match (rest, sub.block.as_ref()) {
            ([path], None) => Ok((Some(path.clone()), None)),
            ([], Some(block)) => {
                let mut root = None;
                for item in &block.directives {
                    match item.name.as_str() {
                        "root" => {
                            if root.is_some() {
                                return Err(AdapterError::InvalidArgument(
                                    "storage file_system".into(),
                                    "`root` is declared twice".into(),
                                ));
                            }
                            if item.block.is_some() {
                                return Err(AdapterError::InvalidArgument(
                                    "storage file_system".into(),
                                    "`root` takes a directory path, not a block".into(),
                                ));
                            }
                            root = Some(expect_one_argument(item)?.to_string());
                        }
                        other => {
                            return Err(AdapterError::InvalidArgument(
                                "storage file_system".into(),
                                format!("unknown option `{other}`"),
                            ));
                        }
                    }
                }
                let root = root.ok_or_else(|| {
                    AdapterError::InvalidArgument(
                        "storage file_system".into(),
                        "missing `root <path>` inside the block".into(),
                    )
                })?;
                Ok((
                    None,
                    Some(pingclair_core::config::TlsStorageConfig::FileSystem(
                        pingclair_core::config::FileSystemStorageConfig { root },
                    )),
                ))
            }
            _ => Err(AdapterError::InvalidArgument(
                "storage file_system".into(),
                "expected `storage file_system <path>` or `storage file_system { root <path> }`"
                    .into(),
            )),
        },
        "s3" => Ok((None, Some(adapt_storage_s3(rest, sub.block.as_ref())?))),
        "redis" => Ok((None, Some(adapt_storage_redis(rest, sub.block.as_ref())?))),
        other => Err(AdapterError::UnsupportedFeature(
            format!("global: storage {other}"),
            "supported storage modules are file_system, s3, and redis".into(),
        )),
    }
}

fn adapt_storage_s3(
    args: &[String],
    block: Option<&Block>,
) -> Result<pingclair_core::config::TlsStorageConfig, AdapterError> {
    if args.len() > 1 {
        return Err(AdapterError::ArgumentCount(
            "storage s3".into(),
            1,
            args.len(),
        ));
    }
    let mut cfg = pingclair_core::config::S3StorageConfig {
        bucket: args.first().cloned().unwrap_or_default(),
        region: None,
        endpoint: None,
        prefix: None,
        access_key: None,
        secret_key: None,
        session_token: None,
        use_path_style: None,
        insecure: false,
        ca_root: None,
        timeout_secs: None,
    };
    let mut saw_bucket = !args.is_empty();
    let mut saw_region = false;
    let mut saw_endpoint = false;
    let mut saw_prefix = false;
    let mut saw_access = false;
    let mut saw_secret = false;
    let mut saw_session = false;
    let mut saw_path_style = false;
    let mut saw_insecure = false;
    let mut saw_ca_root = false;
    let mut saw_timeout = false;

    if let Some(block) = block {
        for item in &block.directives {
            if item.block.is_some() {
                return Err(AdapterError::InvalidArgument(
                    "storage s3".into(),
                    format!("`{}` does not accept a block", item.name),
                ));
            }
            match item.name.as_str() {
                "bucket" => {
                    if saw_bucket {
                        return Err(AdapterError::InvalidArgument(
                            "storage s3".into(),
                            "`bucket` is declared twice".into(),
                        ));
                    }
                    cfg.bucket = expect_one_argument(item)?.to_string();
                    saw_bucket = true;
                }
                "region" => {
                    if saw_region {
                        return Err(AdapterError::InvalidArgument(
                            "storage s3".into(),
                            "`region` is declared twice".into(),
                        ));
                    }
                    cfg.region = Some(expect_one_argument(item)?.to_string());
                    saw_region = true;
                }
                "endpoint" | "host" => {
                    if saw_endpoint {
                        return Err(AdapterError::InvalidArgument(
                            "storage s3".into(),
                            "`endpoint` / `host` is declared twice".into(),
                        ));
                    }
                    cfg.endpoint = Some(expect_one_argument(item)?.to_string());
                    saw_endpoint = true;
                }
                "prefix" => {
                    if saw_prefix {
                        return Err(AdapterError::InvalidArgument(
                            "storage s3".into(),
                            "`prefix` is declared twice".into(),
                        ));
                    }
                    cfg.prefix = Some(expect_one_argument(item)?.to_string());
                    saw_prefix = true;
                }
                "access_key" | "access_id" | "access_key_id" => {
                    if saw_access {
                        return Err(AdapterError::InvalidArgument(
                            "storage s3".into(),
                            "`access_key` is declared twice".into(),
                        ));
                    }
                    cfg.access_key = Some(expect_one_argument(item)?.into());
                    saw_access = true;
                }
                "secret_key" | "secret_access_key" => {
                    if saw_secret {
                        return Err(AdapterError::InvalidArgument(
                            "storage s3".into(),
                            "`secret_key` is declared twice".into(),
                        ));
                    }
                    cfg.secret_key = Some(expect_one_argument(item)?.into());
                    saw_secret = true;
                }
                "session_token" => {
                    if saw_session {
                        return Err(AdapterError::InvalidArgument(
                            "storage s3".into(),
                            "`session_token` is declared twice".into(),
                        ));
                    }
                    cfg.session_token = Some(expect_one_argument(item)?.into());
                    saw_session = true;
                }
                "use_path_style" | "force_path_style" => {
                    if saw_path_style {
                        return Err(AdapterError::InvalidArgument(
                            "storage s3".into(),
                            "`use_path_style` is declared twice".into(),
                        ));
                    }
                    cfg.use_path_style = Some(parse_storage_bool(item, "storage s3")?);
                    saw_path_style = true;
                }
                "insecure" => {
                    if saw_insecure {
                        return Err(AdapterError::InvalidArgument(
                            "storage s3".into(),
                            "`insecure` is declared twice".into(),
                        ));
                    }
                    cfg.insecure = parse_storage_bool(item, "storage s3")?;
                    saw_insecure = true;
                }
                "ca_root" => {
                    if saw_ca_root {
                        return Err(AdapterError::InvalidArgument(
                            "storage s3".into(),
                            "`ca_root` is declared twice".into(),
                        ));
                    }
                    cfg.ca_root = Some(expect_one_argument(item)?.to_string());
                    saw_ca_root = true;
                }
                "timeout" => {
                    if saw_timeout {
                        return Err(AdapterError::InvalidArgument(
                            "storage s3".into(),
                            "`timeout` is declared twice".into(),
                        ));
                    }
                    cfg.timeout_secs = Some(parse_storage_timeout_secs(item, "storage s3")?);
                    saw_timeout = true;
                }
                other => {
                    return Err(AdapterError::InvalidArgument(
                        "storage s3".into(),
                        format!("unknown option `{other}`"),
                    ));
                }
            }
        }
    }

    if cfg.bucket.trim().is_empty() {
        return Err(AdapterError::InvalidArgument(
            "storage s3".into(),
            "missing required `bucket`".into(),
        ));
    }

    Ok(pingclair_core::config::TlsStorageConfig::S3(cfg))
}

fn adapt_storage_redis(
    args: &[String],
    block: Option<&Block>,
) -> Result<pingclair_core::config::TlsStorageConfig, AdapterError> {
    if args.len() > 1 {
        return Err(AdapterError::ArgumentCount(
            "storage redis".into(),
            1,
            args.len(),
        ));
    }
    let mut cfg = pingclair_core::config::RedisStorageConfig {
        address: args.first().cloned(),
        host: None,
        port: None,
        username: None,
        password: None,
        db: 0,
        prefix: None,
        tls_enabled: false,
        tls_ca_root: None,
        timeout_secs: None,
    };
    let mut saw_address = !args.is_empty();
    let mut saw_host = false;
    let mut saw_port = false;
    let mut saw_username = false;
    let mut saw_password = false;
    let mut saw_db = false;
    let mut saw_prefix = false;
    let mut saw_tls = false;
    let mut saw_ca_root = false;
    let mut saw_timeout = false;

    if let Some(block) = block {
        for item in &block.directives {
            if item.block.is_some() {
                return Err(AdapterError::InvalidArgument(
                    "storage redis".into(),
                    format!("`{}` does not accept a block", item.name),
                ));
            }
            match item.name.as_str() {
                "address" => {
                    if saw_address {
                        return Err(AdapterError::InvalidArgument(
                            "storage redis".into(),
                            "`address` is declared twice".into(),
                        ));
                    }
                    cfg.address = Some(expect_one_argument(item)?.to_string());
                    saw_address = true;
                }
                "host" => {
                    if saw_host {
                        return Err(AdapterError::InvalidArgument(
                            "storage redis".into(),
                            "`host` is declared twice".into(),
                        ));
                    }
                    cfg.host = Some(expect_one_argument(item)?.to_string());
                    saw_host = true;
                }
                "port" => {
                    if saw_port {
                        return Err(AdapterError::InvalidArgument(
                            "storage redis".into(),
                            "`port` is declared twice".into(),
                        ));
                    }
                    let raw = expect_one_argument(item)?;
                    let port = raw.parse::<u16>().map_err(|_| {
                        AdapterError::InvalidArgument(
                            "storage redis".into(),
                            format!("invalid `port` value `{raw}`"),
                        )
                    })?;
                    cfg.port = Some(port);
                    saw_port = true;
                }
                "username" => {
                    if saw_username {
                        return Err(AdapterError::InvalidArgument(
                            "storage redis".into(),
                            "`username` is declared twice".into(),
                        ));
                    }
                    cfg.username = Some(expect_one_argument(item)?.to_string());
                    saw_username = true;
                }
                "password" => {
                    if saw_password {
                        return Err(AdapterError::InvalidArgument(
                            "storage redis".into(),
                            "`password` is declared twice".into(),
                        ));
                    }
                    cfg.password = Some(expect_one_argument(item)?.into());
                    saw_password = true;
                }
                "db" => {
                    if saw_db {
                        return Err(AdapterError::InvalidArgument(
                            "storage redis".into(),
                            "`db` is declared twice".into(),
                        ));
                    }
                    let raw = expect_one_argument(item)?;
                    let db = raw.parse::<u32>().map_err(|_| {
                        AdapterError::InvalidArgument(
                            "storage redis".into(),
                            format!("invalid `db` value `{raw}`"),
                        )
                    })?;
                    cfg.db = db;
                    saw_db = true;
                }
                "key_prefix" | "prefix" => {
                    if saw_prefix {
                        return Err(AdapterError::InvalidArgument(
                            "storage redis".into(),
                            "`key_prefix` / `prefix` is declared twice".into(),
                        ));
                    }
                    cfg.prefix = Some(expect_one_argument(item)?.to_string());
                    saw_prefix = true;
                }
                "tls_enabled" => {
                    if saw_tls {
                        return Err(AdapterError::InvalidArgument(
                            "storage redis".into(),
                            "`tls_enabled` is declared twice".into(),
                        ));
                    }
                    cfg.tls_enabled = parse_storage_bool(item, "storage redis")?;
                    saw_tls = true;
                }
                "tls_ca_root" => {
                    if saw_ca_root {
                        return Err(AdapterError::InvalidArgument(
                            "storage redis".into(),
                            "`tls_ca_root` is declared twice".into(),
                        ));
                    }
                    cfg.tls_ca_root = Some(expect_one_argument(item)?.to_string());
                    saw_ca_root = true;
                }
                "timeout" => {
                    if saw_timeout {
                        return Err(AdapterError::InvalidArgument(
                            "storage redis".into(),
                            "`timeout` is declared twice".into(),
                        ));
                    }
                    cfg.timeout_secs = Some(parse_storage_timeout_secs(item, "storage redis")?);
                    saw_timeout = true;
                }
                "encryption_key" | "compression" | "tls_insecure" | "cluster" | "sentinels" => {
                    return Err(AdapterError::UnsupportedFeature(
                        format!("storage redis: {}", item.name),
                        format!(
                            "`{}` is not supported by Pingclair's Redis storage backend",
                            item.name
                        ),
                    ));
                }
                other => {
                    return Err(AdapterError::InvalidArgument(
                        "storage redis".into(),
                        format!("unknown option `{other}`"),
                    ));
                }
            }
        }
    }

    Ok(pingclair_core::config::TlsStorageConfig::Redis(cfg))
}

fn parse_storage_bool(item: &Directive, scope: &str) -> Result<bool, AdapterError> {
    match item.args.as_slice() {
        [] => Ok(true),
        [raw] => match raw.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Ok(true),
            "false" | "0" | "no" | "off" => Ok(false),
            _ => Err(AdapterError::InvalidArgument(
                scope.into(),
                format!("expected boolean for `{}`, got `{raw}`", item.name),
            )),
        },
        _ => Err(AdapterError::ArgumentCount(
            item.name.clone(),
            1,
            item.args.len(),
        )),
    }
}

fn parse_storage_timeout_secs(item: &Directive, scope: &str) -> Result<u64, AdapterError> {
    let raw = expect_one_argument(item)?;
    let ms = super::args::parse_duration_ms(raw).ok_or_else(|| {
        AdapterError::InvalidArgument(
            scope.into(),
            format!("invalid duration `{raw}` for `timeout`"),
        )
    })?;
    if ms < 1_000 || !ms.is_multiple_of(1_000) {
        return Err(AdapterError::InvalidArgument(
            scope.into(),
            format!("`timeout` must be a whole number of seconds >= 1s, got `{raw}`"),
        ));
    }
    Ok(ms / 1_000)
}

#[cfg(test)]
mod admin_origin_tests {
    use crate::compile;

    /// 🌐 The block that used to be refused now configures the endpoint.
    #[test]
    fn origins_and_enforce_origin_reach_the_config() {
        let config = compile(
            "{\n    admin 127.0.0.1:2019 {\n        origins http://admin.example.com\n        enforce_origin\n    }\n}\n\
             http://:8080 {\n    respond \"ok\"\n}\n",
        )
        .expect("the admin block compiles");
        let admin = config.admin.expect("admin configured");
        assert_eq!(admin.origins, vec!["http://admin.example.com".to_string()]);
        assert!(admin.enforce_origin);
    }

    /// 🎯 An admin directive with no block keeps working on loopback and enforces
    /// nothing beyond the loopback-only default.
    #[test]
    fn a_bare_admin_directive_enforces_nothing() {
        let config =
            compile("{\n    admin 127.0.0.1:2019\n}\nhttp://:8080 {\n    respond \"ok\"\n}\n")
                .expect("compiles");
        let admin = config.admin.expect("admin configured");
        assert!(admin.origins.is_empty());
        assert!(!admin.enforce_origin);
    }

    /// 🚫 `origins` with nothing after it is a mistake — it reads as "allow
    /// these" while allowing none, which would silently lock the operator out.
    #[test]
    fn empty_origins_is_rejected() {
        let error = compile(
            "{\n    admin :2019 {\n        origins\n    }\n}\nhttp://:8080 {\n    respond \"ok\"\n}\n",
        )
        .expect_err("an empty allow list must not compile");
        assert!(error.to_string().contains("origin"));
    }

    /// 🚫 `:8080` and `[::]:8080` normalize to the same listener, so two
    /// `servers` blocks spelling them differently must collide and be refused.
    #[test]
    fn duplicate_servers_blocks_with_equivalent_normalized_addresses_are_rejected() {
        let error = compile(
            "{\n    servers :8080 {\n        protocols h1 h2\n    }\n    \
             servers [::]:8080 {\n        protocols h1\n    }\n}\n\
             http://:8080 {\n    respond \"ok\"\n}\n",
        )
        .expect_err("`:8080` and `[::]:8080` must conflict");
        assert!(error.to_string().contains("declared twice"), "{error}");
    }
}
