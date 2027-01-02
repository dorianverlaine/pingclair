// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Pingclair - A modern web server built on Pingora
//!
//! This is the main entry point for the Pingclair CLI.
//!
//! # 🗺️ Why the binary is a set of modules and this file is 57 lines
//!
//! It was one file, and by 2026-08-06 that file was 3,404 lines. Length was
//! not the problem. The problem was that it had no seam: a BoringSSL SNI
//! callback, a clap subcommand definition, and a systemd datagram were
//! neighbours, so a change to any one of them landed in the same place with
//! nothing to check it against. Eight of the last 120 fix commits touched it.
//!
//! The split follows what the binary already does, in the order it does it:
//!
//! | Module | Owns |
//! | --- | --- |
//! | [`cli`] | Every flag, default, and help string — the contract with the operator. |
//! | [`cli::dispatch`] | What each subcommand does. One arm each. |
//! | [`cli::admin`] | The subcommands that reach outside this process: the admin client, the system trust store. |
//! | [`cli::service`] | `pingclair service …`, `systemctl` management and synchronous control reloads. |
//! | [`control`] | Synchronous Unix control socket for systemd `ExecReload=` (`service apply-reload`). |
//! | [`run`] | Everything between a compiled configuration and a serving process. |
//! | [`listen`] | Which sockets a configuration actually needs. |
//! | [`runtime_listeners`] | Listeners `/load` creates and destroys after startup. |
//! | [`certs`] | Which certificate a name gets, at each of the three moments that question comes up. |
//! | [`addr`] | What a single Caddy-style address means. |
//! | [`paths`] | The config path and the store directory, both answered by convention. |
//! | [`systemd`] | The two sentences this process says to systemd. |
//! | [`resource_guard`] | Per-listener connection limits, wrapping the Pingora app. |
//! | [`http1_response`] | The one builder for locally written HTTP/1 responses, so the declared length is the body's. |
//! | [`log_bridge`] | Pingora's `log` records, forwarded to `tracing` at the level they deserve. |
//!
//! 📌 What stays here is only what has to run before anything can read a flag:
//! the no-argument help path, the rustls provider installed before any TLS code
//! exists, tracing, and the parse. The allocator stays too, because a
//! `#[global_allocator]` is only valid in the crate root.

use clap::Parser;
use tracing_subscriber::layer::SubscriberExt;

mod acme_tls_alpn;
mod addr;
mod certs;
mod cli;
mod control;
mod fd_budget;
mod h1_request_head;
mod header_deadline;
mod http1_response;
mod layer4;
mod listen;
mod log_bridge;
mod logging;
mod memory_budget;
mod paths;
mod resource_guard;
mod run;
mod runtime_listeners;
mod shutdown;
mod systemd;

use crate::cli::Cli;

#[cfg(unix)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() -> anyhow::Result<()> {
    // 🧭 `pingclair` with no subcommand prints help and exits 0, like Caddy.
    if std::env::args().len() <= 1 {
        use clap::CommandFactory;
        Cli::command().print_help().ok();
        println!();
        return Ok(());
    }

    // Install a process-level rustls CryptoProvider before any TLS code runs.
    // Both the `aws-lc-rs` and `ring` features end up enabled through the
    // workspace dependency graph, so rustls cannot pick one automatically and
    // panics on the first TLS handshake without an explicit default.
    // `install_default` returns Err if a provider is already installed (e.g. by
    // a library we depend on); that is fine, so the result is discarded.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // 🧾 Parsed before tracing is installed, because `--verbose` decides what
    // the subscriber is allowed to emit. `Cli::parse()` exits on `--help` and
    // on a bad flag, which is the one thing that should happen before any
    // logging exists anyway.
    let cli = Cli::parse();
    // 🔌 Harvest systemd socket-activation descriptors before spawning any thread
    // (logging writer, Tokio, Pingora) so `remove_var` is single-threaded and safe.
    systemd::harvest_listen_fds_from_env();

    // 🔊 A level this process is actually allowed to say something at.
    //
    // 🤡 `EnvFilter::from_default_env()` alone means `ERROR` when `RUST_LOG` is
    // unset, which is every deployment that does not know to set it. Measured
    // on a public host: 58 `tracing::info!` calls across this workspace — the
    // whole of certificate issuance and renewal among them — reached nobody,
    // while the only lines that did get through were strangers scanning port
    // 80. An operator saw a log that was 100 % errors, none of them this
    // server's, and no record that a certificate had ever been obtained.
    //
    // `--verbose` was inert for the same reason: it logged one line about
    // itself at a level nothing was listening to. It now raises the floor,
    // which is what an operator typing it is asking for.
    //
    // 📌 `RUST_LOG` still wins outright when it is set, so the escape hatch for
    // "quieter than this" and "one module louder" is unchanged.
    let from_env = tracing_subscriber::EnvFilter::try_from_default_env().is_ok();
    let base = if from_env {
        std::env::var("RUST_LOG").unwrap_or_default()
    } else if cli.verbose {
        "debug".to_string()
    } else {
        "info".to_string()
    };
    let filter = tracing_subscriber::EnvFilter::new(base.clone());

    // 📝 Hand records to a background thread instead of writing them on the
    // worker thread. See [`logging`] for what this does and does not buy.
    //
    // 🚫 It has to be a *global* subscriber, not `set_default`: the latter
    // installs a thread-local default, and the threads that actually serve
    // requests are spawned later by the runtime, so they would resolve the
    // current dispatcher to the no-op fallback and every access line would
    // vanish. That is a real bug this file shipped for one build.
    //
    // 🔁 The filter goes in behind a reload handle, and the formatter is a
    // dispatcher over a flag, because both are configured by a global `log`
    // block — which is read *after* this runs. The subscriber cannot wait for
    // it: the message that reports an unparseable configuration has to be
    // visible, and that message is emitted before any configuration exists.
    let (filter, filter_handle) = tracing_subscriber::reload::Layer::new(filter);
    let writer = logging::NonBlockingWriter::spawn();
    // 🔁 Installed by hand rather than with `.init()`, which would also install
    // a stock `log` forwarder: Pingora's records go through [`log_bridge`]
    // instead, so a routine keepalive reuse miss is not reported as an error.
    tracing::subscriber::set_global_default(
        tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(writer)
                    .event_format(logging::ProcessLogFormat),
            )
            .with(filter),
    )
    .expect("🧭 the process tracing subscriber is installed exactly once");
    log_bridge::install().expect("🧭 the process `log` bridge is installed exactly once");
    logging::remember_filter(
        move |directives| {
            filter_handle
                .reload(tracing_subscriber::EnvFilter::new(directives))
                .is_ok()
        },
        base,
        from_env,
    );

    let exit = cli::dispatch::run(cli.command);

    // 🧹 Flush and report on the way out. Draining closes the writer's queue
    // and waits for the thread to finish it — a non-blocking logger that never
    // drains is a non-blocking logger that loses its last records.
    logging::drain();
    exit
}
