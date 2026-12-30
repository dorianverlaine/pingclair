<div align="center">

<a href="https://pingclair.com"><img src="assets/logo.png" alt="Pingclair" width="520"></a>

**A Rust web server and reverse proxy built on Cloudflare Pingora.**

[![Documentation](https://img.shields.io/badge/docs-pingclair.com-blue.svg)](https://pingclair.com)
[![Release](https://img.shields.io/github/v/release/dorianverlaine/pingclair?include_prereleases)](https://github.com/dorianverlaine/pingclair/releases)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

</div>

---

## 📖 Overview

Pingclair serves static content and proxies HTTP applications through one
configuration model. It supports HTTP/1.1 and HTTP/2 over TCP, HTTP/3 over
QUIC, automatic HTTPS, health-aware load balancing, and configuration reloads.

The configuration format is the Pingclairfile (`Pingclairfile`, `*.pingclair`),
a deliberately bounded implementation of commonly used Caddyfile syntax.
Where the Caddyfile defines a behaviour, Pingclair follows it, and unsupported
Caddy features are rejected during configuration loading rather than accepted
as no-ops. A capability Caddy has no word for is spelled where Caddy keeps that
kind of option, under nginx's name when nginx has the concept — `deny`,
`send_timeout`, `keepalive_requests`, `negotiate markdown`
([examples/extensions.pingclair](examples/extensions.pingclair)).

The latest stable release is `v0.2.5`, the newest patch on the 0.2 line. The
[`v0.3.0-alpha.6` preview](https://github.com/dorianverlaine/pingclair/releases/tag/v0.3.0-alpha.6)
ships the current 0.3 feature set, including Layer 4 TCP routing with outbound
PROXY protocol `v1`/`v2`, in-process `jwt` authentication, the full DNS-01
provider family, `format transform` and `trace`, outbound HTTP `proxy_protocol`,
streaming `replace` and `replace_status`, Caddy's three-file public certificate
layout, optional `cert_export_dir` PEM export, and custom ACME CAs. Review the
[project status](https://pingclair.com/project/status/) before choosing either
channel for production. Pingclair is pre-1.0: a minor version is where breaking
changes live, and a patch release promises nothing breaks.

🔌 The [0.3 preview](https://pingclair.com/guides/layer4/) supports TCP forwarding with TLS
ClientHello SNI/ALPN and source-IP routing, plus inbound and outbound HAProxy
PROXY protocol `v1`/`v2` headers on `layer4` listeners and `proxy` routes. TLS
passes through unchanged; it is not terminated.
Opt-in connection access logs and `l4_*` metrics report traffic and session outcomes.
L4 admission defaults to 1024 sessions per listener (`max_connections`) and
a fixed process ceiling of 4096 sessions, including preread and upstream dialing.
Static hostname pools rotate new connections across resolved addresses, with
bounded fallback only before TCP establishment.
Explicit dynamic A/AAAA sources refresh in the background and enforce TTL,
stale deadlines and destination policy. DNS failure leaves unrelated local routes
available, and established tunnels keep their connected streams.
TCP routing is written in a `layer4` block among the global options
([examples/layer4.pingclair](examples/layer4.pingclair)), with nginx's
stream-module names for its timeouts and buffers.
See the [L4 boundaries](docs/guardrails/layer4.md) for syntax and current limits.

## ✨ Highlights

- **HTTP/1.1, HTTP/2, and HTTP/3** — Serve all three protocols from one
  configuration, with QUIC provided by Cloudflare quiche.
- **Automatic HTTPS** — Obtain public certificates through ACME (including
  custom CAs via `acme_ca`, `acme_ca_root`, and `preferred_chains`), use
  built-in DNS-01 providers (`cloudflare`, `alidns`, `dnspod`, `route53`,
  `digitalocean`, `hetzner`, `desec`, `duckdns`, `rfc2136`, and `exec`), store
  public certificates in Caddy's three-file layout, optionally export plain PEM
  pairs with `cert_export_dir`, operate a persistent internal certificate
  authority, or load certificates from files.
- **Reverse proxying** — Route to multiple upstreams with load-balancing
  policies, active health checks, retries, circuit breakers, bounded overload
  queues, outbound HAProxy `proxy_protocol` `v1`/`v2`, streaming `replace` and
  `replace_status`, and in-process `jwt` authentication.
  HTTP/3 cancellation releases upstream requests even while the origin is idle.
- **Layer 4 TCP routing** — Forward raw TCP by TLS SNI, ALPN, or source address
  with inbound and outbound `proxy_protocol` `v1`/`v2` headers, bounded
  admission, static or dynamic DNS upstreams, session logs, and `l4_*` metrics.
  TLS remains end to end.
- **Static files and FastCGI** — Serve files with conditional and range
  requests, apply gzip or Zstandard compression, and run PHP through FastCGI.
  Canonical file and directory redirects preserve queries and stay on the same origin.
- **Fail-closed configuration** — Validate policy before publication and keep
  the last-known-good configuration when a reload cannot be applied safely.
- **Operational visibility** — Export Prometheus metrics, structured JSON and
  `format transform` access logs, and route-scoped `trace` inspection without
  requiring an external module. Standard HTTP and Admin metric
  families use Caddy's `caddy_*` names; additional runtime metrics retain
  `pingclair_*` names. See the [metric name mapping](CHANGELOG.md#-admin-config-reads-and-metric-names-follow-caddy).

## 📦 Install

### Linux release package

The installer downloads the latest published release, verifies its SHA-256
checksum, creates an unprivileged service account, and installs the `pingclair`
and `pc` commands:

```bash
curl -fsSL https://pingclair.com/install.sh | sudo bash
```

The default installer selects the latest stable release, currently `v0.2.5`.
The alpha preview uses the same installer and the R2 prerelease channel,
currently `v0.3.0-alpha.6`:

```bash
curl -fsSL https://releases.pingclair.com/pingclair/install.sh | sudo bash -s -- --prerelease
```

The [installation guide](https://pingclair.com/start/install/#-install-the-preview)
describes both channels. The `v0.1.x` line is unmaintained and should not be
used for a new deployment.

After installation, inspect the service before loading a configuration:

```bash
pc service status
pingclair version
```

The installer starts a systemd service with its configuration at
`/etc/Pingclair/Pingclairfile`. After replacing the placeholder configuration,
validate and reload it with:

```bash
sudo pingclair validate /etc/Pingclair/Pingclairfile
sudo pc service reload
```

🔁 Reload, not restart, is the preferred way to apply a configuration change:
the running process swaps it in while every connection keeps being served,
waits for the server's verdict over the service control socket, and exits
non-zero with the rejection reason if a process-wide or listener-topology
change requires a restart instead (installations upgrading from an older unit
file should update `/etc/systemd/system/pingclair.service` and install
`/etc/systemd/system/pingclair.socket` from `scripts/`). With
`pingclair.socket` active (systemd `LISTEN_FDS` socket activation), a restart
(`systemctl restart pingclair`) keeps the TCP and UDP listening sockets open
across the changeover: in-flight requests drain for up to `grace_period`
(default 30 s) while new HTTP/1.1, HTTP/2, and HTTP/3 connections wait in the
kernel socket queues and are served by the replacement process with zero
refused connections. Without `pingclair.socket` enabled, a restart falls back
to normal binds and briefly refuses new TCP connections until the new process
starts listening (measured at 40 to 210 ms on Linux when only short requests are
running).

🪵 A reload can add a named access-log channel and attach sites to it in the
same configuration. Logging begins with the new routes; no restart is needed.

🔐 On a listener with client authentication, an unchanged compiled policy keeps
existing connections usable across reloads. Changing the mode, loaded CA
certificates, pinned leaves, or site authentication mapping makes old connections
answer `421` until the client reconnects. Replacing a certificate file at the same
path counts as a change. Policies that verify against system trust still require
reconnection on every reload because their lazily loaded roots cannot be compared
completely at configuration time.

🧩 Ownership of the running configuration moves with the first configuration
change made through the Admin API's `/load`: while the process is still
serving the file it started with, `SIGUSR1` reloads that file; after an API
load the file may no longer describe what is running, so `SIGUSR1` reloads
are ignored until the process restarts. Keep changing the configuration
through the Admin API, or restart to hand ownership back to the file.

See the [installation guide](https://pingclair.com/start/install/) for Docker,
service management, verification, removal, and troubleshooting.

### Release binaries and containers

Release archives follow `pingclair-<version>-<target>.tar.gz` (without a
leading `v`) for `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`,
`riscv64gc-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin`,
`x86_64-unknown-freebsd`, and `aarch64-unknown-freebsd`, alongside a merged
`pingclair-<version>-checksums.txt`. Every archive and the checksum file include
detached Cosign keyless `.pem` and `.sig` files (Cosign v2 format) in addition
to GitHub Actions build provenance attestations.

The Linux GNU tarballs are dynamically linked binaries built on Ubuntu 24.04
(and Ubuntu 26.04 for `riscv64gc`). The x86_64 and aarch64 builds require glibc
2.39 or newer and the GNU C++ runtime — `libstdc++.so.6`, `libgcc_s.so.1`, and
`libm.so.6` alongside `libc.so.6`. `ldd pingclair` lists what a given host must
provide. Copying the tarball's binary into `FROM scratch` or a distroless image
fails with `no such file or directory`, because the dynamic loader is part of
the glibc the image is missing.

For containers, use the published image, which already carries that runtime:

```bash
docker run --rm ghcr.io/dorianverlaine/pingclair:latest version
```

The image is built from [`deployment/Dockerfile`](deployment/Dockerfile), runs
as the unprivileged `pingclair` user, and keeps its state on the
`/var/lib/pingclair` volume. Pin a version tag rather than `latest` for a
deployment.

### Build from source

Building the current branch requires the repository's pinned Rust toolchain:

```bash
git clone https://github.com/dorianverlaine/pingclair.git
cd pingclair
cargo +1.100.1 install --locked --path pingclair
```

The source build needs a C/C++ toolchain, CMake, Clang, and the development
headers used by BoringSSL and bindgen. The
[installation guide](https://pingclair.com/start/install/) lists the packages
for supported Linux distributions and documents the container image when a
host build is not appropriate.

Source builds describe the checked-out commit, which may contain changes not
present in the latest release. Consult the [changelog](CHANGELOG.md) before
upgrading a running deployment from a source build.

## 🚀 Quick start

Create a file named `Pingclairfile`:

```caddyfile
http://localhost:8080 {
    respond "Hello from Pingclair"
}
```

Validate it before starting the server. Validation reads and matches explicit
TLS certificate/key pairs without opening listeners:

```bash
pingclair validate Pingclairfile
```

Run Pingclair in the foreground:

```bash
pingclair run Pingclairfile
```

Without a path, `run` looks for `Pingclairfile`, then `Caddyfile`, in the working
directory. If neither exists, it starts with no HTTP sites and only the admin API
at `127.0.0.1:2019`, matching `caddy run`. `--resume` loads an available admin
autosave before using the file or empty configuration. Explicit missing paths
still fail, and `validate` still requires a configuration file or stdin.
On Unix, an empty process accepts its first plaintext HTTP listener generation
through `/load`; later loads can update routes on those addresses. First TLS
listeners and subsequent listener topology changes require a restart.

Both `run` and `validate` accept a positional path or `--config` / `-c`.
Use `--adapter caddyfile` or `--adapter json` to override the filename extension;
JSON must use Pingclair's schema. Other adapter names are rejected.

Verify the response from another terminal:

```bash
curl --noproxy '*' http://localhost:8080/
```

The response is:

```text
Hello from Pingclair
```

For a reverse proxy, replace `respond` with an upstream:

```caddyfile
http://localhost:8080 {
    reverse_proxy localhost:3000
}
```

The listener admits 512 downstream connections per worker thread when no
ceiling is written, matching nginx's `worker_connections` default. Set the
whole listener's ceiling when the workload needs more:

```caddyfile
http://localhost:8080 {
    limits {
        max_connections 2048
    }
    reverse_proxy localhost:3000
}
```

At the ceiling, an excess HTTP/1.1 connection receives `503 Service
Unavailable`; an HTTP/2 connection that has not completed its handshake is
closed, as it is in nginx. A configured `max_connections` is not multiplied by
the worker-thread count.

For a public hostname, Pingclair can obtain and renew the certificate and
serve HTTP/1.1, HTTP/2, and HTTP/3:

```caddyfile
example.com {
    tls auto
    reverse_proxy localhost:3000
}
```

Public automatic HTTPS requires the hostname to resolve to the server and the
required TCP and UDP ports to be reachable. Follow the
[HTTPS guide](https://pingclair.com/start/https/) before enabling it on a live
host.

Unicode internationalized domain names (IDNs) and `*.` wildcards are normalized
once at load and validation time into lowercase ASCII A-labels (`xn--...`)
across site names, `@host` matchers, TLS certificates, `cors` and `admin`
origins, `access_control` referer rules, upstreams, and Layer 4 (`tls sni`,
static upstreams, `dynamic a`). Malformed IDNA labels fail validation rather
than loading unnormalized:

```caddyfile
例子.测试, *.例え.テスト {
    tls internal
    cors https://例子.测试
    access_control {
        deny_referer 坏.例子.测试
    }
    respond "ok"
}
```

See [examples/idn.pingclair](examples/idn.pingclair) for a full example covering
HTTP routing, `tls internal`, access control, and Layer 4 SNI matching.

### Command-line modes

For temporary local use, Pingclair also provides direct commands that do not
require a Pingclairfile:

```bash
pingclair file-server --listen :8080 --root .
pingclair reverse-proxy --from :8080 --to localhost:3000
```

Configuration-file mode is recommended for services because it is reviewable,
validatable, and reloadable. A configuration can be inspected without starting
the server:

```bash
pingclair adapt --config Pingclairfile --pretty
```

The [quickstart](https://pingclair.com/start/quickstart/) covers validation,
adaptation, startup, verification, and migration into the system service.

## 📚 Documentation

The documentation site is the authoritative source for installation,
configuration, deployment behavior, compatibility boundaries, and performance
methodology.

| Topic | Description |
| --- | --- |
| [Install](https://pingclair.com/start/install/) | Release packages, Docker, source builds, verification, and removal. |
| [Quickstart](https://pingclair.com/start/quickstart/) | Write, validate, inspect, run, and verify a Pingclairfile. |
| [HTTPS](https://pingclair.com/start/https/) | Public ACME, DNS-01, internal certificates, and certificate files. |
| [Pingclairfile](https://pingclair.com/reference/pingclairfile/) | Addresses, matchers, route ordering, snippets, and imports. |
| [Directives](https://pingclair.com/reference/directives/) | Supported directives, syntax, defaults, and failure behavior. |
| [Command line](https://pingclair.com/reference/command-line/) | Commands, flags, service control, and configuration tools. |
| [Project status](https://pingclair.com/project/status/) | Release support, unsupported names, known limitations, and upcoming changes. |
| [Benchmarks](https://pingclair.com/project/benchmarks/) | Current results, test conditions, and interpretation limits. |

DNS-01 providers (`cloudflare`, `alidns`, `dnspod`, `route53`, `digitalocean`,
`hetzner`, `desec`, `duckdns`, `rfc2136` with TSIG, and external `exec` hooks)
ship in this repository. [docs/dns01-providers.md](docs/dns01-providers.md)
covers credential policies, configuration, wildcard certificates, and
troubleshooting.

The repository [changelog](CHANGELOG.md) records upgrade-relevant changes on
`main` and between releases. It should be read before changing a deployed
version.

Documentation is published in English and Traditional Chinese. The English
pages define the terminology when translations differ; both editions describe
the same commands and configuration surface.

## 📌 Release status

The latest stable version is `v0.2.5`. `v0.3.0-alpha.6` is the current
prerelease of the 0.3 line; it is published for testing and does not become the
`latest` channel. `main` continues beyond that tag.

Important boundaries include:

- Pingclair implements a practical subset of Caddyfile syntax; it is not a
  drop-in replacement for every Caddy configuration.
- Unsupported directives and options fail configuration loading explicitly.
  The complete current lists are maintained on the
  [project status page](https://pingclair.com/project/status/).
- Certificate and runtime state use a local file-backed store. Multiple
  instances do not share one distributed certificate store.
- Pingclair is an HTTP server and reverse proxy. It does not provide generic
  `CONNECT` tunnels or advertise extended CONNECT support.
- Layer 4 support is a bounded TCP subset supporting inbound and outbound
  `proxy_protocol` `v1`/`v2` headers; UDP, TLS termination, wildcard SNI
  matching, multiple upstreams, health checks, and weighted balancing are
  outside this alpha.
- HTTP/2 server push (`push`) is a deliberate non-goal: major browsers have
  removed support for it, so the directive is refused rather than accepted
  and ignored.
- Request trailers are not forwarded to an upstream. Applications that depend
  on request trailers should not be placed behind this release.

Known defects, release-specific limitations, and differences between the
stable release, alpha preview, and `main` are tracked on the
[project status page](https://pingclair.com/project/status/) and in the
[changelog](CHANGELOG.md). Performance results are published only with their
measurement conditions on the
[benchmarks page](https://pingclair.com/project/benchmarks/).

### 🔌 Third-party Caddy modules and extensions

Can I run my Caddy plugins here? Neither server uses an in-process dynamic
plugin loader:

- **Caddy** registers Go modules at compile time when their package is
  imported, so adding one means rebuilding the binary (for example with
  `xcaddy`). There is no shared library, ABI, or version negotiation.
- **nginx** provides `load_module`, gated on an exact version match and
  build-signature string, welding each compiled module to a single build.

In both ecosystems capabilities are composed at build time. What a migrating
Caddyfile encounters here is whether a capability exists, not a missing loader:
roughly 40 common third-party Caddy directives carry actionable diagnostics
(and `pingclair adapt --report` inventories them in one pass).

Legitimate extension shapes in Pingclair are:

1. **A core directive** for behavior on the HTTP or Layer 4 request path, keeping
   one validated configuration surface and uniform HTTP/1.1, HTTP/2, and HTTP/3
   enforcement without a process boundary.
2. **An external protocol boundary** (`forward_auth`, ACME DNS-01 providers, or
   an upstream service behind `reverse_proxy`) where the decision or runtime
   genuinely belongs outside the HTTP server process.
3. **A Cargo build dependency** compiled into a custom binary, so version skew
   is a compile error rather than a runtime ABI mismatch.

Capabilities deliberately kept out of this binary and their reasons:

- **Forward proxy and proxy-camouflage protocols** (`forward_proxy`): a
  `CONNECT` proxy carries open-relay security and administrative boundaries
  distinct from an origin reverse proxy.
- **HTTP-path and lifecycle shell execution** (`exec`, `supervisor`,
  command-spawning `webhook`): executing arbitrary commands from configuration or
  HTTP traffic violates the server privilege boundary; systemd or the container
  runtime owns process supervision.
- **In-process WAF** (`coraza_waf`): evaluating arbitrary external rule engines
  on the proxy hot path couples external crash domains into every worker; run a
  dedicated WAF in front of Pingclair or behind `reverse_proxy`.
- **Embedded language runtimes** (`frankenphp` / `php_server`, `python`):
  coupling a PHP or Python interpreter lifecycle turns the reverse proxy into an
  application server; connect to PHP-FPM over `php_fastcgi` or WSGI/ASGI
  servers behind `reverse_proxy`.

## 🤝 Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. It
describes the development workflow, test requirements, commit conventions,
and architectural constraints.

Useful project resources:

- [Issue tracker](https://github.com/dorianverlaine/pingclair/issues) for
  confirmed defects and feature requests.
- [Discussions](https://github.com/dorianverlaine/pingclair/discussions) for
  design questions and general project conversation.
- [Changelog](CHANGELOG.md) for released and unreleased behavior changes.
- [CLA](CLA.md) for the one-time contributor agreement.

Security-sensitive reports should follow the repository's
[security policy](.github/SECURITY.md). Do not include credentials, private keys,
access tokens, or private infrastructure details in a public issue.

## 📄 License

Pingclair is licensed under the [Apache License 2.0](LICENSE). See
[NOTICE](NOTICE) for attribution requirements and third-party notices.
