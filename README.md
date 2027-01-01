<div align="center">

<a href="https://pingclair.com"><img src="assets/logo.png" alt="Pingclair" width="460"></a>

**A fast Rust web server and reverse proxy built on Cloudflare Pingora, BoringSSL, and quiche.**

[![Documentation](https://img.shields.io/badge/docs-pingclair.com-blue.svg)](https://pingclair.com)
[![Release](https://img.shields.io/github/v/release/dorianverlaine/pingclair?include_prereleases)](https://github.com/dorianverlaine/pingclair/releases)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

English · [繁體中文](README.zh-Hant.md) · [简体中文](README.zh-Hans.md)

</div>

---

## 📖 Overview

Pingclair serves static files, proxies HTTP and Layer 4 traffic, and automates TLS from one configuration file — the **Pingclairfile** (`Pingclairfile` / `*.pingclair`). It implements a bounded subset of Caddyfile syntax (plus nginx-named extensions where Caddy has no equivalent) and **fails closed**: unsupported or invalid directives are rejected at load time instead of silently ignored.

| Channel | Version | Notes |
| --- | --- | --- |
| Stable | [`v0.2.6`](https://github.com/dorianverlaine/pingclair/releases/tag/v0.2.6) | Current 0.2 maintenance release. |
| Preview | [`v0.3.0-alpha.8`](https://github.com/dorianverlaine/pingclair/releases/tag/v0.3.0-alpha.8) | Current 0.3 feature set. Layer 4 UDP relay is on `main` for the next preview. |

Pingclair is pre-1.0. Review the [changelog](CHANGELOG.md) and [project status](https://pingclair.com/project/status/) before upgrading.

## ✨ Features

| Area | What ships today |
| --- | --- |
| **Protocols** | HTTP/1.1, HTTP/2, and HTTP/3 (QUIC via quiche), outbound post-quantum TLS, and Unicode IDN normalization (`xn--...`). |
| **Automatic HTTPS & TLS** | ACME (including custom `acme_ca`, `acme_ca_root`, and `preferred_chains`), internal CA, manual certificates, Caddy three-file certificate layout, optional `cert_export_dir` PEM export, mTLS, and shared TLS storage (`file_system`, `s3`, `redis`). |
| **DNS-01 providers** | Built-in `cloudflare`, `alidns`, `dnspod`, `route53`, `digitalocean`, `hetzner`, `desec`, `duckdns`, `rfc2136` (TSIG), and external `exec` hooks. |
| **Reverse proxy** | Load balancing, active health checks, retries, circuit breakers, overload queues, bounded response cache (`cache`) across HTTP/1.1, HTTP/2, and HTTP/3, outbound HAProxy `proxy_protocol` `v1`/`v2`, streaming `replace` and `replace_status`, and `forward_auth`. |
| **Static files & FastCGI** | Range and conditional requests, gzip and Zstandard compression, `negotiate markdown`, named read-only filesystems (`local`, `s3` via `fs`), and `php_fastcgi`. |
| **Layer 4 (`layer4`)** | Raw TCP routing (TLS ClientHello SNI/ALPN, `remote_ip`, static and dynamic DNS upstreams, inbound and outbound `proxy_protocol` `v1`/`v2`) and bounded UDP datagram relay (`udp/` listeners, on `main`) with session caps, idle timeouts, `l4_*` metrics, and stream logs. |
| **Security & access** | In-process `jwt` auth, `deny` peer filtering, `access_control`, `trusted_proxies` (`static` and `cloudflare` across HTTP and Layer 4), `geoip2` / `geoip2_vars`, `maxmind_geolocation`, and default secret redaction. |
| **Operations** | Fail-closed hot reloads, systemd socket activation (`LISTEN_FDS`) for zero-drop restarts, Admin API (`/load`, `/config/`), `adapt --report` for third-party Caddyfile diagnostics, Prometheus metrics (`caddy_*`, `l4_*`, `pingclair_*`), JSON / `format transform` / `format filter` access logs, and route-scoped `trace`. |

## 📦 Install

**Linux installer** (stable `v0.2.6` / preview `v0.3.0-alpha.8`):

```bash
# Stable
curl -fsSL https://pingclair.com/install.sh | sudo bash

# Preview (0.3 line)
curl -fsSL https://releases.pingclair.com/pingclair/install.sh | sudo bash -s -- --prerelease
```

**Prebuilt archives** — Linux (`x86_64`, `aarch64`), macOS (`x86_64`, `aarch64`), and FreeBSD (`x86_64`) tarballs with SHA-256 checksums, Cosign keyless signatures (`.pem`/`.sig`), and build provenance attestations are attached to each [GitHub release](https://github.com/dorianverlaine/pingclair/releases). Linux GNU binaries target Ubuntu 24.04 (glibc 2.39+).

**Container:**

```bash
docker run --rm ghcr.io/dorianverlaine/pingclair:latest version
```

Pin an explicit version tag in production (built from [`deployment/Dockerfile`](deployment/Dockerfile)).

**From source** (requires Rust `1.100.1`, C/C++ toolchain, CMake, and Clang for BoringSSL/bindgen):

```bash
git clone https://github.com/dorianverlaine/pingclair.git
cd pingclair
cargo +1.100.1 install --locked --path pingclair
```

## 🚀 Quick Start

Create a `Pingclairfile`:

```caddyfile
http://localhost:8080 {
    reverse_proxy localhost:3000
}
```

Validate and run (or use `pingclair adapt --config Pingclairfile --pretty` to inspect the compiled JSON, and `pingclair adapt --report` to check Caddyfile compatibility):

```bash
pingclair validate Pingclairfile
pingclair run Pingclairfile
```

For quick ad-hoc tasks without a config file:

```bash
pingclair file-server --listen :8080 --root .
pingclair reverse-proxy --from :8080 --to localhost:3000
```

Reload a running systemd service without dropping connections (`pingclair.socket` enables zero-drop restarts via `LISTEN_FDS`):

```bash
sudo pingclair validate /etc/Pingclair/Pingclairfile
sudo pc service reload
```

### Automatic HTTPS & Reverse Proxy

```caddyfile
example.com {
    tls auto
    encode zstd gzip
    reverse_proxy localhost:3000 {
        cache {
            ttl 5m
        }
    }
}
```

### Layer 4 TCP & UDP (`main`)

```caddyfile
{
    layer4 {
        :9443 {
            @app tls sni app.example.test
            route @app {
                proxy 10.0.0.10:443
            }
        }
        udp/:5353 {
            proxy_timeout 30s
            route {
                proxy udp/10.0.0.53:53
            }
        }
    }
}
```

See [examples/](examples/) for complete, tested configurations (`extensions.pingclair`, `layer4.pingclair`, `idn.pingclair`, `cloudflare.pingclair`, `security.pingclair`).

## 🧭 Intentional Boundaries

Pingclair rejects unsupported options explicitly at load time rather than accepting them as no-ops:

- **No dynamic plugin loader** — extend via core directives, external protocol boundaries (`forward_auth`, `dns exec`, upstreams), or Cargo dependencies.
- **No shell execution on the HTTP path** (`exec`, `supervisor`), **no in-process WAF** (`coraza_waf`), and **no embedded PHP/Python runtimes** (use `php_fastcgi` or `reverse_proxy`).
- **No `CONNECT` forward proxy**, **no HTTP/2 server push**, and **no request-trailer forwarding**.

Full compatibility notes live on the [project status page](https://pingclair.com/project/status/).

## 📚 Documentation

| Topic | Link |
| --- | --- |
| Install & service management | [pingclair.com/start/install](https://pingclair.com/start/install/) |
| Quickstart | [pingclair.com/start/quickstart](https://pingclair.com/start/quickstart/) |
| HTTPS & ACME | [pingclair.com/start/https](https://pingclair.com/start/https/) |
| Pingclairfile & directives | [Reference](https://pingclair.com/reference/directives/) · [CLI](https://pingclair.com/reference/command-line/) |
| DNS-01 providers | [docs/dns01-providers.md](docs/dns01-providers.md) |
| Layer 4 TCP & UDP | [Guide](https://pingclair.com/guides/layer4/) · [Guardrails](docs/guardrails/layer4.md) |
| Project status & benchmarks | [Status](https://pingclair.com/project/status/) · [Benchmarks](benchmarks/README.md) |
| Release history | [CHANGELOG.md](CHANGELOG.md) |

## 🤝 Contributing & License

Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [CLA](CLA.md) before opening a pull request. Use [Issues](https://github.com/dorianverlaine/pingclair/issues) for bugs and features, and follow [SECURITY.md](.github/SECURITY.md) for security reports.

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for third-party notices.
