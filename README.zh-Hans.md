<div align="center">

<a href="https://pingclair.com"><img src="assets/logo.png" alt="Pingclair" width="460"></a>

**基于 Cloudflare Pingora、BoringSSL 与 quiche 的高性能 Rust Web 服务器和反向代理。**

[![Documentation](https://img.shields.io/badge/docs-pingclair.com-blue.svg)](https://pingclair.com)
[![Release](https://img.shields.io/github/v/release/dorianverlaine/pingclair?include_prereleases)](https://github.com/dorianverlaine/pingclair/releases)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

[English](README.md) · [繁體中文](README.zh-Hant.md) · 简体中文

</div>

---

## 📖 项目简介

Pingclair 通过同一份配置文件 **Pingclairfile**（`Pingclairfile` / `*.pingclair`）提供静态文件服务、HTTP 与 Layer 4 转发以及自动化 TLS。语法采用 Caddyfile 的有界子集（Caddy 没有对应概念的选项沿用 nginx 命名），并坚持 **fail-closed**：不支持或无效的指令会在加载时直接拒绝，不会静默忽略。

| 发布通道 | 版本 | 说明 |
| --- | --- | --- |
| 稳定版 | [`v0.2.6`](https://github.com/dorianverlaine/pingclair/releases/tag/v0.2.6) | 当前 0.2 维护版本。 |
| 预览版 | [`v0.3.0-alpha.8`](https://github.com/dorianverlaine/pingclair/releases/tag/v0.3.0-alpha.8) | 当前 0.3 功能集。Layer 4 UDP 转发已合入 `main`，将在下一个预览版发布。 |

Pingclair 仍处于 1.0 之前。升级前请先查看 [CHANGELOG.md](CHANGELOG.md) 和[项目状态](https://pingclair.com/project/status/)。

## ✨ 核心特性

| 类别 | 当前已提供 |
| --- | --- |
| **协议** | HTTP/1.1、HTTP/2 与 HTTP/3（QUIC，基于 quiche）、出站后量子 TLS、Unicode IDN 规范化（`xn--...`）。 |
| **自动 HTTPS 与 TLS** | ACME（支持自定义 `acme_ca`、`acme_ca_root`、`preferred_chains`）、内部 CA、手动证书、Caddy 三文件证书布局、`cert_export_dir` PEM 导出、mTLS，以及共享 TLS 存储后端（`file_system`、`s3`、`redis`）。 |
| **DNS-01 提供商** | 内置 `cloudflare`、`alidns`、`dnspod`、`route53`、`digitalocean`、`hetzner`、`desec`、`duckdns`、`rfc2136`（TSIG）及外部 `exec` 钩子。 |
| **反向代理** | 负载均衡、主动健康检查、重试、熔断、有界过载队列、覆盖 HTTP/1.1、HTTP/2 与 HTTP/3 的有界响应缓存（`cache`）、出站 HAProxy `proxy_protocol` `v1`/`v2`、流式 `replace` / `replace_status` 与 `forward_auth`。 |
| **静态文件与 FastCGI** | Range 与条件请求、gzip 与 Zstandard 压缩、`negotiate markdown`、命名只读文件系统（`fs` 支持 `local`、`s3`）与 `php_fastcgi`。 |
| **Layer 4（`layer4`）** | 原始 TCP 路由（TLS ClientHello SNI/ALPN、`remote_ip`、静态与动态 DNS 上游、入站与出站 `proxy_protocol` `v1`/`v2`），以及有界 UDP 数据包转发（`udp/` 监听器，位于 `main`），支持会话上限、空闲超时、`l4_*` 指标与流日志。 |
| **安全与访问控制** | 进程内 `jwt` 鉴权、`deny` 连接封禁、`access_control`、`trusted_proxies`（HTTP 与 Layer 4 均支持 `static` 和 `cloudflare`）、`geoip2` / `geoip2_vars`、`maxmind_geolocation` 以及默认敏感字段脱敏。 |
| **运维与可观测性** | fail-closed 热重载、systemd Socket 激活（`LISTEN_FDS`）零中断重启、Admin API（`/load`、`/config/`）、第三方 Caddyfile 诊断工具 `adapt --report`、Prometheus 指标（`caddy_*`、`l4_*`、`pingclair_*`）、JSON / `format transform` / `format filter` 访问日志，以及路由级 `trace`。 |

## 📦 安装

**Linux 安装脚本**（稳定版 `v0.2.6` / 预览版 `v0.3.0-alpha.8`）：

```bash
# Stable
curl -fsSL https://pingclair.com/install.sh | sudo bash

# Preview (0.3 line)
curl -fsSL https://releases.pingclair.com/pingclair/install.sh | sudo bash -s -- --prerelease
```

**预编译包**：每次 [GitHub release](https://github.com/dorianverlaine/pingclair/releases) 均提供 Linux（`x86_64`、`aarch64`）、macOS（`x86_64`、`aarch64`）与 FreeBSD（`x86_64`）归档包，附带 SHA-256 校验文件、Cosign 无密钥签名（`.pem`/`.sig`）与构建来源证明。Linux GNU 二进制基于 Ubuntu 24.04（glibc 2.39+）。

**容器镜像：**

```bash
docker run --rm ghcr.io/dorianverlaine/pingclair:latest version
```

生产环境请固定具体版本标签（构建自 [`deployment/Dockerfile`](deployment/Dockerfile)）。

**从源码构建**（需要 Rust `1.100.1`、C/C++ 工具链、CMake 和 Clang，用于编译 BoringSSL 与 bindgen）：

```bash
git clone https://github.com/dorianverlaine/pingclair.git
cd pingclair
cargo +1.100.1 install --locked --path pingclair
```

## 🚀 快速开始

创建 `Pingclairfile`：

```caddyfile
http://localhost:8080 {
    reverse_proxy localhost:3000
}
```

校验并启动（也可用 `pingclair adapt --config Pingclairfile --pretty` 查看编译后的 JSON，用 `pingclair adapt --report` 检查 Caddyfile 兼容性）：

```bash
pingclair validate Pingclairfile
pingclair run Pingclairfile
```

无需配置文件的临时命令：

```bash
pingclair file-server --listen :8080 --root .
pingclair reverse-proxy --from :8080 --to localhost:3000
```

无中断重载正在运行的 systemd 服务（启用 `pingclair.socket` 后可通过 `LISTEN_FDS` 实现零中断重启）：

```bash
sudo pingclair validate /etc/Pingclair/Pingclairfile
sudo pc service reload
```

### 自动 HTTPS 与反向代理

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

### Layer 4 TCP 与 UDP（`main`）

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

完整且经过编译测试的示例位于 [examples/](examples/)（`extensions.pingclair`、`layer4.pingclair`、`idn.pingclair`、`cloudflare.pingclair`、`security.pingclair`）。

## 🧭 刻意保留的边界

Pingclair 会在加载时明确拒绝不支持的选项，而不是静默忽略：

- **无动态插件加载器**：请通过核心指令、外部协议边界（`forward_auth`、`dns exec`、上游服务）或 Cargo 依赖扩展。
- **HTTP 路径不执行 Shell 命令**（`exec`、`supervisor`）、**不内置 WAF**（`coraza_waf`），也不**内嵌 PHP/Python 运行时**（请使用 `php_fastcgi` 或 `reverse_proxy`）。
- **不支持 `CONNECT` 正向代理**、**HTTP/2 Server Push** 和 **request trailers 转发**。

完整兼容性说明见[项目状态页面](https://pingclair.com/project/status/)。

## 📚 文档导航

| 主题 | 链接 |
| --- | --- |
| 安装与服务管理 | [pingclair.com/start/install](https://pingclair.com/start/install/) |
| 快速入门 | [pingclair.com/start/quickstart](https://pingclair.com/start/quickstart/) |
| HTTPS 与 ACME | [pingclair.com/start/https](https://pingclair.com/start/https/) |
| Pingclairfile 与指令 | [参考文档](https://pingclair.com/reference/directives/) · [CLI](https://pingclair.com/reference/command-line/) |
| DNS-01 提供商 | [docs/dns01-providers.md](docs/dns01-providers.md) |
| Layer 4 TCP 与 UDP | [指南](https://pingclair.com/guides/layer4/) · [设计边界](docs/guardrails/layer4.md) |
| 项目状态与基准测试 | [状态](https://pingclair.com/project/status/) · [基准测试](benchmarks/README.md) |
| 版本变更日志 | [CHANGELOG.md](CHANGELOG.md) |

## 🤝 参与贡献与许可证

提交 Pull Request 前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 和 [CLA](CLA.md)。缺陷与功能需求请提交至 [Issues](https://github.com/dorianverlaine/pingclair/issues)，安全问题请遵循 [SECURITY.md](.github/SECURITY.md)。

本项目基于 [Apache License 2.0](LICENSE) 开源。第三方声明见 [NOTICE](NOTICE)。
