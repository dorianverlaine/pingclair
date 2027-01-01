<div align="center">

<a href="https://pingclair.com"><img src="assets/logo.png" alt="Pingclair" width="460"></a>

**基於 Cloudflare Pingora、BoringSSL 與 quiche 的高速 Rust 網頁伺服器與反向代理。**

[![Documentation](https://img.shields.io/badge/docs-pingclair.com-blue.svg)](https://pingclair.com)
[![Release](https://img.shields.io/github/v/release/dorianverlaine/pingclair?include_prereleases)](https://github.com/dorianverlaine/pingclair/releases)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

[English](README.md) · 繁體中文 · [简体中文](README.zh-Hans.md)

</div>

---

## 📖 專案簡介

Pingclair 用同一份設定檔 **Pingclairfile**（`Pingclairfile` / `*.pingclair`）提供靜態檔案服務、HTTP 與 Layer 4 轉送，以及自動化 TLS。語法沿用 Caddyfile 的有限子集（Caddy 沒有對應概念的選項則採用 nginx 命名），並採 **fail-closed** 原則：不支援或無效的指令會在載入時明確拒絕，不會靜默忽略。

| 頻道 | 版本 | 說明 |
| --- | --- | --- |
| 穩定版 | [`v0.2.6`](https://github.com/dorianverlaine/pingclair/releases/tag/v0.2.6) | 目前 0.2 維護版本。 |
| 預覽版 | [`v0.3.0-alpha.8`](https://github.com/dorianverlaine/pingclair/releases/tag/v0.3.0-alpha.8) | 目前 0.3 功能集。Layer 4 UDP 轉送已合併至 `main`，將於下一個預覽版釋出。 |

Pingclair 仍處於 1.0 之前的階段。升級前請先閱讀 [CHANGELOG.md](CHANGELOG.md) 與[專案狀態](https://pingclair.com/project/status/)。

## ✨ 核心功能

| 類別 | 目前已提供 |
| --- | --- |
| **協定** | HTTP/1.1、HTTP/2 與 HTTP/3（QUIC，由 quiche 提供）、出站後量子 TLS、Unicode IDN 正規化（`xn--...`）。 |
| **自動 HTTPS 與 TLS** | ACME（支援自訂 `acme_ca`、`acme_ca_root`、`preferred_chains`）、內部 CA、手動憑證、Caddy 三檔憑證版面、`cert_export_dir` PEM 匯出、mTLS，以及共用 TLS 儲存後端（`file_system`、`s3`、`redis`）。 |
| **DNS-01 供應商** | 內建 `cloudflare`、`alidns`、`dnspod`、`route53`、`digitalocean`、`hetzner`、`desec`、`duckdns`、`rfc2136`（TSIG）與外部 `exec` 勾點。 |
| **反向代理** | 負載平衡、主動健康檢查、重試、熔斷、有界過載佇列、涵蓋 HTTP/1.1、HTTP/2 與 HTTP/3 的有界回應快取（`cache`）、出站 HAProxy `proxy_protocol` `v1`/`v2`、串流 `replace` / `replace_status` 與 `forward_auth`。 |
| **靜態檔案與 FastCGI** | Range 與條件請求、gzip 與 Zstandard 壓縮、`negotiate markdown`、具名唯讀檔案系統（`fs` 支援 `local`、`s3`）與 `php_fastcgi`。 |
| **Layer 4（`layer4`）** | 原始 TCP 路由（TLS ClientHello SNI/ALPN、`remote_ip`、靜態與動態 DNS 上游、入站與出站 `proxy_protocol` `v1`/`v2`），以及有界 UDP 資料包轉送（`udp/` 監聽器，位於 `main`），具備工作階段上限、閒置逾時、`l4_*` 指標與串流日誌。 |
| **安全性與存取控制** | 行程內 `jwt` 驗證、`deny` 連線封鎖、`access_control`、`trusted_proxies`（HTTP 與 Layer 4 均支援 `static` 與 `cloudflare`）、`geoip2` / `geoip2_vars`、`maxmind_geolocation`，以及預設敏感欄位遮罩。 |
| **維運與觀測** | fail-closed 熱重新載入、systemd Socket 啟用（`LISTEN_FDS`）零中斷重啟、Admin API（`/load`、`/config/`）、第三方 Caddyfile 診斷工具 `adapt --report`、Prometheus 指標（`caddy_*`、`l4_*`、`pingclair_*`）、JSON / `format transform` / `format filter` 存取日誌，以及路由層級 `trace`。 |

## 📦 安裝

**Linux 安裝腳本**（穩定版 `v0.2.6` / 預覽版 `v0.3.0-alpha.8`）：

```bash
# Stable
curl -fsSL https://pingclair.com/install.sh | sudo bash

# Preview (0.3 line)
curl -fsSL https://releases.pingclair.com/pingclair/install.sh | sudo bash -s -- --prerelease
```

**預先編譯封裝檔**：每次 [GitHub release](https://github.com/dorianverlaine/pingclair/releases) 均提供 Linux（`x86_64`、`aarch64`）、macOS（`x86_64`、`aarch64`）與 FreeBSD（`x86_64`）壓縮檔，並隨附 SHA-256 校驗檔、Cosign 無金鑰簽章（`.pem`/`.sig`）與建置來源證明。Linux GNU 執行檔目標為 Ubuntu 24.04（glibc 2.39+）。

**容器映像檔：**

```bash
docker run --rm ghcr.io/dorianverlaine/pingclair:latest version
```

正式環境請固定版本標籤（建置自 [`deployment/Dockerfile`](deployment/Dockerfile)）。

**從原始碼建置**（需要 Rust `1.100.1`、C/C++ 工具鏈、CMake 與 Clang，用於建置 BoringSSL 與 bindgen）：

```bash
git clone https://github.com/dorianverlaine/pingclair.git
cd pingclair
cargo +1.100.1 install --locked --path pingclair
```

## 🚀 快速開始

建立 `Pingclairfile`：

```caddyfile
http://localhost:8080 {
    reverse_proxy localhost:3000
}
```

驗證並啟動（也可執行 `pingclair adapt --config Pingclairfile --pretty` 檢視編譯後的 JSON，或用 `pingclair adapt --report` 檢查 Caddyfile 相容性）：

```bash
pingclair validate Pingclairfile
pingclair run Pingclairfile
```

臨時使用不需設定檔的指令：

```bash
pingclair file-server --listen :8080 --root .
pingclair reverse-proxy --from :8080 --to localhost:3000
```

重新載入執行中的 systemd 服務而不中斷連線（啟用 `pingclair.socket` 時可透過 `LISTEN_FDS` 達成零中斷重啟）：

```bash
sudo pingclair validate /etc/Pingclair/Pingclairfile
sudo pc service reload
```

### 自動 HTTPS 與反向代理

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

### Layer 4 TCP 與 UDP（`main`）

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

完整且通過編譯測試的範例位於 [examples/](examples/)（`extensions.pingclair`、`layer4.pingclair`、`idn.pingclair`、`cloudflare.pingclair`、`security.pingclair`）。

## 🧭 刻意保留的邊界

Pingclair 會在載入時明確拒絕不支援的選項，而非靜默忽略：

- **不提供動態外掛載入器**：請透過核心指令、外部協定邊界（`forward_auth`、`dns exec`、上游服務）或 Cargo 相依性擴充。
- **HTTP 路徑不執行 Shell 指令**（`exec`、`supervisor`）、**不內建 WAF**（`coraza_waf`），也**不內嵌 PHP/Python 執行期**（請改用 `php_fastcgi` 或 `reverse_proxy`）。
- **不支援 `CONNECT` 正向代理**、**HTTP/2 Server Push** 與 **request trailers 轉送**。

完整相容性說明請見[專案狀態頁面](https://pingclair.com/project/status/)。

## 📚 文件索引

| 主題 | 連結 |
| --- | --- |
| 安裝與服務管理 | [pingclair.com/start/install](https://pingclair.com/start/install/) |
| 快速入門 | [pingclair.com/start/quickstart](https://pingclair.com/start/quickstart/) |
| HTTPS 與 ACME | [pingclair.com/start/https](https://pingclair.com/start/https/) |
| Pingclairfile 與指令 | [參考文件](https://pingclair.com/reference/directives/) · [CLI](https://pingclair.com/reference/command-line/) |
| DNS-01 供應商 | [docs/dns01-providers.md](docs/dns01-providers.md) |
| Layer 4 TCP 與 UDP | [指南](https://pingclair.com/guides/layer4/) · [設計邊界](docs/guardrails/layer4.md) |
| 專案狀態與效能基準 | [狀態](https://pingclair.com/project/status/) · [基準測試](benchmarks/README.md) |
| 版本變更紀錄 | [CHANGELOG.md](CHANGELOG.md) |

## 🤝 參與貢獻與授權條款

發送 Pull Request 前請閱讀 [CONTRIBUTING.md](CONTRIBUTING.md) 與 [CLA](CLA.md)。錯誤回報與功能需求請至 [Issues](https://github.com/dorianverlaine/pingclair/issues)，安全性問題請遵循 [SECURITY.md](.github/SECURITY.md)。

本專案採用 [Apache License 2.0](LICENSE) 授權。第三方聲明詳見 [NOTICE](NOTICE)。
