# 📚 The example corpus

Every file here is a configuration this repository promises to understand. They
are documentation first — one topic per file, written the way a person would
write it — and a test corpus second, because that promise is only worth
something if a machine checks it.

## 🗂️ What the names mean

Every configuration here is a Pingclairfile: the upstream Caddyfile syntax,
plus the few words Pingclair adds for capabilities upstream has no word for.

| Path | What it shows |
| --- | --- |
| `Pingclairfile` | A deployment file: no extension, because that is the name `pingclair run` looks for in a working directory. |
| `Pingclairfile.example` | The starter configuration downloaded to `/etc/Pingclair/Pingclairfile.example` by `scripts/install.sh`. |
| `basic.pingclair` | The smallest useful site. |
| `reverse_proxy.pingclair` | A reverse proxy with upstream pools and `dns_refresh`. |
| `cloudflare.pingclair` | Dynamic `trusted_proxies cloudflare`, `CF-Connecting-IP`, and automated DNS-01 TLS (`dns cloudflare`). |
| `routing.pingclair` | Reusable `&(name)` / `invoke`, `map`, named `log` channels with `log_name` and `log_append`, `uri`, `try_files`, and `handle_errors` proxying. |
| `security.pingclair` | Global `deny`, `cors`, `access_control`, `rate_limit`, and `basic_auth`. |
| `full_featured.pingclair` | A comprehensive tour of directives; CI validates it after generating `/etc/pingclair/certs/example.com.{pem,key}`. |
| `idn.pingclair` | Unicode internationalized domain names across HTTP, TLS, access rules, and Layer 4. |
| `layer4.pingclair` | TCP routing by TLS ClientHello (`sni`, `alpn`), `remote_ip`, `dynamic a` upstreams, and session JSON logging. |
| `extensions.pingclair` | Pingclair extensions beside upstream Caddyfile grammar: `deny`, `limits`, `gzip_types`, `access_control`, per-proxy `cache`, and `negotiate markdown` (plus global `allow_empty` for intentionally idle processes). |
| `public/` | Static files the examples point at, fetched by `scripts/install.sh`. |

`.pingclair` is the extension a directory configuration is read from; a
`.caddyfile` file is read the same way, by the same parser.

## 🌍 GeoIP examples (`maxmind_geolocation`, `geoip2`, `geoip2_vars`)

Pingclair opens and verifies `.mmdb` databases during configuration compilation,
so a standalone `.pingclair` file referencing `/etc/pingclair/geoip/*.mmdb` is
refused in offline CI environments without local MaxMind files. Copy and adapt
the snippet below when `.mmdb` databases exist on your host:

```text
{
    geoip2 {
        databaseDirectory /etc/pingclair/geoip
        editionID GeoLite2-City GeoLite2-ASN
    }
}

https://geo.example.test:8443 {
    tls internal

    # Expose `{geoip2.country_iso_code}`, `{geoip2.city_name}`, `{geoip2.asn}`, ...
    geoip2_vars strict

    @blocked_regions {
        maxmind_geolocation {
            db_path /etc/pingclair/geoip/GeoLite2-Country.mmdb
            deny_countries XX YY
        }
    }
    respond @blocked_regions 403

    header X-Country "{geoip2.country_iso_code}"
    reverse_proxy 127.0.0.1:3000
}
```

## 🎯 The promise, and who keeps it

`pingclair-config/tests/documentation.rs` walks this directory and fails when:

- any example stops compiling (validation included);
- any example is not already formatted, so the corpus is also the style guide.

```bash
cargo +1.100.1 nextest run -p pingclair-config --test documentation
```

## ✍️ Adding an example

1. One topic per file, named after it: `layer4.pingclair`, `extensions.pingclair`.
2. Start with a comment saying what the file demonstrates, and what a reader
   should notice — an order, a default, a spelling that is easy to get wrong.
3. Prefer `tls internal` and high ports, so the file can be validated and run
   on a laptop without root and without certificates on disk.
4. Run `pingclair fmt --overwrite <file>`, then the test above. Comments are
   kept; only indentation and spacing change.
