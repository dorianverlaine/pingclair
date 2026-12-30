# 📡 DNS-01 providers

This page documents every DNS-01 driver built into Pingclair to prove control
of domains and wildcard certificates (`*.example.com`) via ACME TXT records.

The generic DNS-01 behaviour — when the challenge runs, how propagation is
polled, and how certificates are stored and renewed — is identical across all
drivers. Each provider only publishes and removes the challenge TXT record; the
ACME order, certificate storage, and renewal loop stay the same.

## 🧩 Built-in drivers

| Provider / driver | Name in configuration | Auth / parameters | Notes |
| --- | --- | --- | --- |
| Cloudflare | `cloudflare` | `<token>` or `{ api_token … }` | Prefix-zone API v4 |
| Alibaba Cloud DNS | `alidns` | `<access-key-id> <access-key-secret>` | RAM policy below; 600s min TTL |
| Tencent Cloud DNSPod | `dnspod` | `<secret-id> <secret-key>` | CAM policy below; 600s min TTL |
| Amazon Route 53 | `route53` | `<id> <secret>` or `{ access_key_id; secret_access_key; … }` | AWS SigV4; STS & `hosted_zone_id` |
| DigitalOcean | `digitalocean` | `<api-token>` or `{ api_token … }` | API v2; 30s min TTL |
| Hetzner Cloud DNS | `hetzner` | `<api-token>` or `{ api_token … }` | Cloud API `v1/zones`; 60s min TTL |
| deSEC | `desec` | `<token>` or `{ token … }` | `Token` header; respects zone `minimum_ttl` |
| DuckDNS | `duckdns` | `<api-token>` or `{ api_token … }` | Single TXT slot per `<subname>.duckdns.org` |
| RFC 2136 + TSIG | `rfc2136` | `{ server; key_name; key_alg; key; [transport] }` | BIND, Knot, PowerDNS, CoreDNS |
| External hook | `exec` | `<command>` + `{ cleanup …; env K V }` | Runs `acme.sh` / Certbot-style scripts |

## 🧭 Shared configuration surface

Every provider shares the same challenge-level settings under `tls` (or globally
with `dns` + `acme_dns`):

| Directive | Meaning | Default |
| --- | --- | --- |
| `dns <provider> …` | Provider name and positional or block settings. | none |
| `dns_zone <name>` | Restrict/override the zone to update instead of discovering it. | discover |
| `dns_request_timeout <duration>` | Deadline for one provider API or DNS UPDATE call. | 30s |
| `dns_ttl <duration>` | Requested TTL for the TXT record. | 60s |
| `resolvers <address>...` | Resolvers polled for propagation before asking the CA. | none (no poll) |
| `propagation_delay <duration>` | Flat wait before polling begins. | 0s |
| `propagation_timeout <duration>` | Maximum wait for TXT propagation. | 120s |

📌 Missing credentials, blank secrets, unknown block keys, control characters in
credentials, blank `dns_zone`, and zero `dns_request_timeout` are refused when
the configuration is loaded — by `pingclair validate`, by Admin `/load`, and at
startup — rather than at renewal time.

Any global `dns` + `acme_dns` block sets a default provider across automatic
HTTPS sites, while a per-site `tls { dns … }` block overrides it:

```pingclair
{
    dns route53 {
        access_key_id AKIAIOSFODNN7EXAMPLE
        secret_access_key wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
        region us-east-1
        hosted_zone_id Z123456ABCDEF
    }
    acme_dns
    tls_resolvers 1.1.1.1 8.8.8.8
}

example.com, *.example.com {
    respond "hello"
}
```

📌 Without `dns_zone`, API providers discover the account's zones and pick the
longest suffix ending on a label boundary (so a delegated `api.example.com` wins
over `example.com`), while `rfc2136` queries `SOA` labels longest-first.

## ☁️ Amazon Route 53 (`route53`)

Positional (`dns route53 <access-key-id> <secret-access-key>`) or block form:

```pingclair
example.com, *.example.com {
    tls {
        dns route53 {
            access_key_id AKIAIOSFODNN7EXAMPLE
            secret_access_key wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
            region us-east-1
            session_token your-optional-sts-token
            hosted_zone_id /hostedzone/Z123456ABCDEF
        }
    }
    respond "hello"
}
```

- `ListHostedZones` pagination skips `<PrivateZone>true</PrivateZone>` zones; set
  `hosted_zone_id` when multiple public zones share a name or to skip zone listing.
- Concurrent apex and wildcard challenges share a per-FQDN lock and perform
  `ListResourceRecordSets` + `ChangeResourceRecordSets` (`UPSERT` / `DELETE`),
  keeping sibling proofs and pre-existing foreign TXT records intact.

## 🌊 DigitalOcean, Hetzner, deSEC, and DuckDNS

- **DigitalOcean (`digitalocean`)**: `dns digitalocean <api-token>` (or block
  `{ api_token … }`, aliases `auth_token`, `token`). Creates individual TXT
  records (`30s` minimum TTL) under `/v2/domains/{zone}/records` and deletes each
  record by numeric id.
- **Hetzner Cloud DNS (`hetzner`)**: `dns hetzner <api-token>` (or block
  `{ api_token … }`). Uses Hetzner Cloud DNS `v1` RRset actions
  (`add_records` / `remove_records`, `60s` minimum TTL) and deletes the whole
  TXT RRset when cleaning the sole remaining record.
- **deSEC (`desec`)**: `dns desec <token>` (or block `{ token … }`, alias
  `api_token`). Uses `Authorization: Token` against `https://desec.io/api/v1/`,
  enforces each zone's `minimum_ttl` (default `3600s`), and manages TXT RRsets
  atomically.
- **DuckDNS (`duckdns`)**: `dns duckdns <api-token>` (or block `{ api_token … }`).
  Resolves `<subname>.duckdns.org` and updates `txt=<value>` / `&clear=true`
  with token redaction on every error path. Because DuckDNS hosts one TXT slot
  per subdomain, overlapping distinct challenges on the same `<subname>` fail
  explicitly; issue apex or single-name challenges sequentially when using DuckDNS.

## 🔁 Self-hosted RFC 2136 + TSIG (`rfc2136`)

```pingclair
example.com, *.example.com {
    tls {
        dns rfc2136 {
            server 192.0.2.10:53
            key_name pingclair-acme.example.com.
            key_alg hmac-sha256
            key c2VjcmV0LWtleS1mb3ItdGVzdGluZw==
            transport udp
        }
    }
    respond "hello"
}
```

- Supports `hmac-sha256`, `hmac-sha384`, and `hmac-sha512` (RFC 8945 TSIG) with
  fail-closed server TSIG verification (`QR=1` check, `TSigVerifier`, TSIG error
  inspection) and automatic TCP fallback when a UDP response sets `TC=1`
  (`transport tcp` skips UDP).
- Deletes exact RDATA (`DNSClass::NONE`, RFC 2136 §2.5.4) so concurrent apex,
  wildcard, and foreign TXT records are unaffected.

## 🛠️ External hook driver (`exec`)

```pingclair
example.com {
    tls {
        dns exec /usr/local/bin/dns-hook.sh {
            cleanup /usr/local/bin/dns-cleanup.sh
            env MY_API_TOKEN secret-token-value
        }
    }
    respond "hello"
}
```

- Runs directly via `execve` without a shell, using a cleared environment (12
  essential POSIX locale/path/TLS variables plus explicit `env` entries) so
  credentials never appear in process arguments (`ps`).
- Sets `PINGCLAIR_DNS01_ACTION` (`present` / `cleanup`), `PINGCLAIR_DNS01_FQDN`,
  `PINGCLAIR_DNS01_DOMAIN`, `PINGCLAIR_DNS01_VALUE`, `PINGCLAIR_DNS01_TTL`,
  `PINGCLAIR_DNS01_ZONE`, `CERTBOT_DOMAIN`, `CERTBOT_VALIDATION`, and
  `CERTBOT_AUTH_OUTPUT` (first non-empty stdout line captured during `present`).
- Rejects configured `env` names (matched ASCII case-insensitively) across the
  reserved challenge prefixes (`PINGCLAIR_DNS01_*`, `CERTBOT_*`), `PATH`,
  dynamic-linker controls (`LD_*`, `DYLD_*`, `GLIBC_TUNABLES`), shell, loader,
  resolver, and OpenSSL variables (`IFS`, `CDPATH`, `ENV`, `BASH_ENV`,
  `SHELLOPTS`, `BASHOPTS`, `PS4`, `ZDOTDIR`, `FPATH`, `GCONV_PATH`, `LOCPATH`,
  `NLSPATH`, `HOSTALIASES`, `RESOLV_HOST_CONF`, `OPENSSL_CONF`,
  `OPENSSL_MODULES`), and runtime-injection variables (`PERL5OPT`, `PERL5LIB`,
  `PERLLIB`, `PERL5DB`, `PERL5DB_THREADED`, `PYTHONSTARTUP`, `PYTHONPATH`,
  `PYTHONHOME`, `PYTHONUSERBASE`, `NODE_OPTIONS`, `NODE_PATH`, `RUBYOPT`,
  `RUBYLIB`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`,
  `GOFLAGS`). Inherit `PATH` from the parent service environment or invoke
  executables by absolute path in the hook command and scripts; `HOME`,
  `TMPDIR`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, and `XDG_CONFIG_HOME` remain
  allowed.

## 🟠 AliDNS (Alibaba Cloud DNS)

### Create a RAM user

Do not use the account's primary AccessKey. Create a RAM user that exists only
for Pingclair, and give it a policy that can do nothing but manage DNS records.

1. Open the RAM console, choose **Users**, then **Create User**.
2. Select **OpenAPI Access**, and create the user without console access.
3. Attach the custom policy below. Do not attach `AliyunDNSFullAccess`: it
   grants every DNS action in the account, including ones this provider never
   calls.
4. Create an AccessKey for that user and store it where Pingclair can read it.

The policy grants exactly the five calls the provider makes:

```json
{
  "Version": "1",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "alidns:DescribeDomains",
        "alidns:DescribeDomainRecords",
        "alidns:AddDomainRecord",
        "alidns:DeleteDomainRecord",
        "alidns:UpdateDomainRecordRemark"
      ],
      "Resource": "*"
    }
  ]
}
```

📌 `DescribeDomains` is authorised on all resources in Alibaba Cloud's model,
which is why the policy uses `*` rather than a domain ARN. The other four calls
are record operations inside domains the account already holds.

| Call | Why |
| --- | --- |
| `DescribeDomains` | Find the zone that holds the challenge name. |
| `DescribeDomainRecords` | Find the TXT record this challenge already created. |
| `AddDomainRecord` | Create the TXT record. |
| `UpdateDomainRecordRemark` | Mark the record as Pingclair's. |
| `DeleteDomainRecord` | Remove exactly the record it created. |

### Configuration

```pingclair
example.com {
    tls {
        dns alidns AKIDEXAMPLE your-access-key-secret
        propagation_delay 10s
        propagation_timeout 3m
    }
    respond "hello"
}
```

### Wildcard certificates

A wildcard order proves control of `*.example.com`, and its challenge record
lives at `_acme-challenge.example.com` — the same name the apex order uses.
The provider adds a second TXT record beside the first; it never replaces the
existing values. Just list both names:

```pingclair
example.com, *.example.com {
    tls {
        dns alidns AKIDEXAMPLE your-access-key-secret
    }
    respond "hello"
}
```

### TTL

Alibaba Cloud's free and personal editions accept a TTL of 600 seconds or more;
the enterprise editions accept 1 second or more. Pingclair publishes 600 when
the configured value is smaller, and logs the value it actually used:

```text
⏱️ AliDNS publishes the TXT record for _acme-challenge.example.com with a 600s TTL instead of 60s
```

That is the smallest value every edition accepts, so a configuration that works
on a trial account keeps working after an upgrade. The propagation check is
what decides when validation starts, not the TTL.

### Checking the record

`dig +short TXT _acme-challenge.example.com` returns the published value while
the challenge is in flight. In the Alibaba Cloud console the record carries a
remark of the form `pingclair-acme:<digest>`, which is how the provider
recognises a record it may reuse or delete. A record with the same TXT value but
no remark was written by somebody else and is never touched.

### AliDNS troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `SignatureDoesNotMatch` | The clock is more than 15 minutes off, or the secret is wrong. | Synchronise the clock; re-enter the AccessKey secret. |
| `InvalidAccessKeyId.NotFound` | The AccessKey was deleted or belongs to another account. | Create a new AccessKey for the RAM user. |
| `Forbidden.RAM` | The RAM policy is missing one of the five calls. | Attach the policy above, including `UpdateDomainRecordRemark`. |
| `DomainNotExists` or `no zone in the account covers` | The zone is not in this account, or `dns_zone` names the wrong zone. | Check the zone, or remove `dns_zone` so it is discovered. |
| `Throttling.User` | The account is calling the API too often. | Wait; renewal is sequential, so this usually means another tool shares the AccessKey. |
| `InvalidRecordId.NotFound` during cleanup | Somebody deleted the record first. | Nothing: cleanup treats it as already done. |

📌 Only `InvalidRecordId.NotFound` and `DomainNotExists` mean "the record is
already gone". A credential failure such as `InvalidAccessKeyId.NotFound` also
contains `NotFound`, and it is reported as a failed cleanup instead: the handle
is kept, so the record that is still published can be removed once the
credential works again.

The provider never prints the AccessKey, the secret, or the signed query string.
Error messages name the endpoint with the query removed, and the credential
type's `Debug` prints only `<redacted>`.

## 🔵 DNSPod (Tencent Cloud)

### Get the credential pair

1. Open the Tencent Cloud console, then **Access Management** → **API Keys**.
2. Create a key. The pair is the SecretId and the SecretKey; the SecretKey is
   shown once.
3. Create a sub-account (CAM user) for Pingclair and give it programmatic
   access with the policy below, rather than using the main account's key.

### CAM policy

```json
{
  "version": "2.0",
  "statement": [
    {
      "effect": "allow",
      "action": [
        "dnspod:DescribeDomainList",
        "dnspod:DescribeRecordList",
        "dnspod:CreateRecord",
        "dnspod:DeleteRecord"
      ],
      "resource": ["*"]
    }
  ]
}
```

📌 The policy deliberately omits `ModifyRecordRemark`. The ownership marker is
written by `CreateRecord` itself, in the same call that creates the record, so
there is no second call to authorise and no window in which a record exists
without its marker.

### DNSPod configuration

```pingclair
example.com {
    tls {
        dns dnspod your-secret-id your-secret-key
        propagation_delay 30s
        propagation_timeout 5m
    }
    respond "hello"
}
```

### DNSPod wildcard certificates

```pingclair
example.com, *.example.com {
    tls {
        dns dnspod your-secret-id your-secret-key
    }
    respond "hello"
}
```

The apex order and the wildcard order publish two different TXT values at
`_acme-challenge.example.com`. Each cleanup removes its own record by id, so
finishing one order never breaks the other.

### Renewal

Nothing to configure. Pingclair's renewal daemon uses the same challenge and
the same provider; the record is published, validated, removed, and the
certificate is written to the store exactly as with Cloudflare.

### Record propagation delay

DNSPod indexes a new record asynchronously. The official documentation says a
just-created record may not appear in a list query for up to about thirty
seconds. Two behaviours follow, and both are handled:

- The provider remembers the record it created, so a redeployed challenge
  returns the same handle instead of creating a duplicate while the index
  catches up. That memory is per process: a restart inside the window can
  create a second record, which is harmless for validation (RFC 8555 §8.4
  accepts any matching TXT value) and is removed by the handle that owns it.
- Propagation is checked by `resolvers` and `propagation_timeout`, not by the
  create call. An empty `resolvers` list means the flat `propagation_delay` is
  the whole guarantee.

### DNSPod troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `AuthFailure.SignatureFailure` | The clock is more than five minutes off, or the SecretKey is wrong. | Synchronise the clock; re-enter the pair. |
| `AuthFailure.SecretIdNotFound` | The SecretId was deleted or belongs to another account. | Create a new key under the account that owns the zone. |
| `UnauthorizedOperation` | The CAM policy is missing one of the four calls. | Attach the policy above. |
| `InvalidParameter.DomainInvalid` | The zone is not in this account, or `dns_zone` names the wrong zone. | Check the zone, or remove `dns_zone` so it is discovered. |
| `RequestLimitExceeded` | The API rate limit was reached. | Wait; renewal is sequential, so this usually means another tool shares the key. |
| `InvalidParameter.RecordIdNotExist` during cleanup | Somebody deleted the record first. | Nothing: cleanup treats it as already done. |

📌 Only `InvalidParameter.RecordIdNotExist` and
`ResourceNotFound.NoDataOfRecord` mean "the record is already gone". A
credential failure such as `AuthFailure.SecretIdNotFound` also contains
`NotFound`, and it is reported as a failed cleanup instead: the handle is kept,
so the record that is still published can be removed once the credential works
again.

## 🔐 Security notes

- Credentials in `dns <provider> …` (positional arguments, block `settings`, and
  `env` entries) are stored as redacted secrets across Admin `/config`,
  diagnostics, and logs, and are masked from `Debug` output with `<redacted>`.
- Empty, whitespace-only, or control-character credentials and `[redacted]`
  Admin placeholders are refused when the configuration is loaded.
- Providers fail closed on API or update errors rather than silently falling back
  to HTTP-01.

## ⚠️ Known limitations

- **DuckDNS allows one TXT string per subdomain.** Do not run concurrent
  distinct challenge orders for the same `<subname>.duckdns.org` root.
- **AliDNS/DNSPod remark ownership.** Editing the `pingclair-acme:<digest>`
  remark in the provider console leaves the TXT record unmanaged so Pingclair
  will never delete someone else's record.
- **Internationalised names normalize at load time and match in A-label form.**
  ACME sends `xn--…` names; valid Unicode spellings in Pingclairfile or Admin
  JSON normalize to lowercase ASCII A-labels during config loading, while raw
  non-ASCII strings passed straight to the `pingclair-tls` Rust API are refused.
- **Provider TTL floors.** AliDNS/DNSPod clamp TTL below `600s` to `600s`,
  DigitalOcean clamps below `30s` to `30s`, Hetzner clamps below `60s` to `60s`,
  and deSEC honours each domain's `minimum_ttl` (default `3600s`).
