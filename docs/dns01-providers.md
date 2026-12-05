# 📡 DNS-01 providers: AliDNS and DNSPod

This page documents the two Alibaba Cloud and Tencent Cloud providers that
answer the ACME DNS-01 challenge. It covers the credentials, the smallest
policy that works, the Pingclairfile syntax, wildcard certificates, renewal,
and the failure modes each API produces.

The generic DNS-01 behaviour — when the challenge is used, how propagation is
checked, and how certificates are stored and renewed — is unchanged. These
providers only publish and remove the TXT record; the ACME order, the storage
and the renewal daemon are the ones Pingclair already runs.

| Provider | Name in configuration | Credential pair |
| --- | --- | --- |
| Alibaba Cloud DNS | `alidns` | AccessKey ID and AccessKey secret |
| Tencent Cloud DNSPod | `dnspod` | SecretId and SecretKey |

## 🧭 Configuration surface

Every provider shares the same seven settings. They belong to the challenge
rather than to one vendor, so they are spelled the same way on all three
providers (Cloudflare included).

| Directive | Meaning | Default |
| --- | --- | --- |
| `dns <provider> <id> <secret>` | The provider and its credential pair. | none |
| `dns_zone <name>` | The zone to write into, instead of discovering it. | discover |
| `dns_request_timeout <duration>` | Deadline for one provider API request. | 30s |
| `dns_ttl <duration>` | TTL published on the TXT record. | 60s |
| `resolvers <address>...` | Resolvers used to check propagation. | none (no check) |
| `propagation_delay <duration>` | Flat wait before the first check. | 0s |
| `propagation_timeout <duration>` | How long to keep checking. | 120s |

📌 Each provider takes exactly the arguments in the table. A configuration that
names one with a credential missing, an extra word after it, or a blank
credential is refused when the document is loaded — by `pingclair validate`, by
the Admin `/load` endpoint, and at startup — rather than at the first
certificate order, minutes into a process that has already restarted. A blank
`dns_zone` and a zero `dns_request_timeout` are refused at the same point.

The provider can be named once globally alongside `acme_dns` and reused by
every automatic site:

```pingclair
{
    dns alidns AKIDEXAMPLE your-access-key-secret
    acme_dns
    tls_resolvers 1.1.1.1 8.8.8.8
}

example.com {
    respond "hello"
}
```

A site that needs a different provider or zone spells its own block, and the
site's settings win over the global ones:

```pingclair
example.com {
    tls {
        dns dnspod your-secret-id your-secret-key
        dns_zone example.com
        dns_request_timeout 20s
    }
    respond "hello"
}
```

📌 `dns_zone` is not required. Without it the provider asks the account which
zone holds the challenge name, and picks the longest suffix that ends on a
label boundary — so a delegated `api.example.com` wins over `example.com`.
Naming the zone skips that lookup.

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

### Troubleshooting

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

### Configuration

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

### Wildcard certificates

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

### Troubleshooting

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

- The credentials belong in `dns <provider> <id> <secret>`, which Pingclair
  stores as a secret: it is redacted in the Admin API, in diagnostics, and in
  every log line. Do not put them in a file that is committed to version
  control.
- Both providers wrap each credential in a type whose `Debug` prints
  `<redacted>`, so a later `#[derive(Debug)]` on a containing struct cannot
  leak it into a panic message.
- An empty or whitespace-only credential is refused when the configuration is
  loaded, not when the first certificate is ordered.
- The provider creates only TXT records, deletes only records carrying its own
  `pingclair-acme:<digest>` remark, and reuses a record only when the remark and
  the value both match.

## ⚠️ Known limitations

- **The ownership marker is a remark, not a separate object.** Somebody who
  edits the remark in the console makes the record unmanaged: the provider will
  not reuse it and will not delete it. Remove such a record by hand.
- **A process restart inside DNSPod's index window can create a duplicate.**
  It expires at the next cleanup, and it does not affect validation.
- **Internationalised names normalize at load time and match in A-label form.**
  ACME sends `xn--…` names, and each provider extracts the account's A-label
  (`PunyCode`/`Punycode`) field alongside ASCII `DomainName`/`Name`. Valid
  Unicode domain spellings in site addresses, `dns_challenge_override_domain`,
  and `dns_zone` normalize to lowercase ASCII A-labels during config loading;
  direct non-ASCII strings passed straight to the `pingclair-tls` Rust API
  without prior normalization are still refused with an A-label error.
- **The TTL floor is 600s**. Both providers publish 600 when a smaller value is
  configured, which is the free-tier minimum on both clouds, and log the value
  they used.
