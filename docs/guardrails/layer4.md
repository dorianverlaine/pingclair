# 🔌 Layer 4 implementation boundaries

The 0.3 line on `main` routes raw TCP using complete TLS ClientHello metadata
and peer addresses. TLS remains end to end. Issue #183 provides background.
The reference readings behind these semantics — what was read, at which
revision, and which divergences we keep on purpose — are recorded in the
engineering memory repository (`features/layer4-tcp-routing.md` and
`research/server-reference-readings-2026-10.md`); this file describes what the
build does.

## 🧭 Ownership

- `pingclair-core::config` owns the shared, strict declaration schema.
- `pingclair-config` owns syntax conversion and common validation.
- L4 transport belongs in a separate `pingclair-l4` crate, without an HTTP
  proxy dependency. Precompute routes and peer networks when provisioning.
- Keep one immutable snapshot per connection. The top-level `pingclair` runtime
  owns prebound TCP listeners registered as Pingora services, effective HTTP/Admin overlap checks, route
  publication and shutdown drain. Blocked peers are refused before preread.
- Route reloads affect new connections; listener topology or limits require
  restart. Failed preparation publishes nothing. Static upstream names resolve
  at load/reload, without periodic DNS refresh. Active background health checks
  are opt-in per TCP upstream pool (`health_check { … }`).
- Extract shared runtime infrastructure only when a concrete consumer needs it.
  `pingclair-runtime::trusted_proxy::TrustedProxySnapshot` owns the shared
  lock-free CIDR snapshot type consumed by both HTTP and Layer 4 through
  `TrustedProxyManager` and wired into L4 via
  `PreparedListener::prepare_with_dns_and_trusted_proxies`.

## 🔬 What the semantics rest on

- **A preread timeout is not a fallback trigger.** It finalizes the preread
  phase with a status that does not advance it; only a complete classification
  moves on. Configuration that expects the fallback route after a stalled
  ClientHello is wrong.
- **A parse failure is not one thing.** Some malformed inputs are declined by
  the classifier without the connection being treated as hostile; keep the
  distinction explicit when defining and testing the classifier outcomes.
- **Buffer units are binary**, and a bare integer duration is seconds; zero is
  legal and month/year units are not.
- **An idle timeout bounds inactivity, not a session's total lifetime.** Relay
  EOF handling drains buffered bytes before finalization or half-close.

## 🔌 Minimal TCP configuration

```caddyfile
{
    layer4 {
        :9443 {
            @secure tls sni example.test
            route @secure {
                proxy 127.0.0.1:8443
            }
            route {
                proxy 127.0.0.1:8080
            }
        }
    }
}
```

Matchers within a set use AND; values within a field and alternative matcher
sets use OR. Routes use declaration order. SNI is an exact DNS name (Unicode
IDNs normalize to lowercase ASCII A-labels at load time) compared without case;
ALPN identifiers are case-sensitive. No match closes the stream. Non-TLS input
may use the unconditional final route. A listener with no TLS matcher connects
without preread, including server-first protocols.

Defaults are `preread_timeout 30s`, `preread_buffer_size 16k`,
`proxy_connect_timeout 60s`, `proxy_timeout 600s`, `proxy_buffer_size 16k`,
and `proxy_half_close off`. Two buffers bound forwarding memory; the preread
prefix may retain its configured capacity. Global HTTP listener options do not
configure these raw TCP services. Inbound HAProxy PROXY protocol `v1`/`v2`
headers are supported per listener through
`:port proxy_protocol { trusted_proxies <ip|cidr|private_ranges>... }`,
`:port proxy_protocol { trusted_proxies cloudflare [{ interval <d>; timeout <d> }] }`,
or `proxy_protocol { allow <ip|cidr|private_ranges>...; timeout 5s; fallback_policy require }`
(default timeout `5s`). In JSON, `Layer4ProxyProtocol.trusted_proxy_sources`
stores the tagged dynamic source list alongside backward-compatible
`trusted_proxies`. Global HTTP `trusted_proxies` and dynamic sources are never
inherited by Layer 4 listeners; identical `cloudflare` schedules across HTTP
and L4 share one deduplicated `ArcSwap` feed via `TrustedProxyManager`, and an
empty initial snapshot fails closed until refresh succeeds. Untrusted transport
peers are refused before acquiring
`max_connections` permits or spawning session tasks, and inbound PROXY headers
are consumed before TLS ClientHello preread and excluded from `bytes_received`
and `l4_bytes_total`. Outbound `proxy_protocol v1|v2` is supported on static
`proxy { upstream <addr> }`, `proxy <addr> { proxy_protocol v1|v2 }`, and
`proxy { dynamic a { … } }` routes; proxy-generated PROXY headers are excluded
from `l4_bytes_total` and `upstream_bytes_sent`. Multi-upstream TCP pools
(`proxy { lb_policy round_robin|least_conn|ip_hash|random; upstream <addr>
[weight <n>] [max_connections <n>] }`, or block form) support weighted
selection (`weight` 1..=10000), per-member `max_connections` (1..=4096) with
RAII release, and bounded connect-only failover across up to four distinct
members without replaying post-connect data. `upstreams` and non-default
`lb_policy` are refused on UDP listeners and dynamic routes. Active background
health checks (`health_check { interval <d>; timeout <d>; rise <n>; fall <n>;
http_path <path>; http_host <host>; http_status <code>; http_body <substr>;
terminate_on_unhealthy }`) run inside a process-owned `HealthRuntime` alongside
`DnsRuntime` with a global limit of 32 concurrent probes across active and
retiring generations. Default probes dial TCP within `timeout` (100 ms up to
`interval`; `interval` 500 ms..=3600 s; `rise`/`fall` 1..=100); HTTP/1.1 probes
enforce a strict 64 KiB response ceiling and reject control characters or
whitespace in `http_path`/`http_host`. Single `upstream <addr>` entries with
`health_check` promote into a one-member pool in the adapter; JSON loads reject
`health_check` on UDP listeners, dynamic routes, and non-pool routes. Optional
`terminate_on_unhealthy` signals established session guards to abort `relay`
when a member transitions healthy→unhealthy while finalizing session metrics
and access logs. Opt-in Linux
transparent source-IP binding (`proxy_bind transparent` inside `proxy { … }`,
JSON `transparent: true`) binds the effective client IP via `IP_TRANSPARENT` /
`IPV6_TRANSPARENT` (with `IP_BIND_ADDRESS_NO_PORT` on IPv4), refuses UDP
listeners and cross-family binds, fails closed on non-Linux platforms in
common validation, and probes kernel privilege (`CAP_NET_ADMIN` /
`CAP_NET_RAW`) during preparation before publishing a listener or reload.
Operators must configure Linux policy routing (`ip rule` / `ip route local`)
so return traffic from the upstream traverses the proxy host. When inbound
`proxy_protocol` is enabled, transparent binding uses the trusted
PROXY-asserted client IP. TLS termination and wildcard SNI remain outside this
subset. UDP relay is described below.

## 🌐 Explicit dynamic DNS sources

A TCP `proxy` names exactly one source: a static address, or a `dynamic a`
block that resolves a name in the background:

```caddyfile
{
    layer4 {
        :9443 {
            @local tls sni local.example.test
            route @local {
                proxy 127.0.0.1:8443
            }
            route {
                proxy {
                    dynamic a {
                        name backend.example.test
                        port 443
                        versions ip
                        valid 30s
                        stale 60s
                    }
                }
            }
        }
    }
}
```

The source requires a fixed DNS name (ASCII or Unicode IDN, normalized to
lowercase A-label at load time) and nonzero port. `versions` accepts
`ipv4`, `ipv6` or `ip` (both, the default).
Omitting `valid` preserves the minimum answer and CNAME TTL, including zero.
An explicit positive `valid` overrides freshness. `stale` adds at most 300 seconds
to that freshness deadline and defaults to 60 seconds; transient errors cannot
move either deadline. Empty answers, NXDOMAIN, oversized answers and forbidden
destinations revoke the whole pool. DNS unavailability refuses new connections
to that route without delaying startup or affecting other routes and live tunnels.

Optional `resolvers` accepts one through four numeric IP or IP:port endpoints
(port 53 when omitted); otherwise the operating system resolver configuration
is used without a public fallback.
DNS jobs bypass search domains and caches. Up to 256 distinct complete source
policies share one coordinator, with at most eight jobs across active and retired
generations, one job per pool and at least one second between starts. A job has
one five-second deadline, at most eight CNAME hops and 64 unique addresses.
Transient errors back off with bounded jitter. Truncated UDP replies use TCP.

By default, only public destinations are allowed. A nonempty
`allow_ip 10.0.0.0/8` explicitly permits listed non-public ranges. Loopback and link-local access require CIDRs confined
to those classes; a broad CIDR cannot grant them incidentally. Unspecified,
multicast and known local HTTP, L4 or Admin destinations remain forbidden.
Wildcard listener policy includes local interface addresses enumerated during
preparation. Address policy rejects the entire answer if any address is forbidden.
Changing resolver, lifetime, family or destination policy cannot reuse an old
snapshot. Failed reload preparation leaves the published configuration intact.

L4 sources support A/AAAA only. HTTP `refresh`, `grace`, `dial_timeout` and SRV
options are refused here; `proxy_connect_timeout` owns the dial budget.


## 📊 Connection observability

The shared `pingclair-runtime` registry and access-log writer serve both HTTP
and TCP. L4 owns its counters and session outcomes; it never imports the HTTP
proxy. Metric handles and logging policy are prepared before accepting traffic.
The forwarding loop neither builds labels nor formats logs. Disabling logs
removes their per-I/O byte accounting through compile-time specialization;
disabling both logs and metrics also skips observation clock reads. Route-only
reloads reuse unchanged loggers, including their writer and sampling window.

```caddyfile
{
    auto_https off
    metrics
    layer4 {
        :9443 {
            log {
                output file ./l4-access.log
                format json
            }
            route {
                proxy 127.0.0.1:8443
            }
        }
    }
}
http://127.0.0.1:9090 {
    metrics /metrics
}
```

`metrics` uses the existing collection switch and scrape endpoint. Each
connection captures that switch at admission, so an existing connection can
finish its accounting after collection is disabled by reload. No client IP,
SNI, ALPN or resolved upstream address becomes a metric label. Listener labels
are normalized configured addresses; route labels are one-based declaration
ordinals, with `none` before selection. Counters are process-lifetime history,
so changing what a route ordinal means does not reset its accumulated values.

| Metric | Additional labels | Meaning |
| --- | --- | --- |
| `l4_connections_total` | `route`, `outcome` | Sessions that have ended, including cancellation |
| `l4_active_connections` | None | Accepted sessions still in progress |
| `l4_bytes_total` | `direction` | Successful destination writes, visible before EOF |
| `l4_connection_duration_seconds` | None | Session lifetime histogram, including preread and connect |
| `l4_preread_failures_total` | `reason` | Timeout, overflow, I/O error, declined TLS-shaped input, or inbound PROXY protocol failure |
| `l4_upstream_connect_failures_total` | `reason` | Failed session dials, classified as timeout or I/O error |
| `l4_upstream_connect_attempts_total` | `route` | Address attempts started by static or dynamic routes, including fallback |
| `l4_dns_refreshes_total` | `route`, `reason` | Completed or retired DNS jobs observed by that route |
| `l4_dns_pool_available` | `route` | A usable DNS snapshot exists before its hard deadline |
| `l4_upstream_health` | `route`, `member` | Current health state (`1` healthy, `0` unhealthy or retired) by 1-based ordinal |
| `l4_health_probes_total` | `route`, `member`, `outcome` | Completed active probes (`ok`, `timeout`, `io_error`, `status_mismatch`, `body_mismatch`) |

Every family also has a `listener` label. Byte directions are
`client_to_upstream` and `upstream_to_client`; replayed preread bytes count once,
when written upstream. `declined_tls` is a diagnostic, not necessarily a rejected
connection: unsupported or malformed TLS-shaped input may still use a non-TLS
route. It does not claim that every declined input is malformed.

Health-check gauges reset to zero when a generation retires on reload or when
shutdown begins; failed reload drafts never mutate published gauges. Health
metric `member` labels use one-based declaration ordinals, never upstream IP
addresses, ports, or hostnames.

DNS refresh reasons are `available`, `empty`, `nxdomain`, `transient`, `timeout`,
`invalid` and `cancelled`. Identical full source policies may share a DNS job;
each configured route observes its result. `available` means a valid answer was
published, while a transient failure may leave a stale snapshot usable. The
availability gauge expires without client traffic and becomes zero when its
source is removed or shutdown begins. Preparing a failed reload cannot clear
the published gauge. DNS names, resolved addresses and generations are never
labels. Counters follow the collection switch; availability represents current
published state. Removed route series remain at zero availability, with their
process-lifetime counter history preserved.

Access logging is off unless the listener declares `log`. Bare `log` uses text
on stdout; a block uses the existing output, format, field deletion, sampling
and rotation syntax. This alpha supports one unnamed logger per L4 listener;
named global channel references are rejected. The namespace is
`layer4.log.access`. HTTP headers, hostname selection, negotiated TLS fields and
levels other than `info` are rejected by common validation, including JSON loads.
Changing a logger affects new sessions; established sessions retain the old one.
A configured destination that cannot be opened rejects startup or reload.

JSON records contain `ts` (session start), `protocol`, `listener`, `remote_addr`,
`remote_port`, `route` when selected, `outcome`, `status`, `bytes_received`,
`bytes_sent`, `session_time`, `upstream_bytes_received` and `upstream_bytes_sent`.
A successful dial also provides `upstream_addr` and `upstream_connect_time`.
Durations use seconds. Received and sent byte fields describe actual successful
socket I/O, so bytes read but never forwarded can differ. Text uses the same
fields as escaped key/value pairs. Neither format records payloads or TLS names.
Sampling and a full queue may drop records; the shared
`pingclair_access_log_dropped_total` counts queue drops.

Status describes the session, not an HTTP response on the TCP wire: `403` is a
blocked peer, `400` is preread overflow or an invalid/timed-out inbound PROXY
protocol header (`proxy_protocol_error` / `proxy_protocol_timeout`), `502` is no
selected/reachable upstream, and `500` is cancellation or an internal allocation
failure. Normal completion, client EOF/I/O termination and idle/preread timeout
use `200`; the explicit `outcome` distinguishes them. The reading that fixed
these meanings is recorded in the memory repository.

## 🚦 Connection admission

`max_connections` accepts an integer from 1 through 4096 and defaults to 1024
per listener. A shared process ceiling of 4096 also applies. Both quotas cover
preread, upstream dialing and forwarding, and persist across route reloads.
Changing a listener quota requires restart. Excess accepted sockets close before
spawning a session task or allocating preread buffers; no permit wait queue exists.
The kernel accept backlog remains governed by the operating system.

L4 owns its TCP accept loop inside a Pingora service because Pingora 0.9.1
`services::listening::Service::run_endpoint` spawns before calling `ServerApp`.
Checking admission only in that callback would leave task creation unbounded.
Accept errors back off for one second, interruptible by shutdown. Accepted work
enters the shared drain counter before spawning; cancellation drops both permits.

`l4_admission_rejections_total{listener}` counts refusals when metrics are enabled.
These pre-session refusals do not produce access-log records or completed-session
metrics. Limits are session counts, not socket counts: an established tunnel uses
a downstream and an upstream socket. Deployment limits must fit the host's memory
and file descriptor budget; the defaults do not establish measured capacity.

## 🔁 Static address pools

A hostname still resolves at load or reload. Its compiled pool deduplicates and
sorts at most 64 addresses; an empty or larger pool rejects preparation. Each new
connection rotates its starting address using one atomic increment. A literal or
single-address pool bypasses that increment and keeps the configured total timeout.

For multiple addresses, each attempt has at most two seconds, bounded by the
remaining `proxy_connect_timeout` budget. A session tries at most four distinct
addresses from its pool. Refused connections, network failures and timeouts may
advance to the next address; local resource errors and unclassified failures stop
immediately. A zero total budget refuses the dial without opening an upstream socket.
These fixed alpha limits bound work; they are not unlimited retry defaults.
Local descriptor, memory/buffer and unavailable-address failures also produce
a process-wide warning at most once per 30 seconds. The warning uses a fixed
reason and OS error number, without a destination-derived metric label.

Selection returns once TCP connects. Even a server-first protocol or an immediate
post-connect reset cannot trigger replay to another peer. There is no passive
quarantine and no per-I/O selection work in the relay; opt-in active health
probing is scoped to `upstreams` pools via `health_check`.

## 🌐 DNS dependency verification

The dynamic-upstream design requires asynchronous, cancelable DNS work before
new syntax can be exposed. Controlled wire tests in
`pingclair-l4/tests/resolver_contract.rs` exercise Hickory 0.26.3 without public
DNS, HTTP proxies, or the host's search domains.

The 2026-10-09 checks establish that `TokioResolver::lookup` preserves CNAME
records and their minimum TTL when `preserve_intermediates` is enabled, keeps
TTL zero, and makes fresh queries with `cache_size = 0`. `Ipv4Only` and
`Ipv6Only` issue only their selected family. Negative answers are distinguishable
from SERVFAIL, and a truncated UDP reply retries over TCP on the configured port.

Cancellation drops both the query and its scoped resolver. The TCP peer sees
EOF, and the runtime returns to its previous background-task count. Keeping a
resolver alive beyond a canceled job is outside that test's guarantee; scope
resolver ownership to the bounded job when using this evidence.

These dependency checks establish resolver behavior. Separate pool tests cover
address policy, deadlines, scheduler bounds and cancellation. Real-binary tests
in `pingclair/tests/integration/layer4_dynamic.rs` cover both DSLs, address updates,
reload, stale expiry, local route availability and TCP socket cleanup. They do
not establish Linux resource capacity. Static upstreams still resolve only at
load or reload.

## 🌐 Dynamic pool ownership

Dynamic preparation uses `DnsPreparation` and `PreparedListener::prepare_with_dns`.
It must receive every known local HTTP, TCP and Admin destination, including local
addresses covered by wildcard listeners. Failed preparation activates no work.
Publish the complete draft through the process-owned `DnsRuntime`; run its single
coordinator with the executable's shutdown future.

DNS jobs use Hickory's raw query interface so CNAME traversal has an explicit
eight-hop ceiling and A/AAAA share one five-second deadline. The task scope joins
transport workers before a normal or retired job releases its slot; dropping an
outer future still aborts that scope. Removed pools are revoked and canceled at
publication, with their draining jobs included in the eight-job process limit.

Address policy and deadlines apply before publication and every dial attempt.
Transient failures cannot extend the hard deadline; authoritative negatives and
invalid updates revoke the whole pool. Relay retains session logging and metrics
policy, but releases routing generations, pools and address snapshots after dial.

## 📨 UDP relay (#417)

A `udp/` listener (`Layer4Server.network = udp`) is served by `pingclair-l4/src/udp.rs`, not by the TCP
session path; the two share only `Matcher`, `Upstream`, `Metrics`, `Observation` and the process-wide
session semaphore in `Runtime`.

- **Bounded by construction.** `max_connections` caps the per-listener session table, a UDP-only
  `MAX_UDP_SESSIONS` (4096) semaphore (created in `register`, separate from the TCP one) caps the process,
  each session owns one `proxy_buffer_size + 1` byte reply buffer (the extra byte detects truncation), and
  no datagram is queued: upstream sends bypass Tokio's cached readiness via nonblocking `send(2)` on Unix
  (zero extra fds per session), and replies use a cloned nonblocking `std::net::UdpSocket` (one extra fd
  per listener) so concurrent session tasks never contend on Tokio's single writer waker. Full sockets drop
  datagrams immediately.
- **Table entries leave through a drop guard** (`Registered`), so an aborted or panicking session task
  cannot strand a slot.
- **Routes are read only at admission.** Established sessions keep the policy (metrics, logger, idle, limit)
  and their upstream socket; a reload affects new sessions. Listener address and limits are restart-only,
  and `ensure_hot_compatible` keys listeners by `(network, listen)` so TCP and UDP can share a port.
- **Spoofed sources can fill the table.** A source address is only a key. One `max_connections 4096` UDP
  listener can consume the process-wide UDP budget and starve other UDP listeners, though TCP admission
  stays isolated. Use `remote_ip` routes to limit who is admitted.
- **Fail closed.** `validate_udp_options` and the adapter refuse every TCP-only option by name (including
  unused `@name tls` definitions in the DSL), and an upstream that resolves to the listener's own address
  is refused in `PreparedUdp::prepare`. JSON validation cannot distinguish explicit TCP-default values from
  omitted fields so round-tripping serialized configs stays valid.
- UDP sockets conflict only with other UDP sockets and with the QUIC sockets HTTP/3 binds;
  `pingclair_core::config::h3_udp_addresses` runs `bind_listeners` and `SharedPortFold` to mirror the
  runtime's HTTP/3 selection, and `socket_addresses_overlap` canonicalizes IPv4-mapped IPv6 in both
  validation and `layer4::prepare`.
- **Reflection and spoofing.** Replies go to the unauthenticated source address, so a UDP relay in front of
  an amplifying upstream (DNS) can reflect. Use `remote_ip` routes. A UDP
  `proxy_timeout` defaults to 30s in both the Pingclairfile and JSON (`Layer4ServerWire` resolves the
  default from `network`), so spoofed sources hold slots briefly. Each session costs one descriptor and one
  `proxy_buffer_size + 1` byte buffer; `fd_budget` counts two descriptors per UDP listener plus the capped
  `udp_sessions` ceiling.
- **Size and block policy run per datagram**; oversized client datagrams and oversized (truncated) upstream
  replies are dropped, never forwarded cut short.
- **Shutdown does not drain UDP sessions**; `serve_udp` aborts and joins all session tasks under a
  `drain::OpenConnection` guard so `Observation::drop` records `cancelled` with final `LiveCounts` byte
  totals and `protocol: "UDP"` before exit.
- **Loops are refused**: a listener dialing itself, or a cycle through several UDP listeners, fails
  validation (literal addresses, `validate_udp_loops`) and preparation (resolved addresses,
  `udp_relay_cycle`). `udp_address_owns` respects dual-stack `[::]` vs IPv4-only `0.0.0.0`. Because UDP
  upstreams are static and resolved only at load or reload, an external hop forwarding back to a listener
  is what remains bounded only by the session caps.
