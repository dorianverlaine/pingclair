# 🪝 Pingora core minimal patches

This directory contains the published **pingora-core 0.9.1** crate with two
narrow runtime patches:

1. **`274-upgrade-half-close.patch`** (`src/protocols/http/v1/client.rs`):
   `HttpSession::finish_body()` used to call `maybe_force_close_body_reader()`,
   which replaced a live close-delimited response reader with a zero-length body
   after the request direction finished. In an upgraded connection that silently
   discarded every origin byte written after the client's FIN. The request and
   response directions close independently (RFC 9110 §15.2.2 and RFC 9293
   §3.6), so finishing the request body now shuts down only its write half and
   leaves the response reader alive. The origin sees EOF in the request direction
   while still being able to finish the upgraded protocol's response.
2. **`346-peer-disable-reuse.patch`** (`src/upstreams/peer.rs`,
   `src/connectors/mod.rs`, `src/connectors/http/v1.rs`,
   `src/connectors/http/v2.rs`):
   Adds `PeerOptions::disable_reuse` (default `false`). When enabled, H1/H2 and
   transport connectors skip pool lookup on connect and skip pool insertion on
   release (`mark_shutdown()` for H2) without churning the shared keepalive LRU
   pool or multiplexing concurrent H2 requests across distinct clients. Used for
   outbound HAProxy PROXY protocol HTTP transports (#346), where every upstream
   socket is bound to a single downstream connection's client address.

`UPSTREAM.json` records the registry archive checksum and upstream base.
Apply both patches in order from the extracted crate root with:

```bash
git apply --unidiff-zero 274-upgrade-half-close.patch
git apply --unidiff-zero 346-peer-disable-reuse.patch
```

The real-binary regressions are `pingclair/tests/integration/websocket_upgrade.rs`
(#274) and `pingclair/tests/integration/http_proxy_protocol.rs` (#346).
Remove this directory and its workspace exclusion, `[patch.crates-io]` entry,
and audit provenance when a published Pingora release contains both fixes.
