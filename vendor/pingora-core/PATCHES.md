# 🪝 Pingora core minimal patches

This directory contains the published **pingora-core 0.9.1** crate with six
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
3. **`207-h2-informational-response.patch`** (`src/protocols/http/server.rs`,
   `src/protocols/http/v2/server.rs`):
   Forwards HTTP/2 informational (`1xx`) responses in
   `HttpSession::write_response_header` via `SendResponse::send_informational`,
   matching HTTP/1.1 `ignore_info_resp` semantics (default `false`, preserving
   `100 Continue` when the request carries `Expect: 100-continue`), ignoring
   `101 Switching Protocols` (RFC 9113 §8.1 / §8.6), ignoring late `1xx` after
   final headers, and stripping HTTP/1.1 connection-specific headers
   (RFC 9113 §8.2.2). Submitted upstream as
   `https://github.com/cloudflare/pingora/pull/1265` for
   `https://github.com/cloudflare/pingora/issues/1170`.
4. **`296-h1-content-length-flush.patch`** (`src/protocols/http/v1/body.rs`):
   Flushes HTTP/1 `Content-Length` bodies after each written chunk in both
   `BodyWriter::do_write_body` (unconditional `stream.flush().await`) and
   `BodyWriter::poll_write_content_length_body_task` (unconditional transition
   to `WriteState::Flushing(bytes_written)`), matching chunked and
   close-delimited body modes so incremental known-length proxied responses do
   not stall in the stream write buffer until the last byte (#296). Backported
   from upstream `https://github.com/cloudflare/pingora/pull/1147` for
   `https://github.com/cloudflare/pingora/issues/1143`.
5. **`257-h1-reject-trailers.patch`** (`src/protocols/http/v1/body.rs`,
   `src/protocols/http/v1/server.rs`, `src/protocols/http/server.rs`):
   Adds `UNSUPPORTED_TRAILER` (`ErrorType::new("UnsupportedTrailer")`) and an
   opt-in `set_reject_trailers(&mut self, reject: bool)` knob (default `false`,
   preserving legacy discard behavior; no-op for H2/Subrequest/Custom). When
   enabled and `parse_trailers_end` encounters a non-CRLF byte at an even
   `end_read` offset (leaving fragmented `0\r\n`, `\r`, `\n` terminators
   unaffected), it transitions `body_state` to `ParseState::Done(read)` and
   returns `UNSUPPORTED_TRAILER` so callers can fail closed with `501` instead
   of silently discarding chunked request trailers (#257). Submitted upstream
   as `https://github.com/cloudflare/pingora/pull/1267` for
   `https://github.com/cloudflare/pingora/issues/1266`.
6. **`466-h2-client-informational-response.patch`**
   (`src/protocols/http/client.rs`, `src/protocols/http/v2/client.rs`):
   Reads HTTP/2 informational (`1xx`) responses in
   `Http2Session::read_response_header` via `ResponseFuture::poll_informational`
   (leaving `resp_fut` intact and `response_body_reader` empty until the final
   response header arrives, and keeping `poll_read_response_header` final-only).
   Rejects forbidden `101 Switching Protocols` on HTTP/2 (RFC 9113 §8.1 / §8.6)
   with `H2Error` and rejects `Content-Length` on `1xx` responses
   (RFC 9110 §8.6) with `InvalidHTTPHeader`, resetting and clearing the stream
   handles (#466). Submitted upstream as
   `https://github.com/cloudflare/pingora/pull/1268` (related to
   `https://github.com/cloudflare/pingora/issues/1170`).

`UPSTREAM.json` records the registry archive checksum and upstream base.
Apply all six patches in order from the extracted crate root with:

```bash
git apply --unidiff-zero 274-upgrade-half-close.patch
git apply --unidiff-zero 346-peer-disable-reuse.patch
git apply --unidiff-zero 207-h2-informational-response.patch
git apply --unidiff-zero 296-h1-content-length-flush.patch
git apply --unidiff-zero 257-h1-reject-trailers.patch
git apply --unidiff-zero 466-h2-client-informational-response.patch
```

The real-binary regressions are `pingclair/tests/integration/websocket_upgrade.rs`
(#274), `pingclair/tests/integration/http_proxy_protocol.rs` (#346),
`test_early_hints_reach_an_h2_client_before_the_final_response` in
`pingclair/tests/integration.rs` (#207),
`test_known_length_text_plain_body_streams_per_chunk_with_content_length_intact`
in `pingclair/tests/integration/rfc_conformance/parity.rs` (#296),
`test_undeclared_request_trailer_is_not_silently_dropped` in
`pingclair/tests/integration/rfc_conformance/parity.rs` (#257), and
`pingclair/tests/integration/h2_upstream_early_hints.rs` (#466).
Remove this directory and its workspace exclusion, `[patch.crates-io]` entry,
and audit provenance when a published Pingora release contains all six fixes.
