# Geist Stage 6 (HTTP/3) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Intercept and record HTTP/3: from WireGuard devices (their UDP 443 is today
forwarded untouched) and, if the spike shows it can be done, from a Chrome on this Mac
launched by the proxy. A QUIC client's handshake is recorded with the same fidelity as a
TCP one (ClientHello, JA4 with the `q` prefix, QUIC transport parameters), and its requests
become ordinary exchanges with `proto: "HTTP/3"`.

**Architecture:** A QUIC server side built on `quinn` (rustls, ring) with our leaf
certificates, and `h3` for HTTP/3 framing. Before `quinn` sees a connection's first packet,
the proxy decodes the QUIC Initial itself (the Initial keys are public: derived from the
client's Destination Connection ID with the version's salt), takes the CRYPTO frames apart
and reassembles the ClientHello — the same bytes the stage 2 parser and fingerprints read
for TCP. Requests reach the existing exchange path (rules, breakpoints, recording,
identity) as requests of a client connection; going upstream they leave by default over
the client's mirrored identity in HTTP/2 (`--h3-upstream h2`, the honest default), or over
a plain QUIC client with `--h3-upstream quic`, labelled `plain-quic` on every exchange.

**Tech Stack:** as before, plus `quinn`, `quinn-proto`, `h3`, `h3-quinn` — versions to be
pinned exactly by the implementer from the crates' current documentation (they must use the
`ring` provider; no aws-lc next to BoringSSL). HKDF and AES-GCM / AES-ECB for the Initial
from `ring` (already in the tree).

**Spec:** `docs/superpowers/specs/2026-11-29-geist-design.md` ("HTTP/3"; the Charles
table row for stage 6).

## Global Constraints

- The Global Constraints of stages 3–5 apply unchanged.
- Nothing about TCP changes: with no QUIC traffic the proxy behaves as before, and every
  existing test stays green.
- A QUIC connection that cannot be intercepted (passthrough host, a version the proxy does
  not speak, an Initial that does not decode) is forwarded untouched as UDP, as today, and
  the record says why. The proxy never answers a QUIC version it cannot finish.
- HTTP/3 header order is recorded as `h3` hands it over and marked
  `req_headers_normalised: true` in this stage; exact order (own QPACK decoding of the
  request stream) is left for later and the README says so.
- The spike in Task 1 starts a browser. It uses `/Applications/Chromium.app` (not the
  user's Google Chrome), a fresh profile directory in the scratch area, and resolver rules
  that map every host to the test's loopback listener, so nothing it does reaches the
  internet. It is run only after the user has agreed to it.

## Review Focus

- An Initial split over several datagrams, coalesced packets, a ClientHello spread over
  CRYPTO frames out of order, a Retry, a version negotiation: the ClientHello is still
  reassembled exactly, or the connection is passed through with a note.
  (Task 2: `the_client_hello_is_rebuilt_from_any_split_of_the_initial`.)
- A flood of Initials from spoofed sources (amplification): the proxy answers within the
  3× anti-amplification limit and validates addresses with Retry under load.
  (Task 3: `initial_floods_are_answered_within_the_amplification_limit`.)
- A device whose QUIC is intercepted but whose site only speaks HTTP/2: the exchange works
  and says it left over HTTP/2. (Task 4: `an_h3_request_reaches_an_h2_only_site`.)
- 0-RTT data from the client: refused (the proxy issues no tickets), never replayed
  upstream. (Task 3: `zero_rtt_is_never_accepted`.)
- Connection migration (the phone changes network): the QUIC connection follows within the
  tunnel or is closed cleanly. (Task 3: `a_migrating_client_is_followed_or_closed_cleanly`.)

## Formats fixed here

**Connection record** (`raw/conn/NNNNNN.json`) of a QUIC connection: `"transport":"quic"`,
`"quic":{"version":"0x00000001","dcid":"…","scid":"…","transport_parameters":[[id,"hex"],…],"retry":false}`,
`client_hello` as for TCP (from the reassembled CRYPTO data), `ja4` with the `q` prefix,
`ja3` as for TCP. Events in `NNNNNN.events.jsonl`: `{"kind":"quic","dir","packet":"initial"|"handshake"|"1rtt"|"retry"|"version_negotiation","length"}` for the first 64 packets each way, then a count.
**Exchanges**: `proto: "HTTP/3"`, `stream` = the QUIC stream id, `identity` as for TCP
(`mirrored` / `nearest:…` / `plain-quic`).
**CLI**: `run --h3 [ADDR:PORT]` (a UDP listener on this machine for a launched browser,
default `127.0.0.1:443` if it may be bound, else the spike's finding), `--h3-upstream h2|quic`;
`browser launch [--chromium PATH]` (Task 6, only if the spike succeeds).

---

### Task 1: The spike (desktop Chrome and HTTP/3)

Not production code: a throwaway program under `spikes/h3-chrome/` (git-ignored) and a
written finding in `docs/superpowers/findings/2026-11-30-h3-chrome-spike.md` (committed).

Questions to answer, each with what was run and what was seen:
1. Can this user, unprivileged, bind TCP and UDP port 443 on `127.0.0.1` on this macOS?
   If not, which address/port mapping works (e.g. `127.0.0.2:443`, or a port the resolver
   rule can carry)?
2. Does Chromium, launched with `--user-data-dir=<scratch> --host-resolver-rules="MAP * 127.0.0.1"`
   (plus the switches that stop its own background traffic), send its TCP and QUIC to the
   local listener for any host name?
3. Does it accept a leaf of our own CA for QUIC when given
   `--ignore-certificate-errors-spki-list=<base64 SHA-256 of the leaf's SPKI>` (and, if
   needed, `--origin-to-force-quic-on=host:443` or an `Alt-Svc` from the TCP side)? Does
   it then speak HTTP/3 to a local `quinn`+`h3` server, seen in that server's log and in
   `chrome://net-export` of the scratch profile?
4. Does it do the same for the CA as a whole when the CA is passed instead of the leaf?
   (A pin per leaf would mean one flag per host and a restart per new host.)
5. Which TLS/QUIC fingerprint does the launched Chromium send compared with the user's
   normal Chrome (JA4 of both over TCP to the local listener) — i.e. do the flags change
   what a site sees?

- [ ] Write the spike, ask the user once before the first browser start, run it, write the
      finding. **If question 3 fails**, stop stage 6 after Task 5 and tell the user before
      building Task 6; the macOS network extension (spec option 2) is then a separate
      decision.

### Task 2: Reading the QUIC Initial

**Files:** Create `crates/fingerprint/src/quic.rs` (no I/O), tests beside it.
**Interfaces:** `pub fn initial_keys(version: u32, dcid: &[u8]) -> Option<InitialKeys>`;
`pub fn open_initial(datagram: &[u8], keys: &InitialKeys) -> Result<Vec<InitialPacket>, QuicError>`
(header protection removed, payload decrypted, coalesced packets split);
`pub struct CryptoAssembler` (`push(offset, data)`, `client_hello() -> Option<Vec<u8>>`, capped at 64 KiB);
`pub fn transport_parameters(client_hello: &[u8]) -> Option<Vec<(u64, Vec<u8>)>>`;
JA4 with transport `q`.
- [ ] **Step 1: Failing tests** with the RFC 9001 Appendix A test vectors (keys, the
  sample client Initial, header protection) and RFC 9369 for v2: `rfc9001_client_initial_decrypts`,
  `rfc9369_v2_client_initial_decrypts`, `the_client_hello_is_rebuilt_from_any_split_of_the_initial`,
  `crypto_frames_out_of_order_and_overlapping_assemble`, `garbage_is_an_error_never_a_panic`
  (seeded random datagrams), `ja4_of_a_quic_hello_starts_with_q`.
- [ ] **Step 2:** Run — FAIL. **Step 3:** Implement. **Step 4:** Workspace green, 0 warnings.

### Task 3: The QUIC server side

**Files:** Create `crates/core/src/quic/{mod,server,demux}.rs`, `crates/core/tests/quic.rs`.
Modify `wg/udp.rs` (UDP 443 of a device goes to the QUIC side unless the host is passthrough),
`connstore.rs` (`transport`, `quic`), `lib.rs`, `control.rs`, `render.rs`.
**Interfaces:** `pub struct QuicSide` fed with datagrams from a source (a WireGuard device or
the `--h3` UDP listener); it reads the first Initial with Task 2 before handing the
datagrams to `quinn` through a custom `AsyncUdpSocket`, picks the leaf by SNI (or the
remembered name), records the connection, and yields HTTP/3 requests through `h3`.
- [ ] **Step 1: Failing tests** (test client: `quinn` + `h3` with the test CA, through a
  WireGuard test phone and through the `--h3` listener): `an_h3_request_through_the_tunnel_is_recorded`,
  `the_quic_hello_and_transport_parameters_are_in_the_connection_record`,
  `a_passthrough_host_keeps_its_quic_untouched`, `an_unknown_version_is_passed_through`,
  `initial_floods_are_answered_within_the_amplification_limit`, `zero_rtt_is_never_accepted`,
  `a_migrating_client_is_followed_or_closed_cleanly`, `stop_closes_quic_connections_with_an_application_close`.
- [ ] **Step 2–4** as above.

### Task 4: Requests, upstream and the record

**Files:** Modify `crates/core/src/quic/server.rs`, `listener.rs` (one shared entry for a
request of any transport — reuse what HTTP/2 uses), `upstream.rs` (`--h3-upstream quic`:
a `quinn`+`h3` client, `plain-quic` label), `rules/apply.rs` (no change expected: verify),
`replay.rs` (repeat of an HTTP/3 exchange goes out as the record's upstream did),
`crates/cli/src/main.rs`, `README.md`.
- [ ] **Step 1: Failing tests:** `an_h3_request_reaches_an_h2_only_site`,
  `an_h3_request_goes_upstream_as_the_mirrored_client_over_h2_by_default`,
  `with_h3_upstream_quic_it_goes_out_over_quic_labelled_plain_quic`,
  `rules_and_breakpoints_apply_to_h3_requests`, `a_large_h3_upload_and_download_stream_without_buffering`,
  `trailers_and_early_hints_survive`, `the_exchange_is_marked_normalised`.
- [ ] **Step 2–4** as above; README section "HTTP/3".

### Task 5: The window

Protocol `h3` in the list and the summary chip; the TLS tab shows QUIC version, transport
parameters (named) and the `q` JA4; HTTP/2 tab is replaced by an "HTTP/3" tab listing the
QUIC events of the connection; filter `proto:h3`. Scenes `proxy-h3-exchange`,
`proxy-quic-tls`. Model tests for the new record fields.

### Task 6: Launching Chrome through the proxy (only if Task 1 succeeded)

`geist browser launch` and Menu → "Open a browser through the proxy": starts
Chromium (or a configured Chrome) with its own profile directory under the config
directory, the resolver rule and the pin the spike proved, the `--h3` listener and the TCP
listener the rule points at; the window shows the browser as a client node. Tests use a
fake browser executable that records its arguments; a real browser is started only by the
user. README section "A browser on this Mac over HTTP/3".

## Not in this stage

Exact HTTP/3 header order (own QPACK decoding); HTTP/3 upstream with browser emulation;
WebTransport; MASQUE; QUIC from apps on this Mac without a launched browser (network
extension).
