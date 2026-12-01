# Geist Stage 7 (The Rest of the Table) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The remaining rows of the design's Charles table: throttling, DNS spoofing, HAR
export and import (plus cURL export from the command line), session auto-save and size
limits, mirroring a session to a second directory, a reverse proxy and port forwarding,
client certificates towards sites, and access control for network clients.

**Architecture:** Each feature is a small module in `geist-core` with a control command, a
CLI subcommand and, where it is something a person switches during work, a place in the
window (rules bar or Menu). Throttling and DNS spoofing are rules in the existing rule file
(they are traffic changes, set and shown like the others); export/import read and write
session directories through `SessionReader`/`Session`; reverse proxy and port forwarding are
additional listeners that hand connections to the existing exchange path with a fixed
destination; client certificates are an upstream setting per host; access control is a
check where a non-loopback client is accepted.

**Tech Stack:** as before; no new runtime dependency is expected (HAR is JSON; `serde_json`).

**Spec:** `docs/superpowers/specs/2026-11-29-geist-design.md` (Charles table rows for stage
7; "Command line": `export har|curl`).

## Global Constraints

- The Global Constraints of stages 3–6 apply unchanged.
- With none of these features switched on, the proxy behaves byte for byte as before.
- Every feature that changes traffic says so in the record (`rules`, notes), as stage 4 does.
- Formats only grow; HAR output validates against HAR 1.2 as browsers write it.
- Nothing listens on a non-loopback address unless asked for explicitly (`--lan` or an
  explicit address), with the network warning.

## Review Focus

- Throttling must not reorder or corrupt bytes and must bound memory (a throttled 1 GB
  download holds at most a window, not the body). (Task 1: `throttling_slows_but_never_buffers_a_body_whole`.)
- DNS spoofing must apply to every path that resolves a name (HTTP, CONNECT, SOCKS by
  name, transparent browser, WireGuard DNS answers, QUIC upstream) and to nothing else.
  (Task 2: `a_spoofed_name_is_used_by_every_path_that_resolves`.)
- HAR import of a hostile or huge file must not exhaust memory or write outside the new
  session directory. (Task 3: `a_har_file_is_read_with_bounds_and_never_writes_outside_its_session`.)
- Reverse proxy: the `Host`/`:authority` sent upstream and the certificate shown to the
  client are both right for the configured target; a loop to the proxy itself is refused.
  (Task 5: `a_reverse_proxy_to_itself_is_refused`.)
- Access control: a refused network client gets nothing (no TLS, no HTTP answer that tells
  it about the proxy) and the refusal is counted, not recorded as an exchange.
  (Task 6: `a_client_not_allowed_learns_nothing`.)

## Formats fixed here

Rule file additions:

```json
"throttle": {"on": false, "preset": null | "3g" | "slow-3g" | "dsl", "down_kbps": 1600, "up_kbps": 750, "latency_ms": 150, "match": [M]},
"dns": [{"on": true, "host": "*.shop.example", "to": "127.0.0.1" | "10.0.0.5" | "other.host.example"}]
```

Presets as Chrome DevTools defines them (look the current values up; record them in the
module). `match` empty = every host.

`geist export har SESSION [SEQ…|--filter TERMS] [-o FILE]` (HAR 1.2: `log.creator.name`
"Geist", one entry per exchange with request/response headers in recorded order, bodies as
text or base64 with `encoding`, timings from the record, `_geist` extension fields for the
connection, identity and rules); `geist export curl SESSION SEQ` (the window's cURL
renderer moved to core); `geist import har FILE [-o SESSION_DIR]` (a new read-only session
from a HAR, entries marked `imported`, no connection records).

`run --auto-save-keep N|--auto-save-max-gb G` (old sessions beyond N or G GB are deleted
oldest first — only sessions the proxy itself created in its sessions directory, never a
directory given by `--session`); `run --mirror DIR` (every file written into the session is
also written into DIR/<session name>, e.g. a shared folder).

`run --reverse LISTEN=TARGET` (repeatable, e.g. `127.0.0.1:8443=https://api.shop.example`),
`run --forward LISTEN=HOST:PORT` (raw TCP, recorded as a tunnel), `--client-cert HOST_PATTERN=CERT.pem,KEY.pem`
(repeatable; key file must be 0600 or the start is refused), `--allow CIDR` (repeatable;
applies to non-loopback clients of every listener, WireGuard peers excepted — they have
their keys).

---

### Task 1: Throttling
Rules bar item "Throttle ○" with a preset menu; rules editor for custom values. Bandwidth
shaping per direction with a token bucket per connection (and an optional shared one per
host), latency added once per request (first byte), applied in the copy loops of HTTP/1,
HTTP/2, HTTP/3, tunnels and WebSocket. Tests: `throttling_limits_both_directions_to_the_rate`,
`latency_is_added_once_per_request`, `throttling_slows_but_never_buffers_a_body_whole`,
`throttling_only_the_matching_hosts`, `no_throttle_changes_nothing` (byte comparison).

### Task 2: DNS spoofing
`dns` rules resolved before the system resolver everywhere a name is looked up (one
function), shown in the record as a note; the WireGuard DNS server answers spoofed names
with the spoofed address. Window: Menu → "DNS…" list editor (same pattern as the rules
panels). Tests: `a_spoofed_name_is_used_by_every_path_that_resolves`,
`wildcards_and_exact_names`, `a_spoof_to_a_local_address_obeys_the_local_target_rule`.

### Task 3: HAR and cURL
Export and import as fixed above; window: Menu → "Export HAR…" (whole session, the
selection, or what the filter shows) and "Open HAR…". Tests:
`a_session_exported_to_har_validates_and_round_trips` (export → import → same requests,
headers in order, bodies byte-exact), `binary_bodies_are_base64`, `a_har_from_chrome_devtools_imports`
(a small HAR written by hand in Chrome's shape — no real site data),
`a_har_file_is_read_with_bounds_and_never_writes_outside_its_session`,
`curl_export_matches_the_windows_copy_as_curl`.

### Task 4: Auto-save limits and mirroring
As fixed above. Tests: `old_sessions_beyond_the_limit_are_removed_oldest_first`,
`a_session_given_by_path_is_never_removed`, `the_running_session_is_never_removed`,
`every_file_reaches_the_mirror`, `a_mirror_that_fails_does_not_stop_recording`.

### Task 5: Reverse proxy and port forwarding
Listeners that accept plain or TLS (leaf for the configured target name) and send every
request to the target, recorded with `via: "reverse"`; port forwarding as a raw tunnel with
byte counts. Window: Menu → "Listeners…" shows them. Tests:
`a_reverse_proxy_sends_to_its_target_with_the_right_host`,
`a_tls_reverse_proxy_shows_a_leaf_for_its_name`, `a_reverse_proxy_to_itself_is_refused`,
`a_forward_copies_bytes_both_ways_and_records_a_tunnel`.

### Task 6: Client certificates and access control
Client certificates offered to sites whose host matches (wreq client configuration per
identity — find out how wreq takes a client certificate; if it cannot with the mirrored
identity, the request goes out with the nearest profile plus the certificate, and the
record says so). Access control as fixed above. Tests:
`a_site_that_asks_for_a_client_certificate_gets_the_configured_one`,
`a_key_file_others_can_read_is_refused_at_start`, `a_client_not_allowed_learns_nothing`,
`loopback_and_devices_are_never_refused_by_allow`.

## Not in this stage
Scripting; Protobuf/AMF/SOAP viewers; web remote control; publishing gists.
