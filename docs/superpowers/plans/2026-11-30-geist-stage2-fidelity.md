# Geist Stage 2 (Fidelity) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The proxy records what a client really is — its ClientHello, JA3/JA4, every HTTP/2 frame, header order exact — speaks to the site with an identity built from that, and offers all of it over a read-only local Data API.

**Architecture:** A new pure crate `crates/fingerprint` parses hellos and computes fingerprints. In `core`, an own frame-level HTTP/2 server (`h2srv/`) replaces the `h2` crate on the client side and reports every frame. A connection store beside the exchange store keeps handshake and frame events; exchanges point at their connection and stream. `upstream.rs` builds a `wreq` client per captured identity. `api.rs` serves the lossless layer as JSON.

**Tech Stack:** Rust 2024, tokio, rustls (termination, unchanged), `wreq =0.16.1` option builders (`TlsOptions`, HTTP/2 options), an HPACK crate chosen by Task 2, `sha2` + `md-5` for fingerprints.

**Spec:** `docs/superpowers/specs/2026-11-29-geist-design.md` (sections Inbound, Upstream, What a session is, Data API, Stages → 2)

## Global Constraints

- Work only inside `geist/`. No code shared with `gui-rune` or the Go engine.
- Never touch the real macOS keychain, system proxy settings or `~/Library/Application Support/geist`; never run `ca install` / `ca uninstall`; tests bind loopback only and talk to no real website. The CA key never leaves its directory.
- No commits, no pushes. The user decides.
- TDD: a test is seen failing before the code that satisfies it. Whole workspace green (`cargo test --workspace`) and `cargo build --workspace --all-targets` without warnings at the end of every task.
- Stage 1 behaviour stays: all 192 existing tests keep passing, except those that assert the HTTP/2 "normalised" label, which Task 2 rewrites to assert exact order.
- Nothing is translated between HTTP versions, nothing is decompressed for forwarding, bodies are never capped in the lossless layer.
- Session files stay `0600` in `0700` directories; they hold credentials in clear text.
- What cannot be measured or expressed is recorded as `null` / named as such, never guessed.
- Disk is tight (about 8 GB free, `target/` is 4 GB): no second target directory, no `cargo clean`.

## Review Focus

1. A client that sends its ClientHello in several TLS records or several TCP segments, or a hello over 16 KB (post-quantum key shares): it must be parsed whole and replayed to rustls byte for byte.
2. HTTP/2 flow control under a large upload and a large download at once on several streams: no deadlock, no window overrun, windows given back.
3. A hostile HTTP/2 client: CONTINUATION flood, oversized header block (HPACK bomb), SETTINGS/PING/RST flood, frames above the advertised size, a stream id that goes backwards — connection error, bounded memory, no panic.
4. A client whose hello the upstream library cannot express (curl with LibreSSL, Firefox): the exchange must say `nearest` or `plain`, never `mirrored`.
5. The Data API reached from a web page (DNS rebinding, a cross-origin `fetch`): refused; it serves cookies and passwords.

---

## File map

| File | Responsibility |
|---|---|
| `crates/fingerprint/` (new crate `geist-fingerprint`, lib `geist_fingerprint`) | ClientHello / ServerHello parsing, JA3, JA4, Akamai HTTP/2 fingerprint, names of ciphers/extensions/groups. No I/O, no async. |
| `crates/core/src/h2srv/{mod,frame,hpack,conn}.rs` (new) | Frame codec, header compression, the server connection: streams, flow control, events. |
| `crates/core/src/h2_inbound.rs` (rewritten) | One exchange per stream on top of `h2srv`. |
| `crates/core/src/connstore.rs` (new) | Connection records: `raw/conn/`, `tls/NNNNNN.txt`, `conn` index lines. |
| `crates/core/src/tls.rs`, `listener.rs`, `session.rs` (modified) | Capture the hello, give each connection an id, put connection facts and timings on exchanges. |
| `crates/core/src/upstream.rs` (modified), `crates/core/src/mirror.rs` (new) | Identity: mirror / nearest / fixed profile / plain. |
| `crates/core/src/api.rs` (new) | The Data API server. |
| `crates/cli/src/main.rs`, `README.md` | Flags, `api` subcommand, `show --conn`, documentation. |

## Formats fixed here (every task uses these names)

**Connection id:** a per-session counter starting at 1, six digits in file names, given to every accepted client connection that reaches TLS termination or plain HTTP serving. Tunnels left unread get one too (their hello, if there was one, is still recorded).

**`raw/conn/NNNNNN.json`** — rewritten whole whenever it gains facts:

```json
{"conn":3,"start":"…","end":null,"client":"127.0.0.1:50123","target":"example.com:443",
 "via":"connect|socks5|plain","intercepted":true,"alpn":"h2",
 "client_hello":{"raw":"<base64 of the handshake message>","legacy_version":771,
   "cipher_suites":[…],"extensions":[{"id":0,"name":"server_name","data":"<base64>"},…],
   "sni":"example.com","alpn":["h2","http/1.1"],"supported_versions":[…],"groups":[…],
   "signature_algorithms":[…],"key_shares":[…],"ja3":"771,…","ja3_hash":"…",
   "ja4":"t13d1516h2_…","ja4_r":"…"},
 "server":{"version":772,"cipher_suite":4865,"alpn":"h2","certificate_der":["<base64>"]},
 "h2":{"settings":[[1,65536],[2,0],…],"window_update":15663105,
       "priorities":[{"stream":3,"exclusive":false,"depends_on":0,"weight":201}],
       "headers_priority":{"exclusive":true,"depends_on":0,"weight":256},
       "pseudo_order":[":method",":authority",":scheme",":path"],
       "fingerprint":"1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"},
 "identity":{"kind":"mirrored|nearest|profile|plain","profile":"chrome_149","why":"…"}}
```

**`raw/conn/NNNNNN.events.jsonl`** — append-only, one event per line, in order:
`{"t":"<time>","kind":"tls","event":"client_hello|server_hello|certificate|finished|alert|failed", …}` and
`{"t":"<time>","kind":"h2","dir":"in|out","stream":1,"type":"HEADERS","flags":["END_HEADERS","END_STREAM"],"length":123, …}`
with per type: `headers` (ordered `[[name,value],…]`, pseudo-headers included) and `priority` on HEADERS; `settings` (ordered pairs) and `ack`; `increment`; `error_code`; `last_stream`; `opaque` (hex) on PING; DATA carries length and `end_stream` only (the bytes are in the exchange's body file). Stream state changes are `{"kind":"h2","stream":1,"state":"open|half_closed_remote|half_closed_local|closed"}`.

**`tls/NNNNNN.txt`** — the readable rendering of the same: client line, JA3 and JA4 (string and hash), the hello's versions, ciphers, extensions in order with names, groups, signature algorithms, ALPN; what the proxy answered; the HTTP/2 settings, window update, priorities, pseudo-header order and the Akamai fingerprint; the upstream identity and why.

**`index.jsonl`** gains `{"kind":"conn","conn":3,"client":…,"host":…,"ja3":"<hash>","ja4":…,"h2":"<akamai string or null>","identity":"mirrored","file":"tls/000003.txt"}`, written once per connection when its fingerprint is complete (after the first HEADERS on HTTP/2, after the handshake otherwise). `http` and `begin` lines gain `"conn":3` and, on HTTP/2, `"stream":1`.

**`raw/NNNNNN.json`** (`RawExchange`) gains, all `#[serde(default)]` so stage 1 sessions still load: `conn: Option<u64>`, `stream: Option<u32>`, `identity: Option<String>` (`mirrored`, `nearest:chrome_149`, `profile:chrome_149`, `plain`), `timings: Timings { blocked, dns, connect, tls, send, wait, receive }` each `Option<f64>` milliseconds. `req_headers_normalised` is `false` for HTTP/2 from now on and its pseudo-headers are part of `req_headers`, first, in the client's order.

---

### Task 1: Fingerprint crate

**Files:** Create `crates/fingerprint/{Cargo.toml,src/lib.rs,src/client_hello.rs,src/server_hello.rs,src/ja3.rs,src/ja4.rs,src/h2.rs,src/names.rs}`; modify workspace `Cargo.toml` (member, `sha2`, `md-5`, `hex` or own hex).

**Interfaces — Produces:**

```rust
pub enum Hello<T> { Complete(T), Incomplete, Invalid(String) }
/// `stream` is what the client sent from the first byte: TLS records. A hello split over
/// several records is put together. Bytes after the hello are ignored.
pub fn client_hello(stream: &[u8]) -> Hello<ClientHello>;
pub fn server_hello(stream: &[u8]) -> Hello<ServerHello>;

pub struct Extension { pub id: u16, pub data: Vec<u8> }
pub struct ClientHello { pub raw: Vec<u8>, pub record_version: u16, pub legacy_version: u16,
    pub random: [u8; 32], pub session_id: Vec<u8>, pub cipher_suites: Vec<u16>,
    pub compression_methods: Vec<u8>, pub extensions: Vec<Extension> }
impl ClientHello {
    pub fn sni(&self) -> Option<String>;            pub fn alpn(&self) -> Vec<String>;
    pub fn supported_versions(&self) -> Vec<u16>;   pub fn groups(&self) -> Vec<u16>;
    pub fn signature_algorithms(&self) -> Vec<u16>; pub fn key_share_groups(&self) -> Vec<u16>;
    pub fn ec_point_formats(&self) -> Vec<u8>;      pub fn cert_compression(&self) -> Vec<u16>;
    pub fn alps(&self) -> Option<(u16, Vec<String>)>; // codepoint 17513 or 17613, protocols
    pub fn psk_modes(&self) -> Vec<u8>;             pub fn record_size_limit(&self) -> Option<u16>;
    pub fn delegated_credentials(&self) -> Vec<u16>;
    pub fn ja3(&self) -> Fingerprint;  // text "771,4865-…,0-23-…,29-23-24,0", md5 hex
    pub fn ja4(&self) -> Ja4;          // ja4 "t13d1516h2_8daaf6152771_e5627efa2ab1", ja4_r raw form
    pub fn to_json(&self) -> serde_json::Value; // the client_hello object above
}
pub struct Fingerprint { pub text: String, pub hash: String }
pub struct Ja4 { pub ja4: String, pub ja4_r: String }
pub struct ServerHello { pub legacy_version: u16, pub random: [u8; 32], pub session_id: Vec<u8>,
    pub cipher_suite: u16, pub extensions: Vec<Extension> }
impl ServerHello { pub fn version(&self) -> u16; pub fn is_retry_request(&self) -> bool; }
pub fn is_grease(v: u16) -> bool;
pub fn cipher_name(id: u16) -> Option<&'static str>;   pub fn extension_name(id: u16) -> Option<&'static str>;
pub fn group_name(id: u16) -> Option<&'static str>;    pub fn sigalg_name(id: u16) -> Option<&'static str>;
pub fn version_name(v: u16) -> Option<&'static str>;
pub struct H2Priority { pub stream: u32, pub exclusive: bool, pub depends_on: u32, pub weight: u16 } // weight 1..=256
/// Akamai form: `S[;]|WU|P[,]|PS[,]`: settings `id:value` joined `;`, window update or `00`,
/// priorities `stream:exclusive:dep:weight` joined `,` or `0`, pseudo-header initials joined `,`.
pub fn akamai(settings: &[(u16, u32)], window_update: Option<u32>, priorities: &[H2Priority], pseudo_order: &[&str]) -> String;
```

- [ ] **Step 1:** Tests first, in each module. `client_hello`: a hand-built hello (bytes written out in the test) parses to exact field values; the same hello cut into two and into five TLS records parses identically; any prefix of it is `Incomplete`; `b"GET / HTTP/1.1\r\n"` and a record with a wrong length are `Invalid`; a hello with a 1,200-byte key share (X25519MLKEM768, group 4588) parses. `ja3`: GREASE values are left out of every list; the published example string hashes to its published MD5. `ja4`: for a hello with TLS 1.3, SNI, 15 ciphers, 16 extensions, ALPN `h2` the first part is `t13d1516h2`; ciphers and extensions are sorted for the hash and SNI (0) and ALPN (16) are left out of the extension hash; signature algorithms keep their order; no SNI gives `i`; no ALPN gives `00`; no ciphers gives `000000000000`. `akamai`: `(1:65536;2:0;4:6291456;6:262144, 15663105, none, m a s p)` gives `1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`.
- [ ] **Step 2:** `cargo test -p geist-fingerprint` — Expected: fails to compile (nothing exists).
- [ ] **Step 3:** Implement. Every length is checked; malformed input is `Invalid`, never a panic or an out-of-bounds slice. Add a test that feeds every prefix and 2,000 single-byte corruptions of a valid hello and asserts no panic.
- [ ] **Step 4:** Cross-check against real clients: a test helper (dev-only) accepts one TCP connection on loopback and returns the first flight's bytes; record the hello of `curl` and of `openssl s_client` (skip if the tool is missing) and assert SNI, ALPN and that `ja3().text` starts with the hello's version and lists as many ciphers as the hello carries without GREASE.
- [ ] **Step 5:** `cargo test -p geist-fingerprint` — Expected: all pass, no warnings.

### Task 2: Frame-level HTTP/2 server

**Files:** Create `crates/core/src/h2srv/{mod,frame,hpack,conn}.rs`; rewrite `crates/core/src/h2_inbound.rs`; modify `crates/core/src/lib.rs` (`mod h2srv`), `crates/core/Cargo.toml` (`h2` becomes a dev-dependency, used only as the test client), `crates/core/tests/h2.rs`, `session.rs` tests that assert the normalised label for HTTP/2.

**Interfaces — Produces** (crate-private):

```rust
pub(crate) enum Dir { In, Out }
pub(crate) struct FrameEvent { pub at: time::OffsetDateTime, pub dir: Dir, pub stream: u32,
    pub kind: u8, pub flags: u8, pub length: u32, pub detail: Detail }
pub(crate) enum Detail { Headers { fields: Vec<Header>, priority: Option<Priority>, end_stream: bool },
    Data { end_stream: bool }, Settings { ack: bool, values: Vec<(u16, u32)> },
    WindowUpdate { increment: u32 }, RstStream { code: u32 }, Priority(Priority),
    Ping { ack: bool, opaque: [u8; 8] }, GoAway { last_stream: u32, code: u32, debug: Vec<u8> },
    Continuation, PushPromise, Unknown, State(&'static str) }
pub(crate) struct Priority { pub exclusive: bool, pub depends_on: u32, pub weight: u16 }
pub(crate) trait FrameLog: Send + Sync + 'static { fn frame(&self, ev: FrameEvent); }
/// What the client told about itself before and with its first request.
pub(crate) struct ClientH2 { pub settings: Vec<(u16, u32)>, pub window_update: Option<u32>,
    pub priorities: Vec<(u32, Priority)>, pub headers_priority: Option<Priority>, pub pseudo_order: Vec<String> }
pub(crate) struct Connection<IO> { … }
impl<IO: Io> Connection<IO> {
    pub async fn handshake(io: IO, max_streams: u32, log: Option<Arc<dyn FrameLog>>) -> io::Result<Self>;
    /// The next request; drives the whole connection while waiting. `None`: the client is gone.
    pub async fn accept(&mut self) -> Option<io::Result<Request>>;
}
pub(crate) struct Request { pub stream: u32, pub headers: Vec<Header> /* pseudo first, client's order, exact */,
    pub client: Arc<ClientH2> /* as known at this request */, pub body: RecvBody, pub respond: Respond }
```

`RecvBody` yields `Bytes` pieces, then trailers (`Vec<Header>`), gives window back as pieces are taken, and reports a reset. `Respond` sends a head (`status`, `Vec<Header>`), body pieces under the client's flow control, trailers, or a reset; dropping it unfinished resets the stream. Their exact method names are Task 2's choice; `h2_inbound.rs` is their only user.

- [ ] **Step 1:** `frame.rs` tests: every frame type round-trips encode → decode; padding is removed and counted; a frame longer than the advertised `SETTINGS_MAX_FRAME_SIZE` is `FRAME_SIZE_ERROR`; a HEADERS + two CONTINUATION block is put together; a CONTINUATION for another stream, or any other frame in between, is `PROTOCOL_ERROR`. Run: fails to compile. Implement. Run: passes.
- [ ] **Step 2:** `hpack.rs`: choose a maintained HPACK crate that hands fields over as an ordered list of byte pairs (say which in a comment and why), or write the decoder if none does. Tests: the RFC 7541 Appendix C.3 and C.4 request sequences decode to their fields in order; a dynamic table size update above our advertised size is `COMPRESSION_ERROR`; a block that decodes to more than 256 KiB of fields is refused before it is held in memory. The encoder for responses may be the simplest correct one (no indexing, no Huffman).
- [ ] **Step 3:** `conn.rs` tests, with raw frames written by the test over an in-memory duplex (`tokio::io::duplex`): preface + SETTINGS is answered with our SETTINGS and an ACK; a request's headers arrive in the order sent, pseudo-headers included, duplicate names kept, and `ClientH2` holds the settings in order, the stream-0 WINDOW_UPDATE, PRIORITY frames and the pseudo order; a 1 MiB request body arrives whole while the test honours our windows; a 1 MiB response body is sent without ever exceeding the client's stream and connection windows, and continues when the test sends WINDOW_UPDATE; a client SETTINGS that changes INITIAL_WINDOW_SIZE mid-stream adjusts open streams; PING is answered; RST_STREAM ends that stream only; stream ids must rise and be odd; more streams than `max_streams` get `REFUSED_STREAM`; trailers both ways; each Review Focus 3 flood ends the connection with GOAWAY and bounded memory (cap pending control frames and header-block bytes; say the caps in constants). Every frame in and out reaches the `FrameLog` in wire order. Run red, implement, run green.
- [ ] **Step 4:** Rewrite `h2_inbound.rs` on `Connection`. Behaviour as in stage 1 (one exchange per stream, upload/download both ways, trailers, timeouts, `MAX_H2_STREAMS`, client hang-up → `incomplete`), with these changes: `req_headers` are the client's fields in order with the pseudo-headers; `req_headers_normalised` is `false`; the upstream request's headers go out in that order without the pseudo-headers. Change `tests/h2.rs` `h2_request_headers_are_marked_normalised` into `h2_request_headers_keep_the_clients_order` asserting the exact list (write the request with raw frames so the order is the test's, not the `h2` crate's).
- [ ] **Step 5:** `cargo test --workspace` — Expected: green; `crates/cli/tests/curl.rs` (real `curl --http2`) passes against the new server. `cargo build --workspace --all-targets` — Expected: no warnings.

### Task 3: Connection store, hello capture, fingerprints on exchanges, timings

**Files:** Create `crates/core/src/connstore.rs`, `crates/core/tests/fidelity.rs`; modify `tls.rs` (capture), `listener.rs` (`ConnCtx` gets `conn: Option<Arc<ConnRecord>>`), `h2_inbound.rs` (pass a `FrameLog`, record `ClientH2`), `session.rs` (`RawExchange`, index lines, reader), `render.rs` (`tls/NNNNNN.txt`, `conn`/`stream`/identity/timings lines in `http/NNNNNN.txt`), `crates/cli/src/main.rs` (`show --conn N`, `show --conns`), `README.md`.

**Interfaces — Consumes:** Task 1's crate, Task 2's `FrameLog`, `FrameEvent`, `ClientH2`.
**Produces:**

```rust
pub(crate) struct ConnRecord { … }                  // one client connection's record; cheap to share
impl Session { pub(crate) fn connection(&self, client: &str, target: &str, via: &str) -> Arc<ConnRecord>; }
impl ConnRecord {
    pub fn id(&self) -> u64;
    pub fn client_hello(&self, hello: &geist_fingerprint::ClientHello);
    pub fn server_flight(&self, bytes: &[u8]);       // what the proxy wrote first: ServerHello parsed out of it
    pub fn handshake_done(&self, alpn: Option<&str>, leaf_der: &[u8]);
    pub fn handshake_failed(&self, why: &str);
    pub fn h2(&self, client: &ClientH2);             // completes the fingerprint, writes the index line once
    pub fn identity(&self, kind: &str, profile: Option<&str>, why: &str);
    pub fn client_facts(&self) -> Option<Arc<ClientFacts>>; // hello + ClientH2, for Task 4
    pub fn closed(&self);
}
impl FrameLog for ConnRecord { … }
impl SessionReader { pub fn connections(&self) -> io::Result<Vec<u64>>; pub fn connection_json(&self, id: u64) -> io::Result<String>;
    pub fn connection_events(&self, id: u64) -> io::Result<Vec<serde_json::Value>>; pub fn connection_text(&self, id: u64) -> io::Result<String>; }
pub struct Timings { pub blocked: Option<f64>, pub dns: Option<f64>, pub connect: Option<f64>, pub tls: Option<f64>,
    pub send: Option<f64>, pub wait: Option<f64>, pub receive: Option<f64> }
```

- [ ] **Step 1:** `connstore.rs` unit tests with a scripted clock: the three files of a connection have exactly the content of "Formats fixed here" for given inputs; the `conn` index line is written once, after `h2()` for an HTTP/2 connection and after `handshake_done` for an HTTP/1 one; events are on disk when the call returns (a reader sees them without `closed()`); files are `0600`; a write failure is complained about once and never fails the connection. Red, implement, green.
- [ ] **Step 2:** `tests/fidelity.rs`, end to end through a running proxy on loopback, with a client that writes its own ClientHello bytes where order matters and `wreq` with profile `chrome_149` as the realistic client: the recorded `client_hello.raw` equals the bytes the client sent; `ja3`/`ja4` in the record equal those computed from those bytes; a hello sent in three TCP writes with pauses, and one over 16 KB, are captured and the handshake still succeeds; a passthrough tunnel records the hello and is not read; a client that is not TLS has a connection record without `client_hello`; each exchange's `conn` and `stream` are those of its connection (two requests on one HTTP/2 connection share `conn`, differ in `stream`; a new connection gets a new id); the Akamai fingerprint of the `chrome_149` client equals the one computed from the profile's known settings; the events file holds the client's SETTINGS, the request HEADERS with fields in order and the response HEADERS and DATA going out, in wire order. Red.
- [ ] **Step 3:** Implement the capture in `tls.rs`: the first bytes are already read to classify and to judge by SNI — keep reading until `client_hello()` is `Complete` (bounded: 64 KiB and the handshake timeout; beyond that the connection is tunnelled as today), record it, replay the bytes to rustls unchanged. Record what rustls writes first through the existing `Recording` wrapper until the handshake is done; never keep recording after it.
- [ ] **Step 4:** Timings on every exchange: `blocked` (request head read → upstream call made), `send` (upstream call made → last request byte handed over), `wait` (→ response head), `receive` (→ last response byte). `dns`, `connect`, `tls`: look for what `wreq` 0.16.1 reports per request (connection info, extensions on the response); record what it gives and `null` for the rest, and say in the README which are always `null`. Tests with a scripted slow local server assert `wait` and `receive` within tolerance and that a failed exchange has `null` for phases it never reached.
- [ ] **Step 5:** `show --conns` lists connections (id, client, host, JA4, Akamai fingerprint, identity); `show --conn N` prints `tls/NNNNNN.txt`; `show` of an exchange names its connection and stream. CLI tests. README: a "What the proxy knows about a client" section and the new files.
- [ ] **Step 6:** `cargo test --workspace`, `cargo build --workspace --all-targets` — Expected: green, no warnings.

### Task 4: Mirrored upstream identity

**Files:** Create `crates/core/src/mirror.rs`, `crates/core/tests/mirror.rs`; modify `upstream.rs`, `lib.rs` (`UpstreamConfig`), call sites in `listener.rs` / `h2_inbound.rs` / `tls.rs`, `crates/cli/src/main.rs`, `README.md`.

**Interfaces — Consumes:** `ConnRecord::client_facts()`, `ConnRecord::identity()`.
**Produces:**

```rust
pub enum Identity { Mirror, Profile(Profile), Plain }           // UpstreamConfig.identity; default Mirror
pub(crate) enum Built { Mirrored(wreq::Emulation /* or the options type wreq takes */),
    Nearest { profile: Profile, why: String }, Plain { why: String } }
pub(crate) fn build(facts: &ClientFacts, user_agent: Option<&str>) -> Built;
```

CLI: `--identity mirror|plain|profile` (default `mirror`); `--profile NAME` keeps its meaning, implies `--identity profile`, and with `mirror` names nothing. The start banner's `upstream` line says `mirror (nearest profile when a client cannot be mirrored)`, `profile:NAME` or `plain`.

- [ ] **Step 1:** Read `wreq` 0.16.1's `TlsOptions` builder and its HTTP/2 options and write down, in `mirror.rs`'s module comment, the mapping from each ClientHello part to an option and which parts have none. `build` returns `Mirrored` only when every part of the hello that reaches a fingerprint (cipher list and order, extension set and order or its permutation flag, groups, key shares, signature algorithms, ALPN, ALPS and its codepoint, certificate compression, GREASE, versions, record size limit, PSK modes; HTTP/2 settings and their order, window update, priorities, pseudo-header order) is set from the capture. Otherwise `Nearest` when the client is recognisably of a family `wreq-util` has profiles for (from the hello's shape and the User-Agent; the newest profile of that family not newer than the client's version, else the family's newest), else `Plain`. `why` names the first thing that could not be expressed.
- [ ] **Step 2:** `tests/mirror.rs`: a local TLS server (rustls, loopback, the test's own CA given as `--upstream-ca`) that records the ClientHello it gets and, on HTTP/2, the client's SETTINGS, WINDOW_UPDATE and pseudo-header order. Through the proxy with `Identity::Mirror`: a `wreq` `chrome_149` client → the site's JA4 equals the client's JA4, its JA3 with GREASE removed equals the client's, the Akamai fingerprint is equal, the exchange says `mirrored`; the same for one Firefox and one Safari profile, each asserted to be `mirrored` with equal fingerprints or `nearest:<profile of that family>` — whichever `build` claims must be true at the site; `curl` (LibreSSL here) → not `mirrored`, and the record says why; a plain-HTTP request → no identity claim; `Identity::Profile` and `Identity::Plain` behave as named; request headers reach the site in the client's order and casing in every mode. Red.
- [ ] **Step 3:** Implement: one `wreq::Client` per distinct identity (keyed by a hash of the built options plus the pin), bounded like `MAX_PINNED_CLIENTS` with least-recently-used eviction; `ConnRecord::identity()` and the exchange's `identity` set from what was really used. An HTTP/1 client has no HTTP/2 facts: its mirror is the TLS part only.
- [ ] **Step 4:** The ALPN probe still uses rustls and shows the site one non-browser hello per host. Say so in the README next to the mirror section and name `--probe off` as the way around it. Do not change the probe.
- [ ] **Step 5:** `cargo test --workspace`, `cargo build --workspace --all-targets` — Expected: green, no warnings.

### Task 5: Data API

**Files:** Create `crates/core/src/api.rs`, `crates/core/tests/api.rs`; modify `lib.rs` (`Config.api: Option<SocketAddr>`, `RunningProxy::api_addr()`), `crates/cli/src/main.rs` (`run --api [PORT]`, default 7777; `api [--port N] SESSION_DIR…` to serve stored sessions without a proxy), `README.md`.

**Interfaces — Consumes:** `SessionReader` (entries, raw JSON, body paths, connections, events).

Endpoints (stage 2 part of the spec's table; `GET` only, JSON, `active` = the running session / its newest entry, or the last directory given to `api`):

| Request | Answer |
|---|---|
| `/sessions`, `/sessions/{s}` | `{"id","name","entryIds":[…]}`; id is the session directory's name |
| `/sessions/{s}/entries`, `/sessions/{s}/entries/{e}` | entries as in the spec: `id` (the six-digit seq), `url`, `clientAddr`, `remoteAddr` (null if unknown), `httpVersion`, `isPush` false, `request {method,path,httpVersion,headers:[[n,v],…],body:<base64 or null>}`, `response` (same shape with `statusCode`; null when none), `isWebSocket`, `tls {connectionId,tlsVersion,cipherSuite,ja3:{string,hash},ja4:{raw,hashed}}` or null, `http2 {connectionId,streamId}` or null, `timings`, `process` null, plus ours: `outcome`, `error`, `identity`, `notes`. The list leaves bodies out unless `?bodies=1`. |
| `/tls/{conn}`, `/http2/{conn}`, `/http2/{conn}/streams/{stream}` | the connection's `tls` events; its stream ids; one stream's `h2` events in order (`0` = connection level). `?session=` chooses the session, default `active`. |

- [ ] **Step 1:** `tests/api.rs` against a session written by a real run through the proxy (one HTTP/1 and two HTTP/2 exchanges on one connection): each endpoint's JSON has exactly the fields above with the values of the run; headers keep order and casing; a body round-trips through base64; an in-flight exchange is listed with `response: null`; unknown session/entry/connection is `404` with `{"error":…}`; `POST` is `405`. Security: a request whose `Host` is not `127.0.0.1:port`, `localhost:port` or `[::1]:port` is `403`; a request with an `Origin` header is `403`; no response carries `Access-Control-Allow-Origin`; `Config.api` with a non-loopback address is refused at start; the listener sets no `SO_REUSEPORT`. A slow or silent API client is dropped after the head timeout and never blocks the proxy. Red.
- [ ] **Step 2:** Implement with the crate's own HTTP/1 parser on its own listener and task set; responses `Connection: close`. It reads the files through `SessionReader` on each request (no cache to go stale) and never writes.
- [ ] **Step 3:** CLI and README ("Data API" section: endpoints, the powhttp counterpart of each, what is not there yet — WebSocket messages, bookmarks, highlights, selection — and that it serves credentials in clear text to anything on this machine that can open the port). The banner gains `data api     http://127.0.0.1:7777`.
- [ ] **Step 4:** `cargo test --workspace`, `cargo build --workspace --all-targets` — Expected: green, no warnings.

## Order

Tasks 1 and 2 are independent (different crates' files) and run together. Task 3 needs both. Tasks 4 and 5 need Task 3 and are independent of each other apart from `main.rs` and `README.md`, where each adds its own section.
