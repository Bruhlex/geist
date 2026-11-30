# Geist, Stage 1 (Core + CLI + Session Files) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A standalone Rust program, `geist`, that intercepts HTTP and HTTPS from any program pointed at it, forwards it to the site through a browser-emulating client, and writes every exchange to a session directory an agent can read — driven entirely from the command line.

**Architecture:** A Cargo workspace `geist/` with a UI-free library crate `core` and one binary crate. The core accepts connections itself (HTTP proxy and SOCKS5), terminates TLS with a leaf certificate issued per SNI by its own CA, parses HTTP/1 with its own order- and case-preserving codec, serves HTTP/2 with the `h2` crate, forwards through `wreq` with one fixed emulation profile, and writes a two-layer session (lossless `raw/`, readable `index.jsonl` + `http/`). A Unix control socket gives `status`, `stop` and `attach`.

**Tech Stack:** Rust 1.99 (edition 2024), tokio, rustls + tokio-rustls (server side), rcgen, httparse, h2, wreq + wreq-util (upstream), clap, serde/serde_json.

**Spec:** `docs/superpowers/specs/2026-11-29-geist-design.md` — this plan covers its stage 1 only.

**Not in this plan:** WebSocket recording (an upgrade is tunnelled opaquely), ClientHello capture and fingerprints, the frame-level HTTP/2 server, mirrored upstream identity, `tls/` files, client process names, the window, rules/repeat/compose/breakpoints, `ca serve`, `system-proxy`, HAR export, WireGuard, HTTP/3.

## Verified facts (2026-11-29)

Toolchain on this machine: `cargo 1.99.1`, `rustc 1.99.1`; `gui-rune` uses `edition = "2024"`.

| Crate | Pin | What the plan relies on (checked in the source or on crates.io) |
|---|---|---|
| `wreq` | `=0.16.1` | Read in `~/.cargo/registry`. `rust-version = 1.98`, BoringSSL via `btls`. `ClientBuilder`: `emulation(..)`, `redirect(redirect::Policy::none())`, `proxy(Proxy::all(url)?)`, `no_proxy()`, `tls_cert_store(CertStore)`, `connect_timeout`, `timeout`. `RequestBuilder`: `headers(HeaderMap)`, `orig_headers(OrigHeaderMap)`, `default_headers(false)`, `version(Version)`, `body(..)`. `Body::wrap_stream` and `Response::bytes_stream()` need feature `stream`. `Response`: `status()`, `version()`, `headers()`. Without the features `gzip`/`brotli`/`zstd`/`deflate`/`cookies` there is no automatic decompression and no cookie jar — they stay off. crates.io also lists a `6.0.0-rc` line; the web says that line is frozen and `0.1x` is current. Pin exactly. |
| `wreq-util` | `=0.2.0` | Read locally. `wreq_util::Emulation` with variants `Chrome100`…`Chrome149`, Firefox, Safari…; feature `emulation-serde` gives the names `chrome_149` etc. for parsing a profile from a string. Newest Chrome present: `chrome_149`. |
| `wreq::header::OrigHeaderMap` | — | `new()`, `insert(name)` keeps the original spelling and the insertion order. It is keyed by header name: two lines of the same name cannot be kept apart by another header (see Task 5). |
| `rcgen` | `0.14.10` | crates.io. 0.14 signs with an `Issuer` built from the CA's params and key; a leaf is `params.signed_by(&leaf_key, &issuer)`. **Confirm the exact 0.14.10 signatures on docs.rs in Task 1 step 1 before writing code.** |
| `rustls` / `tokio-rustls` | `0.23` / `0.26.6` | `tokio_rustls::LazyConfigAcceptor` reads the ClientHello (SNI, offered ALPN) before a `ServerConfig` is chosen. Use rustls with the **`ring`** provider (`default-features = false`): `wreq` links BoringSSL, and rustls' default `aws-lc-rs` exports overlapping C symbols. |
| `h2` | `0.4.21` | `h2::server::handshake(io)`; requests arrive as `http::Request<RecvStream>` — a `HeaderMap`, so cross-name order is not the client's. |
| `httparse` | `1.10.1` | Returns headers in order with the original name bytes. |
| `tokio` `1.54`, `clap` `4.6`, `serde` `1`, `serde_json` `1`, `time` `0.3`, `regex` `1`, `tempfile` `3` (dev), `flate2`/`brotli`/`zstd` (rendering only) | | |

The readable session layer mirrors the Go inspector (`internal/devtools/recorder_on.go`): index keys `seq, t, kind, role, method, url, status, ms, req_bytes, res_bytes, err?, incomplete?, file`; detail file = header line, timing line `15:04:05.000  →  15:04:05.000  (N ms, headers after N ms)`, `>>> REQUEST (…)`, `<METHOD> <URL>`, `name: value` lines, blank, body, `<<< RESPONSE`, status, headers, body, `<<< ERROR` + text on failure; JSON bodies indented two spaces; `\r`/`\n` in header values escaped; index JSON without HTML escaping.

## Global Constraints

- Everything lives in `geist/`. It shares no code with `gui-rune` or the Go engine. Rust only.
- **Do not commit.** The user commits.
- **Tests touch nothing outside their temp directories:** no real sites, no real keychain, no system proxy, no fixed ports (bind `127.0.0.1:0`). `ca install`/`uninstall` are tested through a fake command runner only.
- **The CA private key never leaves the machine:** generated under the config dir, file mode `0600`, directory `0700`; never printed, never written into a session.
- **A recording must not lie:** the request head in `raw/` and `http/` is what the client sent. Where the proxy normalised (HTTP/2 header order, response header casing) or could not reproduce the client's head upstream, the record says so.
- **No silent translation between HTTP versions.** Upstream uses the version the client speaks.
- Listeners bind to `127.0.0.1` unless `--lan` is given.
- Session directories are `0700`, files `0600`: they hold cookies and credentials in clear text.
- Run all `cargo` commands from `geist`.

## Review Focus

1. **Bodies that are huge or never end** (a 500 MB download, server-sent events): streamed to the client as they arrive and to `raw/` as they pass, never held in memory; a client that disconnects mid-body leaves a complete record marked incomplete. → Task 6, `streams_body_before_upstream_finishes`, `client_disconnect_mid_body_is_recorded_incomplete`.
2. **An upstream proxy is configured:** every byte to the site goes through it — including the ALPN probe — and environment or system proxy settings are ignored, so the proxy can never be pointed at itself. → Task 5, `ignores_environment_proxy`; Task 7, `probe_goes_through_upstream_proxy`.
3. **Hostile or broken client input** (a 1 MB header block, a garbage request line, CONNECT followed by non-TLS bytes, a client that hangs up mid-handshake): the connection gets a `400` or is closed, the proxy keeps serving others, the failure is recorded. → Task 6, `malformed_head_gets_400_and_proxy_survives`; Task 7, `connect_then_garbage_is_tunnelled_or_closed_not_a_crash`.
4. **The site and the client disagree on protocol** (client offers h2, site speaks only HTTP/1.1; or the probe is off): the client is offered what the site speaks; with the probe off a mismatch is a recorded error, never a translated request. → Task 7, `alpn_offered_to_client_follows_site`, `probe_off_mismatch_is_an_error_not_a_translation`.
5. **The proxy dies mid-session** (`kill -9`, a panic): everything finished before that is readable with `show`, and the next start replaces the dead process's control socket. → Task 10, `session_is_readable_after_kill`, `stale_control_socket_is_replaced`.

---

## File Structure

```
geist/
  Cargo.toml                  workspace: members crates/core, crates/cli; edition 2024; shared dependency versions
  README.md                   what it is, the commands, the session layout, the warning about its contents
  crates/core/                library crate `geist_core`
    src/lib.rs                module list, `Config`, `Proxy::start`
    src/ca.rs                 the CA: create, load, issue leaf per host
    src/trust.rs              macOS keychain commands behind a runner trait
    src/http1.rs              HTTP/1 heads and body framing, order and case kept
    src/session.rs            the two-layer session store
    src/render.rs             the readable `.txt` and index line
    src/upstream.rs           forwarding through wreq
    src/listener.rs           accept loop, HTTP proxy requests, CONNECT, what-is-this-connection
    src/tls.rs                TLS termination, ALPN probe, passthrough decision
    src/h2_inbound.rs         HTTP/2 server side on the h2 crate
    src/socks5.rs             SOCKS5 handshake
    src/control.rs            control socket: status, stop, attach
    tests/common/mod.rs       local origin servers (raw TCP, TLS h1, TLS h2), a fake upstream proxy, a raw client
    tests/*.rs                integration tests named in the tasks
  crates/cli/
    src/main.rs               clap commands: run, status, stop, attach, ca, show, grep
    tests/cli.rs              command-level tests
```

---

### Task 1: Workspace and certificate authority

**Files:**
- Create: `geist/Cargo.toml`, `crates/core/Cargo.toml`, `crates/core/src/lib.rs`, `crates/core/src/ca.rs`, `crates/cli/Cargo.toml`, `crates/cli/src/main.rs` (a `main` that prints the version)
- Test: unit tests in `ca.rs`

**Interfaces:**
- Produces:
  ```rust
  pub struct Ca { /* cert, issuer, leaf cache */ }
  impl Ca {
      pub fn load_or_create(dir: &Path) -> io::Result<Ca>;   // dir/ca.pem, dir/ca.key
      pub fn exists(dir: &Path) -> bool;
      pub fn cert_pem(&self) -> &str;
      pub fn common_name(&self) -> &str;                      // "Geist CA (<hostname>)"
      pub fn leaf(&self, host: &str) -> Arc<rustls::sign::CertifiedKey>;  // cached per host
  }
  pub fn default_config_dir() -> PathBuf;                     // <config dir>/geist
  ```
- CA: ECDSA P-256, valid 10 years, `IsCa` with path length 0. Leaf: ECDSA P-256, SAN = the host (DNS name, or IP when it parses as one), valid from yesterday for 7 days, signed by the CA.

- [ ] **Step 1:** Read docs.rs for `rcgen 0.14.10` (`CertificateParams`, `Issuer`, `KeyPair`, `signed_by`, `self_signed`) and note the exact calls at the top of `ca.rs` as a comment.
- [ ] **Step 2: Write the failing tests:**
  - `creates_ca_with_private_key_mode_0600`: `load_or_create` in a temp dir → `ca.pem` and `ca.key` exist, key mode is `0o600`, dir mode `0o700`.
  - `load_returns_the_same_ca`: second `load_or_create` → identical `cert_pem`.
  - `leaf_verifies_against_ca_for_its_host`: build a rustls client config trusting only `cert_pem`, verify the leaf chain for `example.com` succeeds and for `other.com` fails.
  - `leaf_for_ip_has_ip_san`: `leaf("127.0.0.1")` verifies for that IP.
  - `leaf_is_cached`: two calls for one host return the same `Arc` (pointer equality).
  - `common_name_names_the_machine`: starts with `Geist CA (` and is not `Geist CA ()`.
- [ ] **Step 3: Run to verify failure** — `cargo test -p geist-core ca::` → FAIL (does not compile).
- [ ] **Step 4: Implement.**
- [ ] **Step 5: Run to verify pass** — same command → 6 passed. `cargo build` → no warnings.

### Task 2: Trusting the CA on macOS, and the `ca` commands

**Files:**
- Create: `crates/core/src/trust.rs`
- Modify: `crates/cli/src/main.rs`
- Test: unit tests in `trust.rs`; `crates/cli/tests/cli.rs`

**Interfaces:**
- Consumes: `Ca`.
- Produces:
  ```rust
  pub trait Runner { fn run(&mut self, program: &str, args: &[String]) -> io::Result<i32>; }
  pub struct SystemRunner;                                    // std::process::Command
  pub fn install(ca: &Ca, cert_path: &Path, runner: &mut dyn Runner) -> io::Result<()>;
  pub fn uninstall(ca: &Ca, runner: &mut dyn Runner) -> io::Result<()>;
  ```
- `install` runs exactly `security add-trusted-cert -r trustRoot -k <home>/Library/Keychains/login.keychain-db <cert_path>`; `uninstall` runs `security delete-certificate -c <common name> <same keychain>`. A non-zero exit is an error carrying the code. On a non-macOS target both return an "unsupported on this platform" error without running anything.
- CLI: `geist ca init | install | uninstall | export [--out FILE]`, all taking `--ca-dir DIR` (default `default_config_dir()`). `init` prints the certificate path and the common name and says it already exists if it does. `install` and `uninstall` print the command they are about to run, then run it. `export` writes the PEM to `--out` or stdout. No command ever prints the key.

- [ ] **Step 1: Write the failing tests:**
  - `install_runs_the_documented_security_command` / `uninstall_runs_the_documented_security_command`: with a recording fake `Runner`, the program and argument list equal the strings above.
  - `nonzero_exit_is_an_error`: fake returns `1` → `Err` whose text contains `1`.
  - CLI `ca_init_creates_and_reports` (temp `--ca-dir`): exit 0, stdout contains the path of `ca.pem`; a second run says it exists and leaves the files' contents unchanged.
  - CLI `ca_export_writes_pem_and_no_key`: output starts with `-----BEGIN CERTIFICATE-----` and does not contain `PRIVATE KEY`.
  - There is **no** test that calls `install`/`uninstall` with `SystemRunner`.
- [ ] **Step 2: Run to verify failure** — `cargo test -p geist-core trust:: && cargo test -p geist --test cli ca_` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify pass** — same commands → all pass.

### Task 3: HTTP/1 codec

**Files:**
- Create: `crates/core/src/http1.rs`
- Test: unit tests in `http1.rs`

**Interfaces:**
- Produces:
  ```rust
  pub struct Header { pub name: String, pub value: Vec<u8> }           // name exactly as received
  pub struct RequestHead { pub method: String, pub target: String, pub version: u8, pub headers: Vec<Header>, pub raw: Vec<u8> }
  pub struct ResponseHead { pub status: u16, pub reason: String, pub version: u8, pub headers: Vec<Header> }
  pub enum Framing { None, Length(u64), Chunked, UntilClose }
  pub const MAX_HEAD: usize = 64 * 1024;
  pub enum HeadError { TooLarge, Malformed(String), Closed }
  pub async fn read_request_head<R: AsyncRead + Unpin>(r: &mut BufReader<R>) -> Result<RequestHead, HeadError>;
  pub fn request_framing(head: &RequestHead) -> Framing;
  pub fn response_framing(request_method: &str, head: &ResponseHead) -> Framing;
  pub fn write_response_head(head: &ResponseHead) -> Vec<u8>;           // order and case as given
  pub struct BodyReader<R> { /* yields decoded body chunks for Length / Chunked / UntilClose */ }
  pub fn header<'a>(headers: &'a [Header], name: &str) -> Option<&'a [u8]>;  // case-insensitive, first
  ```
- `raw` is the head's bytes exactly as read, up to and including the blank line.
- Chunked bodies are de-chunked (transfer coding belongs to the hop); content codings (gzip, br) are left alone.

- [ ] **Step 1: Write the failing tests:**
  - `keeps_order_and_case`: `GET /a HTTP/1.1\r\nhOsT: x\r\nX-B: 2\r\nx-a: 1\r\n\r\n` → headers `[("hOsT","x"),("X-B","2"),("x-a","1")]`, `raw` equals the input bytes.
  - `duplicate_and_mixed_case_headers_survive`: `Cookie: a=1`, `X: y`, `cookie: b=2` → three headers in that order with those spellings.
  - `head_over_64k_is_too_large`, `garbage_request_line_is_malformed`, `eof_before_blank_line_is_closed`.
  - `head_split_across_reads_parses`: the same head delivered one byte at a time.
  - `framing_rules`: `Content-Length: 5` → `Length(5)`; `Transfer-Encoding: chunked` → `Chunked`; neither on a request → `None`; response to `HEAD`, and status `204`/`304` → `None`; response with neither header → `UntilClose`.
  - `chunked_body_is_dechunked`: `4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n` → `Wikipedia`, and the reader stops exactly at the end (the next request on the connection is still readable).
  - `write_response_head_keeps_order_and_case`.
- [ ] **Step 2: Run to verify failure** — `cargo test -p geist-core http1::` → FAIL.
- [ ] **Step 3: Implement** on `httparse` for the head; the body reader by hand.
- [ ] **Step 4: Run to verify pass** — same command → all pass.

### Task 4: Session store and rendering

**Files:**
- Create: `crates/core/src/session.rs`, `crates/core/src/render.rs`
- Test: unit tests in both

**Interfaces:**
- Consumes: `http1::Header`.
- Produces:
  ```rust
  pub struct Session { /* dir, next seq, index file, attach subscribers */ }
  impl Session {
      pub fn create(dir: &Path) -> io::Result<Arc<Session>>;      // dir, raw/, http/ ; 0700
      pub fn open(dir: &Path) -> io::Result<SessionReader>;       // for show / grep
      pub fn dir(&self) -> &Path;
      pub fn begin(self: &Arc<Self>, meta: ExchangeMeta) -> io::Result<ExchangeWriter>;
      pub fn tunnel(&self, t: TunnelRecord) -> io::Result<()>;    // passthrough / opaque connections
      pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<String>;  // index lines as written
      pub fn count(&self) -> u64;
  }
  pub struct ExchangeMeta { pub client: String, pub host: String, pub method: String, pub url: String,
                            pub proto: String, pub upstream: String, pub req_headers: Vec<Header>,
                            pub req_headers_normalised: bool }
  impl ExchangeWriter {
      pub fn seq(&self) -> u64;
      pub fn request_body(&mut self, chunk: &[u8]) -> io::Result<()>;   // appended to raw/NNNNNN.req as it passes
      pub fn response_head(&mut self, status: u16, headers: Vec<Header>);
      pub fn response_body(&mut self, chunk: &[u8]) -> io::Result<()>;  // appended to raw/NNNNNN.res
      pub fn note(&mut self, text: &str);                               // e.g. "upstream header order differs: …"
      pub fn finish(self, outcome: Outcome) -> io::Result<()>;          // Complete | Incomplete | Failed(String)
  }
  ```
- Dropping an `ExchangeWriter` without `finish` finishes it as `Incomplete`.
- Layout written at `finish`, in this order so a reader never sees an index line without its files: `raw/NNNNNN.json`, `http/NNNNNN.txt`, then one `write` of the index line.
  - `raw/NNNNNN.json`: `{seq, start, headers_at, end, client, host, method, url, proto, upstream, req_headers:[[name,value],…], req_headers_normalised, status, res_headers:[[name,value],…], res_headers_normalised:true, req_bytes, res_bytes, outcome, error, notes:[…]}`; header values that are not UTF-8 are written as `{"base64":"…"}`.
  - `raw/NNNNNN.req` / `.res`: the bodies, byte for byte, written as they pass; absent when empty.
  - `index.jsonl` line: `{"seq":N,"t":RFC3339 ms,"kind":"http","client":…,"host":…,"role":"proxy","method":…,"url":…,"status":N,"ms":N,"req_bytes":N,"res_bytes":N,"proto":…,"upstream":…,"file":"http/NNNNNN.txt","raw":"raw/NNNNNN.json"}` plus `err` and `incomplete` only when set. A tunnel: `{"seq":N,"t":…,"kind":"tunnel","client":…,"host":…,"reason":"passthrough"|"not tls"|…,"up_bytes":N,"down_bytes":N,"ms":N}`.
  - `http/NNNNNN.txt`: header line `#N  client <client>  host <host>  role proxy  upstream <upstream>  <proto>`; the timing line in the inspector's format; notes, one per line; `>>> REQUEST (as the client sent it)` or `>>> REQUEST (as the client sent it; header order normalised by the HTTP/2 server)`; `<METHOD> <URL>`; headers; body; `<<< RESPONSE (header names and order as the upstream client returned them)`; status; headers; body; `<<< ERROR` + text when failed.
  - Body rendering in the `.txt`: decoded for `content-encoding` gzip/deflate/br/zstd when that succeeds; text up to 256 KB then `… <n> more bytes in raw/NNNNNN.res`; valid JSON indented two spaces; not text → `[binary, <n> bytes, see raw/NNNNNN.res]`.

- [ ] **Step 1: Write the failing tests:**
  - `writes_all_three_layers_with_exact_values`: one POST exchange → the index line parses to the fields above with the values given; `raw/000001.req`/`.res` equal the bytes passed in; the `.txt` equals a golden string in the test.
  - `raw_bodies_are_byte_exact`: a gzip-encoded JSON response → `.res` is the compressed bytes; the `.txt` shows the JSON, indented.
  - `binary_body_placeholder_points_at_raw`, `long_text_is_cut_in_txt_only` (300 KB → `.res` has 300 KB, `.txt` ends with `… 51200 more bytes in raw/000001.res`).
  - `header_value_with_newline_is_escaped_in_txt_and_exact_in_json`.
  - `non_utf8_header_value_round_trips_through_json`.
  - `normalised_request_is_labelled`.
  - `dropped_writer_is_recorded_incomplete`: drop without `finish` → index line has `"incomplete":true`, files exist.
  - `index_line_appears_after_its_files`: a subscriber receiving the line finds both files already present.
  - `concurrent_exchanges_get_distinct_seq_and_whole_lines`: 50 tasks × 20 exchanges → 1,000 valid JSON lines, distinct `seq`.
  - `directory_and_files_are_private`: modes `0700` / `0600`.
  - `reader_lists_and_loads`: `Session::open` returns the index entries in `seq` order and the detail text for a `seq`.
- [ ] **Step 2: Run to verify failure** — `cargo test -p geist-core session:: && cargo test -p geist-core render::` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify pass** — same command → all pass.

### Task 5: Upstream through wreq

**Files:**
- Create: `crates/core/src/upstream.rs`, `crates/core/tests/common/mod.rs` (origin servers)
- Test: `crates/core/tests/upstream.rs`

**Interfaces:**
- Consumes: `http1::Header`.
- Produces:
  ```rust
  pub struct UpstreamConfig { pub profile: String,            // "chrome_149"
                              pub proxy: Option<String>,       // http://…, socks5://…
                              pub extra_roots_pem: Option<String>,   // --upstream-ca, for local test origins
                              pub connect_timeout: Duration }
  pub const DEFAULT_PROFILE: &str = "chrome_149";
  pub struct Upstream { /* one wreq::Client */ }
  impl Upstream {
      pub fn new(cfg: &UpstreamConfig) -> Result<Upstream, UpstreamError>;   // unknown profile is an error naming valid ones
      pub fn label(&self) -> &str;                                            // "profile:chrome_149"
      pub async fn send(&self, req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError>;
  }
  pub struct UpstreamRequest { pub method: String, pub url: String, pub version: HttpVersion,   // H1 | H2
                               pub headers: Vec<Header>, pub body: Option<BodyStream> }
  pub struct UpstreamResponse { pub status: u16, pub version: HttpVersion, pub headers: Vec<Header>,
                                pub body: BodyStream,
                                pub reordered: Option<String> }   // why the head sent differs from the client's, if it had to
  pub fn common::origin_raw_h1() -> RawOrigin;      // tests: records each request head as bytes
  pub fn common::origin_tls(alpn: &[&str]) -> TlsOrigin;   // tests: own test CA, h1 and/or h2
  ```
- The client is built with: the emulation profile, `redirect(Policy::none())`, **`no_proxy()` when no proxy is configured** (environment and system proxies are never used) or `proxy(Proxy::all(..))` when one is, `tls_cert_store` with the default roots plus `extra_roots_pem`, no cookie store, no decompression.
- Each request: `version(..)` forced to the client's, `default_headers(false)` so the profile adds no headers of its own, `headers` + `orig_headers` in the client's order and spelling. Hop-by-hop request headers `Proxy-Connection`, `Proxy-Authorization`, `Connection`, `Keep-Alive`, `TE`, `Upgrade`, `Transfer-Encoding` are not forwarded.
- `OrigHeaderMap` is keyed by name. When the client sent two lines of one name with a different header between them, they cannot be reproduced in place: `reordered` says which name, and the caller notes it on the exchange.

- [ ] **Step 1: Write the failing tests:**
  - `forwards_headers_in_client_order_and_case`: to `origin_raw_h1`, headers `X-b: 2`, `aCCept: */*`, `x-A: 1` on a POST with a 3-byte body → in the head the origin received, those three lines appear in that order with those spellings, `Host` is present once, and `content-length: 3` (any case) is present.
  - `adds_no_headers_of_its_own`: a request with only `Host` and `X-Only: 1` → the origin's head has no `user-agent`, `accept`, `accept-encoding`, `sec-ch-ua` line.
  - `hop_by_hop_headers_are_not_forwarded`: `Proxy-Connection`, `Proxy-Authorization` absent at the origin.
  - `does_not_follow_redirects`: origin answers `302` → response status `302`, origin saw one request.
  - `does_not_decompress`: origin sends gzip bytes with `content-encoding: gzip` → the body stream yields those exact bytes.
  - `forces_the_clients_http_version`: `origin_tls(["h2","http/1.1"])` with `version: H1` → origin saw HTTP/1.1; with `H2` → HTTP/2; `origin_tls(["http/1.1"])` with `H2` → `Err`, origin saw no request.
  - `ignores_environment_proxy`: with `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` set to a dead port, a request to the origin still succeeds.
  - `uses_the_configured_proxy`: with a local fake HTTP proxy from `common`, the proxy saw the `CONNECT`/request and the origin saw the request.
  - `non_adjacent_duplicate_headers_are_reported`: `Cookie: a`, `X: y`, `Cookie: b` → `reordered` is `Some` and names `Cookie`.
  - `unknown_profile_is_an_error_listing_some_valid_names`; `default_profile_parses`.
  - `tls_inbound_and_boringssl_upstream_link_together`: one test process does a rustls server handshake (`origin_tls`) and a wreq request — proves the two TLS stacks coexist.
- [ ] **Step 2: Run to verify failure** — `cargo test -p geist-core --test upstream` → FAIL.
- [ ] **Step 3: Implement.** If a `forwards_headers_…` assertion cannot be met with wreq 0.16.1 as it is, stop and report which line differs rather than weakening the test.
- [ ] **Step 4: Run to verify pass** — same command → all pass.

### Task 6: HTTP proxy listener, plain HTTP end to end

**Files:**
- Create: `crates/core/src/listener.rs`
- Modify: `crates/core/src/lib.rs`
- Test: `crates/core/tests/plain_http.rs`

**Interfaces:**
- Consumes: Tasks 3, 4, 5.
- Produces:
  ```rust
  pub struct Config { pub listen: SocketAddr, pub socks: Option<SocketAddr>, pub ca_dir: PathBuf,
                      pub session_dir: PathBuf, pub upstream: UpstreamConfig,
                      pub passthrough: Vec<String>, pub focus: Vec<String>,
                      pub probe: Probe,                      // Rustls | Off
                      pub control: Option<PathBuf> }
  pub struct Proxy;
  impl Proxy { pub async fn start(cfg: Config) -> io::Result<RunningProxy>; }
  impl RunningProxy { pub fn http_addr(&self) -> SocketAddr; pub fn socks_addr(&self) -> Option<SocketAddr>;
                      pub fn session(&self) -> &Arc<Session>; pub async fn stop(self); }
  pub(crate) async fn serve_http1<IO>(io: IO, scheme: &str, authority: Option<&str>, ctx: &ConnCtx) where IO: AsyncRead + AsyncWrite + Unpin;
  ```
- An absolute-form request (`GET http://host/path`) is forwarded as plain HTTP. An origin-form request on the proxy port gets `400`. Keep-alive: requests are served one after another on a connection until the client closes or a response is framed by close.
- Bodies are streamed both ways: request body chunks go to the upstream and to `ExchangeWriter::request_body` as read; response chunks go to the client and to `response_body` as they arrive. The response to the client keeps the upstream's status, reason and headers, with framing re-declared by the proxy (`Content-Length` when the upstream gave one, else `Transfer-Encoding: chunked`).
- `client` in the record is the peer address `ip:port`.
- A head error (`TooLarge`, `Malformed`) is answered `400 Bad Request` with a one-line text body, recorded as a failed exchange with method `-`, and the connection is closed.

- [ ] **Step 1: Write the failing tests** (a raw TCP client writing bytes to the proxy; `origin_raw_h1` as the site):
  - `forwards_and_records_a_plain_request`: POST with body through the proxy → the client receives the origin's status and body; the session has one index line with that method, URL, status and sizes; `raw/000001.json` `req_headers` equal the client's lines in order and spelling.
  - `two_requests_on_one_connection`.
  - `origin_form_request_gets_400`.
  - `malformed_head_gets_400_and_proxy_survives`: a 1 MB header block → `400`; a garbage line → `400`; then a normal request on a new connection succeeds; the session has three lines, two with `err`.
  - `streams_body_before_upstream_finishes`: the origin sends 1 MB, waits for a signal, then sends the rest → the client has received the first megabyte before the test releases the origin.
  - `client_disconnect_mid_body_is_recorded_incomplete`: client closes after part of a 10 MB response → the index line has `"incomplete":true` and `raw/….res` holds what was forwarded.
  - `upstream_failure_is_502_and_recorded`: origin closed → client gets `502 Bad Gateway`, index line has `err`.
  - `non_adjacent_duplicates_are_noted_on_the_exchange`: the `.txt` contains the note from `UpstreamResponse::reordered`.
- [ ] **Step 2: Run to verify failure** — `cargo test -p geist-core --test plain_http` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify pass** — same command → all pass.

### Task 7: CONNECT, TLS termination, the ALPN probe, passthrough

**Files:**
- Create: `crates/core/src/tls.rs`
- Modify: `crates/core/src/listener.rs`
- Test: `crates/core/tests/https.rs`

**Interfaces:**
- Consumes: Tasks 1, 5, 6.
- Produces:
  ```rust
  pub(crate) enum Probe { Rustls, Off }
  pub(crate) struct AlpnCache;                                   // per host:port, for the life of the proxy
  pub(crate) async fn probe_alpn(host: &str, port: u16, via: Option<&str>) -> io::Result<Vec<String>>;
  pub(crate) fn intercepts(host: &str, passthrough: &[String], focus: &[String]) -> bool;
  pub(crate) async fn after_connect<IO>(io: IO, host: &str, port: u16, ctx: &ConnCtx);   // also used by SOCKS5
  ```
- `CONNECT host:port` is answered `HTTP/1.1 200 Connection established\r\n\r\n`, then `after_connect` looks at the first bytes without consuming them:
  - a TLS record (first byte `0x16`) and the host is intercepted → terminate TLS;
  - a TLS record and the host is not intercepted → opaque tunnel, recorded with reason `passthrough`;
  - an HTTP/1 request line → `serve_http1` with scheme `http`;
  - anything else → opaque tunnel, reason `not tls`.
- `intercepts`: a pattern matches exactly or as `*.suffix`. With `focus` non-empty only focus hosts are intercepted; `passthrough` always wins.
- TLS termination: `LazyConfigAcceptor` reads the ClientHello; the certificate is `Ca::leaf(sni or CONNECT host)`; the ALPN offered to the client is the intersection of what it offered and what the site speaks (`AlpnCache`, filled by `probe_alpn`), preferring `h2`. Then HTTP/1 → `serve_http1` with scheme `https`; `h2` → Task 8 (until then, only `http/1.1` is offered).
- `probe_alpn` (`Probe::Rustls`): one TLS handshake to the site offering `h2` and `http/1.1`, certificate not verified, closed without sending a request; through the upstream proxy when one is configured (`CONNECT` for http proxies, SOCKS5 otherwise). **This is a non-browser ClientHello the site sees once per host per run; the README says so.** `Probe::Off`: the client is offered what it asked for and the upstream is forced to the same version.
- An opaque tunnel is a byte copy both ways to the site (through the upstream proxy if configured), with counts.

- [ ] **Step 1: Write the failing tests** (client = `wreq` with the proxy set and trusting the test CA dir's `ca.pem`; site = `origin_tls` with its own test root passed as `extra_roots_pem`):
  - `intercepts_https_and_records_it`: GET through the proxy → 200 with the origin's body; the client verified a certificate issued by our CA for the origin's name; the index line's `url` starts with `https://`.
  - `client_header_order_and_case_reach_the_record_over_tls` (raw TLS client writing a head by hand): `raw/….json` `req_headers` equal the bytes written.
  - `passthrough_host_is_not_intercepted`: with the host on the passthrough list the client sees the **origin's** certificate, the session has one `tunnel` line with reason `passthrough` and non-zero byte counts, and no `http` line.
  - `focus_limits_interception`: with `focus = ["other.test"]` this host is tunnelled.
  - `wildcard_patterns_match_subdomains_only`: unit test of `intercepts`.
  - `alpn_offered_to_client_follows_site`: origin speaks only `http/1.1`, client offers `h2, http/1.1` → negotiated with the client: `http/1.1`.
  - `probe_result_is_cached`: two connections to one host → the origin saw one probe handshake (count handshakes without a request).
  - `probe_goes_through_upstream_proxy`: with a fake upstream proxy configured, the origin sees connections only from the fake proxy, and the fake proxy saw the probe's `CONNECT`.
  - `probe_off_mismatch_is_an_error_not_a_translation`: `Probe::Off`, origin `http/1.1` only, client forces h2 (enabled after Task 8; until then assert the HTTP/1 path with `Probe::Off` works) → client gets `502`, index line has `err`, origin saw no request.
  - `connect_then_garbage_is_tunnelled_or_closed_not_a_crash`: random bytes after CONNECT → recorded as a `tunnel` with reason `not tls`; the proxy serves the next connection.
  - `client_hangup_mid_handshake_is_survived`.
- [ ] **Step 2: Run to verify failure** — `cargo test -p geist-core --test https` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify pass** — same command → all pass.

### Task 8: HTTP/2 inbound

**Files:**
- Create: `crates/core/src/h2_inbound.rs`
- Modify: `crates/core/src/tls.rs` (offer `h2`)
- Test: `crates/core/tests/h2.rs`

**Interfaces:**
- Consumes: Tasks 4, 5, 7.
- Produces: `pub(crate) async fn serve_h2<IO>(io: IO, authority: &str, ctx: &ConnCtx)`.
- Each stream is one exchange: URL from `:scheme`, `:authority`, `:path`; `req_headers` are the pseudo-headers then the regular headers in the order the `h2` crate yields them, recorded with `req_headers_normalised: true`; upstream version `H2`; streams are served concurrently; bodies streamed with flow control released as the upstream consumes.
- A response is sent with the upstream's status and headers minus connection-specific ones (`connection`, `keep-alive`, `transfer-encoding`, `upgrade`).

- [ ] **Step 1: Write the failing tests** (client = `wreq` forced to HTTP/2 through the proxy; site = `origin_tls(["h2"])`):
  - `h2_request_is_forwarded_as_h2_and_recorded`: origin saw HTTP/2; index line `proto` is `HTTP/2.0`.
  - `h2_request_headers_are_marked_normalised`: the `.txt` request block header says `header order normalised by the HTTP/2 server`, and the pseudo-headers are listed.
  - `concurrent_streams_do_not_block_each_other`: one slow and one fast request on one connection → the fast one completes first; two index lines.
  - `h2_post_body_reaches_origin_exactly` (2 MB random body, byte-equal at the origin and in `raw/….req`).
  - `stream_reset_by_client_is_recorded_incomplete`.
  - `probe_off_mismatch_is_an_error_not_a_translation` — now with a real h2 client (see Task 7).
- [ ] **Step 2: Run to verify failure** — `cargo test -p geist-core --test h2` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify pass** — `cargo test -p geist-core --test h2 --test https` → all pass.

### Task 9: SOCKS5 listener

**Files:**
- Create: `crates/core/src/socks5.rs`
- Modify: `crates/core/src/listener.rs`
- Test: `crates/core/tests/socks.rs`

**Interfaces:**
- Consumes: `after_connect` (Task 7).
- Produces: `pub(crate) async fn handshake<IO>(io: &mut IO) -> io::Result<(String, u16)>` — SOCKS5, method "no authentication", command `CONNECT`, address types IPv4, IPv6 and domain. It replies success with a zero bind address and returns the target; anything else gets the matching SOCKS error reply and an `Err`.

- [ ] **Step 1: Write the failing tests:**
  - `socks5_domain_connect_is_intercepted_like_http_connect`: `wreq` client with `socks5h://` proxy → 200, one `http` index line.
  - `socks5_ipv4_and_ipv6_targets_parse` (unit, on byte buffers).
  - `socks4_or_bind_is_refused_with_an_error_reply`: version `4` → connection closed; command `BIND` → reply code `0x07`.
  - `auth_required_methods_only_is_refused`: client offering only username/password → reply `0xFF`.
- [ ] **Step 2: Run to verify failure** — `cargo test -p geist-core --test socks && cargo test -p geist-core socks5::` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify pass** — same command → all pass.

### Task 10: Control socket and the `run`, `status`, `stop`, `attach` commands

**Files:**
- Create: `crates/core/src/control.rs`
- Modify: `crates/core/src/lib.rs`, `crates/cli/src/main.rs`
- Test: `crates/core/tests/control.rs`, `crates/cli/tests/cli.rs`

**Interfaces:**
- Consumes: `RunningProxy`, `Session::subscribe`.
- Produces: a Unix socket (mode `0600`) speaking one JSON object per line.
  - `{"cmd":"status"}` → `{"ok":true,"pid":N,"http":"127.0.0.1:8888","socks":"127.0.0.1:8889"|null,"session":"<dir>","exchanges":N,"upstream":"profile:chrome_149"}`
  - `{"cmd":"stop"}` → `{"ok":true}`, then the proxy shuts down: listeners closed, in-flight exchanges finished as incomplete, socket file removed.
  - `{"cmd":"attach"}` → `{"ok":true}`, then every index line as it is written, until the client disconnects.
  - anything else → `{"ok":false,"error":"unknown command"}`.
- Default socket path `/tmp/geist-<http port>.sock` (short on purpose: Unix socket paths are limited to about 100 bytes). On start, an existing socket file that nobody answers on is removed; one that answers is an error "a proxy is already running on this port".
- CLI:
  - `run [--listen 127.0.0.1:8888] [--socks 127.0.0.1:8889 | --no-socks] [--lan] [--profile chrome_149] [--upstream-proxy URL] [--upstream-ca FILE] [--passthrough HOST]… [--focus HOST]… [--probe rustls|off] [--session DIR] [--ca-dir DIR] [--control PATH]`. `--lan` replaces the IP of both listeners with `0.0.0.0` and prints a warning. Default session directory `<cache dir>/geist/sessions/<YYYY-MM-DDTHH-MM-SS>-<pid>`. It creates the CA if there is none and prints the listeners, the session directory and the control socket (it does not check whether the CA is trusted — that is `ca install`); then one line per exchange (`seq  status  method  url  ms`). Ctrl-C stops it like `stop`.
  - `status`, `stop`, `attach` take `--control PATH` or `--port N` (default 8888). `attach` prints index lines until interrupted.

- [ ] **Step 1: Write the failing tests:**
  - `status_reports_listeners_session_and_count`.
  - `attach_streams_index_lines_as_they_are_written`: attach, make two requests → two lines received, equal to the lines in `index.jsonl`.
  - `stop_closes_listeners_and_removes_the_socket`: afterwards connecting to the HTTP port fails and the socket file is gone.
  - `unknown_command_is_an_error_reply`.
  - `stale_control_socket_is_replaced`: a leftover socket file with no listener → `start` succeeds.
  - `second_proxy_on_the_same_port_is_refused`.
  - `control_socket_is_private`: mode `0600`.
  - CLI `run_prints_where_it_listens_and_records` (spawn the binary with `--listen 127.0.0.1:0 --no-socks`, temp dirs; read the printed address; make a request; `stop` via the CLI; exit code 0; the session has one line).
  - CLI `session_is_readable_after_kill`: spawn `run`, make two requests, `kill -9` it → `index.jsonl` has two valid lines and both detail files exist.
  - CLI `lan_flag_is_required_for_a_public_bind`: `--listen 0.0.0.0:0` without `--lan` → non-zero exit and a message naming `--lan`.
- [ ] **Step 2: Run to verify failure** — `cargo test -p geist-core --test control && cargo test -p geist --test cli` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify pass** — same commands → all pass.

### Task 11: `show`, `grep`, the README, and the whole thing with curl

**Files:**
- Modify: `crates/cli/src/main.rs`
- Create: `geist/README.md`
- Test: `crates/cli/tests/cli.rs`, `crates/cli/tests/curl.rs`

**Interfaces:**
- Consumes: `Session::open`.
- `show <session> ` prints one line per index entry (`seq  time  status  method  host  path  ms  bytes`, tunnels as `seq  time  tunnel  host  reason`). `show <session> <seq>` prints `http/NNNNNN.txt`; `--raw` prints `raw/NNNNNN.json` instead. An unknown `seq` is exit code 1 with a message.
- `grep <session> <regex> [--body]` prints the `show` line of every exchange whose index line or detail text matches (with `--body`, the raw bodies are searched too, as bytes). No match is exit code 1, like `grep`.
- `<session>` may be a directory or `latest` (the newest directory under the default sessions path).

- [ ] **Step 1: Write the failing tests:**
  - `show_lists_then_prints_one`, `show_unknown_seq_fails`, `show_raw_prints_json`.
  - `grep_finds_by_url_and_by_header_value`, `grep_body_searches_raw_bytes` (a string that exists only inside a gzip-decoded body is found in the `.txt` without `--body`; a byte sequence only in the compressed body is found only with `--body`), `grep_no_match_exits_1`.
  - `latest_resolves_to_the_newest_session`.
  - `curl_through_the_proxy_end_to_end` (skipped with a printed reason when `curl` is not on `PATH`): start `run` on port 0 with a temp CA dir and a `origin_tls(["h2","http/1.1"])` site passed via `--upstream-ca`; run `curl -sS -x http://<proxy> --cacert <ca.pem> https://<origin>/hello -H 'X-Test: 1'` and the same with `--http1.1` → both print the origin's body; `show latest`-style listing has two lines, one `HTTP/2.0` and one `HTTP/1.1`; the HTTP/1.1 exchange's `raw` JSON has `X-Test` spelled as sent.
- [ ] **Step 2: Run to verify failure** — `cargo test -p geist --test cli --test curl` → FAIL.
- [ ] **Step 3: Implement** the two commands and write the README: what the program is; `ca init` / `ca install` and what trusting the CA means; `run` with its flags; pointing a browser or `curl` at it; the session layout (`index.jsonl`, `http/`, `raw/`) with a `grep` example; the limits of this stage (HTTP/2 header order normalised, response header names lower-cased, non-adjacent duplicate headers, the ALPN probe's non-browser hello and `--probe off`, WebSocket tunnelled, no HTTP/3); and the warning that sessions hold cookies and credentials in clear text.
- [ ] **Step 4: Run to verify pass** — same command → all pass.
- [ ] **Step 5: Whole workspace** — `cargo test --workspace 2>&1 | tail -5` → every `test result:` line is `ok`; `cargo build --release` → no warnings; `cargo clippy --workspace --all-targets -- -D warnings` → clean.
- [ ] **Step 6: Report** what was built, the output of step 5, any `forwards_headers_…` limitation found in Task 5, and that nothing was committed.
