# Geist Stage 3 (Window) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give Geist its window (structure and sequence views, viewers, filter, find,
TLS and HTTP/2 tabs) and the core features the window shows that the core does not record
yet: WebSocket messages, the client process, bookmarks/highlights/strikethrough/selection,
system proxy on/off and certificate help for phones.

**Architecture:** The window is one more interface over the same core. It never gets data
by a private path: it reads the session directory (`SessionReader`) and follows a live run
through the control socket's `attach`, exactly as the CLI does. Tasks 1–4 extend the core,
CLI and Data API and are useful without the window; tasks 5–8 build the window in a new
crate `crates/window` with Rune, with all logic in a Rune-free model that is unit-tested.

**Tech Stack:** Rust 2024, the existing workspace (`core`, `cli`, `fingerprint`), tokio,
`flate2` (already there) for permessage-deflate, `libc` for the macOS process lookup, Rune
at the revision `gui-rune/Cargo.toml` pins (`73bf4e5b540a1998ee8b13ed3f3bf5b471f7a156`).

**Spec:** `docs/superpowers/specs/2026-11-29-geist-design.md` (sections "Window",
"Data API", "Command line", the Charles table rows for stage 3).

## Global Constraints

- Everything in `geist/`. No code shared with `gui-rune/` or the Go engine: what the
  window needs from `gui-rune/src/theme.rs` (colours, type, spacing) is copied, not linked.
  `gui-rune/src/devtools/` is the reference for how a Rune window, its list, its headless
  scenes (`--scene NAME --snap out.png`) and its caches are built.
- No commits, no worktree; work in the tree as it is. Do not touch files outside
  `geist/` and `docs/`.
- Tests never touch the real keychain, the real network settings, real websites, or
  `~/Library/Application Support/geist`; they bind loopback only. `ca install`,
  `ca uninstall` and `system-proxy on|off` are never run for real by a test or an agent:
  only through the `Runner` trait with a fake.
- The CA private key is never served, exported or logged.
- Session directories hold cookies and passwords in clear text: never commit one, never
  paste real ones into a test fixture.
- `cargo build --workspace --all-targets` ends with 0 warnings; `cargo test --workspace`
  is green (375 tests before this plan) at the end of every task.
- Disk is tight (about 4 GB free). Run `df -h /` before a build. Do not change
  `[profile.dev.package."*"]`: it would rebuild BoringSSL and everything else. Optimise
  Rune's own packages by name only. `geist/target/debug/incremental` may be deleted
  when space runs out; under 1.5 GB free, stop and report instead of building.
- Existing file formats only grow: no field of `index.jsonl`, `raw/*.json`,
  `raw/conn/*.json` or a Data API answer is renamed or removed.
- Bytes on the wire are never changed by recording: a tap observes, the copy forwards.

## Decided while planning (the user can overrule)

- The window is its own binary, `geist-window`, so the CLI keeps building without
  Rune. `geist window [ARGS]` starts the binary lying next to it.
- With no proxy answering on the default control socket, the window starts one in-process
  with the defaults of `run`; otherwise it attaches. A session directory given as argument
  is opened read-only.
- Marks live in `marks.json` in the session directory and are written by whoever changes
  them (window or CLI) under a file lock; the proxy does not keep them in memory.
- "Clear" in the window hides what was recorded so far; it deletes no file.
- The rules bar of the design's mock-up belongs to stage 4 and is left out.

## Review Focus

- A WebSocket frame split over several reads, a fragmented message, a 64-bit length, a
  frame larger than the record cap: bytes pass unchanged, the record is marked `truncated`.
  (Task 1: `frames_survive_any_split_of_the_byte_stream`, `oversize_frame_is_forwarded_whole_and_recorded_truncated`.)
- A session of 100,000 exchanges: the model builds in under a second and a filter change
  does not rebuild from disk. (Task 5: `a_hundred_thousand_entries_load_and_filter_quickly`.)
- `marks.json` that is corrupt, or changed by two processes at once: the session still
  opens, the broken file is set aside as `marks.json.broken`, no update is lost.
  (Task 3: `a_corrupt_marks_file_is_set_aside`, `two_writers_lose_no_mark`.)
- The system proxy left on by a killed proxy: the next `run --system-proxy` or
  `system-proxy off` restores what was there before; `off` with no saved state changes
  nothing. (Task 4: `off_restores_exactly_what_on_saved`, `off_without_saved_state_runs_nothing`.)
- A body that is huge, binary, invalid UTF-8 or not what its `content-type` says: the
  viewer shows a capped text or hex and never blocks the window.
  (Task 7: `viewer_falls_back_to_hex_for_bytes_that_are_not_text`, `viewer_caps_what_it_renders`.)
- The proxy dying while the window is attached: the window says so and the session stays
  readable. (Task 5: `the_feed_ending_leaves_the_model_readable_and_marked_stopped`.)

## Formats fixed here

**`raw/ws/NNNNNN.jsonl`** (NNNNNN = the exchange's seq), one line per frame, appended as
frames pass:

```json
{"t":"…","dir":"in"|"out","opcode":"text"|"binary"|"continuation"|"close"|"ping"|"pong"|"0x3","fin":true,"rsv1":false,"masked":true,"length":5,"payload_b64":"aGVsbG8=","truncated":false}
```

`dir` is from the proxy's side as everywhere else: `in` = from the client. `payload_b64`
is the unmasked payload, at most 1 MiB per frame (`WS_RECORD_CAP`); `length` is always the
real length. Nothing is decompressed when recording.

**`index.jsonl`**, new line kinds:

```json
{"kind":"ws","seq":12,"event":"open","extensions":"permessage-deflate; client_max_window_bits"}
{"kind":"ws","seq":12,"event":"close","frames_in":40,"frames_out":38,"bytes_in":…,"bytes_out":…,"code":1000,"reason":""}
{"kind":"recording","on":false}
```

**`conn` index line and `raw/conn/NNNNNN.json`** gain
`"process": {"pid": 4211, "name": "Google Chrome", "path": "/Applications/…"} | null`.

**`marks.json`**:

```json
{"version":1,"entries":{"12":{"bookmark":true,"highlight":"red","strike":false}},"selection":[12,13]}
```

`highlight` is one of `red orange yellow green blue purple pink gray` (powhttp's eight) or absent. An entry with
nothing set is removed from the map.

**Control socket**, new commands: `{"cmd":"record","on":true|false}` →
`{"ok":true,"recording":bool}`; `status` gains `"recording": bool`. While recording is off
the proxy forwards as before and writes no exchange, tunnel or connection.

**Data API**: `GET /sessions/{s}/entries/{e}/websocket` → `{"messages":[…]}` with one
object per message (fragments joined, permessage-deflate inflated when negotiated):
`{"index":0,"direction":"client"|"server","opcode":"text"|"binary"|"close"|"ping"|"pong","time":"…","length":N,"text":"…"|null,"base64":"…"|null,"truncated":bool,"compressed":bool}`.
`?selected` and `?bookmarked` (by presence) and `?highlighted=LIST` (comma-separated
colours and/or `strikethrough`, as powhttp has it; empty = any highlight) on `/entries`
filter by `marks.json` instead of answering 501; each entry gains `"bookmarked"`, `"highlight"`, `"struck"`.
As built in Task 1 the websocket answer follows powhttp instead: a bare array of
`{index, side, startedAt, endedAt, content, opcode, length, truncated, compressed}`, and
`ws::Message` has an extra `end: String`.
The implementer reads https://powhttp.com/docs/data-api/ first and, where its WebSocket or
selection shapes differ from the above in field names, follows powhttp and notes it.

---

### Task 1: WebSocket messages

**Files:**
- Create: `crates/core/src/ws.rs`, `crates/core/tests/websocket.rs`
- Modify: `crates/core/src/tls.rs` (`tunnel_upgrade`), `session.rs`, `render.rs`, `api.rs`, `crates/cli/src/main.rs`, `README.md`

**Interfaces:**
- Produces, in `ws.rs`:
  - `pub const WS_RECORD_CAP: usize = 1 << 20;`
  - `pub struct Frame { pub fin: bool, pub rsv1: bool, pub opcode: u8, pub masked: bool, pub length: u64, pub payload: Vec<u8>, pub truncated: bool }`
  - `pub struct Tap` with `pub fn new() -> Tap` and `pub fn feed(&mut self, bytes: &[u8], out: &mut Vec<Frame>)` — an incremental parser over one direction of the stream that never holds more than `WS_RECORD_CAP` of a payload; after bytes that cannot be a frame header it stops parsing for good (`pub fn broken(&self) -> bool`).
  - `pub struct Message { pub index: usize, pub from_client: bool, pub opcode: u8, pub time: String, pub length: u64, pub data: Vec<u8>, pub truncated: bool, pub compressed: bool }`
  - `pub fn messages(lines: &[serde_json::Value], deflate: bool) -> Vec<Message>` — joins fragments and inflates per direction with context takeover; a message that fails to inflate is returned as it was with `compressed: true`.
- Produces, in `session.rs`: `SessionReader::ws_frames(&self, seq: u64) -> io::Result<Vec<serde_json::Value>>` (empty when there is no file), `SessionReader::ws_path(&self, seq: u64) -> PathBuf`.

- [ ] **Step 1: Failing unit tests in `ws.rs`**: `frames_survive_any_split_of_the_byte_stream` (a stream of text, binary, ping, a 126-length and a 127-length frame, masked and unmasked, fed at every split point and one byte at a time, gives the same frames), `oversize_frame_is_forwarded_whole_and_recorded_truncated` (3 MiB frame: one `Frame` with `length == 3 MiB`, `payload.len() == WS_RECORD_CAP`, `truncated`, and the next frame parses), `garbage_stops_the_tap_without_panicking`, `fragments_join_and_deflate_inflates_with_context_takeover` (two compressed messages where the second only inflates with the first's window), `a_message_that_does_not_inflate_is_kept_raw`.
- [ ] **Step 2:** Run `cargo test -p geist-core ws::` — Expected: FAIL, `ws` not found (use the core crate's real package name).
- [ ] **Step 3:** Implement `ws.rs`.
- [ ] **Step 4:** Run again — Expected: PASS.
- [ ] **Step 5: Failing integration tests in `tests/websocket.rs`** against a local raw listener that answers `101` and echoes frames, client = a raw TCP client through the proxy (plain and through an intercepted TLS host): `messages_are_recorded_in_order_with_direction`, `bytes_reach_both_sides_unchanged` (compare what the site and the client received with what was sent, including a 3 MiB frame), `index_has_open_and_close_lines_with_counts_and_close_code`, `show_prints_the_messages` (the `.txt` of the exchange ends with a readable message list), `api_websocket_endpoint_returns_joined_inflated_messages`, `api_websocket_endpoint_of_a_plain_exchange_is_an_empty_list`.
- [ ] **Step 6:** Run `cargo test -p geist-core --test websocket` — Expected: FAIL.
- [ ] **Step 7:** Tap both copy directions in `tunnel_upgrade` only when the response is `101` and the request's `Upgrade` is `websocket`; write `raw/ws/NNNNNN.jsonl` and the two index lines; render messages in `SessionReader::detail`; add the API route; `show SESSION SEQ --ws` prints the messages alone. The tap must not slow or reorder the copy: a write error of the record ends recording, not the tunnel.
- [ ] **Step 8:** Run the workspace tests and build — Expected: all green, 0 warnings.
- [ ] **Step 9:** README: a section "WebSocket".

### Task 2: The client's process

**Files:**
- Create: `crates/core/src/process.rs`
- Modify: `crates/core/src/connstore.rs`, `listener.rs`, `render.rs`, `api.rs`, `crates/core/Cargo.toml` (`libc`, macOS only), `README.md`

**Interfaces:**
- Produces: `pub struct Process { pub pid: u32, pub name: String, pub path: String }`; `pub fn of_local_peer(peer: SocketAddr, listener: SocketAddr) -> Option<Process>` — on macOS, the process owning the TCP socket whose local address is `peer` and whose remote is `listener` (libproc: `proc_listallpids`, `PROC_PIDLISTFDS`, `PROC_PIDFDSOCKETINFO`); `None` on other systems, for a non-loopback peer, and for a process of another user. `ConnRecord::process(&self, p: &Process)`.

- [ ] **Step 1: Failing tests**: in `process.rs`, `finds_this_test_process_for_its_own_loopback_connection` (macOS only: connect to an own listener, expect own pid and a non-empty name), `a_peer_nobody_owns_is_none`, `a_non_loopback_peer_is_none`; in `tests/fidelity.rs`, `connection_record_names_the_client_process` (macOS only: `raw/conn/…json`, the `conn` index line, `tls/N.txt` and `/connections/{conn}` carry the test's own pid).
- [ ] **Step 2:** Run them — Expected: FAIL.
- [ ] **Step 3:** Implement. The lookup runs on `spawn_blocking`, beside the connection, never before its first byte is served; the record is updated when the answer arrives, and a connection that ends first still gets it. One lookup per connection.
- [ ] **Step 4:** Run the workspace tests and build — Expected: green, 0 warnings.

### Task 3: Marks, selection and the recording switch

**Files:**
- Create: `crates/core/src/marks.rs`, `crates/core/tests/marks.rs`
- Modify: `crates/core/src/api.rs`, `control.rs`, `listener.rs` / `session.rs` (recording switch), `crates/cli/src/main.rs`, `README.md`

**Interfaces:**
- Produces, in `marks.rs`:
  - `pub const COLOURS: [&str; 8] = ["red","orange","yellow","green","blue","purple","pink","gray"];`
  - `#[derive(Default, Clone, PartialEq)] pub struct Mark { pub bookmark: bool, pub highlight: Option<String>, pub strike: bool }`
  - `#[derive(Default, Clone)] pub struct Marks { pub entries: BTreeMap<u64, Mark>, pub selection: Vec<u64> }`
  - `pub fn load(session_dir: &Path) -> Marks` (missing file → empty; corrupt → renamed to `marks.json.broken`, empty)
  - `pub fn update(session_dir: &Path, change: impl FnOnce(&mut Marks)) -> io::Result<Marks>` — read, change, write to a temp file, rename; under an exclusive lock on `marks.lock`.
- Produces, in `control.rs`: `pub fn request_json(path: &Path, command: &serde_json::Value) -> io::Result<Value>`; the `record` command; `Session::set_recording(&self, on: bool)`, `Session::recording(&self) -> bool`.
- CLI: `geist mark SESSION SEQ… [--bookmark|--no-bookmark] [--highlight COLOUR|--no-highlight] [--strike|--no-strike]`, `geist record on|off`, `show SESSION` prints `★`, the colour name and `~struck~` per line.

- [ ] **Step 1: Failing tests** in `marks.rs`/`tests/marks.rs`: `a_mark_round_trips`, `an_empty_mark_leaves_the_file`, `an_unknown_colour_is_refused`, `a_corrupt_marks_file_is_set_aside`, `two_writers_lose_no_mark` (two threads, 200 updates each to different seqs, all 400 present); in `tests/api.rs`: `bookmarked_filter_returns_only_bookmarked`, `highlighted_filter_with_and_without_a_colour`, `selected_filter_follows_the_selection`, `entries_carry_their_marks`; in `tests/control.rs`: `record_off_forwards_but_writes_nothing_and_on_resumes` (a request while off reaches the site and gets its answer; `index.jsonl` gains only the `recording` line; status says `recording:false`).
- [ ] **Step 2:** Run them — Expected: FAIL.
- [ ] **Step 3:** Implement. With recording off, sequence numbers are not consumed.
- [ ] **Step 4:** Replace the three `501` tests of stage 2 with the new behaviour; run the workspace tests and build — Expected: green, 0 warnings.

### Task 4: System proxy and certificates for phones

**Files:**
- Create: `crates/core/src/sysproxy.rs`, `crates/core/src/caserve.rs`, `crates/core/tests/caserve.rs`
- Modify: `crates/core/src/trust.rs` (reuse `Runner`, `Command`), `lib.rs`, `listener.rs` (magic host), `crates/cli/src/main.rs`, `README.md`

**Interfaces:**
- Produces, in `sysproxy.rs`:
  - `pub struct Saved { pub services: Vec<ServiceState> }` (per network service: web, secure web and SOCKS proxy host/port/enabled and the bypass list, as `networksetup -get…` prints them), stored as `<config dir>/system-proxy.json`
  - `pub fn on(config_dir: &Path, http: SocketAddr, socks: Option<SocketAddr>, runner: &mut dyn Runner) -> io::Result<()>` — saves the present state first (never overwriting an existing saved state), then sets every enabled service
  - `pub fn off(config_dir: &Path, runner: &mut dyn Runner) -> io::Result<bool>` — restores and removes the saved state; `false` and no command when there is none
  - `pub fn status(config_dir: &Path) -> Option<Saved>`
- Produces, in `caserve.rs`: `pub fn page(ca: &Ca, proxy: Option<SocketAddr>) -> String` (HTML with steps for iOS, Android, macOS), `pub fn mobileconfig(ca: &Ca) -> Vec<u8>`, `pub async fn serve(addr: SocketAddr, ca: Arc<Ca>) -> io::Result<CaServer>`; `pub const MAGIC_HOST: &str = "geist.proxy";`
- CLI: `system-proxy on|off|status`, `run --system-proxy` (on at start, off at stop, and a stale saved state is restored before anything else), `ca serve [--listen ADDR]` (default `127.0.0.1:8889`; a non-loopback address must be given explicitly), `ca qr` is not part of this stage.

- [ ] **Step 1: Failing tests** with a fake `Runner` that answers `networksetup -listallnetworkservices` and the `-get…` commands from a table and records what is run: `on_saves_then_sets_every_enabled_service`, `on_twice_keeps_the_first_saved_state`, `off_restores_exactly_what_on_saved`, `off_without_saved_state_runs_nothing`, `a_disabled_service_is_left_alone`, `a_failed_set_restores_what_was_already_changed`. In `tests/caserve.rs`: `serves_the_certificate_as_pem_and_as_a_profile`, `never_serves_the_private_key` (every route's body is searched for the key's PEM and DER), `the_magic_host_through_the_proxy_gives_the_same_page` (`GET http://geist.proxy/` via the HTTP port), `a_non_loopback_address_needs_the_explicit_flag`.
- [ ] **Step 2:** Run them — Expected: FAIL.
- [ ] **Step 3:** Implement. Requests to `geist.proxy` are answered by the proxy, recorded like any other with the note `answered by the proxy`, and never sent upstream.
- [ ] **Step 4:** Workspace tests and build — Expected: green, 0 warnings. No test and no agent runs `networksetup` for real.

### Task 5: Window crate and its model

**Files:**
- Create: `crates/window/Cargo.toml`, `crates/window/src/{main,model,feed,theme}.rs`, `crates/window/src/model_tests.rs`
- Modify: `geist/Cargo.toml` (member, Rune dependencies and the `[patch.crates-io]` block copied from `gui-rune/Cargo.toml`, `opt-level = 3` for Rune's packages by name), `crates/cli/src/main.rs` (`window` subcommand)

**Interfaces:**
- Produces, in `model.rs` (no Rune types):
  - `pub struct Entry { pub seq: u64, pub conn: Option<u64>, pub client: String, pub process: Option<String>, pub host: String, pub method: String, pub url: String, pub path: String, pub status: Option<u16>, pub proto: String, pub identity: String, pub start: String, pub took_ms: Option<u64>, pub req_bytes: u64, pub res_bytes: u64, pub outcome: String, pub ws: bool, pub in_flight: bool }`
  - `pub enum View { Structure, Sequence }`
  - `pub enum Row { Client { key: String, label: String, count: usize, open: bool }, Host { key: String, host: String, count: usize, open: bool }, Entry { seq: u64, depth: u8 } }`
  - `pub struct Model` with `pub fn open(dir: &Path) -> io::Result<Model>`, `pub fn apply_line(&mut self, index_line: &str)`, `pub fn version(&self) -> u64`, `pub fn entry(&self, seq: u64) -> Option<&Entry>`, `pub fn rows(&self, view: View, filter: &Filter) -> Vec<Row>`, `pub fn toggle(&mut self, key: &str)`, `pub fn clear(&mut self)` (hides everything up to the last seq), `pub fn marks(&self) -> &Marks`, `pub fn reload_marks(&mut self)`, `pub fn stopped(&self) -> bool`, `pub fn set_stopped(&mut self)`
  - `pub struct Filter` with `pub fn parse(text: &str) -> Filter` — space-separated terms, all must hold; a bare term matches method, URL, status and process case-insensitively; `host:`, `status:` (`403`, `4xx`), `method:`, `proto:`, `is:bookmarked|struck|ws|error`, `-term` negates.
  - The structure tree groups by client (process name with pid when known, else the client address), then host, then entries in order.
- Produces, in `feed.rs`: `pub enum Source { Attached { control: PathBuf }, Own(RunningProxy), Closed }`; `pub struct Feed` with `pub fn start(source, waker: impl Fn() + Send + 'static) -> Feed`, `pub fn poll(&mut self) -> Option<FeedEvent>` (`Line(String)`, `Lagged`, `Stopped`); on `Lagged` the model re-reads the index from disk.
- `main.rs`: `geist-window [SESSION_DIR] [--control PATH] [--listen ADDR]` and the headless flags Rune gives.

- [ ] **Step 1: Failing tests** in `model_tests.rs`, on session directories written by `Session::create` with canned exchanges: `sequence_is_in_start_order`, `structure_groups_by_client_then_host`, `an_exchange_begun_then_ended_is_one_entry`, `filter_terms_combine_and_negate`, `status_class_and_marks_filters`, `clear_hides_what_was_there_and_keeps_what_comes`, `a_lagged_feed_is_healed_from_disk`, `the_feed_ending_leaves_the_model_readable_and_marked_stopped`, `a_hundred_thousand_entries_load_and_filter_quickly` (index lines generated in memory; `open` under 1 s and `rows` under 100 ms in a dev build, measured with generous margins of 3 s / 500 ms as the assertion).
- [ ] **Step 2:** Run `cargo test -p geist-window` — Expected: FAIL.
- [ ] **Step 3:** Implement model and feed; `main.rs` opens an empty Rune window titled "Geist" so the crate links.
- [ ] **Step 4:** Tests PASS; `df -h /` checked before and after the first Rune build; workspace build 0 warnings.

### Task 6: Window frame and the list

**Files:**
- Create: `crates/window/src/{window,list,demo}.rs`
- Modify: `crates/window/src/main.rs`

**Interfaces:**
- Consumes: `Model`, `Filter`, `View`, `Row`, `Feed`.
- Produces: `pub struct WinState { pub model: Model, pub feed: Feed, pub view: View, pub filter: TextEdit, pub selected: Option<u64>, pub tab: Tab, pub status: Status, … }`; `pub enum Tab { Overview, Request, Response, Cookies, Tls, Http2, WebSocket, Timing }`; `pub const SCENES` in `demo.rs` filled from a canned session built in a temp directory.

Layout as in the spec's mock-up: toolbar (recording dot and button, the proxy's address,
`Structure | Sequence`, filter field, pause = `record off`, clear, a menu with "Open
session…", "System proxy", "Copy Data API address"), the list on the left (virtualised, as
`gui-rune/src/devtools/requests.rs` does it; a row shows method, path or URL, status,
duration, size, `h2`/`h1`, a bookmark star, the highlight as a coloured edge, struck rows
dimmed and struck through), the detail pane on the right (Task 7 fills it; here the tab bar
and the one-line summary `200 · 182 ms · 1.2 KB · h2 · mirrored`), a status line at the
bottom (entries shown / total, "proxy stopped" when it has, system proxy on/off).

- [ ] **Step 1:** Scenes `proxy-empty`, `proxy-sequence`, `proxy-structure`, `proxy-filtered`, `proxy-marks`, `proxy-stopped`, each rendered with `--scene NAME --snap` into the scratch directory and looked at.
- [ ] **Step 2: Failing tests** for what is not pixels: `selecting_a_row_writes_the_selection_to_marks` (so `?selected` of the Data API follows the window), `pause_sends_record_off_and_shows_it`, `arrow_keys_move_the_selection_through_visible_rows`.
- [ ] **Step 3:** Implement; rows are cached by `(model version, view, filter text)` as the Dev Tools window does.
- [ ] **Step 4:** Tests PASS, scenes look right, build 0 warnings.

### Task 7: Detail tabs and viewers

**Files:**
- Create: `crates/window/src/{detail,viewers}.rs`, `crates/window/src/viewers_tests.rs`
- Modify: `crates/window/src/window.rs`, `demo.rs`

**Interfaces:**
- Produces, in `viewers.rs` (no Rune types): `pub const VIEW_CAP: usize = 256 * 1024;` `pub enum Kind { Json, Form, Text, Image, Hex }`; `pub fn kind_of(content_type: Option<&str>, bytes: &[u8]) -> Kind` (the bytes decide when they contradict the header); `pub fn decoded(raw: &RawExchange, body: &[u8], response: bool) -> Vec<u8>` (content-encoding undone as `render.rs` does it, reusing its function); `pub fn text(bytes: &[u8]) -> (String, bool)` (capped, `true` when cut); `pub fn hex(bytes: &[u8]) -> String` (offset, 16 bytes, ASCII; capped); `pub fn query(url: &str) -> Vec<(String, String)>`; `pub fn form(body: &[u8]) -> Vec<(String, String)>`; `pub fn cookies(raw: &RawExchange) -> (Vec<(String, String)>, Vec<SetCookie>)`.

Tabs: **Overview** (URL, status, client and process, connection and stream, identity with
its reason, sizes, notes); **Request** and **Response** (headers exactly as recorded, in
order, then the body with a `Headers | Query | Form | JSON | Text | Hex | Image` switch
that offers only what applies); **Cookies**; **TLS** (the text of `tls/N.txt`: ClientHello,
JA3, JA4, HTTP/2 fingerprint, which identity went upstream); **HTTP/2** (the frame events
of the entry's stream plus stream 0); **WebSocket** (messages, direction, time, size; a
selected message in text or hex); **Timing** (blocked, send, wait, receive as bars; DNS,
connect and TLS shown as "not measured").

- [ ] **Step 1: Failing tests** in `viewers_tests.rs`: `json_is_recognised_without_a_content_type`, `viewer_falls_back_to_hex_for_bytes_that_are_not_text`, `viewer_caps_what_it_renders`, `gzip_brotli_and_zstd_bodies_are_shown_decoded`, `a_body_that_does_not_decode_is_shown_raw_with_a_note`, `query_and_form_keep_order_and_duplicates`, `cookies_are_split_from_cookie_and_set_cookie`.
- [ ] **Step 2:** Run — Expected: FAIL.
- [ ] **Step 3:** Implement viewers, then the tabs. Detail text is built once per `(model version, seq, tab, viewer)`; a body over 4 MiB is read on a worker thread and the pane says "loading".
- [ ] **Step 4:** Scenes `proxy-overview`, `proxy-request-json`, `proxy-response-hex`, `proxy-image`, `proxy-cookies`, `proxy-tls`, `proxy-http2`, `proxy-websocket`, `proxy-timing` rendered and looked at; tests PASS; build 0 warnings.

### Task 8: Find, marks in the window, sessions and the proxy's switch

**Files:**
- Create: `crates/window/src/{find,menu}.rs`, `crates/window/src/find_tests.rs`
- Modify: `crates/window/src/{window,list,model,demo}.rs`, `README.md`

**Interfaces:**
- Produces, in `find.rs` (no Rune types): `pub struct Hit { pub seq: u64, pub place: Place, pub line: String }`, `pub enum Place { Url, RequestHeader, RequestBody, ResponseHeader, ResponseBody, WebSocket }`, `pub struct Search` with `pub fn start(dir: PathBuf, needle: String, case_sensitive: bool, waker) -> Search`, `pub fn poll(&mut self) -> Vec<Hit>`, `pub fn done(&self) -> bool`, `pub fn cancel(&mut self)` — searches decoded bodies on a worker thread, newest entry first, at most 1,000 hits.

In the window: `mod+f` opens Find over the whole session (hits listed under the list, a
click selects the entry and opens the tab the hit is in); a row's context menu and keys set
bookmark (`b`), highlight (`1`–`8`, `0` clears), strikethrough (`s`), "Copy URL", "Copy as
cURL" (the CLI's export function, moved to core if it is not there); the menu opens a
session directory, starts and stops the window's own proxy, switches the system proxy
(through `sysproxy` — the real `Runner` is used only on a click, never in a scene or
test), and shows where to get the certificate (`ca serve` address and `geist.proxy`).

- [ ] **Step 1: Failing tests** in `find_tests.rs`: `finds_in_url_headers_and_decoded_bodies`, `finds_in_websocket_messages`, `a_search_can_be_cancelled_and_a_new_one_started`, `hits_stop_at_the_cap`; in the window's tests: `the_b_key_bookmarks_the_selected_rows_in_marks_json`, `number_keys_set_and_clear_the_highlight`.
- [ ] **Step 2:** Run — Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Scenes `proxy-find`, `proxy-context-menu`, `proxy-menu` rendered and looked at; workspace tests green, build 0 warnings; README section "The window".

## Not in this stage

Repeat, compose, rules, breakpoints (stage 4); WireGuard (5); HTTP/3 (6); HAR export and
the rest (7); the window on Windows and Linux; a QR code for the phone page.
