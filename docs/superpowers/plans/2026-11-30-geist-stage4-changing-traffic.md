# Geist Stage 4 (Changing Traffic) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let the proxy change what passes through it, in the order Charles users reach for
it: repeat and compose, block list, map local, map remote, rewrite, breakpoints, no caching,
block cookies — from the command line, the control socket and the window.

**Architecture:** One `rules` module in the core holds the rule set (a JSON file, loaded at
start, replaced live over the control socket) and answers two questions per exchange: what
to do with this request before it leaves, and what to do with this response before it is
delivered. The listeners call it at exactly two points; everything else is unchanged. The
record keeps both sides of every change: what the client sent and what went out, what the
site sent and what was delivered. Repeat and compose are requests the proxy makes itself,
through the same upstream identity path and recorded like any other exchange.

**Tech Stack:** as stage 3; `regex` (already a dependency).

**Spec:** `docs/superpowers/specs/2026-11-29-geist-design.md` ("Changing traffic",
"Command line", the Charles table rows for stage 4).

## Global Constraints

- The Global Constraints of the stage 3 plan apply unchanged (own repository, loopback-only
  tests, no keychain or network settings, formats only grow, 0 warnings, all tests green
  after every task, disk check before building).
- With no rule switched on, the proxy behaves byte for byte as before; every existing test
  stays green unchanged.
- A change is never silent: an exchange a rule touched says which rule
  (`"rules": ["block#0", "rewrite#2"]`), and keeps the original beside the changed version.
- A broken rule file never stops traffic: the proxy refuses to start with it (naming the
  rule and the reason), and a broken `set` over the control socket is refused whole while
  the old rules stay in force.
- Rules apply only to intercepted exchanges. A passthrough tunnel can be blocked by host
  and nothing else; the record says so when a rule matched a host that is not intercepted.

## Review Focus

- A rewrite or breakpoint edit that changes the body length: `content-length` follows, a
  chunked or HTTP/2 body is re-framed, a compressed body is edited decoded and sent
  re-encoded (or sent identity with the header removed), and the client still gets a
  well-formed message. (Task 3: `a_body_rewrite_keeps_the_message_well_formed_for_every_framing`.)
- A body larger than the edit limit (`EDIT_CAP`, 4 MiB): it passes unchanged and streaming,
  and the record says the rule did not apply. (Task 3: `a_body_over_the_cap_streams_through_untouched_with_a_note`.)
- Map Local with a path that leaves its directory (`..`, a symlink out, an absolute path in
  the URL): refused with 403, never served. (Task 2: `map_local_never_leaves_its_directory`.)
- A breakpoint nobody answers: the exchange resumes unchanged after the timeout, and a
  proxy stop releases every held exchange. (Task 4: `an_unanswered_breakpoint_resumes_after_the_timeout`, `stop_releases_held_exchanges`.)
- A regex that is invalid or catastrophic: refused when the rule is set (size-limited
  compile), never compiled per request. (Task 1: `an_invalid_or_oversized_regex_is_refused_at_set_time`.)
- Repeat of an exchange whose client connection is long gone: it goes out with the recorded
  client's identity rebuilt from the stored ClientHello, or says which nearest profile it
  used. (Task 5: `repeat_rebuilds_the_recorded_identity_or_says_what_it_used`.)

## Formats fixed here

**Rule file** (`<config dir>/rules.json`, or `--rules PATH`):

```json
{"version":1,
 "block":        [{"on":true,"match":M,"action":"403"|"drop"}],
 "map_local":    [{"on":true,"match":M,"path":"/abs/file-or-directory","status":200,"content_type":null}],
 "map_remote":   [{"on":true,"match":M,"to":"https://host[:port][/prefix]","keep_host":false}],
 "rewrite":      [{"on":true,"match":M,"steps":[S]}],
 "breakpoints":  [{"on":true,"match":M,"request":true,"response":false}],
 "no_caching":   {"on":false,"match":[M]},
 "block_cookies":{"on":false,"match":[M]}}
```

`M` = `{"scheme":null|"http"|"https","host":"*.example.com","port":null|443,"path":"/api/*","query":null|"*id=*","method":null|"POST"}`;
`*` and `?` are wildcards as in Charles, absent or null fields match anything, host
matching ignores case. An empty `match` list of `no_caching`/`block_cookies` means every
host.

`S` = `{"where":"request"|"response","what":"header"|"url"|"query"|"body"|"status","op":"set"|"add"|"remove"|"replace","name":null|"…","find":null|"…","regex":false,"value":null|"…"}`.
`set` replaces every header (or query parameter) of that name or adds one; `add` appends;
`remove` drops by name (and by `find` on the value when given); `replace` substitutes
`find` with `value` in the header value, URL, body or status. Steps run in order.

**Rule ids** in records and messages are `<list>#<index>`, e.g. `map_remote#0`.

**Record** (`raw/NNNNNN.json`), new optional fields: `"rules": ["…"]`;
`"sent": {"method","url","headers"}` when the request that left differs from the client's;
`"delivered": {"status","headers"}` when the response the client got differs from the
site's; body files `raw/NNNNNN.req.sent.bin` / `.res.delivered.bin` when a body was
changed. `http/NNNNNN.txt` shows the changed version under its own heading after the
original. Index lines gain `"rules"` when not empty. Data API entries gain `"rules"`,
`"sent"`, `"delivered"`.

**Control socket**:

- `{"cmd":"rules","op":"get"}` → `{"ok":true,"rules":{…}}`
- `{"cmd":"rules","op":"set","rules":{…}}` → validates all, replaces, writes the file; `{"ok":true}` or `{"ok":false,"error":"rewrite#1: …"}`
- `{"cmd":"breakpoints","op":"list"}` → `{"ok":true,"held":[{"id":7,"seq":12,"phase":"request"|"response","since":"…","head":{…},"body_b64":"…"|null,"body_too_large":false}]}`
- `{"cmd":"breakpoints","op":"resume","id":7,"edit":null|{"method","url","status","headers":[["n","v"]],"body_b64"}}`, `{"op":"abort","id":7}`
- `{"cmd":"repeat","seq":12,"count":1,"concurrency":1,"delay_ms":0}` → `{"ok":true,"seqs":[…]}`
- `{"cmd":"compose","request":{"method","url","headers":[["n","v"]],"body_b64":null,"proto":"h2"|"http/1.1"|null},"identity":null|"mirror:CONN"|"profile:NAME"|"plain"}` → `{"ok":true,"seq":N}`

Index lines: `{"kind":"breakpoint","seq":12,"id":7,"phase":"request","event":"hit"|"resumed"|"edited"|"aborted"|"timeout"}`.
Exchanges made by repeat or compose have `client` `"repeat"` / `"compose"` and, for
repeat, `"repeat_of": 12`.

**Constants:** `EDIT_CAP = 4 MiB` (largest body a rewrite or breakpoint buffers);
`BREAKPOINT_TIMEOUT = 300 s` (`--breakpoint-timeout`); `MAX_HELD = 64` (further matches
pass through with a note); `REPEAT_MAX = 1000` per command, concurrency at most 32.

---

### Task 1: Rule set, matching, block list, no caching, block cookies

**Files:**
- Create: `crates/core/src/rules/{mod,matcher,file}.rs`, `crates/core/tests/rules.rs`
- Modify: `crates/core/src/{lib,listener,h2_inbound,tls,control,session,render,api}.rs`, `crates/cli/src/main.rs`, `README.md`

**Interfaces (produced):**
- `pub struct Rules` (serde, the file format); `pub fn load(path: &Path) -> io::Result<Rules>`; `pub fn validate(&self) -> Result<(), String>` (error names the rule id); `pub fn save(&self, path: &Path) -> io::Result<()>` (temp file and rename).
- `pub struct Matcher` compiled once per rule: `pub fn compile(m: &Match) -> Result<Matcher, String>`, `pub fn matches(&self, method: &str, url: &Url) -> bool`.
- `pub struct Active` (the compiled set, behind `ArcSwap`-like `RwLock<Arc<Active>>` in `Shared`): `pub fn on_request(&self, req: &mut Outgoing) -> RequestVerdict`, `pub fn on_response(&self, req: &Outgoing, res: &mut Incoming) -> ResponseVerdict`, where
  `pub struct Outgoing { pub method: String, pub url: String, pub headers: Vec<Header>, pub applied: Vec<String> }`,
  `pub struct Incoming { pub status: u16, pub headers: Vec<Header>, pub applied: Vec<String> }`,
  `pub enum RequestVerdict { Forward, Answer(Canned), Drop, Hold }`, `pub struct Canned { pub status: u16, pub headers: Vec<Header>, pub body: Vec<u8> }`,
  `pub enum ResponseVerdict { Deliver, Hold }`; body steps are asked for separately: `pub fn wants_request_body(&self, req: &Outgoing) -> bool`, `pub fn wants_response_body(&self, req: &Outgoing, res: &Incoming) -> bool`, `pub fn edit_body(&self, where_: Where, req: &Outgoing, body: Vec<u8>) -> Vec<u8>`.
- `Config.rules: Option<PathBuf>`; CLI `run --rules PATH`, `rules show|set FILE|edit` (edit opens `$EDITOR` on a copy and sets it), `rules block add HOST_OR_URL_PATTERN [--drop]`, `rules block list|remove N`, `rules no-caching on|off`, `rules block-cookies on|off`.

- [ ] **Step 1: Failing unit tests** (`matcher.rs`, `file.rs`): `wildcards_match_as_in_charles` (table of pattern/URL pairs incl. `*.host` matching the bare host's subdomains only, default ports, empty path = `/`), `absent_fields_match_anything`, `a_rule_file_round_trips`, `an_unknown_field_or_version_is_refused_with_the_rule_id`, `an_invalid_or_oversized_regex_is_refused_at_set_time`.
- [ ] **Step 2:** Run — Expected: FAIL (module missing).
- [ ] **Step 3:** Implement `rules`.
- [ ] **Step 4: Failing integration tests** (`tests/rules.rs`, local site, HTTP/1 and HTTP/2 clients): `no_rules_changes_nothing` (byte comparison at a raw listener with an empty rule file), `block_answers_403_and_the_site_sees_nothing`, `block_drop_closes_without_an_answer`, `a_blocked_passthrough_host_gets_no_tunnel`, `no_caching_strips_validators_and_marks_the_response`, `block_cookies_strips_both_directions`, `the_record_keeps_original_and_changed_and_names_the_rule`, `rules_set_over_the_control_socket_applies_to_the_next_request`, `a_bad_set_is_refused_whole_and_the_old_rules_stay`, `a_bad_rule_file_stops_the_start_with_the_rule_id`.
- [ ] **Step 5:** Run — Expected: FAIL.
- [ ] **Step 6:** Wire the two call points into the HTTP/1 and HTTP/2 paths (one shared function each for request and response, used by both), the record fields, rendering, API fields, control commands, CLI.
- [ ] **Step 7:** Workspace tests and build — Expected: green, 0 warnings.

### Task 2: Map Local and Map Remote

**Files:**
- Create: `crates/core/src/rules/map.rs`
- Modify: `crates/core/src/rules/mod.rs`, `listener.rs`/`h2_inbound.rs` (through the shared functions of Task 1), `crates/cli/src/main.rs`, `crates/core/tests/rules.rs`, `README.md`

**Interfaces (produced):** `pub fn local(rule: &MapLocal, url: &Url, matched_prefix: &str) -> Canned` (a file is served as is; for a directory the rest of the URL path after the pattern's fixed prefix is looked up under it; content type from the rule, else by extension, else `application/octet-stream`; missing → 404 naming the path in the record only); `pub fn remote(rule: &MapRemote, url: &Url) -> String` (new URL: scheme/host/port from `to`, its path prefix replacing the pattern's fixed prefix, query kept). CLI `rules map-local add PATTERN PATH [--status N] [--content-type T]`, `rules map-remote add PATTERN TO [--keep-host]`, `list`, `remove N`.

- [ ] **Step 1: Failing tests**: `map_local_serves_a_file_with_its_type`, `map_local_serves_from_a_directory_by_the_rest_of_the_path`, `map_local_never_leaves_its_directory` (`..`, encoded `%2e%2e`, a symlink pointing out, a NUL byte: all 403, file outside never read), `map_local_missing_file_is_404`, `map_remote_sends_the_request_to_the_other_site_with_its_host_header`, `map_remote_keep_host_keeps_the_original_host_header`, `map_remote_to_https_from_an_http_request_and_back`, `map_remote_keeps_the_client_identity` (the other site sees the mirrored JA4), `the_record_shows_both_urls`.
- [ ] **Step 2:** Run — Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Workspace tests and build — Expected: green, 0 warnings.

### Task 3: Rewrite

**Files:**
- Create: `crates/core/src/rules/rewrite.rs`, `crates/core/src/rules/body.rs`
- Modify: `rules/mod.rs`, the shared request/response functions, `crates/cli/src/main.rs`, `crates/core/tests/rules.rs`, `README.md`

**Interfaces (produced):** `pub fn apply_head(steps: &[CompiledStep], where_: Where, out: &mut Outgoing, inc: Option<&mut Incoming>)`; `pub fn apply_body(steps: &[CompiledStep], where_: Where, body: &[u8]) -> Option<Vec<u8>>` (`None` = unchanged); in `body.rs`: `pub const EDIT_CAP: usize = 4 << 20;` `pub async fn buffer_for_edit(body, cap) -> Buffered` (`Whole(Vec<u8>)` or `TooLarge { head: Vec<u8>, rest }` so an oversize body still streams on in order), `pub fn decode(headers: &[Header], body: &[u8]) -> Option<Vec<u8>>`, `pub fn reframe(headers: &mut Vec<Header>, body_len: usize, was_encoded: bool)` (sets `content-length`, drops `transfer-encoding` and, when the body was edited decoded, `content-encoding`). CLI `rules rewrite add PATTERN --request|--response --header|--url|--query|--body|--status --set|--add|--remove|--replace [--name N] [--find F] [--regex] [--value V]`, `list`, `remove N`.

- [ ] **Step 1: Failing tests**: unit — every `what` × `op` that makes sense in a table test (`rewrite_steps_do_what_their_names_say`), `steps_run_in_order`, `regex_replace_supports_groups`; integration — `a_request_header_rewrite_reaches_the_site_in_place` (order of the other headers unchanged), `a_url_rewrite_changes_the_request_line_and_pseudo_headers`, `a_status_rewrite_reaches_the_client`, `a_body_rewrite_keeps_the_message_well_formed_for_every_framing` (content-length, chunked, HTTP/2, gzip and brotli bodies; client parses the answer and sees the changed text), `a_body_over_the_cap_streams_through_untouched_with_a_note`, `a_body_that_does_not_decode_is_left_alone_with_a_note`.
- [ ] **Step 2:** Run — Expected: FAIL.
- [ ] **Step 3:** Implement. A body is buffered only when a body step of a matching rule (or, in Task 4, a breakpoint) wants it; otherwise it streams as before.
- [ ] **Step 4:** Workspace tests and build — Expected: green, 0 warnings.

### Task 4: Breakpoints

**Files:**
- Create: `crates/core/src/rules/hold.rs`, `crates/core/tests/breakpoints.rs`
- Modify: `rules/mod.rs`, the shared request/response functions, `control.rs`, `lib.rs` (stop releases), `crates/cli/src/main.rs`, `README.md`

**Interfaces (produced):** `pub struct Holds` in `Shared`: `pub async fn hold(&self, seq: u64, phase: Phase, head: HeldHead, body: Option<Vec<u8>>) -> Decision` (`Resume(Option<Edit>)`, `Abort`), `pub fn list(&self) -> Vec<Held>`, `pub fn resume(&self, id: u64, edit: Option<Edit>) -> bool`, `pub fn abort(&self, id: u64) -> bool`, `pub fn release_all(&self)`. CLI `breakpoint add PATTERN [--request] [--response]`, `breakpoint list|remove N`, `breakpoint held`, `breakpoint resume ID [--edit FILE]`, `breakpoint abort ID`; `--edit FILE` is the JSON of the control command's `edit`.

- [ ] **Step 1: Failing tests**: `a_request_breakpoint_holds_until_resumed_and_the_site_sees_nothing_before`, `an_edit_at_the_request_reaches_the_site`, `an_edit_at_the_response_reaches_the_client`, `abort_closes_the_exchange_with_a_recorded_reason`, `an_unanswered_breakpoint_resumes_after_the_timeout` (timeout shortened in the test config), `stop_releases_held_exchanges`, `more_than_max_held_pass_through_with_a_note`, `other_streams_of_the_same_http2_connection_keep_flowing_while_one_is_held`, `index_has_hit_and_resumed_lines`.
- [ ] **Step 2:** Run — Expected: FAIL.
- [ ] **Step 3:** Implement. While held, the client connection's idle and head timeouts do not run against the held exchange.
- [ ] **Step 4:** Workspace tests and build — Expected: green, 0 warnings.

### Task 5: Repeat and Compose

**Files:**
- Create: `crates/core/src/replay.rs`, `crates/core/tests/replay.rs`
- Modify: `control.rs`, `upstream.rs`/`mirror.rs` (identity from a stored hello), `session.rs`, `crates/cli/src/main.rs`, `README.md`

**Interfaces (produced):** `pub struct ComposeRequest { pub method: String, pub url: String, pub headers: Vec<Header>, pub body: Vec<u8>, pub proto: Option<String> }`; `pub enum ReplayIdentity { Recorded, MirrorOf(u64), Profile(String), Plain }`; `pub async fn compose(shared: &Arc<Shared>, req: ComposeRequest, identity: ReplayIdentity, client: &str, repeat_of: Option<u64>) -> io::Result<u64>` (returns the new exchange's seq once it has begun); `pub async fn repeat(shared: &Arc<Shared>, seq: u64, count: u32, concurrency: u32, delay: Duration) -> io::Result<Vec<u64>>`; `pub fn from_record(raw: &RawExchange, body: Vec<u8>) -> ComposeRequest` (the request as the client sent it, headers in order). CLI `repeat SEQ [--count N] [--concurrency N] [--delay MS]`, `compose --from SEQ [--method M] [--url U] [-H 'n: v']… [--remove-header N]… [--data STR|--data-file F] [--identity …]` or `compose --request FILE.json`; both print the new seqs and, with `--wait`, each status.

- [ ] **Step 1: Failing tests**: `repeat_sends_the_same_bytes_again` (raw listener: the head equals the first one's), `repeat_rebuilds_the_recorded_identity_or_says_what_it_used` (recording site: JA4 of the repeat equals the original client's; with the conn record removed the exchange says `nearest:…`), `repeat_count_and_concurrency` (10 with concurrency 3: never more than 3 in flight at the site), `repeat_is_recorded_with_repeat_of_and_client_repeat`, `compose_sends_what_was_given_in_order`, `compose_goes_through_the_rules` (a block rule answers it), `repeat_over_the_limit_is_refused`, `repeat_of_a_seq_that_is_not_there_is_an_error`.
- [ ] **Step 2:** Run — Expected: FAIL.
- [ ] **Step 3:** Implement. Repeat works on the running proxy's own session only; repeating out of an older session directory is `compose --request` from `show --json`.
- [ ] **Step 4:** Workspace tests and build — Expected: green, 0 warnings.

### Task 6: The window

**Files:**
- Create: `crates/window/src/{rules_ui,breakpoint_ui,compose_ui}.rs`, tests beside them
- Modify: `crates/window/src/{window,list,menu,model,demo}.rs`, `README.md`

The bar at the bottom of the spec's mock-up: `Rules: Block (2)  Map Local (1)  Map Remote (0)
Rewrite (0)  Breakpoints (0)  No Caching ○  Block Cookies ○`; a click opens that list with
on/off per rule, add, edit and remove (forms with the fields of the rule file; every change
is one `rules set`). A row's context menu gains "Repeat", "Repeat…" (count, concurrency,
delay), "Compose" (the request opened in an editor: method, URL, header lines, body;
"Send" → `compose`, and the new exchange is selected), "Block this host", "Map Local…",
"Breakpoint on this URL". A held exchange shows in the list with a pause mark; selecting it
opens the edit pane (head and body editable; "Execute", "Abort"). Rows touched by a rule
show a small mark, and the Overview tab lists the rules and offers "original | changed" in
the Request and Response tabs.

- [ ] **Step 1: Failing tests** (model-level, no pixels): `toggling_a_rule_sends_one_rules_set_with_only_that_change`, `a_form_with_a_bad_pattern_shows_the_proxys_error_and_changes_nothing`, `compose_from_an_entry_prefills_the_request_exactly`, `executing_a_held_exchange_sends_resume_with_the_edit`, `a_held_exchange_released_elsewhere_leaves_the_pane`.
- [ ] **Step 2:** Run — Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Scenes `proxy-rules-bar`, `proxy-block-list`, `proxy-rewrite-editor`, `proxy-breakpoint`, `proxy-compose`, `proxy-original-changed` rendered and looked at; workspace tests green, build 0 warnings.

### Task 7: The Compose tab (a request workbench in the window)

Asked for by the user on 2026-11-30: "so eine Art Postman/Insomnia … ein Tab wo man
Requests replayen kann oder selbst aufbauen kann … direkt replayen von der Aufnahme".
**Order:** Task 5 (repeat and compose in the core) and this task are built first, before
Tasks 1–4 and 6; `compose_goes_through_the_rules` moves to Task 1. The compose editor of
Task 6 is this tab; Task 6 keeps only "Repeat…" options and the rule and breakpoint parts.

**Files:**
- Create: `crates/window/src/compose/{mod,draft,store,curl,view}.rs`, tests beside them
- Modify: `crates/window/src/{window,list,detail,menu,demo}.rs`, `crates/core/src/control.rs` only if a reply field is missing, `README.md`

**Interfaces (produced, no Rune types in `draft`, `store`, `curl`):**
- `pub struct Draft { pub id: u64, pub name: String, pub method: String, pub url: String, pub params: Vec<Field>, pub headers: Vec<Field>, pub body: Body, pub proto: Option<String>, pub identity: Identity, pub from_seq: Option<u64> }`, `pub struct Field { pub on: bool, pub name: String, pub value: String }`, `pub enum Body { None, Text(String), Form(Vec<Field>), File(PathBuf), Bytes(Vec<u8>) }`, `pub enum Identity { AsRecorded, MirrorOf(u64), Profile(String), Plain }`.
- `Draft::from_entry(raw: &RawExchange, body: &[u8]) -> Draft` — method, URL, every header in the recorded order and casing (pseudo-headers folded into method/URL/authority), body as text when it is text, else bytes; `identity: AsRecorded`.
- `Draft::to_request(&self) -> Result<ComposeRequest, String>` — params written back into the URL in order, switched-off fields left out, `content-length` set from the body unless the user typed one, nothing else added or reordered.
- `curl::parse(command: &str) -> Result<Draft, String>` (`-X`, `-H`, `-d/--data*`, `--data-urlencode`, `-u`, `-b`, `-A`, `-e`, `--compressed`, `--http1.1/--http2`, `-k` ignored, quoting as a POSIX shell) and `curl::render(d: &Draft) -> String`.
- `store::Saved { pub folders: Vec<Folder> }`, `Folder { pub name: String, pub drafts: Vec<Draft> }`, kept in `<config dir>/compose.json` (`load`, `save` by temp file and rename; a corrupt file is set aside as `compose.json.broken`); `store::History` — the last 200 sent drafts with the seq and session directory of the exchange they made, in `<config dir>/compose-history.json`.

**The tab.** The window gets two top-level tabs, `Traffic` and `Compose`. Compose has
three columns: left, saved requests in folders and the history (search field, rename,
duplicate, delete, drag into a folder is not needed — a "Move to…" menu); middle, the
editor: method picker and URL in one line with **Send** (`mod+enter`), then
`Params | Headers | Body | Identity` — params and headers as ordered rows with a
checkbox, name and value (rows can be moved up and down; order is what is sent), body as
`None | Text | JSON | Form | File` with a "Format JSON" button, identity as
`As recorded | Mirror of connection N | Profile … | Plain` and the HTTP version; right,
the answer of the last send: status, time, size, the identity that really went out, and
the same Request/Response/Cookies/Timing viewers the Traffic detail pane uses (the code is
shared, not copied). Every send is an ordinary recorded exchange (`client: "compose"`,
or `"repeat"` with `repeat_of`), so it also appears in Traffic; "Show in Traffic" jumps
there. Several drafts can be open as sub-tabs; an unsaved draft survives a restart.

**From the recording:** in Traffic, a row's context menu, the detail pane's toolbar and
keys offer **Repeat** (`mod+r`: sends it again at once, exactly as recorded, selects the
new entry), **Edit in Compose** (`mod+e`: opens a draft made by `Draft::from_entry`),
**Repeat…** (count, concurrency, delay). In Compose, "Paste cURL" makes a draft from the
clipboard and "Copy as cURL" renders one. With several rows selected, Repeat sends them
in their recorded order.

Without a running proxy (a closed session opened read-only) Send starts the window's own
proxy first, as the plan for stage 3 lets the window do, and says so.

- [ ] **Step 1: Failing tests**: `a_draft_from_an_entry_sends_back_the_same_head` (`from_entry` then `to_request` equals the recorded request: method, URL, headers in order and casing, body bytes), `switched_off_fields_are_left_out_and_order_is_kept`, `params_and_url_stay_in_step` (editing either updates the other; duplicates and empty values survive; an unparsable URL keeps the text), `content_length_follows_the_body_unless_typed`, `curl_parse_handles_quoting_and_the_common_flags` (table), `curl_render_then_parse_round_trips`, `a_binary_body_survives_untouched`, `saved_requests_round_trip_and_a_corrupt_file_is_set_aside`, `history_keeps_the_last_200`; with a test proxy and a local site: `send_makes_a_recorded_exchange_and_the_tab_shows_its_answer`, `repeat_from_traffic_selects_the_new_entry`, `repeat_of_several_rows_keeps_their_order`, `a_send_that_fails_shows_the_proxys_error_in_the_answer_pane`.
- [ ] **Step 2:** Run — Expected: FAIL.
- [ ] **Step 3:** Implement the model parts, then the view.
- [ ] **Step 4:** Scenes `proxy-compose-empty`, `proxy-compose-draft`, `proxy-compose-headers`, `proxy-compose-body-json`, `proxy-compose-answer`, `proxy-compose-saved`, `proxy-traffic-repeat-menu` rendered and looked at; workspace tests green, build 0 warnings; README section "Compose".

Not in this task: environments and `{{variables}}`, pre-request scripts, OAuth helpers,
collection import from Postman or Insomnia files.

### Task 8: The Chrome extension (Chrome as a client the proxy can drive)

Asked for by the user on 2026-11-30: "so eine Chrome Extension, damit man es über Chrome
laufen kann für Cookies etc". Built after Task 7. Read as three things; the user can
strike any of them:

1. **Proxy switch.** One click sends this Chrome profile through Geist
   (`chrome.proxy`, fixed server = the proxy's HTTP port, loopback bypass off for the
   chosen hosts) and one click undoes it — for all sites or only for a list of hosts. No
   system proxy needed. The popup shows whether the proxy answers and whether its
   certificate is trusted (a test request to `https://geist.proxy/` once Task 4 of stage 3
   serves it; until then to the proxy's status).
2. **Chrome's cookies in Compose.** Compose gets "Use Chrome's cookies": the extension
   returns the cookies Chrome would send for the draft's URL (`chrome.cookies.getAll`,
   incl. HttpOnly, partition and SameSite shown), and the draft's `Cookie` header is filled
   from them. Cookies never leave the machine and are not written to the saved-requests
   file unless the user saves the draft with the header in it.
3. **Send through Chrome.** A fourth identity in Compose, `Chrome (extension)`: the
   extension makes the request itself with `fetch` (`credentials: "include"`), so it
   carries Chrome's own cookies, TLS and HTTP/2 stack; with the proxy switch on it passes
   through the proxy and is recorded like any other exchange. What Chrome does not let an
   extension set (`Cookie`, `User-Agent`, `Host`, `Sec-*`, header order, HTTP version) is
   listed next to the draft before sending, not silently dropped; `declarativeNetRequest`
   session rules are used to set `Origin`, `Referer` and other headers `fetch` refuses,
   scoped to that one request and removed after it.

**The bridge.** The extension talks to the proxy over a WebSocket on a loopback port of
its own (`run --bridge [PORT]`, default 7778; the window switches it on). The proxy
accepts a bridge connection only with `Origin: chrome-extension://…` **and** a pairing
token: 32 random bytes made on first use, kept in `<config dir>/bridge-token` (mode 0600),
shown in the window and pasted into the extension's options once. Without the right token
the upgrade is refused with 403 and nothing is said about why. Messages are JSON, one per
frame: from the proxy `{"id","cmd":"cookies","url"}`, `{"id","cmd":"fetch","request":{…}}`,
`{"id","cmd":"proxy","on":bool,"hosts":[…]}`, `{"id","cmd":"hello"}`; from the extension
`{"id","ok":true,…}` / `{"id","ok":false,"error"}` and `{"event":"state",…}`. Control
socket: `{"cmd":"bridge","op":"status"|"cookies"|"fetch"|"proxy",…}` relays to the
connected extension and answers `{"ok":false,"error":"no Chrome extension is connected"}`
when there is none. At most one extension connection per browser profile id; a second
replaces the first.

**Files:**
- Create: `extension/` (Manifest V3: `manifest.json`, `service_worker.js`, `popup.html/.js`, `options.html/.js`, icons drawn as SVG→PNG, `README.md` with "Load unpacked" steps), `crates/core/src/bridge.rs`, `crates/core/tests/bridge.rs`, `extension/test/*.mjs` (unit tests of the message handlers with Node's test runner and a fake `chrome` object)
- Modify: `crates/core/src/{lib,control,listener}.rs`, `crates/cli/src/main.rs`, `crates/window/src/compose/*`, `crates/window/src/menu.rs`, `README.md`

Permissions asked for and nothing more: `proxy`, `cookies`, `storage`,
`declarativeNetRequestWithHostAccess`, host permission `<all_urls>` (needed for cookies and
fetch on any site; the options page can narrow it to a host list). No content scripts, no
remote code, no analytics. The extension is loaded unpacked by the team; it is not for the
Chrome Web Store.

- [ ] **Step 1: Failing tests** (`tests/bridge.rs`, with a test WebSocket client standing in for the extension): `a_connection_without_the_token_is_refused`, `a_connection_from_a_web_origin_is_refused_even_with_the_token`, `the_token_file_is_private_and_stable_across_runs`, `cookies_are_relayed_and_answered`, `a_fetch_is_relayed_and_its_exchange_is_linked` (the reply names the seq of the exchange the proxy recorded for it, matched by a one-time marker header the proxy strips before forwarding), `no_extension_is_a_clear_error`, `a_silent_extension_times_out_after_30_s` (shortened in the test), `a_second_connection_replaces_the_first`, `the_bridge_binds_loopback_only`; (`extension/test`): `proxy_on_sets_a_fixed_server_and_off_restores_what_was_there`, `forbidden_headers_are_reported_not_dropped`, `dnr_rules_are_removed_after_the_request_even_when_it_fails`, `cookies_for_a_url_include_httponly_and_partitioned_ones`.
- [ ] **Step 2:** Run — Expected: FAIL.
- [ ] **Step 3:** Implement bridge, extension, then the Compose and menu parts in the window.
- [ ] **Step 4:** Workspace tests and extension tests green, build 0 warnings. The extension is **not** installed into anyone's Chrome by an agent; its README says how, and the report says plainly that it was only tested against a fake `chrome` object and never in a real browser.

## Not in this stage

Throttling and DNS spoofing (stage 7); rules for WebSocket messages; scripting.
