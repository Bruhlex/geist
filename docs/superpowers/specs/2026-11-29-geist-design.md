# Geist — our own Charles, in Rust

**Date:** 2026-11-29
**Status:** proposed, awaiting approval

## Intent

The team uses Charles to read what real clients send — a browser on the target site, a
store's phone app — and then rebuilds that in its own client. Charles is in the way: it is a closed
program, an agent cannot read its sessions, and it neither shows nor preserves the things
that matter most here (the client's TLS fingerprint, its HTTP/2 settings, its exact header
order). It also talks to the site with its own TLS stack, so the site sees Charles rather
than the browser.

The team wants its own: a standalone program that intercepts **other programs' traffic** the
way Charles does, with a graphical and a command-line interface, with HTTP/3. Start by copying
what Charles does; more features will follow.

It is a sibling of the inspector in `2026-11-29-devtools-design.md`, not a part of it. The
inspector records what the sibling app itself sends, from inside the engine and without certificates.
This records what anything else sends, as a man-in-the-middle, and needs a certificate
authority. They share one thing on purpose: the session files on disk.

## Decided with the user (2026-11-29)

- It reads **foreign programs**, like Charles — not only its sibling app.
- **A standalone program.** Not a module of the sibling app, not part of the engine.
- **Rust only.** No Go, no Python.
- **Graphical and command-line** interface; the look takes its cues from the sibling app.
- **An existing Rust TLS client** makes the connection to the site.
- **HTTP/3** is wanted.
- **Copy Charles** rather than invent; the feature table below is the target.
- **The functions of powhttp's Data API as well** (2026-11-29, pointing at
  `powhttp.com/docs/data-api/http2`): the recorded data reachable programmatically, down to
  the TLS handshake and the HTTP/2 frames of each connection. See "Data API".

Claude's calls, to be checked when reading:

- **Team tool.** It installs a certificate authority and reads other programs' traffic; it is
  built for the developers' own machines and devices, with no installer or licensing.
- **It lives in this repository** as its own Cargo workspace in `geist/`, sharing no
  code with `gui-rune` or the Go engine, so it can move to a repository of its own later.
- **Same UI toolkit as the app (Rune).** That is what "inspired by our interface" costs least
  with: the theme, the list and table patterns and the window chrome can be carried over by
  copying, without a dependency between the two programs.
- **Sessions are written in the inspector's file format** (`index.jsonl`, `http/NNNNNN.txt`),
  so an agent reads a proxy session exactly as it reads an engine run.
- **The site-facing client is `wreq`** (the former `rquest`). See "Findings".
- **HTTP/3 comes late in the order**, for the reason under "HTTP/3".

## Goals

1. Intercept HTTP and HTTPS from any program or device pointed at it, and show every exchange.
2. Read like Charles: structure and sequence views, the usual viewers, filter, focus, search.
3. Be readable and drivable by an agent: plain session files, and a CLI that can do to a
   running proxy whatever the window can.
4. Show what Charles cannot: the client's TLS ClientHello (with JA3/JA4), its HTTP/2 settings
   and frame-level details, its header order and casing exactly as sent.
5. Look like the client to the site: the upstream connection uses a browser-emulating TLS
   client with a profile matching the intercepted client.
6. Charles' tools for changing traffic: compose/repeat, map local/remote, rewrite,
   breakpoints, block list, throttling.
7. HTTP/3.

## Non-goals

- Defeating certificate pinning in apps. A pinned app refuses our certificate; that needs
  instrumentation of the app. Pinned hosts can be passed through untouched.
- Sharing code or browser profiles with other programs. Profiles elsewhere may be Go (`tls-client`);
  this program's are whatever its Rust client provides. What it learns about a client is
  shown and exported as data, for a person to carry over.
- Windows and Linux helpers for certificate trust and system proxy in the first stages. The
  proxy itself is portable; the helpers start with macOS, where the team works.

## Anti-goals

- **A CA private key that leaves the machine it was generated on**, or one checked in.
- **Silently weakening the machine.** Trusting the CA, switching the system proxy or starting
  a capture interface are explicit actions that say what they do, each with an undo; the
  program leaves no system setting changed when it exits, including after a crash where the
  OS allows it to be restored at next start.
- **A recording that lies.** What is shown as "sent by the client" is what the client sent, in
  its order and casing; where the proxy had to normalise, the view says so.

## Findings (checked 2026-11-29, to be re-checked when planning)

- **`wreq`** (hard fork of `reqwest`, predecessor `rquest`) emulates browser TLS and HTTP/2
  stacks on BoringSSL, keeps HTTP/1 header case, and has 100+ browser profiles in `wreq-util`.
  **Its HTTP/3 emulation is not available yet** (work in progress upstream). Its version
  numbering changed recently; pin deliberately.
- **`hudsucker`** is a ready MITM proxy library (hyper, rustls, `rcgen` CA, WebSocket,
  optional HTTP/2). It would make a first version quick, but it is built on `hyper`/`http`,
  which do not keep header order or case and do not expose the ClientHello — exactly goal 4.
  So the inbound side is our own from the start; `rcgen` is used directly for certificates.
- **WireGuard capture** has a known Rust recipe: `boringtun` (or Mullvad's maintained fork
  `gotatun`) for the protocol and `smoltcp` as the userspace TCP/IP stack — what mitmproxy's
  WireGuard mode is built from.
- **`quinn` and `h3`** provide QUIC and HTTP/3 for both a server and a client side.
- **Clients do not speak QUIC to an HTTP proxy.** A browser configured with an HTTP or SOCKS
  proxy falls back to HTTP/2 over the tunnel. HTTP/3 can only be intercepted when the proxy
  sees the client's UDP packets, i.e. in a network-level capture mode.

## Approaches

**A — own inbound stack in Rust, `wreq` upstream (chosen).** The proxy accepts connections
itself, reads the ClientHello before answering it, and parses HTTP/1 and HTTP/2 at a level
that keeps order and casing. It is the only way to goal 4, and it is one language and one
toolkit as asked. The HTTP/2 server side at frame level is the hard part of the whole project.

**B — `hudsucker` for interception, our UI on top.** Much less work for stages 1 and 3. But
the fingerprint and header-order views — the reason to build this rather than use mitmproxy —
could not be added later without replacing it. Rejected.

**C — mitmproxy as the engine, a Rust UI as remote control.** Widest feature set soonest,
HTTP/3 and WireGuard included. Rejected by the "Rust only, standalone" decision.

## Design

### Shape

```
 client (browser, app, phone)
        │  HTTP proxy · SOCKS5 · WireGuard
        ▼
 ┌─ geist ───────────────────────────────────────────────┐
 │ core (library crate)                                          │
 │   listeners ─► peek + record ClientHello                      │
 │             ─► TLS termination (own CA, leaf per host)        │
 │             ─► HTTP/1 · HTTP/2 · HTTP/3 server side           │
 │                records settings, frames, header order, casing │
 │             ─► rules (block, map, rewrite, breakpoint, …)     │
 │             ─► upstream: wreq with a matching profile ────────┼──► site
 │             ─► session store ─► files on disk                 │
 │ control socket ◄── cli (same binary)      window (Rune) ──────┤
 └───────────────────────────────────────────────────────────────┘
```

A Cargo workspace `geist/` with a `core` library (no UI), and one binary
`geist`: started without arguments it opens the window; with a subcommand it is the
CLI. The window and the CLI drive the core through the same commands, so neither can do
something the other cannot. A proxy started headless can be attached to by the window later.

### Certificates

- A root CA (ECDSA P-256, named with the machine so two developers' roots are told apart) is
  generated on first use under the user's config directory, key file mode 0600. Leaf
  certificates are issued per SNI on the fly, valid for days, cached in memory.
- `ca install` / `ca uninstall` add and remove it as a trusted root in the macOS login
  keychain (the system asks the user to confirm). `ca export` writes the public certificate;
  `ca serve` offers it on a local page for phones, with the steps for iOS and Android.
  Firefox and Java are documented steps.
- Hosts on the **passthrough list** are tunnelled untouched and shown as an opaque connection
  with byte counts. That is how pinned apps keep working.

### Inbound

- **First listeners:** HTTP proxy (plain requests and `CONNECT`) and SOCKS5, on localhost by
  default; binding to the LAN for a phone is an explicit option.
- After `CONNECT`, the first bytes decide: a TLS ClientHello is kept raw, parsed (versions,
  ciphers, extensions in order, curves, ALPN; JA3 and JA4 computed) and then answered with a
  leaf certificate; anything else is tunnelled as opaque TCP.
- HTTP/1 is parsed so that header order and original casing survive. HTTP/2 is read at frame
  level: the client's SETTINGS, WINDOW_UPDATE and priority information, and each HEADERS
  block's fields in order, pseudo-headers included (the Akamai-style HTTP/2 fingerprint is
  derived from these).
- WebSocket upgrades are followed and frames recorded in both directions.

### Upstream

- Each client connection gets an upstream identity. Default **mirror** (Claude's call):
  the identity is **built from what was captured** — the client's cipher list, extensions and
  their order, curves, ALPN, and its HTTP/2 settings and pseudo-header order — using `wreq`'s
  option builder, with headers sent in the order and casing the client used. A JA4 value
  alone cannot do this: it sorts extensions and many browser versions share one, and
  `wreq-util` ships no fingerprint table to match against. Where the captured hello contains
  something the client library cannot express, the nearest built-in profile of the same
  browser family is used instead. A fixed profile, or a plain unemulated client, can be
  chosen instead, as can an upstream proxy.
- Every exchange says which of the three it got — mirrored exactly, nearest profile, or
  plain — so the site's answer is never read as an answer to the real client when it was not.
  This covers `curl`, scripts, phone apps and browsers newer than the pinned profile set.
- What was captured about a client is exportable as a structured file — the raw material for
  a new profile, here or in another client.
- **Protocol:** the proxy must choose the protocol it offers the client before it has talked
  to the site. On the first connection to a host it therefore asks the site first (one
  upstream handshake, result cached per host) and offers the client only what the site
  speaks, so a request is never translated between HTTP versions behind the user's back.

### What a session is

One directory with two layers (Claude's call):

- **The lossless store**, which the program itself reads: per exchange a structured
  `raw/NNNNNN.json` (both heads as ordered lists with original casing, timings, connection and
  profile facts) and the bodies as untouched bytes in `raw/NNNNNN.req` / `.res`. Nothing is
  re-indented, cut or capped here. Reloading a session, HAR export, repeat and compose work
  from this layer.
- **The readable rendering**, in the inspector's format, for people and agents:
  `index.jsonl` with one line per exchange and `http/NNNNNN.txt` with the exchange as text
  (JSON indented, long bodies cut with a note pointing at the raw file). The index uses
  `client` and `host` where the inspector has `group` and `task`; `role` is `proxy`.

Added for the proxy: `tls/NNNNNN.txt` per client connection with ClientHello, JA3/JA4 and
HTTP/2 settings; `ws/NNNNNN.txt` for WebSocket frames. The inspector's 2 MB body cap and 1 GB
run limit do not apply; a session's size limit is a setting, off by default. Like the inspector's
recordings it holds cookies and credentials in clear text and stays on the machine.

### Data API

A local, read-only HTTP interface to everything the window shows, for scripts and agents.
It is off unless asked for (`run --api [port]`, default port 7777, bound to localhost, or the
switch in the window's settings), answers in JSON, and changes nothing. It is modelled on
powhttp's Data API so that what works against that tool has an obvious counterpart here.

Identifiers are sortable by time. `active` may stand for the session, and for the entry,
that is current in the window (for a headless proxy: the running session and its newest
entry).

| Request | Answer |
|---|---|
| `GET /sessions` | every loaded session: id, name, entry ids |
| `GET /sessions/{session}` | one session |
| `GET /sessions/{session}/bookmarks` | ids of its bookmarked entries |
| `GET /sessions/{session}/entries` | its entries; `?selected`, `?bookmarked`, `?highlighted=red,strikethrough` narrow the list to what is selected, bookmarked or marked in the window |
| `GET /sessions/{session}/entries/{entry}` | one entry |
| `GET /sessions/{session}/entries/{entry}/websocket` | the WebSocket messages of an entry, in order: side, start and end time, and text, binary, close (code, reason), ping, pong or unknown content |
| `GET /tls/{connection}` | the TLS handshake of a connection as a list of events: client hello and server hello (versions, cipher suites, extensions in order), certificates, key exchange, ALPN result |
| `GET /http2/{connection}` | the stream ids of an HTTP/2 connection |
| `GET /http2/{connection}/streams/{stream}` | every frame and state change of one stream, in order: HEADERS (fields in order, pseudo-headers included), DATA, WINDOW_UPDATE, RST_STREAM, PRIORITY; stream 0 holds SETTINGS and the other connection-level frames |

An entry carries: id, URL, client and remote address, HTTP version, whether it is a request or
a server push, the request (method, path, version, headers, body) and the response (version,
status, headers, body), whether it is a WebSocket, its TLS facts (connection id, version,
cipher suite, JA3 and JA4 — string and hash), its HTTP/2 place (connection id, stream id),
its timings (start, and blocked, DNS, connect, TLS, send, wait, receive), and the process
that made it (pid, name) where the system tells us. Headers are ordered lists of name/value
pairs in the order and casing they had on the wire; bodies are base64 of the bytes as
received, not decoded.

Entries that share a connection id went over the same connection, which is how connection
reuse and HTTP/2 multiplexing are seen.

What this asks of the rest of the design:

- **The store keeps connections, not only exchanges.** Per client connection: the handshake
  as an event log and, for HTTP/2, every frame as an event with its time. This is the same
  frame-level reading stage 2 needs for the fingerprint, kept instead of thrown away.
- **Per-phase timings** for the upstream side, as far as the Rust client reports them; what it
  cannot report is null, not guessed.
- **Bookmarks, highlights and selection** exist in the window, and bookmarks and highlights
  are kept with the session.
- The readable files stay as they are; the API reads the lossless layer.

Not copied for now: powhttp's Extensions API (extensions adding fields and context-menu
entries to the window). Rules cover changing traffic; extending the window can follow later.

### Command line

- `run` — start listeners headless; options for ports, LAN binding, profile, upstream proxy,
  passthrough and focus hosts, session directory; prints one line per exchange.
- `ca init|install|uninstall|export|serve`, `system-proxy on|off`.
- `rules …`, `breakpoint …`, `repeat`, `compose` — act on a running proxy.
- `show <session> [seq]`, `grep`, `export har|curl` — read a session without the window.

### Window

Built with Rune, in the visual language of the sibling app (colours, type, spacing, sidebar
and table patterns), as its own window layout:

```
┌ Geist ──────────────────────────────────────────────────────────────┐
│ ● Recording  127.0.0.1:8888   [Structure|Sequence]   filter…    ⏸  ⌫  ⚙   │
├───────────────────────────┬────────────────────────────────────────────────┤
│ ▾ Chrome (pid 4211)       │ [Overview] [Request] [Response] [Cookies] [TLS]│
│   ▾ shop.example          │                                                │
│       POST /api/cart  200 │ POST https://shop.example/api/cart             │
│       GET  /event/…   200 │ 200 · 182 ms · 1.2 KB · h2 · Chrome 131 mirror │
│   ▸ cdn.shop.example.net… │                                                │
│ ▸ iPhone (192.168.1.23)   │ Headers (as the client sent them)              │
│                           │   :method: POST                                │
│                           │   …                                            │
├───────────────────────────┴────────────────────────────────────────────────┤
│ Rules:  Block (2)  Map Local (1)  Rewrite (0)  Breakpoints (0)  Throttle ○ │
└────────────────────────────────────────────────────────────────────────────┘
```

Viewers start with headers, query, form, JSON, text, image and hex. The TLS tab shows the
ClientHello, JA3/JA4, the HTTP/2 fingerprint and which upstream profile was used.

### Changing traffic

In the order Charles users reach for them: **repeat** and **compose** (edit and resend,
through the same upstream identity), **block list**, **map local**, **map remote**,
**rewrite** (rules on URL, headers, body, status), **breakpoints**, **no caching**, then
**throttling**.

### HTTP/3

Needs two things, in this order:

1. **A capture mode that sees UDP: WireGuard mode.** The program is a WireGuard endpoint with
   a userspace network stack; a phone or a laptop joins with a generated profile (QR code),
   and all its TCP and UDP arrives at the proxy. This is also the cleanest way to capture a
   phone and makes per-device proxy settings unnecessary.
2. **A QUIC server side** that answers the client's handshake with our leaf certificate and
   records the client's QUIC and HTTP/3 parameters.

**Limits known before building:**

- **Desktop Chrome does not speak HTTP/3 to an ordinary interceptor**, and the user wants it
  to (2026-11-29). Two things stand in the way: Chrome refuses QUIC when the certificate
  chains to a user-installed root and falls back to HTTP/2 (mitmproxy documents the same
  limit), and WireGuard mode captures another device, not this Mac's own browser.
  HTTP/3 from desktop Chrome is therefore a goal of stage 6 with its mechanism still to be
  proven. Stage 6 starts with a spike on these candidates, in this order:
  1. **A Chrome launched by the proxy** with its own profile directory and flags that (a)
     send every connection, TCP and UDP, to the proxy's local listener by resolver rule, so
     no proxy setting disables QUIC, and (b) accept our certificate for QUIC by its public-key
     pin. TLS, HTTP/2 and HTTP/3 fingerprints are those of the real Chrome build; page
     scripts cannot see launch flags. Whether current Chrome honours both for QUIC is what
     the spike answers.
  2. **A macOS network extension** that redirects this machine's traffic to the proxy while
     excluding the proxy's own. Heavier: signing, entitlements, an installer step.

  If neither works the user is told before the rest of stage 6 is built. Firefox, `curl`
  and apps that accept the root work without any of this.
- **Fidelity.** The QUIC and HTTP/3 libraries hand requests over in the same order-losing
  types as the HTTP/2 ones and do not expose the raw first packet. The first HTTP/3 version
  records what they expose and says so; fingerprint-grade capture (own decoding of the
  Initial packet and HTTP/3 frames) is decided when stage 6 is planned.

Upstream over HTTP/3 will at first be a plain QUIC client, **without browser emulation**,
because the Rust client does not offer that yet; the view says so on every such exchange, and
a setting sends HTTP/3 clients upstream over emulated HTTP/2 instead. Until WireGuard mode
exists the proxy offers no HTTP/3 and clients use HTTP/2 — which is what Charles always does.

## Charles feature list and where each lands

| Charles | Stage |
|---|---|
| HTTP proxy, SOCKS proxy, SSL proxying per host, root certificate, upstream proxy | 1 |
| Recording, sessions on disk, focus/exclude hosts, HTTP/2; HTTP/1 order and casing exact | 1 |
| HTTP/2 order exact; ClientHello, JA3/JA4, HTTP/2 fingerprint *(beyond Charles)* | 2 |
| Upstream with mirrored browser profile *(beyond Charles)* | 2 |
| Structure/sequence views, viewers, overview, filter, find, WebSocket, client process | 3 |
| *powhttp:* TLS handshake events and HTTP/2 frame events per connection; entries linked to their connection and stream; per-phase timings | 2 |
| *powhttp:* Data API (sessions, entries, TLS, HTTP/2) | 2 |
| *powhttp:* bookmarks, colour highlights, strikethrough; Data API for WebSocket, selection, bookmarks, highlights | 3 |
| System proxy on/off, certificate helpers for phones | 3 |
| Repeat, Repeat Advanced, Compose | 4 |
| Block list, Map Local, Map Remote, Rewrite, No Caching, Block Cookies, Breakpoints | 4 |
| WireGuard capture *(Charles: transparent proxy)*, phone capture | 5 |
| HTTP/3 *(beyond Charles)* | 6 |
| Throttling, DNS spoofing, HAR import/export, session export formats, Mirror, Auto Save | 7 |
| Reverse proxy, port forwarding, client certificates, access control | 7 |
| Protobuf/AMF/SOAP viewers, Validate, web remote control, Publish Gist | not planned |

From mitmproxy, taken over: one core with several interfaces, passthrough hosts, WireGuard
mode, cURL export. Its Python addon API is not copied.

## Stages

Each is planned and built on its own and is useful when it ends.

1. **Core + CLI + session files.** CA, HTTP and SOCKS listeners, TLS termination,
   passthrough, upstream through `wreq` with a chosen profile, the session store, `run`,
   `ca`, `show`, `grep`, and the control socket in its smallest form (status, stop, attach).
   HTTP/1 is our own parser from the start, order and casing exact. HTTP/2 inbound uses an
   off-the-shelf server in this stage; its header order is shown marked "normalised".
   Already replaces Charles for an agent.
2. **Fidelity.** ClientHello capture, the frame-level HTTP/2 server replacing the stage 1
   one, HTTP/2 fingerprint, `tls/` files, mirrored upstream identity; the connection store
   (handshake and frame events), per-phase timings, and the read-only Data API over it.
3. **Window**, attaching over the control socket.
4. **Changing traffic**, with the `rules` commands on the control socket.
5. **WireGuard capture.**
6. **HTTP/3.**
7. **The rest of the table**, in whatever order it is asked for.

## Testing

- Against local servers with real clients: `wreq` with a known profile as the intercepted
  client, and `curl`. "The proxy recorded what was sent" is asserted against a raw listener;
  "the site saw the same fingerprint" by a local TLS server that records the hello it gets —
  JA4 in equals JA4 out.
- Trust-store and system-proxy commands are tested for their undo and never run by tests
  against the developer's real keychain or network settings.
- The window has headless scenes with canned sessions, as the sibling app does.

## Left to the builder

- Crate layout inside the workspace, the control-socket protocol, the rule file format.
- Which crates do HTTP/2 framing and HPACK on the inbound side, and whether TLS termination
  uses `rustls` or BoringSSL.
- How the client process is found on macOS for a local connection.

## Open for later

- Generating a ready-made profile (for `wreq-util`, or Go code for another client) from a capture.
- Browser-emulated HTTP/3 upstream, when the Rust client has it.
- Windows and Linux helpers. Scripting beyond rules.
