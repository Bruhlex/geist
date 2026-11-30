# Geist

A man-in-the-middle proxy for reading what other programs send: point a browser, `curl`
or an app at it, and every HTTP and HTTPS exchange is written to a session directory as
plain files that a person or an agent can read. Requests are forwarded to the site
through a browser-emulating TLS client (`wreq`), so the site sees a Chrome-like
connection rather than a proxy's.

This is the core and the command line. It is a tool for the team's own machines.

It also records **what each client is**: its TLS ClientHello byte for byte, JA3 and JA4,
and for HTTP/2 every frame and the fingerprint of its settings (see "What the proxy knows
about a client").

> **A session holds everything in clear text**: cookies, tokens, passwords, request and
> response bodies. Session directories are created `0700` and their files `0600`. Do not
> commit them, do not share them, delete them when you are done.

## Build

```
cd geist
cargo build
```

The binary is `target/debug/geist`. The first build compiles BoringSSL and takes a
few minutes.

## The certificate authority

To read HTTPS the proxy answers each TLS handshake with a certificate it issues on the
spot, signed by its own root CA. A client only accepts that if it trusts the root.

```
geist ca init                 # creates the CA, prints where ca.pem is
geist ca export --out ca.pem  # the public certificate, for another device or tool
geist ca install              # macOS: trust it in the login keychain (asks to confirm)
geist ca uninstall            # undo that
geist ca serve                # a page with the steps and the certificate over HTTP, for phones (see "Phones and other devices")
```

The CA lives in `~/Library/Application Support/geist/` (`--ca-dir` to change):
`ca.pem` is public, `ca.key` is the private key, mode `0600`. The key never leaves that
directory and no command prints it.

**What trusting it means:** whoever holds `ca.key` can impersonate any site to a client
that trusts `ca.pem`. `ca install` makes every program that uses the macOS keychain such a
client. Install it only on machines you use for this work, and run `ca uninstall` when
you are done. Tools with their own trust store take the certificate by flag instead and
need no install: `curl --cacert ca.pem`, `NODE_EXTRA_CA_CERTS=ca.pem`,
`REQUESTS_CA_BUNDLE=ca.pem`; Firefox and Java have their own import steps.

`run` creates the CA if there is none (as the last step of starting: a start that fails
leaves none behind). It does not check whether anything trusts it. A CA directory or key
file that other users of the machine can get at is warned about on stderr (`chmod 700`
the directory, `chmod 600` the key); a `ca.key` that is not the key of `ca.pem` is an
error.

## Running

```
geist run
```

prints where it listens and records, then one line per exchange:

```
geist 0.1.0
http proxy   127.0.0.1:8888
socks5       127.0.0.1:8889
session      /Users/you/Library/Caches/geist/sessions/2026-11-29T15-04-05-4211
control      /tmp/geist-8888.sock
upstream     mirror (nearest profile when a client cannot be mirrored)
ca           /Users/you/Library/Application Support/geist/ca.pem (Geist CA (your-mac))
     1  200  GET  https://example.com/  182 ms
```

| Flag | |
|---|---|
| `--listen ADDR` | HTTP proxy port. Default `127.0.0.1:8888`. |
| `--socks ADDR`, `--no-socks` | SOCKS5 port. Default `127.0.0.1:8889`. |
| `--lan` | Open the proxy to the network, for a phone on the same Wi-Fi. A port whose address was **not** given listens on `0.0.0.0`; an address that **was** given is bound exactly as given (`--lan --listen 192.168.1.5:8888` opens that one interface, not all). Without `--lan` an address that is not this machine's own is refused. See "Opening it to the network". |
| `--allow-local-targets` | Also take clients that come over the network to services on this machine itself (`127.0.0.1`, `::1`, link-local addresses). Without it only clients on this machine are. |
| `--max-connections N` | Client connections served at once, both ports together. Default 512; further clients wait in the listen queue. |
| `--identity mirror\|profile\|plain` | How the proxy looks to sites; see "Which client the site sees". Default `mirror`: each client's own ClientHello and HTTP/2 opening. `profile`: one built-in browser profile for every client. `plain`: no emulation. The banner's `upstream` line says which: `mirror (nearest profile when a client cannot be mirrored)`, `profile:NAME` or `plain`. |
| `--profile NAME` | The profile for `--identity profile`, which it implies when given alone. Default `chrome_149`. A wrong name lists valid ones. Beside `--identity mirror` or `plain` it names nothing. |
| `--upstream-proxy URL` | Send everything to sites through this proxy: `http://[user:pass@]host:port` or `socks5://[user:pass@]host:port`. Anything else (`https://`, `socks4://`, no scheme) is refused at start. Environment and system proxy settings are always ignored. Records name it as `… via http://host:port`, never with its user name or password. |
| `--upstream-ca FILE` | Extra root certificates (PEM) to accept from sites, for local test servers. |
| `--passthrough HOST` | Never read TLS to this host: it is tunnelled untouched and recorded as one `tunnel` line with byte counts. Exact name or `*.suffix`. Repeatable. This is how apps with pinned certificates keep working. |
| `--focus HOST` | Read TLS only to these hosts; everything else is tunnelled. Repeatable. |
| | Both name **sites**. When a client asks for a tunnel by IP address (SOCKS5 without remote DNS, `curl --resolve`), the proxy reads the ClientHello first and judges by the name in it as well as by the address: either one on `--passthrough` leaves the tunnel unread, either one in `--focus` makes it a focus host. |
| `--probe rustls\|off` | See "The ALPN probe" below. Default `rustls`. |
| `--system-proxy` | Point this machine's network settings at the proxy while it runs and put them back when it stops. See "The system proxy". |
| `--api [PORT]` | Serve this run's session over the Data API on `127.0.0.1`, port 7777 unless one is given. Off unless asked for. See "The Data API". |
| `--bridge [PORT]` | Listen for the Chrome extension on `127.0.0.1`, port 7778 unless one is given. Off unless asked for (the window's own proxy has it on). See "The Chrome extension". |
| `--session DIR` | Where to record. Default: a new directory under the cache directory (`GEIST_SESSIONS` changes where). A directory that exists must be empty (it is used as it is; its permissions are not changed); one that holds anything is refused. |
| `--ca-dir DIR`, `--control PATH` | The CA directory; the control socket. At the control path only a stale socket is ever replaced: any other file there is an error and is left alone. |

Stop it with Ctrl-C, or from another terminal:

```
geist status          # where it listens, where it records, whether it is recording, how many exchanges and tunnels have ended (JSON)
geist attach          # print index lines as they are written, until interrupted
geist record off      # go on forwarding, record nothing that begins from now on
geist record on       # record again
geist repeat 12       # send the request of exchange 12 again, as the client that sent it (see "Repeat and compose")
geist compose --from 12 --method PUT -H 'X-Try: 2' --data '{}'   # send it changed
geist stop            # returns when the proxy has stopped: ports closed, exchanges in flight written
```

These find the proxy by `--port N` (default 8888) or `--control PATH`. The control socket
speaks one JSON object per line: `{"cmd":"status"}`, `{"cmd":"stop"}`, `{"cmd":"attach"}`,
`{"cmd":"record","on":false}` (answered `{"ok":true,"recording":false}`), and `repeat` and
`compose` (see "Repeat and compose").

### Recording off and on

A proxy starts recording. `record off` switches that off without stopping anything: every
client is served and every request forwarded exactly as before — the same bytes to the
site, the same identity (a client's ClientHello is still read and mirrored; it is only
not written down) — and the session gets nothing of it. `status` says `"recording":false`,
`run` prints `recording off`, and the index gets the one line
`{"kind":"recording","on":false}` (and `…"on":true}` when it is switched on again), so that
a gap in a session is not a riddle later. A switch to what already is says nothing.

Whether a thing is recorded is decided **when it begins**, and holds to its end:

- An exchange, a tunnel or a client connection that begins while recording is off is
  never written: no index line, no file under `http/`, `raw/`, `raw/conn/`, `raw/ws/` or
  `tls/`, and it takes no number — the exchanges recorded before and after are numbered
  without a gap, and so are the connections. That stays so when recording is switched on
  while it is still going: a download that began unrecorded ends unrecorded.
- What was already in flight when recording was switched off is recorded to its end: the
  rest of a body, the line that ends an exchange, the frames of a WebSocket that is open,
  the end of a connection's record. A session never holds half of something because of
  the switch.
- A connection that is recorded and stays open while recording is off (HTTP/2) logs none
  of the frames that pass meanwhile — they are those of exchanges that are not recorded,
  header fields and all. Its `events.jsonl` then has a hole, and says so where it goes on
  or where the connection ends: `{"t":"…","kind":"gap","events":N,"why":"recording was off"}`.
- A connection that began while recording was off has no record at all. When recording
  is on again, the exchanges that come over it (a browser keeps its connections for
  minutes) are recorded **without `conn`**: they name no connection, and there is no
  ClientHello, JA3/JA4 or HTTP/2 log to look up for them. New connections are recorded
  as ever.

### Repeat and compose

A running proxy can make requests itself: **repeat** sends the request of a recorded
exchange again, **compose** sends one you give it. Both go to the site the way a
client's request does and are recorded like any other exchange of the session — they
appear in `show`, on `attach` and in the Data API — with `client` set to `repeat` or
`compose` where a client's exchange has its address, and, for a repeat, `"repeat_of": 12`
in `raw/NNNNNN.json` and in both of its index lines. They have no `conn`: no client
connection brought them. The response is read to its end into the record; nobody else
gets it.

```
geist repeat 12                                   # prints the new exchange's number
geist repeat 12 --count 50 --concurrency 5 --delay 100 --wait
geist compose --from 12 --url https://example.com/v2/items -H 'Accept: application/json' --remove-header cookie
geist compose --from 12 --data-file body.json --identity profile:firefox_151 --wait
geist compose --request request.json              # {"method","url","headers":[["n","v"]],"body_b64","proto"}
geist compose --request old-session/raw/000007.json   # an exchange of any session; its body is raw/000007.req beside it
geist compose --url http://127.0.0.1:3000/health  # made of flags alone: GET unless --method says otherwise
```

- `repeat SEQ` works on the running proxy's own session. `--count N` (at most 1000) sends
  it N times, `--concurrency N` (at most 32) lets that many be in flight at once, `--delay
  MS` waits between one start and the next. More than the limits is refused whole. The
  command returns, with all the new numbers, when the last one has **begun**; `--wait`
  returns when they have ended and prints each as `show` lists it.
- `compose` starts from a recorded exchange (`--from SEQ`), a file (`--request FILE`: the
  request as the control socket takes it, or an exchange's `raw/NNNNNN.json` out of any
  session), or nothing, and applies the flags: `--method`, `--url`, `-H 'NAME: VALUE'` (a
  line of that name is replaced where it stands, else added at the end),
  `--remove-header NAME`, `--data STR` or `--data-file FILE` (a `content-length` line that
  is there follows the new body).
- **Sent as given.** The lines of the head go out in the order and spelling given, and
  nothing is added but what the transport cannot do without. Where what was sent is not
  what was given, a note on the exchange says so: hop-by-hop lines (`Connection`,
  `Transfer-Encoding`, …) are not sent, as for every request; lines of one name leave
  together; a body without a `content-length` gets one after the lines given (not over
  HTTP/2 when that was asked for; a request that says `Transfer-Encoding` is chunked by
  the upstream client under its own line, except a GET or HEAD, whose body it sends only
  by its length); over HTTP/1.1 the upstream client adds `host: …` at the end when no
  `Host` line was given. A `content-length` that is not the body's length is refused:
  the upstream client cannot send it. The pseudo-headers of a recorded HTTP/2 request are
  recorded as given and never sent as lines: method and URL say the same.
- **Which client the site sees.** A repeat goes out as the client that sent the original:
  the proxy rebuilds that client from what its connection's record holds
  (`raw/conn/NNNNNN.json`: the ClientHello's bytes, the HTTP/2 opening) — the connection
  itself may be long gone — rehearses it like any mirror, and labels the exchange by what
  the rehearsal found: `mirrored` only if the same hello came out, else `nearest:…`, with
  the reason in a note. When the connection's record is gone or holds no usable hello,
  the request's User-Agent chooses the nearest profile (none claimed: `plain`), and the
  note says that too. A proxy started with `--identity profile` or `plain` sends repeats
  as it sends everything. `compose --identity` picks: `mirror:CONN` (the client of that
  connection of the session, rebuilt the same way; an unknown connection is an error),
  `profile:NAME`, or `plain`; without it `compose --from SEQ` goes out as that exchange's
  client, and a request from a file or from flags as a request without a client
  connection does (`plain` under the default `--identity mirror`).
- **HTTP version.** A repeat speaks the version of the original. A composed request
  speaks its `proto` (`h2` or `http/1.1`); with none, the site chooses among what the
  identity offers, and the record's `proto` is what it chose.
- **With recording off** both are refused: the record is the only place their result
  could be shown.
- A target on this machine is allowed as for a client on this machine.

On the control socket:

```
{"cmd":"repeat","seq":12,"count":1,"concurrency":1,"delay_ms":0}      → {"ok":true,"seqs":[13]}
{"cmd":"compose","request":{"method":"POST","url":"https://example.com/x","headers":[["Content-Type","text/plain"]],"body_b64":"aGk=","proto":null},"identity":"mirror:3"}
                                                                      → {"ok":true,"seq":14}
```

`count`, `concurrency` and `delay_ms` may be left out. `identity` is `null`,
`"mirror:CONN"`, `"profile:NAME"` or `"plain"`; `"from":SEQ` beside a `null` identity
sends the request as the client of that recorded exchange. A header value that is not
text is `{"base64":"…"}`. `compose` answers when the exchange has begun, `repeat` when the
last of its exchanges has; the answers come into the session. What cannot be done is
`{"ok":false,"error":"…"}` and nothing is sent: `no exchange 99 in this session`, a URL
that cannot be requested, `unknown profile …`, a limit exceeded, recording off.

A repeat or a composed request whose response never ends (an event stream) stays in
flight until the proxy stops; there is no command to end one yet.

### Opening it to the network

The proxy has no authentication. With `--lan` (or an address on a network interface)
anyone who can reach the port can send traffic through it: they reach every host this
machine can reach, on the internet and on its networks (other machines on the LAN, and
this machine by its LAN address), as if they were this machine, and what they send is
recorded here in clear text. `run` says so on stderr when a port is open that way. Use it
on networks you trust, for as long as you need it.

One thing is refused for clients that come over the network: targets on loopback
(`127.0.0.1`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`) and unspecified
addresses, judged after name resolution (a name with a public and a local address is
refused, not tried). They get a `403`, recorded as a failed exchange (`local target
refused: …`), or for a tunnel a `tunnel` line saying the same. Clients on this machine are
not restricted. `--allow-local-targets` lifts it for everyone. With `--upstream-proxy`
names are resolved by that proxy, so only literal addresses and `localhost` names can be
refused.

### Timeouts and limits

| | |
|---|---|
| Idle client connection (before the first request, between requests) | closed after 60 s, no record |
| Idle HTTP/2 client connection: no open stream, from its preface on and again whenever its last stream has ended | 60 s, then `GOAWAY` with `NO_ERROR` and closed. `PING`, `SETTINGS` and `WINDOW_UPDATE` do not keep it open; a stream that waits for the site does, for as long as it waits |
| A request head that was begun and not finished | 30 s, then `408`, recorded as a failed exchange with the bytes that came |
| An HTTP/2 header block that was begun and not finished (`HEADERS` without `END_HEADERS` and no `CONTINUATION`, or a `HEADERS` frame that stops part-way) | 30 s, then `GOAWAY` with `PROTOCOL_ERROR` and closed. No exchange is recorded (there was no request yet); the frames are in the connection's event log |
| SOCKS5 handshake; HTTP/2 preface after TLS | 30 s, then closed |
| First bytes after `CONNECT`/SOCKS5, the client's ClientHello, and the rest of its TLS handshake | 30 s each (silent: tunnelled as `not tls`; a handshake cut short is a `tunnel` line `tls handshake failed`) |
| A ClientHello | read to its end before anything is decided, up to 64 KiB (real ones are 0.5 to 20 KB). One that is not whole by then, comes in more than 64 records, or is not whole after the 30 s, fails the handshake on a host that is read: a `tunnel` line `tls handshake failed: …`, and the same reason in the connection's record (`handshake_failed`) and its text. For a host that is not read anyway it is passed through with what came. Bytes that begin like a TLS record and are no ClientHello are not waited on: they are known as that from their first bytes |
| Connecting to a site | 30 s |
| WebSocket upgrade: the site's TLS handshake and response head | 30 s together, then `502` |
| Client connections at once | 512 (`--max-connections`); further ones wait, unaccepted |
| Streams per HTTP/2 client connection | 256 |

A client that hangs up while the site is silent ends the exchange (`incomplete`) and the
request to the site is dropped. A client that only closes its sending side after its
request looks the same and is treated the same. There is no limit on how long a site may
take to answer a client that keeps waiting, on how long a request body may stall, or on
how long a tunnel may stay open.

## The window

```
cargo run -p geist-window                      # follows the proxy that is running, or starts its own
cargo run -p geist-window -- SESSION_DIR       # a recorded session, read-only
cargo run -p geist-window -- --control PATH    # the proxy on that control socket
cargo run -p geist-window -- --listen 127.0.0.1:9000
```

Without a session directory the window follows the proxy whose control socket answers
(`--control`, else the default socket of the port in `--listen`, else of 8888); when none
does, it starts one of its own with the defaults of `geist run`, which stops when
the window closes. It has no private way to a proxy: what it shows it reads from the
session's files, and what it asks for (`record`, `repeat`, `compose`) it asks over the
control socket, as the command line does.

The toolbar switches between the window's two tabs:

- **Traffic**: what passed through the proxy, as a list (in order, or by client and host)
  and, beside it, the selected exchange in full. A press selects; with ⌘ held a row joins
  or leaves the selection, with ⇧ everything up to it joins. The selection is what
  `marks.json` and the Data API's `?selected` say.
- **Compose**: requests the proxy makes itself, see below.

| Key | Where | What |
|---|---|---|
| ↑ ↓ | Traffic | the selection moves through the rows shown |
| ⌘R | Traffic | **Repeat**: sends what is selected again, as recorded, and selects the new exchanges |
| ⌘E | Traffic | **Edit in Compose**: opens the selected request as a draft |
| ⌘T | both | a new, empty draft in Compose |
| ⌘↵ | Compose | sends the draft in front (↵ in the URL field does too) |
| ⌘S | Compose | saves the draft in front |
| ⌘W | Compose | closes the draft in front (with none open: the window) |
| ⇧⌘T | both | **Reopen closed draft**: brings back the draft that was closed last |
| ⌘F | both | **Find** in the whole session (Esc closes it, ↵ goes to the next hit) |
| B | Traffic | bookmarks what is selected (again: takes the bookmark off) |
| 1 … 8 | Traffic | highlights what is selected: red, orange, yellow, green, blue, purple, pink, gray |
| 0 | Traffic | takes the highlight off |
| S | Traffic | strikes what is selected through (again: takes that back) |

(⌘ is Ctrl off macOS.) The same actions are in the menu of a row (right click) and beside
the selected exchange's summary: **Repeat**, **Repeat…** (how often, how many in flight
at once, how long between two starts; the limits are the proxy's: 1000 and 32),
**Edit in Compose**, and in the menu **Copy as cURL** and **Copy URL**. With several
rows selected, Repeat sends them in the order they were recorded in, whatever order they
were pressed in. A tunnel was never read and has no request to send again.

**Marks.** B, S and the digits work on the whole selection when no text field has the
focus, and so do **Bookmark**, the eight colour swatches and **Strike through** in the menu
of a row. With several rows selected, B and S switch all of them on unless all of them are
on already. The window writes them to `marks.json` (see "Marks") and reads that file again
every second, so a mark set by `geist mark` shows up here and one set here is what
`?bookmarked` and `?highlighted` of the Data API answer with.

**Find** (⌘F) opens under the list and searches the whole session, whatever the filter
shows: every URL (of a tunnel: its host), every line of the request and response heads,
both bodies with their content-encoding undone (as the viewers show them), and every
WebSocket message. It works on a thread of its own, the newest exchange first, and lists
what it finds as it finds it: at most 1,000 hits, at most 20 lines of any one body, and of
a body its first 32 MiB. `Aa` tells capitals and small letters apart (only ASCII letters
are folded otherwise). A press on a hit selects its exchange and opens the tab the hit is
in: the head, the body, or the message of the WebSocket. A session that is being recorded
is searched as it was when the last key was typed.

**The menu** (toolbar, right):

- **Open session…** shows a recorded session directory instead of what is shown.
- **Reopen closed draft**, see "Compose".
- **Start proxy** gets the window a proxy when it has none (a session that is only read, a
  proxy that stopped): the one running on the usual port if there is one, else one of its
  own. **Stop proxy** ends the window's own proxy in order; its session stays shown. A
  proxy the window only follows is not the window's to stop (`geist stop`), and its
  own is not stopped while the system proxy points at it.
- **Switch system proxy on / off** does what `geist system-proxy on|off` does, with
  the same saved state (see "The system proxy"), for the proxy the window shows. The
  commands run on a worker thread and only when this is pressed; the status line says what
  came of it, or the error in `networksetup`'s own terms. A proxy on every interface is
  given to the system as this machine's loopback address. **The window does not put the
  settings back when it is closed**: switch the system proxy off first, or run
  `geist system-proxy off` afterwards (the saved state survives the window).
  A proxy started with `--ca DIR` keeps its saved state in that directory, the window in
  the default one: use the command line for such a proxy.
- **Certificate…** says where the certificate authority is to be had: the address
  `http://geist.proxy/` for a device that uses the proxy, the path of `ca.pem` on this
  machine (Copy path, Reveal in Finder) and the command `geist ca install` to copy.
  The window installs nothing and trusts nothing itself.
- **Copy Data API address**, when the proxy has one.

Menus that open at the pointer open where there is room and stay inside the window.

### Compose

A workbench for requests: build one, or take one from the recording, send it through the
proxy, and read the answer beside it. Every sending is an ordinary exchange of the
session (`client` is `compose`, or `repeat` with `repeat_of`), so it is in Traffic, in
`show` and in the Data API as well; "Show in Traffic" on the answer goes there.

- **Left: saved requests and history.** Saved requests are kept in folders (the `+`
  makes one; a right click or `⋯` on a request renames, duplicates, moves it to another
  folder or deletes it). Under them, the last 200 requests that were sent, the newest
  first, each with how it ended; a press opens one as a new draft, showing the answer it
  got then while that session is still on disk. The field on top searches both.
- **Middle: the draft.** Several can be open as tabs; a dot marks what is not saved.
  Closing a tab loses nothing at once: the last ten drafts that were closed are kept
  while the window is open, and **Reopen closed draft** (⇧⌘T, or the menu) brings them
  back, the last one first, changes included. A tab closed with unsaved changes says so
  under the editor. (They are not kept across a restart of the window; what is to last
  is saved with ⌘S.)
  The method (the list, or any other word) and the URL stand in one line with **Send**.
  Under it:
  - **Params** — the URL's query as rows. The two stay in step: a row changed is written
    into the URL, a URL typed is taken apart into rows. They are shown as they stand in
    the URL (nothing is percent-decoded, so nothing can come back different); what could
    not stand in a URL (a space, `&`, `#`) is encoded when a row is written into it.
  - **Headers** — rows with a checkbox, a name and a value. They are sent in the order
    and spelling shown; ↑ and ↓ move a row, and a row that is switched off stays and is
    not sent. Nothing is added by the window. A `Content-Length` row follows the body
    unless you typed its value yourself: then it is sent as typed, and the proxy refuses
    it when it is not the body's length.
  - **Body** — None, Text, JSON (with "Format JSON"), Form (rows, sent
    `name=value&…`, percent-encoded) or File (read when the request is sent). Choosing a
    kind sets a `Content-Type` row where there is none, or where it is one this switch
    set; any other is yours and stays. A recorded body that is not text is kept as it is
    ("Binary") and sent untouched unless you replace it.
  - **Identity** — which client the site is shown: **As recorded** (for a draft made
    from an exchange of the running session: that exchange's client, rebuilt from its
    connection's record; for any other draft: what the proxy shows for a request without
    a client), **Mirror of a connection** of the running session, a **Profile** by name,
    or **Plain**; and the HTTP version (the site's choice, HTTP/1.1, HTTP/2). These are
    `compose`'s `identity`, `from` and `proto`; the answer's summary says what really
    went out (`mirrored`, `nearest:…`, …) and its Overview why.
- **Right: the answer** of the draft's last sending: the status, how long it took, its
  size, the protocol and the identity, and the Response, Request, Cookies, Timing and
  Overview of that exchange — the viewers of the Traffic tab, on the exchange the proxy
  recorded. While the proxy has not answered it says "Sending…", then "Waiting for the
  answer…"; a request the proxy refuses (an unknown profile, a URL that cannot be
  requested, recording switched off) shows the proxy's own error, and one that failed on
  the way shows that. A response that never ends (an event stream) stays open: the pane
  says so and shows what has arrived. There is no way to end it but stopping the proxy.

**From the recording.** ⌘E (or "Edit in Compose") on an exchange opens its request as a
draft: method, URL, every header line in the recorded order and spelling, the body. Sent
unchanged, it is what a repeat sends. The pseudo-headers of an HTTP/2 request are not
rows: method and URL say the same, and the proxy never sends them as lines.

**cURL.** "Paste cURL" makes a draft of the command on the clipboard, and a command
pasted into the empty URL field is offered as one ("Paste as cURL" / "Paste as text")
rather than converted silently. It reads `-X`, `-H`, `-d`/`--data`/`--data-raw`/
`--data-binary`/`--data-urlencode`/`--json`, `-G`, `-I`, `-u`, `-b`, `-A`, `-e`, `--url`,
`--compressed`, `--http1.1`, `--http2`, quoting as a POSIX shell (`'…'`, `"…"`, `$'…'`,
a backslash before a line end), and passes over what is only about curl's own output and
`-k`. What curl would add by itself is added as rows (`POST` and a form's content type
for a body, `Accept-Encoding` for `--compressed`). No file is read (`--data-binary @f`
becomes a body from that file) and nothing is run; `-F` and options it does not know are
an error. "Copy as cURL" (also in the menu of a row in Traffic) writes a command that
sends what the draft sends; it leaves `Content-Length` to curl.

**Without a proxy.** In a session that is only read, or after the proxy has stopped,
Send first gets the window a proxy — the one that is running on the usual port, else
one of its own — and says so; from then on the window shows that proxy's session (the
one that was open is still on disk: Menu, Open session…). Repeat does the same, and the
request is then composed again from its record, since `repeat` knows only exchanges the
running proxy recorded itself: it goes out without the recorded client's identity.

**Files.** In the configuration directory (beside the CA): `compose.json` (saved
requests), `compose-history.json` (the last 200 sent; a body over 1 MiB is not kept, and
the entry says how large it was) and `compose-open.json` (the drafts that are open,
saved or not, written a moment after each change and when the window closes: a restart
loses nothing). Each is written to a temporary file and renamed; one that cannot be read
is set aside as `<name>.broken` and the tab starts empty. They hold whatever the
requests hold — cookies and tokens among it — and stay on this machine.

Not there: environments and `{{variables}}`, scripts, OAuth helpers, importing
collections, multipart forms.

## The Chrome extension

`extension/` is a Manifest V3 extension that makes Chrome a client the proxy can drive:
its popup's switch sends the Chrome profile through the proxy (and puts back exactly what
its proxy setting was), Compose's "Use Chrome's cookies" fills a draft's `Cookie` line with
what Chrome holds for the URL, and Compose's identity "Chrome (extension)" has Chrome make
the request itself. `extension/README.md` has the steps to load it ("Load unpacked"), what
it may and may not do, and what Chrome does not let any extension set. **It was tested
against a fake `chrome` object only, never in a real browser.**

```bash
geist run --bridge           # the bridge, on ws://127.0.0.1:7778
geist bridge token           # the token to paste into the extension's options
geist bridge token --new     # a new one: every extension has to be paired again
geist bridge status          # connected? which browser? its proxy switch?
geist bridge cookies https://shop.example.com/cart [--header]
geist bridge proxy on [--host shop.example.com --host '*.example.net']
geist bridge proxy off
```

The window's Menu has "Chrome extension…": the bridge's address, whether an extension is
connected, "Copy token", and the folder to load.

**The bridge** is a WebSocket on a loopback port of its own. What it relays is a browser's
session, so it is guarded like the Data API and then some:

- It binds a loopback address or the proxy does not start.
- The upgrade must name the bridge in `Host` (`127.0.0.1:<port>` or `localhost:<port>`) and
  come from `Origin: chrome-extension://<an extension's id>`; anything else gets a bare
  `403`.
- The first message, within 5 s, must prove the pairing token: `<config dir>/bridge-token`,
  32 random bytes as hex, mode 0600, never logged, never in `status`, never in a session.
  The token itself does not travel: the extension sends a nonce and an HMAC-SHA256 of it,
  the proxy compares in constant time and answers with its own HMAC, so neither side
  learns the token from a stranger on the port. A wrong proof, anything else, or silence
  ends the connection without a word.
- Commands go one way: from the control socket (mode 0600) to the extension. Nothing that
  arrives on the WebSocket is a command, so there is no way to make Chrome fetch from the
  network side. `bridge fetch` exists on the control socket only (the window uses it).
- Cookies the extension returns pass through to whoever asked on the control socket and
  are kept nowhere by the proxy.

**A request sent through Chrome** is recorded when Chrome is going through the proxy: the
extension marks it with a one-time header (`x-geist-bridge-fetch`), which the proxy takes
off before the request is recorded or forwarded and mentions in a note; the answer pane
then follows that exchange. No marker is handed out for a passthrough host, and the
extension sends none when its switch does not cover the host: a site never sees it. When
Chrome is not going through the proxy, the answer pane shows what the extension saw of the
answer (status, headers without `Set-Cookie`, at most 4 MiB of body), marked "not recorded:
Chrome is not going through the proxy".

`status` has `"bridge":{"addr":"127.0.0.1:7778","connected":true,"browser":"Chrome 149"}`
(`null` for a run without one). On the control socket:
`{"cmd":"bridge","op":"status"|"cookies"|"fetch"|"proxy"|"new-token",…}`; without an
extension the answer is `{"ok":false,"error":"no Chrome extension is connected"}`, and one
that does not answer within 30 s is an error too.

## The system proxy

Programs that follow the system's proxy settings (Safari, Chrome, most apps) go through the
proxy once those settings point at it. macOS only; it runs `networksetup`.

```
geist run --system-proxy       # on while this run lasts, put back when it stops
geist system-proxy on          # point the system at the proxy that is running
geist system-proxy off         # put back what was there
geist system-proxy status      # what was saved, if anything (reads a file; asks nobody)
```

**What `on` changes**, for every network service that is switched on (Wi-Fi, Ethernet, …;
one with a `*` in `networksetup -listallnetworkservices` is left alone): the web proxy and
the secure web proxy are set to the proxy's HTTP port, the SOCKS proxy to its SOCKS5 port
when it has one (otherwise the SOCKS setting is not touched), and `localhost`,
`127.0.0.1`, `::1` and `*.local` are added to the bypass list that is there, so that this
machine's own ports (the Data API among them) are not sent through the proxy.

**What is saved, and when.** Before the first setting is changed, what every one of those
services had (the three proxies with host, port and whether they were on, and the bypass
list) is written to `system-proxy.json` in the config directory (beside `ca.pem`; `--ca-dir`
moves both). `off` reads only that file: it sets what the file says, removes the file, and
with no file it runs no command at all. So a proxy that is killed, even between two
settings, leaves a file from which `off` undoes whatever had been done; and `on` never
overwrites a file that is there (a second `on` re-points the system and keeps the first
saved state). When a setting cannot be changed, `on` puts back what it had changed and
says so; when that fails too, it keeps the file and says to run `off`.

`run --system-proxy` switches it on once the ports are open and puts it back when the run
ends: on Ctrl-C, on SIGTERM and on `geist stop`. A run that was killed outright
(`kill -9`, a crash, a power cut) cannot: the system then points at a closed port and
programs fail to connect until `geist system-proxy off`, or the next
`run --system-proxy`, which puts the old state back first and says so in one line.

`system-proxy on` asks the running proxy where it listens (its control socket: `--port N`
or `--control PATH`) and refuses a proxy that does not listen on this machine alone
(`--lan`): which of the machine's addresses the system should use is then yours to say,
with `--http ADDR [--socks ADDR]`. An address given that way is used as given, whether or
not anything listens there. `0.0.0.0` is never set. `geist status` has
`"system_proxy":true` while a saved state in the proxy's config directory names its HTTP
port (the system itself is not asked).

What cannot be put back, and what is not touched:

- A proxy that was set **with a user name and password**: the system does not hand them
  out, so `off` restores the address and the password has to be entered again. `on` and
  `status` name such services.
- A setting that had **no address** is switched off again; the proxy's address stays in
  its (disabled) field.
- **Automatic proxy configuration** (a PAC URL, auto-discovery) is left as it is. Where it
  is on, it may still decide where traffic goes.
- Services switched on or added **while** the system proxy is on are not changed, and a
  service removed meanwhile makes `off` fail for that one (the others are put back; the
  file is kept and says what the service had).
- Settings changed by hand in between are overwritten by `off` with what was saved.

## Pointing a client at it

```
curl -x http://127.0.0.1:8888 --cacert "$HOME/Library/Application Support/geist/ca.pem" https://example.com/
curl -x socks5h://127.0.0.1:8889 --cacert … https://example.com/
```

A browser: set its HTTP and HTTPS proxy to `127.0.0.1:8888` (or SOCKS5 `127.0.0.1:8889`)
and trust the CA (`ca install` for Chrome and Safari; Firefox imports `ca.pem` under
Settings → Certificates). Chrome with a profile of its own, leaving your normal one alone:

```
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  --user-data-dir=/tmp/geist-chrome --proxy-server=http://127.0.0.1:8888
```

Other programs: `HTTPS_PROXY=http://127.0.0.1:8888` plus whatever makes them trust
`ca.pem`.

### Phones and other devices

A phone has to do two things: send its traffic through the proxy, and trust the CA.

1. Start the proxy for the network: `geist run --lan` (read "Opening it to the
   network" first), and set this machine's address and port 8888 as the HTTP proxy of the
   phone's Wi-Fi network.
2. On the phone, open **`http://geist.proxy/`** (http, not https). The proxy answers that
   name itself: a page with the steps for iOS, Android and macOS, and the certificate as

   | | |
   |---|---|
   | `/geist-ca.mobileconfig` | an iOS configuration profile (unsigned) |
   | `/geist-ca.cer` | DER, what Android installs |
   | `/geist-ca.pem` | PEM |

The two steps people miss are on the page: on **iOS**, installing the profile is not
enough. Full trust is a second switch, under Settings → General → About → Certificate
Trust Settings. On **Android**, apps only trust certificates a user installed if they were
built to (since Android 7); browsers do, most other apps do not.

`geist.proxy` is answered only for plain HTTP on port 80, through the HTTP proxy port or
SOCKS5, to any client of the proxy, whatever `--focus` and `--passthrough` say. Nothing is
resolved or sent anywhere for it. The exchange is recorded like any other, with the note
`answered by the proxy`. Any site a client visits can make it request that URL and so
learn that a Geist is in the path (it cannot read the answer across origins).

Without a proxy in between, `geist ca serve` serves the same page and files on a
port of its own until interrupted: `127.0.0.1:8890` by default, `--listen ADDR` to change.
An address other machines can reach needs `--lan` (alone, it listens on `0.0.0.0:8890`)
and is warned about on stderr: whoever can reach it can download the certificate and so
learns that this proxy is in use here. There are four paths and no others; **the private
key is never served**, by either way.

## The session

```
<session>/
  index.jsonl          two JSON lines per exchange (one when it begins, one when it ends), one per tunnel
  http/000001.txt      the exchange as text: both heads, bodies decoded and indented (written when it ends)
  raw/000001.json      the lossless record: both heads as ordered [name, value] lists, trailers, timings, notes
  raw/000001.reqhead   HTTP/1: the request head byte for byte as received (also a head the proxy refused)
  raw/000001.req       the request body, byte for byte as sent (absent when empty)
  raw/000001.res       the response body, byte for byte as received (still gzip if it was)
  raw/ws/000001.jsonl  the WebSocket frames of exchange 1, one JSON object a line (only for an exchange that was upgraded)
  raw/conn/000001.json           one client connection: its ClientHello, what the proxy answered, its HTTP/2 settings
  raw/conn/000001.events.jsonl   that connection's handshake events and every HTTP/2 frame, one JSON object a line
  tls/000001.txt                 the same connection as text
  marks.json           bookmarks, highlights, strikethrough and the selection, when there are any (see "Marks")
```

Exchanges are numbered by `seq`, connections by `conn`; the two counts are separate, and
an exchange names its connection (see "What the proxy knows about a client").

An index line:

```
{"seq":1,"t":"2026-11-29T15:04:05.000+01:00","kind":"http","client":"127.0.0.1:50123","host":"example.com","role":"proxy","method":"GET","url":"https://example.com/","status":200,"ms":182,"req_bytes":0,"res_bytes":1256,"proto":"HTTP/2.0","upstream":"mirror","conn":1,"stream":1,"file":"http/000001.txt","raw":"raw/000001.json"}
```

(`conn` is the client connection it came on, `stream` the HTTP/2 stream; HTTP/1 has no
`stream`) with `"err":"…"` when it failed and `"incomplete":true` when it stopped part-way (the
client left, the proxy was stopped, the site answered before the request body was through).
`status` is `0` when the site never answered: the `400`, `403`, `408` and `502` the proxy
sends by itself are not recorded as the site's. A tunnel is
`{"seq":…,"kind":"tunnel","host":"host:port","reason":"passthrough","up_bytes":…,"down_bytes":…,"ms":…}`
(plus `"conn":N`, its connection's record, and `"via":"http://host:port"` through an
upstream proxy); its reason is `passthrough`,
`not tls`, or `tls handshake failed: …` (for example a client that does not trust the CA),
followed by `; connect failed: …` when the site could not be reached or was refused.

**An exchange is on disk from the moment it begins.** The line above is written when it
ends; when it begins the index gets

```
{"seq":1,"t":"…","kind":"begin","client":"…","host":"example.com","method":"GET","url":"https://example.com/","proto":"HTTP/2.0","upstream":"mirror","conn":1,"stream":1,"raw":"raw/000001.json"}
```

and `raw/000001.json` is written with the request head and `"outcome":"in flight"`. It is
rewritten when the response head arrives and when the exchange ends (always whole: to a
temporary name, then renamed), and the bodies are appended to `raw/` as they pass. So a
500 MB download or an endless event stream is never held in memory, and after `kill -9`
everything that had finished is intact **and an exchange that was in flight is there with
what had arrived**: `show` lists it as `unfinished` and prints its request, the response
head if there was one and the bodies so far. If you read `index.jsonl` yourself, skip
`"kind":"begin"` lines whose `seq` has an `http` line, the `"kind":"conn"` lines, which
are connections and have no `seq`, the `"kind":"recording"` lines, which say that recording
was switched off or on ("Recording off and on"), and the `"kind":"ws"` lines, which carry the `seq` of
the exchange whose WebSocket they tell of (see "WebSocket")
(`jq 'select(.kind == "http" or .kind == "tunnel")'`
gives the old one-line-per-exchange view); `status`' `exchanges` counts ended exchanges
and tunnels.

**If the session cannot be written** (disk full, directory gone) traffic is still
forwarded. The exchange it happens to is recorded as failed with `err` beginning
`recording failed:` (its index line is attempted even when its files could not be
written), body files stop at the failure and stay a prefix, and stderr is told once.

Reading it:

```
geist show latest                  # seq  time  status  method  host  path  ms  bytes  proto  [★  colour  ~struck~]
geist show latest 12               # http/000012.txt
geist show latest 12 --raw         # raw/000012.json
geist show latest 12 --ws          # the WebSocket messages of exchange 12, alone and all of them
geist show latest --conns          # conn  client  site  ja4  http/2 fingerprint  identity
geist show latest --conn 3         # tls/000003.txt
geist grep latest 'api/cart'       # exchanges whose index line or text matches
geist grep latest 'sessionid=\w+'  # header values are in the text
geist grep latest '\x1f\x8b' --body   # also search the bodies as sent, as bytes
geist mark latest 12 13 --bookmark --highlight red   # see "Marks"
```

`latest` is the session started last under the default directory; a path works
everywhere. `grep` exits 1 when nothing matches. On a terminal, `show` and `grep` (and the
lines `run` prints) show control characters other than line feed and tab as `\x1b`, so
that nothing a site sent can drive your terminal; into a pipe or a file the text is exact,
and `--raw` is never touched. Or use the files directly:

```
grep -l 'Set-Cookie' "$SESSION"/http/*.txt
jq -c 'select(.kind == "http" and .status >= 400) | [.seq, .status, .url]' "$SESSION/index.jsonl"
```

### Marks

An exchange (or a tunnel: any line of the list) can be bookmarked, highlighted in one of
eight colours and struck through, and exchanges can be selected:

```
geist mark SESSION 12 13 --bookmark              # or --no-bookmark
geist mark SESSION 12 --highlight red            # red orange yellow green blue purple pink gray; or --no-highlight
geist mark SESSION 12 --strike --no-bookmark     # or --no-strike; several at once, several exchanges at once
```

`mark` changes what it is told to and leaves the rest, prints the lines of the exchanges
as they now stand, and refuses the whole command when one of the numbers is not in the
session. `show SESSION` ends a marked line with `★` (bookmarked), the colour's name and
`~struck~`. The Data API filters by marks and puts them on every entry (see "The Data
API").

Marks are not part of the recording: they are in `marks.json` in the session directory,

```
{"version":1,"entries":{"12":{"bookmark":true,"highlight":"red","strike":false}},"selection":[12,13]}
```

written by whoever changes them — this command, later the window — also while a proxy
records into the same directory (the proxy itself never reads or writes the file).
`entries` is keyed by `seq`; `highlight` is absent when there is none; an entry with
nothing set is removed; `selection` is the selected exchanges in the order they were
selected (the command line does not change it; the window will). A change is made under
an exclusive lock on `marks.lock` beside it — read, change, write to a temporary file,
rename — so two programs changing marks at once lose nothing, and a reader always finds a
whole file. A `marks.json` that cannot be read (cut short, not this shape) does not keep
a session from opening: `show` and `mark` rename it to `marks.json.broken` and go on with
no marks; the Data API, which writes nothing, leaves it and answers as if nothing were
marked. A colour a later version might write and this one does not know is read as no
colour.

## What the proxy knows about a client

Every client connection that is served gets a number (`conn`, from 1, counted apart from
the exchanges) and a record, whether it is then read or passed through:

- **The ClientHello, byte for byte.** After `CONNECT` or SOCKS5 the proxy reads the
  client's first flight until its ClientHello is whole — over several TCP segments,
  several TLS records, more than 16 KB if it is that long — before it decides anything.
  `client_hello.raw` in `raw/conn/NNNNNN.json` is the handshake message as sent (base64,
  without the record headers around it) and `client_hello.record_version` the version
  those headers carried — the two things a repeat rebuilds the client from, with `h2` and
  `h2_first_stream` (the id of an HTTP/2 client's first stream) for its HTTP/2 opening;
  beside it the same taken apart: cipher suites and
  extensions in the client's order with GREASE as sent, SNI, ALPN, versions, groups,
  signature algorithms, the groups a key share was sent for, and **JA3** (string and MD5)
  and **JA4** (`ja4` and its raw form `ja4_r`). The TLS library is then given exactly
  these bytes. A tunnel that is not read (`--passthrough`, outside `--focus`) has its
  hello recorded all the same, and is decided by the name in it as this proxy reads it:
  a pinned app whose hello a TLS library would refuse is still passed through.
- **The program the client is** (`process`): `{"pid": 4211, "name": "Google Chrome",
  "path": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"}`, or `null`. On
  macOS, for a client on this machine (a loopback address), the proxy asks the system
  which process has the other end of the connection: every process is asked for its
  sockets (libproc), and the one whose socket has the connection's two addresses is it.
  This is done once per connection, beside it, on a thread of its own: no byte waits for
  it, and the record gets the answer when it is there, also when the connection has ended
  by then. It stays `null` on other systems, for a client that came over the network
  (`--lan`), for a process of another user (the system does not show one user another's
  sockets; a proxy run as root is shown them), and for a client that had already gone when
  it was looked for — a `curl` that was answered within a millisecond or two. The text has
  the line `process Google Chrome (pid 4211)  /Applications/…`.
- **What the proxy answered** (`server`): the TLS version and cipher suite of its
  ServerHello, the ALPN protocol agreed on, and the leaf certificate it made (DER, base64).
  Recording stops when the handshake is done: no request and no response is in a
  connection's record. A handshake that did not come about has its reason in the record
  (`handshake_failed`) and at the top of the text, also when no ClientHello could be read.
- **HTTP/2** (`h2`): the client's first SETTINGS in its order, its first WINDOW_UPDATE on
  the connection, its PRIORITY frames, the priority in its first HEADERS, the order of its
  pseudo-headers, and the fingerprint in Akamai's form
  (`1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`) — all as known with the first
  request.
- **Every frame** in `raw/conn/NNNNNN.events.jsonl`, with its time, in the order it was on
  the wire: first the handshake (`"kind":"tls"`, `event` one of `client_hello`,
  `server_hello`, `certificate`, `finished`, `alert`, `failed`), then for HTTP/2 every
  frame in and out (`"kind":"h2"`, `dir`, `stream`, `type`, `flags`, `length`, and per
  type: `headers` as an ordered list with the pseudo-headers, `priority`, `settings`,
  `ack`, `increment`, `error_code`, `last_stream`, `opaque`) and every change of a
  stream's state (`"state":"open"`, `half_closed_remote`, `half_closed_local`, `closed`).
  A `DATA` frame is its length and `end_stream`; the bytes are in the exchange's body
  file. An event is on disk when it has happened, not when the connection ends. When a
  write to this log fails it stops there (a log with a hole would pass for a whole one);
  the connection's record then has `"events_incomplete": true` and its text says so.
- **`tls/NNNNNN.txt`** is the record as text, with the names of the numbers; `show
  --conn N` prints it, `show --conns` lists the connections.
- **`index.jsonl`** gets one line per connection that sent a ClientHello,
  `{"kind":"conn","conn":3,"client":…,"process":{"pid":…,"name":…,"path":…},"host":…,"ja3":"<md5>","ja4":…,"h2":"<fingerprint or null>","identity":"mirrored","file":"tls/000003.txt"}`,
  when its fingerprint is complete: with the first request on HTTP/2, at the end of the
  handshake on HTTP/1, and when the connection ends for one that got to neither (a tunnel
  that was not read, a handshake that failed). Where the client's process is looked for,
  the line also waits for that answer (milliseconds), so that it can name the process
  (`null` when nobody was found): it can therefore come after the first lines of the
  connection's exchanges. `attach` prints these lines too.

An exchange names its connection: `conn` (and on HTTP/2 `stream`) in its index lines, in
`raw/NNNNNN.json` and in a line of its `.txt` (`conn 3  stream 1  identity mirrored  (tls/000003.txt)`). Exchanges with the same
`conn` came over the same connection: that is how connection reuse and HTTP/2
multiplexing are seen. A connection without TLS (plain HTTP on the proxy port or inside a
tunnel, or something else that was tunnelled) has a record without `client_hello`, and no
line in the index. On the proxy port the record begins with the first request, and its
`target` is `null`: each request names its own site there. A `CONNECT` that follows plain
requests on one connection is a new record.

`identity` in the record, in the `conn` line and on each exchange says what the site was
shown for this connection: see "Which client the site sees". After a HelloRetryRequest the
recorded hello is the client's first one. A record cannot be written (disk full): traffic
goes on, stderr is told once, and the event log stops where it was — it stays a prefix.

**Timings.** `raw/NNNNNN.json` has `timings`, in milliseconds, and the `.txt` a `timings:`
line with those that are known:

| | |
|---|---|
| `blocked` | from the request head being read to the upstream client being called |
| `send` | from that call to the last byte of the request being handed over (at once when there is no body) |
| `wait` | from there to the response head; from the call when the head came before the request body was through |
| `receive` | from the response head to the end of the response body |
| `dns`, `connect`, `tls` | **always `null`.** The upstream client (`wreq` 0.16.1) reports the two addresses of the connection a response came over and, if asked, the site's certificate — nothing about how long resolving, connecting or its TLS handshake took, nor whether the connection was new or reused. When one had to be made, that time is inside `send` and `wait`; it is not guessed apart |

A phase the exchange never reached is `null` as well: a request the site never answered
has no `wait`, one whose body broke off no `receive`, one the proxy refused itself none at
all. For an upgrade (WebSocket) the proxy connects itself: `wait` is then everything from
the call to the site's answer, and `send` is `null`.

## WebSocket

An upgrade to WebSocket is one exchange: the request, the site's `101`, and then, for as
long as the connection lasts, its frames. They are read off the bytes as these are copied
from one side to the other, **after** they were sent on: the recording sees the
connection and has no say in it. Nothing is unmasked, joined, inflated or held back on the
wire, a frame larger than anything the proxy keeps passes like any other, and when the
frames cannot be written (disk full) the connection goes on and the exchange says
`recording failed`.

```
geist show latest 12          # the exchange; its text ends with the list of messages
geist show latest 12 --ws     # the messages alone, all of them
curl -s http://127.0.0.1:7777/sessions/active/entries/12/websocket | jq '.[] | select(.side == "server") | .content'
```

```
=== WEBSOCKET (the frames as they passed are in raw/ws/000012.jsonl)
15:04:05.120  >>> #0  text  39 bytes
{"type":"subscribe","channel":"orders"}
15:04:05.180  <<< #1  text  11 bytes
{"ok":true}
15:04:09.000  <<< #2  binary  3145728 bytes  (cut: 1048576 bytes of it are here, the frames have what was recorded)
[binary] 00 ff 00 10 4a 46 49 46 00 01 01 00 00 01 00 01 00 00 ff db 00 43 00 08 06 06 07 06 05 08 07 07 …
15:04:30.000  >>> #3  close  1000 "bye"
```

`>>>` is from the client, `<<<` from the site; the number counts messages over both
directions, the size is the payload's on the wire (compressed, if it was). A message is a
data frame with its continuations, or a control frame (ping, pong, close). Text is shown
on one line (line breaks as `\n`), its first 4096 bytes; a message compressed with
permessage-deflate is shown inflated. The list in `http/NNNNNN.txt` is written when the
connection ends and holds the messages of its first 2000 frames, up to 256 kB of text (it
says when there are more); `show` of an exchange that is still open makes the same list
from what has passed so far, and `--ws` lists every message.

**The record** is `raw/ws/NNNNNN.jsonl`, NNNNNN being the exchange's number: one line per
frame, appended as the frame has passed, so it is complete up to the moment the proxy is
killed.

```json
{"t":"2026-11-30T15:04:05.120+01:00","dir":"in","opcode":"text","fin":true,"rsv1":false,"masked":true,"length":5,"payload_b64":"aGVsbG8=","truncated":false}
```

- `dir` is `in` from the client and `out` from the site, as everywhere in a session.
- `opcode` is `text`, `binary`, `continuation`, `close`, `ping`, `pong`, or a reserved one
  by its number (`0x3`). `rsv1` on the first frame of a message means it is compressed
  when permessage-deflate was agreed.
- `payload_b64` is the payload with the mask taken off and nothing else done to it: **not
  inflated, fragments not joined**. At most 1 MiB of a frame is kept; `length` is always
  the real length, and `truncated` says that the two differ.
- `t` is when the frame had passed in full.

The index gets two lines with the exchange's `seq`, between its `begin` and its `http`
line:

```
{"kind":"ws","seq":12,"event":"open","extensions":"permessage-deflate; client_max_window_bits"}
{"kind":"ws","seq":12,"event":"close","frames_in":40,"frames_out":38,"bytes_in":5120,"bytes_out":80211,"code":1000,"reason":""}
```

`extensions` is the site's `Sec-WebSocket-Extensions` (empty when it sent none);
`frames_*` and `bytes_*` count frames and their payload bytes, `in` from the client;
`code` and `reason` are those of the first close frame, from whichever side, and `null`
when the connection ended without one (a close frame without a code is `1005`, as the RFC
reads it). The `close` line is written however the connection ends, also when the proxy
is stopped; after `kill -9` it is missing and the frames are there.

**Messages** are made from the frames when they are asked for (the list above, the Data
API), never stored: fragments are joined, and with permessage-deflate each direction is
inflated with a window that lasts from message to message, as the two sides do it. A
message that does not inflate is given as its bytes and marked (`still compressed`,
`"compressed":true`), and so is one of which a frame was cut at 1 MiB (its window is lost
with it; later messages of that direction that lean on it do not inflate either, or
inflate to something else — deflate cannot always tell). One message is inflated to at
most 16 MiB.

What this does not do: the upgrade request leaves through the proxy's own TLS client, not
the browser profile (the exchange's `upstream` says `plain:rustls` or `plain:tcp`).
Bytes that are not frames end the reading of that direction for good (the exchange's note
says how many were not recorded); they are forwarded all the same. An upgrade to anything
but `websocket`, and WebSocket over HTTP/2 (RFC 8441, which the proxy does not offer), is
not read. Reading a session's messages takes the whole `raw/ws` file into memory.

## The Data API

A local, read-only HTTP interface to a session, answering in JSON, for scripts and agents.
It is modelled on [powhttp's Data API](https://powhttp.com/docs/data-api/overview), so what
works against that tool has a counterpart here.

```
geist run --api            # the running session, on http://127.0.0.1:7777
geist run --api 7800       # on another port
geist api latest           # stored sessions, without a proxy
geist api --port 7800 ~/sessions/monday ~/sessions/tuesday
```

`run` prints `data api     http://127.0.0.1:7777` with the rest of its banner, and
`geist status` has it as `"api":"http://127.0.0.1:7777"` (`null` for a run without
one); `api` prints
the sessions it serves and the same line, and runs until interrupted. `api` reads the
directories it is given and writes nothing to them; a session that is still being recorded
can be served too.

> **It serves credentials in clear text** — cookies, tokens, passwords, bodies — **to
> anything on this machine that can open the port**: every program of every user of the
> machine. There is no password on it. It is off unless asked for; stop it when you are done.

```
curl -s http://127.0.0.1:7777/sessions/active/entries | jq '.[] | [.id, .response.statusCode, .url]'
curl -s http://127.0.0.1:7777/sessions/active/entries/active | jq -r .response.body | base64 -d
curl -s http://127.0.0.1:7777/http2/000002/streams/1 | jq -c '.[] | [.dir, .type, .state]'
curl -s http://127.0.0.1:7777/connections/2 | jq '{identity, ja4: .client_hello.ja4, h2: .h2.fingerprint}'
```

| Request | Answer | powhttp |
|---|---|---|
| `GET /sessions` | every session served: `[{"id","name","entryIds":["000001",…]}]` | the same |
| `GET /sessions/{session}` | one of them | the same |
| `GET /sessions/{session}/entries` | its exchanges, in order, **without bodies**; `?bodies=1` puts them in. `?selected`, `?bookmarked`, `?highlighted=LIST` narrow the list by the session's marks (below) | the same path and the same three filters; powhttp always sends bodies |
| `GET /sessions/{session}/entries/{entry}` | one exchange, with its bodies; `?bodies=0` leaves them out | the same |
| `GET /sessions/{session}/entries/{entry}/websocket` | the WebSocket messages of an exchange, in order: `[{"index","side","startedAt","endedAt","content",…}]` | the same path and fields; powhttp answers `404` for an entry that is no WebSocket, this `[]` |
| `GET /connections/{connection}` | the connection's record, `raw/conn/NNNNNN.json` as it is stored: client, target, the whole ClientHello (its bytes, every extension), the HTTP/2 opening, the identity shown to sites and why | not in powhttp |
| `GET /tls/{connection}` | the events of the connection's TLS handshake, in order | the same |
| `GET /http2/{connection}` | the stream ids of an HTTP/2 connection, `0` for the connection itself: `[0,1,3,5]` | the same |
| `GET /http2/{connection}/streams/{stream}` | every frame and state change of that stream, in order | the same |

**Ids.** A session's id (and its `name`) is the name of its directory. An entry's id is the
exchange's number as in the file names, `"000012"`; a connection's likewise, `"000003"`;
both are accepted with or without the zeros (`/entries/12`). They sort by time within a
session, as powhttp's ULIDs do, but are not ULIDs. `active` stands for the session being
recorded (for `api`: the last directory given) and for its newest entry. The four
connection endpoints look in the `active` session unless `?session=ID` names another
(powhttp's connection ids are unique across sessions; these are per session).

**An entry:**

```json
{"id":"000002","url":"https://example.com/api?x=1",
 "clientAddr":{"ip":"127.0.0.1","port":50123},"remoteAddr":{"ip":"93.184.215.14","port":443},
 "httpVersion":"HTTP/2.0","transactionType":"request","isPush":false,
 "request":{"method":"POST","path":"/api?x=1","httpVersion":"HTTP/2.0",
   "headers":[[":method","POST"],[":authority","example.com"],[":scheme","https"],[":path","/api?x=1"],["cookie","a=1"]],
   "bodySize":7,"body":"eyJhIjoxfQ=="},
 "response":{"httpVersion":"HTTP/2.0","statusCode":200,"statusText":null,
   "headers":[["content-type","application/json"]],"bodySize":2,"body":"e30="},
 "isWebSocket":false,
 "tls":{"connectionId":"000002","tlsVersion":772,"cipherSuite":4865,
   "ja3":{"string":"771,4865-…","hash":"…32 hex…"},"ja4":{"raw":"t13d1516h2_002f,…","hashed":"t13d1516h2_…"}},
 "http2":{"connectionId":"000002","streamId":1},
 "connectionId":"000002",
 "timings":{"startedAt":1764425045000,"blocked":0.4,"dns":null,"connect":null,"ssl":null,"send":0.1,"wait":181.2,"receive":3.0},
 "process":{"pid":4211,"name":"Google Chrome","path":"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"},
 "outcome":"complete","error":null,"identity":"mirrored","notes":[],"upstream":"mirror",
 "bookmarked":false,"highlight":null,"struck":false}
```

- It is made from `raw/NNNNNN.json` and the body files, read at the moment of the request;
  nothing is cached, so an exchange in flight shows what has arrived so far. One entry
  asked for by its number is read from those files alone: fetching every entry of a long
  session one by one does not go through the session's index each time. (The list, and
  `active`, do read the index.)
- **`upstream`** is what the run was asked to show sites (`mirror`, `profile:chrome_149`,
  `plain`, with ` via …` behind an upstream proxy); **`identity`** is what this exchange's
  request really went out as (see "Which client the site sees"), `null` for a request
  without TLS.
- **`remoteAddr`** is the address of the site the request went to, as the connection it
  went over reports it. `null` until the response head is there, for an exchange that
  failed before, for a request that went through an upstream proxy (the proxy resolved
  the name; where the site is nobody here knows), and in sessions recorded before it was
  kept. In `raw/NNNNNN.json` it is `remote_addr`, `"ip:port"`.
- **Headers** are the recorded lists: order and casing as on the wire, on HTTP/2 with the
  pseudo-headers. A value that is not UTF-8 is `{"base64":"…"}` instead of a string, as in
  the session's files (powhttp has strings only).
- **Bodies** are base64 of the bytes as they were on the wire (still gzip if they were),
  `null` when there were none. `bodySize` is the number of bytes and is always there; in
  the list, where bodies are left out, the `body` key is absent rather than `null`. **No
  body is cut and none is too large**: an answer is not built in memory but written as it
  is read, a body in pieces of 48 KiB straight from its file, and an answer over 64 KiB is
  sent chunked. Whether your client wants a 3 GB body as one JSON string is for it to
  decide: `?bodies=0`, `bodySize`, and the file `raw/NNNNNN.res` in the session directory
  are there for that.
- **`response`** is `null` as long as no response head has arrived, and for good when the
  site never answered. What the proxy answered by itself (a `400`, a `502`) is not a
  response; `outcome` and `error` say what happened.
- **`tls`** is `null` for an exchange that came without TLS and in a session recorded
  before connections were (powhttp: an object whose fields are null). `tlsVersion` and
  `cipherSuite` are the numbers of the handshake **between the client and the proxy**;
  JA3 and JA4 are the client's. `connectionId` beside it is there for plain connections
  too: entries with the same one came over the same connection.
- **`timings`**: `startedAt` in Unix milliseconds, the phases in milliseconds as in
  `raw/NNNNNN.json` (see "Timings"), `ssl` being its `tls`. `dns`, `connect` and `ssl` are
  always `null`.
- **`process`**: the program the client is, as its connection's record has it: powhttp's
  `pid` and `name`, and `path`, the program's file. `null` where the proxy cannot tell
  (see "What the proxy knows about a client"), and for a moment after a connection began.
- Always `null` or `false` for now: `response.statusText` (the
  reason phrase is not recorded), `isPush` / `transactionType` (always a request: the
  proxy accepts no server push).
- **`bookmarked`**, **`highlight`** (a colour's name or `null`), **`struck`**: the
  exchange's marks as `marks.json` has them at that moment (see "Marks"). powhttp filters
  by these and does not put them on an entry.
- Ours, not powhttp's: `bodySize`, `connectionId`, `isPush`, `outcome` (`complete`,
  `incomplete`, `failed`, `in flight`), `error`, `identity`, `notes`, `upstream`, and the
  three marks.
- A **tunnel** (a connection that was passed through unread) is a line in `index.jsonl`
  and no entry: it has no request and no response. Asking for its number is a `404` that
  says so.

**WebSocket messages.** `/sessions/{session}/entries/{entry}/websocket` (an entry says
with `"isWebSocket":true` that it has some):

```json
[{"index":0,"side":"client","startedAt":1796047445120,"endedAt":1796047445120,"content":{"type":"text","text":"hello"},"opcode":"text","length":5,"truncated":false,"compressed":false},
 {"index":1,"side":"server","startedAt":1796047445180,"endedAt":1796047445180,"content":{"type":"binary","data":"AP8A"},"opcode":"binary","length":3,"truncated":false,"compressed":false},
 {"index":2,"side":"client","startedAt":1796047470000,"endedAt":1796047470000,"content":{"type":"close","code":1000,"reason":"Ynll"},"opcode":"close","length":5,"truncated":false,"compressed":false}]
```

`side`, `startedAt`, `endedAt` (Unix milliseconds: when the message's first and its last
frame had passed) and `content` are powhttp's, and so are the kinds of content:
`{"type":"text","text":…}`, `{"type":"binary","data":…}`,
`{"type":"close","code":…,"reason":…}`, `{"type":"ping"|"pong"|"unknown","data":…}`, with
`data` and a close's `reason` in base64. Ours are `index`, `opcode` (of the message's
first frame), `length` (its payload on the wire), `truncated` and `compressed`. A text
message whose bytes are not text as given (it did not inflate, or it was cut inside a
character) has `"type":"binary"` with `"opcode":"text"`. Messages are whole: fragments
joined, permessage-deflate undone (see "WebSocket" for when that cannot be). The answer
is made from all of the exchange's frames, in memory. An exchange that was no WebSocket
gives `[]`; an entry that is not there, `404`.

**Connections.** `/tls/{connection}` and `/http2/{connection}/streams/{stream}` give the
lines of `raw/conn/NNNNNN.events.jsonl` as they were recorded (see "What the proxy knows
about a client" for their fields): for `/tls` those with `"kind":"tls"`,

```json
[{"t":"…","kind":"tls","event":"client_hello","dir":"in","legacy_version":771,"supported_versions":[…],"cipher_suites":[…],"extensions":[…],"sni":"example.com","alpn":["h2"],"ja3":"…","ja4":"…"},
 {"t":"…","kind":"tls","event":"server_hello","dir":"out","version":772,"cipher_suite":4865,"extensions":[43,51]},
 {"t":"…","kind":"tls","event":"certificate","dir":"out","count":1,"leaf_bytes":612},
 {"t":"…","kind":"tls","event":"finished","version":772,"cipher_suite":4865,"alpn":"h2"}]
```

for a stream the `"kind":"h2"` lines of that stream (stream `0`: SETTINGS, PING,
WINDOW_UPDATE on the connection, GOAWAY),

```json
[{"t":"…","kind":"h2","dir":"in","stream":1,"type":"HEADERS","flags":["END_STREAM","END_HEADERS"],"length":40,"headers":[[":method","GET"],[":authority","example.com"],[":scheme","https"],[":path","/"]],"priority":null},
 {"t":"…","kind":"h2","stream":1,"state":"half_closed_remote"},
 {"t":"…","kind":"h2","dir":"out","stream":1,"type":"HEADERS","flags":["END_HEADERS"],"length":9,"headers":[[":status","200"]],"priority":null},
 {"t":"…","kind":"h2","dir":"out","stream":1,"type":"DATA","flags":["END_STREAM"],"length":2,"end_stream":true},
 {"t":"…","kind":"h2","stream":1,"state":"closed"}]
```

powhttp does not document the fields of its events; these are this proxy's own. The whole
ClientHello (raw bytes, every extension's data) is in the connection's record, which
`/connections/{connection}` gives as it is in `raw/conn/NNNNNN.json` (a connection still
open has `"end":null`, and its record is the one of that moment). A connection that exists
and had no handshake (plain HTTP) gives `[]` for `/tls`; one that had no HTTP/2 gives `[]`
for `/http2/{connection}` and for its stream `0`, which is the connection itself. Any
other stream that never was is a `404`.

**Errors** are a status and `{"error":"…"}`: `404` for a session, entry, connection,
stream or path that is not there, `405` for anything but `GET`, `400` for a request that
makes no sense (a colour there is none of), `403` for a caller that is refused (below), `500` when the session cannot
be read. An answer that fails after its beginning was sent (a file vanished) is cut off
without its last chunk.

**Who is answered.** A web page open in a browser on this machine can make that browser
send requests to `127.0.0.1`. So:

- The API listens on `127.0.0.1` only. `--lan` does not move it; there is no flag that
  does. (The library refuses any address that is not a loopback one.)
- The `Host` header must be `127.0.0.1:<port>`, `localhost:<port>` or `[::1]:<port>`;
  anything else is `403`. A page that makes its own name resolve to this machine (DNS
  rebinding) still sends its own name there.
- A request with an `Origin` header is `403`, whatever the origin, and so is one whose
  `Sec-Fetch-Site` is not `none`: both mean a page made it. No answer carries a CORS
  header, a preflight gets no permission, and answers are `nosniff`, `no-store` and
  `Cross-Origin-Resource-Policy: same-origin`. **A page of your own cannot `fetch` it
  either**; give such a page its data through a script.
- `GET` only, and nothing in a request becomes part of a file name: a session id is
  compared with the names of the sessions being served, the other ids are numbers.

This keeps web pages out. It does not keep out a program running on this machine.

**Limits.** Sixteen clients at once (further ones wait); ten seconds and 64 KiB for a
request head (`408`, `431`); a client that takes nothing of an answer for thirty seconds
is dropped; every answer closes its connection. The API runs on a thread of its own: a
client of it, however slow or large its request, takes nothing from the proxy.

**Filtering by marks**, as powhttp does it, on `/sessions/{session}/entries`:

| | |
|---|---|
| `?selected` | only the exchanges in the selection. By presence: `?selected`, `?selected=1` and `?selected=0` all ask for it |
| `?bookmarked` | only the bookmarked ones. By presence as well |
| `?highlighted=red,blue` | only those highlighted in one of these colours (`red`, `orange`, `yellow`, `green`, `blue`, `purple`, `pink`, `gray`) |
| `?highlighted=strikethrough` | only those struck through; `strikethrough` stands in the list beside colours: `?highlighted=red,strikethrough` is "red, or struck" |
| `?highlighted` (no value) | those with any colour (one that is only struck through has none) |

Several of them narrow each other (`?bookmarked&highlighted=red`: bookmarked **and**
red), and `?bodies=1` goes with all of them. The list stays in the session's order. A
value that is neither a colour nor `strikethrough` is `400`. The marks are read from
`marks.json` for every request: what `mark` (or the window) changed is there for the
next. The API changes no mark: it is read-only.

**Not there:** powhttp's `/sessions/{s}/bookmarks` (`404`; ask for
`/sessions/{s}/entries?bookmarked`), trailers, and powhttp's Extensions API, which is not
planned.

## What the record does and does not promise

The request head in `raw/` and `http/` is what the client sent. Where the proxy could not
keep or reproduce something, the record says so instead of pretending:

- **HTTP/1 request heads are exact in `raw/`**: `raw/NNNNNN.reqhead` is the head byte for
  byte as it was received (spacing, line ends, the request line), also for a head the
  proxy refused. The `.txt` shows the header lines from those bytes under `>>> REQUEST
  (header lines as the client sent them; …)`; the line above them, `METHOD URL`, is the
  proxy's reading (the absolute URL), not the client's request line. On the way to the
  site, header order and the spelling of names are the client's; lines are sent as
  `Name: value` with CRLF, and an exchange whose client spaced them differently or ended
  lines with a bare LF carries a note saying so.
- **Hop-by-hop headers stay on the hop**: `Connection`, `Keep-Alive`, `Proxy-Connection`,
  `Proxy-Authorization`, `TE`, `Upgrade`, `Transfer-Encoding` and whatever the client
  named in `Connection` are not forwarded, and the exchange has a note naming the ones it
  lost (`not forwarded to the site: …`). `te: trailers` is forwarded on HTTP/2.
- **A request with both `Content-Length` and `Transfer-Encoding`** is refused with `400`
  (recorded), like other heads whose body length can be read two ways.
- **An HTTP/1.0 request** goes to the site as HTTP/1.1; noted on the exchange.
- **Trailers.** Response trailers (gRPC's `grpc-status`) are forwarded to the client and
  recorded (`res_trailers`, `<<< RESPONSE TRAILERS`); to an HTTP/1 client they can only
  follow a chunked body, otherwise a note says they were not sent. Request trailers are
  recorded (`req_trailers`) and **not sent on to the site**; the exchange has a note.
- **A response that ends before the request body was through** (a site that answers `413`
  without reading) is recorded `incomplete` with a note: the request in `raw/` is the part
  that had passed. On HTTP/2 there is one case apart: when the client had already sent its
  whole body (the proxy holds up to 256 KiB of a stream's body that the site has not taken
  yet), the record has all of it and the exchange is `complete`, with a note that the site
  answered without waiting for the body and took less than is recorded.
- **HTTP/2 request headers are the client's, in its order.** The proxy reads HTTP/2 at
  frame level itself: `req_headers` holds the fields of the HEADERS block exactly as they
  were on the wire, the pseudo-headers (`:method`, `:authority`, `:scheme`, `:path`) first
  and in the client's order, a name as often as it was sent, and
  `req_headers_normalised` is `false`. (Sessions recorded by an earlier build have `true`
  there and say `header order normalised by the HTTP/2 server`.) The site gets the fields
  in that order without the pseudo-headers; several lines of one name leave together, and
  the exchange has a note when that moved one.
- **Response header names are lower-cased** and grouped by name: that is how the upstream
  client returns them (`res_headers_normalised` is always true). Toward an HTTP/1 client
  the proxy also declares the framing anew (`content-length` or `transfer-encoding:
  chunked`) and uses the standard reason phrase.
- **Repeated headers that were not adjacent** (`Cookie`, something else, `Cookie`) reach
  the site next to each other, spelled like the first: the upstream client keys headers by
  name. The exchange carries a note naming the header.
- **A chunked upload** is forwarded chunked by the upstream client with its own
  `transfer-encoding: chunked` line; noted on the exchange. `Expect: 100-continue` is
  answered by the proxy itself; noted.
- **No translation between HTTP versions.** A request arrives at the site in the version
  the client spoke.

## The ALPN probe

The proxy has to tell the client which HTTP version to speak before it has talked to the
site. So on the first connection to each host it makes **one TLS handshake of its own** to
the site (rustls, offering `h2` and `http/1.1`, no request, closed at once), remembers the
answer for the run, and offers the client only what the site speaks. **That one
ClientHello is not a browser's**, and a site that fingerprints handshakes sees it once per
host per run. It goes through the upstream proxy when one is configured.

A probe that fails is not remembered; the client is then offered both versions, and every
exchange on that connection carries a note saying the probe failed and why.

`--probe off` skips it: until something is known of the site, the client is offered `h2`
and `http/1.1` and the site is asked in whatever the client picks. If the site does not
speak that version, the exchange fails with a `502` and an `err` in the session; it is
never quietly retried in another version, and nothing is translated.

The mirror (next section) does not change the probe: it is still the proxy's own rustls
hello, once per host and run, before the first mirrored connection to that host. A site
that must never see a hello that is not the client's needs `--probe off`. What that costs
is **the first request of a run to a site that speaks only HTTP/1.1**, from a client that
offers both versions (every browser does):

- The client is offered both and takes `h2`. Its request goes to the site with the
  client's own hello, which offers both as well; the site picks `http/1.1`. The upstream
  library gives no way to learn that choice before the request is on its way: **the
  request does go out, as HTTP/1.1, and its response is dropped** — the client gets a
  `502`, and the `err` says exactly this. A request that changes something at the site
  (an order, a login) has then changed it without the client seeing the answer. The
  same happens to the first request on every other connection that client had already
  opened to the site and agreed `h2` on before that first answer came (a browser opens
  several at once); a script with one connection loses one request.
- From that moment the proxy knows what the site chose for a hello that offers that ALPN
  list, and remembers it for the run. On the client connection that speaks HTTP/2, further
  requests to that site are refused with a `502` whose `err` begins `not sent`: nothing
  goes out. **Every connection the client opens afterwards is offered `http/1.1` only**,
  agrees with the site, and is served; the site still sees the client's whole hello.
- Clients that never offered `h2`, and clients of another ALPN list, are not touched by
  any of this: what is remembered is per site and per ALPN list offered.
- A site that speaks HTTP/2 costs nothing: both sides pick `h2`.

So with `--probe off`, send something harmless to each site first (a `GET` of its front
page), or leave the probe on for sites that are not fingerprint-sensitive. The same
bookkeeping also corrects a probe that was answered differently from the client's hello:
what a site chose for a mirrored hello counts for more than what it told the probe.

## Which client the site sees

A proxy that answers the client itself has to open its own connection to the site, and a
site that looks at TLS and HTTP/2 fingerprints then judges the proxy, not the client. So
the connection to the site is made to look like the client's (`--identity mirror`, the
default), and **every exchange says how well that went**, in `identity` (in
`raw/NNNNNN.json`, on the `conn …` line of its `.txt`, in the Data API):

| `identity` | The site saw |
|---|---|
| `mirrored` | The client's own ClientHello — cipher suites, extensions and their order, groups, key share groups, signature algorithms, ALPN, ALPS, versions, GREASE, certificate compression — and, on HTTP/2, its SETTINGS in order, its WINDOW_UPDATE, PRIORITY frames, the priority and pseudo-header order of its HEADERS, its first stream id. JA3, JA4 and the Akamai HTTP/2 fingerprint are the client's. |
| `nearest:chrome_149` | A built-in profile of the client's browser family, because the client itself could not be mirrored. The connection's record says why (`identity.why`, and `show --conn N`). **The site's answer is its answer to that profile, not to the client.** |
| `profile:chrome_149` | The fixed profile asked for with `--identity profile` / `--profile`. |
| `plain` | The upstream library without emulation: asked for (`--identity plain`), or the client could not be mirrored and is of no browser family there is a profile for (`curl`, scripts, most apps). The record says why. |
| *(none)* | The request went out without TLS: there is nothing to tell clients apart by. |

`mirrored` is measured, not assumed. Before a connection is given that label, the proxy
builds the upstream client for it and has it send **one ClientHello to a listener of its
own on 127.0.0.1**, with the site's name in it, and compares that hello with the client's,
extension by extension. Only when nothing differs that a site could see is the client
mirrored; otherwise the first difference is the `why`. Nothing leaves the machine for
this. What is random by nature is not compared: the random and the keys, which GREASE
values were drawn, the bytes of padding. A rehearsal that could not be held at all (no
port, a timeout) leaves that one connection unmirrored and is held again for the next.
(The HTTP/2 half has no such rehearsal: it is checked against a recording server in the
tests, for Chrome, Firefox and Safari.)

**The label is per request, and holds for the site the client's hello names.** The
upstream library writes the host of a request's URL into the hello as `server_name`, so:

- A request to the host the client named in its hello is `mirrored`.
- A client that named **no** site (no `server_name`: it asked the proxy for the site by
  name in `CONNECT`, or by address) is mirrored by an upstream client that names none
  either, to whatever host its requests go. The rehearsal is held the same way.
- A request to **another host** than the hello names is not the client's hello at the
  site and is not called so: an HTTP/2 request whose `:authority` is another site than
  the connection was opened for, an absolute `GET https://other/…` inside an HTTP/1
  tunnel, a tunnel asked for as `CONNECT a.example:443` by a client whose hello then
  names `b.example`. Such a request goes out as the nearest profile (`nearest:…`, or
  `plain`), with a note on the exchange saying why. When it is the connection's first
  request (or, on HTTP/1, the tunnel's own site) that differs, the whole connection is
  `nearest` and its record's `why` names both hosts.
- An upgrade (WebSocket) leaves through the proxy's own TLS client: its exchange says
  `plain:rustls` under `upstream` and has no `identity`, and the connection's record is
  set to `plain` with that as the `why`. (The `conn` line of the index, written when the
  handshake ended, still shows what the connection was going to be shown as.)

What cannot be mirrored, because the upstream library (`wreq` on BoringSSL) cannot send it:

- cipher suites, groups, signature algorithms, extensions or certificate compression
  algorithms BoringSSL does not have (macOS's `curl`, on LibreSSL, is turned down for the
  suite `0xccaa`, the first of several it offers that BoringSSL lacks);
- GREASE anywhere but where BoringSSL puts it; a hello without `extended_master_secret`;
- a hello that offers a session (`pre_shared_key`) or early data: that session is the
  client's, with whoever gave it out;
- an `encrypted_client_hello` extension that is not BoringSSL's placeholder (a real ECH
  offer, or NSS's placeholder when it differs);
- a hello whose padding depends on chance: BoringSSL pads hellos of 256 to 511 bytes, and
  the ECH placeholder's length is drawn anew per connection. Where that draw decides
  whether the hello is under 512 bytes (a Chrome-like hello without a post-quantum key
  share: the `chrome_120` profile is one), the same browser sends the padding extension on one
  connection and not on the next, so no promise can be made about the next one;
- HTTP/2 SETTINGS other than ids 1–6, 8 and 9, or without `INITIAL_WINDOW_SIZE`;
- a WINDOW_UPDATE on the HTTP/2 connection of less than 32767: the upstream library
  announces window only from half of the first 65535 bytes on, and would keep a smaller
  one to itself (no browser sends one that small);
- a first TLS record that does not carry the version BoringSSL writes there (`0x0301`).

The nearest profile is chosen by the hello's shape (ALPS and GREASE: Chromium;
`delegated_credential` or `record_size_limit` without GREASE: Firefox; GREASE with zlib
certificate compression and no ALPS: Safari) and, on HTTP/2, the first request's
`User-Agent` (Edge and Opera are Chromium; Safari on iPhone and iPad): the newest profile
of that family that is not newer than the client, else the family's newest. An HTTP/1
client's identity is decided when its handshake ends, before it has sent a `User-Agent`:
it gets its family's newest.

What follows from mirroring:

- **Each client connection has its own upstream connections.** A mirrored connection of
  a client owns the upstream client its requests go through, for as long as it lasts: two
  client connections never share a connection to a site, however alike their hellos are
  (two tasks running the same browser profile are two connections at the site, each with
  its own requests), and a client's second connection is a second handshake at the site,
  as it would be without the proxy. When the client connection ends, its idle upstream
  connections are closed; a response still arriving is let finish. Nothing is kept
  beyond that, so there is no limit to run into other than the number of client
  connections the proxy serves at once.
- `nearest`, `profile` and `plain` are different: there is **one upstream client per
  profile for all clients** (and per way of resolving names), with a connection pool of
  its own, so requests of several client connections that go out as the same profile may
  share a connection to a site, as tabs of one browser do. Up to 64 such clients are
  kept; beyond that the one unused longest is let go of.
- **Nothing is resumed.** The proxy gives its clients no session tickets, so a client's
  second connection begins like its first; and a mirrored upstream client keeps no
  sessions, so its second connection to a site carries no `pre_shared_key` where the
  client's did not. Every connection to a site is a full handshake. (`nearest` and
  `profile` identities keep sessions as their profile says, each within itself only.)
- **The site chooses the HTTP version**, since it is offered the client's ALPN list and
  not just the version the client speaks with the proxy. With the probe on, that is the
  version the probe found. With `--probe off`, or a site that answers differently from one
  hello to the next, it may not be: such an exchange **fails** with a `502` and an `err`
  that says so — the request did go out, in the site's version, and its response is not
  passed on. From the first such answer on the site's choice is remembered (per site and
  ALPN list offered): connections that begin afterwards are answered in it, and on
  connections that speak the other version nothing more is sent to that site (`502`,
  `not sent: …`). See "The ALPN probe" for what this means with `--probe off`.
- Not mirrored, and not claimed: HPACK choices, frame sizes and timing, TCP and IP. The
  header order and casing are the client's in every mode (see "What the record does and does not promise").

## Limits of this stage

- **An upgrade does not look like the browser.** For an upgrade (WebSocket) the proxy
  connects to the site itself, with its own TLS client and not the browser profile; the
  exchange's `upstream` says `plain:rustls` or `plain:tcp`. Its frames are recorded (see
  "WebSocket"); an upgrade to another protocol is copied unread (the note gives the byte
  counts).
- **No HTTP/3.** Clients behind an HTTP or SOCKS proxy do not use it anyway.
- **A client the upstream library cannot be made to look like is not mirrored**: the site
  sees a profile of its family, or no emulation, and the exchange says which (see "Which
  client the site sees").
- **Pinned apps** refuse the proxy's certificate; put their hosts on `--passthrough`.
- When a client connects to an IP address but names the site in its TLS hello (SOCKS5
  without remote DNS, `curl --resolve`), the name is the site (URL, certificate, SNI,
  `Host`) and **the request goes to the address the client connected to**, as do the ALPN
  probe and upgrades. With `--upstream-proxy` that cannot be done for requests (the
  upstream proxy resolves the name itself); each such exchange then has the note `client
  connected to <ip:port> for <name>; the request went through the upstream proxy…`.
- An `https://` upstream proxy is not supported; use `http://` or `socks5://`.
- Request trailers are recorded but not forwarded. `grep --body` reads each body into
  memory.
- The helpers for trusting the CA are macOS only, and so are naming the client's process
  and the system proxy. The iOS profile is unsigned.
  No rules yet.
