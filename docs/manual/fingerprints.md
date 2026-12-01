# Fingerprints and identity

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
  connection's exchanges. `attach` prints these lines too. The line of a WireGuard device's
  connection says how it came (`"via":{"kind":"wireguard","peer":…}`), and so does one of
  the launched browser's (`"via":"browser"` for its TLS without `CONNECT`, `"via":"h3"` at
  the `--h3` listener, with `"transport":"quic"`).

An exchange names its connection: `conn` (and on HTTP/2 `stream`) in its index lines, in
`raw/NNNNNN.json` and in a line of its `.txt` (`conn 3  stream 1  identity mirrored  (tls/000003.txt)`). Exchanges with the same
`conn` came over the same connection: that is how connection reuse and HTTP/2
multiplexing are seen. A connection without TLS (plain HTTP on the proxy port or inside a
tunnel, or something else that was tunnelled) has a record without `client_hello`, and no
line in the index. On the proxy port the record begins with the first request, and its
`target` is `null`: each request names its own site there. A `CONNECT` that follows plain
requests on one connection is a new record.

`identity` in the record, in the `conn` line and on each exchange says what the site was
shown for this connection: see [Which client the site sees](#which-client-the-site-sees). After a HelloRetryRequest the
recorded hello is the client's first one. A record cannot be written (disk full): traffic
goes on, stderr is told once, and the event log stops where it was — it stays a prefix.

<a name="timings"></a>**Timings.** `raw/NNNNNN.json` has `timings`, in milliseconds, and the `.txt` a `timings:`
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

## The ALPN probe

The proxy has to tell the client which HTTP version to speak before it has talked to the
site. So on the first connection to each host it makes **one TLS handshake of its own** to
the site (rustls, offering `h2` and `http/1.1`, no request, closed at once), remembers the
answer for the run, and offers the client only what the site speaks. **That one
ClientHello is not a browser's**, and a site that fingerprints handshakes sees it once per
host per run. It goes through the upstream proxy when one is configured. What was learned
(the probe's answers, and what sites chose for mirrored hellos) is forgotten when the `dns`
rules change: under other rules a name may be another site, and it is asked again.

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
  (two clients sending the same hello are two connections at the site, each with its own
  requests), and a client's second connection is a second handshake at the site,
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
  `not sent: …`). See [The ALPN probe](#the-alpn-probe) for what this means with `--probe off`.
- Not mirrored, and not claimed: HPACK choices, frame sizes and timing, TCP and IP. The
  header order and casing are the client's in every mode (see [What the record does and does not promise](record.md)).
