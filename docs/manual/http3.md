# HTTP/3 and the launched browser

## HTTP/3

HTTP/3 is read where it reaches the proxy as QUIC: a WireGuard device's UDP to port 443
(see [Capturing a phone](wireguard.md); nothing to switch on), and the **`--h3` listener**, a UDP port on
loopback for the browser the proxy launches to send its QUIC there (see [A browser on this
Mac over HTTP/3](#a-browser-on-this-mac-over-http3); a launch switches it on by itself):

```
geist run --h3                         # UDP 127.0.0.1:<the HTTP port's number>, beside the usual ports
geist run --h3 127.0.0.1:8443          # elsewhere on loopback (443 needs privileges on macOS)
geist run --h3 --h3-upstream quic      # to sites over QUIC as well (see below)
```

> **Neither has met a real phone or a real browser yet.** Everything here is tested with
> `quinn` + `h3` clients, through the test phone of the WireGuard tests and at the listener,
> against sites on loopback. Chrome's own Initial (its ClientHello spread over two
> datagrams in dozens of CRYPTO frames) is what the hello reader was built and tested
> against; that Chrome then completes a handshake with the proxy, and how a phone's apps
> take it, will only be known when somebody tries.

**What works.** Before the QUIC stack sees a connection, the proxy opens the client's
first Initial itself (its keys are public: derived from the connection ID the client
chose) and puts the ClientHello together from its CRYPTO frames, over as many datagrams
as the client spreads it. That hello is recorded byte for byte, and decides: a site that
is read (by `--passthrough` and `--focus`, as for TCP) gets the proxy's certificate for
the name the hello gives (with the CA's own certificate after it), HTTP/3 and TLS 1.3, and
its requests go through the same path as every HTTP/1 and HTTP/2 request — rules,
breakpoints, the bridge, recording, repeat. What is not read — a passthrough site, a
QUIC version other than 1 (version 2 included), an Initial that does not decode, a hello
that is never whole or offers no `h3` — is passed on untouched (from a device: its UDP
flow, as before; at the listener there is nowhere to pass it to, and it is not answered)
and the record says why: the flow's `udp` line gets `"reason"` and `"conn"`, the listener
writes `{"kind":"quic","client":…,"reason":"not answered: …","conn":…}` — for the first 8
clients of an address in 5 s; the rest of those 5 s is one line that counts them,
`{"kind":"quic","client":"127.0.0.1","reason":"not answered: N more clients of this address in 5 s, said only here (the last of them: …)","count":N,"conn":null}`
(written when the 5 s are over, or at the stop), and they get no connection record. `run`
prints each such line as `quic  <client>  <reason>` (as it does a refused QUIC connection's).
The proxy never answers a version it does not speak. A datagram that carries a client's
Initial and is shorter than 1200 bytes is discarded before anything is read of it, as a
server discards it (RFC 9000 14.1): nothing is kept, decided, answered or said of it. Of a
hello's CRYPTO data no more is kept than what has arrived from its start and 16 KiB beyond
it (what lies further is dropped; the client sends it again).

**What is recorded.** An exchange of HTTP/3 has `proto: [HTTP/3](#http3)`, `stream` the QUIC
stream id, and a note saying how it went on. Its connection's record (`raw/conn/NNNNNN.json`,
`tls/NNNNNN.txt`) is that of a TCP connection with `"transport":"quic"` and
`"quic":{"version","dcid","scid","transport_parameters":[[id,"hex"],…],"retry"}`; its
`client_hello` is the hello from the Initial, with JA3 as for TCP and **JA4 with `q`**, and
`record_version` `null` (QUIC has no TLS records). `via` is `{"kind":"wireguard","peer":…}`
for a device and `"h3"` at the listener. Its event log has, beside the handshake's events,
the first 64 packets each way (`{"kind":"quic","dir":"in","packet":"initial","length":1200}`;
`packet` is `initial`, `0rtt`, `handshake`, `retry`, `version_negotiation` or `1rtt`), then
one line each way with how many more there were. What the proxy answered is on the record
too, but not its cipher suite (the QUIC stack does not say; TLS 1.3 it is).

**What is normalised.** The QUIC and HTTP/3 libraries hand a request over as a map: the
header fields of an HTTP/3 request are recorded in the order `h3` gives them — every
field, a name as often as it was sent, but grouped by name and not in the client's order;
the pseudo-headers come first as `:method`, `:scheme`, `:authority`, `:path` — and the
exchange says `req_headers_normalised: true`. The client's exact order (own QPACK decoding
of the request stream) is for later. HTTP/3 settings (QPACK table size and the like) are not
recorded.

**How it goes on to the site.** By default (`--h3-upstream h2`) over TCP, as the client's
identity there — which for an HTTP/3 client is never its mirror: the hello of its QUIC stack
is not the one it sends over TCP. The site is shown the nearest profile of the client's
family (by its hello's shape, else by its User-Agent: a Chrome sends no GREASE in its QUIC
hello) and the connection's record says why; the site chooses HTTP/2 or HTTP/1.1, and the
exchange says which. With `--h3-upstream quic` requests go over QUIC by a plain client
(`quinn`, `h3`, rustls): **no browser emulation** — nobody offers that for QUIC in Rust
yet — and every such exchange's identity is `plain-quic`. A repeat goes out as the exchange
it repeats did. QUIC cannot go through `--upstream-proxy` (refused at start); with
`--h3-upstream h2` it goes through it like any request. The plain QUIC client keeps a
connection per site, at most 64 while one of them carries no response and can be let go of;
one that carries a response never is: then more are opened, up to 256, and the exchange
that opened one beyond 64 says so in a note (beyond 256 a request to a new site is not
sent, and its exchange says why).

**Cookies.** HTTP/2 and HTTP/3 may carry a request's cookie in several `cookie` lines;
HTTP/1.1 has a request carry one. Where a request of an HTTP/2 or HTTP/3 client (or one
composed or repeated as HTTP/2) may be taken by its site in HTTP/1.1 — its version is left
to the site, and the site is not known to choose HTTP/2 — the lines go out as one, joined
with `"; "` where the first was (RFC 9113 8.2.3, RFC 9114 4.2.1), and the exchange says so in
a note; its record keeps the lines as the client sent them.

**A request the client gives up** (Chrome's stop button, a page that went away: a reset
of its stream, or STOP_SENDING) is cancelled at its site — the request to the site is reset
there — and its exchange ends incomplete with the note `the client cut the exchange off: …`
saying how (`the client stopped reading the response (STOP_SENDING, …)`). So for HTTP/2.

**Early hints and trailers.** Trailers pass both ways as for HTTP/2 (a request's are
recorded and not sent on). A `103 Early Hints` reaches the client only over
`--h3-upstream quic`: the TCP client hands no informational response over. Either way the
record says what came.

**What a client may take.** A QUIC connection is one of the proxy's client connections:
a place under `--max-connections` (and under the limit on open files) and, for one
device or address, half of them — a device's TCP connections in the tunnel and its QUIC
connections count against that one share together; beyond it a QUIC connection is refused
(and a TCP one waits). While 16 handshakes or more are under way, a client whose address is
not proven is first asked to prove it with a Retry; before that no address is sent more
than three times what came from it (the QUIC stack alone would let one datagram more
through). An address is proven only when the QUIC stack has validated it — its handshake is
through, or its token after a Retry checked — never by what a packet's header says. What the
QUIC side holds before a connection is served is shared out too: of the 1,024 flows it
decides about at once a device (or an address at the listener) has at most 256, of the
1,024 connections that wait for the QUIC stack 256, of the 8,192 ways back to clients
1,024. A device's connection beyond its share goes on to its site untouched, as one that is
not read does (its `udp` line says `"reason":"no room for one more QUIC connection: …"`); at
the listener it is not answered, and the client sends it again. A connection has at most 256 requests
open, 256 KiB on its way per stream and 4 MiB in all, and ends after a minute of silence
(or sooner, when the client asks for less). No session ticket is ever issued, so 0-RTT is never
accepted (a client with a ticket of the real site's tries it, is refused, and goes on
without). A client that moves (the phone changes network, its socket another port) is
followed. A stop closes every QUIC connection with an application close
(`H3_NO_ERROR`, "the proxy stopped") before anything else ends.

**What the window shows.** An HTTP/3 exchange is `h3` in the list's Via column and among
the facts over its detail pane, and the filter `proto:h3` keeps it (and `-proto:h3` leaves
it out). Its Overview says, beside the protocol, how the request went on to the site (**To
the site**: `over TCP in HTTP/2.0`, with `--h3-upstream h2` under it; or over QUIC by the
plain client). The **TLS** tab of a QUIC connection is a table: the QUIC version of the
client's first Initial and the `q` JA4 first, the connection IDs, then every transport
parameter in the client's order by its name, with its value read as what it is
(`max_idle_timeout 30000 ms`, `version_information chosen 0x00000001; offered …`,
`google_connection_options ORIG`) and its id and bytes under it (the first 1,000, and a
line that says how many more there are), then the rest of the hello
in short, what the proxy answered and the identity the site was shown; **Copy text**
copies `tls/NNNNNN.txt`. The tab that is **HTTP/2** for HTTP/2 is **HTTP/3** for an HTTP/3
exchange and lists its connection's QUIC packets as they passed (the first 64 each way,
then how many more there were). The HTTP/3 frames of a stream are not on record: `h3`
hands a request over whole. `geist show --conn N` prints the connection's text, and the
Data API serves its record and events.

## A browser on this Mac over HTTP/3

The proxy can start a browser of its own — Google Chrome if it is installed, else
Chromium, or one you name — whose every host goes to the proxy, QUIC included: its HTTP/3
is read and recorded as a device's is.

```
geist run                                          # in one terminal (or the window's own proxy)
geist browser launch                               # real behaviour; the hosts that offered HTTP/3 so far
geist browser launch --h3-hosts www.example.org,video.example.com https://www.example.org/
geist browser launch --h3-all                      # HTTP/3 everywhere
geist browser launch --chrome /Applications/Chromium.app
geist browser launch --take-over                   # end another proxy's browser on this profile, then launch
geist browser status
geist browser quit
```

**Which browser.** Google Chrome (any channel: Beta, Dev, Canary), Chromium or Chrome for
Testing, told by its app bundle's `CFBundleIdentifier` (`com.google.Chrome…`,
`org.chromium.Chromium`, `com.google.chrome.for.testing`), read from its `Info.plist` before
anything is started. Any other app (Safari, Firefox) is refused: it would ignore the recipe,
open your own profile and go round the proxy. On macOS a browser is an app bundle: a program
that is in none is refused too (elsewhere the program's name must say Chrome or Chromium).
`status` and `launch` say which it is (`"browser":"Chromium"`).

In the window: Menu, **Open a browser through the proxy…** — the browser (Choose… for
another), the mode, the hosts, the page, what each means, and Launch; while it runs, Quit
browser.

**What you see.** A browser window with a profile of its own (empty the first time: no
bookmarks, no sign-in), no warning bar, and sites loading as usual. In the proxy's window
its traffic is under one client node, **Launched browser** (a globe), whichever of its
processes a connection came from: its TLS and its QUIC. Its plain `http://` requests are
under `127.0.0.1`, as every plain-HTTP client's of this machine (they have no connection
line). The filter `is:browser` keeps what is the launched browser's; its HTTP/3 exchanges
are `h3` (see [HTTP/3](#http3)). Chrome's own background requests (account checks, the network
time) go through the proxy too, and are recorded as such.

**The two modes.**

- **Real behaviour** (the default): Chrome does what it does without the proxy — TCP and
  HTTP/2 first, and HTTP/3 where a site offers it (`Alt-Svc`), for the **hosts listed**.
  Every other host stays on TCP: Chrome refuses QUIC with a certificate of a root it does
  not know, except for the hosts it is told of. Because the proxy's resolver rule replaces
  DNS, the first visit to a site is always HTTP/2 (Chrome never sees its HTTPS DNS record).
- **HTTP/3 everywhere** (`--h3-all`): every https site over QUIC from its first request.
  That overrides Chrome's own choice (HTTP/3 even where the site speaks only HTTP/2 —
  the proxy goes on to the site as `--h3-upstream` says), and a site whose QUIC fails at
  the proxy does not load: Chrome does not fall back to TCP for it. So it is refused while
  the proxy runs with `--passthrough` or `--focus`: the QUIC of a site that is not read is
  not answered at the `--h3` listener, and cannot be passed on (the port its URL named is
  not in its hello).

**The host list** is filled with the hosts whose responses offered HTTP/3 through the
proxy in this run (an `Alt-Svc` with `h3`) and those of the last launch (kept in
`browser.json` in the configuration directory), and can be changed before a launch. A
change takes a new launch: quit the browser and launch it again.

**Google Chrome's updater.** A launched Google Chrome wakes Google's updater about 19 s
after it starts. The updater is a program of its own and goes to Google directly, outside
the proxy; the window and `browser launch` say so. The stage 6 finding names two more
things a Google Chrome that runs longer does: after about 45 s it may (sampled) create and
delete keys in Google Chrome's own keychain access group for a benchmark, and after about
2 minutes it tidies keys of this profile — `--use-mock-keychain` does not cover these. None
of it was seen (the spike's runs were kept under 16 s), and whether Chromium does any of it
was not checked.

**The profile** is `browser-profile` in the configuration directory (made 0700, kept
between launches). It is **cleartext**: the browser is started with `--use-mock-keychain`,
so nothing of it reaches your keychain, and its cookies and passwords are protected by
nothing but that folder's permissions. Delete the folder to start afresh. Chrome's crash
handler keeps its database there too (`Crashpad`): without that, a launched Google Chrome
writes into your own Chrome's crash-report directory, so the proxy refuses to start it
otherwise. What it prints goes to `geist-launch.log` in the profile.

**How it is done** (the recipe the stage 6 findings proved with Chromium 126 and Google
Chrome 158, `docs/superpowers/findings/2026-11-30-h3-chrome*.md`):

- `--host-resolver-rules=MAP * 127.0.0.1:P, EXCLUDE localhost`: every host is the
  proxy's HTTP port **P**, for TCP and UDP alike (`localhost` stays the browser's own; a
  page at `127.0.0.1:3000` is reached through the proxy, which lets a client of this
  machine reach it). The address is the HTTP port's own when that is one of 127.0.0.0/8
  (127.0.0.1 when the port is on every address, 0.0.0.0); a launch is refused when it is on
  no loopback address of IPv4. `status` says where a browser is sent (`"at":"127.0.0.1:P"`).
  The `--h3` listener is that same address and port, on UDP: a launch switches it on when
  the proxy runs without it, and refuses when `--h3` was given another.
- `--ignore-certificate-errors-spki-list=<the CA's key>`: the proxy's certificate is
  accepted by this browser alone; nothing is installed anywhere.
- `--origin-to-force-quic-on=host:1,…` (real behaviour: port 1, nothing is forced) or `*`;
  `--no-proxy-server` (any proxy setting would switch its QUIC off); `--test-type` (no
  warning bar); `--use-mock-keychain`; `--no-first-run`, `--no-default-browser-check` and the
  switches that keep its own background traffic down; the page.
- The proxy checks the command line before it starts anything, and refuses one without
  the crash handler's database in the profile, with another profile, another resolver
  rule, a proxy, or any switch that is not the recipe's.
- **The proxy port without CONNECT.** While a browser the proxy launched runs, its port
  takes from this machine what such a browser sends: TLS without `CONNECT` is read by the
  name its hello gives (SNI; a hello without a name is refused), and goes where each
  request's `Host` or `:authority` says, port 443 when it says none; plain HTTP in origin
  form goes where its `Host` says, port 80 when it says none — a connection whose first
  request is in origin form is the browser's. Every other client of the port is served as
  it always was, browser or not: what is in a `CONNECT` tunnel goes where the tunnel goes,
  whatever its requests' `Host` says, and a connection that begins in absolute form is a
  proxy client's (`"via":"plain"`). A passthrough host's TLS is
  passed through to its name on port 443 (the port a URL named is not to be had without
  reading it). Such a connection is recorded with `"via":"browser"`, and its program is
  looked up as any client's. A request for the proxy's own port is refused (400), not sent
  round. When no browser of the proxy's runs, the port is the proxy it always was: a
  request in origin form is refused, TLS without `CONNECT` is not read.

**Quitting.** `geist browser quit`, Quit browser in the window, stopping the proxy (a
browser cannot reach anything without it) and quitting the window that launched it all
end it the same way: SIGTERM to the process the proxy started, a wait of at most 5 s
(SIGKILL after that), then a look for what is left: processes whose arguments name this
profile as theirs (`--user-data-dir=<profile>`, the crash handler's
`--database=<profile>/Crashpad`) are sent SIGTERM, and SIGKILL 2 s later. Nothing else is
ever signalled. A proxy that was killed leaves its browser running: `geist browser quit`
on the next proxy ends it by its profile, and so does its next `browser launch` (two
browsers on one profile would be one — Chrome hands the second one's window to the first —
going to a proxy that is gone), which says so in a note (`a browser was running on the
profile, left by the proxy pid N, which is gone: ended pid M (SIGTERM)`).

**The profile's lock.** A launch writes `geist-owner.json` into the profile (0600):
`{"proxy_pid","instance","control","http","browser_pid","since"}` — which proxy launched
the browser that runs on it (`instance` tells two proxies of one process apart); `quit`
removes it, and `status` shows it as `"owner"`. Two proxies that share a configuration
directory share the profile: while the other one runs (its process is there and its
control socket answers) and its browser does, a launch is refused, naming that proxy's
process and control socket, unless it is asked to take the profile over
(`geist browser launch --take-over`, `"take_over":true`), which ends that browser first;
and `quit` on a proxy that launched none refuses to end it. A proxy whose browser was
taken over leaves the new one alone when it quits or stops.

> **Never run with a real browser by the tests.** Every test starts a fake browser (a
> shell script that writes down its arguments and environment and waits for SIGTERM, in a
> fake app bundle whose `Info.plist` says which browser it is) and checks the command line,
> the profile, the crash handler's database, the quit, the leftovers and the profile's
> lock; the proxy port without CONNECT is tested with a TLS client of the tests' own
> and plain HTTP, against sites on loopback. That Chrome takes this command line, speaks
> HTTP/3 to the proxy and is quit cleanly is what the stage 6 spike saw with the same
> recipe against a test server; with the proxy itself it is still to be tried.
