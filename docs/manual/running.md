# Running

```
geist run
```

prints where it listens and records, then one line per exchange:

```
geist 0.1.0
http proxy   127.0.0.1:9999
socks5       127.0.0.1:8889
session      ~/Library/Caches/geist/sessions/2026-11-29T15-04-05-4211
control      /var/folders/xy/…/T/geist-9999.sock
upstream     mirror (nearest profile when a client cannot be mirrored)
ca           ~/Library/Application Support/geist/ca.pem (Geist CA (your-mac))
     1  200  GET  https://example.com/  182 ms
```

| Flag | |
|---|---|
| `--listen ADDR` | HTTP proxy port. Default `127.0.0.1:9999`. |
| `--socks ADDR`, `--no-socks` | SOCKS5 port. Default `127.0.0.1:8889`. |
| `--lan` | Open the proxy to the network, for a phone on the same Wi-Fi. A port whose address was **not** given listens on `0.0.0.0`; an address that **was** given is bound exactly as given (`--lan --listen 192.168.1.5:9999` opens that one interface, not all). Without `--lan` an address that is not this machine's own is refused. See [Opening it to the network](#opening-it-to-the-network). |
| `--allow-local-targets` | Also take clients that come over the network (`--lan`, WireGuard devices) to services on this machine itself (`127.0.0.1`, `::1`, link-local addresses, and every address of this machine's own interfaces, its LAN address included). Without it only clients on this machine are. |
| `--max-connections N` | Client connections served at once, both ports together. Default 512; further clients wait in the listen queue. At start the proxy raises its soft limit on open files to `min(hard limit, 10240)` (macOS starts processes at 256); when it cannot raise it that far, it serves fewer at once — four descriptors a connection, a quarter of what is left for WireGuard UDP flows — and says so on stderr (`warning: this process may have N open files: …`), rather than run out and fail to record. |
| `--identity mirror\|profile\|plain` | How the proxy looks to sites; see [Which client the site sees](fingerprints.md#which-client-the-site-sees). Default `mirror`: each client's own ClientHello and HTTP/2 opening. `profile`: one built-in browser profile for every client. `plain`: no emulation. The banner's `upstream` line says which: `mirror (nearest profile when a client cannot be mirrored)`, `profile:NAME` or `plain`. |
| `--profile NAME` | The profile for `--identity profile`, which it implies when given alone. Default `chrome_149`. A wrong name lists valid ones. Beside `--identity mirror` or `plain` it names nothing. |
| `--upstream-proxy URL` | Send everything to sites through this proxy: `http://[user:pass@]host:port` or `socks5://[user:pass@]host:port`. Anything else (`https://`, `socks4://`, no scheme) is refused at start. Environment and system proxy settings are always ignored. Records name it as `… via http://host:port`, never with its user name or password. |
| `--upstream-ca FILE` | Extra root certificates (PEM) to accept from sites, for local test servers. |
| `--passthrough HOST` | Never read TLS to this host: it is tunnelled untouched and recorded as one `tunnel` line with byte counts. Exact name or `*.suffix`. Repeatable. This is how apps with pinned certificates keep working. |
| `--focus HOST` | Read TLS only to these hosts; everything else is tunnelled. Repeatable. |
| | Both name **sites**. When a client asks for a tunnel by IP address (SOCKS5 without remote DNS, `curl --resolve`), the proxy reads the ClientHello first and judges by the name in it as well as by the address: either one on `--passthrough` leaves the tunnel unread, either one in `--focus` makes it a focus host. |
| `--probe rustls\|off` | See [The ALPN probe](fingerprints.md#the-alpn-probe). Default `rustls`. |
| `--system-proxy` | Point this machine's network settings at the proxy while it runs and put them back when it stops. See [The system proxy](clients.md#the-system-proxy). |
| `--api [PORT]` | Serve this run's session over the Data API on `127.0.0.1`, port 7777 unless one is given. Off unless asked for. See [The Data API](data-api.md). |
| `--rules PATH` | The rule file: read at the start, written when rules are set. Default: `rules.json` in the CA directory. A file that is not there is no rules; one with a rule that cannot be applied stops the start, naming the rule. See [Changing traffic: the rules](rules.md). |
| `--breakpoint-timeout SECONDS` | How long a breakpoint holds an exchange nobody answers before it goes on as it is. Default: 300. See [Breakpoints](rules.md#breakpoints). |
| `--bridge [PORT]` | Listen for the Chrome extension on `127.0.0.1`, port 7778 unless one is given. Off unless asked for (the window's own proxy has it on). See [The Chrome extension](chrome-extension.md). |
| `--session DIR` | Where to record. Default: a new directory under the cache directory (`GEIST_SESSIONS` changes where), marked as one of the proxy's own (`auto-save.json`). A directory that exists must be empty (it is used as it is; its permissions are not changed); one that holds anything is refused. A directory given here is never marked, and never removed by the limits below. |
| `--auto-save-keep N`, `--auto-save-max-gb G` | Keep at most `N` sessions, or `G` gigabytes (10⁹ bytes) of them, in the sessions directory, this run's among them: older ones the proxy made there itself are removed, the oldest first, at the start and every minute. Off unless asked for. See [Keeping sessions](session.md#keeping-sessions-auto-save-limits-and-a-mirror). |
| `--reverse LISTEN=TARGET` | A reverse proxy: every request that comes to `LISTEN` goes to `TARGET`, recorded. Repeatable. See [A reverse proxy and port forwarding](#a-reverse-proxy-and-port-forwarding). |
| `--forward LISTEN=HOST:PORT` | Port forwarding: every TCP connection to `LISTEN` is passed through to `HOST:PORT` unread and recorded as a tunnel. Repeatable. See [A reverse proxy and port forwarding](#a-reverse-proxy-and-port-forwarding). |
| `--client-cert HOST_PATTERN=CERT.pem,KEY.pem` | A client certificate for the sites whose host matches (exact name or `*.suffix`), sent when one asks. The key must be PKCS#8 and `0600`, or the start is refused. Repeatable. See [Client certificates](client-certificates.md). |
| `--allow CIDR` | Serve clients from the network only from these ranges (`192.168.1.0/24`, or one address); others are closed before a byte is answered, and counted. This machine and WireGuard devices are always served. Repeatable. See [Who may connect](#who-may-connect---allow). |
| `--mirror DIR` | Also write every file of the session into `DIR/<session name>` as it is written: a shared folder, a second disk. Recording never waits for it; a mirror that fails is said once and tried again. `DIR/<session name>` that is there already and holds anything is refused: a copy is never merged into another. See [Keeping sessions](session.md#keeping-sessions-auto-save-limits-and-a-mirror). |
| `--ca-dir DIR`, `--control PATH` | The CA directory; the control socket. Default socket: `geist-<port>.sock` in `$TMPDIR` (on macOS the user's own temporary directory, mode 0700) when it is a directory only this user can enter and the path fits a Unix socket's 103 bytes, else in the default configuration directory; never in `/tmp`. At the control path only a stale socket of this user's is ever replaced: any other file there, or a socket of another user, is an error and is left alone. |

Stop it with Ctrl-C, or from another terminal:

```
geist status          # where it listens, where it records, whether it is recording, how many exchanges and tunnels have ended (JSON)
geist attach          # print index lines as they are written, until interrupted
geist record off      # go on forwarding, record nothing that begins from now on
geist record on       # record again
geist repeat 12       # send the request of exchange 12 again, as the client that sent it (see "Repeat and compose")
geist compose --from 12 --method PUT -H 'X-Try: 2' --data '{}'   # send it changed
geist rules block add '*.ads.example'   # answer 403 to everything for those hosts (see "Changing traffic: the rules")
geist stop            # returns when the proxy has stopped: ports closed, exchanges in flight written
```

These find the proxy by `--port N` (default 9999) or `--control PATH`. They, and the window,
talk only to a control socket of this user's: a socket file another user owns, or one on
which a process of another user answers (`getpeereid`), is refused before anything is sent
to it. The control socket speaks one JSON object per line: `{"cmd":"status"}`, `{"cmd":"stop"}`, `{"cmd":"attach"}`,
`{"cmd":"record","on":false}` (answered `{"ok":true,"recording":false}`), `repeat` and
`compose` (see [Repeat and compose](#repeat-and-compose)), `rules` (see [Changing traffic: the rules](rules.md)), and
`wireguard` (see [Capturing a phone](wireguard.md)).

## Recording off and on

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

## Repeat and compose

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

The rules that change traffic (block, Map Local, Map Remote, Rewrite, breakpoints,
No Caching, Block Cookies, Throttle, DNS) are on a page of their own:
[Changing traffic: the rules](rules.md).

## Opening it to the network

The proxy has no authentication. With `--lan` (or an address on a network interface)
anyone who can reach the port can send traffic through it: they reach every host this
machine can reach, on the internet and on its networks (other machines on the LAN), as
if they were this machine, and what they send is
recorded here in clear text. `run` says so on stderr when a port is open that way. Use it
on networks you trust, for as long as you need it, and narrow it to the clients you mean
with `--allow` (see [Who may connect](#who-may-connect---allow)).

One thing is refused for clients that come over the network: targets on loopback
(`127.0.0.1`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`) and unspecified
addresses, and every address of this machine's own interfaces (its LAN address: what
listens on all interfaces here, ssh or a dev server, is this machine's own service; the
list is read from the system at most every two seconds), judged after name resolution (a name with a public and a local address is
refused, not tried). They get a `403`, recorded as a failed exchange (`local target
refused: …`), or for a tunnel a `tunnel` line saying the same. Clients on this machine are
not restricted. `--allow-local-targets` lifts it for everyone. With `--upstream-proxy`
names are resolved by that proxy, so only literal addresses and `localhost` names can be
refused.

## Who may connect: `--allow`

The proxy has no passwords; what it can have is a list of the networks it serves:

```
geist run --lan --allow 192.168.1.0/24 --allow 10.0.0.5
```

```
allow        192.168.1.0/24, 10.0.0.5/32 (other clients from the network are closed unanswered; this machine and WireGuard devices are always served)
```

A client whose address is in none of the ranges is closed the moment its connection is
accepted, before a byte is read or written: no TLS handshake, no HTTP answer, no SOCKS5
reply, nothing that says what is listening. It is not recorded (no exchange, no
connection, no tunnel); it is counted, per address, in `status`
(`"refused":{"198.51.100.7":3}`, up to 1024 addresses, the rest in `"refused_others"`),
beside `"allow"`. Without `--allow` everybody who can reach a port is served, as before.
It applies to every TCP listener: the HTTP and SOCKS5 ports, the reverse proxies and port
forwards. Clients on this machine (loopback, also written as IPv6) are always served.
WireGuard devices are not subject to it: they come through the endpoint, which takes only
the peers whose keys it made. `--h3`, the Data API and the bridge listen on loopback only.
What the operating system has said before the proxy is asked — that something accepts
connections on that port — cannot be taken back; a packet filter can.

## A reverse proxy and port forwarding

For a client that cannot be told to use a proxy — a program with its server's address
built in, a device that only takes a URL — the proxy can stand in for the server itself:

```
geist run --reverse 127.0.0.1:8443=https://api.shop.example
geist run --reverse 8080=http://localhost:3000,keep-host       # a port alone is 127.0.0.1
geist run --reverse 0.0.0.0:8443=https://api.shop.example,name=api.shop.example
geist run --forward 5433=db.internal.example:5432              # raw TCP, unread
```

```
reverse      127.0.0.1:8443 → https://api.shop.example (plain HTTP, or TLS as api.shop.example)
forward      127.0.0.1:5433 → db.internal.example:5432 (TCP, passed through unread)
```

**A reverse proxy** takes plain HTTP and TLS on the same port (the first byte tells which)
and sends every request to its target — whatever the request names: an absolute URL's
host is not where it goes, only its path and query are taken, and `CONNECT` is refused
(`400`). It goes with the target's `Host` (HTTP/2: `:authority`) where the client's stood,
the rest of the head as the client sent it; with `,keep-host` the client's `Host` goes
along. It travels the path every exchange travels: the rules, breakpoints, the throttle,
the recording, the identity towards the site. The record has the target's URL, the
client's head as it came and, where the `Host` was changed, the head as it left (`sent`),
a note `reverse proxy 127.0.0.1:8443 → https://api.shop.example: …`, and a connection
record with `"via":"reverse"` and the target. Responses are passed back as they come:
a `Location` or a cookie's `Domain` that names the target is not rewritten.

TLS is answered with a leaf of the proxy's CA for the target's host — good for the
listener's address too (unless it listens on `0.0.0.0`) — or for the name given with
`,name=NAME`. A client accepts it when it trusts the CA and checks one of those names:
point the target's name at this machine (`/etc/hosts`, `curl --resolve
api.shop.example:8443:127.0.0.1`) or name the certificate after what the client uses. The
client is offered the HTTP versions the target speaks (the ALPN probe, as for every site;
HTTP/1.1 alone for an `http://` target, which is not spoken to in HTTP/2).

**What the site sees.** A client that came over TLS is mirrored as every client is, with
one difference: its hello named the reverse proxy (or no server at all, when it connected
by address). A hello that names the target's host is mirrored; one that names another
name is shown as the nearest profile of its family (as for any request to another host
than its hello names); one that names no server is shown as the nearest profile too —
not without a name, as an ordinary client that names none would be: it did not mean the
site — and its connection's record says why. A client that spoke plain HTTP to the
reverse proxy has no hello: an `https://` target is shown what a request without a TLS
connection always is (the fixed profile, or no emulation with `--identity mirror`), and
the exchange says so.

**Port forwarding** passes every connection to `LISTEN` through to `HOST:PORT`, at once
and unread (a server that speaks first is heard first), and records it as one `tunnel`
line with its byte counts, `"reason":"forward 127.0.0.1:5433"`, and a connection record
with `"via":"forward"`. A block rule that names the destination refuses it, a throttle
that names it slows it, a `dns` rule resolves it, `--upstream-proxy` carries it — as for
every tunnel that is not read.

**Never the proxy itself.** A target or destination that is one of the proxy's own
listeners — a port of its own (HTTP, SOCKS5, a reverse proxy, a forward, the Data API,
the bridge) at an address of this machine, by address, by `localhost`, or by what its
name resolves to (`dns` rules included) — is refused at start: every request would come
back to it. One that becomes that while the proxy runs (a `dns` rule set meanwhile) has
its next connections closed unanswered, each one `tunnel` line saying so.

**Where they listen.** On loopback unless an address that is not is given
(`0.0.0.0:8443=…`); such a listener is open to the network, without `--lan` — the address
is the asking — and `run` warns on stderr that anyone who can reach it can reach the
target through this machine. The target is the operator's choice, not the client's: it is
reached even when it is a service on this machine and the client came over the network
(the local-target rule of [Opening it to the network](#opening-it-to-the-network) is not applied to it). Only the
target itself, request by request: a request a rule sends elsewhere (Map Remote to
another port of this machine, say) is judged as every network client's is, and refused
when that is a service of this machine. A port forward reaches its destination and
nothing else.
`status` lists them (`reverse`, `forward`), and so does the window's Menu → Listeners….

## Timeouts and limits

| | |
|---|---|
| Idle client connection (before the first request, between requests) | closed after 60 s, no record |
| Idle HTTP/2 client connection: no open stream, from its preface on and again whenever its last stream has ended | 60 s, then `GOAWAY` with `NO_ERROR` and closed. `PING`, `SETTINGS` and `WINDOW_UPDATE` do not keep it open; a stream that waits for the site does, for as long as it waits |
| A request head that was begun and not finished | 30 s, then `408`, recorded as a failed exchange with the bytes that came |
| An HTTP/2 header block that was begun and not finished (`HEADERS` without `END_HEADERS` and no `CONTINUATION`, or a `HEADERS` frame that stops part-way) | 30 s, then `GOAWAY` with `PROTOCOL_ERROR` and closed. No exchange is recorded (there was no request yet); the frames are in the connection's event log |
| SOCKS5 handshake; HTTP/2 preface after TLS | 30 s, then closed |
| First bytes after `CONNECT`/SOCKS5, the client's ClientHello, and the rest of its TLS handshake | 30 s each (silent: tunnelled as `not tls`; a handshake cut short is a `tunnel` line `tls handshake failed`). A redirected connection (a WireGuard device's, or SOCKS5 by address) whose client is silent for 1 s has its site dialled; when the site speaks first (SMTP, IMAP, POP3, FTP, VNC, MySQL greet the client), the connection is passed through unread at once, a `tunnel` line `server spoke first`. When the client speaks after all, that early connection is the tunnel if the connection is not read, and is closed without a byte if it is (the proxy's own connection serves it). Not at once: a dial for every connection would be a second TCP connection to nearly every site |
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
