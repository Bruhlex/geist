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
http proxy   127.0.0.1:9999
socks5       127.0.0.1:8889
session      /Users/you/Library/Caches/geist/sessions/2026-11-29T15-04-05-4211
control      /var/folders/xy/…/T/geist-9999.sock
upstream     mirror (nearest profile when a client cannot be mirrored)
ca           /Users/you/Library/Application Support/geist/ca.pem (Geist CA (your-mac))
     1  200  GET  https://example.com/  182 ms
```

| Flag | |
|---|---|
| `--listen ADDR` | HTTP proxy port. Default `127.0.0.1:9999`. |
| `--socks ADDR`, `--no-socks` | SOCKS5 port. Default `127.0.0.1:8889`. |
| `--lan` | Open the proxy to the network, for a phone on the same Wi-Fi. A port whose address was **not** given listens on `0.0.0.0`; an address that **was** given is bound exactly as given (`--lan --listen 192.168.1.5:9999` opens that one interface, not all). Without `--lan` an address that is not this machine's own is refused. See "Opening it to the network". |
| `--allow-local-targets` | Also take clients that come over the network (`--lan`, WireGuard devices) to services on this machine itself (`127.0.0.1`, `::1`, link-local addresses, and every address of this machine's own interfaces, its LAN address included). Without it only clients on this machine are. |
| `--max-connections N` | Client connections served at once, both ports together. Default 512; further clients wait in the listen queue. At start the proxy raises its soft limit on open files to `min(hard limit, 10240)` (macOS starts processes at 256); when it cannot raise it that far, it serves fewer at once — four descriptors a connection, a quarter of what is left for WireGuard UDP flows — and says so on stderr (`warning: this process may have N open files: …`), rather than run out and fail to record. |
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
| `--rules PATH` | The rule file: read at the start, written when rules are set. Default: `rules.json` in the CA directory. A file that is not there is no rules; one with a rule that cannot be applied stops the start, naming the rule. See "Changing traffic: the rules". |
| `--breakpoint-timeout SECONDS` | How long a breakpoint holds an exchange nobody answers before it goes on as it is. Default: 300. See "Breakpoints". |
| `--bridge [PORT]` | Listen for the Chrome extension on `127.0.0.1`, port 7778 unless one is given. Off unless asked for (the window's own proxy has it on). See "The Chrome extension". |
| `--session DIR` | Where to record. Default: a new directory under the cache directory (`GEIST_SESSIONS` changes where), marked as one of the proxy's own (`auto-save.json`). A directory that exists must be empty (it is used as it is; its permissions are not changed); one that holds anything is refused. A directory given here is never marked, and never removed by the limits below. |
| `--auto-save-keep N`, `--auto-save-max-gb G` | Keep at most `N` sessions, or `G` gigabytes (10⁹ bytes) of them, in the sessions directory, this run's among them: older ones the proxy made there itself are removed, the oldest first, at the start and every minute. Off unless asked for. See "Keeping sessions". |
| `--reverse LISTEN=TARGET` | A reverse proxy: every request that comes to `LISTEN` goes to `TARGET`, recorded. Repeatable. See "A reverse proxy and port forwarding". |
| `--forward LISTEN=HOST:PORT` | Port forwarding: every TCP connection to `LISTEN` is passed through to `HOST:PORT` unread and recorded as a tunnel. Repeatable. See "A reverse proxy and port forwarding". |
| `--client-cert HOST_PATTERN=CERT.pem,KEY.pem` | A client certificate for the sites whose host matches (exact name or `*.suffix`), sent when one asks. The key must be PKCS#8 and `0600`, or the start is refused. Repeatable. See "Client certificates". |
| `--allow CIDR` | Serve clients from the network only from these ranges (`192.168.1.0/24`, or one address); others are closed before a byte is answered, and counted. This machine and WireGuard devices are always served. Repeatable. See "Who may connect". |
| `--mirror DIR` | Also write every file of the session into `DIR/<session name>` as it is written: a shared folder, a second disk. Recording never waits for it; a mirror that fails is said once and tried again. `DIR/<session name>` that is there already and holds anything is refused: a copy is never merged into another. See "Keeping sessions". |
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
`compose` (see "Repeat and compose"), `rules` (see "Changing traffic: the rules"), and
`wireguard` (see "Capturing a phone").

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

### Changing traffic: the rules

The proxy can change what passes through it. What it changes is decided by one rule set,
a JSON file: `rules.json` in the CA directory, or the file `run --rules PATH` names. It
is read when the proxy starts and replaced, whole, while it runs (`rules …` below, or
`{"cmd":"rules","op":"set",…}` on the control socket); every replacement is written back
to the file.

**With no rule switched on the proxy is, byte for byte, the proxy without rules.** A rule
file that is not there, an empty one, and one whose every rule is `"on": false` are the
same thing: nothing is looked at, nothing is added to a record.

```
geist rules show                         # the rule set of the running proxy, as JSON
geist rules set my-rules.json            # replace it (`-` reads standard input)
geist rules edit                         # open it in $VISUAL or $EDITOR; what is saved is set
geist rules block add '*.ads.example'    # answer 403 to every request for those hosts
geist rules block add 'example.com/track/*' --drop   # close the connection instead
geist rules block list                   # block#0  on   403   *.ads.example
geist rules block remove 0               # by the number in the list; the later ones move up
geist rules map-local add 'example.com/static/*' ./build        # answer from a directory of this machine
geist rules map-local add 'example.com/api/config' ./config.json --status 200 --content-type application/json
geist rules map-remote add 'api.example.com/v1/*' http://127.0.0.1:3000/v1   # send it to another site
geist rules map-remote add 'example.com' https://staging.example.com --keep-host
geist rules map-local list               # and `map-remote list`; `remove N` as for block
geist rules rewrite add 'api.example.com/*' --request --header --set --name Authorization --value 'Bearer test'
geist rules rewrite add 'example.com/*' --response --body --replace --find 'cdn\.example\.com/(\w+)' --regex --value 'localhost:3000/$1'
geist rules rewrite add 'example.com/api/*' --response --status --set --value 503
geist rules rewrite list                 # rewrite#0  on   api.example.com/*: request header set Authorization = "Bearer test"
geist rules no-caching on|off
geist rules block-cookies on|off
geist rules throttle slow-4g             # Chrome DevTools' Slow 4G for every host (also fast-4g, 3g)
geist rules throttle custom --down 1600 --up 750 --latency 150 --only '*.shop.example' --per-host
geist rules throttle off                 # `on` switches it back on as it was
geist rules dns add '*.shop.example' 127.0.0.1         # those names resolve to this address
geist rules dns add api.example other.host.example     # … or to another name's addresses
geist rules dns list                     # dns#0  on   *.shop.example → 127.0.0.1; `remove N` as for block
geist breakpoint add 'example.com/checkout/*'            # hold such requests before they are sent
geist breakpoint add 'example.com/api/*' --response      # hold the responses before they are delivered
geist breakpoint list                    # and `remove N`, as for the rules
geist breakpoint held                    # what is held now: 7  request   #12  POST https://example.com/checkout/pay  (…)
geist breakpoint held --json             # the same with heads and bodies, to make an edit from
geist breakpoint resume 7                # let it go on as it is
geist breakpoint resume 7 --edit change.json   # … or changed
geist breakpoint abort 7                 # end it where it is
```

These talk to the running proxy (`--port N` or `--control PATH`): the change is in force
for the next request and in the proxy's rule file. With `--file PATH` they work on a rule
file instead, with no proxy involved (a proxy that is running reads its file only when it
starts). `rules edit` never guesses an editor: without `VISUAL` or `EDITOR` it says so
and does nothing. When what the editor saved is refused, the edit is kept in a file the
message names.

**The file.**

```json
{"version":1,
 "block":        [{"on":true,"match":M,"action":"403"|"drop"}],
 "map_local":    [{"on":true,"match":M,"path":"/abs/file-or-directory","status":200,"content_type":null}],
 "map_remote":   [{"on":true,"match":M,"to":"https://host[:port][/prefix]","keep_host":false}],
 "rewrite":      [{"on":true,"match":M,"steps":[S]}],
 "breakpoints":  [{"on":true,"match":M,"request":true,"response":false}],
 "no_caching":   {"on":false,"match":[M]},
 "block_cookies":{"on":false,"match":[M]},
 "throttle":     {"on":false,"preset":null|"fast-4g"|"slow-4g"|"3g","down_kbps":0,"up_kbps":0,"latency_ms":0,"match":[M],"per_host":false},
 "dns":          [{"on":true,"host":"*.shop.example","to":"127.0.0.1"|"other.host.example"}]}
```

A list that is left out is empty; `on` left out is `true`; a block rule's `action` left
out is `"403"`. A rule is known by its id, `<list>#<index>`, counted from 0 in the order
of the file: `block#0`, `map_remote#2`; the two switches are `no_caching` and
`block_cookies`. The order within a list matters: the first rule that matches is the one
applied — but for `rewrite`, where every rule that matches is applied, in the order of the
list.

`S`, a step of a rewrite rule: `{"where":"request"|"response","what":"header"|"url"|"query"|"body"|"status","op":"set"|"add"|"remove"|"replace","name":null|"…","find":null|"…","regex":false,"value":null|"…"}`;
see **Rewrite** below.

`M`, the match: `{"scheme":null|"http"|"https","host":"*.example.com","port":null|443,"path":"/api/*","query":null|"*id=*","method":null|"POST"}`.

- A request matches when every field that is named does. A field that is absent, `null`
  or `""` matches anything; `{}` matches every request.
- In `host`, `path`, `query` and `method`, `*` is any run of characters (none too) and `?`
  exactly one, as in Charles; everything else is itself. `*.example.com` is every name
  below `example.com` and not `example.com` itself (`*example.com` is both, and
  `badexample.com` too).
- The host is compared without regard to case, and so is the method. Path and query are
  compared as the URL carries them — percent-encoded, case and all — and whole: `/api`
  does not match `/api/v1`, `/api/*` does.
- A URL without a path has the path `/`. A URL without a port has its scheme's:
  `"port":443` matches `https://example.com/`. The query is what follows the `?`; a URL
  without one has the empty query.
- **A rule is matched against the request as the client asked for it** — its method and
  its URL — on the request side and on the response side alike.
- On the command line a match is one pattern, `[scheme://]host[:port][/path][?query]`:
  `*.ads.example`, `example.com:8443`, `https://example.com/api/*?debug=*`. The first `?`
  there begins the query; a rule that needs the one-character wildcard in its host or
  path is written into the file.

**A broken rule never goes unnoticed, and never takes the old rules with it.** Every rule
is checked when the rules are set — also one that is switched off. A field the proxy does
not know (in the file or in a rule), another `version`, a match that cannot match (a port
inside `host`, a path that does not begin with `/`, a scheme that is neither `http` nor
`https`), a Map Local path that is not absolute, a Map Remote target that is no URL, a
rewrite step whose regular expression does not compile or would compile to more than 1 MiB
(`rules::REGEX_SIZE_LIMIT`): each is refused by the rule's id, `block#1: host
"a.test:80" has a port in it: the port goes into "port"`. At the start the proxy then
does not start; a `set` on a running proxy is refused whole, and the rules that were in
force stay in force and stay in the file. Regular expressions are compiled once, when the
rules are set; nothing is compiled per request.

**What each kind does.** In this order: a block rule that matches ends the exchange;
otherwise a Map Local rule that matches answers it, and no other rule touches an exchange
a rule answered; otherwise a Map Remote rule that matches says where it goes, then every
rewrite rule that matches acts, then the switches, and last a breakpoint holds the request
as it would now leave. A response passes the rewrite rules, the switches and the
breakpoints in the same order.

- **Block.** The first block rule that matches ends the exchange: nothing is sent to the
  site, and no other rule touches it. `"403"`: the proxy answers `403 Forbidden` with one
  line of text naming the rule (a `HEAD` gets the head alone); the client's connection
  stays usable, unless the request had a body, which is not read. `"drop"`: the client
  gets no answer. Over HTTP/1 its connection is closed; over HTTP/2 the stream is reset
  (`CANCEL`) and the connection with its other streams goes on. The exchange is recorded
  as `failed`, with `dropped by rule block#N: …` as its error.
- **Map Local**, **Map Remote**, **Rewrite** and **Breakpoints**: see below.
- **No Caching**, as Charles does it. From the request `If-Modified-Since` and
  `If-None-Match` are removed, and `Cache-Control: no-cache` and `Pragma: no-cache` are
  set. From the response `ETag`, `Last-Modified` and `Expires` are removed, and
  `cache-control: no-cache` and `expires: 0` are set.
- **Block Cookies.** `Cookie` is removed from the request, `Set-Cookie` from the response.
- With an empty `match` list a switch is for every request; otherwise for the requests
  one of its matches matches.
- **A changed head is the client's head with the change in it**: the other lines keep
  their order and spelling. A line that is set is changed where it stands; one that was
  not there is added at the end, spelled like the rest of the head (`Cache-Control` in a
  head with capitals, `cache-control` in one without, as HTTP/2's is). A site that
  fingerprints the order of header lines can therefore tell a request No Caching touched
  from one it did not.
- **Repeat and compose go through the rules** that are in force when they are sent: a
  blocked URL is answered by the rule, and nothing leaves.
- **WebSocket and other upgrades**: the proxy sends an upgrade itself, as the client wrote
  it, and of the rules only the block list is applied to it. A rule that would have
  changed or answered the request (a map rule too) is named in a note (`not applied:
  block_cookies …`).

**Map Local: an answer from this machine's disk.** `{"match":M,"path":"/abs/path","status":200,"content_type":null}`.
The request is not sent anywhere; the answer is a file.

- `path` is absolute (`rules map-local add` makes it so). When it is a **file**, that
  file answers every request the rule matches. When it is a **directory**, the request's
  path is looked up under it: what follows the *fixed part* of the rule's path pattern —
  the pattern up to its first wildcard, cut back to whole segments. With
  `"path":"/static/*"` and the directory `/work/build`, `/static/css/app.css?v=3` is
  `/work/build/css/app.css`; with `/assets/app-*.js` the fixed part is `/assets/`, and
  `/assets/app-1a2b.js` is `/work/build/app-1a2b.js`; a rule without a path pattern looks
  up the whole path. Names are percent-decoded (`a%20b.txt` is `a b.txt`); the query is
  not part of the name.
- The answer has the rule's `status`, `content-type` (the rule's `content_type`; else by
  the file's extension — `.html`, `.css`, `.js`, `.json`, `.svg`, `.png`, `.woff2`, … —
  else `application/octet-stream`), `content-length`, and `cache-control: no-cache`: a
  file that is mapped is a file that is being changed. Nothing else: no header the site
  would have sent. A `HEAD` gets the head alone. A request with a body is answered
  without its body being read, and its connection ends.
- The file is read as it is delivered — one piece (64 KiB) in memory at a time, over
  HTTP/1 and over HTTP/2 alike — and is opened anew for every request: change it, reload.
- **No listings, no guessing.** A directory is `404`, with or without a trailing `/`;
  no `index.html` is tried. A file that is not there is `404`. The answer says `Map
  Local: there is no file for this request` and nothing of this machine's paths; the
  path that was looked for is in a note on the exchange.
- **Nothing outside the rule's directory is served, or opened.** The request's path comes
  from the client, and through it from any page it loads. A path with a `..` segment —
  written out or percent-encoded (`%2e%2e`, `.%2e`) —, with an encoded `/` or `\` inside
  a segment, or with a NUL (`%00`) is refused before anything is looked at. What is left
  is resolved by the file system, every symbolic link followed, and must lie inside the
  resolved directory: a link in the directory that points out of it is refused, one that
  ends inside it is served. Only a regular file is opened (not a pipe, not a device),
  and only if the handle is the file that was resolved. Refused is `403`, the reason in a
  note on the exchange; the file outside is never opened. (Everything *inside* the
  directory can be asked for, hidden files too: map a directory you would publish.)
- The exchange is recorded with the file's bytes as its response body, the rule in
  `rules`, and the notes `answered by the proxy: rule map_local#0 answered 200; nothing
  was sent to the site` and `Map Local served /work/build/css/app.css (1234 bytes)`.

**Map Remote: the same request, to another site.** `{"match":M,"to":"https://host[:port][/prefix]","keep_host":false}`.

- The request goes to the scheme, host and port of `to`. When `to` has **no path**, the
  request's path stays as it is (`"to":"http://127.0.0.1:3000"`: `/api/items?x=1` goes to
  `http://127.0.0.1:3000/api/items?x=1`). When it **has a path** — a bare `/` too — that
  path takes the place of the fixed part of the rule's path pattern (`"path":"/api/*"`,
  `"to":"http://127.0.0.1:3000/v2"`: it goes to `http://127.0.0.1:3000/v2/items?x=1`).
  The query is kept. `to` carries no query, no fragment and no user name.
- `Host` (HTTP/2: `:authority`) names the new target, changed where it stands. With
  `"keep_host":true` the site is shown the host the client named. Over HTTP/1 that is the
  `Host` line, untouched. Over HTTP/2 the upstream client makes `:authority` from the URL
  and cannot be told otherwise: the kept host is then sent as a `host` line beside it,
  and a note on the exchange says so.
- **Nothing else of the request changes.** `Origin` and `Referer` still name the site the
  client asked; so do cookies, which the client chose for that site. A target that checks
  `Origin`, or a response that redirects to the target's own name, behaves accordingly:
  rewrite rules are for that.
- **The target sees the client, as the site would have.** The request goes out through
  the same upstream client with the connection's identity: a mirrored browser is
  mirrored at the target. (A mirror is the client's hello only for the host name that
  hello names: mapped to *another host name*, the request is shown the stand-in profile,
  and the exchange says so, as for any request whose URL names another host than its
  connection's hello.)
- **Across schemes.** `http://` → `https://`: the proxy speaks TLS to the target; the
  client's connection had no ClientHello to mirror, so the site is shown what a request
  without a TLS connection always is, and a note says so. `https://` → `http://`: the
  target is asked without TLS; an HTTP/2 client is answered in HTTP/2 while the target
  is asked in HTTP/1.1 (there is no HTTP/2 without TLS here), which a note says. An
  HTTP/1 client mapped to a target that only speaks HTTP/2 fails as such a pair always
  does: the proxy translates in that one direction only.
- The local-target rule holds: a client from the network is not taken to `127.0.0.1` by
  a Map Remote rule either, unless `--allow-local-targets`.
- **The record shows both URLs.** The exchange stays the client's: `url`, `host` and
  `req_headers` are what it asked. `sent` has the URL and head that left, `remote_addr`
  where it really went, `http/NNNNNN.txt` both requests one after the other, and a note
  says `map_remote#0: the request was sent to http://127.0.0.1:3000/v2/items?x=1, not to
  the URL the client asked for`.

**Rewrite: a request or a response, changed on its way.** `{"match":M,"steps":[S]}`. A
step says where it works (`request`, before it leaves; `response`, before it is
delivered), on what, and how. The steps of a rule run in order, each on what the one
before left; every rule that matches is applied, in the order of the list.

| `what` | `set` | `add` | `remove` | `replace` |
|---|---|---|---|---|
| `header` | one line of `name` with `value`: the first that is there is changed where it stands and further ones go; without one, a line is added at the end | a line `name: value` at the end | every line of `name` (with `find`: those whose value holds it) | `value` in place of `find` in the values of the lines of `name` (of every line, without a `name`) |
| `url` (request) | `value` is the URL | – | – | `value` in place of `find` in the URL |
| `query` (request) | one `name=value` pair: the first where it stands, further ones go; without one, at the end | a pair at the end | every pair of `name` (with `find`: those whose value holds it) | `value` in place of `find` in the values of the pairs of `name` (of every pair, without a `name`) |
| `status` (response) | `value` is the status | – | – | `value` in place of `find` in its three digits |
| `body` | `value` is the body | `value` is appended | what `find` finds is taken out (all of the body, without a `find`) | `value` in place of `find` |

- **`find` is literal text**, and so is `value` — unless the step says `"regex": true`:
  then `find` is a regular expression (Rust's `regex` syntax; no look-around, no
  back-references, and so no pattern that takes more than linear time) and `value` may
  name its groups, `$1` or `${name}`. It is matched against bytes: a body that is not
  text is searched all the same, and `(?-u)\xff` finds a single byte.
- **What a step does not name is not touched.** The other header lines keep their order
  and their spelling; a line that is set keeps its place and its spelling too. An HTTP/2
  request's pseudo-headers are not lines a header step reaches: `:path`, `:scheme` and
  `:authority` follow a `url` or `query` step, and so does the `Host` line when the URL
  now names another host or port (and only then).
- **A step that makes no sense is refused when the rules are set**, by its rule's id and
  its number (`rewrite#0: step 1: a response has no URL: …`): a `url` or `query` step for
  a response, a `status` step for a request, `add` or `remove` of a URL or a status, a
  `set` without a `value`, a header step without the `name` it needs, a header step on
  `content-length` or `transfer-encoding` (they frame the message, and the proxy writes
  them for the body it has: change the body instead; a `replace` that names no header
  leaves those two lines alone), a status that is not 200 to 599, an empty `find`. What only shows with the traffic — a `replace` that
  would leave no URL, or a status of four digits — is not applied to that exchange, and
  a note on it says so.
- **The query** is taken as the URL carries it: pairs joined by `&`, names compared after
  percent-decoding. A name or value that is set or added is escaped where a query could
  not carry it (a space, `&`, `#`, anything not ASCII); `%` is left alone, so what is
  given escaped stays as given.
- **Head steps cost nothing but themselves**: nothing is buffered for them, the bodies
  stream as they always do.
- **A body is taken into memory only when a body step of a rule that matches wants it**,
  and only up to 4 MiB (`rules::body::EDIT_CAP`). Until it is all there nothing of the
  message goes on: a request is not sent, a response head is not delivered. **A body
  that is larger is not changed**: what was read of it goes on with the rest, in order,
  streaming as ever, and the exchange says `rewrite#0: the response body is larger than
  4 MiB, …: it was passed on as it came, and the body steps were not applied`.
- **A compressed body is changed decoded and sent on decoded.** `gzip`, `deflate`, `br`
  and `zstd` are undone, the steps see the text, and what goes on is that text without
  its `content-encoding` line: it is not compressed again. A note says so. A body that
  is said to be compressed and does not decode, one that decodes to more than 4 MiB, and
  one under a coding the proxy cannot undo (`compress`, or two at once) are left exactly
  as they came, with a note.
- **The message stays well-formed.** After a change `content-length` says the new length
  and `transfer-encoding` is gone: a chunked HTTP/1 message leaves with a length. Over
  HTTP/2 the DATA frames carry the new body, and a `content-length` that was there is
  corrected (one that was not is not added). Trailers stay: an HTTP/1 response that ends
  with trailers is sent in chunks even after a change, because nothing else can carry
  them. Steps that leave the body as it was change nothing at all: its coding and its
  framing stay.
- **A response without a body does not get one**: the answer to a `HEAD`, a 1xx, a 204
  and a 304 are never given to a body step. (A response with an empty body has one.) A
  request without a body is likewise not given one by a rewrite rule.
- **`Expect: 100-continue`** is answered by the proxy before it reads a request body it
  wants whole, as it is for every request.
- **Repeat and compose** are rewritten like a client's request.
- The record keeps the body that came (`raw/NNNNNN.req`, `.res`) and, beside it, the
  body that went on: see below.

**Breakpoints: an exchange that waits for you.** `{"match":M,"request":true,"response":false}`.
The first breakpoint that matches holds the exchange — at its request, at its response,
or at both — until somebody says what becomes of it.

- **Held at the request, the site has seen nothing of it**: no connection to the site has
  been asked for. The request has been read, with its body (a client that sent
  `Expect: 100-continue` was told to go on). What is held is the request as it would leave:
  after Map Remote, the rewrite rules and the switches.
- **Held at the response, the client has seen nothing of it**: not a status line. The
  site has answered, and its body has been read; what is held is the response as it would
  be delivered.
- `breakpoint held` (or `{"cmd":"breakpoints","op":"list"}`) shows what is held, the one
  held longest first. `run` prints a line when an exchange is held and when it goes on,
  and so does the index (below): nothing waits unnoticed.
- **Resume** lets it go on as it is. **Resume with an edit** changes it first. The edit is
  JSON with any of: `"method"` and `"url"` (at the request), `"status"` (at the response),
  `"headers"` — all the lines of the head, `[["name","value"], …]`, in the order they are
  to go in — and `"body_b64"`. What is left out stays as it is. The `head` that `held
  --json` prints is exactly such an object: copy it, change it, add `"body_b64"` if the
  body is to change, and give it to `resume ID --edit FILE`.
- **An edit that cannot be made is refused, and the exchange stays held**: a status at the
  request, a method at the response, a URL that is not absolute, a header name or value no
  head can carry, a status that is not 200 to 599, a body for a response that has none by
  what it is (the answer to a `HEAD`, a 204, a 304).
- **The message stays well-formed**, by the rules of Rewrite: after an edit of the lines
  or the body, `content-length` says the body's length and `transfer-encoding` is gone
  (over HTTP/2 a `content-length` is corrected where there is one). A message whose body
  is not there to frame anew (a `GET` without one, the answer to a `HEAD`, a body too large
  to hold) keeps the framing lines it had, whatever the edit says of them, and a note says
  so. And the HTTP/1 side never writes more of a body than its head declared: a body that
  runs past it is cut there, the connection is closed, and the exchange says why. A URL that is edited
  with or without the lines takes the `Host` line with it when it names another host —
  unless the edit's lines changed `Host` themselves, which is then kept as given; an HTTP/2
  request's pseudo-headers always go first, in their order, saying what method and URL say
  (pseudo-header lines in an edit are not used; the window shows them read-only). Trailers stay.
- **A compressed body is shown decoded** (`gzip`, `deflate`, `br`, `zstd`;
  `"body_decoded_from":"gzip"` says so). A body put in its place is sent as it is, without
  the coding. With no body in the edit, the body goes on as it came, compressed.
- **A body larger than 4 MiB is not held**: the head is, `body_too_large` is true, and
  the body goes on as it came once the exchange is resumed. Its head can be edited but
  for `content-length`, `transfer-encoding` and `content-encoding`; the body cannot be
  replaced.
- **Abort** ends the exchange where it is. At the request nothing is sent to the site; at
  the response nothing is delivered. The client's connection is closed without an answer
  (HTTP/2: its stream is reset, the connection goes on), and the exchange is recorded as
  `failed`: `aborted at breakpoint breakpoints#0, where it was held at the request for
  5210 ms: nothing was sent to the site`.
- **Nobody answers**: after `--breakpoint-timeout` seconds (300) the exchange goes on as
  it is, and says so. **The client goes away** while its exchange is held: the hold ends,
  nothing more is sent, and the exchange is `incomplete` with the note `… the client went
  away while its exchange was held at the request …: aborted by the client`. (Over HTTP/1
  that is noticed once the client's request body has been read to its end.) **The proxy
  stops**: every hold is let go of first, as it was, and the stop does not wait for it.
- **At most 64 exchanges are held at once** (`rules::MAX_HELD`). One more that matches a
  breakpoint passes as it is, with the note `breakpoints#0: not held at the request: 64
  exchanges were held already, …`.
- **A held exchange holds up nothing else.** The client connection's idle and head
  timeouts do not run against it. Over HTTP/2 the connection's other streams go on, and
  what the client still sends for a held stream is not counted against the connection.
- **The record**: `rules` names the breakpoint, a note says how long the exchange was held
  and what became of it (`resumed unchanged`, `resumed with changes to the URL and the
  body`), and an edit is recorded like any change — the original as it came, `sent` or
  `delivered` and the changed body beside it. The index has a line when a hold begins and
  one when it ends, with the id the hold is answered by:
  `{"kind":"breakpoint","seq":12,"id":7,"phase":"request","event":"hit"}`, then `"event"`
  `"resumed"` (as it was; also when the proxy stopped), `"edited"`, `"aborted"` (by the
  command, or by the client going away) or `"timeout"`.
- **Repeat and compose** are held like a client's request; nobody waits for their answer,
  so nothing goes away while they are held.

**Throttle: a slower network.** `"throttle": {"on":true,"preset":"slow-4g"}`, or numbers of
one's own: `{"on":true,"down_kbps":1600,"up_kbps":750,"latency_ms":150,"match":[M],"per_host":false}`.
It slows what it matches (every request and every tunnel when `match` is empty) and changes
nothing else: not a byte, not the order of a byte.

- **Bandwidth**, each direction its own: `down_kbps` from the site to the client, `up_kbps`
  from the client to the site, in kbit/s (1000 bits); `0` is not limited. It is a token
  bucket per direction for each client connection — the streams of one HTTP/2 or HTTP/3
  connection share it, as do the requests of a keep-alive connection — or, with
  `"per_host":true`, one for all the connections to a host together. It is applied where
  the bytes are copied: the bodies of HTTP/1, HTTP/2 and HTTP/3 exchanges, the bytes of a
  tunnel that is not read and of a WebSocket (any upgrade) after its `101`. A body is
  passed on a piece at a time (a twentieth of a second's worth, 512 bytes to 16 KiB) and
  nothing more is taken from the side that sends it than may go on: a throttled 1 GB
  download holds a piece, not the body, and the site is slowed down by it as by a slow
  network. A throttled HTTP/2 upload holds at most its stream's window (256 KiB) of what
  has come, and none of its connection's: the other streams of the connection go on at
  their own pace meanwhile.
- **Latency** is added once per request, before the first byte of its response: the
  response head is not delivered earlier than `latency_ms` after the request was sent (Chrome
  DevTools' "minimum latency from request sent to response headers received"). A site
  slower than that adds nothing more. A tunnel's first byte from the site waits once; a
  WebSocket's `101` waits, its frames do not.
- **The presets are Chrome DevTools' own** (its `NetworkManager.ts`, with its adjustment
  factors): `fast-4g` "Fast 4G" 8100 kbit/s down, 1350 up, 165 ms; `slow-4g` "Slow 4G"
  1440 down, 675 up, 562.5 ms; `3g` "3G" 400 down, 400 up, 2000 ms. Chrome called the last
  two "Fast 3G" and "Slow 3G" until 2024; those names are read as `slow-4g` and `3g`. With a
  preset its values are in force; the numbers stay in the file for when it is taken off.
  "DSL" has not been a preset since 2017, and Offline is a block rule that drops.
- **The record says so.** A throttled exchange has `"rules": ["throttle"]` and a note,
  `throttle: Slow 4G as Chrome DevTools defines it (1440 kbit/s down, 675 kbit/s up, 562.5 ms
  latency), for this client connection`; a throttled tunnel's line says the same in its
  `reason`. What the record says of the site's own timings stays the site's: the latency
  waited for is not in `wait`.
- **Not throttled:** answers the proxy gives itself (a block's 403, Map Local), requests the
  proxy makes itself (Repeat, Compose: there is no client connection to slow), and UDP that
  is forwarded unread (a datagram cannot be held back without being lost).

**DNS: names that lead elsewhere.** `"dns": [{"on":true,"host":"*.shop.example","to":"127.0.0.1"}]`.
A name `host` matches (`*` any run of characters, `?` one, as in a match's host:
`*.shop.example` is every name below `shop.example` and not that name itself; case and a
last dot do not matter) resolves to `to`: an address (IPv4 or IPv6), or another name, whose
addresses the system's resolver is asked for in its place (once: a rule does not lead to
another rule). The first rule that is on and matches decides; an address is never spoofed,
and a `host` that is one is refused, as are a port, a wildcard in `to`, or anything that is
not a name. Ids are `dns#N`.

- **Every path that resolves a name** asks the rules first, through one function
  (`spoof::Resolver`): the upstream client of HTTP/1, HTTP/2 and HTTP/3 over TCP; the
  HTTP/3 client over QUIC (`--h3-upstream quic`); what the proxy dials itself — a tunnel
  asked for by name (`CONNECT`, SOCKS by name), an upgrade or WebSocket, the ALPN probe;
  Repeat and Compose; the launched browser's connections (by the name in their hello or
  their `Host`); the check whether a name is the proxy itself (a name sent to this machine
  at the proxy's port is refused as a loop); and the WireGuard DNS, which answers a device
  that asks for a spoofed name with the rule's address (an IPv6 address is no A record), or
  with the addresses of the name it leads to, without asking for the spoofed name.
- **Nothing else.** What a client chose by address — SOCKS by address, a tunnel to an
  address, a device that connects where the DNS told it — goes there. TLS, `Host` and
  `:authority` stay the name: the site is asked for the name, at the rule's address.
- **The local-target rule holds.** A spoofed address is an address like any other: a client
  from the network (`--lan`, a device) is not taken to this machine's own services by a rule
  either, without `--allow-local-targets`. A device told a loopback address goes to its own
  loopback, as with any name of that address: to send a device's name to a service on this
  Mac, spoof it to the Mac's network address and start with `--allow-local-targets`.
- **The record says so.** The exchange has the rule among its `rules`, `"dns#0"`, and a note,
  `dns#0: api.shop.example was resolved by the DNS rule *.shop.example → 127.0.0.1, not by the
  system's resolver`; a device's exchange, `dns#0: the client connected to 127.0.0.1:443 for
  api.shop.example: the address the proxy's DNS answered it with by the DNS rule …`; a
  tunnel's line the same in its `reason`. `remote_addr` is where the connection went.
- **Through an upstream proxy** names are resolved by that proxy: the rules are not applied,
  and the record says `dns#0: not applied: …`.
- A change takes effect for the next connection: connections the upstream client keeps open
  under the old rules are not used again for requests under the new ones.

**Only what is read can be changed.** A tunnel that is passed through unread
(`--passthrough`, outside `--focus`, not TLS) shows no requests. It can be blocked, and
only by a block rule that asks for nothing a tunnel hides — host, port and scheme; no
path, no query, no method: then no connection to the site is made, the client's is closed
(the `CONNECT` or SOCKS handshake has been answered by then: there is no way left to say
403), and the tunnel's line says `passthrough; blocked by rule block#0: the tunnel was not
opened, nothing was sent to the site`. Any other rule that names the tunnel's host is
named on its line and not applied: `passthrough; not applied: block#1, no_caching (rules
that name this host; a tunnel that is not read shows no requests to apply them to)`.

**The rules are swapped, not edited.** A `set` puts a whole new rule set in force. A
request takes the rule set once, when it arrives, and its response is judged by the same
one: an exchange in flight finishes under the rules it began with.

**A change is never silent.** An exchange a rule touched says which, and its record
keeps both sides of every change:

- `raw/NNNNNN.json` gains `"rules": ["no_caching", "block_cookies"]` — the ids, in the
  order the rules acted. Its `method`, `url`, `req_headers`, `status` and `res_headers`
  stay what the client sent and what the site answered. Beside them, only when they
  differ: `"sent": {"method","url","headers"}`, the request as it left for the site, and
  `"delivered": {"status","headers"}`, the response head as the client got it. (A switch
  that found nothing to take — Block Cookies on a request without cookies — changed
  nothing and is not named; neither is a rewrite rule whose steps found nothing.)
- A body a rule changed is kept whole beside the one that came:
  `raw/NNNNNN.req.sent.bin` is the request body as it left, `raw/NNNNNN.res.delivered.bin`
  the response body as the client got it (decoded, as it was sent on); `raw/NNNNNN.req`
  and `.res` stay the client's and the site's bytes. `sent` and `delivered` are then
  there even when the head did not change. `SessionReader::sent_body_path` and
  `delivered_body_path` say where the two files are.
- `http/NNNNNN.txt` has a line `rules: no_caching, block_cookies` and shows the changed
  version under its own heading after the original: `>>> REQUEST AS SENT (changed by the
  rules: …)` after the request, `<<< RESPONSE AS DELIVERED (changed by the rules: …)`
  after the response — each with its body when that was changed, and the heading says
  whether the body under it is the changed one.
- The exchange's line in `index.jsonl` gains `"rules":[…]`, `show` and `run` print
  `rules: …` at the end of its line, and its Data API entry gains `rules`, `sent` and
  `delivered`. None of these is there for an exchange no rule touched.
- An exchange a rule answered (a block) has the rule's answer as its response — status
  403, the proxy's text as the body — and the note `answered by the proxy: rule block#0
  answered 403; nothing was sent to the site`. It has no `sent`: nothing was.

On the control socket:

```
{"cmd":"rules","op":"get"}                 → {"ok":true,"rules":{"version":1,"block":[…],…}}
{"cmd":"rules","op":"set","rules":{…}}     → {"ok":true}
                                           → {"ok":false,"error":"rewrite#1: step 0: the regular expression … is too large: …"}
```

```
{"cmd":"breakpoints","op":"list"}          → {"ok":true,"held":[{"id":7,"seq":12,"phase":"request","since":"2026-11-30T12:00:00.123+01:00",
                                               "head":{"method":"POST","url":"https://…","headers":[["host","…"],…]},
                                               "body_length":5,"body_too_large":false,
                                               "rule":"breakpoints#0","method":"POST","url":"https://…","body_decoded_from":null,
                                               "timeout_ms":300000}]}
{"cmd":"breakpoints","op":"body","id":7}   → {"ok":true,"id":7,"body_b64":"…","body_too_large":false,"body_decoded_from":null}
{"cmd":"breakpoints","op":"resume","id":7,"edit":null}                       → {"ok":true}
{"cmd":"breakpoints","op":"resume","id":7,"edit":{"url":"https://…","body_b64":"…"}}
{"cmd":"breakpoints","op":"abort","id":7}                                    → {"ok":true}
                                           → {"ok":false,"error":"breakpoints: nothing is held under id 7: …"}
```

At the response `head` is `{"status":200,"headers":[…]}`, and `method` and `url` beside it
say which request it answers. The list carries no body, only its length (`body_length`): a
window asks for the list every two seconds while anything is held, and a held body may be
megabytes; `body` gives one body, once. `body_length` and `body_b64` are `null` when there
is no body, or when it was too large to hold (`body_too_large`). `breakpoint held --json`
prints each held exchange with its body as `body_b64`, asked for one by one. An edit has any of `method`, `url`, `status`,
`headers`, `body_b64`; a field this build does not know is refused. In the proxy's own
process: `RunningProxy::held`, `resume_held` and `abort_held`.

`get` answers with every field of the file written out. `set` takes the whole rule set,
checks all of it, puts it in force and writes the rule file; when anything is wrong (or
the file cannot be written) it changes nothing. In the proxy's own process the same is
`RunningProxy::rules`, `set_rules` and `rules_file`; `Config::rules` names the file
(`None` is the default one).

### Opening it to the network

The proxy has no authentication. With `--lan` (or an address on a network interface)
anyone who can reach the port can send traffic through it: they reach every host this
machine can reach, on the internet and on its networks (other machines on the LAN), as
if they were this machine, and what they send is
recorded here in clear text. `run` says so on stderr when a port is open that way. Use it
on networks you trust, for as long as you need it, and narrow it to the clients you mean
with `--allow` (see "Who may connect").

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

### Who may connect: `--allow`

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

### A reverse proxy and port forwarding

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
(the local-target rule of "Opening it to the network" is not applied to it). Only the
target itself, request by request: a request a rule sends elsewhere (Map Remote to
another port of this machine, say) is judged as every network client's is, and refused
when that is a service of this machine. A port forward reaches its destination and
nothing else.
`status` lists them (`reverse`, `forward`), and so does the window's Menu → Listeners….

### Timeouts and limits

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

## The window

```
cargo run -p geist-window                      # follows the proxy that is running, or starts its own
cargo run -p geist-window -- SESSION_DIR       # a recorded session, read-only
cargo run -p geist-window -- --control PATH    # the proxy on that control socket
cargo run -p geist-window -- --listen 127.0.0.1:9000
```

Without a session directory the window follows the proxy whose control socket answers
(`--control`, else the default socket of the port in `--listen`, else of 9999); when none
does, it starts one of its own with the defaults of `geist run`, which stops when
the window closes. It has no private way to a proxy: what it shows it reads from the
session's files, and what it asks for (`record`, `repeat`, `compose`) it asks over the
control socket, as the command line does.

The toolbar switches between the window's two tabs, and beside them says how the proxy
stands, as chips: whether it records (a press pauses or resumes), the address it listens on
(a press copies it), the system proxy while it points here, the Chrome extension when
the proxy has a bridge (a press opens "Chrome extension…"), and `WireGuard · 2 devices`
while devices can join (a press opens "Devices…"; the status line then says
`WireGuard :51820`). At its right are the list's
view and filter and, as icons with a tooltip each, Pause/Resume, Clear, where the detail
pane is, and the menu.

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
| ⌘↵ | Traffic | **Execute**: lets the held exchange that is shown go on, with what was changed in its pane |
| ⌘↵ | a rule's editor | **Save**: sets the rule in the proxy (↵ in any of its one-line fields does too) |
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
- **Open HAR…** reads a HAR file into a new session directory (beside the recorded ones)
  and shows it, read-only; **Export HAR…** writes the whole session, the selection, or what
  the filter shows as HAR (see "HAR and cURL").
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
- **Devices…**: phones and other devices that join the proxy through WireGuard, see
  "Devices" below and "Capturing a phone".
- **DNS…**: the DNS rules (see "DNS: names that lead elsewhere"), in a panel like those of
  the rules bar's lists: each rule on one line (`*.shop.example → 127.0.0.1`), a tick to
  switch it, ↑ ↓, Edit, Duplicate, ×, and **Add rule** with two fields, the name and what
  it resolves to. Every change is one `rules set`, refused when the rule was changed from
  somewhere else meanwhile; what the proxy refuses is said in its words.
- **Listeners…**: every port the proxy listens on — the HTTP and SOCKS5 ports, each
  reverse proxy and port forward with where it sends, `--h3`, WireGuard, the Data API,
  the bridge — with its address (a press copies it) and a `network` mark on one that
  others can reach. See "A reverse proxy and port forwarding".
- **Detail pane under the list / beside the list** and **Reset layout**, see "Layout".
- **Copy Data API address**, when the proxy has one.

Menus that open at the pointer open where there is room and stay inside the window.

### Devices

**Devices…** (the menu, or the toolbar's `WireGuard · N devices` chip) is the window's way
to what "Capturing a phone" does from the command line. It shows whether the proxy's
WireGuard is on, where it listens and the host every profile names (`Devices reach it at
192.168.1.20:51820`), and the devices: name, tunnel address, last handshake (`2 min ago`,
`never`), what each sent and got through the tunnel, and the UDP it sent past the proxy
unread (the session's `udp` lines, counted when a flow has gone quiet).

- **Switch on / Switch off**, for the window's own proxy: on is `run --wireguard` for a
  proxy that is already running — every interface, port 51820, the devices of
  `wireguard.json` in the configuration directory. The host devices reach this Mac at is
  editable before it is switched on (suggested: this Mac's address on the network with
  the default route). Before it is switched on the first time in a run of the window,
  the panel says what it opens to the network, in the words `run --wireguard` uses, and
  waits for **Switch on** there. Off resets every device's connections and closes the
  port; the devices stay for the next time. A proxy the window only follows is not
  switched from here (`geist run --wireguard` where it is started); its devices
  are listed, added, shown and removed all the same.
- **Add device**: a name (1 to 32 letters, digits, spaces and `. _ -`, no other device's;
  what the proxy refuses is said in its words), then the device's page: its **QR code**,
  drawn dark on a white card with its quiet zone, a whole number of points a module; the
  three steps (install the WireGuard app, scan, open `http://geist.proxy/` and trust the
  certificate); **Copy profile**; **Save as PNG…** (mode 0600).
- **Show code** opens that page for a device that is there; **Remove** asks first
  (`Remove iPhone? It is cut off at once.`).

**The code is the device's private key.** The window asks the proxy for a profile
(`wireguard` `profile`) when a device's page opens, and at no other time; the page holds
it alone and overwrites it when it closes. It is never in `layout.json`, the session, a
log or the status line ("Copied iPhone's profile." says that, not what). The list is read
again every two seconds while the panel is open — `status` and `peers`, which hold no key.

In the list a device is a client of its own: in the structure view a node named after it,
with a device mark, its exchanges under it by host (also those of its plain HTTP, which
have no connection line, once a connection of the device has named its tunnel address);
the Client column says its name; Overview says `Via  WireGuard (iPhone)`. The filter
takes `peer:iphone` (a part of the name, any case) and `is:device`, and a bare word finds a
device's name as it finds a program's.

### Layout

What stands where in the window is yours to change, with the pointer:

- **Dividers.** Between the list and the detail pane, between the list and Find's panel,
  between Compose's three columns (saved and history, editor, answer), and under the body
  of a held exchange. A divider is a hairline that widens and takes the accent when
  pointed at, with a resize cursor: drag it and the panes follow; double-click it and its
  pane has its default size again. Neither side can be dragged to nothing or off the
  window: the list keeps 320 points and the detail pane 360 (96 and 180 of height when it
  is under the list), Find 110 and the list above it 90, Compose's left column 200, its
  answer 300 and the editor between them 420. When the window is resized a pane you have
  sized keeps its share of the window, within the same minimums; one you have not touched
  keeps its default.
- **Columns.** Drag the edge of a column in the list's header to resize it (a column left
  of the path by its right edge, one right of it by its left); double-click the edge for
  its default width. The path takes the width the others leave. A right-click on the
  header, or the button at its end, chooses the columns: number, start time, method, host,
  status code, content type, duration, response size, request size, protocol, client or
  process, identity. (The content type is read from each exchange's record the first time
  its line is shown.) In a list too narrow for all that is switched on, the path keeps 96
  points and columns are left out, the protocol first and the status code last; the menu
  says "no room" beside one that is on and not shown. **Reset columns** is in that menu.
- **Where the detail pane is.** The toolbar's button (and the menu) puts it beside the
  list or under it, as Charles and a browser's developer tools offer. Each place has its
  own divider and remembers its own size.

All of it is remembered in `layout.json` in the proxy's configuration directory (beside
`ca.pem`; `~/Library/Application Support/geist/` on macOS), written when a divider
is let go or a menu changes something, to a file beside it that is then moved into its
place. A `layout.json` that cannot be read as one is ignored and replaced by the defaults;
numbers in it that are no sizes fall back to theirs. **Reset layout** in the menu puts
everything back. A window opened on a scene (`--scene`) reads and writes no layout.

### The rules bar

Under the Traffic screen stands what changes the traffic (see "Changing traffic: the
rules"):

```text
Rules  Block (2/3)  Map Local (1)  Map Remote (1)  Rewrite (1)  Breakpoints (1)  |  No Caching ●  Block Cookies ○  |  ● Throttle: Slow 4G        ⏸ 2 held
```

A list's number is how many of its rules are switched on, `2/3` when some are off. The two
switches switch at once. **Throttle** says what is set (`Throttle off`, `Throttle: Slow 4G`,
`Throttle: 1600↓ 750↑ kbit/s`) and opens a menu: Off, Chrome DevTools' three presets with
what each sets, and **Custom…** — a sheet with Down and Up in kbit/s, Latency in ms, the
patterns it is only for, and whether a host's connections share one bandwidth. A choice is
one `rules set` that changes the throttle and nothing else; one asked for on a throttle
somebody else has changed meanwhile is not made, and the status line says so. A press on a list opens its **panel**: every rule on one line
(its pattern, an arrow, what it does), with a tick to switch it on or off, ↑ ↓ to move it
(the order is the order rules are asked in), **Edit**, **Duplicate**, × to remove it, and
**Add rule**.

The rules are the proxy's, and the window keeps no copy it could change by itself. It shows
what `rules get` answered, and every change is one `rules set` of the whole rule set:
read in that moment, changed in the one place, set, and read again, on a worker thread.
What the proxy refuses (`rewrite#1: step 0: …`) is said in the panel in the proxy's words,
and nothing has changed. A change asked for on a rule that somebody else has moved or
changed meanwhile is not made; the list then shows the rules as they are. What the command
line changes shows here by itself: the proxy is asked every two seconds while a panel is
open, every five while the Traffic screen is shown.

**The editor of a rule** has the pattern twice: as one line, as the command line takes it
(`POST https://example.com/api/*?debug=*`), and as fields (scheme, host, port, path,
query, method). Typing into either fills the other; the fields are what the rule is made
from (a `?` wildcard in a host or path can only be said there). Then, by kind: Block —
answer 403 or close the connection; Map Local — a file or a folder (with the system's
dialog), status, content type; Map Remote — the target and whether the Host header is
kept; Rewrite — the steps in the order they run, each built from three choices (request
or response; header, URL, query, body, status; set, add, remove, replace) of which only
those are offered that the proxy would take, with the texts a step of that kind has;
Breakpoint — at the request, at the response, or both. Nothing is set until **Save**; the
proxy checks the rule and the editor stays open with its reason when it is refused.

**From a row** (right click): **Block this host**, **Block this URL**, **Map Local…**,
**Map Remote…**, **Rewrite…**, **Breakpoint on this URL** open the editor filled in from
that exchange (the host and port, or the URL without its query). A tunnel can be blocked
by its host and nothing else.

**What the rules touched.** A row has a small purple mark when a rule touched its exchange
(point at it for the rules' ids and what those rules are now). The filter finds them:
`is:ruled`, `rule:block` (any rule of that list), `rule:rewrite#2` (that rule),
`rule:no_caching`; and `is:held` what a breakpoint holds now. Overview lists the rules of
the selected exchange. Where a rule changed the request or the response, the Request and
Response tabs have a switch **Original | Changed**: Original (what the client sent, what
the site sent) is shown first, Changed is the head and body that went on
(`sent`/`delivered` of the record, `raw/N.req.sent.bin`, `raw/N.res.delivered.bin`), and a
line in the rules' colour says on both which one the site saw or the client got.

**A session that is only read** has its marks and its filters, which are the session's
own; the bar has no numbers, and a panel says that no proxy is running and offers nothing
to set.

### Breakpoints in the window

An exchange that a breakpoint holds has an amber pause mark in its row, the status line
says `1 held`, and the bar has **⏸ 1 held**: a press goes to the next held exchange (one
that is not recorded has no row and is shown all the same). Selecting a held row shows, in
place of the detail tabs, **what is held**: the request before it leaves or the response
before it is delivered, the breakpoint that holds it, since when, and how long until it
goes on by itself, unchanged (`--breakpoint-timeout`, 300 s). Its head can be changed (a
request's method and URL, a response's status; the header lines as ordered rows that can
be switched off, moved, removed and added) and its body when the proxy read it whole: as
text, with **Format JSON**. A body that came compressed is shown decoded, and the pane
says that it goes on without the coding; one larger than the proxy takes into memory says
"Too large to edit: it will pass through as it is"; one that is no text goes on as it is.

- **Execute** (⌘↵) lets it go on: with what differs from what was held, and only that
  (`breakpoints resume` with an `edit`), or exactly as it came when nothing was changed
  (`"edit": null`).
- **Abort** ends it where it is held.
- **Execute all** (when several are held) lets every one go on, those changed in their
  panes with their changes.

An edit the proxy refuses is said in the pane in the proxy's words, and the exchange stays
held with what was typed. A hold that ends from somewhere else — `geist breakpoint
resume`, its time running out, the proxy stopping — takes its pane away, and the exchange
says why. What is held is asked of the proxy (`breakpoints list`) on a worker when the
index says a hold began or ended, and every two seconds while anything is held or a
breakpoint is switched on.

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
  The token itself does not travel, and a proof is good for one connection: right after
  the upgrade the bridge sends `{"challenge":"<64 hex>"}` (32 fresh random bytes); the
  extension's hello is `{"hello":2,"nonce":"<32 hex>","mac","profile","browser"}` with
  `mac` = HMAC-SHA256(token, `geist-bridge-v2|client|<challenge>|<nonce>|<profile>`);
  the proxy compares in constant time and answers `{"ok":true,"mac",…}` with
  HMAC-SHA256(token, `geist-bridge-v2|server|<challenge>|<nonce>`). Neither side learns
  the token from a stranger on the port, and a hello captured by a program that held the
  port while the proxy was down is refused by every later connection: it covers a
  challenge no other connection is sent, and the profile it names. A wrong proof,
  anything else, or silence ends the connection without a word.
- Commands go one way: from the control socket (mode 0600) to the extension. Nothing that
  arrives on the WebSocket is a command, so there is no way to make Chrome fetch from the
  network side. `bridge fetch` exists on the control socket only (the window uses it).
- Cookies the extension returns pass through to whoever asked on the control socket and
  are kept nowhere by the proxy.

**A request sent through Chrome** is recorded when Chrome is going through the proxy: the
extension marks it with a one-time header (`x-geist-bridge-fetch`), which the proxy takes
off before the request is recorded or forwarded and mentions in a note; the answer pane
then follows that exchange. No marker is handed out for a passthrough host, and the
extension sends none when its switch does not cover the host (nor for a host Chrome never
sends through a proxy: `localhost`, `*.localhost`, `127.0.0.0/8`, `[::1]`, link-local and
unspecified addresses): a site never sees it. A request that carries the marker does not
follow redirects (`redirect: 'manual'`): the next hop may be a host Chrome reaches directly
or one passed through unread, and `fetch` does not say where an unfollowed redirect
points, so the extension cannot follow it hop by hop either. The answer is then the
redirect itself, and its recorded exchange has the `Location`. When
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
curl -x http://127.0.0.1:9999 --cacert "$HOME/Library/Application Support/geist/ca.pem" https://example.com/
curl -x socks5h://127.0.0.1:8889 --cacert … https://example.com/
```

A browser: set its HTTP and HTTPS proxy to `127.0.0.1:9999` (or SOCKS5 `127.0.0.1:8889`)
and trust the CA (`ca install` for Chrome and Safari; Firefox imports `ca.pem` under
Settings → Certificates). Chrome with a profile of its own, leaving your normal one alone:

```
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  --user-data-dir=/tmp/geist-chrome --proxy-server=http://127.0.0.1:9999
```

Other programs: `HTTPS_PROXY=http://127.0.0.1:9999` plus whatever makes them trust
`ca.pem`.

### Phones and other devices

A phone has to do two things: send its traffic through the proxy, and trust the CA.
This is the way by the phone's proxy setting, which only apps that honour that setting
take; for all of a device's traffic see "Capturing a phone".

1. Start the proxy for the network: `geist run --lan` (read "Opening it to the
   network" first), and set this machine's address and port 9999 as the HTTP proxy of the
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
learn that a Geist proxy is in the path (it cannot read the answer across origins).

Without a proxy in between, `geist ca serve` serves the same page and files on a
port of its own until interrupted: `127.0.0.1:8890` by default, `--listen ADDR` to change.
An address other machines can reach needs `--lan` (alone, it listens on `0.0.0.0:8890`)
and is warned about on stderr: whoever can reach it can download the certificate and so
learns that this proxy is in use here. There are four paths and no others; **the private
key is never served**, by either way.

## Capturing a phone

A phone can also join the proxy as a **WireGuard peer**: it scans a QR code, switches the
tunnel on, and from then on *all* its TCP traffic arrives at the proxy — every app's, with
no proxy setting on the device — and is intercepted and recorded like a local client's.

> **Nobody has connected a real device to this yet.** Everything below is tested against
> a WireGuard peer and a TCP/IP stack inside the test process, on loopback. That the
> WireGuard apps for iOS and Android accept the profile, hand over their traffic, roam
> and rekey as the tests assume will only be known when somebody scans the code with a
> phone. Expect to find something.

```
geist run --wireguard                       # UDP 0.0.0.0:51820, beside the usual ports
geist wireguard peer add iPhone             # makes the device, prints its QR code
geist wireguard peer list
geist wireguard peer show iPhone            # its profile as text
geist wireguard peer show iPhone --qr       # the QR code again (--invert on a light terminal)
geist wireguard peer show iPhone --png iphone.png
geist wireguard peer remove iPhone          # cut off at once
```

On the device:

1. Install the **WireGuard** app (App Store, Google Play).
2. Add a tunnel → *Create from QR code*, scan the code `peer add` printed, and switch the
   tunnel on. On iOS, allow the VPN configuration when asked.
3. In the phone's browser open **`http://geist.proxy/`** (http, not https). In the tunnel
   that name is the proxy itself: the page with the certificate steps, which also says
   *This device is connected through WireGuard as peer iPhone*. No such line, or no page:
   the tunnel is not up (see below).
4. Install and trust the certificate as the page says. The two steps people miss are
   the same as ever: on **iOS**, full trust is a second switch (Settings → General → About
   → Certificate Trust Settings); on **Android**, apps trust a user's certificate only if
   they were built to — browsers do, most other apps do not.

### What the machine needs

No privileges. The proxy is a WireGuard endpoint and a TCP/IP stack **in user space**,
behind one UDP socket: there is no network interface, no route and no firewall rule, and
nothing to undo afterwards. (The stack is `smoltcp` 0.14. On a lossy network its
retransmission timeout backs off to as much as a minute, and a lost segment can then cost
that long; and once a connection's FIN is all it has outstanding, it would take three
repeats of a device's last ACK for a loss and stop retransmitting the FIN: those repeats
are kept from it, so that a FIN that was lost is sent again and the device learns of the
end.) The phone must be able to send UDP to this machine at the
port — the same Wi-Fi, or a forwarded port. (macOS may ask whether `geist` may
accept incoming connections; it must.)

`--wireguard` is open to the network by its nature — a phone cannot reach `127.0.0.1` —
and `run` says so on stderr. What that means here: only devices whose keys this proxy
made are answered; a packet from anybody else is dropped without a reply, and under a
flood of handshakes the only thing a stranger can get is WireGuard's cookie. A device
that has joined is a client from the network. It reaches every host this machine can
reach, as if it were this machine: the internet, the other machines on this machine's
networks (the LAN — also when the phone itself is on mobile data) and whatever is routed
beyond this machine (a VPN this machine is connected to). That is what a VPN to this
machine gives; keep it in mind before handing a profile out. It does not reach this
machine's own services: loopback, link-local addresses and every address of this
machine's own interfaces (its LAN address included, read from the system and looked at
again every two seconds at most) are refused, unless `--allow-local-targets` is given.
`--wireguard ADDR:PORT` listens elsewhere.

The profile names where the device reaches the proxy (`Endpoint = HOST:51820`). `HOST` is
`--wireguard-host HOST` when given, else the address `--wireguard` was given, else this
machine's address on the network with the default route; `run` and `peer add` say which
they took. If the phone is not on that network, or the address changes, say the right one
(`peer show NAME --qr --wireguard-host HOST` makes a code for it; the key stays the same).

### From the window

Menu → **Devices…** does all of this without a terminal (see "The window", "Devices"):
**Switch on** (said first: it opens UDP port 51820 to the network), **Add device**, and
the phone scans the code from the window's screen; then steps 3 and 4 above. A proxy
that runs can also be switched by its control socket:
`{"cmd":"wireguard","op":"on","listen":"0.0.0.0:51820","host":null|"HOST"}` and
`{"cmd":"wireguard","op":"off"}` (on answers with the warning `run --wireguard` prints;
whoever sends it says that warning to a person first).

### The devices

`wireguard peer add NAME` makes a key pair and an address in the tunnel (`10.77.0.2`
onwards; the proxy is `10.77.0.1`) and prints the profile as a QR code. Addresses are
given in turn: the next device gets the next one after the address given last
(`"last_address"` in `wireguard.json`), and one that a removed device had is given again
only once all 253 have been given, so that what a session recorded from an address (plain
HTTP has nothing else to tell its device by) stays the device's that had it. Names are 1 to 32
letters, digits, spaces and `. _ -`. **The code is the device's private key**: whoever
photographs it can join as that device and have its traffic read here instead. `--png`
writes a file only you can read (mode 0600); delete it when the phone has scanned it.

The keys are in `wireguard.json` in the CA's directory (mode 0600, the directory 0700):
the server's key pair and each device's. They are never logged, never part of `status`,
never in a session. A proxy that is running is told of every `add` and `remove` through
its control socket (`--port`, `--control`, as for the other commands) and acts on it at
once: a removed device's connections are reset and its packets go unanswered from that
moment. Without a running proxy the commands change the file. `status` lists the devices
of a running proxy — name, tunnel address, last handshake, bytes — and
`{"cmd":"wireguard","op":"peers"|"add"|"remove"|"profile","name":…}` is what the commands
send; `profile` is the one answer that carries a key. `on` and `off` switch WireGuard on
and off for a proxy that runs (see "From the window").

### What is recorded

A device's connections are in the session like any client's. The client is its tunnel
address (`10.77.0.2:49152`); the connection's record and its `conn` line say
`"via":{"kind":"wireguard","peer":"iPhone"}`; there is no process to name. TLS is
intercepted, passed through (`--passthrough`, `--focus`) or tunnelled by the same rules,
and rules and breakpoints apply.

The proxy is also the device's **DNS server** (`DNS = 10.77.0.1` in the profile). It
answers `A` queries through this machine's own resolver — or, for a name a `dns` rule
spoofs, as the rule says — with a time to live of 30 seconds, and remembers per device which name each address was given for (the last 10,000
addresses). A device connects to addresses, not names; a connection is then called by

1. the name in its TLS ClientHello (SNI) — nearly every connection has one;
2. else the name the device asked DNS for and was given this address for;
3. else the address.

That name is the exchange's host and URL, the certificate the device is shown (with the
address in it as well, when the hello named nobody), and what `--passthrough`, `--focus`
and the rules match. The request itself goes to the address the device chose. Case 2 is a
guess when several sites share an address: the last name asked for wins. Plain HTTP to an
address is called by case 2 or 3; its `Host` header is in the recorded request as sent.

UDP other than DNS is **forwarded untouched and counted**: one `{"kind":"udp","peer":…,
"dst":…,"packets_out":…,"packets_in":…,"bytes_out":…,"bytes_in":…}` line when a flow has
been silent for 30 seconds. A flow is one UDP socket of this machine; there are at most
256 of them, 128 for one device (fewer under a low limit on open files), and a datagram
that would open one more is dropped and counted. With `--upstream-proxy`, UDP is dropped
instead (it would leave from this machine's own address, around that proxy); DNS still works.

### What will not work

- **Apps that pin their certificates** refuse the proxy whatever the device trusts. They
  show up as failed handshakes; put their hosts on `--passthrough` to let them through
  unread.
- **Android apps that ignore user certificates** — most apps other than browsers, since
  Android 7. Only an app built to allow them (a debug build's
  `network_security_config.xml`), or a rooted device, changes that.
- **IPv6.** The tunnel carries IPv4 only: the profile routes `0.0.0.0/0`, `AAAA` queries
  are answered with nothing so that devices stay on IPv4, and a destination that has only
  an IPv6 address is unreachable. Because the profile does not route `::/0`, an app that
  is handed an IPv6 address by other means (a literal, its own DNS over HTTPS) sends that
  traffic **around the tunnel**, unseen, when the phone's network has IPv6.
- **HTTP/3 (QUIC) is read** — UDP to port 443 goes to the proxy's QUIC side and its
  requests are exchanges like any other's — but with the limits under "HTTP/3". A QUIC
  connection the proxy does not read (a `--passthrough` site, a version other than QUIC
  version 1) is forwarded untouched as before, and its flow's `udp` line says why.
- **DNS that is not asked of the proxy**: a device or app with "private DNS", DNS over
  HTTPS or DNS over TLS resolves elsewhere. Its connections still arrive and are named by
  SNI; only naming by case 2 is lost. Query types other than `A` and `AAAA` (`HTTPS`,
  `TXT`, `SRV`, …) are answered "not implemented".
- **With `--upstream-proxy`**, names are still resolved by this machine for the device's
  DNS: the names a device asks for are seen by this machine's resolver, not only by the
  upstream proxy.
- 253 devices at most, one `/24` that cannot be changed (`10.77.0.0/24`): a phone on a
  network that uses those addresses itself cannot reach the hosts there through the
  tunnel. Devices cannot reach each other.

## HTTP/3

HTTP/3 is read where it reaches the proxy as QUIC: a WireGuard device's UDP to port 443
(see "Capturing a phone"; nothing to switch on), and the **`--h3` listener**, a UDP port on
loopback for the browser the proxy launches to send its QUIC there (see "A browser on this
Mac over HTTP/3"; a launch switches it on by itself):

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

**What is recorded.** An exchange of HTTP/3 has `proto: "HTTP/3"`, `stream` the QUIC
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
are `h3` (see "HTTP/3"). Chrome's own background requests (account checks, the network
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
  auto-save.json       in a session the proxy made in its sessions directory: that it did, and when (see "Keeping sessions")
  imported.json        a session read from a HAR file: where from, by what, how many entries (see "HAR and cURL")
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
sends by itself are not recorded as the site's. An exchange a rule touched has
`"rules":["block#0"]` at the end of its line (see "Changing traffic: the rules"); a rule's
own answer (a block's 403) is the exchange's status. A tunnel is
`{"seq":…,"kind":"tunnel","host":"host:port","reason":"passthrough","up_bytes":…,"down_bytes":…,"ms":…}`
(plus `"conn":N`, its connection's record, and `"via":"http://host:port"` through an
upstream proxy); its reason is `passthrough`,
`not tls`, `server spoke first` (a redirected connection whose site greeted first), or
`tls handshake failed: …` (for example a client that does not trust the CA),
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
was switched off or on ("Recording off and on"), the `"kind":"auto-save"` and
`"kind":"mirror"` lines (see "Keeping sessions"), and the `"kind":"ws"` and
`"kind":"breakpoint"` lines, which carry the `seq` of the exchange whose WebSocket, or
whose hold at a breakpoint, they tell of (see "WebSocket", "Breakpoints")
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

### Keeping sessions: auto-save limits and a mirror

A session is never deleted unless the limits are asked for. With them, `run` keeps the
sessions directory (`GEIST_SESSIONS`, else `~/Library/Caches/geist/sessions`) within
bounds:

```
geist run --auto-save-keep 10                 # this session and the 9 before it
geist run --auto-save-max-gb 20               # at most 20 GB of sessions, this one included
geist run --mirror /Volumes/team-share/geist  # every file also in /Volumes/team-share/geist/<session name>
```

```
session      /Users/you/Library/Caches/geist/sessions/2026-12-01T09-41-07-4211
auto-save    keep 10 sessions in /Users/you/Library/Caches/geist/sessions; removed 1 at start
             removed /Users/you/Library/Caches/geist/sessions/2026-11-20T08-02-11-3907 (412 MB, started 2026-11-20T08:02:11.044+01:00)
mirror       /Volumes/team-share/geist/2026-12-01T09-41-07-4211
```

**What the limits remove.** Only sessions the proxy made itself in that directory: a
session started without `--session` gets a small file, `auto-save.json`
(`{"version":1,"started":"…","pid":…}`), and only directories directly in the sessions
directory that carry it (a regular file, the directory itself not a link) are ever
looked at. A directory given with `--session` has no marker, wherever it is; a session
made before markers existed has none either; neither is ever removed. The running
session is never removed, and neither is one another proxy is recording into (it holds
its marker locked while it runs). The sessions are taken in the order they were started,
and the oldest are removed until no more than `N` are left and they take no more than `G`
GB together, the running one counted. A session's size is the sum of its files' sizes,
read from the files. When what is in use is over a limit by itself, everything else goes
and the limit stays exceeded. A session that cannot be removed whole loses its marker
last, so it is tried again the next time. Sessions are sized only for `--auto-save-max-gb`
(with `--auto-save-keep` alone only the ones removed are, for what is said of them), and a
session that has ended is sized once while the proxy runs. The limits are applied when the
proxy starts — beside its listeners, which serve from the first moment; `run` prints the
`auto-save` start lines when that first pass is done — and then once a minute, not on every
write; each removal is one line in the running session's index,
`{"kind":"auto-save","t":"…","removed":"<name>","bytes":N,"started":"…"}` (with
`"at_start":true` for the first pass), and `run` prints it (`auto-save: removed …`; the
first pass's with the start lines); a time they could not be applied is a line with
`"error"`. `status` says how they stand (`auto_save`: the limits, how many were removed and
their bytes, the last error), and the window's status line shows them (`Auto-save: keep 10
· 20 GB`).

**In use is a lock of this machine's.** A running proxy holds its marker locked (`flock`);
the marker is written and locked under a temporary name before it gets its own, and the
limits lock a marker themselves while they remove its session, so a session is never seen
unlocked by them while it is being begun or recorded into. The lock holds between the
processes of one machine only: a sessions directory that several machines share (a
network volume as `GEIST_SESSIONS`) gets no such protection — a proxy on one machine does
not see the lock of another's, and with limits may remove the session it is recording.
Give each machine a sessions directory of its own; share copies with `--mirror` (a copy
has no marker, and is never taken for a session of the proxy's own).

**The mirror.** Every file the session gets is also written into `DIR/<session name>`,
under the same path: the index, `raw/` (bodies, records, connection records and event
logs, WebSocket frames), `http/`, `tls/`, `marks.json`. A file that is appended to (the
index, a body, an event log) is copied from where its copy ends; any other whole, to a
temporary name and renamed. The copy is made by a thread of the mirror's own: whatever
writes into the session hands it the file's name and goes on, into a set of at most
4096 names (a name named again before it was copied is copied once; names that do not
fit make the next round compare the whole directory instead). Files the proxy does not
write itself (`marks.json`, written by the window or `geist mark`) are found by a look
at the session's top level every two seconds. When the proxy stops, a last pass makes
the copy whole (it is given ten seconds). The copy is private like the session
(directories 0700, files 0600). `DIR` may not be inside the session, and the session not
inside its copy (nor the copy the session itself: `--mirror` naming the sessions
directory): refused at start. The session's `auto-save.json` is not copied.

**A copy of its own, nothing through a link.** `DIR/<session name>` is a directory the
mirror makes: one that is there already and holds anything (an earlier session of the same
name was mirrored there) is refused at start, as is a link in its place and a session path
without a name of its own (`--session .`); an empty directory is taken. Others may write
into a shared folder, so the mirror holds its copy's directory open and does everything
relative to it, never following a link inside it: a file written whole goes to a temporary
name made anew (whatever had that name is removed first — a link as a link), a file that is
appended to is appended to only when it is a regular file with no other name (else it is
replaced whole), and a directory of the copy that has been replaced by a link stops the
mirror, which then fails as below, says so, and writes nothing there.

**A mirror that fails costs the recording nothing.** When a copy fails (the share went
away, its disk is full) the index says so once, `{"kind":"mirror","t":"…","ok":false,"to":"…","error":"…"}`,
and `run` prints it; nothing is copied for 30 seconds and what was named meanwhile is not
kept; then the mirror tries again with a whole comparison, and when that works the index
says `{"kind":"mirror","ok":true,…}`. At most one attempt every 30 seconds. `status` has
`mirror`: where it goes, whether it works and why not, how many files wait. The window's
status line says `Mirror: share/<session>`, in amber `Mirror failing: …` when it fails.

### HAR and cURL

```
geist export har SESSION [SEQ…] [-o FILE]     # HAR 1.2: every exchange, or those named; standard output unless -o
geist export curl SESSION SEQ                 # one request as a cURL command (what the window's "Copy as cURL" copies)
geist import har FILE [-o SESSION_DIR]        # a HAR (a browser's, or this one's) as a new session
```

**Export** writes HAR 1.2 as browsers write it — Chrome DevTools' "Save all as HAR with
content" is the model, key order included: `log.creator` is `{"name":"Geist","version":…}`,
one entry per exchange (a tunnel is not one and is left out) in the order of their numbers.

- `request`: `method`, `url` (without a fragment), `httpVersion` (`http/1.1`, `http/2.0`,
  `h3`), `headers` in the recorded order and spelling (an HTTP/2 or HTTP/3 request's
  pseudo-headers first, as Chrome has them), `queryString` and `cookies` taken apart,
  `headersSize` (the bytes of an HTTP/1 head, which are on record; -1 for HTTP/2 and 3),
  `bodySize`, and `postData` — `mimeType`, `text`, and `params` for a form. HAR has no
  `encoding` for a request body: one that is not text is base64 in `text`, and
  `"_encoding": "base64"` says so.
- `response`: `status`, `statusText` (the standard phrase over HTTP/1; none over HTTP/2 and
  3, as browsers write it), `headers`, `cookies` from `Set-Cookie` (path, domain, expires,
  httpOnly, secure, sameSite as each says), `content` — `size`, `mimeType`, the body with its
  content coding undone (`compression` is how much it shrank), as text or as base64 with
  `"encoding": "base64"` — `redirectURL`, `headersSize` -1 (the response head's bytes are not
  on record), `bodySize` (the body as it came), `_error` for one that failed.
- `startedDateTime` in UTC to the millisecond; `serverIPAddress` where it went; `connection`
  the number of the client connection; `cache` `{}`.
- `timings`: `blocked`, `send`, `wait`, `receive` from the record; `dns`, `connect`, `ssl` are
  -1 (the upstream client does not say how long they took; a new connection's time is inside
  `send` and `wait`); a phase the exchange did not reach is 0 where HAR requires a number.
  `time` is the sum of what is known.
- `_geist`, what only the proxy knows: the number, client, connection (client, process, how
  it came, JA3/JA4, the identity the site was shown), identity, rules, notes, outcome, error,
  marks, trailers, the heads as they left or were delivered where rules changed them, the
  whole duration (`ms`), and the response body as it came over the wire (`body_as_received`)
  where `content` has it decoded. A WebSocket has Chrome's `_webSocketMessages`.
- A body over 64 MiB is not written into the file; the entry says so (`_omitted`). The file
  holds cookies and passwords in clear text, as the session does: `-o` (and the window's
  Export HAR…) writes it to a new file beside the one named, mode 0600, and moves it into
  its place when it is whole — a file that was there is replaced (whatever its permissions
  were; a link as the link, not what it points to), and when the export fails it is left as
  it was.

**Import** makes a new session directory (not there yet, or empty) with one exchange per
entry: its `client` is `imported`, a note says which program wrote the file, the times and
timings are the file's, and there are no connection records. `show`, `grep`, the Data API
and the window read it as any session. A HAR this program wrote comes back as it was:
headers in order, bodies byte for byte (the one as it came, from `body_as_received`), marks,
rules, notes, durations. One a browser wrote comes in as the browser saved it: its bodies
decoded, which the record says where the headers name a content coding. It is bounded: a
file over 512 MiB is not read, one of more than 200,000 entries is refused, a body over
64 MiB is left out (and said to be), and nothing in the file is taken for a path — the
exchanges are written by the session's own writer under their new numbers, into the new
directory and nowhere else. The file is read as it is parsed, one entry at a time, and
what the import does not use is passed over unkept: the memory it takes grows with its
largest entry, not with the file (it is read twice: first to see that it is a HAR, who
wrote it and how many entries it has, before anything is made). A file with two `log` objects, or a log with two
`entries` lists, is refused. A field of another type than HAR's is taken as absent. A start
outside the years 1970–9998 is taken as the time of the import, and a timing or a duration
of 10⁹ ms or more (11½ days) as not known; the exchange's notes say so. An import that
fails after it has begun (the file changed between the two readings) leaves nothing of its
session behind. WebSocket messages are not imported. `geist_core::har::{export,
export_file, import}` do the same in another program.

**cURL**: `geist export curl` prints the request as recorded — its header lines in order
but for the pseudo-headers and `content-length` (curl counts the body), `--http2` or
`--http1.1` as it was spoken, `--globoff` for a URL with brackets or braces. A body that is
not text is read by curl from the session's own file of it (`--data-binary @…/raw/N.req`),
and standard error says so. It is the window's "Copy as cURL", made by the same code
(`geist_core::curl`).

The window's Menu has **Export HAR…** — the whole session, the selection, or what the filter
shows, each with its count, then the system's save dialog — and **Open HAR…**, which reads a
file into a new session beside the recorded ones and shows it, read-only.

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
- Only on an exchange a rule touched (see "Changing traffic: the rules"): **`rules`**, the
  ids of the rules; **`sent`** (`{"method","url","headers"}`), the request as it left
  where that differs from `request`; **`delivered`** (`{"status","headers"}`), the
  response head the client got where that differs from `response`. `request` and
  `response` are always what the client sent and what the site answered.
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

## Client certificates

A site that asks its clients for a certificate (mutual TLS) is given the one configured for
its host:

```
geist run --client-cert '*.api.shop.example=certs/client.pem,certs/client-key.pem'
```

```
client cert  *.api.shop.example → CN=shop-tester (certs/client.pem), sent when a site asks for one
```

`CERT.pem` is the certificate, followed by those of its chain when there are any;
`KEY.pem` its private key in PKCS#8 (`-----BEGIN PRIVATE KEY-----`; `openssl pkcs8
-topk8 -nocrypt -in key.pem -out key8.pem` converts another form). The key file must be
its owner's alone (`0600`): one that its group or others may read stops the start, and
so does a key that is not PKCS#8, a certificate that cannot be read, or a key and a
certificate that do not belong together. Both are read once, at start. The pattern is an
exact name or `*.suffix` (any name below it); the first pattern that names a host is its,
and a certificate is offered to the hosts its pattern names and to no other — over TLS
only, and only when the site asks for one (nothing of the ClientHello changes with it).

It goes out with the identity the request goes out with. The mirror carries it: a
mirror for a host a certificate is for is rehearsed with the certificate as well, and is
called `mirrored` only when its hello is still the client's. Should it not be, the request
goes out as the nearest profile of the client's family with the certificate, and the
identity's reason says so. A fixed profile and the plain client carry it too. The record
of each request that offered one says which, in a note:
`client certificate CN=shop-tester (certs/client.pem), for hosts matching *.api.shop.example
(--client-cert), was offered on this request's TLS connection to a.api.shop.example: the
site gets it when it asks for one` — the upstream library does not say whether the site
asked, so "offered" is all that is claimed. A request that failed says the same in its
error. What the proxy sends by other means does not carry it, and says so in a note: an
upgrade (WebSocket: the proxy's own TLS client), and HTTP/3 over QUIC (`--h3-upstream
quic`). The ALPN probe does not offer it either; a site that will not finish a handshake
without one is then offered both HTTP versions, as when a probe fails.

## Limits of this stage

- **An upgrade does not look like the browser.** For an upgrade (WebSocket) the proxy
  connects to the site itself, with its own TLS client and not the browser profile; the
  exchange's `upstream` says `plain:rustls` or `plain:tcp`. Its frames are recorded (see
  "WebSocket"); an upgrade to another protocol is copied unread (the note gives the byte
  counts).
- **HTTP/3 is read with limits** (see "HTTP/3"): its header order is normalised, it goes to
  sites over TCP as a stand-in profile or over QUIC without browser emulation, and the
  window does not show its QUIC details yet. Clients behind an HTTP or SOCKS proxy do not
  use it anyway.
- **WireGuard capture has never met a real device**, carries IPv4 only, and is managed
  from the command line (see "Capturing a phone").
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
- **Client certificates** are taken as PEM with a PKCS#8 key without a password; no
  PKCS#12, no encrypted key, no key in the keychain. Upgrades and `--h3-upstream quic`
  offer none.
- **`--allow` is decided after the connection is accepted**: a refused client learns
  nothing from the proxy, but that the port is open it learns from the operating system.
- **Auto-save removes only sessions made by this version or later** (they carry
  `auto-save.json`); older ones are left for you to delete. A mirror is a copy, not a
  second recording: what failed to be copied while the mirror was failing is copied when
  it works again, and not before.
- Request trailers are recorded but not forwarded. `grep --body` reads each body into
  memory.
- The helpers for trusting the CA are macOS only, and so are naming the client's process
  and the system proxy. The iOS profile is unsigned.
- **Rules**: a rewrite rule changes, and a breakpoint shows, a body of at most 4 MiB, and a body it changed is
  sent on without its content coding, not compressed again. A response held at a
  breakpoint with a body too large to hold keeps what the site still sends waiting in the
  upstream connection: other requests of the same client to the same site may wait with
  it until it is resumed. The Data API serves the
  bodies as they came, not the changed ones (those are in the session directory). A
  response body a rule wants is read whole before any of the response is delivered: the
  client waits that much longer for its first byte. Map Local answers with the file alone: no header of
  the site's, no `index.html` for a directory, no range requests (a `Range` header gets
  the whole file). Rules do not reach inside WebSocket messages, and of
  an upgrade request only the block list is asked.
