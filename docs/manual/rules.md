# Changing traffic: the rules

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
- **No directory index, no guessing.** A directory is `404`, with or without a trailing `/`;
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

<a name="breakpoints"></a>**Breakpoints: an exchange that waits for you.** `{"match":M,"request":true,"response":false}`.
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

<a name="dns-names-that-lead-elsewhere"></a>**DNS: names that lead elsewhere.** `"dns": [{"on":true,"host":"*.shop.example","to":"127.0.0.1"}]`.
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
