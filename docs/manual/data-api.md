# The Data API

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
  request really went out as (see [Which client the site sees](fingerprints.md#which-client-the-site-sees)), `null` for a request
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
  `raw/NNNNNN.json` (see [Timings](fingerprints.md#timings)), `ssl` being its `tls`. `dns`, `connect` and `ssl` are
  always `null`.
- **`process`**: the program the client is, as its connection's record has it: powhttp's
  `pid` and `name`, and `path`, the program's file. `null` where the proxy cannot tell
  (see [What the proxy knows about a client](fingerprints.md#what-the-proxy-knows-about-a-client)), and for a moment after a connection began.
- Always `null` or `false` for now: `response.statusText` (the
  reason phrase is not recorded), `isPush` / `transactionType` (always a request: the
  proxy accepts no server push).
- **`bookmarked`**, **`highlight`** (a colour's name or `null`), **`struck`**: the
  exchange's marks as `marks.json` has them at that moment (see [Marks](session.md#marks)). powhttp filters
  by these and does not put them on an entry.
- Ours, not powhttp's: `bodySize`, `connectionId`, `isPush`, `outcome` (`complete`,
  `incomplete`, `failed`, `in flight`), `error`, `identity`, `notes`, `upstream`, and the
  three marks.
- Only on an exchange a rule touched (see [Changing traffic: the rules](rules.md)): **`rules`**, the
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
joined, permessage-deflate undone (see [WebSocket](websocket.md) for when that cannot be). The answer
is made from all of the exchange's frames, in memory. An exchange that was no WebSocket
gives `[]`; an entry that is not there, `404`.

**Connections.** `/tls/{connection}` and `/http2/{connection}/streams/{stream}` give the
lines of `raw/conn/NNNNNN.events.jsonl` as they were recorded (see [What the proxy knows
about a client](fingerprints.md#what-the-proxy-knows-about-a-client) for their fields): for `/tls` those with `"kind":"tls"`,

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
