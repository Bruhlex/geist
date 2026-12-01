# The session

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
an exchange names its connection (see [What the proxy knows about a client](fingerprints.md#what-the-proxy-knows-about-a-client)).

An index line:

```
{"seq":1,"t":"2026-11-29T15:04:05.000+01:00","kind":"http","client":"127.0.0.1:50123","host":"example.com","role":"proxy","method":"GET","url":"https://example.com/","status":200,"ms":182,"req_bytes":0,"res_bytes":1256,"proto":"HTTP/2.0","upstream":"mirror","conn":1,"stream":1,"file":"http/000001.txt","raw":"raw/000001.json"}
```

(`conn` is the client connection it came on, `stream` the HTTP/2 stream; HTTP/1 has no
`stream`) with `"err":"…"` when it failed and `"incomplete":true` when it stopped part-way (the
client left, the proxy was stopped, the site answered before the request body was through).
`status` is `0` when the site never answered: the `400`, `403`, `408` and `502` the proxy
sends by itself are not recorded as the site's. An exchange a rule touched has
`"rules":["block#0"]` at the end of its line (see [Changing traffic: the rules](rules.md)); a rule's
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
was switched off or on ([Recording off and on](running.md#recording-off-and-on)), the `"kind":"auto-save"` and
`"kind":"mirror"` lines (see [Keeping sessions](#keeping-sessions-auto-save-limits-and-a-mirror)), and the `"kind":"ws"` and
`"kind":"breakpoint"` lines, which carry the `seq` of the exchange whose WebSocket, or
whose hold at a breakpoint, they tell of (see [WebSocket](websocket.md), [Breakpoints](rules.md#breakpoints))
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

## Keeping sessions: auto-save limits and a mirror

A session is never deleted unless the limits are asked for. With them, `run` keeps the
sessions directory (`GEIST_SESSIONS`, else `~/Library/Caches/geist/sessions`) within
bounds:

```
geist run --auto-save-keep 10                 # this session and the 9 before it
geist run --auto-save-max-gb 20               # at most 20 GB of sessions, this one included
geist run --mirror /Volumes/team-share/geist  # every file also in /Volumes/team-share/geist/<session name>
```

```
session      ~/Library/Caches/geist/sessions/2026-12-01T09-41-07-4211
auto-save    keep 10 sessions in ~/Library/Caches/geist/sessions; removed 1 at start
             removed ~/Library/Caches/geist/sessions/2026-11-20T08-02-11-3907 (412 MB, started 2026-11-20T08:02:11.044+01:00)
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

## HAR and cURL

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

## Marks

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
`~struck~`. The Data API filters by marks and puts them on every entry (see [The Data
API](data-api.md)).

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
