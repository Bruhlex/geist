# The window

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
on already. The window writes them to `marks.json` (see [Marks](session.md#marks)) and reads that file again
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
  the filter shows as HAR (see [HAR and cURL](session.md#har-and-curl)).
- **Reopen closed draft**, see [Compose](#compose).
- **Start proxy** gets the window a proxy when it has none (a session that is only read, a
  proxy that stopped): the one running on the usual port if there is one, else one of its
  own. **Stop proxy** ends the window's own proxy in order; its session stays shown. A
  proxy the window only follows is not the window's to stop (`geist stop`), and its
  own is not stopped while the system proxy points at it.
- **Switch system proxy on / off** does what `geist system-proxy on|off` does, with
  the same saved state (see [The system proxy](clients.md#the-system-proxy)), for the proxy the window shows. The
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
  [Devices](#devices) below and [Capturing a phone](wireguard.md).
- **DNS…**: the DNS rules (see [DNS: names that lead elsewhere](rules.md#dns-names-that-lead-elsewhere)), in a panel like those of
  the rules bar's lists: each rule on one line (`*.shop.example → 127.0.0.1`), a tick to
  switch it, ↑ ↓, Edit, Duplicate, ×, and **Add rule** with two fields, the name and what
  it resolves to. Every change is one `rules set`, refused when the rule was changed from
  somewhere else meanwhile; what the proxy refuses is said in its words.
- **Listeners…**: every port the proxy listens on — the HTTP and SOCKS5 ports, each
  reverse proxy and port forward with where it sends, `--h3`, WireGuard, the Data API,
  the bridge — with its address (a press copies it) and a `network` mark on one that
  others can reach. See [A reverse proxy and port forwarding](running.md#a-reverse-proxy-and-port-forwarding).
- **Detail pane under the list / beside the list** and **Reset layout**, see [Layout](#layout).
- **Copy Data API address**, when the proxy has one.

Menus that open at the pointer open where there is room and stay inside the window.

## Devices

**Devices…** (the menu, or the toolbar's `WireGuard · N devices` chip) is the window's way
to what [Capturing a phone](wireguard.md) does from the command line. It shows whether the proxy's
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

## Layout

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

## The rules bar

Under the Traffic screen stands what changes the traffic (see [Changing traffic: the
rules](rules.md)):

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

## Breakpoints in the window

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

## Compose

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
