# Geist: the Chrome extension

Makes Chrome a client the proxy can drive. Three things:

1. **Proxy switch.** One click in the popup sends this Chrome profile through Geist
   on this machine (every site, or only the hosts listed in the options), and one click
   puts back exactly what the proxy setting was. No system proxy is needed.
2. **Chrome's cookies in Compose.** "Use Chrome's cookies" in the window's Compose tab fills
   the draft's `Cookie` line with what Chrome holds for the URL, HttpOnly ones included.
3. **Send through Chrome.** The identity "Chrome (extension)" in Compose has Chrome make the
   request itself: its cookies, its TLS, its HTTP stack.

It is loaded unpacked by the team; it is not for the Chrome Web Store. **It has only ever
been tested against a fake `chrome` object** (`node --test extension/test/`), never in a
real browser: see "Not verified" below.

## Load it

1. Start the proxy with its bridge: the window does that by itself; on the command line
   `geist run --bridge` (port 7778).
2. In Chrome open `chrome://extensions`, switch on "Developer mode", press "Load unpacked"
   and choose this `extension/` folder. Chrome 120 or newer.
3. Get the token: the window's Menu, "Chrome extension…", "Copy token"; or
   `geist bridge token`.
4. Open the extension's options (the popup has the link), paste the token, Save. The popup
   then says "Connected to the proxy's bridge", and the window's panel names the browser.
5. For cookies and sending through Chrome, press "Allow on every site" in the popup (or
   list hosts in the options and tick "access to these hosts only"). The switch needs no
   access to any site.
6. Chrome must trust the proxy's certificate before HTTPS pages load through it: with the
   switch on, open `http://geist.proxy/`.

## What it may do, and what not

- Permissions: `proxy`, `cookies`, `storage`, `declarativeNetRequestWithHostAccess`, and
  host access as an *optional* permission you grant from the popup or the options. No
  content scripts, no remote code, no `eval`, nothing injected into any page, no analytics.
- It talks to one place: `ws://127.0.0.1:<port>/bridge`. The token never travels. The
  proxy speaks first with a fresh random challenge; the extension answers with a nonce of
  its own and an HMAC-SHA256, keyed with the token, of the challenge, the nonce and its
  profile id; the proxy must answer with its own HMAC of the challenge and that nonce
  before the extension obeys anything. A program that merely listens on the port learns
  nothing it can use and can command nothing: a hello it captured is good for no other
  connection.
- It obeys three commands (`cookies`, `fetch`, `proxy`), each checked field by field; an
  unknown or malformed one is refused. Only `http://` and `https://` URLs are fetched, only
  for sites you granted. Nothing it receives is ever run as code. (A host list becomes a PAC
  script, which is code: it is written by the extension from names that passed
  `^(\*\.)?[a-z0-9-.]+$`-style checking, never from text taken as it came.)
- The proxy can only ask the extension on behalf of its control socket (a Unix socket of
  mode 0600): nothing that reaches the bridge's port from the network side is a command.
- The token is kept in `chrome.storage.local`, in this profile's directory, unencrypted,
  like the token file on the proxy's side.

## The switch

`chrome.proxy.settings.get` is read and kept in `chrome.storage.local` (value and level of
control) before the first `set`. Off gives the setting back the way it was held: `clear`
when it was not this extension's before (so the system's, a policy's or your own setting
shows again), `set` to the old value when it was. Then it is read again and compared; the
popup says when it is not what it was. A setting fixed by policy or held by another
extension is not touched.

While it is on, the icon is green with the badge **ON** and the tooltip says where Chrome
is being sent. If the proxy stops answering, pages fail to load; the extension then checks
the proxy (when its connection drops, when Chrome reports a proxy error, when the popup is
opened), and **after 3 failed checks it switches itself off**, shows `!` on the icon and says
so in the popup, which also offers "Switch off" at the first failure.

Chrome reaches `127.0.0.1` and `localhost` without a proxy whatever is set; that is left
so, because the extension's own connection to the proxy goes there.

## What Chrome does not let it do

Shown in Compose before sending ("Chrome will not send this request exactly as written"),
and reported back after:

- **Never set by the draft:** `Cookie` (Chrome sends its own; that is the point), `Host`,
  `Content-Length`, `Connection`, `Keep-Alive`, `Transfer-Encoding`, `Upgrade`, `TE`,
  `Trailer`, `Expect`, every `Sec-*` (client hints and `Sec-Fetch-*` are Chrome's), every
  `Proxy-*`, `Access-Control-Request-*`.
- **Set by a session rule instead of `fetch`** (`declarativeNetRequest`, one rule for this
  URL and method and requests of no tab, removed when the request is over): `Origin`,
  `Referer`, `User-Agent`, `Accept-Encoding`, `Accept-Charset`, `Date`, `DNT`, `Via`.
- **Not choosable at all:** the HTTP version (Chrome negotiates; HTTP/3 where it can), the
  order and spelling of header lines, several lines of one name (joined with commas), and
  the headers Chrome adds itself. `CONNECT`, `TRACE`, `TRACK` are not sent; `GET` and
  `HEAD` carry no body. Bodies over 4 MiB are not sent, and at most 4 MiB of an answer is
  reported back.
- **The answer as the extension sees it** has no `Set-Cookie` and lower-case names. With
  the switch on, the proxy records the real exchange and Compose shows that instead.
- **Incognito:** the proxy setting is set in the `regular` scope, which incognito windows
  inherit; cookies are read from the regular profile's store only.

## Tests

`node --test extension/test/` (Node 20 or newer, no dependencies): the switch, the cookies,
the fetch, the connection and the manifest, against `testing/fake-chrome.mjs`.
`node extension/tools/make-icons.mjs` redraws the icons.

## Not verified

Nothing here has run in Chrome. What rests on the documentation alone, or goes beyond it:

- That the manifest's `content_security_policy` (`default-src 'none'`, `connect-src
  ws://127.0.0.1:* http: https:`) is accepted and lets the service worker connect and fetch.
- That a session rule with `tabIds: [-1]` matches the service worker's own `fetch`, and
  which of the "set by a rule" headers Chrome really lets a rule set (its documentation
  lists none that it refuses). The recorded exchange shows what really went out.
- That `chrome.cookies.getAll({partitionKey: {}})` returns partitioned cookies beside the
  others (the reference does not say; when Chrome refuses it, the reply says so).
- That reading `chrome.storage` before each reconnect keeps the worker alive while the proxy
  is down (API calls reset the idle timer since Chrome 110). If Chrome stops the worker
  anyway, it reconnects when Chrome next starts it: at browser start, when the popup is
  opened, on a proxy error. Adding the `alarms` permission would make that certain; it was
  left out because the permission list was fixed.

Documentation used: developer.chrome.com/docs/extensions/reference/api/proxy, …/api/types
(ChromeSetting), …/api/cookies, …/api/declarativeNetRequest, …/api/permissions,
…/api/action, …/reference/manifest/content-security-policy,
…/develop/concepts/service-workers/lifecycle, …/how-to/web-platform/websockets,
…/develop/concepts/network-requests, …/develop/concepts/storage-and-cookies, and MDN's
"Forbidden request header".
