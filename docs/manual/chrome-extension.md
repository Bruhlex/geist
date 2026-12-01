# The Chrome extension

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
