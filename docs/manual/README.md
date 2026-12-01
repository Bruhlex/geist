# Geist manual

A man-in-the-middle proxy for reading what other programs send: point a browser, `curl`
or an app at it, and every HTTP and HTTPS exchange is written to a session directory as
plain files that a person or an agent can read. Requests are forwarded to the site
through a browser-emulating TLS client (`wreq`) built from the client's own hello, so the
site sees the client's fingerprint rather than a proxy's (see
[Which client the site sees](fingerprints.md#which-client-the-site-sees)).

It also records **what each client is**: its TLS ClientHello byte for byte, JA3 and JA4,
and for HTTP/2 every frame and the fingerprint of its settings (see
[What the proxy knows about a client](fingerprints.md#what-the-proxy-knows-about-a-client)).

> **A session holds everything in clear text**: cookies, tokens, passwords, request and
> response bodies. Session directories are created `0700` and their files `0600`. Do not
> commit them, do not share them, delete them when you are done.

How to build it is in the [README](../../README.md#requirements-and-build). This manual is
the reference, one page per topic:

- [The certificate authority](certificate-authority.md): `ca init`, `install`, `export`,
  `serve`, and what trusting it means.
- [Running](running.md): `geist run` and its flags, and the commands that talk to a
  running proxy.
  - [Recording off and on](running.md#recording-off-and-on)
  - [Repeat and compose](running.md#repeat-and-compose)
  - [Opening it to the network](running.md#opening-it-to-the-network)
  - [Who may connect: `--allow`](running.md#who-may-connect---allow)
  - [A reverse proxy and port forwarding](running.md#a-reverse-proxy-and-port-forwarding)
  - [Timeouts and limits](running.md#timeouts-and-limits)
- [Changing traffic: the rules](rules.md): block, Map Local, Map Remote, Rewrite,
  [breakpoints](rules.md#breakpoints), No Caching, Block Cookies, Throttle,
  [DNS](rules.md#dns-names-that-lead-elsewhere); the rule file and the control socket.
- [The window](window.md): the Traffic and Compose tabs, keys, the menu.
  - [Devices](window.md#devices)
  - [Layout](window.md#layout)
  - [The rules bar](window.md#the-rules-bar)
  - [Breakpoints in the window](window.md#breakpoints-in-the-window)
  - [Compose](window.md#compose)
- [The Chrome extension](chrome-extension.md): the bridge, its pairing, and requests sent
  through Chrome.
- [Pointing clients at the proxy](clients.md)
  - [The system proxy](clients.md#the-system-proxy)
  - [Pointing a client at it](clients.md#pointing-a-client-at-it)
  - [Phones and other devices](clients.md#phones-and-other-devices)
- [Capturing a phone](wireguard.md): devices as WireGuard peers, by QR code.
  - [What the machine needs](wireguard.md#what-the-machine-needs)
  - [From the window](wireguard.md#from-the-window)
  - [The devices](wireguard.md#the-devices)
  - [What is recorded](wireguard.md#what-is-recorded)
  - [What will not work](wireguard.md#what-will-not-work)
- [HTTP/3 and the launched browser](http3.md)
  - [HTTP/3](http3.md#http3)
  - [A browser on this Mac over HTTP/3](http3.md#a-browser-on-this-mac-over-http3)
- [The session](session.md): the files of a session, and `show`, `grep`.
  - [Keeping sessions: auto-save limits and a mirror](session.md#keeping-sessions-auto-save-limits-and-a-mirror)
  - [HAR and cURL](session.md#har-and-curl)
  - [Marks](session.md#marks)
- [Fingerprints and identity](fingerprints.md)
  - [What the proxy knows about a client](fingerprints.md#what-the-proxy-knows-about-a-client)
    (with [timings](fingerprints.md#timings))
  - [The ALPN probe](fingerprints.md#the-alpn-probe)
  - [Which client the site sees](fingerprints.md#which-client-the-site-sees)
- [WebSocket](websocket.md)
- [The Data API](data-api.md)
- [What the record does and does not promise](record.md)
- [Client certificates](client-certificates.md)
- [Limits of this stage](limits.md)

The Chrome extension has its own page, [`extension/README.md`](../../extension/README.md).
The design, the plans of each stage and the findings of the spikes are in
[`docs/superpowers/`](../superpowers/).
