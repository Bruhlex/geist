# Limits of this stage

- **An upgrade does not look like the browser.** For an upgrade (WebSocket) the proxy
  connects to the site itself, with its own TLS client and not the browser profile; the
  exchange's `upstream` says `plain:rustls` or `plain:tcp`. Its frames are recorded (see
  [WebSocket](websocket.md)); an upgrade to another protocol is copied unread (the note gives the byte
  counts).
- **HTTP/3 is read with limits** (see [HTTP/3](http3.md#http3)): its header order is normalised, it goes to
  sites over TCP as a stand-in profile or over QUIC without browser emulation. Clients behind an HTTP or SOCKS proxy do not
  use it anyway.
- **WireGuard capture has never met a real device**, and carries IPv4 only (see [Capturing a phone](wireguard.md)).
- **A client the upstream library cannot be made to look like is not mirrored**: the site
  sees a profile of its family, or no emulation, and the exchange says which (see [Which
  client the site sees](fingerprints.md#which-client-the-site-sees)).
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
