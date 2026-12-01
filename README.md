# Geist

An intercepting HTTP and HTTPS proxy, written in Rust, that records exactly what each client
sends and shows the site the client's own TLS and HTTP/2 fingerprint, not the proxy's.

Point a browser, `curl`, an app or a phone at it, and every exchange is written to a session
directory as plain files, readable by a person, a script or an agent. It has a desktop
window, a command line, and a read-only Data API. Like Charles, it lets you read, repeat,
compose, block, map, rewrite, hold and slow down traffic. Unlike Charles, it keeps what
tells one client from another:

- **The client's exact fingerprint is on record.** Each connection's TLS ClientHello byte
  for byte, taken apart, with JA3 and JA4; for HTTP/2 every frame, the SETTINGS in order,
  the priority and pseudo-header order, and the fingerprint in Akamai's form.
- **The site sees the client, not the proxy.** By default the connection to the site is
  built from the client's own ClientHello and HTTP/2 opening (a *mirrored* identity, through
  `wreq` on BoringSSL), rehearsed against a listener on loopback before it is called
  `mirrored`. When a client cannot be mirrored, the nearest browser profile or a plain
  client is used, and every exchange says which.
- **Header order and casing are the client's.** HTTP/1 heads are kept byte for byte and
  HTTP/2 is read at frame level, so `req_headers` is what was on the wire, pseudo-headers
  included.
- **HTTP/3.** QUIC is read from WireGuard devices and from a Chrome the proxy launches
  with a profile of its own; the QUIC ClientHello is recorded too (JA4 with `q`).
- **Phones without a proxy setting.** A phone joins as a WireGuard peer by scanning a QR
  code; all its TCP traffic, and its QUIC, arrives at the proxy. No privileges are needed
  on the computer: the endpoint and its TCP/IP stack run in user space.
- **Plain files and a Data API.** `index.jsonl`, `http/NNNNNN.txt`, lossless records in
  `raw/` and per-connection records in `tls/`; the same data over a local, read-only HTTP
  API whose shape follows [powhttp's Data API](https://powhttp.com/docs/data-api/overview).

![Traffic: the list of exchanges and, beside it, the Overview of one, with its identity, JA3, JA4 and HTTP/2 fingerprint](docs/images/traffic-overview.png)

![Compose: a request built from a recorded one, its header lines in the order they will be sent, and the answer beside it](docs/images/compose.png)

![A request held at a breakpoint, its head and body editable before it leaves; the rules bar below](docs/images/breakpoint.png)

*The pictures are the window's built-in demo scenes, with invented `example.*` data.*

## Features

| Area | What there is |
|---|---|
| Getting traffic in | HTTP proxy and SOCKS5 on loopback; `--lan` for the network; WireGuard peers (phones); a reverse proxy and port forwarding; the macOS system proxy; a Chrome extension that switches Chrome's proxy; a Chrome launched by the proxy for HTTP/3 |
| Choosing what is read | per host: `--focus` and `--passthrough` (pinned apps keep working, their tunnels are recorded with byte counts); `--allow` for clients from the network; an upstream HTTP or SOCKS5 proxy |
| Protocols | HTTP/1.1, HTTP/2 at frame level, HTTP/3 over QUIC version 1, WebSocket (every frame recorded, messages inflated on reading), TLS client certificates towards sites |
| What is recorded | both heads as ordered lists, bodies byte for byte, trailers, timings, notes on anything that was changed or could not be kept; per connection the ClientHello, what the proxy answered, the HTTP/2 or QUIC events, and on macOS the client's process |
| Identity towards sites | `mirror` (default), a fixed browser `profile`, or `plain`; the label on every exchange says what the site really saw |
| Changing traffic | Repeat (also many times, concurrently), Compose, block list, Map Local, Map Remote, Rewrite (header, URL, query, body, status), breakpoints on requests and responses, No Caching, Block Cookies, throttling with Chrome DevTools' presets, DNS spoofing |
| Reading | the window (sequence and structure views, viewers, filter, find, bookmarks and colours), `geist show`, `grep`, `attach`, the Data API, HAR export and import, cURL export |
| Keeping sessions | auto-save limits by count or size, a live mirror of the session into another directory |

**Compared with Charles.** The design took Charles' feature list as its target. Here: HTTP
and SOCKS proxying, SSL proxying per host, the root certificate with helpers for phones, an
upstream proxy, recording and sessions on disk, focus and exclude hosts, structure and
sequence views, filter and find, WebSocket, the system proxy, Repeat, Repeat Advanced,
Compose, Block List, Map Local, Map Remote, Rewrite, No Caching, Block Cookies,
Breakpoints, Throttling, DNS Spoofing, HAR import and export, Mirror, Auto Save, Reverse
Proxy, Port Forwarding, client certificates and access control. Charles' transparent proxy
is covered by WireGuard capture. Beyond Charles: the ClientHello, JA3 and JA4, HTTP/2 frames
and fingerprint, exact header order, the mirrored identity, HTTP/3, and the Data API. Not
here, and not planned: Protobuf, AMF and SOAP viewers, Validate, the web interface for
remote control, Publish Gist. Compose has no environments, variables, scripts or multipart
forms.

## Requirements and build

- **Rust 1.98** or newer (`rust-version` in `Cargo.toml`; edition 2024).
- **CMake and a C and C++ compiler with libclang**: BoringSSL is compiled from source and
  its bindings are generated. On macOS, Xcode's Command Line Tools and CMake.
- **macOS** is the platform Geist is developed and tested on. Only on macOS: trusting the
  CA in the keychain (`ca install`), the system proxy, and naming the process behind a
  client connection.

```
cargo build
```

The binaries are `target/debug/geist` (the proxy and the command line) and
`target/debug/geist-window` (the window; `geist window` starts it from beside `geist`). The
first build compiles BoringSSL and takes a few minutes. The examples below assume
`target/debug` is on your `PATH`.

## Quick start

Create the certificate authority and start the proxy:

```
geist ca init        # creates the CA in ~/Library/Application Support/geist/, prints where ca.pem is
geist run            # HTTP proxy on 127.0.0.1:9999, SOCKS5 on 127.0.0.1:8889; one line per exchange
```

Send something through it. `curl` takes the certificate by flag, so nothing has to be
trusted system-wide:

```
curl -x http://127.0.0.1:9999 --cacert "$HOME/Library/Application Support/geist/ca.pem" https://example.com/
```

Read what was recorded:

```
geist show latest            # the exchanges of the newest session
geist show latest 1          # one exchange as text
geist show latest --conns    # the client connections: JA4, HTTP/2 fingerprint, identity
geist grep latest 'example'  # exchanges whose text matches
geist window                 # the window, on the proxy that is running
```

For browsers and apps that use the macOS keychain, `geist ca install` trusts the CA there
(the system asks to confirm) and `geist ca uninstall` takes it out again. Read
[what trusting it means](docs/manual/certificate-authority.md) first. For other ways of
pointing clients at the proxy, phones included, see
[Pointing clients at the proxy](docs/manual/clients.md) and
[Capturing a phone](docs/manual/wireguard.md).

## Commands

| Command | |
|---|---|
| `run` | Start the proxy and record every exchange into a session directory |
| `status`, `stop`, `attach` | Ask a running proxy how it stands, stop it, follow its index as it is written |
| `record on\|off` | Switch recording off and on without stopping the proxy |
| `repeat`, `compose` | Have the running proxy send a recorded request again, or one of your making |
| `rules`, `breakpoint` | Block, Map Local, Map Remote, Rewrite, No Caching, Block Cookies, Throttle, DNS; breakpoints and what they hold |
| `show`, `grep`, `mark` | Read a session; bookmark, highlight or strike through exchanges |
| `export`, `import` | HAR 1.2 out and in; one request as a cURL command |
| `api` | Serve stored sessions over the Data API |
| `ca` | The certificate authority: `init`, `install`, `uninstall`, `export`, `serve` |
| `system-proxy` | Point the macOS network settings at a running proxy, or put them back |
| `bridge` | The Chrome extension's bridge: token, status, cookies, proxy switch |
| `wireguard` | Devices that join as WireGuard peers |
| `browser` | A Chrome with a profile of its own, through the proxy, HTTP/3 included |
| `window` | Open the window |

`geist <command> --help` describes each; the [manual](docs/manual/README.md) has the
details.

## Security and privacy

- **A session holds everything in clear text**: cookies, tokens, passwords, request and
  response bodies. So do HAR exports, the Compose history and the launched browser's
  profile. Session directories are created `0700` and their files `0600`. Do not commit
  them, do not share them, delete them when you are done.
- **Trusting the CA** means that whoever holds `ca.key` can impersonate any site to that
  client. The key is made on your machine, kept `0600`, and never printed or served.
  Install the CA only on machines and devices you use for this work, prefer per-tool flags
  such as `curl --cacert`, and `ca uninstall` when you are done.
- **The proxy listens on loopback** unless it is given `--lan` or an address on a network
  interface. It has no authentication: whoever can reach an open port can use this
  machine's network and is recorded here. `--allow` narrows the clients;
  `--wireguard` opens a UDP port to the network, answered only for devices whose keys the
  proxy made (a device's QR code is its private key). The Data API and the extension's
  bridge listen on loopback only; the Data API has no password and serves credentials to
  any program on the machine, so it is off unless asked for.
- **It is meant for your own machines and devices**, and for traffic you are entitled to
  read.

## Status

Version 0.1.0. It is tested by automated tests against servers on loopback; parts of it
have not met real clients yet:

- **WireGuard capture has never had a real device connected.** It is tested against a
  WireGuard peer and a TCP/IP stack inside the test process. The tunnel carries IPv4 only.
- **HTTP/3 has not met a real phone or a real browser.** It is tested with `quinn` and `h3`
  clients. HTTP/3 header order is recorded normalised, and requests go on to sites over
  TCP as the nearest profile, or over QUIC without browser emulation.
- **The launched browser has not been run with the proxy.** The tests start a fake browser.
  The recipe it uses was proven in a spike with Chromium 126 and Google Chrome 158 against a
  test server ([findings](docs/superpowers/findings/)).
- **The Chrome extension has been tested against a fake `chrome` object only**, never in a
  real browser.
- **Only macOS.** No Linux or Windows build has been made; the trust and system-proxy
  helpers and the process lookup are macOS only, and the iOS profile is unsigned.
- WebSocket upgrades leave through the proxy's own TLS client, not the mirrored identity.
  Clients the upstream library cannot imitate are shown as a profile of their family, or
  without emulation.

The full list is in [Limits of this stage](docs/manual/limits.md).

## Documentation

- [The manual](docs/manual/README.md): the reference, one page per topic.
- [`extension/README.md`](extension/README.md): loading and pairing the Chrome extension.
- [`docs/superpowers/`](docs/superpowers/): the design (`specs/`), the implementation plan
  of each stage (`plans/`) and the findings of the spikes (`findings/`).
