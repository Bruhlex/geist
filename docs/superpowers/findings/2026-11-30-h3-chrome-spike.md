# Finding: launched Chromium and HTTP/3 to a local quinn + h3 server (stage 6, Task 1 spike)

Date: 2026-11-30. Throwaway spike, not production code.

## Result in one paragraph

**It works, with one catch.** On this Mac, a Chromium started with its own profile, a
resolver rule that maps every host to `127.0.0.1:8443`, and an SPKI pin for our certificate
sends both TCP and QUIC to our local listeners. It completes a QUIC handshake with a
`quinn` server and speaks HTTP/3 to `h3`. The catch: Chromium accepts a non-public root
for **QUIC** only for hosts named in `--origin-to-force-quic-on`. That flag takes either a
list of exact hosts or `*` (every https origin, forced). So the pin alone is enough for
TCP, but not for QUIC reached through `Alt-Svc`. Ways that work:
(a) `--origin-to-force-quic-on=*`: every https origin over QUIC, no TCP fallback.
(b) `--origin-to-force-quic-on=<host>:443,...`: listed hosts forced onto QUIC.
(c) `--origin-to-force-quic-on=<host>:1,...`: listed hosts allowed; an unused port means
nothing is forced, and the normal `Alt-Svc` upgrade then works for those hosts.

One SPKI pin can cover every host: the CA's SPKI, with the CA certificate sent in the
chain (tested). One leaf key shared by all leaves should also work; that follows from the
code but was not tested on its own. The flags do not change the TLS
ClientHello, the QUIC ClientHello or transport parameters, the HTTP/2 SETTINGS, or the
request headers.

## Environment

- macOS 27.0.1 (build 26A434), user `uid=501` (admin group, not root). The application
  firewall is off (`socketfilterfw --getglobalstate`: State = 0). No system proxy
  (`scutil --proxy`).
- `/Applications/Chromium.app`, **Chromium 126.0.6431.0**, a 2024 build: older than any
  current Chrome (Chromium main is at 160.0.8195.0 today). The user's Google Chrome was not
  started, read or touched.
- Spike: standalone cargo project in this directory. Rust 1.99.1, debug build,
  `CARGO_INCREMENTAL=0`. Crates (from `Cargo.lock`): quinn 0.11.12, quinn-proto 0.11.19,
  quinn-udp 0.5.16, h3 0.0.8, h3-quinn 0.0.10, rustls 0.23.46 (`ring`, no aws-lc in the
  tree), tokio-rustls 0.26.6, rcgen 0.14.10, h2 0.4.21, ring 0.17.14, tokio 1.54.1, and
  `geist-fingerprint` as a read-only path dependency for ClientHello parsing, JA3,
  JA4 and Akamai.

### What the spike program does (`src/main.rs`, `src/quic_initial.rs`)

`h3spike run --logdir DIR [--alt-svc V] [--chain leaf|full] [--proxy ADDR] [--seconds N] -- <chromium args>`

- **Certificates.** Each run makes a fresh throwaway CA plus leaves (rcgen, ECDSA P-256).
  `h3test.example`, `h3test2.example` and `h3test3.example` each get their own key; every
  other SNI shares one key. A leaf is made on demand for each SNI. `--chain full` also
  sends the CA certificate in the chain. Pins (base64 SHA-256 of the SPKI) are written to
  `pins.txt` and substituted for `{PIN_CA}`, `{PIN_LEAF}`, `{PIN_LEAF2}`, … in the
  Chromium arguments. They were cross-checked with
  `openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64`
  (identical). No private key was ever written to disk.
- **TCP `127.0.0.1:8443`.** Peeks the raw ClientHello and computes JA4/JA3 with the
  Geist fingerprint crate. Saves it as `tcp-hello-NNNN.hex`. Then does TLS (rustls, ALPN
  `h2`, `http/1.1`) and serves HTTP/2 (`h2` crate) or HTTP/1.1. Logs the SNI, the ALPN,
  every request with its headers, and the HTTP/2 SETTINGS / WINDOW_UPDATE / pseudo-header
  order. It can add an `Alt-Svc` header.
- **UDP `127.0.0.1:8443`.** A `quinn` endpoint (rustls, ALPN `h3`) serving `h3`. Its
  socket is wrapped in a tap (`quinn::AsyncUdpSocket`) that sees every datagram before
  quinn does. For each one the tap derives the QUIC v1 Initial keys from the DCID,
  removes header protection, decrypts, and puts the CRYPTO frames back together into the
  raw ClientHello (`quic-hello-NNNN.hex`). It logs the JA4 (with `q`) and the transport
  parameters. It also logs the handshake result, including Chromium's CONNECTION_CLOSE
  reason, and every HTTP/3 request with its headers.
- **The page.** It reports `nextHopProtocol`, `navigator.webdriver`, the user agent and
  `outerHeight - innerHeight` back to the server. It fetches `/ping` four times and
  reloads itself twice.
- **Launcher.** Starts `/Applications/Chromium.app/Contents/MacOS/Chromium` directly. It
  refuses to start unless `--user-data-dir` is inside this scratch dir and
  `--host-resolver-rules=` begins with `MAP * 127.0.0.1`. After N seconds it sends
  `SIGTERM` to the main PID, waits for it, then polls `pgrep -fl -- <profile dir>` for
  leftover helpers (and would `SIGKILL` them; it never had to).
- **Scripts.** `run_exp.sh` runs one experiment. `flags.zsh` holds the flag sets.
  `summ.py`, `compare.py` and `netlog.py` summarise the logs. All evidence is in
  `logs/<experiment>/`: `events.jsonl`, `chromium.log`, `netlog.json`, `command.txt`,
  `pins.txt`, the hello hex dumps and the certificates.

Flag sets used (from `flags.zsh`):

```
RULE_PORT: --host-resolver-rules=MAP * 127.0.0.1:8443
MOCK:      --use-mock-keychain            (always: keeps Chromium out of the login keychain)
QUIET:     --no-first-run --no-default-browser-check
           --disable-background-networking --disable-component-update --disable-sync --disable-default-apps
           --metrics-recording-only --disable-domain-reliability --disable-client-side-phishing-detection
           --disable-breakpad --no-pings --disable-search-engine-choice-screen
           --disable-component-extensions-with-background-pages
           --disable-features=Translate,OptimizationHints,MediaRouter,DialMediaRouteProvider,InterestFeedContentSuggestions,CertificateTransparencyComponentUpdater,AutofillServerCommunication,PrivacySandboxSettings4
           --window-size=1000,700 --window-position=40,40
NOPROXY:   --no-proxy-server
NETLOG:    --log-net-log=<logdir>/netlog.json --net-log-capture-mode=Default
```

QUIET is the current set from GoogleChrome/chrome-launcher `src/flags.ts` and
`docs/chrome-flags-for-tools.md`, plus a few from Puppeteer's `ChromeLauncher.ts`.

Experiments (each one launch, 8–25 s):

| run | extra flags / server options | outcome |
|---|---|---|
| e1_force_leaf | QUIET NOPROXY NETLOG `--ignore-certificate-errors-spki-list={PIN_LEAF}` `--origin-to-force-quic-on=h3test.example:443` | QUIC + HTTP/3, 31 requests |
| e1b_force_leaf_testtype | e1 + `--test-type` | same; infobars gone |
| e2_altsvc_leaf | QUIET NOPROXY NETLOG `--test-type` `--ignore-certificate-errors-spki-list={PIN_LEAF}`; server sends `Alt-Svc: h3=":443"; ma=86400` | QUIC tried once, **refused by Chromium**; stays on HTTP/2 |
| e3_altsvc_leaf_allowhost | e2 + `--origin-to-force-quic-on=h3test.example:1` | first page over HTTP/2, then QUIC + HTTP/3 |
| e4_capin_leafonly_chain | `--ignore-certificate-errors-spki-list={PIN_CA}`, chain = leaf only, force h3test.example:443 | TCP and QUIC both refused |
| e5_capin_full_chain | `--ignore-certificate-errors-spki-list={PIN_CA}`, `--chain full`, force h3test.example:443,h3test2.example:443 | QUIC to both forced hosts, TCP/HTTP/2 to h3test3.example |
| e6_multi_pins | `--ignore-certificate-errors-spki-list={PIN_BOGUS},{PIN_LEAF2},{PIN_LEAF}`, force all three test hosts | h3test + h3test2 work; h3test3 (not pinned) refused |
| e7_minimal | only RULE_PORT MOCK + URL | baseline hellos (TLS fails: no pin) |
| e7b_minimal_forcequic | e7 + `--origin-to-force-quic-on=h3test.example:443` | baseline QUIC hello |
| e7c_minimal_pin | e7 + `--ignore-certificate-errors-spki-list={PIN_LEAF}` | baseline HTTP/2 fingerprint and headers |
| e8_proxy_server | `--host-resolver-rules=MAP * 127.0.0.1:8443, EXCLUDE 127.0.0.1` `--proxy-server=http://127.0.0.1:8899` + pin + force + Alt-Svc | all via CONNECT; **zero UDP** |
| e8b_proxy_no_exclude | `--proxy-server=http://127.0.0.1:8899` with plain `MAP * 127.0.0.1:8443` | the proxy address itself is remapped to 8443 |
| e9_force_star_capin | `--origin-to-force-quic-on=*`, CA pin, `--chain full` | every https origin over QUIC, no TCP |

Every Chromium command line, as passed, is in `logs/<run>/command.txt`.

---

## 1. Can an unprivileged user bind TCP and UDP 443 on 127.0.0.1? — **No.** Which mapping works? — **`MAP * 127.0.0.1:8443`: the port is carried, and it carries over to QUIC.**

Ran `python3 -I logs/q1_bind.py` (and a second inline check), as uid 501:

```
TCP 127.0.0.1:443 bind FAILED: errno=13 Permission denied
UDP 127.0.0.1:443 bind FAILED: errno=13 Permission denied
TCP 127.0.0.2:443 bind FAILED: errno=49 Can't assign requested address   (only 127.0.0.1 is on lo0)
UDP 127.0.0.2:443 bind FAILED: errno=49 Can't assign requested address
TCP 0.0.0.0:443 bind OK
UDP 0.0.0.0:443 bind OK
TCP ::1:443 bind FAILED: errno=13 Permission denied
UDP ::1:443 bind FAILED: errno=13 Permission denied
TCP [::]:443 bind OK
UDP [::]:443 bind OK
TCP 127.0.0.1:8443 bind OK
UDP 127.0.0.1:8443 bind OK
```

macOS lets a normal user bind ports below 1024 only on the wildcard address, never on a
specific one. Binding `0.0.0.0:443` / `[::]:443` would work, but it puts the listener on
the LAN, and the firewall is off on this Mac. Not recommended, and not run with a browser.
`127.0.0.2` would also need an `ifconfig lo0 alias`, which is a system change. Not done.

**Port in the resolver rule.** Chromium's own docs say it is accepted:
- `net/dns/mapped_host_resolver.h` (M126):
  `"MAP" <hostname_pattern> <replacement_host> [":" <replacement_port>]`
- `net/base/host_mapping_rules.cc` `RewriteHost`: the pattern is matched against the host,
  then against `host:port`; on a match `host_port->set_host(replacement)` and
  `if (map_rule.replacement_port != -1) host_port->set_port(...)`.
- `MappedHostResolver::CreateRequest` runs every resolution through `RewriteUrl`. TCP
  connect jobs and QUIC session jobs both resolve through it.

Tried in every run. The net-log shows the QUIC job resolving the rewritten endpoint, and
UDP leaving for port 8443 (`logs/e2_altsvc_leaf/netlog.json`, via `netlog.py`):

```
QUIC_SESSION_POOL_DIRECT_JOB +QUIC_SESSION_POOL_JOB {"host": "h3test.example", "port": 443, "proxy_chain": "[direct://]"}
QUIC_SESSION_POOL_DIRECT_JOB +HOST_RESOLVER_MANAGER_REQUEST {"host": "https://127.0.0.1:8443", ...}
UDP_CONNECT {"address": "127.0.0.1:8443"}   (the only UDP socket that sent data: 71 UDP_BYTES_SENT in e1)
```

Both TCP and QUIC arrived on 8443 (server logs below). Port 80 is remapped too: the
plain-HTTP captive-portal probe `GET /generate_204 Host: www.gstatic.com` reached the TLS
port in e4/e7 (`tcp_not_tls`).

## 2. Does Chromium send both TCP and QUIC for an invented host name to the local listeners? — **Yes.**

The listeners logged every connection with SNI and ALPN. TCP (e2):
`TCP hello conn=1 sni=h3test.example alpn=['h2','http/1.1'] ja4=t13d1516h2_8daaf6152771_02713d6af862`
then `TCP TLS ok conn=1 sni=h3test.example alpn=h2`. QUIC (e1):
`first UDP datagram from 127.0.0.1:64140 len=1250 version=00000001` and
`QUIC Initial hello ... sni=h3test.example alpn=['h3'] ja4=q13d0311h3_55b375c5d22e_5a1f323ef56d packets=2 sizes=[1250, 1250]`.

**Did anything leave the machine?** No evidence of it. Every `HOST_RESOLVER_MANAGER_REQUEST`
in all nine net-logs is for the rewritten `https://127.0.0.1:8443` (or the excluded proxy
`127.0.0.1:8899` in e8). Every TCP connect went to `127.0.0.1:8443` or `:8899`. The only
non-loopback "connects" are `UDP_CONNECT [2001:4860:4860::8888]:443`, 6–12 per run, plus
`UDP_CONNECT 127.0.0.1:443`. These are connect-only probes the resolver and network-quality
estimator use to learn the local address: each socket shows
`SOCKET_ALIVE, UDP_CONNECT, UDP_LOCAL_ADDRESS` and **0 `UDP_BYTES_SENT`**, and a UDP
`connect()` sends no packet. I did not packet-capture (that needs root), so this rests on
the net-log.

**Background traffic that still happens with QUIET** (it all landed on our listener):
`accounts.google.com` (`POST /ListAccounts?gpsia=1&source=ChromiumBrowser&json=standard`,
3–4 times in a 15 s run) and two preconnects to `www.google.com`. Without QUIET (e7) there was
also `optimizationguide-pa.googleapis.com`, and after a certificate error the
`www.gstatic.com/generate_204` probe. When our certificate is accepted (CA pin + full
chain, e5/e9), these background requests are served by our server. A real proxy would
forward them upstream unless it drops them. There is no flag I know of for the
`ListAccounts` call; not pursued.

## 3. Does Chromium complete a QUIC handshake with our leaf and speak HTTP/3? — **Yes with `--origin-to-force-quic-on`. With only `Alt-Svc`: no, unless the host is also named in `--origin-to-force-quic-on`.**

**(a) Forced: `--origin-to-force-quic-on=h3test.example:443` + `--ignore-certificate-errors-spki-list={PIN_LEAF}` (e1). Works.**
Server log (e1, `summ.py`):

```
  1793 first UDP datagram from 127.0.0.1:64140 len=1250 version=00000001
  1795 QUIC Initial hello from=127.0.0.1:64140 sni=h3test.example alpn=['h3'] ja4=q13d0311h3_55b375c5d22e_5a1f323ef56d packets=2 sizes=[1250, 1250]
  1802 quic_handshake_ok {"qconn": 1, "peer": "127.0.0.1:64140", "sni": "h3test.example", "alpn": "h3"}
  1803 HTTP/3 GET https://h3test.example/
  1901 report(nav) over HTTP/3: page proto=h3 chrome_h=192 webdriver=False reloads=None
  ...
  9930 HTTP/3 GET https://h3test.example/
request counts: HTTP/3 /: 3, /report: 15, /favicon.ico: 1, /ping: 12   (no TCP for h3test.example at all)
```

The first HTTP/3 request with its headers, as `h3` hands them over:

```
GET https://h3test.example/
  sec-ch-ua: "Not/A)Brand";v="8", "Chromium";v="126"
  sec-ch-ua-mobile: ?0
  sec-ch-ua-platform: "macOS"
  upgrade-insecure-requests: 1
  user-agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36
  accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
  sec-fetch-site: none / sec-fetch-mode: navigate / sec-fetch-user: ?1 / sec-fetch-dest: document
  accept-encoding: gzip, deflate, br, zstd
  accept-language: en-US,en;q=0.9
  priority: u=0, i
```

**(b) Only `Alt-Svc: h3=":443"; ma=86400` from the HTTP/2 side, pin set, no force flag (e2). Does not work.**
Chromium picks up the Alt-Svc and tries QUIC at once. It completes the cryptographic
exchange, then aborts the handshake itself, marks the alternative service broken, and
stays on HTTP/2:

```
server:  1350 HTTP/2 GET https://h3test.example/
         1426 QUIC Initial hello ... sni=h3test.example alpn=['h3']
         1428 quic_handshake_failed: ConnectionClosed(ConnectionClose { error_code: Code::crypto(2e), frame_type: Some(CRYPTO),
              reason: b"199:TLS handshake failure (ENCRYPTION_HANDSHAKE) 46: certificate unknown" })
         5436 HTTP/2 GET https://h3test.example/ ... 9459 HTTP/2 GET ...  (every request stays on HTTP/2)
net-log: HTTP_STREAM_JOB_CONTROLLER_ALT_SVC_FOUND {"alt_svc": "quic h3test.example:443, ...", "is_broken": false}
         QUIC_SESSION_CONNECTION_CLOSE_FRAME_SENT {"details": "TLS handshake failure (ENCRYPTION_HANDSHAKE) 46: certificate unknown", "quic_error": 199}
         HTTP_STREAM_JOB_CONTROLLER_ALT_SVC_FOUND {..., "is_broken": true}     (every later request)
```

Over TCP, in the same run, the same pin and certificate were accepted. The reason is in
Chromium's source (M126, unchanged on main 160.0.8195.0):
- `services/network/ignore_errors_cert_verifier.cc`: when a pinned SPKI matches,
  `verify_result->Reset()`. That leaves `is_issued_by_known_root = false`
  (`net/cert/cert_verify_result.cc`).
- `net/quic/crypto/proof_verifier_chromium.cc` `DoVerifyCertComplete`:
  `if (result == OK && !...is_issued_by_known_root && !ShouldAllowUnknownRootForHost(hostname_)) result = ERR_QUIC_CERT_ROOT_NOT_KNOWN;`
- `ShouldAllowUnknownRootForHost`: true if the set contains `""` or the host name. The set
  is built in `quic_session_pool.cc` from the **hosts** of `origins_to_force_quic_on`
  (M126 `HostsFromOrigins`, main `HostsFromSchemeHostPorts`). `*` adds `""` (M126 inserts
  `HostPortPair()`; main sets `force_quic_everywhere` and inserts `""`).

The exact net error (−380, `ERR_QUIC_CERT_ROOT_NOT_KNOWN`) does not appear in a
release-build net-log or log; the verifier logs it with `DLOG`. The attribution rests on
the source plus the controlled test (c), where the only change is the host being on that
list.

**(c) `Alt-Svc` + pin + `--origin-to-force-quic-on=h3test.example:1` (e3). Works, as an ordinary Alt-Svc upgrade.**
The force entry is for port 1, which nothing uses, so nothing is forced. The host still
lands on the unknown-root allow-list, because the list keeps only host names:

```
  1559 TCP hello conn=1 sni=h3test.example ... 1564 TCP TLS ok conn=1 sni=h3test.example alpn=h2
  1567 HTTP/2 GET https://h3test.example/                         (first navigation: HTTP/2, Alt-Svc received)
  1575 QUIC Initial hello from=127.0.0.1:51359 sni=h3test.example alpn=['h3']
  1580 quic_handshake_ok {"qconn": 1, "sni": "h3test.example", "alpn": "h3"}
  1663 HTTP/3 GET https://h3test.example/favicon.ico              (from here on HTTP/3)
  5670 HTTP/3 GET https://h3test.example/                         (reload: page proto=h3)
request counts: HTTP/2 /: 1; HTTP/3 /: 2, /report: 15, /ping: 12, /favicon.ico: 1
```

**(d) `--origin-to-force-quic-on=*` + CA pin + CA in chain (e9). Works for every host.**
`h3test.example`, `h3test3.example` and Chromium's own `accounts.google.com` and
`www.google.com` all came over QUIC and HTTP/3. Not a single TCP ClientHello arrived.

Other properties of forcing, seen in the runs and confirmed in `http_stream_factory_job.cc`
`ShouldForceQuic`:
- A forced origin has **no TCP fallback**. In e6, `h3test3.example` (forced, not pinned)
  failed QUIC and never tried TCP.
- WebSockets are never forced (`if (is_websocket) return false`).
- Only `https` is forced.
- Nothing is forced when a non-QUIC proxy is in use.

## 4. Does a CA pin work instead of the leaf pin? — **Yes, if the server sends the CA certificate in the chain. No if it sends only the leaf.** Several pins? — **Yes.**

`IgnoreErrorsCertVerifier::Verify` hashes the SPKI of the leaf and of each
`intermediate_buffers()` entry, meaning the certificates the server sent. It never hashes
a root it does not have. So:

- **e4: CA pin, chain = leaf only.** Both refused:
  `TCP TLS FAILED conn=1 sni=h3test3.example: received fatal alert: CertificateUnknown`, and
  `quic_handshake_failed ... 46: certificate unknown` for the forced `h3test.example`
  (three attempts).
- **e5: CA pin, chain = leaf + CA (`--chain full`).** All accepted:
  `quic_handshake_ok sni=h3test.example`, `quic_handshake_ok sni=h3test2.example`,
  `TCP TLS ok conn=1 sni=h3test3.example alpn=h2`. Then `HTTP/3 GET https://h3test.example/`,
  `HTTP/3 GET https://h3test2.example/` and `HTTP/2 GET https://h3test3.example/`. Leaves
  for all three hosts and for `accounts.google.com` / `www.google.com` were made on the
  fly, and one pin covered all of them.
- **e6: `--ignore-certificate-errors-spki-list={PIN_BOGUS},{PIN_LEAF2},{PIN_LEAF}`** (comma
  separated; the code splits on `,` and trims whitespace). `h3test.example` and
  `h3test2.example` completed QUIC and HTTP/3. `h3test3.example`, whose key was not in the
  list, was refused (`46: certificate unknown`). That is the control.

The CA pin only answers "is this certificate ours". On QUIC the host must still be on the
unknown-root allow-list (question 3). A single **leaf** pin would also cover every host if
all leaves share one key pair, because the pin is on the key, not the certificate. Not
tested separately: the shared "other" key was used that way in e5/e9 only together with
the CA pin.

## 5. Do the flags change what a site sees? — **No change observed** in TLS over TCP, QUIC ClientHello, QUIC transport parameters, HTTP/2 SETTINGS or request headers.

All hellos from 12 runs were compared (`compare.py`, output in `logs/compare.txt`).
GREASE values, the per-connection random extension order, the random GREASE transport
parameter and the GREASE version inside `version_information` were normalised away.

- **TCP.** 70 ClientHellos from 11 runs, from the minimal launch (e7: only `--user-data-dir`, the
  resolver rule, `--use-mock-keychain`) to the full flag sets with pins, force,
  `--test-type`, `--proxy-server`. **Exactly one normalised form:**
  `ja4=t13d1516h2_8daaf6152771_02713d6af862`.
  Cipher suites `1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035`.
  Extensions (sorted)
  `0000,0005,000a,000b,000d,0010,0012,0017,001b,0023,002b,002d,0033,4469,fe0d,ff01`.
  Groups `6399(X25519Kyber768Draft00),001d,0017,0018`, key shares `6399,001d`.
  Sigalgs `0403,0804,0401,0503,0805,0501,0806,0601`. ALPN `h2,http/1.1`. ALPS `0x4469`
  with `h2`. Certificate compression `2` (brotli). Versions `0304,0303`. The length varies
  (1719–1820 bytes) through GREASE ECH (`fe0d`) and the key-share sizes. The wire order of
  extensions differs in every hello; that is Chromium's extension permutation.
- **QUIC.** 20 Initial ClientHellos from 9 runs (e1–e7b, e9). **Exactly one normalised form:**
  `ja4=q13d0311h3_55b375c5d22e_5a1f323ef56d`. Ciphers `1301,1302,1303`. Extensions
  `0000,000a,000d,0010,001b,002b,002d,0033,0039,4469,fe0d`. ALPN `h3`, ALPS `0x4469`
  with `h3`. Sigalgs add `0201`. Transport parameters:
  ```
  max_idle_timeout 30000; max_udp_payload_size 1472; initial_max_data 15728640;
  initial_max_stream_data_bidi_local/bidi_remote/uni 6291456; initial_max_streams_bidi 100;
  initial_max_streams_uni 103; initial_source_connection_id (empty: Chromium uses a zero-length SCID);
  max_datagram_frame_size 65536; google_connection_options (0x4752) 00000001;
  version_information (draft id 0xff73db) chosen=00000001 others={00000001, GREASE}; one GREASE parameter
  ```
  It is identical with and without the pin, force, quiet flags and `--test-type`. The
  QUIC hello of the minimal launch was captured with only `--origin-to-force-quic-on`
  added (e7b), because without that flag or an accepted `Alt-Svc` Chromium sends no QUIC
  at all.
- **HTTP/2.** Akamai fingerprint, e7c (minimal + pin) against e2 (QUIET + `--test-type` +
  pin) and e8 (with `--proxy-server`): `1:65536;2:0;4:6291456;6:262144;<GREASE>|15663105|1:1:0:256|m,a,s,p`.
  It is identical apart from one GREASE setting whose id (0x1afa, 0xeada, 0x1a2a: form
  0x?a?a) and value are random per connection. The Geist `akamai()` string includes that
  setting verbatim, so it is not stable across connections. That is worth knowing for the
  existing window.
- **Request headers and the page's view.** Same header names, order and values in all
  runs. The page saw `navigator.webdriver = false` in every run, and the same UA and
  `sec-ch-ua` (`Chromium";v="126"`).

Not compared, because it was not allowed: the user's Google Chrome. So this says only
that the flags do not change this Chromium. It says nothing about how Chromium 126
compares with the user's current Chrome, which certainly differs: current Chrome sends
X25519MLKEM768 `0x11ec`, not `0x6399`, and the new ALPS codepoint `0x44cd`.

**Useful for Task 2.** Chromium's Initial is the hard case. The ClientHello (1695–1820
bytes) is split over **two** Initial packets in two 1250-byte datagrams, with the CRYPTO
frames deliberately out of order and PING / PADDING mixed in. e1's frame list:
`CRYPTO(0,1211) CRYPTO(1665,28) CRYPTO(1693,11) CRYPTO(1327,188) CRYPTO(1515,63) PING PADDING(212) CRYPTO(1632,33) PADDING(408) | CRYPTO(1266,61) CRYPTO(1578,54) PING PADDING(66) CRYPTO(1211,55) PADDING(1)`.
The spike's decoder in `src/quic_initial.rs` (ring HKDF, AES-128-GCM, header protection)
rebuilt every one of the 20 hellos, so they parsed and the AEAD tags verified. quinn
accepted Chromium without Retry (`validated: false`), and the zero-length client SCID
worked.

## 6. Other things that matter for "launch a browser through the proxy"

**`--proxy-server` disables QUIC. Confirmed.** e8: `--proxy-server=http://127.0.0.1:8899`
plus `--origin-to-force-quic-on=h3test.example:443`, the pin and a server-sent `Alt-Svc`.
Everything went through `CONNECT` (`CONNECT h3test.example:443` ×1,
`CONNECT accounts.google.com:443` ×4, `CONNECT www.google.com:443` ×2), page and pings
over HTTP/2. **0 UDP datagrams** reached the QUIC listener. The net-log has no
`QUIC_SESSION_POOL_JOB`, no `QUIC_SESSION`, no `UDP_BYTES_SENT`, and no Alt-Svc lookup;
`PROXY_RESOLUTION_SERVICE_RESOLVED_PROXY_LIST {"proxy_info": "PROXY 127.0.0.1:8899"}`.
The same holds for a system proxy (macOS proxy settings feed the same `ProxyInfo`; not
tested, since that would change system settings). **So a launched browser must get
`--no-proxy-server`**, or a system proxy pointing at geist would switch its QUIC
off.

**`MAP *` also rewrites the proxy's own address.** In e8b,
`--proxy-server=http://127.0.0.1:8899` with plain `MAP * 127.0.0.1:8443` sent every
`CONNECT ...` to 8443 (15 × `tcp_not_tls: 'CONNECT h3test.example:443 HTTP/1.1...'`).
`MAP * 127.0.0.1:8443, EXCLUDE 127.0.0.1` fixed it (e8).

**Warning bar.**
- Source (M126 `chrome/browser/ui/startup/bad_flags_prompt.cc`, same on main): `kBadFlags`
  begins with `network::switches::kHostResolverRules` and contains
  `kIgnoreCertificateErrorsSPKIList`. Only the first match is shown, so the bar would read
  "You are using an unsupported command-line flag: --host-resolver-rules=MAP * 127.0.0.1:8443.
  Stability and security will suffer."
- `infobar_utils.cc` `AddInfoBarsIfNecessary` skips the bad-flags bar, and Chromium's
  "Google API keys are missing" bar, when `--test-type` is present
  (`if (!startup_command_line.HasSwitch(switches::kTestType) && !IsAutomationEnabled())`).
  The bar can otherwise only be turned off by the enterprise policy
  `CommandLineFlagSecurityWarningsEnabled`.
- Measured from the page with the same `--window-size=1000,700`:
  `outerHeight - innerHeight` = **192 px without `--test-type`** (e1, e7c) and **87 px
  with it** (e1b, e2–e6, e8). That is 105 px of infobars: in Chromium the bad-flags bar
  plus the API-keys bar. Google Chrome has no API-keys bar.
- I did not take a screenshot (it would need screen-recording permission), so the wording
  comes from the source, not from the screen.
- `--test-type` changed none of the fingerprints above and did not set
  `navigator.webdriver`. It is a testing switch read in other places too, which I did not
  audit.

**Quitting cleanly.** `kill -TERM <main pid>` works.
- The main process exited with **status 0 within 50–163 ms** in all 13 launches.
- `pgrep -fl -- <profile dir>` found **0 leftover processes** at the first check (69–184
  ms after SIGTERM).
- `Default/Preferences` showed `profile.exit_type = "Normal"` each time, so there is no
  "restore pages" bubble.
- The net-log JSON was always closed properly: an orderly shutdown.
- Each launch had 6–8 processes: main, GPU, two utility (network, storage) and renderers.
  Every helper carries `--user-data-dir=<profile>` in its argv, so the profile path tells
  ours apart from a user's own Chromium. No `chrome_crashpad_handler` was started.
- `osascript quit` was not needed.

**Keychain.** `--use-mock-keychain` keeps Chromium from creating or reading a "Chromium Safe
Storage" item. Chromium 126 still logged
`unexportable_key_mac.mm: Unexportable keys unavailable because keychain-access-group entitlement missing`:
a failed capability probe, with no keychain item created.

**`--ignore-certificate-errors-spki-list` needs `--user-data-dir`.** The browser passes it
to the network service only if `CanAcceptUntrustedExchangesIfNeeded()` (comment: "We
require --user-data-dir flag too so that no dangerous changes are made in the user's
regular profile"). Not tested without it, because every launch had to carry the scratch
profile.

---

## Recommendation for Task 6

Mechanism: **a Chromium/Chrome launched by the proxy with its own profile, a resolver rule
to the proxy's loopback listeners, one SPKI pin, and `--origin-to-force-quic-on` for the
QUIC allow-list.** Question 3 succeeded, so Task 6 can be built. The network extension is
not needed for this.

Flags (with the CA pin, one launch covers every host over TCP; for QUIC, see the force
flag below):

```
<chrome binary>
  --user-data-dir=<config dir>/browser-profile
  --host-resolver-rules="MAP * 127.0.0.1:<P>"      (optionally ", EXCLUDE localhost, EXCLUDE 127.0.0.1"
                                                   so local dev servers stay reachable directly)
  --ignore-certificate-errors-spki-list=<base64 SHA-256 of the proxy CA's SPKI>
  --origin-to-force-quic-on=<see below>
  --no-proxy-server
  --test-type
  --use-mock-keychain
  --no-first-run --no-default-browser-check
  --disable-background-networking --disable-component-update --disable-sync --disable-default-apps
  --metrics-recording-only --disable-domain-reliability --disable-client-side-phishing-detection
  --disable-breakpad --no-pings --disable-search-engine-choice-screen
  --disable-component-extensions-with-background-pages
  --disable-features=Translate,OptimizationHints,MediaRouter,DialMediaRouteProvider,InterestFeedContentSuggestions,CertificateTransparencyComponentUpdater,AutofillServerCommunication,PrivacySandboxSettings4
  [start URL]
```

- **Certificates.** The proxy **must send its CA certificate in the chain after the
  leaf** for the CA pin to match. Alternatively, it gives all leaves one key pair and pins
  that key. The pin can be computed from the stored CA at launch; nothing is installed in
  the keychain.
- **`--origin-to-force-quic-on`.** Two proven modes; the trade-off is for the user to choose:
  - `*`: every https origin goes to the proxy over QUIC and HTTP/3, from the first request,
    and nothing is ever sent over TCP/TLS to an https origin. Simplest, no host list.
    But it overrides Chrome's own protocol choice (HTTP/3 even to sites that only speak
    HTTP/2), and a forced origin has no TCP fallback: if the proxy's QUIC side fails for a
    host, that page fails. The proxy then carries every request upstream the way stage 6
    plans (`--h3-upstream h2` by default).
  - `host1:1,host2:1,…` (an unused port): nothing is forced, so Chrome behaves as it does
    in reality. TCP and HTTP/2 come first, and the proxy passes the site's real `Alt-Svc`
    through. Chrome upgrades to HTTP/3 only for sites that really advertise it, and only
    for the listed hosts. Other hosts stay on TCP: their QUIC would be refused with
    `ERR_QUIC_CERT_ROOT_NOT_KNOWN` and the alternative service marked broken. This needs
    the host list at launch, and a change means a restart. Because the resolver rule
    replaces DNS, Chrome never sees HTTPS/SVCB records. So its first visit to an h3 site
    is always HTTP/2, which real Chrome might skip.

  Suggested: `browser launch` with `--h3-hosts h1,h2` → `host:1` mode, and `--h3-all` →
  `*`. The menu entry uses `*`, labelled in the window as "HTTP/3 forced for all https
  sites".
- **Ports.** One port `P` ≥ 1024 on `127.0.0.1` for both TCP and UDP (8443 here; 443 is
  refused unless bound on the wildcard, which exposes it on the LAN). With `MAP *`, the
  rule takes every scheme and port to that one address:
  - The TCP listener must accept TLS and plain HTTP on the same port (`http://`, the
    captive-portal probe) by looking at the first byte.
  - The original port of an `https://host:8443/` URL survives only in `:authority` / `Host`,
    so the upstream connection must wait for the first request (SNI carries no port).
  - Rules per port are possible instead: `MAP *:443 127.0.0.1:P1, MAP *:80 127.0.0.1:P2, MAP * 127.0.0.1:P3`.
    The pattern is tried against `host`, then `host:port`.
  - `--proxy-server` must not be combined with this. If it ever is, `EXCLUDE` the proxy's
    address.
- **What the user sees.** A normal Chromium window with its own profile and no infobar
  (with `--test-type`). Pages load over HTTP/3. Not checked: the padlock state and
  chrome://settings. The launched browser's own background calls (`accounts.google.com`
  `ListAccounts` several times a minute, `www.google.com` preconnects) also reach the proxy, and
  the window should show them as such.
- **Quit.** `SIGTERM` to the PID the proxy started, wait (it took ≤ 0.2 s here), then check
  for processes whose argv contains the profile path. Kill those only as a last resort.
- **Does not work.** Any proxy setting (`--proxy-server` or the system proxy) means no
  QUIC. `Alt-Svc` alone with a pin means no QUIC (unknown root). A CA pin without the CA
  in the chain means nothing works. `127.0.0.1:443` cannot be bound without root. Without
  `--user-data-dir` the pin is ignored. WebSockets never use QUIC.
- **Tests** (as planned): a fake browser executable that records its arguments. Assert
  the resolver rule (and the `EXCLUDE`s, if used), `--no-proxy-server`, the CA pin, the force flag per
  mode, and `--user-data-dir` under the config dir.

## What this spike could not establish

- **Google Chrome and current versions.** Everything ran on Chromium **126** (2024). The
  same code paths were read on Chromium main (VERSION 160.0.8195.0, fetched today):
  `IgnoreErrorsCertVerifier` still `Reset()`s, `ShouldAllowUnknownRootForHost` still
  allows only hosts from `origins_to_force_quic_on` or `""`, `*` still means "force
  everywhere and allow all", and `--test-type` still hides the bad-flags bar. Nothing was
  *run* on a current build or on Google Chrome, though. Before shipping Task 6, rerun e1,
  e3, e5, e8 and e9 once with the browser the user will actually use (`run_exp.sh` takes
  the flags; the binary path is a constant in `src/main.rs`).
- **The literal −380 error.** It is not in release logs (it is `DLOG`). The cause is
  inferred from the source and from e2 against e3.
- **That nothing left the Mac at the packet level.** Not proven: no packet capture without
  root. The evidence is the net-logs (all resolutions rewritten; the only non-loopback
  sockets were connect-only probes with 0 bytes sent).
- **The screen.** Not seen: the infobar was measured (105 px) and read from source, not
  photographed.
- **Not tested:** a shared leaf key as a single pin; `MAP * 127.0.0.1` with listeners on
  `0.0.0.0:443` (deliberately, LAN exposure); 0-RTT or session resumption on a second
  launch; long sessions.

## Processes started, and cleanup

- **One Chromium invocation without the resolver rule**, before any launch, to read the
  version: `/Applications/Chromium.app/Contents/MacOS/Chromium --version`. It printed
  `Chromium 126.0.6431.0` and exited at once (no window, no profile, no network). That
  should have carried the resolver rule too.
- **13 Chromium launches, each with a scratch profile and `MAP * 127.0.0.1:8443`.** Main
  PIDs: e1 27306, e1b 27478, e2 27571, e3 27700, e4 27798, e5 27856, e6 27954, e7 28033,
  e7b 28505, e7c 28963, e8 28657, e8b 28749, e9 28810. Helper PIDs are listed per run in
  `logs/<run>/events.jsonl` (`chromium_processes_before_quit`). Every main process exited
  with status 0 after SIGTERM, and `pgrep -- <profile>` found nothing left each time.
- **The spike server `target/debug/h3spike`.** Once alone for a curl self-test (4 s, also
  one `curl` and one `nc -z`), and once per launch. Each exits by itself.
- **`python3 -I`** for the bind tests and the log scripts.
- **At the end:** `pgrep -fl Chromium` → nothing; `pgrep -fl h3spike` → nothing.
- **Deleted:** `profiles/` (all scratch profiles) and `target/`. Also deleted: the Chromium,
  chrome-launcher and Puppeteer source files fetched for reading (`../chromium-src`,
  `../chromium-src-main`, `../launcher-src` in the scratchpad).
- **Kept as evidence:** `logs/` (about 9 MB: event logs, net-logs, hello dumps, throwaway
  CA and leaf certificates, no private keys), the source and the scripts.
- **Not touched:** `~/geist` (read only, via the path dependency and
  `git status`), `~/geist-quic`, Google Chrome, the keychain, system and
  network settings, `~/Library/Application Support/geist`.
