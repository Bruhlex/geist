# Pointing clients at the proxy

## The system proxy

Programs that follow the system's proxy settings (Safari, Chrome, most apps) go through the
proxy once those settings point at it. macOS only; it runs `networksetup`.

```
geist run --system-proxy       # on while this run lasts, put back when it stops
geist system-proxy on          # point the system at the proxy that is running
geist system-proxy off         # put back what was there
geist system-proxy status      # what was saved, if anything (reads a file; asks nobody)
```

**What `on` changes**, for every network service that is switched on (Wi-Fi, Ethernet, …;
one with a `*` in `networksetup -listallnetworkservices` is left alone): the web proxy and
the secure web proxy are set to the proxy's HTTP port, the SOCKS proxy to its SOCKS5 port
when it has one (otherwise the SOCKS setting is not touched), and `localhost`,
`127.0.0.1`, `::1` and `*.local` are added to the bypass list that is there, so that this
machine's own ports (the Data API among them) are not sent through the proxy.

**What is saved, and when.** Before the first setting is changed, what every one of those
services had (the three proxies with host, port and whether they were on, and the bypass
list) is written to `system-proxy.json` in the config directory (beside `ca.pem`; `--ca-dir`
moves both). `off` reads only that file: it sets what the file says, removes the file, and
with no file it runs no command at all. So a proxy that is killed, even between two
settings, leaves a file from which `off` undoes whatever had been done; and `on` never
overwrites a file that is there (a second `on` re-points the system and keeps the first
saved state). When a setting cannot be changed, `on` puts back what it had changed and
says so; when that fails too, it keeps the file and says to run `off`.

`run --system-proxy` switches it on once the ports are open and puts it back when the run
ends: on Ctrl-C, on SIGTERM and on `geist stop`. A run that was killed outright
(`kill -9`, a crash, a power cut) cannot: the system then points at a closed port and
programs fail to connect until `geist system-proxy off`, or the next
`run --system-proxy`, which puts the old state back first and says so in one line.

`system-proxy on` asks the running proxy where it listens (its control socket: `--port N`
or `--control PATH`) and refuses a proxy that does not listen on this machine alone
(`--lan`): which of the machine's addresses the system should use is then yours to say,
with `--http ADDR [--socks ADDR]`. An address given that way is used as given, whether or
not anything listens there. `0.0.0.0` is never set. `geist status` has
`"system_proxy":true` while a saved state in the proxy's config directory names its HTTP
port (the system itself is not asked).

What cannot be put back, and what is not touched:

- A proxy that was set **with a user name and password**: the system does not hand them
  out, so `off` restores the address and the password has to be entered again. `on` and
  `status` name such services.
- A setting that had **no address** is switched off again; the proxy's address stays in
  its (disabled) field.
- **Automatic proxy configuration** (a PAC URL, auto-discovery) is left as it is. Where it
  is on, it may still decide where traffic goes.
- Services switched on or added **while** the system proxy is on are not changed, and a
  service removed meanwhile makes `off` fail for that one (the others are put back; the
  file is kept and says what the service had).
- Settings changed by hand in between are overwritten by `off` with what was saved.

## Pointing a client at it

```
curl -x http://127.0.0.1:9999 --cacert "$HOME/Library/Application Support/geist/ca.pem" https://example.com/
curl -x socks5h://127.0.0.1:8889 --cacert … https://example.com/
```

A browser: set its HTTP and HTTPS proxy to `127.0.0.1:9999` (or SOCKS5 `127.0.0.1:8889`)
and trust the CA (`ca install` for Chrome and Safari; Firefox imports `ca.pem` under
Settings → Certificates). Chrome with a profile of its own, leaving your normal one alone:

```
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  --user-data-dir=/tmp/geist-chrome --proxy-server=http://127.0.0.1:9999
```

Other programs: `HTTPS_PROXY=http://127.0.0.1:9999` plus whatever makes them trust
`ca.pem`.

### Phones and other devices

A phone has to do two things: send its traffic through the proxy, and trust the CA.
This is the way by the phone's proxy setting, which only apps that honour that setting
take; for all of a device's traffic see [Capturing a phone](wireguard.md).

1. Start the proxy for the network: `geist run --lan` (read [Opening it to the
   network](running.md#opening-it-to-the-network) first), and set this machine's address and port 9999 as the HTTP proxy of the
   phone's Wi-Fi network.
2. On the phone, open **`http://geist.proxy/`** (http, not https). The proxy answers that
   name itself: a page with the steps for iOS, Android and macOS, and the certificate as

   | | |
   |---|---|
   | `/geist-ca.mobileconfig` | an iOS configuration profile (unsigned) |
   | `/geist-ca.cer` | DER, what Android installs |
   | `/geist-ca.pem` | PEM |

The two steps people miss are on the page: on **iOS**, installing the profile is not
enough. Full trust is a second switch, under Settings → General → About → Certificate
Trust Settings. On **Android**, apps only trust certificates a user installed if they were
built to (since Android 7); browsers do, most other apps do not.

`geist.proxy` is answered only for plain HTTP on port 80, through the HTTP proxy port or
SOCKS5, to any client of the proxy, whatever `--focus` and `--passthrough` say. Nothing is
resolved or sent anywhere for it. The exchange is recorded like any other, with the note
`answered by the proxy`. Any site a client visits can make it request that URL and so
learn that a Geist proxy is in the path (it cannot read the answer across origins).

Without a proxy in between, `geist ca serve` serves the same page and files on a
port of its own until interrupted: `127.0.0.1:8890` by default, `--listen ADDR` to change.
An address other machines can reach needs `--lan` (alone, it listens on `0.0.0.0:8890`)
and is warned about on stderr: whoever can reach it can download the certificate and so
learns that this proxy is in use here. There are four paths and no others; **the private
key is never served**, by either way.
