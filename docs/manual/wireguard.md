# Capturing a phone

A phone can also join the proxy as a **WireGuard peer**: it scans a QR code, switches the
tunnel on, and from then on *all* its TCP traffic arrives at the proxy — every app's, with
no proxy setting on the device — and is intercepted and recorded like a local client's.

> **Nobody has connected a real device to this yet.** Everything below is tested against
> a WireGuard peer and a TCP/IP stack inside the test process, on loopback. That the
> WireGuard apps for iOS and Android accept the profile, hand over their traffic, roam
> and rekey as the tests assume will only be known when somebody scans the code with a
> phone. Expect to find something.

```
geist run --wireguard                       # UDP 0.0.0.0:51820, beside the usual ports
geist wireguard peer add iPhone             # makes the device, prints its QR code
geist wireguard peer list
geist wireguard peer show iPhone            # its profile as text
geist wireguard peer show iPhone --qr       # the QR code again (--invert on a light terminal)
geist wireguard peer show iPhone --png iphone.png
geist wireguard peer remove iPhone          # cut off at once
```

On the device:

1. Install the **WireGuard** app (App Store, Google Play).
2. Add a tunnel → *Create from QR code*, scan the code `peer add` printed, and switch the
   tunnel on. On iOS, allow the VPN configuration when asked.
3. In the phone's browser open **`http://geist.proxy/`** (http, not https). In the tunnel
   that name is the proxy itself: the page with the certificate steps, which also says
   *This device is connected through WireGuard as peer iPhone*. No such line, or no page:
   the tunnel is not up (see below).
4. Install and trust the certificate as the page says. The two steps people miss are
   the same as ever: on **iOS**, full trust is a second switch (Settings → General → About
   → Certificate Trust Settings); on **Android**, apps trust a user's certificate only if
   they were built to — browsers do, most other apps do not.

## What the machine needs

No privileges. The proxy is a WireGuard endpoint and a TCP/IP stack **in user space**,
behind one UDP socket: there is no network interface, no route and no firewall rule, and
nothing to undo afterwards. (The stack is `smoltcp` 0.14. On a lossy network its
retransmission timeout backs off to as much as a minute, and a lost segment can then cost
that long; and once a connection's FIN is all it has outstanding, it would take three
repeats of a device's last ACK for a loss and stop retransmitting the FIN: those repeats
are kept from it, so that a FIN that was lost is sent again and the device learns of the
end.) The phone must be able to send UDP to this machine at the
port — the same Wi-Fi, or a forwarded port. (macOS may ask whether `geist` may
accept incoming connections; it must.)

`--wireguard` is open to the network by its nature — a phone cannot reach `127.0.0.1` —
and `run` says so on stderr. What that means here: only devices whose keys this proxy
made are answered; a packet from anybody else is dropped without a reply, and under a
flood of handshakes the only thing a stranger can get is WireGuard's cookie. A device
that has joined is a client from the network. It reaches every host this machine can
reach, as if it were this machine: the internet, the other machines on this machine's
networks (the LAN — also when the phone itself is on mobile data) and whatever is routed
beyond this machine (a VPN this machine is connected to). That is what a VPN to this
machine gives; keep it in mind before handing a profile out. It does not reach this
machine's own services: loopback, link-local addresses and every address of this
machine's own interfaces (its LAN address included, read from the system and looked at
again every two seconds at most) are refused, unless `--allow-local-targets` is given.
`--wireguard ADDR:PORT` listens elsewhere.

The profile names where the device reaches the proxy (`Endpoint = HOST:51820`). `HOST` is
`--wireguard-host HOST` when given, else the address `--wireguard` was given, else this
machine's address on the network with the default route; `run` and `peer add` say which
they took. If the phone is not on that network, or the address changes, say the right one
(`peer show NAME --qr --wireguard-host HOST` makes a code for it; the key stays the same).

## From the window

Menu → **Devices…** does all of this without a terminal (see [The window](window.md), [Devices](window.md#devices)):
**Switch on** (said first: it opens UDP port 51820 to the network), **Add device**, and
the phone scans the code from the window's screen; then steps 3 and 4 above. A proxy
that runs can also be switched by its control socket:
`{"cmd":"wireguard","op":"on","listen":"0.0.0.0:51820","host":null|"HOST"}` and
`{"cmd":"wireguard","op":"off"}` (on answers with the warning `run --wireguard` prints;
whoever sends it says that warning to a person first).

## The devices

`wireguard peer add NAME` makes a key pair and an address in the tunnel (`10.77.0.2`
onwards; the proxy is `10.77.0.1`) and prints the profile as a QR code. Addresses are
given in turn: the next device gets the next one after the address given last
(`"last_address"` in `wireguard.json`), and one that a removed device had is given again
only once all 253 have been given, so that what a session recorded from an address (plain
HTTP has nothing else to tell its device by) stays the device's that had it. Names are 1 to 32
letters, digits, spaces and `. _ -`. **The code is the device's private key**: whoever
photographs it can join as that device and have its traffic read here instead. `--png`
writes a file only you can read (mode 0600); delete it when the phone has scanned it.

The keys are in `wireguard.json` in the CA's directory (mode 0600, the directory 0700):
the server's key pair and each device's. They are never logged, never part of `status`,
never in a session. A proxy that is running is told of every `add` and `remove` through
its control socket (`--port`, `--control`, as for the other commands) and acts on it at
once: a removed device's connections are reset and its packets go unanswered from that
moment. Without a running proxy the commands change the file. `status` lists the devices
of a running proxy — name, tunnel address, last handshake, bytes — and
`{"cmd":"wireguard","op":"peers"|"add"|"remove"|"profile","name":…}` is what the commands
send; `profile` is the one answer that carries a key. `on` and `off` switch WireGuard on
and off for a proxy that runs (see [From the window](#from-the-window)).

## What is recorded

A device's connections are in the session like any client's. The client is its tunnel
address (`10.77.0.2:49152`); the connection's record and its `conn` line say
`"via":{"kind":"wireguard","peer":"iPhone"}`; there is no process to name. TLS is
intercepted, passed through (`--passthrough`, `--focus`) or tunnelled by the same rules,
and rules and breakpoints apply.

The proxy is also the device's **DNS server** (`DNS = 10.77.0.1` in the profile). It
answers `A` queries through this machine's own resolver — or, for a name a `dns` rule
spoofs, as the rule says — with a time to live of 30 seconds, and remembers per device which name each address was given for (the last 10,000
addresses). A device connects to addresses, not names; a connection is then called by

1. the name in its TLS ClientHello (SNI) — nearly every connection has one;
2. else the name the device asked DNS for and was given this address for;
3. else the address.

That name is the exchange's host and URL, the certificate the device is shown (with the
address in it as well, when the hello named nobody), and what `--passthrough`, `--focus`
and the rules match. The request itself goes to the address the device chose. Case 2 is a
guess when several sites share an address: the last name asked for wins. Plain HTTP to an
address is called by case 2 or 3; its `Host` header is in the recorded request as sent.

UDP other than DNS is **forwarded untouched and counted**: one `{"kind":"udp","peer":…,
"dst":…,"packets_out":…,"packets_in":…,"bytes_out":…,"bytes_in":…}` line when a flow has
been silent for 30 seconds. A flow is one UDP socket of this machine; there are at most
256 of them, 128 for one device (fewer under a low limit on open files), and a datagram
that would open one more is dropped and counted. With `--upstream-proxy`, UDP is dropped
instead (it would leave from this machine's own address, around that proxy); DNS still works.

## What will not work

- **Apps that pin their certificates** refuse the proxy whatever the device trusts. They
  show up as failed handshakes; put their hosts on `--passthrough` to let them through
  unread.
- **Android apps that ignore user certificates** — most apps other than browsers, since
  Android 7. Only an app built to allow them (a debug build's
  `network_security_config.xml`), or a rooted device, changes that.
- **IPv6.** The tunnel carries IPv4 only: the profile routes `0.0.0.0/0`, `AAAA` queries
  are answered with nothing so that devices stay on IPv4, and a destination that has only
  an IPv6 address is unreachable. Because the profile does not route `::/0`, an app that
  is handed an IPv6 address by other means (a literal, its own DNS over HTTPS) sends that
  traffic **around the tunnel**, unseen, when the phone's network has IPv6.
- **HTTP/3 (QUIC) is read** — UDP to port 443 goes to the proxy's QUIC side and its
  requests are exchanges like any other's — but with the limits under [HTTP/3](http3.md#http3). A QUIC
  connection the proxy does not read (a `--passthrough` site, a version other than QUIC
  version 1) is forwarded untouched as before, and its flow's `udp` line says why.
- **DNS that is not asked of the proxy**: a device or app with "private DNS", DNS over
  HTTPS or DNS over TLS resolves elsewhere. Its connections still arrive and are named by
  SNI; only naming by case 2 is lost. Query types other than `A` and `AAAA` (`HTTPS`,
  `TXT`, `SRV`, …) are answered "not implemented".
- **With `--upstream-proxy`**, names are still resolved by this machine for the device's
  DNS: the names a device asks for are seen by this machine's resolver, not only by the
  upstream proxy.
- 253 devices at most, one `/24` that cannot be changed (`10.77.0.0/24`): a phone on a
  network that uses those addresses itself cannot reach the hosts there through the
  tunnel. Devices cannot reach each other.
