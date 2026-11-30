# Geist Stage 5 (WireGuard Capture) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A phone (or any other device) joins the proxy as a WireGuard peer with a profile
it scans as a QR code; all its TCP — and, for stage 6, its UDP — arrives at the proxy and
is intercepted and recorded like traffic from a local client, with no per-app proxy setting.

**Architecture:** The proxy becomes a WireGuard endpoint in user space: one UDP socket, a
WireGuard tunnel per peer, and a user-space TCP/IP stack behind it. Every TCP connection a
peer opens to any address is accepted by that stack and handed to the existing connection
handling as "a client that wants to reach `ip:port`" — the same entry the SOCKS listener
uses — so TLS interception, passthrough, rules, recording and the window work unchanged.
DNS queries of the peer are answered by the proxy (resolved through the system resolver)
and remembered, so a connection to an address can be labelled with the name the device
asked for. UDP other than DNS is forwarded untouched in this stage and counted; stage 6
takes over UDP 443.

**Tech Stack:** as before. New: a user-space WireGuard implementation and a user-space
TCP/IP stack. Candidates, to be confirmed by the implementer from the crates' current
documentation before anything is written (versions, maintenance state, licences, whether
they build beside BoringSSL): `boringtun` for WireGuard and `smoltcp` for TCP/IP — the
pair mitmproxy's WireGuard mode is built on. `qrcode` (or a hand-written encoder) for the
QR code, terminal and PNG.

**Spec:** `docs/superpowers/specs/2026-11-29-geist-design.md` ("HTTP/3", point 1;
the Charles table row for stage 5).

## Global Constraints

- The Global Constraints of the stage 3 and stage 4 plans apply unchanged.
- No privileges: no TUN device, no routing table change, no packet filter rule on the
  machine the proxy runs on. Everything is in user space behind one UDP socket.
- WireGuard mode listens on the network by its nature. It is off unless asked for
  (`run --wireguard [ADDR:PORT]`, default port 51820), prints what others can reach as
  `--lan` does, and accepts only peers whose public keys it generated itself.
- Key material (`wireguard.json` in the config directory: the server's private key, each
  peer's key pair and address) is written with mode 0600 in a 0700 directory, never
  logged, never in `status`, never in a session. A peer's profile is shown only on request.
- Peers get the local-target rule of a network client: they are refused this machine's
  loopback and link-local services unless `--allow-local-targets` is given.
- Tests never bind a non-loopback address and never touch a real device: the "phone" in a
  test is a second user-space WireGuard endpoint and TCP/IP stack in the same process.

## Review Focus

- Fragmented, reordered, duplicated and lost packets between peer and proxy: TCP streams
  still arrive whole and in order. (Task 2: `streams_survive_loss_reordering_and_duplication`.)
- A peer that opens thousands of connections or sends a SYN flood: the proxy's
  connection limit holds and other clients are still served. (Task 2: `a_peer_cannot_take_all_connection_slots`.)
- Handshake packets from an unknown key, replayed handshakes, packets for another peer's
  address (spoofed source): dropped without an answer, and counted. (Task 1: `unknown_keys_and_spoofed_sources_are_dropped_silently`.)
- A peer roaming to a new address and port (Wi-Fi to mobile): the tunnel follows without
  breaking open connections. (Task 1: `a_peer_that_roams_keeps_its_connections`.)
- A device that asks DNS for a name and then connects by address: the exchange shows the
  name, and TLS interception uses SNI first, the remembered name second, the address last.
  (Task 3: `a_connection_by_address_is_labelled_with_the_name_the_device_asked_for`.)
- MTU: a profile with the default MTU through a path with a smaller one must not stall
  large responses. (Task 2: `large_transfers_work_at_a_small_path_mtu` — MSS clamping.)

## Formats fixed here

**`wireguard.json`**: `{"version":1,"server":{"private_key":"…","public_key":"…"},"subnet":"10.77.0.0/24","peers":[{"name":"iPhone","private_key":"…","public_key":"…","address":"10.77.0.2","created":"…"}]}`.
The server is `10.77.0.1`; it answers DNS there.

**Peer profile** (what the QR code holds):

```
[Interface]
PrivateKey = …
Address = 10.77.0.2/32
DNS = 10.77.0.1

[Peer]
PublicKey = …
Endpoint = HOST:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
```

`HOST` is `--wireguard-host`, else the machine's address on the interface with the default
route; the command says which it chose. IPv6 (`::/0`) is not routed in this stage; the
profile leaves it out and the README says that IPv6-only destinations are unreachable.

**Records**: a connection from a peer has `client` = the peer's tunnel address and port,
`"via": {"kind":"wireguard","peer":"iPhone"}` in the connection record and the `conn` index
line; `process` is null. Exchanges are otherwise unchanged. Index line for what is not
intercepted: `{"kind":"udp","t":"…","peer":"iPhone","dst":"1.2.3.4:443","packets_out":N,"packets_in":N,"bytes_out":N,"bytes_in":N}` written when a UDP flow goes quiet for 30 s.

**Control socket**: `status` gains `"wireguard": {"addr":"0.0.0.0:51820","peers":[{"name","address","last_handshake":"…"|null,"rx","tx"}]} | null`.

**CLI**: `run --wireguard [ADDR:PORT] [--wireguard-host HOST]`; `wireguard peer add NAME`,
`wireguard peer list`, `wireguard peer remove NAME`, `wireguard peer show NAME [--qr|--png FILE]`.

---

### Task 1: The WireGuard endpoint

**Files:** Create `crates/core/src/wg/{mod,keys,endpoint}.rs`, `crates/core/tests/wireguard.rs`, `crates/core/tests/common/wgpeer.rs` (the test peer). Modify `crates/core/Cargo.toml`, `lib.rs`.

**Interfaces (produced):** `pub struct WgConfig { pub listen: SocketAddr, pub state: PathBuf }`; `pub struct Peers` (`load`, `add(name) -> io::Result<Peer>`, `remove`, `list`, `profile(name, endpoint: &str) -> String`); `pub struct Endpoint` with `pub async fn bind(cfg, peers) -> io::Result<Endpoint>`, `pub async fn recv(&mut self) -> Option<(PeerId, Vec<u8>)>` (one decrypted IP packet), `pub async fn send(&self, peer: PeerId, ip_packet: &[u8]) -> io::Result<()>`, `pub fn stats(&self) -> Vec<PeerStats>`. Timers (keepalive, rekey, handshake retry) run inside.

- [ ] **Step 1: Failing tests**: `a_peer_completes_a_handshake_and_packets_pass_both_ways`, `unknown_keys_and_spoofed_sources_are_dropped_silently` (a second key pair; a known peer sending from another peer's tunnel address), `a_peer_that_roams_keeps_its_connections` (the test peer rebinds its UDP socket mid-stream), `rekey_after_the_limit_keeps_the_tunnel_up` (limits shortened in the test), `the_state_file_is_private_and_round_trips`, `a_removed_peer_is_cut_off_at_once`, `a_profile_parses_back_to_the_peer_it_was_made_for`.
- [ ] **Step 2:** Run — Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Workspace tests and build — green, 0 warnings.

### Task 2: The user-space network stack and the hand-over

**Files:** Create `crates/core/src/wg/{stack,tcp,udp}.rs`. Modify `listener.rs` (one new entry: a stream plus the destination the peer dialled plus who the peer is), `connstore.rs` (`via`), `lib.rs` (`Config.wireguard: Option<WgConfig>` — if the window still builds `Config` literally, add the field there too), `control.rs`.

**Interfaces (produced):** `pub struct Stack` driving the TCP/IP stack over an `Endpoint`: every TCP SYN to any address and port is accepted (a listening socket is created on demand for that destination, bounded by the proxy's connection limit per peer and in total) and yields `pub struct WgStream` (`AsyncRead + AsyncWrite`, with `peer: PeerId`, `src: SocketAddr`, `dst: SocketAddr`), handed to `listener::serve_redirected(stream, dst, origin)`. MSS is clamped to the tunnel MTU minus headers. UDP flows are forwarded through ordinary sockets with a 30 s idle timeout and counted; ICMP echo to the server address is answered, everything else ICMP is dropped.

- [ ] **Step 1: Failing tests** (test peer with its own stack): `a_plain_http_request_through_the_tunnel_is_recorded`, `an_https_request_through_the_tunnel_is_intercepted_and_recorded` (test CA trusted by the test client), `a_passthrough_host_is_tunnelled`, `streams_survive_loss_reordering_and_duplication` (a lossy shim between the two endpoints: 5 % loss, 5 % duplication, reordering within 3 packets; 1 MiB each way arrives intact), `large_transfers_work_at_a_small_path_mtu`, `a_peer_cannot_take_all_connection_slots`, `local_targets_are_refused_to_a_peer_by_default`, `udp_is_forwarded_and_counted`, `the_connection_record_says_which_peer`, `stop_ends_tunnel_connections_like_any_other`.
- [ ] **Step 2:** Run — Expected: FAIL.
- [ ] **Step 3:** Implement. The stack runs on its own task; nothing in it blocks; back-pressure from a slow site reaches the peer through the TCP window, never through an unbounded queue.
- [ ] **Step 4:** Workspace tests and build — green, 0 warnings.

### Task 3: DNS, names, the command line and the phone page

**Files:** Create `crates/core/src/wg/dns.rs`, `crates/core/src/qr.rs`. Modify `caserve.rs` (the page reached at `http://geist.proxy/` from a peer also offers the certificate steps — it already does — and says the device is connected through WireGuard), `tls.rs` (name choice), `crates/cli/src/main.rs`, `README.md`.

**Interfaces (produced):** `pub struct Names` (per peer: address → the name last asked for, with the TTL the answer had, at most 10,000 entries per peer); DNS over UDP and TCP port 53 at the server address: A and AAAA answered through the system resolver (AAAA answered empty in this stage so devices stay on IPv4), other types answered `NOTIMP`; a query for `geist.proxy` answers the server address. `qr::terminal(text) -> String`, `qr::png(text, scale) -> Vec<u8>`.

- [ ] **Step 1: Failing tests**: `a_connection_by_address_is_labelled_with_the_name_the_device_asked_for`, `sni_wins_over_the_remembered_name`, `aaaa_is_answered_empty_and_other_types_notimp`, `geist_resolves_to_the_server_and_serves_the_page`, `malformed_dns_packets_are_dropped`, `the_qr_code_decodes_to_the_profile` (decode with a small reference decoder in the test, or compare against a known-good matrix for a fixed input), `peer_add_list_show_remove_from_the_command_line`.
- [ ] **Step 2:** Run — Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Workspace tests and build — green, 0 warnings. README section "Capturing a phone" with the steps for iOS and Android (install the WireGuard app, scan, open `http://geist.proxy/`, install and trust the certificate), and what will not work (apps with certificate pinning, Android apps that ignore user certificates, IPv6-only destinations, HTTP/3 until stage 6).

### Task 4: The window

**Files:** Modify `crates/window/src/{menu,window,list,model,demo}.rs`, `README.md`.

Menu → "Devices…": a panel listing peers (name, address, last handshake, traffic), "Add
device" (name → the QR code drawn in the window, the profile as text to copy), "Remove".
WireGuard is switched on for the window's own proxy from that panel (it restarts the
proxy's WireGuard part only). In the structure view a peer is a client node named after
the peer. The status line shows `WireGuard :51820 · 1 device`.

- [ ] **Step 1: Failing tests** (model-level): `a_peer_is_a_client_node_named_after_it`, `adding_a_device_shows_its_profile_once_and_only_on_request`, `removing_a_device_asks_first`.
- [ ] **Step 2:** Run — Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Scenes `proxy-devices`, `proxy-device-qr`, `proxy-structure-peer` rendered and looked at; workspace tests green, 0 warnings.

## Not in this stage

IPv6 inside the tunnel; a transparent mode for this Mac's own traffic (a network extension,
see stage 6's spike); split tunnelling by app; QUIC interception (stage 6).

## Unverified until a real device is used

Everything here is tested against a WireGuard peer in the same process. That the official
WireGuard apps on iOS and Android accept the profile, roam and rekey as the tests assume is
only shown by scanning the code with a phone; the report must say so.
