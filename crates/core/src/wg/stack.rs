//! The network behind the WireGuard endpoint: what a peer's IP packets become.
//!
//! - **TCP** to any address and port is accepted by a TCP/IP stack in user space
//!   ([`super::tcp`]) and handed to the proxy as "a client that wants to reach `ip:port`"
//!   ([`crate::listener::serve_redirected`]) — the entry a SOCKS client comes through. A
//!   peer is a client from the network: this machine's own services are not its to reach
//!   unless local targets are allowed for everybody.
//! - **UDP** is forwarded untouched and counted ([`super::udp`]) — except to this
//!   machine's own services (the same rule), to the tunnel's own network, and when the
//!   proxy sends through an upstream proxy: UDP would go around it, from this machine's
//!   own address, and is dropped instead.
//! - **QUIC**: UDP to a port read as QUIC (443, [`crate::QuicConfig::ports`]) goes to the
//!   proxy's QUIC side ([`crate::quic`]), which reads HTTP/3 like any other client's
//!   requests and answers from the address the device sent to. What it does not read
//!   (a passthrough site, a version it does not speak) comes back here and is forwarded
//!   untouched as above, its flow saying why. Through an upstream proxy the QUIC side still
//!   reads (the requests go on through that proxy); only what is passed on is dropped.
//! - **The server's own address** has two services, and they are looked for before any
//!   of the rules above: DNS on port 53, UDP and TCP ([`super::dns`]), answered by the
//!   proxy itself — also when UDP is otherwise not forwarded — and on TCP port 80 the
//!   page with the certificate steps ([`crate::listener::serve_own_page`]). Nothing that
//!   arrives for either is sent anywhere.
//! - **ICMP**: an echo request to the server's address is answered. Nothing else is.
//! - IPv6, and everything else, is dropped.
//!
//! One task runs all of it and never waits on a site or on the proxy: it takes a packet,
//! lets the stack look at it, sends what the stack has to send, and sleeps until the
//! stack's next deadline or the next packet. Stopping the proxy resets every connection
//! of every peer, so that a device learns of it at once.

use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use smoltcp::wire::{Icmpv4Message, Icmpv4Packet, IpProtocol, Ipv4Packet, TcpPacket};
use tokio::sync::{mpsc, watch};

use super::dns::{Dns, Names, Step};
use super::endpoint::{Endpoint, Monitor, PeerId};
use super::keys::Peers;
use super::tcp::{Net, StackStats, Syn, TUNNEL_MTU};
use super::udp::{self, Flows};
use super::{SERVER_ADDR, in_subnet};
use crate::listener::{Redirected, Shared};
use crate::quic::{Demux, Passed, QuicSide, Routed, Via};

/// How often what does not hang on a packet is looked after: idle UDP flows, peers that
/// were removed.
const SWEEP: Duration = Duration::from_secs(1);
/// How many packets are taken from the endpoint before the stack's answers are sent.
const BATCH: usize = 64;
/// How long a stop waits for the resets to go out.
const STOP_PATIENCE: Duration = Duration::from_secs(2);

/// One peer's share of the proxy's connection limit: half of it, so that no single
/// device can take every place.
pub(crate) fn per_peer(max_connections: usize) -> usize {
    (max_connections / 2).max(1)
}

/// What each client holds of the proxy's connections, whichever transport: a device's TCP
/// connections in the tunnel and its QUIC connections count together against its one share
/// ([`per_peer`]), as do an address's QUIC connections at the `--h3` listener.
#[derive(Default)]
pub(crate) struct Shares {
    held: std::sync::Mutex<HashMap<crate::quic::Source, usize>>,
}

/// One connection's part of its client's share, given back when it is dropped.
pub(crate) struct Share {
    shares: Arc<Shares>,
    holder: crate::quic::Source,
}

impl Shares {
    /// A part of `holder`'s share, when it holds fewer than `most`.
    pub(crate) fn take(self: &Arc<Self>, holder: crate::quic::Source, most: usize) -> Option<Share> {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        let count = held.entry(holder.clone()).or_default();
        if *count >= most {
            if *count == 0 {
                held.remove(&holder);
            }
            return None;
        }
        *count += 1;
        Some(Share { shares: self.clone(), holder })
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut held = self.shares.held.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = held.get_mut(&self.holder) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                held.remove(&self.holder);
            }
        }
    }
}

/// The running stack of a proxy.
pub struct Stack {
    net: Arc<Net>,
    dns: Arc<Dns>,
    /// The host devices are told to reach the endpoint at, when one was given.
    host: Option<String>,
    monitor: Monitor,
    stop: watch::Sender<bool>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Stack {
    /// Begins to serve what arrives at `endpoint` as traffic of `shared`'s proxy.
    /// `host` is what profiles name as the endpoint's host ([`super::WgConfig::host`]).
    pub(crate) fn start(endpoint: Endpoint, shared: Arc<Shared>, host: Option<String>) -> Stack {
        // The stack's sequence numbers must not be guessable; without the system's
        // randomness they are at least not the same on every run.
        let mut seed = [0u8; 8];
        if std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut seed)).is_err() {
            seed = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64) ^ u64::from(std::process::id()).rotate_left(32)).to_le_bytes();
        }
        let net = Net::new(u64::from_le_bytes(seed));
        let monitor = endpoint.monitor();
        let (stop, stopping) = watch::channel(false);
        // The proxy's `dns` rules answer before the resolver is asked.
        let dns = Dns::with_spoofs(shared.upstream.resolver().clone());
        let task = tokio::spawn(run(endpoint, net.clone(), dns.clone(), shared, stopping));
        Stack { net, dns, host, monitor, stop, task: Mutex::new(Some(task)) }
    }

    /// Where a device is told to reach this endpoint — `HOST:PORT`, the `Endpoint` of its
    /// profile — and how the host was chosen ([`super::endpoint_host`]). The port is the
    /// one the endpoint is bound to. An error when no host was given and the machine has
    /// no address to offer.
    pub fn endpoint(&self) -> Result<(String, &'static str), String> {
        let addr = self.monitor.addr();
        let (host, how) = super::endpoint_host(self.host.as_deref(), addr)?;
        Ok((super::endpoint_text(&host, addr.port()), how))
    }

    /// The names the devices asked for, by the addresses they were answered.
    pub fn names(&self) -> &Names {
        &self.dns.names
    }

    /// Puts another resolver in the place of the system's, for the questions from here
    /// on. For tests: nothing of this proxy uses it.
    #[doc(hidden)]
    pub fn set_resolver(&self, resolver: Arc<dyn super::dns::Resolver>) {
        self.dns.set_resolver(resolver);
    }

    /// The endpoint's numbers: peers, handshakes, what was dropped.
    pub fn monitor(&self) -> &Monitor {
        &self.monitor
    }

    /// What became of the peers' packets so far.
    pub fn stats(&self) -> StackStats {
        let mut stats = self.net.lock().stats;
        stats.dns_answered = self.dns.answered.load(Ordering::Relaxed);
        stats.dns_dropped = self.dns.dropped.load(Ordering::Relaxed);
        stats
    }

    /// How many TCP connections of peers there are now, half open ones and ones that are
    /// closing included.
    pub fn connections(&self) -> usize {
        self.net.lock().connections()
    }

    fn take(&self) -> Option<tokio::task::JoinHandle<()>> {
        self.task.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    /// Says that the stack is about to stop, before the proxy's tasks are ended: a
    /// connection they let go of from now on is reset at once, never closed in order
    /// ([`Net::stopping`]).
    pub(crate) fn stopping(&self) {
        self.net.stopping();
    }

    /// Resets every connection, closes every flow and the endpoint. Called when the
    /// proxy's own tasks have ended.
    pub(crate) async fn stop(&self) {
        self.stopping();
        let Some(mut task) = self.take() else { return };
        self.stop.send_replace(true);
        if tokio::time::timeout(STOP_PATIENCE, &mut task).await.is_err() {
            task.abort();
        }
    }

    /// Ends the stack without a word to the peers, for when nobody can wait.
    pub(crate) fn abort(&self) {
        if let Some(task) = self.take() {
            task.abort();
        }
    }
}

/// `status` on the control socket: where WireGuard listens and who the peers are. Names,
/// tunnel addresses and counters; no key, and not where a device is on the network.
pub(crate) fn status(shared: &Shared) -> Value {
    let stack = shared.wireguard.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let Some(stack) = stack else { return Value::Null };
    let now = shared.session.now();
    let peers: Vec<Value> = stack
        .monitor
        .stats()
        .into_iter()
        .map(|peer| {
            json!({
                "name": peer.name,
                "address": peer.address.to_string(),
                "last_handshake": peer.last_handshake.map(|ago| crate::render::index_time(now - ago)),
                "rx": peer.rx,
                "tx": peer.tx,
            })
        })
        .collect();
    json!({"addr": stack.monitor.addr().to_string(), "peers": peers})
}

/// The control socket's `wireguard` command ([`crate::control`]).
///
/// `on` and `off` switch WireGuard on and off for the proxy that runs. The rest are about
/// the devices of the running endpoint, which knows of a change the moment it is made
/// here — a state file changed behind its back it would not see: `peers` lists them, `add`
/// and `remove` change them, and `profile` hands out one device's profile: **its private
/// key**, which no other answer of the control socket ever holds.
pub(crate) async fn control(shared: &Arc<Shared>, asked: &Value) -> Value {
    match asked.get("op").and_then(|op| op.as_str()) {
        Some("on") => switch_on(shared, asked).await.unwrap_or_else(|why| json!({"ok": false, "error": format!("wireguard: {why}")})),
        Some("off") => switch_off(shared).await.unwrap_or_else(|why| json!({"ok": false, "error": format!("wireguard: {why}")})),
        _ => devices(shared, asked),
    }
}

/// `on`: binds the endpoint and starts the stack on the proxy that runs, as a start with
/// `--wireguard` does. One switch at a time, and none while the proxy stops: both take the
/// lock the stop takes.
async fn switch_on(shared: &Arc<Shared>, asked: &Value) -> Result<Value, String> {
    let listen: SocketAddr = match asked.get("listen") {
        None | Some(Value::Null) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, super::DEFAULT_PORT)),
        Some(given) => given.as_str().and_then(|given| given.parse().ok()).ok_or_else(|| "\"listen\" must be an address and a port, like 0.0.0.0:51820".to_string())?,
    };
    let host = match asked.get("host") {
        None | Some(Value::Null) => None,
        Some(given) => {
            let given = given.as_str().ok_or_else(|| "\"host\" must be a host name or an address".to_string())?;
            super::check_endpoint_host(given)?;
            Some(given.to_string())
        }
    };
    let _one_at_a_time = shared.stopping.lock().await;
    if *shared.stopped.borrow() {
        return Err("the proxy has stopped".to_string());
    }
    if let Some(stack) = shared.wireguard.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        return Err(format!("it is on already, on {} (UDP): switch it off first", stack.monitor.addr()));
    }
    let cfg = super::WgConfig { listen, state: shared.wireguard_state.clone(), host: host.clone() };
    // (Errors name the file and the address; never anything the file holds.)
    let peers = Peers::load(&cfg.state).map_err(|e| e.to_string())?;
    let endpoint = Endpoint::bind(&cfg, peers).await.map_err(|e| e.to_string())?;
    let stack = Arc::new(Stack::start(endpoint, shared.clone(), host));
    let addr = stack.monitor.addr();
    let endpoint = stack.endpoint().ok();
    *shared.wireguard.lock().unwrap_or_else(|e| e.into_inner()) = Some(stack);
    Ok(json!({
        "ok": true,
        "addr": addr.to_string(),
        "endpoint": endpoint.as_ref().map(|(endpoint, _)| endpoint),
        "endpoint_chosen": endpoint.as_ref().map(|(_, how)| how),
        "warning": super::network_warning(addr, shared.local_targets == crate::LocalTargets::Always),
    }))
}

/// `off`: resets every connection of every device and closes the endpoint, as a stop of
/// the proxy does, and the proxy goes on. The devices stay in the state file.
async fn switch_off(shared: &Arc<Shared>) -> Result<Value, String> {
    let _one_at_a_time = shared.stopping.lock().await;
    let stack = shared.wireguard.lock().unwrap_or_else(|e| e.into_inner()).take();
    let Some(stack) = stack else { return Err("it is off already".to_string()) };
    // The devices' QUIC connections are told, through the tunnel that is still there.
    let quic = shared.quic.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some(quic) = quic {
        quic.close_tunnelled().await;
    }
    stack.stop().await;
    Ok(json!({"ok": true}))
}

/// `peers`, `add`, `remove` and `profile`.
fn devices(shared: &Shared, asked: &Value) -> Value {
    let refused = |error: String| json!({"ok": false, "error": format!("wireguard: {error}")});
    let stack = shared.wireguard.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let Some(stack) = stack else {
        return refused("this proxy runs without WireGuard (it was not started with --wireguard, and it was not switched on since)".to_string());
    };
    let peers = stack.monitor.peers();
    let state = peers.path().to_string_lossy().into_owned();
    let name = || asked.get("name").and_then(|name| name.as_str()).ok_or_else(|| "\"name\" must be the device's name".to_string());
    let nobody = |name: &str| format!("no device named {name:?}");
    match asked.get("op").and_then(|op| op.as_str()) {
        Some("peers") => {
            let now = shared.session.now();
            let stats = stack.monitor.stats();
            let listed: Vec<Value> = peers
                .list()
                .iter()
                .map(|peer| {
                    let seen = stats.iter().find(|stats| stats.id == peer.id());
                    json!({
                        "name": peer.name,
                        "address": peer.address.to_string(),
                        "created": peer.created,
                        "last_handshake": seen.and_then(|seen| seen.last_handshake).map(|ago| crate::render::index_time(now - ago)),
                        "rx": seen.map_or(0, |seen| seen.rx),
                        "tx": seen.map_or(0, |seen| seen.tx),
                    })
                })
                .collect();
            let endpoint = stack.endpoint().ok();
            json!({
                "ok": true,
                "state": state,
                "addr": stack.monitor.addr().to_string(),
                "endpoint": endpoint.as_ref().map(|(endpoint, _)| endpoint),
                "endpoint_chosen": endpoint.as_ref().map(|(_, how)| how),
                "peers": listed,
            })
        }
        Some("add") => match name().and_then(|name| peers.add(name).map_err(|e| e.to_string())) {
            Ok(peer) => json!({"ok": true, "state": state, "peer": {"name": peer.name, "address": peer.address.to_string(), "created": peer.created}}),
            Err(why) => refused(why),
        },
        Some("remove") => match name().and_then(|name| peers.remove(name).map_err(|e| e.to_string()).map(|removed| (name, removed))) {
            Ok((_, true)) => json!({"ok": true, "state": state}),
            Ok((name, false)) => refused(nobody(name)),
            Err(why) => refused(why),
        },
        Some("profile") => {
            // The endpoint the profile names: the one asked for, else this proxy's own.
            let endpoint = match asked.get("endpoint") {
                None | Some(Value::Null) => stack.endpoint().map(|(endpoint, _)| endpoint),
                Some(given) => given.as_str().ok_or_else(|| "\"endpoint\" must be HOST:PORT".to_string()).and_then(|given| super::check_endpoint_host(given).map(|()| given.to_string())),
            };
            match name().and_then(|name| Ok((name, endpoint?))) {
                Ok((name, endpoint)) => match peers.profile(name, &endpoint) {
                    Some(profile) => json!({"ok": true, "state": state, "endpoint": endpoint, "profile": profile}),
                    None => refused(nobody(name)),
                },
                Err(why) => refused(why),
            }
        }
        _ => refused("\"op\" must be \"peers\", \"add\", \"remove\", \"profile\", \"on\" or \"off\"".to_string()),
    }
}

/// What the task keeps beside the stack.
struct Driver {
    endpoint: Endpoint,
    net: Arc<Net>,
    shared: Arc<Shared>,
    flows: Flows,
    dns: Arc<Dns>,
    /// Where an answer of the server's DNS is put to go back into the tunnel: a queue of
    /// its own, ahead of the flows' (a fast flow that keeps theirs full does not crowd a
    /// name lookup out).
    answers: mpsc::Sender<udp::Answer>,
    peers: Peers,
    /// Which peer a tunnel address is, and its name: the peers as they were at
    /// `generation`. Not learnt from packets: a device that is only listening — in the
    /// middle of a download, waiting for a segment that was lost — sends nothing to learn
    /// from, and what is sent to it must still find it.
    routes: HashMap<Ipv4Addr, (PeerId, Arc<str>)>,
    /// The generation of the peers the routes are of.
    generation: u64,
    per_peer: usize,
    ident: u16,
    /// The QUIC side's door for the devices: `None` when no port is read as QUIC.
    quic: Option<Demux>,
    /// Where the QUIC side puts what goes back into the tunnel: a queue of its own.
    quic_out: mpsc::Sender<udp::Answer>,
}

impl Driver {
    fn count(&self, which: impl FnOnce(&mut StackStats)) {
        which(&mut self.net.lock().stats);
    }

    /// Brings the routes in line with the peers, when the peers have changed: a peer that
    /// was added is known from here on, and one that was removed has its connections
    /// reset and its flows closed. One number is compared when nothing has changed.
    fn refresh(&mut self) {
        let generation = self.peers.generation();
        if generation == self.generation {
            return;
        }
        self.generation = generation;
        self.routes = self.peers.list().into_iter().map(|peer| (peer.address, (peer.id(), Arc::from(peer.name)))).collect();
        let routes = &self.routes;
        let gone = |peer: &PeerId| !routes.values().any(|(alive, _)| alive == peer);
        self.net.lock().abort_peers(gone);
        self.flows.close_peers(gone);
        self.dns.forget(gone);
    }

    /// The name of the peer that has `src`, for the records; `None` when `src` is not
    /// that peer's address (any more).
    fn name_of(&mut self, peer: PeerId, src: Ipv4Addr) -> Option<Arc<str>> {
        self.refresh();
        self.routes.get(&src).filter(|(known, _)| *known == peer).map(|(_, name)| name.clone())
    }

    /// One IP packet of a peer. What must go back at once (an echo reply) is returned.
    fn inbound(&mut self, peer: PeerId, packet: Vec<u8>) -> Option<Vec<u8>> {
        let Ok(ip) = Ipv4Packet::new_checked(&packet[..]) else {
            self.count(|s| s.dropped += 1);
            return None;
        };
        if !ip.verify_checksum() {
            self.count(|s| s.dropped += 1);
            return None;
        }
        let (src, dst) = (ip.src_addr(), ip.dst_addr());
        // (Its peer was removed while the packet was on its way here.)
        let Some(name) = self.name_of(peer, src) else {
            self.count(|s| s.dropped += 1);
            return None;
        };
        let fragment = ip.more_frags() || ip.frag_offset() != 0;
        match ip.next_header() {
            IpProtocol::Tcp => {
                let mut inner = self.net.lock();
                let mut rst = false;
                // A fragment is the stack's to put together; a SYN is never one.
                if !fragment && let Ok(tcp) = TcpPacket::new_checked(ip.payload()) {
                    rst = tcp.rst();
                    if tcp.syn() && !tcp.ack() && !rst {
                        let (from, to) = (SocketAddrV4::new(src, tcp.src_port()), SocketAddrV4::new(dst, tcp.dst_port()));
                        if inner.syn(peer, &name, from, to, &self.shared.connections, &self.shared.shares, self.per_peer) == Syn::Wait {
                            return None;
                        }
                    }
                }
                inner.feed(packet, rst);
                None
            }
            IpProtocol::Udp if !fragment => {
                self.udp(peer, &name, &ip);
                None
            }
            IpProtocol::Icmp if !fragment && dst == SERVER_ADDR => {
                let reply = echo_reply(&packet);
                self.count(|s| if reply.is_some() { s.icmp_answered += 1 } else { s.dropped += 1 });
                reply
            }
            IpProtocol::Udp => {
                self.count(|s| s.udp_dropped += 1);
                None
            }
            _ => {
                self.count(|s| s.dropped += 1);
                None
            }
        }
    }

    fn udp(&mut self, peer: PeerId, name: &Arc<str>, ip: &Ipv4Packet<&[u8]>) {
        let (src, dst) = (ip.src_addr(), ip.dst_addr());
        let shared = &self.shared;
        let datagram = udp::parse(ip);
        // The server's DNS, before any rule about where UDP may go: it goes nowhere.
        if let Some((src_port, super::DNS_PORT, payload)) = &datagram
            && dst == SERVER_ADDR
        {
            let key = udp::Key { peer, src: SocketAddrV4::new(src, *src_port), dst: SocketAddrV4::new(dst, super::DNS_PORT) };
            return self.dns_query(key, payload);
        }
        let Some((src_port, dst_port, payload)) = datagram else { return self.count(|s| s.udp_dropped += 1) };
        if dst_port == 0 || dst.is_unspecified() || dst.is_broadcast() || dst.is_multicast() || in_subnet(dst) {
            return self.count(|s| s.udp_dropped += 1);
        }
        // The rule for TCP, for the same reason: a device is not taken to what listens on
        // this machine for this machine.
        if crate::tls::is_local_target(IpAddr::V4(dst)) && !crate::tls::local_targets_allowed(shared.local_targets, IpAddr::V4(src)) {
            return self.count(|s| s.udp_dropped += 1);
        }
        let key = udp::Key { peer, src: SocketAddrV4::new(src, src_port), dst: SocketAddrV4::new(dst, dst_port) };
        // A port read as QUIC: the QUIC side first, which passes on what it does not read.
        if shared.quic_ports.contains(&dst_port)
            && let Some(demux) = self.quic.as_mut()
        {
            let via = Via::Tunnel { peer, name: name.clone(), asked: self.dns.names.get(peer, dst), answers: self.quic_out.clone() };
            match demux.datagram(SocketAddr::V4(key.src), SocketAddr::V4(key.dst), payload, &via) {
                Routed::Quic | Routed::Held => self.count(|s| s.quic_datagrams += 1),
                Routed::Dropped => self.count(|s| s.udp_dropped += 1),
                Routed::Pass(datagrams, passed) => self.forward(key, name, datagrams, passed),
            }
            return;
        }
        self.forward(key, name, vec![payload], None);
    }

    /// Sends a device's datagrams on their way untouched, through their flow; `passed` says
    /// why the QUIC side did not read them, when it was asked.
    fn forward(&mut self, key: udp::Key, name: &Arc<str>, datagrams: Vec<Vec<u8>>, passed: Option<Passed>) {
        // Through an upstream proxy the sites see that proxy's address. A datagram sent from
        // here would show them this machine's.
        if self.shared.upstream_proxy.is_some() {
            return self.count(|s| s.udp_dropped += datagrams.len() as u64);
        }
        for payload in datagrams {
            let sent = self.flows.send(key, name, &payload);
            self.count(|s| match sent {
                Ok(true) => s.udp_flows += 1,
                Ok(false) => {}
                Err(_) => s.udp_dropped += 1,
            });
        }
        if let Some(passed) = passed {
            self.flows.note(&key, passed);
        }
    }

    /// One datagram for the server's DNS. An answer that needs nobody goes back at once;
    /// for one the resolver must be asked for, a task waits — there are never more of
    /// those than [`super::dns::MAX_LOOKUPS`]. The answers have a queue of their own
    /// ([`DNS_ANSWERS`]): one that finds even that full is lost, as a datagram is.
    fn dns_query(&mut self, key: udp::Key, query: &[u8]) {
        match self.dns.take(key.peer, query, false) {
            Step::Drop => {}
            Step::Reply(payload) => {
                let _ = self.answers.try_send(udp::Answer { key, payload });
            }
            Step::Lookup(pending) => {
                let answers = self.answers.clone();
                tokio::spawn(async move {
                    let payload = pending.answer().await;
                    let _ = answers.try_send(udp::Answer { key, payload });
                });
            }
        }
    }

    /// Sends what the stack put out to the peers it is for.
    async fn flush(&mut self, packets: Vec<Vec<u8>>) {
        if !packets.is_empty() {
            self.refresh();
        }
        for packet in packets {
            let Some(to) = packet.get(16..20).map(|to| Ipv4Addr::new(to[0], to[1], to[2], to[3])) else { continue };
            if let Some((peer, _)) = self.routes.get(&to) {
                // A peer that cannot be reached at the moment loses the packet, as on any
                // link; TCP sends again.
                let _ = self.endpoint.send(*peer, &packet).await;
            }
        }
    }

    /// The connections that came up, to the proxy: each is served like a SOCKS client's,
    /// among the proxy's tasks. The ones to the server's own address are the server's:
    /// DNS over TCP, and its page.
    fn hand_over(&self, streams: Vec<super::tcp::WgStream>) {
        for stream in streams {
            let shared = self.shared.clone();
            let (peer, dst) = (stream.peer, stream.dst);
            let SocketAddr::V4(to) = dst else { continue };
            // The name this device asked for and was told this address for, if it did.
            let asked = self.dns.names.get(peer, *to.ip());
            let origin = Redirected { peer: stream.name.clone(), src: stream.src, asked };
            match (super::serves(to), to.port()) {
                (true, super::DNS_PORT) => {
                    let dns = self.dns.clone();
                    self.shared.tasks.spawn(async move { super::dns::serve_tcp(stream, peer, dns).await });
                }
                (true, _) => {
                    self.shared.tasks.spawn(async move { crate::listener::serve_own_page(stream, origin, shared).await });
                }
                (false, _) => {
                    self.shared.tasks.spawn(async move { crate::listener::serve_redirected(stream, dst, origin, shared).await });
                }
            }
        }
    }

    /// What does not hang on a packet: flows that have gone silent, peers that were removed,
    /// QUIC flows whose ClientHello did not become whole in time (passed on as they are).
    fn sweep(&mut self) {
        self.flows.sweep(Instant::now());
        self.refresh();
        let Some(demux) = self.quic.as_mut() else { return };
        let (routes, dns, quic_out) = (&self.routes, &self.dns, &self.quic_out);
        let decided = demux.sweep(|(client, local)| {
            let (SocketAddr::V4(client), SocketAddr::V4(local)) = (client, local) else { return None };
            let (peer, name) = routes.get(client.ip())?;
            Some(Via::Tunnel { peer: *peer, name: name.clone(), asked: dns.names.get(*peer, *local.ip()), answers: quic_out.clone() })
        });
        for ((client, local), routed) in decided {
            let (SocketAddr::V4(client), SocketAddr::V4(local), Routed::Pass(datagrams, passed)) = (client, local, routed) else { continue };
            let Some((peer, name)) = self.routes.get(client.ip()).cloned() else { continue };
            self.forward(udp::Key { peer, src: client, dst: local }, &name, datagrams, passed);
        }
    }
}

/// The answer to an ICMP echo request: the same packet back, as a reply. `None` for
/// anything else, and for one whose checksum is wrong.
fn echo_reply(request: &[u8]) -> Option<Vec<u8>> {
    let ip = Ipv4Packet::new_checked(request).ok()?;
    let icmp = Icmpv4Packet::new_checked(ip.payload()).ok()?;
    if icmp.msg_type() != Icmpv4Message::EchoRequest || !icmp.verify_checksum() {
        return None;
    }
    let (src, dst, header) = (ip.src_addr(), ip.dst_addr(), usize::from(ip.header_len()));
    let mut reply = request[..usize::from(ip.total_len())].to_vec();
    let mut out = Ipv4Packet::new_unchecked(&mut reply[..]);
    out.set_src_addr(dst);
    out.set_dst_addr(src);
    out.set_hop_limit(64);
    out.fill_checksum();
    let mut icmp = Icmpv4Packet::new_unchecked(&mut reply[header..]);
    icmp.set_msg_type(Icmpv4Message::EchoReply);
    icmp.fill_checksum();
    Some(reply)
}

/// How many answers of the server's DNS may wait to go into the tunnel: their own queue,
/// not the flows'.
const DNS_ANSWERS: usize = 256;
/// How many of the QUIC side's datagrams may wait to go into the tunnel.
const QUIC_ANSWERS: usize = 1024;

async fn run(endpoint: Endpoint, net: Arc<Net>, dns: Arc<Dns>, shared: Arc<Shared>, mut stopping: watch::Receiver<bool>) {
    let (flows, mut answers) = Flows::new(shared.session.clone(), shared.budget.flows, shared.budget.flows_per_peer);
    let (to_tunnel, mut dns_answers) = mpsc::channel::<udp::Answer>(DNS_ANSWERS);
    let handshake = shared.limits.handshake;
    let per_peer = per_peer(shared.limits.max_connections);
    let peers = endpoint.monitor().peers().clone();
    let (quic_out, mut quic_answers) = mpsc::channel::<udp::Answer>(QUIC_ANSWERS);
    let quic = (!shared.quic_ports.is_empty()).then(|| QuicSide::of(&shared)).flatten().map(Demux::new);
    // (No generation of the peers is 0: the first look at them fills the routes.)
    let mut driver = Driver { endpoint, net: net.clone(), shared, flows, dns, answers: to_tunnel, peers, routes: HashMap::new(), generation: 0, per_peer, ident: 0, quic, quic_out };
    let mut sweep = tokio::time::interval(SWEEP);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut spins = 0u32;
    loop {
        // The stack's turn: what its sockets have to send, which connections are up or
        // over, and when it wants to be looked at again.
        let (out, ready, delay) = {
            let mut inner = net.lock();
            inner.poll();
            let ready = inner.housekeep(&net, handshake);
            let out: Vec<Vec<u8>> = inner.device.tx.drain(..).collect();
            (out, ready, inner.poll_delay())
        };
        driver.hand_over(ready);
        driver.flush(out).await;
        // "At once" is taken at its word a few times; a socket that keeps saying it
        // without having anything to send is not allowed to spin the task.
        let wait = match delay {
            Some(Duration::ZERO) if spins < 16 => {
                spins += 1;
                Duration::ZERO
            }
            Some(delay) => {
                spins = 0;
                delay.max(Duration::from_millis(1))
            }
            None => {
                spins = 0;
                SWEEP
            }
        };
        tokio::select! {
            biased;
            // (Said once, or the proxy is gone altogether.)
            _ = stopping.changed() => break,
            received = driver.endpoint.recv() => {
                let Some((peer, packet)) = received else { break };
                let mut replies = Vec::new();
                replies.extend(driver.inbound(peer, packet));
                // What else is there already, up to a batch: one round of answers for all.
                for _ in 1..BATCH {
                    let Some((peer, packet)) = driver.endpoint.try_recv() else { break };
                    replies.extend(driver.inbound(peer, packet));
                }
                driver.flush(replies).await;
            }
            // The server's own answers before the flows': a lookup is what a device waits on.
            Some(answer) = dns_answers.recv() => {
                driver.ident = driver.ident.wrapping_add(1);
                let packets = udp::packets(answer.key.dst, answer.key.src, &answer.payload, TUNNEL_MTU, driver.ident);
                driver.flush(packets).await;
            }
            // What the QUIC side sends a device, from the address the device sent to.
            Some(answer) = quic_answers.recv() => {
                driver.ident = driver.ident.wrapping_add(1);
                let packets = udp::packets(answer.key.dst, answer.key.src, &answer.payload, TUNNEL_MTU, driver.ident);
                driver.flush(packets).await;
            }
            answer = answers.recv() => {
                if let Some(answer) = answer {
                    driver.ident = driver.ident.wrapping_add(1);
                    let packets = udp::packets(answer.key.dst, answer.key.src, &answer.payload, TUNNEL_MTU, driver.ident);
                    driver.flush(packets).await;
                }
            }
            _ = net.wake.notified() => {}
            _ = sweep.tick() => driver.sweep(),
            _ = tokio::time::sleep(wait) => {}
        }
    }
    // Stopping: what the QUIC side has queued for the devices goes out first (the closes of
    // their connections, said before the stop came here).
    while let Ok(answer) = quic_answers.try_recv() {
        driver.ident = driver.ident.wrapping_add(1);
        let packets = udp::packets(answer.key.dst, answer.key.src, &answer.payload, TUNNEL_MTU, driver.ident);
        driver.flush(packets).await;
    }
    // Stopping: every connection is reset, and the resets go out before the socket closes.
    let out: Vec<Vec<u8>> = {
        let mut inner = net.lock();
        inner.abort_all();
        inner.poll();
        inner.device.tx.drain(..).collect()
    };
    driver.flush(out).await;
    // The flows end with the driver: each writes its line. The socket is let go of before
    // the stop is said to be over: whoever binds the port next finds it free.
    let Driver { mut endpoint, flows, .. } = driver;
    drop(flows);
    endpoint.close().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{Icmpv4Repr, Ipv4Repr};

    #[test]
    fn one_peer_has_half_the_places_and_at_least_one() {
        assert_eq!((per_peer(512), per_peer(5), per_peer(1), per_peer(0)), (256, 2, 1, 1));
    }

    #[test]
    fn an_echo_request_is_answered_as_itself_and_nothing_else_is() {
        let (phone, payload) = (Ipv4Addr::new(10, 77, 0, 2), b"abcdefgh");
        let packet = |icmp: Icmpv4Repr<'_>| {
            let ip = Ipv4Repr { src_addr: phone, dst_addr: SERVER_ADDR, next_header: IpProtocol::Icmp, payload_len: icmp.buffer_len(), hop_limit: 3 };
            let mut bytes = vec![0u8; ip.buffer_len() + icmp.buffer_len()];
            ip.emit(&mut Ipv4Packet::new_unchecked(&mut bytes[..]), &ChecksumCapabilities::default());
            icmp.emit(&mut Icmpv4Packet::new_unchecked(&mut bytes[ip.buffer_len()..]), &ChecksumCapabilities::default());
            bytes
        };
        let request = packet(Icmpv4Repr::EchoRequest { ident: 7, seq_no: 9, data: payload });
        let reply = echo_reply(&request).unwrap();
        let ip = Ipv4Packet::new_checked(&reply[..]).unwrap();
        assert!(ip.verify_checksum());
        assert_eq!((ip.src_addr(), ip.dst_addr(), ip.hop_limit()), (SERVER_ADDR, phone, 64));
        let icmp = Icmpv4Packet::new_checked(ip.payload()).unwrap();
        assert_eq!(Icmpv4Repr::parse(&icmp, &ChecksumCapabilities::default()), Ok(Icmpv4Repr::EchoReply { ident: 7, seq_no: 9, data: payload }));

        // A reply is not answered, and neither is a request that was damaged on its way.
        assert_eq!(echo_reply(&packet(Icmpv4Repr::EchoReply { ident: 7, seq_no: 9, data: payload })), None);
        let mut damaged = request.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert_eq!(echo_reply(&damaged), None);
        assert_eq!(echo_reply(&request[..10]), None);
    }
}
