//! The WireGuard endpoint: one UDP socket, a tunnel per peer.
//!
//! What comes in is answered only when it comes from a peer of the state ([`Peers`]):
//!
//! - a handshake must carry the server's public key in its first MAC (who does not have
//!   the key is dropped before anything is computed for them), must decrypt to the static
//!   key of a peer, and must be newer than that peer's last one (a recorded handshake sent
//!   again is dropped);
//! - a data packet must belong to a session of a peer, decrypt, and not have been seen
//!   before; and the IP packet in it must have that peer's tunnel address as its source;
//! - everything else is dropped without an answer, and counted ([`Dropped`]).
//!
//! **Handshake floods.** Two things of `boringtun`'s are in use. Its rate limiter stands
//! in front of everything: beyond [`HANDSHAKES_PER_SECOND`] handshake messages a second
//! on the whole endpoint, a handshake is only looked at when it carries a cookie that was
//! sent to its source address (WireGuard's cookie reply; this is the one answer somebody
//! who is not a peer can get, it takes the server's public key to get it, and it costs no
//! key agreement). And each peer's tunnel has a limiter of its own (ten handshakes a
//! second), so one peer's key cannot be used to keep the endpoint busy either.
//!
//! A peer is followed where it goes: every packet that proves to be the peer's makes the
//! address it came from the one answers go to (roaming). Timers — keepalive, rekey,
//! handshake retry — are the tunnels' own and are run from here, four times a second.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use boringtun::noise::errors::WireGuardError;
use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use super::WgConfig;
use super::keys::Peers;

/// How often the tunnels' timers are run. They count in whole seconds; `boringtun` asks
/// for a call every 100 to 250 ms.
const TICK: Duration = Duration::from_millis(250);
/// How many handshake messages a second the endpoint looks at without asking for a cookie.
pub const HANDSHAKES_PER_SECOND: u64 = 50;
/// How many decrypted packets wait for [`Endpoint::recv`]. Beyond that they are dropped,
/// as any link drops what it cannot carry; TCP inside the tunnel sends again.
const INBOUND_QUEUE: usize = 1024;
/// The largest UDP datagram.
const MAX_DATAGRAM: usize = 65535;
/// What WireGuard adds to an IP packet: 16 bytes of header and 16 of tag.
pub const OVERHEAD: usize = 32;
/// A handshake response is this long; the shortest buffer the tunnel writes into is that
/// of an initiation.
const HANDSHAKE_RESPONSE: usize = 92;
const HANDSHAKE_INITIATION: usize = 148;

/// A peer, as the endpoint knows it: by its public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerId([u8; 32]);

impl PeerId {
    pub fn from_public_key(key: [u8; 32]) -> PeerId {
        PeerId(key)
    }
}

impl fmt::Debug for PeerId {
    /// The first bytes of the public key, as hex: enough to tell peers apart.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerId(")?;
        for byte in &self.0[..4] {
            write!(f, "{byte:02x}")?;
        }
        write!(f, "…)")
    }
}

/// One peer, as `status` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerStats {
    pub id: PeerId,
    pub name: String,
    /// Its address in the tunnel.
    pub address: Ipv4Addr,
    /// Where it was last heard from; `None` before its first handshake.
    pub endpoint: Option<SocketAddr>,
    /// How long ago the session in use was made; `None` while there is none.
    pub last_handshake: Option<Duration>,
    /// How many of its handshakes were answered since the endpoint began.
    pub handshakes: u64,
    /// Bytes of IP packets received from it and sent to it.
    pub rx: u64,
    pub tx: u64,
}

/// What was dropped without an answer, by reason.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Dropped {
    /// Not a WireGuard message.
    pub malformed: u64,
    /// A handshake without the server's public key in its MAC.
    pub bad_mac: u64,
    /// A handshake with a static key that is no peer's (or one that does not decrypt).
    pub unknown_key: u64,
    /// A message for a session no peer has.
    pub unknown_session: u64,
    /// A handshake or a data packet that was seen before.
    pub replayed: u64,
    /// From a peer's session, and still not right: it does not decrypt, or came for a
    /// session that has ended.
    pub invalid: u64,
    /// An IP packet whose source is not its peer's tunnel address.
    pub spoofed_source: u64,
    /// An IP packet that is not IPv4.
    pub not_ipv4: u64,
    /// A good packet nobody took in time ([`Endpoint::recv`] was not keeping up).
    pub queue_full: u64,
    /// Not dropped: handshakes that were sent a cookie instead of an answer, under load.
    pub cookies: u64,
}

impl Dropped {
    /// Everything that was dropped.
    pub fn total(&self) -> u64 {
        self.malformed + self.bad_mac + self.unknown_key + self.unknown_session + self.replayed + self.invalid + self.spoofed_source + self.not_ipv4 + self.queue_full
    }
}

#[derive(Default)]
struct Counters {
    malformed: AtomicU64,
    bad_mac: AtomicU64,
    unknown_key: AtomicU64,
    unknown_session: AtomicU64,
    replayed: AtomicU64,
    invalid: AtomicU64,
    spoofed_source: AtomicU64,
    not_ipv4: AtomicU64,
    queue_full: AtomicU64,
    cookies: AtomicU64,
}

fn count(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// One peer's tunnel.
struct Link {
    tunn: Tunn,
    name: String,
    address: Ipv4Addr,
    endpoint: Option<SocketAddr>,
    handshakes: u64,
}

#[derive(Default)]
struct Links {
    /// The generation of [`Peers`] these were made from.
    generation: u64,
    by_id: HashMap<PeerId, Link>,
    /// By the upper 24 bits of a tunnel's session indexes: whose a message is.
    by_index: HashMap<u32, PeerId>,
    next_index: u32,
}

struct Shared {
    socket: UdpSocket,
    addr: SocketAddr,
    peers: Peers,
    secret: StaticSecret,
    public: PublicKey,
    limiter: RateLimiter,
    links: Mutex<Links>,
    dropped: Counters,
}

impl Shared {
    /// The tunnels, brought in line with the peers first: a peer that was removed has no
    /// tunnel from here on, one that was added has one.
    fn links(&self) -> MutexGuard<'_, Links> {
        let mut links = self.links.lock().unwrap_or_else(|e| e.into_inner());
        let generation = self.peers.generation();
        if links.generation != generation {
            let peers = self.peers.list();
            let links = &mut *links;
            links.by_id.retain(|id, _| peers.iter().any(|p| p.id() == *id));
            links.by_index.retain(|_, id| links.by_id.contains_key(id));
            for peer in peers {
                if links.by_id.contains_key(&peer.id()) {
                    continue;
                }
                // 24 bits, and never one that is in use.
                let index = loop {
                    links.next_index = (links.next_index + 1) & 0x00ff_ffff;
                    if !links.by_index.contains_key(&links.next_index) {
                        break links.next_index;
                    }
                };
                // No keepalive of the server's own: the peer keeps the path open, and a
                // server that is not asked sends nothing. No rate limiter given: the
                // tunnel then has one of its own.
                let tunn = Tunn::new(self.secret.clone(), PublicKey::from(peer.public_key), None, None, index, None);
                links.by_index.insert(index, peer.id());
                links.by_id.insert(peer.id(), Link { tunn, name: peer.name, address: peer.address, endpoint: None, handshakes: 0 });
            }
            links.generation = generation;
        }
        links
    }

    fn stats(&self) -> Vec<PeerStats> {
        let links = self.links();
        // In the order the peers were added.
        self.peers
            .list()
            .iter()
            .filter_map(|peer| links.by_id.get(&peer.id()).map(|link| (peer.id(), link)))
            .map(|(id, link)| {
                let (last_handshake, tx, rx, _, _) = link.tunn.stats();
                PeerStats { id, name: link.name.clone(), address: link.address, endpoint: link.endpoint, last_handshake, handshakes: link.handshakes, rx: rx as u64, tx: tx as u64 }
            })
            .collect()
    }

    fn dropped(&self) -> Dropped {
        let of = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let c = &self.dropped;
        Dropped {
            malformed: of(&c.malformed),
            bad_mac: of(&c.bad_mac),
            unknown_key: of(&c.unknown_key),
            unknown_session: of(&c.unknown_session),
            replayed: of(&c.replayed),
            invalid: of(&c.invalid),
            spoofed_source: of(&c.spoofed_source),
            not_ipv4: of(&c.not_ipv4),
            queue_full: of(&c.queue_full),
            cookies: of(&c.cookies),
        }
    }

    /// Takes one datagram in. What must go back to the network is put in `out`, and the
    /// IP packet it carried, when it is its peer's to send, in `inbound`.
    fn datagram(&self, datagram: &[u8], from: SocketAddr, scratch: &mut [u8], out: &mut Vec<(SocketAddr, Vec<u8>)>, inbound: &mpsc::Sender<(PeerId, Vec<u8>)>) {
        let c = &self.dropped;
        let Ok(packet) = Tunn::parse_incoming_packet(datagram) else { return count(&c.malformed) };
        let mut links = self.links();
        let (id, is_initiation, proves_peer) = match &packet {
            // Whose handshake this is, is inside it. Before anything is computed for the
            // sender: its MAC, and under load its cookie.
            Packet::HandshakeInit(_) => {
                let init = match self.limiter.verify_packet(Some(from.ip()), datagram, scratch) {
                    Ok(Packet::HandshakeInit(init)) => init,
                    Ok(_) => return count(&c.malformed),
                    Err(TunnResult::WriteToNetwork(cookie)) => {
                        count(&c.cookies);
                        return out.push((from, cookie.to_vec()));
                    }
                    Err(_) => return count(&c.bad_mac),
                };
                match parse_handshake_anon(&self.secret, &self.public, &init) {
                    Ok(half) => (PeerId(half.peer_static_public), true, false),
                    Err(_) => return count(&c.unknown_key),
                }
            }
            Packet::HandshakeResponse(p) => match links.by_index.get(&(p.receiver_idx >> 8)) {
                Some(id) => (*id, false, true),
                None => return count(&c.unknown_session),
            },
            Packet::PacketCookieReply(p) => match links.by_index.get(&(p.receiver_idx >> 8)) {
                Some(id) => (*id, false, false),
                None => return count(&c.unknown_session),
            },
            Packet::PacketData(p) => match links.by_index.get(&(p.receiver_idx >> 8)) {
                Some(id) => (*id, false, true),
                None => return count(&c.unknown_session),
            },
        };
        let Some(link) = links.by_id.get_mut(&id) else { return count(&c.unknown_key) };
        match link.tunn.decapsulate(Some(from.ip()), datagram, scratch) {
            TunnResult::WriteToNetwork(reply) => {
                // The answer to a handshake that was this peer's and new; or, when the
                // peer's own limiter is over its limit, a cookie — that proves nothing.
                if is_initiation && reply.len() == HANDSHAKE_RESPONSE {
                    link.handshakes += 1;
                    link.endpoint = Some(from);
                } else if proves_peer {
                    link.endpoint = Some(from);
                }
                out.push((from, reply.to_vec()));
                // What waited for a session goes out now.
                while let TunnResult::WriteToNetwork(queued) = link.tunn.decapsulate(None, &[], scratch) {
                    out.push((from, queued.to_vec()));
                }
            }
            TunnResult::WriteToTunnelV4(packet, source) => {
                link.endpoint = Some(from);
                if source != link.address {
                    return count(&c.spoofed_source);
                }
                if inbound.try_send((id, packet.to_vec())).is_err() {
                    count(&c.queue_full);
                }
            }
            TunnResult::WriteToTunnelV6(..) => {
                link.endpoint = Some(from);
                count(&c.not_ipv4);
            }
            // A keepalive, or a message that only moved the handshake on.
            TunnResult::Done => {
                if proves_peer {
                    link.endpoint = Some(from);
                }
            }
            TunnResult::Err(WireGuardError::WrongTai64nTimestamp | WireGuardError::DuplicateCounter | WireGuardError::InvalidCounter) => count(&c.replayed),
            TunnResult::Err(_) => count(&c.invalid),
        }
    }

    /// Runs every tunnel's timers; what they want sent is put in `out`.
    fn timers(&self, scratch: &mut [u8], out: &mut Vec<(SocketAddr, Vec<u8>)>) {
        self.limiter.reset_count();
        let mut links = self.links();
        for link in links.by_id.values_mut() {
            // (An expired tunnel says so as an error; it stays, for the peer's next handshake.)
            if let TunnResult::WriteToNetwork(datagram) = link.tunn.update_timers(scratch)
                && let Some(to) = link.endpoint
            {
                out.push((to, datagram.to_vec()));
            }
        }
    }
}

/// What can be asked of a running endpoint from elsewhere (the control socket).
#[derive(Clone)]
pub struct Monitor {
    shared: Arc<Shared>,
}

impl Monitor {
    /// Where the endpoint listens.
    pub fn addr(&self) -> SocketAddr {
        self.shared.addr
    }

    /// Every peer, in the order they were added.
    pub fn stats(&self) -> Vec<PeerStats> {
        self.shared.stats()
    }

    pub fn dropped(&self) -> Dropped {
        self.shared.dropped()
    }

    /// The peers this endpoint answers.
    pub fn peers(&self) -> &Peers {
        &self.shared.peers
    }
}

/// A WireGuard endpoint that is listening. Dropping it closes the socket.
pub struct Endpoint {
    shared: Arc<Shared>,
    inbound: mpsc::Receiver<(PeerId, Vec<u8>)>,
    task: tokio::task::JoinHandle<()>,
}

impl Endpoint {
    /// Binds the UDP socket and begins to answer the peers of `peers`, as they are at any
    /// moment: one that is added is answered from then on, one that is removed is not.
    pub async fn bind(cfg: &WgConfig, peers: Peers) -> io::Result<Endpoint> {
        let socket = UdpSocket::bind(cfg.listen).await.map_err(|e| io::Error::new(e.kind(), format!("cannot listen on {} (UDP, WireGuard): {e}", cfg.listen)))?;
        let addr = socket.local_addr()?;
        let secret = peers.server_secret();
        let public = PublicKey::from(&secret);
        let shared = Arc::new(Shared {
            socket,
            addr,
            limiter: RateLimiter::new(&public, HANDSHAKES_PER_SECOND),
            secret,
            public,
            peers,
            // The first indexes are not the same on every run.
            links: Mutex::new(Links { next_index: std::process::id() & 0x00ff_ffff, ..Links::default() }),
            dropped: Counters::default(),
        });
        let (tx, inbound) = mpsc::channel(INBOUND_QUEUE);
        let task = tokio::spawn(run(shared.clone(), tx));
        Ok(Endpoint { shared, inbound, task })
    }

    /// The address the socket is bound to.
    pub fn local_addr(&self) -> SocketAddr {
        self.shared.addr
    }

    /// One IP packet a peer sent, decrypted: IPv4, with that peer's tunnel address as its
    /// source. `None` when the endpoint has ended.
    pub async fn recv(&mut self) -> Option<(PeerId, Vec<u8>)> {
        self.inbound.recv().await
    }

    /// One more packet, when one is there already.
    pub fn try_recv(&mut self) -> Option<(PeerId, Vec<u8>)> {
        self.inbound.try_recv().ok()
    }

    /// Sends one IP packet to a peer, to where it was last heard from. A peer that has no
    /// session at the moment is asked for one, and the packet waits in its tunnel for it
    /// (a bounded wait: the tunnel keeps a few hundred packets). An error when the peer is
    /// not one (any more), or was never heard from.
    pub async fn send(&self, peer: PeerId, ip_packet: &[u8]) -> io::Result<()> {
        let (to, datagram) = {
            let mut links = self.shared.links();
            let link = links.by_id.get_mut(&peer).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "wireguard: no such peer"))?;
            let to = link.endpoint.ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "wireguard: the peer has not been heard from"))?;
            let mut buf = vec![0u8; (ip_packet.len() + OVERHEAD).max(HANDSHAKE_INITIATION)];
            match link.tunn.encapsulate(ip_packet, &mut buf) {
                TunnResult::WriteToNetwork(datagram) => {
                    let len = datagram.len();
                    buf.truncate(len);
                    (to, buf)
                }
                TunnResult::Err(e) => return Err(io::Error::other(format!("wireguard: {e:?}"))),
                // Waiting in the tunnel for a handshake that is on its way.
                _ => return Ok(()),
            }
        };
        self.shared.socket.send_to(&datagram, to).await.map(|_| ())
    }

    /// Every peer, in the order they were added.
    pub fn stats(&self) -> Vec<PeerStats> {
        self.shared.stats()
    }

    /// What was dropped without an answer so far.
    pub fn dropped(&self) -> Dropped {
        self.shared.dropped()
    }

    /// A handle for whoever wants the numbers while something else owns the endpoint.
    pub fn monitor(&self) -> Monitor {
        Monitor { shared: self.shared.clone() }
    }

    /// Stops reading the socket and running the timers, and waits until that has stopped:
    /// from then on only [`Monitor`]s hold the socket, and it is closed with the last of
    /// them. (Dropping the endpoint stops the same, without waiting.)
    pub async fn close(&mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Reads the socket and runs the timers until the endpoint is dropped.
async fn run(shared: Arc<Shared>, inbound: mpsc::Sender<(PeerId, Vec<u8>)>) {
    let mut datagram = vec![0u8; MAX_DATAGRAM];
    let mut scratch = vec![0u8; MAX_DATAGRAM];
    let mut out = Vec::new();
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            received = shared.socket.recv_from(&mut datagram) => match received {
                Ok((len, from)) => shared.datagram(&datagram[..len], from, &mut scratch, &mut out, &inbound),
                // What a UDP socket reports here is about a datagram that was sent (an
                // ICMP error that came back); the socket itself is as good as before.
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            },
            _ = tick.tick() => shared.timers(&mut scratch, &mut out),
        }
        for (to, datagram) in out.drain(..) {
            let _ = shared.socket.send_to(&datagram, to).await;
        }
    }
}
