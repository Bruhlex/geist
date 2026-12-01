//! Datagrams in and out of the QUIC side.
//!
//! - [`Demux`] is what a source of datagrams (a WireGuard device's stack, the `--h3`
//!   listener) hands every datagram of a QUIC port to. A flow it has not seen begins with
//!   the client's first Initial: that is opened here with the keys anyone can derive
//!   ([`geist_fingerprint::quic`]), the ClientHello put together from its CRYPTO frames —
//!   over as many datagrams as the client spreads it, its first ones held meanwhile — and
//!   then it is decided: read (the datagrams go to `quinn`, unchanged and in order) or passed
//!   on untouched, with a reason. `quinn` never sees a connection that is not read.
//! - [`Socket`] is the socket `quinn` has: what the sources deliver comes out of it, and
//!   what `quinn` sends goes back the way the client came ([`Back`]), found by the client's
//!   address and the address it sent to ([`Routes`]).
//! - [`Wire`] logs a connection's packets as they pass, for its record.
//! - [`CidKey`] makes the proxy's own connection IDs recognisable: a datagram from an
//!   address nobody knows whose connection ID is one of ours is a client that moved
//!   (migration), and goes to `quinn` as well.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io;
use std::io::IoSliceMut;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use serde_json::json;
use tokio::sync::mpsc;
use geist_fingerprint::ClientHello;
use geist_fingerprint::quic::{self as initial, CryptoAssembler, InitialKeys, VERSION_1};

use super::{QuicSide, Source};
use crate::connstore::ConnRecord;
use crate::session::Session;
use crate::wg::PeerId;
use crate::wg::udp;

/// How many flows a demux may be deciding about at once, and of one client (a device, an
/// address at the listener); a new one beyond is dropped (its client sends again).
pub(crate) const MAX_DECIDING: usize = 1024;
pub(crate) const MAX_DECIDING_PER_SOURCE: usize = MAX_DECIDING / 4;
/// The least a datagram that carries a client's Initial is: shorter, a server discards it
/// (RFC 9000 14.1), and so does the proxy, before anything is decided or kept of it.
pub(crate) const MIN_INITIAL: usize = 1200;
/// How many datagrams of one flow are held while its ClientHello is not whole, and how many
/// bytes. A browser's hello takes two datagrams.
const MAX_HELD: usize = 16;
const MAX_HELD_BYTES: usize = 64 * 1024;
/// How long a flow may take to send its whole ClientHello before it is passed on as it is.
pub(crate) const DECIDE_WITHIN: std::time::Duration = std::time::Duration::from_secs(2);
/// How long a flow that is passed on is remembered as one without a datagram.
const PASSING_IDLE: std::time::Duration = udp::IDLE;
/// How many datagrams may wait for `quinn` to take them.
const INBOX: usize = 4096;
/// The packets of a connection logged one by one, each way; the rest are counted.
pub(crate) const PACKETS_LOGGED: u32 = 64;
/// The length of the proxy's own connection IDs.
pub(crate) const CID_LEN: usize = 8;

/// One flow: the client's address and port, and the address and port it sent to.
pub(crate) type FlowKey = (SocketAddr, SocketAddr);
/// How `quinn`'s datagrams find their way back: the client's address and port, and the
/// address the client sent to (`quinn` keeps that per connection and sends from it).
pub(crate) type RouteKey = (SocketAddr, IpAddr);

/// Where a datagram came from, and so where the answers go.
#[derive(Clone)]
pub(crate) enum Via {
    /// A WireGuard device: answers go into its tunnel.
    Tunnel { peer: PeerId, name: Arc<str>, asked: Option<Arc<str>>, answers: mpsc::Sender<udp::Answer> },
    /// The `--h3` listener: answers go out of its socket.
    Listener(Arc<std::net::UdpSocket>),
}

/// The way back to one client.
pub(crate) enum Back {
    Tunnel { answers: mpsc::Sender<udp::Answer>, peer: PeerId, client: SocketAddrV4, local: SocketAddrV4 },
    Listener { socket: Arc<std::net::UdpSocket>, client: SocketAddr },
}

impl Back {
    pub(crate) fn of(via: &Via, client: SocketAddr, local: SocketAddr) -> Option<Back> {
        Some(match (via, client, local) {
            (Via::Tunnel { peer, answers, .. }, SocketAddr::V4(client), SocketAddr::V4(local)) => Back::Tunnel { answers: answers.clone(), peer: *peer, client, local },
            (Via::Listener(socket), client, _) => Back::Listener { socket: socket.clone(), client },
            _ => return None,
        })
    }

    /// Sends one datagram. One that finds no room (a full queue to the tunnel, a socket that
    /// would block) is lost, as UDP is: QUIC sends again.
    fn send(&self, payload: &[u8]) {
        match self {
            Back::Tunnel { answers, peer, client, local } => {
                let _ = answers.try_send(udp::Answer { key: udp::Key { peer: *peer, src: *client, dst: *local }, payload: payload.to_vec() });
            }
            Back::Listener { socket, client } => {
                let _ = socket.send_to(payload, client);
            }
        }
    }
}

impl Source {
    pub(crate) fn of(via: &Via, client: SocketAddr) -> Source {
        match via {
            Via::Tunnel { peer, .. } => Source::Peer(*peer),
            Via::Listener(_) => Source::Address(client.ip()),
        }
    }

    fn of_back(back: &Back) -> Source {
        match back {
            Back::Tunnel { peer, .. } => Source::Peer(*peer),
            Back::Listener { client, .. } => Source::Address(client.ip()),
        }
    }

    /// Who it is, in words.
    pub(crate) fn said(&self) -> &'static str {
        match self {
            Source::Peer(_) => "this device",
            Source::Address(_) => "this address",
        }
    }
}

/// One client address's way back, and the connection whose packets pass there.
pub(crate) struct Route {
    back: Back,
    /// Whose way back it is, for that client's share of them.
    source: Source,
    wire: Mutex<Option<Arc<Wire>>>,
    /// When a datagram last passed, either way.
    last: Mutex<Instant>,
    /// The Destination Connection ID the client's first Initial had, for a route made for
    /// a new connection (empty for one a client that moved came by).
    first_dcid: Vec<u8>,
    /// What the address has sent and been sent, until it is proven.
    budget: Mutex<Budget>,
}

/// Anti-amplification, kept here as well as in `quinn`: until a client's address is proven,
/// no more than three times what came from it goes to it (RFC 9000 8.1). `quinn` lets one
/// datagram more through when any of that is left (quinn-rs/quinn#1082); here a datagram
/// that would go beyond is not sent (`quinn` sends again, when more has come). An address
/// is proven only by what `quinn` has validated ([`Route::prove`]): the handshake is
/// through, or the client's token after a Retry checked. Header bits prove nothing: they are
/// not protected, and anybody who sends from an address can set them.
#[derive(Default)]
struct Budget {
    proven: bool,
    received: u64,
    sent: u64,
}

impl Route {
    pub(crate) fn new(back: Back, wire: Option<Arc<Wire>>, first_dcid: Vec<u8>) -> Route {
        // The way of a client that moved: `quinn` proves the new address itself.
        let proven = first_dcid.is_empty();
        let source = Source::of_back(&back);
        Route { back, source, wire: Mutex::new(wire), last: Mutex::new(Instant::now()), first_dcid, budget: Mutex::new(Budget { proven, ..Budget::default() }) }
    }

    /// A datagram from the client: what it adds to the budget.
    pub(crate) fn received(&self, datagram: &[u8]) {
        let mut budget = self.budget.lock().unwrap_or_else(|e| e.into_inner());
        if !budget.proven {
            budget.received += datagram.len() as u64;
        }
    }

    /// The address is proven: `quinn` has validated it (the handshake is through, or the
    /// client's token after a Retry checked). From now on nothing is held back.
    pub(crate) fn prove(&self) {
        self.budget.lock().unwrap_or_else(|e| e.into_inner()).proven = true;
    }

    /// Whether a datagram may go to the client now; it is counted when it may.
    fn may_send(&self, datagram: &[u8]) -> bool {
        let mut budget = self.budget.lock().unwrap_or_else(|e| e.into_inner());
        if budget.proven {
            return true;
        }
        if budget.sent + datagram.len() as u64 > 3 * budget.received {
            return false;
        }
        budget.sent += datagram.len() as u64;
        true
    }

    /// Whether the connection of this route began with an Initial to `dcid`.
    fn began_with(&self, dcid: &[u8]) -> bool {
        !self.first_dcid.is_empty() && self.first_dcid == dcid
    }

    fn touch(&self) {
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    pub(crate) fn idle_since(&self) -> Instant {
        *self.last.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn wire(&self) -> Option<Arc<Wire>> {
        self.wire.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub(crate) fn set_wire(&self, wire: Arc<Wire>) {
        self.wire.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert(wire);
    }
}

/// Every way back, by client and the address it sent to.
#[derive(Default)]
pub(crate) struct Routes {
    map: Mutex<RouteMap>,
}

/// The ways back, and how many of them each client has.
#[derive(Default)]
pub(crate) struct RouteMap {
    routes: HashMap<RouteKey, Arc<Route>>,
    per_source: HashMap<Source, usize>,
}

impl RouteMap {
    pub(crate) fn get(&self, key: &RouteKey) -> Option<&Arc<Route>> {
        self.routes.get(key)
    }

    pub(crate) fn len(&self) -> usize {
        self.routes.len()
    }

    /// How many ways back `source` has.
    pub(crate) fn of(&self, source: &Source) -> usize {
        self.per_source.get(source).copied().unwrap_or(0)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&RouteKey, &Arc<Route>)> {
        self.routes.iter()
    }

    fn uncount(per_source: &mut HashMap<Source, usize>, route: &Route) {
        if let Some(count) = per_source.get_mut(&route.source) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                per_source.remove(&route.source);
            }
        }
    }

    pub(crate) fn insert(&mut self, key: RouteKey, route: Arc<Route>) {
        *self.per_source.entry(route.source.clone()).or_default() += 1;
        if let Some(old) = self.routes.insert(key, route) {
            Self::uncount(&mut self.per_source, &old);
        }
    }

    pub(crate) fn remove(&mut self, key: &RouteKey) {
        if let Some(old) = self.routes.remove(key) {
            Self::uncount(&mut self.per_source, &old);
        }
    }

    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&RouteKey, &Arc<Route>) -> bool) {
        let per_source = &mut self.per_source;
        self.routes.retain(|key, route| {
            let kept = keep(key, route);
            if !kept {
                Self::uncount(per_source, route);
            }
            kept
        });
    }
}

impl Routes {
    pub(crate) fn lock(&self) -> MutexGuard<'_, RouteMap> {
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn get(&self, key: &RouteKey) -> Option<Arc<Route>> {
        self.lock().get(key).cloned()
    }
}

/// Which way a packet went.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dir {
    In,
    Out,
}

impl Dir {
    fn name(self) -> &'static str {
        match self {
            Dir::In => "in",
            Dir::Out => "out",
        }
    }

    fn at(self) -> usize {
        match self {
            Dir::In => 0,
            Dir::Out => 1,
        }
    }
}

/// The packets of one QUIC connection, as they pass: logged into its record (once it has
/// one; until then kept) for the first [`PACKETS_LOGGED`] each way, then counted.
pub(crate) struct Wire {
    session: Arc<Session>,
    inner: Mutex<WireInner>,
}

#[derive(Default)]
struct WireInner {
    record: Option<Arc<ConnRecord>>,
    /// Lines that came before the record, and how many.
    waiting: Vec<u8>,
    waiting_n: u64,
    logged: [u32; 2],
    /// Packets beyond the logged ones, and their bytes.
    more: [(u64, u64); 2],
}

impl Wire {
    pub(crate) fn new(session: Arc<Session>) -> Arc<Wire> {
        Arc::new(Wire { session, inner: Mutex::default() })
    }

    fn lock(&self) -> MutexGuard<'_, WireInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// One datagram, `dir` from the client's point of view.
    pub(crate) fn datagram(&self, dir: Dir, datagram: &[u8]) {
        let mut inner = self.lock();
        let at = dir.at();
        let mut lines = Vec::new();
        let mut n = 0;
        let t = crate::render::index_time(self.session.now());
        for (packet, length) in packets(datagram) {
            if inner.logged[at] < PACKETS_LOGGED {
                inner.logged[at] += 1;
                n += 1;
                lines.extend_from_slice(json!({"t": t, "kind": "quic", "dir": dir.name(), "packet": packet, "length": length}).to_string().as_bytes());
                lines.push(b'\n');
            } else {
                inner.more[at].0 += 1;
                inner.more[at].1 += length as u64;
            }
        }
        if n == 0 {
            return;
        }
        match &inner.record {
            Some(record) => record.quic_packets(&lines, n),
            None => {
                inner.waiting.extend_from_slice(&lines);
                inner.waiting_n += n;
            }
        }
    }

    /// The connection has its record: what was kept goes there, and all that follows.
    pub(crate) fn attach(&self, record: Arc<ConnRecord>) {
        let mut inner = self.lock();
        let waiting = std::mem::take(&mut inner.waiting);
        let n = std::mem::take(&mut inner.waiting_n);
        if n > 0 {
            record.quic_packets(&waiting, n);
        }
        inner.record = Some(record);
    }

    /// The connection is over: what was only counted is said, a line each way.
    pub(crate) fn finish(&self) {
        let inner = self.lock();
        let Some(record) = &inner.record else { return };
        let t = crate::render::index_time(self.session.now());
        for dir in [Dir::In, Dir::Out] {
            let (packets, length) = inner.more[dir.at()];
            if packets > 0 {
                let mut line = json!({"t": t, "kind": "quic", "dir": dir.name(), "packets": packets, "length": length}).to_string();
                line.push('\n');
                record.quic_packets(line.as_bytes(), 1);
            }
        }
    }
}

/// The packets a datagram holds, by the kind their header says and their length. Coalesced
/// long-header packets are split by their Length field; a short header takes the rest of the
/// datagram. Read without any key: the header bits that say this are not protected.
pub(crate) fn packets(datagram: &[u8]) -> Vec<(&'static str, usize)> {
    let mut out = Vec::new();
    let mut rest = datagram;
    while let Some(&first) = rest.first() {
        // Zeros after the last packet pad the datagram.
        if first == 0 && !out.is_empty() {
            break;
        }
        if first & 0x80 == 0 {
            out.push(("1rtt", rest.len()));
            break;
        }
        let version = rest.get(1..5).map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]));
        let kind = match (version, (first >> 4) & 0x03) {
            (Some(0), _) => "version_negotiation",
            (_, 0) => "initial",
            (_, 1) => "0rtt",
            (_, 2) => "handshake",
            _ => "retry",
        };
        let length = if matches!(kind, "version_negotiation" | "retry") { None } else { long_packet_len(rest, kind == "initial") };
        match length {
            Some(length) if length <= rest.len() => {
                out.push((kind, length));
                rest = &rest[length..];
            }
            _ => {
                out.push((kind, rest.len()));
                break;
            }
        }
    }
    out
}

fn varint(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let first = *bytes.get(*at)?;
    let len = 1usize << (first >> 6);
    let rest = bytes.get(*at + 1..*at + len)?;
    *at += len;
    Some(rest.iter().fold(u64::from(first & 0x3f), |v, b| v << 8 | u64::from(*b)))
}

/// The whole length of the long-header packet `packet` begins with, by its Length field.
fn long_packet_len(packet: &[u8], initial: bool) -> Option<usize> {
    let mut at = 5;
    let dcid = usize::from(*packet.get(at)?);
    at += 1 + dcid;
    let scid = usize::from(*packet.get(at)?);
    at += 1 + scid;
    if initial {
        let token = usize::try_from(varint(packet, &mut at)?).ok()?;
        at = at.checked_add(token)?;
    }
    let length = usize::try_from(varint(packet, &mut at)?).ok()?;
    at.checked_add(length)
}

/// The key that marks the proxy's own connection IDs: eight bytes, four of them random and
/// four an HMAC of those under a key of this run. One that checks is one of ours (or one
/// in four billion that is not: it goes to `quinn`, which knows no connection of it).
#[derive(Clone)]
pub(crate) struct CidKey(Arc<ring::hmac::Key>);

impl fmt::Debug for CidKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CidKey")
    }
}

impl CidKey {
    pub(crate) fn new() -> CidKey {
        let rng = ring::rand::SystemRandom::new();
        let key = ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &rng).expect("the system's randomness");
        CidKey(Arc::new(key))
    }

    fn tag(&self, nonce: &[u8]) -> [u8; 4] {
        let tag = ring::hmac::sign(&self.0, nonce);
        [tag.as_ref()[0], tag.as_ref()[1], tag.as_ref()[2], tag.as_ref()[3]]
    }

    /// Whether `cid` is one this key made.
    pub(crate) fn is_ours(&self, cid: &[u8]) -> bool {
        cid.len() == CID_LEN && self.tag(&cid[..4]) == cid[4..]
    }

    /// Whether a datagram is a short-header packet to one of our connection IDs.
    fn short_header_to_us(&self, datagram: &[u8]) -> bool {
        datagram.first().is_some_and(|first| first & 0x80 == 0) && datagram.get(1..1 + CID_LEN).is_some_and(|cid| self.is_ours(cid))
    }
}

impl quinn::ConnectionIdGenerator for CidKey {
    fn generate_cid(&mut self) -> quinn::ConnectionId {
        let mut cid = [0u8; CID_LEN];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut cid[..4]).expect("the system's randomness");
        let tag = self.tag(&cid[..4]);
        cid[4..].copy_from_slice(&tag);
        quinn::ConnectionId::new(&cid)
    }

    fn cid_len(&self) -> usize {
        CID_LEN
    }

    fn cid_lifetime(&self) -> Option<std::time::Duration> {
        None
    }
}

// ---------------------------------------------------------------------------------------
// The socket quinn has.

struct Inbox {
    queue: VecDeque<(SocketAddr, IpAddr, Vec<u8>)>,
    waker: Option<Waker>,
}

/// `quinn`'s socket: nothing of the system's. What sources deliver comes out of it; what
/// `quinn` sends goes back by its [`Routes`].
pub(crate) struct Socket {
    inbox: Mutex<Inbox>,
    routes: Arc<Routes>,
}

impl fmt::Debug for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("quic::Socket")
    }
}

impl Socket {
    pub(crate) fn new(routes: Arc<Routes>) -> Socket {
        Socket { inbox: Mutex::new(Inbox { queue: VecDeque::new(), waker: None }), routes }
    }

    /// A client's datagram to `local`, for `quinn`. Beyond [`INBOX`] waiting it is lost.
    pub(crate) fn deliver(&self, client: SocketAddr, local: IpAddr, payload: Vec<u8>) {
        let mut inbox = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
        if inbox.queue.len() >= INBOX {
            return;
        }
        inbox.queue.push_back((client, local, payload));
        if let Some(waker) = inbox.waker.take() {
            waker.wake();
        }
    }
}

/// `quinn` may always send: what finds no room further on is lost there.
#[derive(Debug)]
struct Writable;

impl quinn::UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl quinn::AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(Writable)
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        let route = match transmit.src_ip {
            Some(local) => self.routes.get(&(transmit.destination, local)),
            None => self.routes.lock().iter().find(|((client, _), _)| *client == transmit.destination).map(|(_, route)| route.clone()),
        };
        // A client nobody knows the way to any more (its route expired): nothing to do.
        let Some(route) = route else { return Ok(()) };
        route.touch();
        let size = transmit.segment_size.unwrap_or(transmit.contents.len()).max(1);
        let wire = route.wire();
        for datagram in transmit.contents.chunks(size) {
            if !route.may_send(datagram) {
                continue;
            }
            if let Some(wire) = &wire {
                wire.datagram(Dir::Out, datagram);
            }
            route.back.send(datagram);
        }
        Ok(())
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [quinn::udp::RecvMeta]) -> Poll<io::Result<usize>> {
        let mut inbox = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
        let mut n = 0;
        while n < bufs.len().min(meta.len()) {
            let Some((client, local, payload)) = inbox.queue.pop_front() else { break };
            let len = payload.len().min(bufs[n].len());
            bufs[n][..len].copy_from_slice(&payload[..len]);
            let mut m = quinn::udp::RecvMeta::default();
            m.addr = client;
            m.len = len;
            m.stride = len;
            m.ecn = None;
            m.dst_ip = Some(local);
            meta[n] = m;
            n += 1;
        }
        if n == 0 {
            inbox.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(n))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from(([0, 0, 0, 0], 443)))
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

// ---------------------------------------------------------------------------------------
// Deciding.

/// What became of a datagram.
pub(crate) enum Routed {
    /// It went to `quinn`.
    Quic,
    /// It is held while the flow's ClientHello is not whole.
    Held,
    /// These datagrams are to go on untouched (the one just given, or with it those that
    /// were held), and, when it was decided just now, why and the connection's record.
    Pass(Vec<Vec<u8>>, Option<Passed>),
    /// It was dropped: too many flows at once, or a client at the `--h3` listener that is
    /// not answered (it has nowhere else to go).
    Dropped,
}

/// Why a flow is passed on untouched, and the record of the connection when its hello
/// could be read (it ends when the flow does).
pub(crate) struct Passed {
    pub reason: String,
    pub record: Option<Arc<ConnRecord>>,
}

/// What the client's first Initial packets said, as far as they went.
pub(crate) struct Opened {
    pub version: u32,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    pub hello_raw: Vec<u8>,
    pub hello: ClientHello,
}

struct Deciding {
    began: Instant,
    source: Source,
    held: Vec<Vec<u8>>,
    bytes: usize,
    /// The Initial's keys and what was read of it, once an Initial came.
    initial: Option<(InitialKeys, Vec<u8>, Vec<u8>, CryptoAssembler)>,
}

/// What a flow turns out to be.
enum Verdict {
    Hold,
    Read(Opened),
    Pass(String, Option<Opened>),
}

/// The flows of one source: those being decided about and those passed on.
pub(crate) struct Demux {
    side: Arc<QuicSide>,
    deciding: HashMap<FlowKey, Deciding>,
    /// How many of `deciding` each client has.
    deciding_of: HashMap<Source, usize>,
    passing: HashMap<FlowKey, Instant>,
}

/// Whether a datagram carries a client's Initial of version 1 and is shorter than a client
/// must make it ([`MIN_INITIAL`]).
fn short_initial(datagram: &[u8]) -> bool {
    datagram.len() < MIN_INITIAL && matches!(initial::version_and_dcid(datagram), Some((VERSION_1, _))) && datagram[0] & 0x30 == 0
}

impl Demux {
    pub(crate) fn new(side: Arc<QuicSide>) -> Demux {
        Demux { side, deciding: HashMap::new(), deciding_of: HashMap::new(), passing: HashMap::new() }
    }

    /// The flow is decided: it is no longer one of its client's flows being decided about.
    fn stop_deciding(&mut self, flow: &FlowKey) -> Option<Deciding> {
        let deciding = self.deciding.remove(flow)?;
        if let Some(count) = self.deciding_of.get_mut(&deciding.source) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.deciding_of.remove(&deciding.source);
            }
        }
        Some(deciding)
    }

    /// One datagram from `client` to `local`, which came by `via`.
    pub(crate) fn datagram(&mut self, client: SocketAddr, local: SocketAddr, payload: Vec<u8>, via: &Via) -> Routed {
        let flow = (client, local);
        if let Some(seen) = self.passing.get_mut(&flow) {
            *seen = Instant::now();
            return self.pass(via, flow, vec![payload], None);
        }
        // A connection that is read already: unless this is the Initial of a new one.
        if !self.deciding.contains_key(&flow)
            && let Some(route) = self.side.routes.get(&(client, local.ip()))
            && !self.is_new_connection(&route, &payload)
        {
            self.side.deliver(&route, client, local.ip(), payload);
            return Routed::Quic;
        }
        // A client that moved: its packets carry one of our connection IDs.
        if !self.deciding.contains_key(&flow) && self.side.cids.short_header_to_us(&payload) {
            return match self.side.follow(client, local, via) {
                Some(route) => {
                    self.side.deliver(&route, client, local.ip(), payload);
                    Routed::Quic
                }
                None => Routed::Dropped,
            };
        }
        // Discarded as a server discards it, whoever sends it: nothing is held, decided,
        // admitted or said of it.
        if short_initial(&payload) {
            return Routed::Dropped;
        }
        if !self.deciding.contains_key(&flow) {
            match initial::version_and_dcid(&payload) {
                None => return self.decided(via, flow, vec![payload], Verdict::Pass(not_a_beginning(), None)),
                Some((0, _)) => return self.decided(via, flow, vec![payload], Verdict::Pass("a Version Negotiation packet from the client".into(), None)),
                Some((version, _)) if version != VERSION_1 => {
                    let name = if version == initial::VERSION_2 { " (QUIC version 2)" } else { "" };
                    let why = format!("QUIC version 0x{version:08x}{name} is not one the proxy speaks: it reads version 1");
                    return self.decided(via, flow, vec![payload], Verdict::Pass(why, None));
                }
                Some(_) => {}
            }
            let source = Source::of(via, client);
            if self.deciding.len() >= MAX_DECIDING || self.deciding_of.get(&source).copied().unwrap_or(0) >= MAX_DECIDING_PER_SOURCE {
                return Routed::Dropped;
            }
            *self.deciding_of.entry(source.clone()).or_default() += 1;
            self.deciding.insert(flow, Deciding { began: Instant::now(), source, held: Vec::new(), bytes: 0, initial: None });
        }
        let verdict = {
            let deciding = self.deciding.get_mut(&flow).expect("inserted above");
            deciding.bytes += payload.len();
            deciding.held.push(payload);
            let latest = deciding.held.last().expect("just pushed").clone();
            let verdict = match read_more(deciding, &latest) {
                // Only now is the site known: the lists decide.
                Verdict::Read(opened) if !self.side.reads(via, local, &opened) => Verdict::Pass("passthrough".to_string(), Some(opened)),
                verdict => verdict,
            };
            match verdict {
                Verdict::Hold if deciding.held.len() >= MAX_HELD || deciding.bytes >= MAX_HELD_BYTES => {
                    Verdict::Pass(format!("its ClientHello was not whole after {} datagrams ({} bytes)", deciding.held.len(), deciding.bytes), None)
                }
                verdict => verdict,
            }
        };
        if matches!(verdict, Verdict::Hold) {
            return Routed::Held;
        }
        let held = self.stop_deciding(&flow).map(|d| d.held).unwrap_or_default();
        self.decided(via, flow, held, verdict)
    }

    /// Whether `payload`, to a client address that has a route, begins a connection of its
    /// own: an Initial to a connection ID that is neither ours nor the one the route's
    /// connection began with.
    fn is_new_connection(&self, route: &Route, payload: &[u8]) -> bool {
        match initial::version_and_dcid(payload) {
            Some((VERSION_1, dcid)) if payload[0] & 0x30 == 0 => !self.side.cids.is_ours(dcid) && !route.began_with(dcid),
            _ => false,
        }
    }

    /// Acts on a verdict for `held`, the flow's datagrams so far.
    fn decided(&mut self, via: &Via, flow: FlowKey, held: Vec<Vec<u8>>, verdict: Verdict) -> Routed {
        match verdict {
            Verdict::Hold => Routed::Held,
            Verdict::Read(opened) => {
                let (client, local) = flow;
                match (self.side.admit(via, client, local, opened, held), via) {
                    (Ok(()), _) => Routed::Quic,
                    // No room for one more of this device's: its connection goes on to its
                    // site unread, as one that is not read does. (No record of its hello: a
                    // flood is not one file each.)
                    (Err(refused), Via::Tunnel { .. }) => self.pass(via, flow, refused.held, Some(Passed { reason: refused.why, record: None })),
                    // At the listener: the client sends again, and is decided about then.
                    (Err(_), Via::Listener(_)) => Routed::Dropped,
                }
            }
            Verdict::Pass(reason, opened) => match via {
                Via::Tunnel { .. } => {
                    let record = opened.and_then(|opened| self.side.passed(via, flow.0, flow.1, &opened));
                    self.pass(via, flow, held, Some(Passed { reason, record }))
                }
                // The listener's client was sent here by a rule of its own: there is no site
                // address to pass it on to. Not answered, and said so (a few times, then
                // counted).
                Via::Listener(_) => {
                    self.side.not_answered(via, flow, reason, opened.as_ref());
                    self.passing.insert(flow, Instant::now());
                    Routed::Dropped
                }
            },
        }
    }

    fn pass(&mut self, via: &Via, flow: FlowKey, datagrams: Vec<Vec<u8>>, passed: Option<Passed>) -> Routed {
        match via {
            Via::Tunnel { .. } => {
                self.passing.insert(flow, Instant::now());
                Routed::Pass(datagrams, passed)
            }
            Via::Listener(_) => Routed::Dropped,
        }
    }

    /// What has waited too long: flows whose ClientHello did not become whole in
    /// [`DECIDE_WITHIN`] are passed on as they are, and flows passed on long ago forgotten.
    /// Returns, for each flow that was passed on just now, its datagrams and why.
    pub(crate) fn sweep(&mut self, via_of: impl Fn(&FlowKey) -> Option<Via>) -> Vec<(FlowKey, Routed)> {
        let now = Instant::now();
        self.passing.retain(|_, seen| now.saturating_duration_since(*seen) < PASSING_IDLE);
        let late: Vec<FlowKey> = self.deciding.iter().filter(|(_, d)| now.saturating_duration_since(d.began) >= DECIDE_WITHIN).map(|(flow, _)| *flow).collect();
        let mut out = Vec::new();
        for flow in late {
            let Some(deciding) = self.stop_deciding(&flow) else { continue };
            let reason = format!("its ClientHello was not whole after {} s", DECIDE_WITHIN.as_secs());
            match via_of(&flow) {
                Some(via) => {
                    let routed = self.decided(&via, flow, deciding.held, Verdict::Pass(reason, None));
                    out.push((flow, routed));
                }
                None => {}
            }
        }
        out
    }
}

fn not_a_beginning() -> String {
    "not the beginning of a QUIC connection the proxy saw (a short-header packet of a connection that began before, or not QUIC at all)".to_string()
}

/// Reads the datagram just held into the flow's Initial, and says what the flow is now.
fn read_more(deciding: &mut Deciding, datagram: &[u8]) -> Verdict {
    let Some((version, dcid)) = initial::version_and_dcid(datagram) else {
        // A short header before the hello was whole: held with the rest, it says nothing.
        return Verdict::Hold;
    };
    // Only Initials carry the hello; a 0-RTT or Handshake packet is held as it is.
    if version != VERSION_1 || datagram[0] & 0x30 != 0 {
        return Verdict::Hold;
    }
    if deciding.initial.is_none() {
        let Some(keys) = initial::initial_keys(version, dcid) else {
            return Verdict::Pass(format!("its Initial names a connection ID of {} bytes, longer than QUIC allows", dcid.len()), None);
        };
        let scid = datagram.get(6 + dcid.len()).and_then(|len| datagram.get(7 + dcid.len()..7 + dcid.len() + usize::from(*len))).unwrap_or_default().to_vec();
        deciding.initial = Some((keys, dcid.to_vec(), scid, CryptoAssembler::new()));
    }
    let (keys, first_dcid, scid, assembler) = deciding.initial.as_mut().expect("set above");
    // An Initial to another connection ID: another connection's, from the same port.
    if dcid != first_dcid.as_slice() {
        return Verdict::Hold;
    }
    let packets = match initial::open_initial(datagram, keys) {
        Ok(packets) => packets,
        Err(e) => return Verdict::Pass(format!("its Initial does not decode ({e})"), None),
    };
    for packet in &packets {
        for (offset, data) in packet.crypto() {
            assembler.push(offset, data);
        }
    }
    if let Some(raw) = assembler.client_hello() {
        let Some(hello) = ClientHello::from_recorded(&raw, 0x0303) else {
            return Verdict::Pass("its ClientHello does not parse".into(), None);
        };
        let opened = Opened { version, dcid: first_dcid.clone(), scid: scid.clone(), hello_raw: raw, hello };
        // Only HTTP/3 is read: a QUIC connection for anything else goes on untouched.
        let alpn = opened.hello.alpn();
        if !alpn.iter().any(|protocol| protocol == "h3") {
            return Verdict::Pass(format!("the client offers no HTTP/3 (ALPN {}): only HTTP/3 is read", if alpn.is_empty() { "none".to_string() } else { alpn.join(", ") }), Some(opened));
        }
        return Verdict::Read(opened);
    }
    if assembler.cannot_complete() {
        return Verdict::Pass("its CRYPTO data is no ClientHello the proxy can read (another handshake message, or longer than 64 KiB)".into(), None);
    }
    Verdict::Hold
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesced_packets_are_told_apart_by_their_headers() {
        // An Initial of 30 bytes (Length 12 after a header of 18), a Handshake of 25, then a
        // short-header packet: three packets in one datagram.
        let mut datagram = vec![0xc0, 0, 0, 0, 1, 4, 1, 2, 3, 4, 4, 5, 6, 7, 8, 0, 0x40, 12];
        datagram.extend([0u8; 12]);
        assert_eq!(datagram.len(), 30);
        datagram.extend([0xe0, 0, 0, 0, 1, 4, 1, 2, 3, 4, 4, 5, 6, 7, 8, 9]);
        datagram.extend([0u8; 9]);
        datagram.extend([0x41, 9, 9, 9]);
        assert_eq!(packets(&datagram), [("initial", 30), ("handshake", 25), ("1rtt", 4)]);
        // A Retry and a Version Negotiation are the rest of their datagram.
        assert_eq!(packets(&[0xf0, 0, 0, 0, 1, 0, 0, 7, 7, 7]), [("retry", 10)]);
        assert_eq!(packets(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), [("version_negotiation", 11)]);
        // A Length that runs past the datagram, and zeros that pad it.
        assert_eq!(packets(&[0xc0, 0, 0, 0, 1, 0, 0, 0, 0x40, 99]), [("initial", 10)]);
        let mut padded = vec![0xc0, 0, 0, 0, 1, 0, 0, 0, 2, 7, 7];
        padded.extend([0u8; 20]);
        assert_eq!(packets(&padded), [("initial", 11)]);
        assert_eq!(packets(&[]), []);
    }

    #[test]
    fn an_unproven_address_is_sent_three_times_what_it_sent_and_no_more() {
        let (tx, _rx) = mpsc::channel(16);
        let back = Back::Tunnel { answers: tx, peer: PeerId::from_public_key([1; 32]), client: "10.77.0.2:5000".parse().unwrap(), local: "192.0.2.1:443".parse().unwrap() };
        let route = Route::new(back, None, vec![1, 2, 3, 4]);
        route.received(&initial(1200, b""));
        let server = vec![0xc0; 1200];
        assert!(route.may_send(&server) && route.may_send(&server) && route.may_send(&server));
        assert!(!route.may_send(&server), "a fourth datagram went to an address that sent one");
        assert!(!route.may_send(&[0xc0]));
        // More from the client, more to it.
        route.received(&initial(1200, b""));
        assert!(route.may_send(&server));
        // Validated by `quinn`: from then on nothing is held back.
        route.prove();
        for _ in 0..10 {
            assert!(route.may_send(&server));
        }
    }

    /// A client's Initial of `len` bytes to connection ID 1.2.3.4, with `token`.
    fn initial(len: usize, token: &[u8]) -> Vec<u8> {
        let mut d = vec![0xc0, 0, 0, 0, 1, 4, 1, 2, 3, 4, 0, token.len() as u8];
        d.extend_from_slice(token);
        d.resize(len, 0);
        d
    }

    /// What a header says is no proof: its bits are not protected, anybody who can send from
    /// an address can set them. A datagram that looks like a Handshake or 1-RTT packet, or an
    /// Initial with a token after a Retry went out, does not lift the limit; only `quinn`'s
    /// validation does.
    #[test]
    fn junk_that_looks_like_a_later_packet_does_not_prove_an_address() {
        let (tx, _rx) = mpsc::channel(16);
        let back = Back::Tunnel { answers: tx, peer: PeerId::from_public_key([1; 32]), client: "10.77.0.2:5001".parse().unwrap(), local: "192.0.2.1:443".parse().unwrap() };
        let route = Route::new(back, None, vec![1, 2, 3, 4]);
        route.received(&initial(1200, b""));
        let retry = [0xf0, 0, 0, 0, 1, 0, 0, 1, 2, 3];
        assert!(route.may_send(&retry));
        // A Handshake header, a short header, and an Initial with a made-up token.
        route.received(&[0xe0, 0, 0, 0, 1, 0, 0, 1, 0]);
        route.received(&[0x41, 9, 9, 9]);
        route.received(&initial(1200, b"token"));
        // Three times what came (2413 bytes), less the Retry: six datagrams of 1200, no more.
        let server = vec![0xc0; 1200];
        let sent = (0..20).take_while(|_| route.may_send(&server)).count();
        assert_eq!(sent, 6, "junk lifted the limit");
        route.prove();
        assert!((0..10).all(|_| route.may_send(&server)));
    }

    #[test]
    fn our_connection_ids_are_known_and_others_are_not() {
        let mut key = CidKey::new();
        let cid = quinn::ConnectionIdGenerator::generate_cid(&mut key);
        assert_eq!(cid.len(), CID_LEN);
        assert!(key.is_ours(&cid));
        let mut other = cid.to_vec();
        other[7] ^= 1;
        assert!(!key.is_ours(&other));
        // Another run's key knows none of this run's.
        assert!(!CidKey::new().is_ours(&cid));
        // A short header to it, and to another.
        let mut datagram = vec![0x40];
        datagram.extend_from_slice(&cid);
        datagram.extend([1, 2, 3]);
        assert!(key.short_header_to_us(&datagram));
        datagram[3] ^= 0xff;
        assert!(!key.short_header_to_us(&datagram));
        assert!(!key.short_header_to_us(&[0xc0, 0, 0, 0, 1]));
    }
}
