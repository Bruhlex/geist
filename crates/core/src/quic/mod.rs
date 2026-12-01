//! QUIC and HTTP/3 (stage 6): the proxy's QUIC server side.
//!
//! Datagrams reach it from two sources through one door ([`Demux`]): a WireGuard device's
//! UDP to a port read as QUIC (443; [`crate::QuicConfig::ports`]), and the `--h3` listener,
//! a UDP port on loopback for a browser the proxy launched. Before `quinn` sees anything of
//! a connection, its first Initial is opened here with the keys anyone can derive and its
//! ClientHello put together, byte for byte ([`geist_fingerprint::quic`]); then it is decided:
//!
//! - **read**: the datagrams go to `quinn` unchanged and in order, through a socket that is
//!   no socket of the system's (`demux::Socket`), and what `quinn` sends goes back the way
//!   the client came: into the device's tunnel, from the address it sent to, or out of the
//!   listener's socket. The connection is answered with a leaf of the proxy's CA for the
//!   name the hello gives (or, without one, the name the device asked the proxy's DNS for),
//!   the CA's certificate after it, and `h3` only. Its requests are exchanges like any
//!   other's ([`crate::listener::serve_stream`]).
//! - **passed on untouched**, with the reason on the record: a site on the passthrough
//!   list (or not in the focus), a version other than QUIC version 1, an Initial that does
//!   not decode, a ClientHello that never becomes whole or offers no `h3`. From a device
//!   that is its UDP flow, as before; at the listener there is nowhere to pass it to, and it
//!   is not answered at all. The proxy never answers a version it cannot finish.
//!
//! What a client may take: a connection is one of the proxy's client connections — a place
//! under its limit ([`crate::Limits::max_connections`], which the limit on open files sets:
//! a connection's record holds a file open, its requests the upstream client's) and a
//! device's share of it, which its TCP connections in the tunnel count against too
//! ([`crate::wg::stack::Shares`]); beyond, it is refused (CONNECTION_REFUSED). While
//! [`RETRY_WHEN_HANDSHAKING`] handshakes or more are under way, a client whose address is
//! not proven yet is asked to prove it with a Retry first; before that no more than three
//! times what came from an address goes to it (RFC 9000 8.1; kept by the demux's socket as
//! well, as `quinn` lets one datagram more through), until `quinn` has validated it. What
//! waits before a connection is served is shared out by client too (a device, an address at
//! the listener): flows being decided about, connections waiting for `quinn`, ways back. A
//! datagram with a client's Initial shorter than 1200 bytes is discarded unread (RFC 9000
//! 14.1). A connection has at most
//! [`crate::Limits::max_h2_streams`] requests open, a window of [`STREAM_WINDOW`] per
//! stream and [`CONNECTION_WINDOW`] in all, and ends after [`crate::Limits::idle`] of
//! silence. No session ticket is ever issued, so no client can come back with 0-RTT data
//! the proxy would accept; one that sends some with a ticket of the site's is refused it.
//!
//! A stop closes every connection with an application close ([`CLOSE_CODE`],
//! [`CLOSE_REASON`]) before anything of the proxy is torn down, so that the client is told
//! that, and not a stream reset or nothing.

mod demux;
mod server;
mod streams;

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

pub(crate) use demux::{Demux, Passed, Routed, Via};
use demux::{Back, CidKey, Opened, Route, RouteKey, Routes, Socket, Wire};

use crate::connstore::ConnRecord;
use crate::listener::Shared;
use crate::session::Session;
use crate::wg::PeerId;

/// From how many handshakes under way a client whose address is not proven yet is asked to
/// prove it with a Retry first.
pub const RETRY_WHEN_HANDSHAKING: usize = 16;
/// The error code of the application close a stop sends every QUIC connection: H3_NO_ERROR.
pub const CLOSE_CODE: u32 = 0x100;
/// Its reason.
pub const CLOSE_REASON: &str = "the proxy stopped";
/// The reason of the close the connections of devices get when WireGuard is switched off.
pub const WIREGUARD_OFF_REASON: &str = "WireGuard was switched off";
/// What one stream may have on its way to the proxy before the proxy has taken it, as for
/// HTTP/2.
pub const STREAM_WINDOW: u32 = 256 * 1024;
/// What one connection may have on its way to the proxy, all streams together: up to
/// fifteen streams that wait (at a breakpoint) hold no other stream back.
pub const CONNECTION_WINDOW: u32 = 4 * 1024 * 1024;
/// Unidirectional streams of a client: HTTP/3 needs three (control, QPACK encoder and
/// decoder); the rest is room for what a client adds (GREASE).
const MAX_UNI_STREAMS: u32 = 16;
/// How many connections may wait between the decision to read them and `quinn` taking them
/// (a flood of Initials ends up here, then in Retry), of one client (a device, an address at
/// the listener), and for how long.
const MAX_PENDING: usize = 1024;
const MAX_PENDING_PER_SOURCE: usize = MAX_PENDING / 4;
const PENDING_TTL: Duration = Duration::from_secs(20);
/// How many ways back there may be, of one client, and how long one nobody uses is kept.
const MAX_ROUTES: usize = 8192;
const MAX_ROUTES_PER_SOURCE: usize = MAX_ROUTES / 8;
const ROUTE_IDLE: Duration = Duration::from_secs(30);
/// What the `--h3` listener does not answer is said in the index this many times per client
/// address in [`NOT_ANSWERED_INTERVAL`]; the rest of that while is one line that counts it.
pub const NOT_ANSWERED_LINES: u32 = 8;
pub const NOT_ANSWERED_INTERVAL: Duration = Duration::from_secs(5);
/// How long a stop waits for the closes to be on their way.
const CLOSE_PATIENCE: Duration = Duration::from_millis(250);

/// Who a client is, for its share of the connections and of what the QUIC side holds: a
/// WireGuard device, or an address at the `--h3` listener.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Source {
    Peer(PeerId),
    Address(IpAddr),
}

/// Why a connection the demux decided to read was not admitted, and what it came with.
pub(crate) struct Refused {
    pub held: Vec<Vec<u8>>,
    pub why: String,
}

/// What was not answered at the listener from one address in the while that began `since`:
/// how many lines were written, and how many more were only counted (and the last reason).
struct Unanswered {
    since: Instant,
    lines: u32,
    more: u64,
    last: String,
}

/// A connection the demux decided to read, waiting for `quinn` to bring it.
pub(crate) struct Pending {
    at: Instant,
    via: Via,
    client: SocketAddr,
    local: SocketAddr,
    opened: Opened,
    wire: Arc<Wire>,
    retried: bool,
}

/// A connection being served.
struct Live {
    conn: quinn::Connection,
    tunnel: bool,
    wire: Arc<Wire>,
    routes: Vec<RouteKey>,
}

#[derive(Default)]
struct State {
    pending: HashMap<(SocketAddr, Vec<u8>), Pending>,
    order: VecDeque<(SocketAddr, Vec<u8>)>,
    /// How many of `pending` each client has.
    pending_of: HashMap<Source, usize>,
    live: HashMap<u64, Live>,
    handshaking: usize,
    next: u64,
    /// What the listener did not answer, by client address, in the while that is going on.
    unanswered: HashMap<IpAddr, Unanswered>,
}

impl State {
    fn add_pending(&mut self, key: (SocketAddr, Vec<u8>), pending: Pending) {
        *self.pending_of.entry(Source::of(&pending.via, pending.client)).or_default() += 1;
        self.order.push_back(key.clone());
        if let Some(old) = self.pending.insert(key, pending) {
            self.uncount_pending(&old);
        }
    }

    fn remove_pending(&mut self, key: &(SocketAddr, Vec<u8>)) -> Option<Pending> {
        let pending = self.pending.remove(key)?;
        self.uncount_pending(&pending);
        Some(pending)
    }

    fn uncount_pending(&mut self, pending: &Pending) {
        let source = Source::of(&pending.via, pending.client);
        if let Some(count) = self.pending_of.get_mut(&source) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.pending_of.remove(&source);
            }
        }
    }
}

/// The QUIC server side of a running proxy: one `quinn` endpoint for every source.
pub(crate) struct QuicSide {
    shared: Weak<Shared>,
    session: Arc<Session>,
    endpoint: quinn::Endpoint,
    socket: Arc<Socket>,
    pub(crate) routes: Arc<Routes>,
    pub(crate) cids: CidKey,
    /// What every connection is served with but its certificate.
    base: quinn::ServerConfig,
    state: Mutex<State>,
    /// Where the `--h3` listener is, when there is one.
    listening: Mutex<Option<SocketAddr>>,
}

/// A certificate resolver that has none: the endpoint's own configuration, which no
/// connection is answered with (each gets its own, [`QuicSide::server_config`]).
#[derive(Debug)]
struct NoCertificate;

impl rustls::server::ResolvesServerCert for NoCertificate {
    fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        None
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The `quic` object of a connection's record.
fn quic_json(opened: &Opened) -> Value {
    let params: Vec<Value> = geist_fingerprint::quic::transport_parameters(&opened.hello_raw)
        .unwrap_or_default()
        .iter()
        .map(|(id, value)| json!([id, hex(value)]))
        .collect();
    json!({
        "version": format!("0x{:08x}", opened.version),
        "dcid": hex(&opened.dcid),
        "scid": hex(&opened.scid),
        "transport_parameters": params,
        "retry": false,
    })
}

impl QuicSide {
    /// The QUIC side of `shared`'s proxy, made when first asked for. `None` once the proxy
    /// is stopping, or when no endpoint could be made.
    pub(crate) fn of(shared: &Arc<Shared>) -> Option<Arc<QuicSide>> {
        let mut slot = shared.quic.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(side) = slot.as_ref() {
            return Some(side.clone());
        }
        if shared.tasks.is_closed() {
            return None;
        }
        let side = QuicSide::start(shared).ok()?;
        *slot = Some(side.clone());
        Some(side)
    }

    fn start(shared: &Arc<Shared>) -> io::Result<Arc<QuicSide>> {
        let limits = shared.limits;
        let mut transport = quinn::TransportConfig::default();
        transport
            .max_concurrent_bidi_streams(quinn::VarInt::from_u32(limits.max_h2_streams))
            .max_concurrent_uni_streams(quinn::VarInt::from_u32(MAX_UNI_STREAMS))
            .stream_receive_window(quinn::VarInt::from_u32(STREAM_WINDOW))
            .receive_window(quinn::VarInt::from_u32(CONNECTION_WINDOW))
            .send_window(u64::from(CONNECTION_WINDOW))
            .max_idle_timeout(Some(quinn::IdleTimeout::try_from(limits.idle).map_err(|e| io::Error::other(e.to_string()))?))
            // 1200 bytes: what every path carries, a WireGuard tunnel's 1280 among them.
            .initial_mtu(1200)
            .mtu_discovery_config(None)
            .datagram_receive_buffer_size(None);
        let mut tls = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| io::Error::other(e.to_string()))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(NoCertificate));
        tls.alpn_protocols = vec![b"h3".to_vec()];
        tls.send_tls13_tickets = 0;
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(|e| io::Error::other(e.to_string()))?;
        let mut base = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        base.transport_config(Arc::new(transport));
        base.max_incoming(MAX_PENDING).incoming_buffer_size(64 * 1024).incoming_buffer_size_total(4 * 1024 * 1024).migration(true);

        let cids = CidKey::new();
        let mut endpoint_config = quinn::EndpointConfig::default();
        let generator = cids.clone();
        endpoint_config.cid_generator(move || Box::new(generator.clone()));
        // Version 1 only: the demux never lets another through.
        endpoint_config.supported_versions(vec![geist_fingerprint::quic::VERSION_1]);
        let routes = Arc::new(Routes::default());
        let socket = Arc::new(Socket::new(routes.clone()));
        let endpoint = quinn::Endpoint::new_with_abstract_socket(endpoint_config, Some(base.clone()), socket.clone(), Arc::new(quinn::TokioRuntime))?;
        let side = Arc::new(QuicSide {
            shared: Arc::downgrade(shared),
            session: shared.session.clone(),
            endpoint,
            socket,
            routes,
            cids,
            base,
            state: Mutex::default(),
            listening: Mutex::new(None),
        });
        shared.tasks.spawn(server::accept(side.clone()));
        let sweeping = Arc::downgrade(&side);
        shared.tasks.spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                match sweeping.upgrade() {
                    Some(side) => side.sweep(),
                    None => return,
                }
            }
        });
        Ok(side)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn shared(&self) -> Option<Arc<Shared>> {
        self.shared.upgrade()
    }

    /// Starts the `--h3` listener on `socket` (bound already): what arrives there is read
    /// as QUIC, among the proxy's tasks.
    pub(crate) fn listen(self: &Arc<Self>, socket: std::net::UdpSocket) -> io::Result<()> {
        let Some(shared) = self.shared() else { return Err(io::Error::other("the proxy has stopped")) };
        let addr = socket.local_addr()?;
        socket.set_nonblocking(true)?;
        let sending = Arc::new(socket.try_clone()?);
        let receiving = tokio::net::UdpSocket::from_std(socket)?;
        *self.listening.lock().unwrap_or_else(|e| e.into_inner()) = Some(addr);
        let mut demux = Demux::new(self.clone());
        shared.tasks.spawn(async move {
            let via = Via::Listener(sending);
            let mut buf = vec![0u8; 65535];
            let mut sweep = tokio::time::interval(Duration::from_millis(500));
            loop {
                tokio::select! {
                    received = receiving.recv_from(&mut buf) => match received {
                        Ok((n, client)) => {
                            let _ = demux.datagram(client, addr, buf[..n].to_vec(), &via);
                        }
                        // An ICMP error reported on the socket; or no descriptors for a
                        // moment: the socket stays.
                        Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                    },
                    _ = sweep.tick() => {
                        let via = via.clone();
                        demux.sweep(|_| Some(via.clone()));
                    }
                }
            }
        });
        Ok(())
    }

    /// Where the `--h3` listener is, when there is one.
    pub(crate) fn listen_addr(&self) -> Option<SocketAddr> {
        *self.listening.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A datagram of a connection that is read, to `quinn`.
    fn deliver(&self, route: &Route, client: SocketAddr, local: IpAddr, payload: Vec<u8>) {
        route.received(&payload);
        if let Some(wire) = route.wire() {
            wire.datagram(demux::Dir::In, &payload);
        }
        self.socket.deliver(client, local, payload);
    }

    /// A connection the demux decided to read: its way back, its packets' log, what is
    /// known of it for when `quinn` brings it; then its datagrams so far, to `quinn`.
    /// Refused when there is no room for one more: in all, or for its client, which has a
    /// share of the ways back and of what waits for `quinn` so that no one client crowds the
    /// others out.
    fn admit(&self, via: &Via, client: SocketAddr, local: SocketAddr, opened: Opened, held: Vec<Vec<u8>>) -> Result<(), Refused> {
        let source = Source::of(via, client);
        let refused = |why: String| Err(Refused { held: Vec::new(), why: format!("no room for one more QUIC connection: {why}") });
        let Some(back) = Back::of(via, client, local) else { return refused("no way back to the client".to_string()).map_err(|r| Refused { held, ..r }) };
        // One lock at a time: `moved` holds the state's while it looks at the ways back.
        let full = {
            let routes = self.routes.lock();
            if routes.len() >= MAX_ROUTES {
                Some(format!("the proxy keeps {MAX_ROUTES} ways back to clients, and that many are in use"))
            } else if routes.of(&source) >= MAX_ROUTES_PER_SOURCE {
                Some(format!("{} has {MAX_ROUTES_PER_SOURCE} ways back from the proxy, its share", source.said()))
            } else {
                None
            }
        };
        let full = full.or_else(|| {
            (self.lock().pending_of.get(&source).copied().unwrap_or(0) >= MAX_PENDING_PER_SOURCE)
                .then(|| format!("{MAX_PENDING_PER_SOURCE} connections of {} wait for the QUIC stack, its share", source.said()))
        });
        if let Some(why) = full {
            return refused(why).map_err(|r| Refused { held, ..r });
        }
        let wire = Wire::new(self.session.clone());
        let route = Arc::new(Route::new(back, Some(wire.clone()), opened.dcid.clone()));
        self.routes.lock().insert((client, local.ip()), route.clone());
        {
            let mut st = self.lock();
            let key = (client, opened.dcid.clone());
            while st.pending.len() >= MAX_PENDING {
                let Some(oldest) = st.order.pop_front() else { break };
                st.remove_pending(&oldest);
            }
            st.add_pending(key, Pending { at: Instant::now(), via: via.clone(), client, local, opened, wire, retried: false });
        }
        for datagram in held {
            self.deliver(&route, client, local.ip(), datagram);
        }
        Ok(())
    }

    /// The way back for a client of a connection that is read and that now sends from
    /// another address (its packets carry one of our connection IDs). The connection is
    /// found when `quinn` follows it ([`Self::moved`]).
    fn follow(&self, client: SocketAddr, local: SocketAddr, via: &Via) -> Option<Arc<Route>> {
        let back = Back::of(via, client, local)?;
        let mut routes = self.routes.lock();
        if let Some(route) = routes.get(&(client, local.ip())) {
            return Some(route.clone());
        }
        if routes.len() >= MAX_ROUTES || routes.of(&Source::of(via, client)) >= MAX_ROUTES_PER_SOURCE {
            return None;
        }
        let route = Arc::new(Route::new(back, None, Vec::new()));
        routes.insert((client, local.ip()), route.clone());
        Some(route)
    }

    /// `quinn` has validated the address of `client` (to `local`): its way back sends
    /// without the limit from now on.
    fn prove(&self, client: SocketAddr, local: IpAddr) {
        if let Some(route) = self.routes.get(&(client, local)) {
            route.prove();
        }
    }

    /// What `quinn` brought, matched with what the demux learnt of it.
    fn take_pending(&self, client: SocketAddr, dcid: &[u8]) -> Option<Pending> {
        let mut st = self.lock();
        let key = (client, dcid.to_vec());
        let pending = st.remove_pending(&key)?;
        st.order.retain(|k| *k != key);
        Some(pending)
    }

    /// Puts back what a connection that was asked to prove its address (a Retry) is
    /// matched with when it comes again.
    fn put_back(&self, pending: Pending) {
        let mut st = self.lock();
        let key = (pending.client, pending.opened.dcid.clone());
        st.add_pending(key, pending);
    }

    /// The record of a QUIC connection, begun: who, how, and what its hello said.
    fn record_of(&self, shared: &Arc<Shared>, via: &Via, client: SocketAddr, local: SocketAddr, opened: &Opened) -> Arc<ConnRecord> {
        let record = match via {
            Via::Tunnel { name, asked, .. } => shared.session.connection_from(&client.to_string(), &local.to_string(), "wireguard", Some(name), asked.as_deref()),
            Via::Listener(_) => shared.session.connection_from(&client.to_string(), "", "h3", None, None),
        };
        record.quic_hello(&opened.hello, quic_json(opened));
        record
    }

    /// Whether a connection whose hello is `opened`, to `local`, is read: by the lists of
    /// sites passed on (`--passthrough`) and focused on (`--focus`), as for TCP. The site is
    /// the name the hello gives; for a device without one, the name it asked the proxy's DNS
    /// for; and the address it sent to is a name of the site as well.
    fn reads(&self, via: &Via, local: SocketAddr, opened: &Opened) -> bool {
        let Some(shared) = self.shared() else { return false };
        let sni = opened.hello.sni();
        match via {
            Via::Tunnel { asked, .. } => {
                let host = local.ip().to_string();
                let site = crate::tls::site_of(&host, sni.as_deref(), asked.as_deref());
                crate::tls::intercepts_any(&[&host, site], &shared.passthrough, &shared.focus)
            }
            Via::Listener(_) => sni.is_none_or(|site| crate::tls::intercepts(&site, &shared.passthrough, &shared.focus)),
        }
    }

    /// The record of a connection the demux passed on with its hello read: it stays open
    /// as long as its flow does. `None` once the proxy is stopping.
    fn passed(&self, via: &Via, client: SocketAddr, local: SocketAddr, opened: &Opened) -> Option<Arc<ConnRecord>> {
        let shared = self.shared()?;
        Some(self.record_of(&shared, via, client, local, opened))
    }

    /// A client of the `--h3` listener that is not answered, and why: one line in the
    /// index (and the record of its connection, when its hello was read) for the first
    /// [`NOT_ANSWERED_LINES`] of an address in [`NOT_ANSWERED_INTERVAL`]; the rest of that
    /// while is counted, and said in one line when it is over ([`Self::sweep`]).
    fn not_answered(&self, via: &Via, (client, local): demux::FlowKey, reason: String, opened: Option<&Opened>) {
        {
            let mut st = self.lock();
            let said = st.unanswered.entry(client.ip()).or_insert_with(|| Unanswered { since: Instant::now(), lines: 0, more: 0, last: String::new() });
            if said.lines >= NOT_ANSWERED_LINES {
                said.more += 1;
                said.last = reason;
                return;
            }
            said.lines += 1;
        }
        let record = opened.and_then(|opened| self.passed(via, client, local, opened));
        if let Some(record) = &record {
            record.closed();
        }
        if !self.session.recording() {
            return;
        }
        let line = json!({
            "kind": "quic",
            "t": crate::render::index_time(self.session.now()),
            "client": client.to_string(),
            "reason": format!("not answered: {reason}"),
            "conn": record.as_ref().and_then(|record| record.number()),
        });
        let _ = self.session.append(&line, false);
    }

    /// The lines that count what was not answered, for every address whose while is over
    /// (all of them, when `all`).
    fn say_unanswered(&self, all: bool) {
        let now = Instant::now();
        let over: Vec<(IpAddr, Unanswered)> = {
            let mut st = self.lock();
            let ended: Vec<IpAddr> = st.unanswered.iter().filter(|(_, said)| all || now.saturating_duration_since(said.since) >= NOT_ANSWERED_INTERVAL).map(|(ip, _)| *ip).collect();
            ended.into_iter().filter_map(|ip| st.unanswered.remove(&ip).map(|said| (ip, said))).collect()
        };
        if !self.session.recording() {
            return;
        }
        for (ip, said) in over.into_iter().filter(|(_, said)| said.more > 0) {
            let line = json!({
                "kind": "quic",
                "t": crate::render::index_time(self.session.now()),
                "client": ip.to_string(),
                "reason": format!(
                    "not answered: {} more clients of this address in {} s, said only here (the last of them: {})",
                    said.more,
                    now.saturating_duration_since(said.since).as_secs().max(1),
                    said.last
                ),
                "count": said.more,
                "conn": null,
            });
            let _ = self.session.append(&line, false);
        }
    }

    /// A client's place among the connections, or `None` beyond its share or the limit.
    /// A device's share is one for its QUIC and its TCP connections ([`crate::wg::stack::Shares`]).
    fn place(&self, shared: &Shared, source: Source) -> Option<server::Place> {
        let permit = shared.connections.clone().try_acquire_owned().ok()?;
        let share = shared.shares.take(source, crate::wg::stack::per_peer(shared.limits.max_connections))?;
        Some(server::Place { _share: share, _permit: permit })
    }

    fn handshaking(&self) -> usize {
        self.lock().handshaking
    }

    /// A connection is served from now on: its number among the live ones.
    fn live(&self, conn: quinn::Connection, tunnel: bool, wire: Arc<Wire>, route: RouteKey) -> u64 {
        let mut st = self.lock();
        st.next += 1;
        let id = st.next;
        st.live.insert(id, Live { conn, tunnel, wire, routes: vec![route] });
        id
    }

    /// Connection `id`'s client sends from `client` now: the way back there carries its
    /// packets' log.
    fn moved(&self, id: u64, client: SocketAddr, local: IpAddr) {
        let mut st = self.lock();
        let Some(live) = st.live.get_mut(&id) else { return };
        if let Some(route) = self.routes.get(&(client, local)) {
            route.set_wire(live.wire.clone());
        }
        if !live.routes.contains(&(client, local)) {
            live.routes.push((client, local));
        }
    }

    /// Connection `id` is over: its ways back go with it.
    fn gone(&self, id: u64) {
        let live = self.lock().live.remove(&id);
        if let Some(live) = live {
            let mut routes = self.routes.lock();
            for key in &live.routes {
                // Only the route that is still this connection's: a new one may have come.
                if routes.get(key).and_then(|route| route.wire()).is_some_and(|wire| Arc::ptr_eq(&wire, &live.wire)) {
                    routes.remove(key);
                }
            }
        }
    }

    /// What waited too long is let go of: connections `quinn` never brought (spoofed
    /// Initials, a Retry never answered), and ways back nobody used for a while that no
    /// connection has.
    fn sweep(&self) {
        let now = Instant::now();
        self.say_unanswered(false);
        let live_wires: Vec<Arc<Wire>> = {
            let mut st = self.lock();
            let expired: Vec<_> = st.pending.iter().filter(|(_, p)| now.saturating_duration_since(p.at) >= PENDING_TTL).map(|(k, _)| k.clone()).collect();
            for key in expired {
                st.remove_pending(&key);
            }
            let State { pending, order, .. } = &mut *st;
            order.retain(|k| pending.contains_key(k));
            st.live.values().map(|live| live.wire.clone()).chain(st.pending.values().map(|p| p.wire.clone())).collect()
        };
        self.routes.lock().retain(|_, route| {
            let used = route.wire().is_some_and(|wire| live_wires.iter().any(|live| Arc::ptr_eq(live, &wire)));
            used || now.saturating_duration_since(route.idle_since()) < ROUTE_IDLE
        });
    }

    /// Closes every connection with an application close and waits a moment for the closes
    /// to be on their way. Said before the proxy's tasks are ended.
    pub(crate) async fn close(&self) {
        self.say_unanswered(true);
        self.endpoint.close(quinn::VarInt::from_u32(CLOSE_CODE), CLOSE_REASON.as_bytes());
        let _ = tokio::time::timeout(CLOSE_PATIENCE, self.endpoint.wait_idle()).await;
    }

    /// [`Self::close`] for when nobody can wait.
    pub(crate) fn abort(&self) {
        self.endpoint.close(quinn::VarInt::from_u32(CLOSE_CODE), CLOSE_REASON.as_bytes());
    }

    /// Closes the connections of WireGuard devices (WireGuard is switched off), and waits a
    /// moment for the closes to be on their way into the tunnel.
    pub(crate) async fn close_tunnelled(&self) {
        let conns: Vec<quinn::Connection> = self.lock().live.values().filter(|live| live.tunnel).map(|live| live.conn.clone()).collect();
        for conn in &conns {
            conn.close(quinn::VarInt::from_u32(CLOSE_CODE), WIREGUARD_OFF_REASON.as_bytes());
        }
        if !conns.is_empty() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// `status` on the control socket.
    pub(crate) fn status(&self) -> Value {
        let st = self.lock();
        json!({
            "h3": self.listen_addr().map(|addr| addr.to_string()),
            "connections": st.live.len(),
            "handshaking": st.handshaking,
        })
    }
}
