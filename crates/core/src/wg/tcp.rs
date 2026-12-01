//! TCP inside the tunnel: `smoltcp` sockets, one per connection a peer opens, and the
//! stream the rest of the proxy reads and writes ([`WgStream`]).
//!
//! **Any destination.** The interface takes packets for every address (`set_any_ip`), and
//! a socket is made when a SYN arrives, listening on exactly the address and port that SYN
//! is for; `smoltcp` then answers it. That is also where the bounds are: a SYN that would
//! take a peer over its share of the proxy's connection limit, or the proxy over the limit
//! itself, gets no socket and no answer — the device's TCP sends it again, and it is taken
//! when a place is free, as a client beyond the limit waits in a listener's queue.
//!
//! **Bounded, with back-pressure.** Each socket has a receive and a transmit buffer of
//! fixed size and nothing else. A [`WgStream`] reads straight out of the one and writes
//! straight into the other: what the proxy does not read stays in the receive buffer, the
//! window the device is told shrinks to nothing, and the device stops sending; what the
//! device does not take stays in the transmit buffer, and the proxy's write waits.
//!
//! **MSS.** The interface's MTU is [`TUNNEL_MTU`]; `smoltcp` announces that less the IP and
//! TCP headers as its MSS and never sends a longer segment, whatever MTU the device has.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

use super::SERVER_ADDR;
use super::endpoint::PeerId;

/// The MTU inside the tunnel, as far as the proxy's own packets go: 1280, the smallest a
/// WireGuard app uses (it is the default on iOS and Android) and the smallest any IPv6
/// path carries. With WireGuard's 32 bytes and the outer IP and UDP headers a full packet
/// is 1340 bytes on the wire: it fits a path whose MTU is well below Ethernet's 1500.
pub const TUNNEL_MTU: usize = 1280;
/// A socket's receive buffer: the largest window TCP has without scaling.
const RX_BUFFER: usize = 65535;
const TX_BUFFER: usize = 65535;
/// How long a socket that is over is kept for what it still has to say (its reset) to go
/// out; and how long a half-open one is, past the handshake's time.
const LINGER: Duration = Duration::from_secs(5);
/// A connection that is silent is probed this often, and one whose device has not been
/// heard for [`DEAD_AFTER`] is ended: a phone that left without closing does not keep
/// its places for ever.
const KEEP_ALIVE: Duration = Duration::from_secs(60);
const DEAD_AFTER: Duration = Duration::from_secs(600);
/// How many packets may wait to be encrypted and sent. `smoltcp` is not given room for
/// more until these are gone.
const TX_QUEUE: usize = 1024;

/// What the stack did with what peers sent, in numbers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StackStats {
    /// TCP connections that came up: handed to the proxy, or — to the server's own
    /// address — served by the stack itself (DNS over TCP, the page on port 80).
    pub tcp_accepted: u64,
    /// SYNs left unanswered because the peer's share of the connection limit, or the
    /// limit itself, was reached.
    pub tcp_waiting: u64,
    /// SYNs answered with a reset: to an address in the tunnel's own network.
    pub tcp_refused: u64,
    /// Connections that were begun and not finished in time (a SYN and nothing after it).
    pub tcp_half_open_ended: u64,
    /// UDP flows that were opened.
    pub udp_flows: u64,
    /// UDP datagrams that were not forwarded: a local target, the tunnel's own network,
    /// too many flows, a fragment, an upstream proxy that UDP would go around.
    pub udp_dropped: u64,
    /// UDP datagrams to a port read as QUIC that went to the proxy's QUIC side (or wait
    /// there while their connection's ClientHello is not whole).
    pub quic_datagrams: u64,
    /// DNS queries to the server's address that were answered, whatever the answer.
    pub dns_answered: u64,
    /// What arrived for the server's DNS and was dropped: not a query, or more than the
    /// peer may ask in a second.
    pub dns_dropped: u64,
    /// Echo requests to the server's address that were answered.
    pub icmp_answered: u64,
    /// Everything else that was dropped: not IPv4 as it should be, other protocols, ICMP
    /// that is not an echo request to the server.
    pub dropped: u64,
}

/// The "network card" `smoltcp` drives: two queues of IP packets.
pub(crate) struct Queue {
    pub rx: VecDeque<Vec<u8>>,
    pub tx: VecDeque<Vec<u8>>,
}

pub(crate) struct Rx(Vec<u8>);
pub(crate) struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0u8; len];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

impl Device for Queue {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(Rx, Tx<'_>)> {
        if self.tx.len() >= TX_QUEUE {
            return None;
        }
        let packet = self.rx.pop_front()?;
        Some((Rx(packet), Tx(&mut self.tx)))
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<Tx<'_>> {
        (self.tx.len() < TX_QUEUE).then(|| Tx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = TUNNEL_MTU;
        caps
    }
}

/// One connection of a peer, beside its socket.
struct Conn {
    peer: PeerId,
    name: Arc<str>,
    src: SocketAddrV4,
    dst: SocketAddrV4,
    born: Instant,
    /// Its place among the connections the proxy serves, from the SYN to the socket's end,
    /// and its part of its device's share of them.
    _place: OwnedSemaphorePermit,
    _share: super::stack::Share,
    /// The proxy has the stream.
    handed: bool,
    /// The proxy has let go of the stream: what is in the transmit buffer is still
    /// delivered, then the socket closes and is removed.
    released: Option<Released>,
    /// The device closed its side (a FIN came): the end of what can be read is an end,
    /// not a reset.
    remote_fin: bool,
    /// While the proxy's FIN is all it has outstanding: the number the device's last bare
    /// ACK acknowledged ([`Inner::repeats_an_ack_before_a_fin`]).
    last_ack: Option<u32>,
}

/// A connection the proxy has let go of, on its way to its end. It is kept as long as the
/// device takes what is left to send — however slowly: an app that is suspended a while
/// gets the tail of its response — and reset only when the device has taken nothing of it
/// for its idle bound ([`DEAD_AFTER`], the same as for a device that is silent).
struct Released {
    /// How much was left to send when it was last looked at, and when that last shrank.
    queued: usize,
    progress: Instant,
    /// When the socket was first seen closed (by its FIN being acknowledged, a reset, or
    /// the device's silence): it is removed once what that says has gone out.
    closed: Option<Instant>,
}

/// What became of a SYN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Syn {
    /// It has a socket (or is for a connection that has one): give it to the stack.
    Take,
    /// No socket, and the stack is to see it: it answers with a reset.
    Refuse,
    /// No socket and no answer.
    Wait,
}

/// The TCP/IP stack and what is known of each connection, behind one lock. It is held for
/// a poll, a read or a write: microseconds, never across an await.
pub(crate) struct Inner {
    iface: Interface,
    sockets: SocketSet<'static>,
    pub device: Queue,
    conns: HashMap<SocketHandle, Conn>,
    by_tuple: HashMap<(SocketAddrV4, SocketAddrV4), SocketHandle>,
    /// The socket that was made for the SYN that is about to be fed.
    fresh: Option<SocketHandle>,
    start: Instant,
    pub stats: StackStats,
}

/// The stack, shared by the task that drives it and the streams.
pub(crate) struct Net {
    inner: Mutex<Inner>,
    /// A stream read, wrote or closed: the stack has something to send.
    pub wake: Notify,
    /// The stack is stopping ([`Net::stopping`]): a stream let go of is reset, not closed.
    stopping: AtomicBool,
}

impl Net {
    /// `seed` makes the initial sequence numbers: it must not be guessable.
    pub fn new(seed: u64) -> Arc<Net> {
        let mut device = Queue { rx: VecDeque::new(), tx: VecDeque::new() };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = seed;
        let mut iface = Interface::new(config, &mut device, smoltcp::time::Instant::from_micros(0));
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(SERVER_ADDR), 24));
        });
        // Every address is this interface's: a peer's packet for any site is taken, and
        // answered as that site.
        iface.set_any_ip(true);
        let _ = iface.routes_mut().add_default_ipv4_route(SERVER_ADDR);
        Arc::new(Net {
            inner: Mutex::new(Inner { iface, sockets: SocketSet::new(Vec::new()), device, conns: HashMap::new(), by_tuple: HashMap::new(), fresh: None, start: Instant::now(), stats: StackStats::default() }),
            wake: Notify::new(),
            stopping: AtomicBool::new(false),
        })
    }

    pub fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// From now on a stream the proxy lets go of is reset at once, not closed in order: the
    /// proxy is stopping, and the device is to learn that from a reset alone. A FIN first
    /// would tell it that the response, or the tunnel, had ended as it should — and an app
    /// that reads the FIN before the reset arrives takes it for that.
    pub fn stopping(&self) {
        self.stopping.store(true, Ordering::SeqCst);
    }
}

impl Inner {
    fn now(&self) -> smoltcp::time::Instant {
        smoltcp::time::Instant::from_micros(i64::try_from(self.start.elapsed().as_micros()).unwrap_or(i64::MAX))
    }

    /// Lets the stack take in what is in the device's queue and put out what its sockets
    /// have to send.
    pub fn poll(&mut self) {
        let now = self.now();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
    }

    /// How long the stack can be left alone when nothing arrives: until a retransmission,
    /// a delayed ACK, a keep-alive. `None`: until something arrives.
    pub fn poll_delay(&mut self) -> Option<Duration> {
        let now = self.now();
        self.iface.poll_delay(now, &self.sockets).map(|delay| Duration::from_micros(delay.total_micros()))
    }

    /// How many connections there are, of every peer.
    pub fn connections(&self) -> usize {
        self.conns.len()
    }

    /// A SYN from `src` to `dst`: makes the socket that answers it, when the peer may have
    /// one more. `places` is the proxy's connection limit, `per_peer` one peer's share of
    /// it, which `shares` keeps for its TCP and its QUIC connections together.
    pub fn syn(&mut self, peer: PeerId, name: &Arc<str>, src: SocketAddrV4, dst: SocketAddrV4, places: &Arc<Semaphore>, shares: &Arc<super::stack::Shares>, per_peer: usize) -> Syn {
        // Sent again while the first is being answered, or after the connection is up.
        if self.by_tuple.contains_key(&(src, dst)) {
            return Syn::Take;
        }
        let to = *dst.ip();
        if to.is_unspecified() || to.is_broadcast() || to.is_multicast() || dst.port() == 0 || src.port() == 0 {
            return Syn::Wait;
        }
        // The tunnel's network is nobody's way to this machine's real one. What the
        // server itself serves at its address is the exception: DNS, and its page.
        if super::in_subnet(to) && !super::serves(dst) {
            self.stats.tcp_refused += 1;
            return Syn::Refuse;
        }
        let Some(share) = shares.take(crate::quic::Source::Peer(peer), per_peer) else {
            self.stats.tcp_waiting += 1;
            return Syn::Wait;
        };
        let Ok(place) = places.clone().try_acquire_owned() else {
            self.stats.tcp_waiting += 1;
            return Syn::Wait;
        };
        let mut socket = tcp::Socket::new(tcp::SocketBuffer::new(vec![0u8; RX_BUFFER]), tcp::SocketBuffer::new(vec![0u8; TX_BUFFER]));
        // As the proxy's other sockets: what is written goes out, it is not held for more.
        socket.set_nagle_enabled(false);
        socket.set_keep_alive(Some(smoltcp::time::Duration::from_micros(KEEP_ALIVE.as_micros() as u64)));
        socket.set_timeout(Some(smoltcp::time::Duration::from_micros(DEAD_AFTER.as_micros() as u64)));
        if socket.listen(IpListenEndpoint { addr: Some(IpAddress::Ipv4(to)), port: dst.port() }).is_err() {
            return Syn::Wait;
        }
        let handle = self.sockets.add(socket);
        self.conns.insert(handle, Conn { peer, name: name.clone(), src, dst, born: Instant::now(), _place: place, _share: share, handed: false, released: None, remote_fin: false, last_ack: None });
        self.by_tuple.insert((src, dst), handle);
        self.fresh = Some(handle);
        Syn::Take
    }

    /// Gives the stack one packet of a peer and lets it look at it now. Packet by packet:
    /// the socket that was made for a SYN is there for that SYN and no other. If the
    /// stack did not take the SYN (its checksum is wrong, say) the socket is removed again
    /// at once: left listening, it would answer the next SYN for that address — somebody
    /// else's, perhaps — under this one's name. The same after a reset (`rst`): one that
    /// ends a connection before it is up puts its socket back to listening.
    ///
    /// A packet the stack could not take now — the queue of what it sends is full — is
    /// dropped, as a network drops what does not fit, and the device sends it again. Left
    /// queued it would be taken later, and a SYN then finds its socket gone and is answered
    /// with a reset: "connection refused" in the middle of a heavy download.
    pub fn feed(&mut self, packet: Vec<u8>, rst: bool) {
        if self.repeats_an_ack_before_a_fin(&packet) {
            return;
        }
        self.device.rx.push_back(packet);
        self.poll();
        self.device.rx.clear();
        if let Some(handle) = self.fresh.take() {
            let socket = self.sockets.get::<tcp::Socket>(handle);
            let from = self.conns.get(&handle).map(|conn| IpEndpoint::new(IpAddress::Ipv4(*conn.src.ip()), conn.src.port()));
            if socket.state() == State::Listen || socket.remote_endpoint() != from {
                self.remove(handle);
            }
        }
        if rst {
            let listening: Vec<SocketHandle> = self.conns.iter().filter(|(handle, conn)| !conn.handed && self.sockets.get::<tcp::Socket>(**handle).state() == State::Listen).map(|(handle, _)| *handle).collect();
            for handle in listening {
                self.remove(handle);
            }
        }
    }

    /// Whether `packet` is a bare ACK of the device's that repeats the last one, to a
    /// connection whose own FIN is all it has outstanding (`FIN-WAIT-1`, `CLOSING`,
    /// `LAST-ACK`, nothing left to send): such a repeat is kept from the stack. `smoltcp`
    /// (0.14) takes the third repeat for a loss and begins a fast retransmit, which with
    /// nothing but the FIN outstanding sends nothing and stops the retransmission timer: a
    /// FIN that was lost would never be sent again, and the device would wait for the end
    /// of its response, or its tunnel, until the connection is given up. The repeat says
    /// nothing the stack needs (every byte is acknowledged, and there is nothing left to
    /// send that a window would matter for); the first one is passed, and an ACK of the FIN
    /// (another number) always is.
    fn repeats_an_ack_before_a_fin(&mut self, packet: &[u8]) -> bool {
        use smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket};
        let Ok(ip) = Ipv4Packet::new_checked(packet) else { return false };
        if ip.next_header() != IpProtocol::Tcp || ip.more_frags() || ip.frag_offset() != 0 {
            return false;
        }
        let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else { return false };
        if !tcp.ack() || tcp.syn() || tcp.fin() || tcp.rst() || !tcp.payload().is_empty() || !tcp.verify_checksum(&IpAddress::Ipv4(ip.src_addr()), &IpAddress::Ipv4(ip.dst_addr())) {
            return false;
        }
        let tuple = (SocketAddrV4::new(ip.src_addr(), tcp.src_port()), SocketAddrV4::new(ip.dst_addr(), tcp.dst_port()));
        let Some(handle) = self.by_tuple.get(&tuple).copied() else { return false };
        let socket = self.sockets.get::<tcp::Socket>(handle);
        let fin_only = matches!(socket.state(), State::FinWait1 | State::Closing | State::LastAck) && socket.send_queue() == 0;
        let Some(conn) = self.conns.get_mut(&handle) else { return false };
        if !fin_only {
            conn.last_ack = None;
            return false;
        }
        let ack = tcp.ack_number().0 as u32;
        if conn.last_ack == Some(ack) {
            return true;
        }
        conn.last_ack = Some(ack);
        false
    }

    fn remove(&mut self, handle: SocketHandle) {
        self.sockets.remove(handle);
        if let Some(conn) = self.conns.remove(&handle) {
            self.by_tuple.remove(&(conn.src, conn.dst));
        }
    }

    /// After a poll: the connections that are up now come back as streams, the ones that
    /// are over are removed, and the ones that take too long are reset (the reset goes out
    /// with the next poll). `handshake` is how long a connection may stay half open.
    pub fn housekeep(&mut self, net: &Arc<Net>, handshake: Duration) -> Vec<WgStream> {
        let now = Instant::now();
        let (mut ready, mut gone) = (Vec::new(), Vec::new());
        for (handle, conn) in &mut self.conns {
            let socket = self.sockets.get_mut::<tcp::Socket>(*handle);
            let state = socket.state();
            if matches!(state, State::CloseWait | State::LastAck | State::Closing | State::TimeWait) {
                conn.remote_fin = true;
            }
            if !conn.handed {
                match state {
                    // Its SYN was not taken (not TCP as it should be), or the device took
                    // the connection back before it was up.
                    State::Listen => gone.push(*handle),
                    // Ended before it was up — by the device, or just below for taking
                    // too long: then it goes when the reset has gone out.
                    State::Closed if socket.remote_endpoint().is_none() || now.duration_since(conn.born) > handshake + LINGER => gone.push(*handle),
                    State::Closed => {}
                    State::SynReceived => {
                        if now.duration_since(conn.born) > handshake {
                            socket.abort();
                            self.stats.tcp_half_open_ended += 1;
                        }
                    }
                    _ => {
                        conn.handed = true;
                        self.stats.tcp_accepted += 1;
                        ready.push(WgStream { net: net.clone(), handle: *handle, peer: conn.peer, name: conn.name.clone(), src: SocketAddr::V4(conn.src), dst: SocketAddr::V4(conn.dst) });
                    }
                }
            } else if let Some(released) = &mut conn.released {
                let queued = socket.send_queue();
                if queued < released.queued {
                    (released.queued, released.progress) = (queued, now);
                }
                match state {
                    // Over. (After a reset of the proxy's own the socket still names the
                    // other end until that reset has gone out.)
                    State::Closed => {
                        let since = *released.closed.get_or_insert(now);
                        if socket.remote_endpoint().is_none() || now > since + LINGER {
                            gone.push(*handle);
                        }
                    }
                    // Closed both ways; nothing is gained by keeping it for late packets.
                    State::TimeWait => gone.push(*handle),
                    // The device has taken nothing of what is left for its idle bound.
                    _ if now.duration_since(released.progress) > DEAD_AFTER => socket.abort(),
                    _ => {}
                }
            }
        }
        for handle in gone {
            self.remove(handle);
        }
        ready
    }

    /// Resets every connection whose peer `gone` says is one no more. The proxy's side of
    /// each ends with an error; the sockets go when the proxy lets go of the streams.
    pub fn abort_peers(&mut self, gone: impl Fn(&PeerId) -> bool) {
        let mut over = Vec::new();
        for (handle, conn) in &mut self.conns {
            if gone(&conn.peer) {
                self.sockets.get_mut::<tcp::Socket>(*handle).abort();
                if !conn.handed {
                    over.push(*handle);
                }
            }
        }
        for handle in over {
            self.remove(handle);
        }
    }

    /// Resets every connection: the proxy is stopping. The resets go out with the next poll.
    pub fn abort_all(&mut self) {
        for handle in self.conns.keys() {
            self.sockets.get_mut::<tcp::Socket>(*handle).abort();
        }
    }
}

/// A TCP connection a peer opened to `dst`, as a byte stream. Dropping it closes the
/// connection: what was written is still delivered, then the device gets a FIN — unless
/// the stack is stopping ([`Net::stopping`]): then the device gets a reset at once.
pub struct WgStream {
    net: Arc<Net>,
    handle: SocketHandle,
    /// Whose connection this is.
    pub peer: PeerId,
    /// That peer's name, as it was when the connection began.
    pub(crate) name: Arc<str>,
    /// The device's address in the tunnel, and its port.
    pub src: SocketAddr,
    /// Where the device meant to connect.
    pub dst: SocketAddr,
}

fn aborted() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "wireguard: the connection is gone")
}

impl AsyncRead for WgStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut inner = self.net.lock();
        let inner = &mut *inner;
        let Some(conn) = inner.conns.get(&self.handle) else { return Poll::Ready(Err(aborted())) };
        let socket = inner.sockets.get_mut::<tcp::Socket>(self.handle);
        if socket.can_recv() {
            let taken = socket.recv_slice(buf.initialize_unfilled()).map_err(|_| aborted())?;
            buf.advance(taken);
            // There is room again: the device is told with the stack's next poll.
            self.net.wake.notify_one();
            return Poll::Ready(Ok(()));
        }
        if !socket.may_recv() {
            // The end: the device's FIN, or a reset.
            return Poll::Ready(if conn.remote_fin || socket.state() != State::Closed { Ok(()) } else { Err(io::ErrorKind::ConnectionReset.into()) });
        }
        socket.register_recv_waker(cx.waker());
        Poll::Pending
    }
}

impl AsyncWrite for WgStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let mut inner = self.net.lock();
        let inner = &mut *inner;
        if !inner.conns.contains_key(&self.handle) {
            return Poll::Ready(Err(aborted()));
        }
        let socket = inner.sockets.get_mut::<tcp::Socket>(self.handle);
        if !socket.may_send() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if socket.can_send() {
            let put = socket.send_slice(buf).map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
            if put > 0 {
                self.net.wake.notify_one();
                return Poll::Ready(Ok(put));
            }
        }
        // The transmit buffer is full: the device has not taken what is in it yet.
        socket.register_send_waker(cx.waker());
        Poll::Pending
    }

    /// What was written is the stack's to deliver, as with a socket of the system's.
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut inner = self.net.lock();
        if inner.conns.contains_key(&self.handle) {
            inner.sockets.get_mut::<tcp::Socket>(self.handle).close();
            self.net.wake.notify_one();
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for WgStream {
    fn drop(&mut self) {
        let mut inner = self.net.lock();
        let inner = &mut *inner;
        if let Some(conn) = inner.conns.get_mut(&self.handle) {
            let socket = inner.sockets.get_mut::<tcp::Socket>(self.handle);
            conn.released = Some(Released { queued: socket.send_queue(), progress: Instant::now(), closed: None });
            if self.net.stopping.load(Ordering::SeqCst) {
                socket.abort();
            } else {
                socket.close();
            }
            self.net.wake.notify_one();
        }
    }
}

impl std::fmt::Debug for WgStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgStream").field("peer", &self.name).field("src", &self.src).field("dst", &self.dst).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber};
    use std::net::Ipv4Addr;

    fn syn(src: SocketAddrV4, dst: SocketAddrV4) -> Vec<u8> {
        segment(src, dst, TcpControl::Syn, TcpSeqNumber(1000), None)
    }

    /// A segment of the device's, without data.
    fn segment(src: SocketAddrV4, dst: SocketAddrV4, control: TcpControl, seq_number: TcpSeqNumber, ack_number: Option<TcpSeqNumber>) -> Vec<u8> {
        let tcp = TcpRepr {
            src_port: src.port(),
            dst_port: dst.port(),
            control,
            seq_number,
            ack_number,
            window_len: 4096,
            window_scale: None,
            max_seg_size: (control == TcpControl::Syn).then_some(1200),
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: &[],
        };
        let ip = Ipv4Repr { src_addr: *src.ip(), dst_addr: *dst.ip(), next_header: IpProtocol::Tcp, payload_len: tcp.buffer_len(), hop_limit: 64 };
        let mut packet = vec![0u8; ip.buffer_len() + tcp.buffer_len()];
        let checksums = ChecksumCapabilities::default();
        ip.emit(&mut Ipv4Packet::new_unchecked(&mut packet[..]), &checksums);
        let at = ip.buffer_len();
        tcp.emit(&mut TcpPacket::new_unchecked(&mut packet[at..]), &IpAddress::Ipv4(*src.ip()), &IpAddress::Ipv4(*dst.ip()), &checksums);
        packet
    }

    /// The TCP flags of what the stack sends.
    fn sent(inner: &mut Inner) -> Vec<(bool, bool)> {
        inner.device.tx.drain(..).filter_map(|bytes| {
            let ip = Ipv4Packet::new_checked(&bytes[..]).ok()?;
            let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
            Some((tcp.syn() && tcp.ack(), tcp.rst()))
        }).collect()
    }

    /// Whether what the stack sends has a FIN in it, and whether a reset.
    fn fin_rst(inner: &mut Inner) -> (bool, bool) {
        inner.device.tx.drain(..).fold((false, false), |(fin, rst), bytes| {
            let ip = Ipv4Packet::new_checked(&bytes[..]).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            (fin || tcp.fin(), rst || tcp.rst())
        })
    }

    /// A connection of the device's from `port`, brought up (SYN, SYN-ACK, ACK) and handed
    /// over as the proxy gets it.
    fn handed(net: &Arc<Net>, places: &Arc<Semaphore>, port: u16) -> WgStream {
        let (src, dst) = (SocketAddrV4::new(Ipv4Addr::new(10, 77, 0, 2), port), SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 443));
        let mut inner = net.lock();
        assert_eq!(inner.syn(PeerId::from_public_key([1; 32]), &Arc::from("iPhone"), src, dst, places, &Arc::default(), 4), Syn::Take);
        inner.feed(syn(src, dst), false);
        let syn_ack = inner.device.tx.pop_front().expect("no SYN-ACK");
        let theirs = TcpPacket::new_checked(Ipv4Packet::new_checked(&syn_ack[..]).unwrap().payload()).unwrap().seq_number();
        inner.feed(segment(src, dst, TcpControl::None, TcpSeqNumber(1001), Some(theirs + 1)), false);
        let mut ready = inner.housekeep(net, Duration::from_secs(30));
        assert_eq!(ready.len(), 1, "the connection did not come up");
        ready.pop().unwrap()
    }

    /// A stream the proxy lets go of is closed in order: the device gets a FIN. Not while
    /// the stack stops: then it gets a reset, at once and alone — a FIN before it would
    /// tell an app that its response, or its tunnel, had ended as it should.
    #[test]
    fn a_stream_let_go_of_is_closed_in_order_but_reset_when_the_stack_stops() {
        let net = Net::new(7);
        let places = Arc::new(Semaphore::new(8));
        let (served, cut_off) = (handed(&net, &places, 50001), handed(&net, &places, 50002));
        net.lock().device.tx.clear();

        drop(served);
        let mut inner = net.lock();
        inner.poll();
        assert_eq!(fin_rst(&mut inner), (true, false), "not closed in order");
        drop(inner);

        net.stopping();
        drop(cut_off);
        let mut inner = net.lock();
        inner.poll();
        assert_eq!(fin_rst(&mut inner), (false, true), "not reset alone");
    }

    /// A FIN of the proxy's that is lost is sent again, also when the device's last ACKs
    /// come over and over meanwhile. (`smoltcp` takes three such repeats for a loss and
    /// begins a fast retransmit — which, with nothing but the FIN outstanding, sends nothing
    /// and stops the retransmission timer: the FIN would never be sent again, and the
    /// device would never learn that the response, or the tunnel, had ended.)
    #[test]
    fn a_lost_fin_is_sent_again_whatever_acks_repeat_meanwhile() {
        let net = Net::new(7);
        let places = Arc::new(Semaphore::new(8));
        let stream = handed(&net, &places, 50003);
        let (src, dst) = (SocketAddrV4::new(Ipv4Addr::new(10, 77, 0, 2), 50003), SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 443));
        let mut inner = net.lock();
        // What the proxy sent: its sequence numbers, from the SYN-ACK on.
        let seq_of = |bytes: &[u8]| {
            let ip = Ipv4Packet::new_checked(bytes).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            (tcp.seq_number(), tcp.payload().len(), tcp.fin())
        };
        inner.device.tx.clear();
        // Some data, sent and acknowledged whole.
        inner.sockets.get_mut::<tcp::Socket>(stream.handle).send_slice(&[7u8; 300]).unwrap();
        inner.poll();
        let sent: Vec<_> = inner.device.tx.drain(..).map(|bytes| seq_of(&bytes)).collect();
        let (first, _, _) = sent[0];
        let end = first + sent.iter().map(|(_, len, _)| *len).sum::<usize>();
        let ack_all = segment(src, dst, TcpControl::None, TcpSeqNumber(1001), Some(end));
        inner.feed(ack_all.clone(), false);
        drop(inner);
        // The proxy lets go of the stream: its FIN goes out, and is lost.
        drop(stream);
        let mut inner = net.lock();
        inner.poll();
        assert!(inner.device.tx.drain(..).any(|bytes| seq_of(&bytes).2), "no FIN");
        // The device's ACK of the data comes again, three times and more (it answers data the
        // proxy sent again, or the network repeats it).
        for _ in 0..4 {
            inner.feed(ack_all.clone(), false);
        }
        inner.device.tx.clear();
        drop(inner);
        // Within a few retransmission timeouts the FIN is sent again.
        let mut again = false;
        for _ in 0..40 {
            std::thread::sleep(Duration::from_millis(100));
            let mut inner = net.lock();
            inner.poll();
            again |= inner.device.tx.drain(..).any(|bytes| seq_of(&bytes).2);
            if again {
                break;
            }
        }
        assert!(again, "the FIN was never sent again");
    }

    /// A SYN that comes while the queue of what the stack sends is full is dropped, as a
    /// network drops what does not fit: never answered with a reset (which the device takes
    /// for "connection refused"), so that its TCP sends it again, and then it is taken.
    #[test]
    fn a_syn_under_queue_pressure_is_dropped_not_reset() {
        let net = Net::new(7);
        let places = Arc::new(Semaphore::new(8));
        let name: Arc<str> = Arc::from("iPhone");
        let peer = PeerId::from_public_key([1; 32]);
        let (src, dst) = (SocketAddrV4::new(Ipv4Addr::new(10, 77, 0, 2), 50000), SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 443));
        let mut inner = net.lock();
        for _ in 0..TX_QUEUE {
            inner.device.tx.push_back(vec![0u8; 20]);
        }
        assert_eq!(inner.syn(peer, &name, src, dst, &places, &Arc::default(), 4), Syn::Take);
        inner.feed(syn(src, dst), false);
        // The queue drains; the stack is looked at again: nothing answers that SYN.
        inner.device.tx.clear();
        inner.poll();
        assert_eq!(sent(&mut inner), Vec::<(bool, bool)>::new(), "the SYN was answered");
        assert_eq!(inner.connections(), 0);
        // Sent again, it is taken.
        assert_eq!(inner.syn(peer, &name, src, dst, &places, &Arc::default(), 4), Syn::Take);
        inner.feed(syn(src, dst), false);
        assert_eq!(sent(&mut inner), [(true, false)], "a SYN-ACK");
    }
}
